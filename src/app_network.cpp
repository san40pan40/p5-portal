#include "app_network.h"
#include "log.h"
#include <WiFi.h>
#include <esp_wifi.h>
#include "app.h"
#include "app_config.h"

using Config::settings;

namespace Net {

const IPAddress PROBE(1, 1, 1, 1);

// ---- Uplink state. Written only by the Wi-Fi event handler (Arduino events task) ----
static volatile bool     s_staConnected  = false;
static volatile bool     s_natOn         = false;
static volatile bool     s_addrsDirty    = false;   // board/router addresses changed -> tell the DNS filter
static volatile uint32_t s_staSince      = 0;
static volatile uint32_t s_staDrops      = 0;
static volatile bool     s_planned       = false;   // the next disconnect is ours (roam / list change)
static volatile uint8_t  s_failReason    = 0;       // last failed join (0 = none). Cleared on GOT_IP
static char              s_failSsid[33]  = "";      // SSID of that join
static uint8_t           s_logReason     = 0;       // last failure written to the log (no repeats for retries)
static char              s_logSsid[33]   = "";
// ---- Uplink selection and the scan cache. Touched only from loop() / web handlers (one task) ----
// Disconnected: waits between retries (re-scan / join), in seconds. A connection resets the step.
// The first retry after a drop comes at once. Long waits keep the AP channel stable for clients.
static const uint16_t     RETRY_S[]  = {30, 30, 60, 120, 300};
static constexpr uint8_t  RETRY_LAST = sizeof(RETRY_S) / sizeof(RETRY_S[0]) - 1;
static constexpr uint32_t ROAM_MS    = 30000;   // connected: signal check period
static constexpr uint32_t HOLD_MS    = 120000;  // no roaming this soon after a switch
static constexpr int      ROAM_WEAK  = -75;     // dBm: below this, look for a better AP
static constexpr int      ROAM_GAIN  = 8;       // dB: switch only to a clearly better AP
static constexpr uint32_t ROAM_BACKOFF_MIN = 300000;   // a fruitless roam scan: wait 5 min...
static constexpr uint32_t ROAM_BACKOFF_MAX = 900000;   // ...doubling up to 15 min
static constexpr int      ROAM_RESET_DB    = 5;        // RSSI moved this much: back-off reset
static constexpr uint32_t PENDING_MAX_MS   = 2000;     // waiting for our disconnect before begin()
static constexpr uint32_t SCAN_CH_MS       = 120;      // active scan time per channel: short AP hiccups

static int8_t   s_active     = -1;      // settings.nets index in use / being tried
static char     s_activeSsid[33] = "";  // its SSID, to find it again after the list changes
static uint32_t s_attemptAt  = 0;       // millis() of the last connect attempt
static uint8_t  s_retry      = 0;       // RETRY_S step of the next retry
static uint32_t s_switchAt   = 0;       // millis() of the last switch made while connected
static uint8_t  s_rr         = 0;       // round-robin cursor over nets missing from the scan
static uint8_t  s_cycle      = 0;       // pick cycles since the last connection
static uint32_t s_roamWait   = 0;       // roam back-off (0 = none)
static uint32_t s_roamFailAt = 0;       // millis() of the last fruitless roam scan
static int      s_roamRssi   = 0;       // signal at that time
static int8_t   s_pending    = -1;      // nets index to begin() once the old link is down
static Seen     s_pendingSeen;          // its AP to pin (BSSID/channel); empty ssid = let the driver choose
static uint32_t s_pendingAt  = 0;

static Seen     s_seen[MAX_SEEN];
static uint8_t  s_seenN      = 0;
static bool     s_scanning   = false;

// ---- Internet check result. Written only by checkTask; the three fields change together ----
static Check         s_check = {false, -1, 0};
static portMUX_TYPE  s_mux   = portMUX_INITIALIZER_UNLOCKED;
static TaskHandle_t  s_task  = nullptr;

bool     staConnected() { return s_staConnected; }
bool     natOn()        { return s_natOn; }
uint32_t staSince()     { return s_staSince; }
uint32_t staDrops()     { return s_staDrops; }
int8_t   activeNet()    { return s_active; }
bool     scanning()     { return s_scanning; }
const Seen *seen(uint8_t &n) { n = s_seenN; return s_seen; }

Check lastCheck() {
  portENTER_CRITICAL(&s_mux);
  Check c = s_check;
  portEXIT_CRITICAL(&s_mux);
  return c;
}

bool internetOk()   { return s_staConnected && lastCheck().ok; }
void requestCheck() { if (s_task) xTaskNotifyGive(s_task); }

// connect() blocks for up to 2 s, so it runs in its own FreeRTOS task and never stalls
// DNS or the web server. The task sleeps until woken (requestCheck) or for 30 s.
static void checkTask(void *) {
  for (;;) {
    ulTaskNotifyTake(pdTRUE, pdMS_TO_TICKS(30000));
    if (!s_staConnected) continue;
    WiFiClient c;
    uint32_t t = millis();
    bool ok = c.connect(PROBE, 443, 2000);
    Check r = {ok, ok ? (int)(millis() - t) : -1, millis()};
    c.stop();
    portENTER_CRITICAL(&s_mux);
    bool changed = r.ok != s_check.ok;
    s_check = r;
    portEXIT_CRITICAL(&s_mux);
    if (changed) LOGI("net", "internet %s", ok ? "up" : "DOWN");
  }
}

// Short words for the common Wi-Fi disconnect reasons (for the log)
const char *reasonText(uint8_t r) {
  static const struct { uint8_t code; const char *text; } R[] = {
    {2, "auth expired"}, {3, "auth leave"}, {4, "assoc expired"}, {8, "left"}, {15, "handshake timeout"},
    {200, "beacon timeout"}, {201, "no AP found"}, {202, "auth failed"}, {203, "assoc failed"}, {204, "handshake timeout"},
  };
  for (auto &x : R) if (x.code == r) return x.text;
  return "other";
}

// The Wi-Fi driver tells us when the uplink appears or disappears
static void onWifiEvent(arduino_event_id_t event, arduino_event_info_t info) {
  if (event == ARDUINO_EVENT_WIFI_STA_GOT_IP) {
    s_staConnected = true;
    s_planned = false;
    s_failReason = 0;
    s_logReason = 0;
    s_staSince = uptimeSec();
    s_addrsDirty = true;
    IPAddress ip = WiFi.localIP();
    LOGI("net", "connected to \"%s\", IP=%s, RSSI %d dBm", WiFi.SSID().c_str(), ip.toString().c_str(),
         WiFi.RSSI());
    if (Config::inApSubnet(ip))
      LOGW("net", "router network overlaps the AP network — addresses will conflict");
    if (!s_natOn) {                                // enable NAT once
      s_natOn = WiFi.AP.enableNAPT(true);
      if (s_natOn) LOGI("net", "NAT on");
      else LOGE("net", "NAT failed");
    }
    requestCheck();
  } else if (event == ARDUINO_EVENT_WIFI_STA_DISCONNECTED) {
    uint8_t r = info.wifi_sta_disconnected.reason;
    if (s_staConnected) {
      s_staConnected = false;
      if (s_planned) {                             // our own switch, not a failure
        s_planned = false;
        LOGI("net", "left uplink (switching)");
      } else {
        s_staDrops = s_staDrops + 1;
        LOGW("net", "uplink lost, reason %u (%s)", (unsigned)r, reasonText(r));
      }
    } else if (s_planned) {                        // our own stop of a join (scan start)
      s_planned = false;
    } else if (s_active >= 0) {                    // a join that did not work
      // Log only when the SSID or the reason changes, so retries do not fill the log
      // The SSID comes from the event: s_activeSsid belongs to loopTask
      char ssid[33];
      uint8_t n = info.wifi_sta_disconnected.ssid_len;
      if (n > 32) n = 32;
      memcpy(ssid, info.wifi_sta_disconnected.ssid, n);
      ssid[n] = 0;
      bool changed = r != s_logReason || strcmp(s_logSsid, ssid);
      strlcpy(s_logSsid, ssid, sizeof(s_logSsid));
      s_logReason = r;
      strlcpy(s_failSsid, ssid, sizeof(s_failSsid));
      s_failReason = r;
      if (changed) LOGW("net", "join \"%s\" failed, reason %u (%s)", s_failSsid, (unsigned)r, reasonText(r));
    }
  }
}

uint8_t     failReason() { return s_failReason; }
const char *failSsid()   { return s_failSsid; }
bool        failIsPass(uint8_t r) { return r == 2 || r == 15 || r == 202 || r == 204; }
bool        joining()    { return !s_staConnected && !s_failReason && s_active >= 0 && s_attemptAt; }
const char *joinSsid()   { return s_activeSsid; }

int8_t knownIndex(const char *ssid) {
  for (uint8_t i = 0; i < settings.netCount; i++)
    if (settings.nets[i].ssid == ssid) return i;
  return -1;
}

bool inScan(const char *ssid) {
  for (uint8_t k = 0; k < s_seenN; k++)
    if (!strcmp(ssid, s_seen[k].ssid)) return true;
  return false;
}

// The actual join. Never called while the STA link is up: WiFi.begin() would then block
// in disconnect(true, 1000).
static void beginNet(int8_t i, const Seen *ap) {
  const Config::KnownNet &net = settings.nets[i];
  if (net.st.on) {
    // The board's own resolver is a public DNS, NOT the router: if the router uses the
    // board as its DNS server, that would be a loop.
    WiFi.config(net.st.ip, net.st.gw, net.st.mask, DnsFilter::defaultUpstream());
    LOGI("net", "static IP %s, gateway %s", net.st.ip.toString().c_str(), net.st.gw.toString().c_str());
  } else {
    WiFi.config(INADDR_NONE, INADDR_NONE, INADDR_NONE);   // DHCP (drops a previous static IP)
  }
  if (ap) {
    LOGI("net", "connecting to \"%s\" (%02X:%02X:%02X:%02X:%02X:%02X, ch %u, %d dBm)...",
                  net.ssid.c_str(), ap->bssid[0], ap->bssid[1], ap->bssid[2], ap->bssid[3],
                  ap->bssid[4], ap->bssid[5], ap->ch, ap->rssi);
    WiFi.begin(net.ssid.c_str(), net.pass.c_str(), ap->ch, ap->bssid);
  } else {
    LOGI("net", "connecting to \"%s\"...", net.ssid.c_str());
    WiFi.begin(net.ssid.c_str(), net.pass.c_str());
  }
  // With a static IP the addresses are known up front — loop protection works even
  // before the router connects. With DHCP the GOT_IP event sets the flag.
  if (net.st.on) s_addrsDirty = true;
}

// Leaves the uplink on purpose. plan: the event handler then does not count the drop as a failure.
// disconnect=false: only plan (the restart does the drop).
static void dropUplink(bool plan, bool disconnect = true) {
  if (plan) s_planned = true;
  if (disconnect) WiFi.disconnect(false, false, 0);
}

// Join nets[i]; `ap` pins the BSSID/channel from the scan (nullptr: let the driver choose).
// If the link is still up (roam, edited uplink), drop it without waiting and join from loop().
static void connectTo(int8_t i, const Seen *ap) {
  const Config::KnownNet &net = settings.nets[i];
  s_active = i;
  s_failReason = 0;                    // a new attempt: forget the last failure
  strlcpy(s_activeSsid, net.ssid.c_str(), sizeof(s_activeSsid));
  s_attemptAt = millis();
  s_roamWait = 0;
  if (s_staConnected) {                // a roam: the disconnect that follows is planned
    dropUplink(true, false);
    s_switchAt = millis();
  }
  if (WiFi.STA.connected()) {
    dropUplink(false);                 // async: DISCONNECTED arrives later
    s_pending = i;
    s_pendingSeen = ap ? *ap : Seen();
    s_pendingAt = millis();
    return;
  }
  s_pending = -1;
  beginNet(i, ap);
}

// Disconnected: join the strongest known network from the last scan. Known networks missing
// from the scan (hidden SSID, out of range) get a round-robin try every other cycle.
static void pickAndConnect() {
  const uint8_t n = settings.netCount;
  if (!n) return;
  if (n == 1) { connectTo(0, nullptr); return; }   // one network: no pinning, as before

  int8_t missing = -1;
  for (uint8_t j = 0; j < n; j++) {
    uint8_t i = (s_rr + j) % n;
    if (!inScan(settings.nets[i].ssid.c_str())) { missing = i; break; }
  }
  const bool tryMissing = missing >= 0 && (s_cycle++ & 1);
  if (!tryMissing) {
    for (uint8_t k = 0; k < s_seenN; k++) {         // sorted: first hit is the strongest
      int8_t i = knownIndex(s_seen[k].ssid);
      if (i >= 0) { connectTo(i, &s_seen[k]); return; }
    }
  }
  if (missing >= 0) {
    s_rr = missing + 1;
    connectTo(missing, nullptr);
  } else {
    s_attemptAt = millis();                         // nothing to try; wait for the next cycle
  }
}

// Connected with a weak signal: switch if a known AP is clearly better.
// Nothing better: back off (5 min, doubling up to 15) so AP clients do not stall every 30 s.
static void maybeRoam() {
  if (settings.netCount < 2 || millis() - s_switchAt < HOLD_MS) return;
  const int cur = WiFi.RSSI();
  if (cur == 0 || cur >= ROAM_WEAK) return;
  uint8_t curB[6];
  WiFi.BSSID(curB);
  for (uint8_t k = 0; k < s_seenN; k++) {
    const Seen &a = s_seen[k];
    if (!memcmp(a.bssid, curB, 6)) break;           // ours is the strongest known AP
    int8_t i = knownIndex(a.ssid);
    if (i < 0) continue;
    if (a.rssi >= cur + ROAM_GAIN) {
      LOGI("net", "roaming: %d dBm -> \"%s\" %d dBm", cur, a.ssid, a.rssi);
      connectTo(i, &a);
      return;
    }
    break;
  }
  s_roamWait = s_roamWait ? min(s_roamWait * 2, ROAM_BACKOFF_MAX) : ROAM_BACKOFF_MIN;
  s_roamFailAt = millis();
  s_roamRssi = cur;
  LOGI("net", "no better uplink at %d dBm, next roam scan in %u min", cur, (unsigned)(s_roamWait / 60000));
}

// Copy the scan into the cache: strongest first, one entry per BSSID, hidden SSIDs skipped
static void collectScan(int16_t n) {
  s_seenN = 0;
  for (int16_t r = 0; r < n; r++) {
    String ssid = WiFi.SSID(r);
    if (!ssid.length()) continue;
    uint8_t b[6];
    if (!WiFi.BSSID(r, b)) continue;
    int8_t rssi = WiFi.RSSI(r);

    uint8_t k = 0;
    while (k < s_seenN && memcmp(s_seen[k].bssid, b, 6)) k++;
    if (k < s_seenN) {                              // duplicate BSSID: keep the stronger one
      if (rssi <= s_seen[k].rssi) continue;
      memmove(&s_seen[k], &s_seen[k + 1], (s_seenN - k - 1) * sizeof(Seen));
      s_seenN--;
    }
    uint8_t pos = s_seenN;
    while (pos > 0 && s_seen[pos - 1].rssi < rssi) pos--;
    if (pos >= MAX_SEEN) continue;
    uint8_t last = s_seenN < MAX_SEEN ? s_seenN : MAX_SEEN - 1;   // the weakest may fall off
    memmove(&s_seen[pos + 1], &s_seen[pos], (last - pos) * sizeof(Seen));
    Seen &e = s_seen[pos];
    strlcpy(e.ssid, ssid.c_str(), sizeof(e.ssid));
    memcpy(e.bssid, b, 6);
    e.rssi = rssi;
    e.ch   = WiFi.channel(r);
    e.open = WiFi.encryptionType(r) == WIFI_AUTH_OPEN;
    if (s_seenN < MAX_SEEN) s_seenN++;
  }
}

bool startScan() {
  if (s_scanning) return true;
  // A connect attempt in progress blocks scanning: stop it (not a drop — we are not
  // connected). The finished scan picks a network again.
  if (!s_staConnected && settings.netCount && (WiFi.getMode() & WIFI_MODE_STA)) {
    dropUplink(joining());                          // the event handler ignores this one disconnect
  }
  if (WiFi.scanNetworks(true, false, false, SCAN_CH_MS) == WIFI_SCAN_RUNNING) {
    s_scanning = true;
    return true;
  }
  LOGW("net", "scan failed to start");
  if (!s_staConnected) pickAndConnect();            // do not stay idle after the disconnect
  return false;
}

// Call before a planned restart: the uplink drop that follows is not a failure
void beforeRestart() { if (s_staConnected) dropUplink(true, false); }

void reselect(bool force) {
  s_failReason = 0;                                 // the list changed: the old failure is outdated
  s_failSsid[0] = 0;
  s_logReason = 0;                                  // log the next failure again
  int8_t idx = s_activeSsid[0] ? knownIndex(s_activeSsid) : -1;
  if (s_active >= 0 && idx < 0) {                   // the uplink in use was deleted
    s_pending = -1;
    LOGI("net", "\"%s\" removed from the list — disconnecting", s_activeSsid);
    if (WiFi.getMode() & WIFI_MODE_STA) dropUplink(s_staConnected);
    s_activeSsid[0] = 0;
  }
  // The list may have moved: a pending join is always for the active network, so it gets its new index
  if (s_pending >= 0) s_pending = idx;
  s_active = idx;
  s_rr = 0;
  s_cycle = 0;
  s_retry = 0;
  if (idx < 0) s_attemptAt = millis() - RETRY_S[0] * 1000UL - 1;   // pick a network on the next loop()
  else if (force) {
    // connectTo() drops the old link first (WiFi.begin() with the same SSID/password would keep it)
    LOGI("net", "\"%s\" changed — reconnecting", s_activeSsid);
    connectTo(idx, nullptr);
  }
}

// ---------------------------------------------------------------- transmit power
// Power levels in 0.25 dBm steps. Level 0 is the maximum the driver uses after the start.
static constexpr uint32_t TXP_MS = 30000;
static int8_t  s_txq[3]  = {WIFI_POWER_20dBm, WIFI_POWER_17dBm, WIFI_POWER_15dBm};
static uint8_t s_txLevel = 0;            // Auto: index in s_txq

static uint8_t txLevel() {
  if (settings.txPower == Config::TXP_LOW) return 2;
  return settings.txPower == Config::TXP_AUTO ? s_txLevel : 0;
}

// Set the power if the driver has another value (a restart of the interface can reset it)
static void setTx() {
  const int8_t q = s_txq[txLevel()];
  if (WiFi.getTxPower() != q) WiFi.setTxPower((wifi_power_t)q);
}

int8_t txPowerQ() { return WiFi.getTxPower(); }

void applyTxPower() {
  s_txLevel = 0;
  setTx();
  LOGI("net", "tx power mode %u, %d.%02d dBm", settings.txPower, txPowerQ() / 4, txPowerQ() % 4 * 25);
}

// Auto: weakest AP client and the uplink signal. No AP clients: maximum power, so a new device
// at the edge of the range can join (a device that is not connected is invisible here). With
// clients: step down only when all signals are strong. A weak client or uplink: maximum at once.
static void txTick() {
  static uint32_t last = 0;
  if (millis() - last < TXP_MS) return;
  last = millis();
  if (settings.txPower == Config::TXP_AUTO) {
    int cli = 0, up = s_staConnected ? WiFi.RSSI() : 0;
    wifi_sta_list_t l;
    if (esp_wifi_ap_get_sta_list(&l) == ESP_OK)
      for (int i = 0; i < l.num; i++)
        if (l.sta[i].rssi < 0 && (cli == 0 || l.sta[i].rssi < cli)) cli = l.sta[i].rssi;
    uint8_t lv = s_txLevel;
    if (!cli || cli < -67 || (up && up < -70)) lv = 0;
    else if (cli > -55 && (!up || up > -60) && lv < 2) lv++;
    if (lv != s_txLevel) {
      const int8_t was = txPowerQ();
      s_txLevel = lv;
      setTx();
      const int8_t now = txPowerQ();
      LOGI("net", "tx power %d.%02d -> %d.%02d dBm (weakest client %d, uplink %d)", was / 4, was % 4 * 25,
           now / 4, now % 4 * 25, cli, up);
      return;
    }
  }
  setTx();
}

void begin() {
  const Config::Settings &s = settings;
  const bool hasNet = s.netCount > 0;

  // Create the check task BEFORE Wi-Fi, so the "connected" event can already wake it
  xTaskCreate(checkTask, "netcheck", 4096, nullptr, 1, &s_task);

  WiFi.onEvent(onWifiEvent);
  WiFi.persistent(false);                          // we keep our own config; no NVS write on each roam
  WiFi.setAutoReconnect(false);                    // loop() retries with its own back-off (RETRY_S)
  WiFi.mode(hasNet ? WIFI_AP_STA : WIFI_AP);
  WiFi.setSleep(false);                            // no modem sleep: lower latency for AP clients

  // 1) Our access point. If it fails with the stored settings, fall back to the factory
  //    defaults for this boot only (nothing is written to NVS).
  const char *apName = s.apSsid.c_str();
  if (!WiFi.softAP(apName, s.apPass.c_str(), 1, 0, Config::AP_MAX_CLIENTS)) {
    LOGW("net", "AP failed with stored settings — starting with factory defaults");
    apName = Config::DEFAULT_AP_SSID;
    WiFi.softAP(apName, Config::DEFAULT_AP_PASS, 1, 0, Config::AP_MAX_CLIENTS);
  }
  // DHCP gives clients gateway AND DNS = AP_IP, i.e. this board
  WiFi.softAPConfig(Config::AP_IP, Config::AP_IP, Config::AP_MASK, Config::DHCP_START, Config::AP_IP);
  // softAPSSID() is empty until the AP start event arrives: log the name we gave
  LOGI("net", "AP SSID=\"%s\"  IP=%s", apName, WiFi.softAPIP().toString().c_str());
  const int8_t q0 = WiFi.getTxPower();
  if (q0 > s_txq[1]) s_txq[0] = q0;              // keep the driver maximum as level 0
  applyTxPower();

  // 2) Home router. We do not wait here: onWifiEvent reports the connection.
  //    One known network: connect at once. Several: scan first, then join the strongest.
  if (s.netCount == 1) {
    pickAndConnect();
  } else if (hasNet) {
    s_attemptAt = millis();
    startScan();
  }
}

void loop() {
  txTick();
  // Feed the board/router addresses to the DNS filter so it never forwards to them (loop).
  // Done here rather than in the event handler, so `dns` is only touched from one task.
  if (s_addrsDirty) {
    s_addrsDirty = false;
    static const Config::StaticIp NONE;
    const Config::StaticIp &st = s_active >= 0 ? settings.nets[s_active].st : NONE;
    IPAddress self = st.on ? st.ip : WiFi.localIP();
    IPAddress gw   = st.on ? st.gw : WiFi.gatewayIP();
    IPAddress mask = st.on ? st.mask : WiFi.subnetMask();
    if (dns.setStaAddrs(self, gw, mask))
      LOGW("dns", "upstream pointed at the board/router (loop) — reset to 1.1.1.1");
  }

  // A join waits for our own disconnect (connectTo while the link was up)
  if (s_pending >= 0) {
    if (WiFi.STA.connected() && millis() - s_pendingAt < PENDING_MAX_MS) return;
    int8_t i = s_pending;
    s_pending = -1;
    if (i < settings.netCount) beginNet(i, s_pendingSeen.ssid[0] ? &s_pendingSeen : nullptr);
  }

  // A link (re)appeared or went away: roaming checks start from scratch
  static bool wasConnected = false;
  if (s_staConnected != wasConnected) {
    wasConnected = s_staConnected;
    s_roamWait = 0;
    if (s_staConnected) s_retry = 0;
  }

  // A scan (ours or the web UI's) finished: fill the cache, then pick / roam on it.
  // While connected it counts as the roam check (a web scan does not add one of its own).
  static uint32_t lastRoamCheck = 0;
  if (s_scanning) {
    int16_t n = WiFi.scanComplete();
    if (n == WIFI_SCAN_RUNNING) return;
    s_scanning = false;
    if (n >= 0) {
      collectScan(n);
    }
    WiFi.scanDelete();
    if (!s_staConnected) s_planned = false;         // no disconnect came for our stop: do not keep the flag
    if (settings.netCount) {
      if (!s_staConnected) pickAndConnect();
      else {
        lastRoamCheck = millis();
        maybeRoam();
      }
    }
    return;
  }

  if (!settings.netCount) return;
  if (s_staConnected) {
    s_cycle = 0;
    // Scan only when the signal is weak: the AP follows the STA channel, so a scan
    // costs clients a short hiccup
    if (settings.netCount > 1 && millis() - lastRoamCheck > ROAM_MS) {
      lastRoamCheck = millis();
      int rssi = WiFi.RSSI();
      if (s_roamWait && abs(rssi - s_roamRssi) >= ROAM_RESET_DB) s_roamWait = 0;   // conditions changed
      if (millis() - s_switchAt > HOLD_MS && rssi != 0 && rssi < ROAM_WEAK &&
          (!s_roamWait || millis() - s_roamFailAt >= s_roamWait))
        startScan();
    }
  } else if (millis() - s_attemptAt > RETRY_S[s_retry] * 1000UL) {
    // The router stays away: retry with a growing wait (several networks: re-scan first)
    s_attemptAt = millis();
    if (s_retry < RETRY_LAST) s_retry++;
    LOGI("net", "uplink retry, next in %u s", (unsigned)RETRY_S[s_retry]);
    if (settings.netCount > 1) startScan();
    else if (s_active == 0) WiFi.reconnect();
    else pickAndConnect();
  }
}

}  // namespace Net

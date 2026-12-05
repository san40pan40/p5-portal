#include "devices.h"
#include <atomic>
#include <esp_wifi.h>
#include <esp_netif.h>
#include <WiFi.h>
#include "app_config.h"
#include "log.h"
#include "parse_min.h"
#include "dhcp_min.h"
#include <freertos/queue.h>

namespace Devices {

static constexpr uint32_t REFRESH_MS = 5000;

static Known    s_known[MAX_KNOWN];
static uint8_t  s_knownN = 0;
static Client   s_cli[ESP_WIFI_MAX_CONN_NUM];
static uint8_t  s_cliN = 0;
static uint32_t s_last = 0;
static std::atomic<uint8_t> s_ipMode[256];   // by the last IP byte; written by loopTask only

// Table for the Wi-Fi RX hook: one entry for each remembered device (MAC, mode, leased IP).
// loopTask fills the idle copy, then swaps the index. A sequence counter shows a write in progress.
struct MacMode { uint8_t mac[6]; uint8_t mode; uint32_t ip; };
static MacMode s_macTab[2][MAX_KNOWN];
static uint8_t s_macN[2];
static std::atomic<uint8_t> s_macCur{0};
static std::atomic<uint32_t> s_macSeq{0};

// Host names from DHCP: the Wi-Fi task posts them in a queue, loopTask moves them into the table.
struct HostMsg { uint8_t mac[6]; char name[DhcpMin::HOST_LEN]; };
struct HostRec { uint8_t mac[6]; char name[DhcpMin::HOST_LEN]; };
static constexpr uint8_t HOST_MAX = 16;
static QueueHandle_t s_hostQ = nullptr;
static HostRec s_host[HOST_MAX];
static uint8_t s_hostNext = 0;
// Time of the last refresh that saw a remembered device
struct Seen { uint8_t mac[6]; uint32_t ms; };
static Seen s_seen[MAX_KNOWN];
static volatile bool s_dirty = false;       // set by Wi-Fi events: refresh at once

static void save() {
  uint8_t buf[DevBlob::MAX_BLOB];
  const size_t n = DevBlob::build(s_known, s_knownN, buf);
  Config::saveDevices(buf, n);
}

// The DHCP server list is read inside the TCP/IP task
struct DhcpArgs { int n; esp_netif_pair_mac_ip_t *pairs; };
static esp_err_t dhcpLookup(void *p) {
  DhcpArgs *a = (DhcpArgs *)p;
  return esp_netif_dhcps_get_clients_by_mac(WiFi.AP.netif(), a->n, a->pairs);
}

// Join of the Wi-Fi station list (MAC, signal) and the DHCP leases (IP), then the mode table
static void refresh() {
  Client old[ESP_WIFI_MAX_CONN_NUM];
  const uint8_t oldN = s_cliN;
  memcpy(old, s_cli, sizeof(old));
  s_cliN = 0;
  wifi_sta_list_t sl;
  if (esp_wifi_ap_get_sta_list(&sl) == ESP_OK && sl.num > 0) {
    esp_netif_pair_mac_ip_t pairs[ESP_WIFI_MAX_CONN_NUM];
    const int n = sl.num > ESP_WIFI_MAX_CONN_NUM ? ESP_WIFI_MAX_CONN_NUM : sl.num;
    for (int i = 0; i < n; i++) {
      memcpy(pairs[i].mac, sl.sta[i].mac, 6);
      pairs[i].ip.addr = 0;
    }
    DhcpArgs a = {n, pairs};
    esp_netif_tcpip_exec(dhcpLookup, &a);          // the DHCP server list needs the TCP/IP lock
    for (int i = 0; i < n; i++) {
      Client &c = s_cli[s_cliN++];
      memcpy(c.mac, sl.sta[i].mac, 6);
      c.ip = pairs[i].ip.addr;
      c.rssi = sl.sta[i].rssi;
      c.sinceMs = millis();
      for (uint8_t k = 0; k < oldN; k++)
        if (!memcmp(old[k].mac, c.mac, 6)) c.sinceMs = old[k].sinceMs;
    }
  }
  // Last-seen times: keep a slot for each remembered device only
  for (uint8_t j = 0; j < MAX_KNOWN; j++)
    if (s_seen[j].ms && findKnown(s_seen[j].mac) < 0) s_seen[j].ms = 0;
  for (uint8_t i = 0; i < s_cliN; i++) {
    if (findKnown(s_cli[i].mac) < 0) continue;
    Seen *slot = nullptr;
    for (uint8_t j = 0; j < MAX_KNOWN && !slot; j++)
      if (s_seen[j].ms && !memcmp(s_seen[j].mac, s_cli[i].mac, 6)) slot = &s_seen[j];
    for (uint8_t j = 0; j < MAX_KNOWN && !slot; j++)
      if (!s_seen[j].ms) slot = &s_seen[j];
    if (!slot) continue;
    memcpy(slot->mac, s_cli[i].mac, 6);
    slot->ms = millis() | 1;   // never 0
  }
  // Hook table: remembered devices only. A MAC that is not here reads as mode 1.
  // Build it apart and write it only when it changed: a write makes the hook read mode 1 for a moment.
  {
    MacMode t[MAX_KNOWN];
    memset(t, 0, sizeof(t));
    for (uint8_t k = 0; k < s_knownN; k++) {
      memcpy(t[k].mac, s_known[k].mac, 6);
      t[k].mode = s_known[k].mode;
      for (uint8_t i = 0; i < s_cliN; i++)
        if (!memcmp(s_cli[i].mac, t[k].mac, 6)) t[k].ip = s_cli[i].ip;
    }
    const uint8_t cur = s_macCur.load(std::memory_order_relaxed);
    MacMode c[MAX_KNOWN];
    memset(c, 0, sizeof(c));
    for (uint8_t k = 0; k < s_macN[cur]; k++) {   // field copy: padding bytes do not count
      memcpy(c[k].mac, s_macTab[cur][k].mac, 6);
      c[k].mode = s_macTab[cur][k].mode;
      c[k].ip = s_macTab[cur][k].ip;
    }
    if (s_macN[cur] != s_knownN || memcmp(t, c, sizeof(t))) {
      const uint8_t idle = cur ^ 1;
      s_macSeq.fetch_add(1, std::memory_order_release);
      std::atomic_thread_fence(std::memory_order_release);   // seq is odd before the table changes
      memcpy(s_macTab[idle], t, sizeof(t));
      s_macN[idle] = s_knownN;
      s_macCur.store(idle, std::memory_order_release);
      s_macSeq.fetch_add(1, std::memory_order_release);
    }
  }
  // IP table: compute first, then store only the changed slots (no moment with a wrong mode)
  uint8_t m[256] = {0};
  for (uint8_t i = 0; i < s_cliN; i++) {
    if (!s_cli[i].ip) continue;
    const int k = findKnown(s_cli[i].mac);
    // A client without a record is new: it has no internet until the user allows it
    m[s_cli[i].ip >> 24] = k >= 0 ? s_known[k].mode : (uint8_t)NO_INTERNET;
  }
  for (int i = 0; i < 256; i++)
    if (s_ipMode[i].load(std::memory_order_relaxed) != m[i]) s_ipMode[i].store(m[i], std::memory_order_relaxed);
}

static void onStaEvent(arduino_event_id_t, arduino_event_info_t) { s_dirty = true; }

void begin() {
  uint8_t buf[DevBlob::MAX_BLOB];
  const size_t len = Config::loadDevices(buf, sizeof(buf));
  s_knownN = (uint8_t)DevBlob::parse(buf, len, s_known, MAX_KNOWN);
  if (len && !s_knownN) LOGW("dev", "stored device list is unreadable - ignoring it");
  LOGI("dev", "%u remembered devices", (unsigned)s_knownN);
  s_hostQ = xQueueCreate(4, sizeof(HostMsg));
  refresh();
  WiFi.onEvent(onStaEvent, ARDUINO_EVENT_WIFI_AP_STAIPASSIGNED);
  WiFi.onEvent(onStaEvent, ARDUINO_EVENT_WIFI_AP_STADISCONNECTED);
}

void postHostName(const uint8_t *mac, const char *name) {
  if (!s_hostQ) return;
  HostMsg m;
  memcpy(m.mac, mac, 6);
  memcpy(m.name, name, sizeof(m.name));
  xQueueSend(s_hostQ, &m, 0);       // a full queue drops the name: the client sends it again
}

static void drainHostNames() {
  HostMsg m;
  while (s_hostQ && xQueueReceive(s_hostQ, &m, 0) == pdTRUE) {
    HostRec *r = nullptr;
    for (uint8_t i = 0; i < HOST_MAX && !r; i++)
      if (!memcmp(s_host[i].mac, m.mac, 6)) r = &s_host[i];
    if (!r) { r = &s_host[s_hostNext]; s_hostNext = (s_hostNext + 1) % HOST_MAX; }   // oldest entry goes
    memcpy(r->mac, m.mac, 6);
    memcpy(r->name, m.name, sizeof(r->name));
    r->name[sizeof(r->name) - 1] = 0;
  }
}

const char *hostName(const uint8_t *mac) {
  for (uint8_t i = 0; i < HOST_MAX; i++)
    if (s_host[i].name[0] && !memcmp(s_host[i].mac, mac, 6)) return s_host[i].name;
  return nullptr;
}

bool isOnline(const uint8_t *mac) {
  for (uint8_t i = 0; i < s_cliN; i++)
    if (!memcmp(s_cli[i].mac, mac, 6)) return true;
  return false;
}

uint32_t lastSeenMs(const uint8_t *mac) {
  for (uint8_t j = 0; j < MAX_KNOWN; j++)
    if (s_seen[j].ms && !memcmp(s_seen[j].mac, mac, 6)) return s_seen[j].ms;
  return 0;
}

void loop() {
  drainHostNames();
  if (!s_dirty && millis() - s_last < REFRESH_MS) return;
  s_dirty = false;
  s_last = millis();
  refresh();
}

uint8_t knownCount() { return s_knownN; }
const Known &known(uint8_t i) { return s_known[i]; }

int findKnown(const uint8_t *mac) {
  for (uint8_t i = 0; i < s_knownN; i++)
    if (!memcmp(s_known[i].mac, mac, 6)) return i;
  return -1;
}

// Copy at most 24 bytes. Never cut a UTF-8 character in two.
static void setName(Known &k, const char *name) {
  memset(k.name, 0, sizeof(k.name));
  size_t n = strnlen(name, sizeof(k.name) - 1);
  if (name[n] && ((uint8_t)name[n] & 0xC0) == 0x80) {   // the cut is inside a character
    while (n > 0 && ((uint8_t)name[n] & 0xC0) == 0x80) n--;   // back to its lead byte
  }
  memcpy(k.name, name, n);
}

bool remember(const uint8_t *mac, const char *name, uint8_t mode) {
  if (s_knownN >= MAX_KNOWN || findKnown(mac) >= 0) return false;
  Known &k = s_known[s_knownN++];
  memset(&k, 0, sizeof(k));
  memcpy(k.mac, mac, 6);
  if (!name[0]) { const char *h = hostName(mac); if (h) name = h; }   // no name given: use the host name
  setName(k, name);
  k.mode = mode > DevBlob::MODE_MAX ? 0 : mode;
  save();
  refresh();
  return true;
}

bool rename(const uint8_t *mac, const char *name) {
  const int i = findKnown(mac);
  if (i < 0) return false;
  setName(s_known[i], name);
  save();
  return true;
}

bool forget(const uint8_t *mac) {
  const int i = findKnown(mac);
  if (i < 0) return false;
  memmove(&s_known[i], &s_known[i + 1], (s_knownN - i - 1) * sizeof(Known));
  s_knownN--;
  save();
  refresh();
  return true;
}

bool setMode(const uint8_t *mac, uint8_t mode) {
  const int i = findKnown(mac);
  if (i < 0 || mode > DevBlob::MODE_MAX) return false;
  s_known[i].mode = mode;
  save();
  refresh();
  return true;
}

bool parseMac(const char *s, uint8_t *mac) {
  return ParseMin::mac(s, mac);
}

uint8_t clientCount() { return s_cliN; }
const Client &client(uint8_t i) { return s_cli[i]; }

bool kick(const uint8_t *mac) {
  wifi_sta_list_t sl;
  if (esp_wifi_ap_get_sta_list(&sl) != ESP_OK) return false;
  for (int i = 0; i < sl.num; i++) {
    if (memcmp(sl.sta[i].mac, mac, 6)) continue;
    uint16_t aid = 0;
    if (esp_wifi_ap_get_sta_aid(mac, &aid) != ESP_OK || !aid) return false;
    return esp_wifi_deauth_sta(aid) == ESP_OK;
  }
  return false;
}

// Only addresses in the AP subnet map to a device
static int slotForIp(uint32_t ip) {
  if (!Config::apHost(ip)) return -1;
  for (uint8_t i = 0; i < s_cliN; i++) {
    if (s_cli[i].ip != ip) continue;
    return findKnown(s_cli[i].mac);
  }
  return -1;
}

const char *nameForIp(uint32_t ip) {
  const int k = slotForIp(ip);
  if (k >= 0 && s_known[k].name[0]) return s_known[k].name;
  if (!Config::apHost(ip)) return nullptr;
  for (uint8_t i = 0; i < s_cliN; i++)       // no user name: use the host name
    if (s_cli[i].ip == ip) return hostName(s_cli[i].mac);
  return nullptr;
}

bool isNewIp(uint32_t ip) {
  if (!ip) return false;
  for (uint8_t i = 0; i < s_cliN; i++)
    if (s_cli[i].ip == ip) return findKnown(s_cli[i].mac) < 0;
  return false;
}

uint8_t modeForMac(const uint8_t *mac, uint32_t *ip) {
  *ip = 0;
  const uint32_t q = s_macSeq.load(std::memory_order_acquire);
  uint8_t mode = NO_INTERNET;
  uint32_t lease = 0;
  if (!(q & 1)) {                               // odd: loopTask is writing the table
    const uint8_t cur = s_macCur.load(std::memory_order_acquire);
    const uint8_t n = s_macN[cur];
    for (uint8_t i = 0; i < n; i++)
      if (!memcmp(s_macTab[cur][i].mac, mac, 6)) { mode = s_macTab[cur][i].mode; lease = s_macTab[cur][i].ip; break; }
    std::atomic_thread_fence(std::memory_order_acquire);   // table reads end before the second seq read
    if (s_macSeq.load(std::memory_order_acquire) != q) { mode = NO_INTERNET; lease = 0; }   // torn read
  }
  *ip = lease;
  return mode;     // not in the table: no record means no internet
}

uint8_t modeForIp(uint32_t ip) {
  if (!Config::apHost(ip)) return 0;
  return s_ipMode[ip >> 24].load(std::memory_order_relaxed);
}

}  // namespace Devices

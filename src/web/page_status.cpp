// Status page (/): uplink, internet, access point + clients, system info
#include "web.h"
#include <WiFi.h>
#include <LittleFS.h>
#include <esp_heap_caps.h>
#include "app_config.h"
#include "app_network.h"
#include "anti_bypass.h"
#include "log.h"
#include "metrics.h"
#include "version_gen.h"

namespace Web {

static String kb(uint32_t used, uint32_t total) {
  return join(used / 1024, T(ST_OF), total / 1024, T(ST_KB));
}

// LittleFS computes its usage by walking every block — cache it for a minute
static String fsUsage() {
  static uint32_t at = 0;
  static size_t used = 0, total = 0;
  if (!total || millis() - at > 60000) {
    at = millis();
    used = LittleFS.usedBytes();
    total = LittleFS.totalBytes();
  }
  return kb(used, total);
}

static String onOff(bool on, const char *offCls = "") {
  return on ? tag(T(ON_LOWER), "ok") : tag(T(OFF_LOWER), offCls);
}

// ---- Live values: shared by the page (first render) and /api/status (updates every 5 s) ----
// Internet tile: the check time as the value ("7 ms"), the state as the label
static const char *inetCls(bool inet) { return inet ? "ok" : "bad"; }
static String inetVal(bool inet, int ms) { return inet ? join(ms, T(ST_MS)) : String("—"); }
static const char *inetLabel(bool inet) { return inet ? T(ST_INET_OK) : T(HDR_NO_INTERNET); }
static String rssiVal(bool sta, int rssi) { return sta ? join(rssi, " dBm") : String("—"); }
static const char *rssiCls(bool sta, int rssi) { return sta ? rssiClass(rssi) : "mut"; }
static String rssiLabel(bool sta, int rssi) {
  return sta ? join(T(ST_ROUTER_SIGNAL), " · ", rssiText(rssi)) : String(T(ST_ROUTER_SIGNAL));
}
static String freeRam() { return kb(ESP.getFreeHeap(), ESP.getHeapSize()); }
static String chipTemp() { return join(Metrics::chipTemp(), " °C"); }
static String clients() { return join(WiFi.softAPgetStationNum(), "/", Config::AP_MAX_CLIENTS); }

// Uplink state text for a router that is not connected. cls gets the tag colour.
static String uplinkState(const char *&cls) {
  char b[96];
  uint8_t r = Net::failReason();
  cls = "bad";
  if (r) {
    const char *ss = Net::failSsid();
    if (Net::failIsPass(r)) snprintf(b, sizeof(b), T(ST_UP_BADPASS), ss);
    else if (r == 201) snprintf(b, sizeof(b), T(ST_UP_NOTFOUND), ss);
    else snprintf(b, sizeof(b), T(ST_UP_OTHER), ss, Net::reasonText(r), (unsigned)r);
  } else if (Net::joining()) {
    cls = "warn";
    snprintf(b, sizeof(b), T(ST_UP_JOINING), Net::joinSsid());
  } else {
    cls = "warn";
    snprintf(b, sizeof(b), "%s", T(ST_UP_NONE));
  }
  return b;
}

static void handleRoot() {
  const Config::Settings &cfg = Config::settings;
  bool sta = Net::staConnected();
  Net::Check n = Net::lastCheck();
  bool inet = sta && n.ok;
  int rssi = sta ? WiFi.RSSI() : 0;

  beginPage(T(MENU_STATUS), "/");                // values refresh live via app.js + /api/status
  String p;
  p.reserve(1200);                               // one buffer, reused for every card

  // ---- Tiles: the essentials at a glance ----
  p += "<div class=tiles>";
  p += tile(inetVal(inet, n.ms), inetLabel(inet), inetCls(inet), "in", "inl");
  p += tile(rssiVal(sta, rssi), rssiLabel(sta, rssi), rssiCls(sta, rssi), "rs", "rsl");
  p += tile(clients(), T(ST_AP_CLIENTS), "", "cl");
  p += tile(String(dns.statBlocked), blockedLabel(), "", "bl", "bll");
  p += tile(fmtDur(Net::uptimeSec()), T(ST_UPTIME), "", "up");
  p += "</div>";
  // ---- History charts (last hour) ----
  p += histStart("sys", T(HI_LOAD));
  p += chart("cpu", T(HI_CPU), " %", "0,100", "80", T(HI_HIGH));
  p += chart("ram", T(HI_RAM), " %", "0,100", "85", T(HI_HIGH));
  p += chart("cl", T(ST_AP_CLIENTS), "", "0,8");
  p += chart("rs", T(ST_ROUTER_SIGNAL), " dBm", "-90,-30", "-67,-75", T(HI_WEAK));
  p += "</div></section><div class=cols>";
  flushPage(p);

  // ---- Uplink (router) ----
  cat(p, card(T(ST_ROUTER_CARD)), "<table>");
  if (!cfg.netCount) {
    p += row(T(ST_STATUS), tag(T(ST_NOT_CONFIGURED)));
    cat(p, "</table><p class=hint>", T(ST_ROUTER_HINT), "</p>");
  } else {
    int8_t an = Net::activeNet();
    const Config::KnownNet *act = an >= 0 && an < cfg.netCount ? &cfg.nets[an] : nullptr;
    p += row(T(ST_NETWORK), esc(sta ? WiFi.SSID() : act ? act->ssid : cfg.nets[0].ssid));
    if (!sta) {
      const char *uc;
      String ut = uplinkState(uc);
      p += row(T(ST_STATUS), join("<span class='tag ", uc, "' data-k=us>", esc(ut), "</span> <span class=mut>", T(ST_RETRY_HINT), "</span>"));
    } else {
      p += row(T(ST_STATUS), join(tag(T(ST_CONNECTED), "ok"), " <span class=mut>", fmtDur(Net::uptimeSec() - Net::staSince()), "</span>"));
      p += row(T(ST_SIGNAL), join("<span class=", rssiClass(rssi), ">", rssi, " dBm</span> (", rssiText(rssi), ")"));
      p += row(T(ST_INTERNET_ROW), inet ? join(tag(T(ST_YES), "ok"), " ", n.ms, T(ST_MS_TO), Net::PROBE.toString())
                                        : tag(T(ST_NO), "bad"));
      if (n.at) p += row(T(ST_CHECKED), join(fmtDur((millis() - n.at) / 1000), T(ST_AGO)));
      p += row(T(ST_CHANNEL), String(WiFi.channel()));
      p += row(T(ST_MY_IP), join("<b>", WiFi.localIP().toString(), "</b> ",
                                 act && act->st.on ? tag(T(ST_STATIC), "ok") : tag(T(ST_FROM_DHCP))));
      p += row(T(ST_GW_DNS), join(WiFi.gatewayIP().toString(), " / ", WiFi.dnsIP().toString()));
      p += row("BSSID", WiFi.BSSIDstr());
    }
    p += row(T(ST_DROPS), String(Net::staDrops()));
    p += row(T(ST_KNOWN_NETS), String(cfg.netCount));
    p += "</table>";
    if (sta) cat(p, "<p class=hint>", WiFi.localIP().toString(), T(ST_USE_AS_DNS), "</p>");
  }
  cat(p, "<div class=actions>", postBtn("/netcheck", T(ST_CHECK_NOW), "g"),
      "<a class='btn gh' href='/config'>", T(ST_CHANGE_NET), "</a></div></section>");
  flushPage(p);

  // ---- Access point and clients ----
  cat(p, card(T(ST_AP_CARD)), "<table>");
  p += row(T(ST_NETWORK), join("<b>", esc(WiFi.softAPSSID()), "</b>"));
  p += row(T(ST_PANEL_ADDR), join("http://", WiFi.softAPIP().toString()));
  p += row(T(ST_CHANNEL), sta ? join(WiFi.channel(), " <span class=mut>", T(ST_SAME_AS_ROUTER), "</span>") : String(WiFi.channel()));
  p += row("NAT", onOff(Net::natOn()));
  // Read-only summary; the switches are on the linked pages
  p += row(join("<a href=/dns>", T(MENU_FILTER), "</a>"), dns.enabled() && dns.pauseLeftS() ? tag(T(DNS_PAUSED_TAG), "warn") : onOff(dns.enabled(), "bad"));
  p += row(join("<a href=/bypass>", T(MENU_GUARD), "</a>"), onOff(AntiBypass::enabled(), "bad"));
  p += "</table>";
  flushPage(p);

  char cn[40];
  snprintf(cn, sizeof(cn), T(ST_CONN_FMT), (unsigned)WiFi.softAPgetStationNum(), (unsigned)Config::AP_MAX_CLIENTS);
  cat(p, "<p class=hint>", cn, "<a href=/devices>", T(ST_DEV_LINK), "</a>. ", T(DV_HINT_NEW), "</p>");
  p += "</section>";
  flushPage(p);

  // ---- System ----
  cat(p, card(T(ST_SYSTEM)), "<table>");
  p += row(T(ST_FREE_RAM), liveSpan("ram", freeRam()));
  // TLS needs one large block: a small largest block with enough free RAM means fragmentation
  p += row(T(ST_LARGEST_BLOCK), join(heap_caps_get_largest_free_block(MALLOC_CAP_INTERNAL) / 1024, T(ST_KB)));
  p += row(T(ST_MIN_FREE_RAM), join(ESP.getMinFreeHeap() / 1024, T(ST_KB)));
  p += row(T(ST_FREE_PSRAM), kb(ESP.getFreePsram(), ESP.getPsramSize()));
  p += row(T(ST_CHIP_TEMP), liveSpan("tc", chipTemp()));
  p += row(T(ST_FLASH), fsUsage());
  p += row(T(ST_AP_MAC), WiFi.softAPmacAddress());
  p += row(T(ST_FIRMWARE), FW_VERSION " (" __DATE__ ")");
  // A crash restart is red and links to the log: the log starts with the last lines before it
  p += row(T(ST_LAST_RESTART), Log::resetBad() ? join(tag(Log::resetText(), "bad"), " <a href=/log>", T(ST_SEE_LOG), "</a>")
                                               : String(Log::resetText()));
  p += "</table></section>";                     // Restart is in Settings > System
  p += "</div>";
  endPage(p);
}

// GET /api/status: the values that change, for app.js (~300 bytes). Keys match the data-k
// attributes of the pages; [text, cls] also sets the colour class. Values are display-ready
// (localised); none of them can contain a quote or a backslash, so no JSON escaping is needed.
static void handleApiStatus() {
  bool sta = Net::staConnected();
  Net::Check n = Net::lastCheck();
  bool inet = sta && n.ok;
  int rssi = sta ? WiFi.RSSI() : 0;
  const char *hc, *ht = hdrState(hc);
  String us;
  const char *uc = "ok";
  if (!sta && Config::settings.netCount) {             // not connected: same text as the page
    us = uplinkState(uc);
    us.replace("\"", "'");                       // JSON is not escaped here
  }
  char j[800];
  snprintf(j, sizeof(j),
           "{\"hd\":[\"\",\"%s\"],\"ht\":\"%s\",\"cl\":\"%s\",\"in\":[\"%s\",\"%s\"],\"inl\":\"%s\",\"rs\":[\"%s\",\"%s\"],"
           "\"rsl\":\"%s\",\"up\":\"%s\",\"dt\":%u,\"bl\":%u,\"bll\":\"%s\",\"df\":%u,\"dx\":%u,\"limited\":%u,\"spoof\":%u,\"fallback\":%u,\"pdown\":%u,\"cache\":%u,\"chit\":%u,\"cmiss\":%u,\"stale\":%u,\"dstk\":%u,\"ram\":\"%s\",\"tc\":\"%s\",\"us\":[\"%s\",\"%s\"]}",
           hc, ht, clients().c_str(), inetVal(inet, n.ms).c_str(), inetCls(inet),
           inetLabel(inet), rssiVal(sta, rssi).c_str(), rssiCls(sta, rssi), rssiLabel(sta, rssi).c_str(),
           fmtDur(Net::uptimeSec()).c_str(), (unsigned)dns.statTotal, (unsigned)dns.statBlocked, blockedLabel().c_str(),
           (unsigned)dns.statForwarded, (unsigned)dns.statFailed, (unsigned)dns.statLimited,
           (unsigned)dns.statSpoof, (unsigned)dns.statFallback, (unsigned)dns.primaryDown(),
           (unsigned)dns.cacheEntries(), (unsigned)dns.statCacheHit, (unsigned)dns.statCacheMiss,
           (unsigned)dns.statStale, (unsigned)dns.stackFree(), freeRam().c_str(), chipTemp().c_str(), us.c_str(), uc);
  server.sendHeader("Cache-Control", "no-store");
  server.send(200, "application/json", j);
}

// GET /api/hist?set=sys|dns: chart history for app.js, streamed in chunks
static void handleApiHist() {
  server.sendHeader("Cache-Control", "no-store");
  beginStream("application/json");
  Metrics::writeHist(server.arg("set") == "dns", [](const char *b, size_t n) {
    server.sendContent(b, n);
    feedWdt();
  });
  endStream();
}

static void handleNetCheck() {
  Net::requestCheck();                           // the check task runs within ~1 s
  redirectMsg("/", T(ST_CHECK_STARTED));
}

static void handleReboot() { sendRestartPage(T(RESTART_TITLE)); }

void registerStatusPage() {
  route("/",         HTTP_ANY,  handleRoot);
  route("/netcheck", HTTP_POST, handleNetCheck);
  route("/reboot",   HTTP_POST, handleReboot);
  route("/api/status", HTTP_GET, handleApiStatus);
  route("/api/hist",   HTTP_GET, handleApiHist);
}

}  // namespace Web

#include "web.h"
#include "log.h"
#include <WiFi.h>
#include "app_config.h"
#include "app_network.h"
#include "app_board.h"
#include "assets_gz.h"
#include "version_gen.h"

namespace Web {

// ================================================================ styles and script
// Readable sources: src/web/style.css and app.js. scripts/embed_assets.py gzips them into
// assets_gz.h at build time; they are served compressed (every browser accepts gzip) and cached.
static void sendGz(const char *type, const uint8_t *data, size_t len) {
  server.sendHeader("Cache-Control", "max-age=86400");
  server.sendHeader("Content-Encoding", "gzip");
  server.send_P(200, type, (const char *)data, len);
}

static void handleCss() { sendGz("text/css", STYLE_CSS_GZ, sizeof(STYLE_CSS_GZ)); }
static void handleJs()  { sendGz("application/javascript", APP_JS_GZ, sizeof(APP_JS_GZ)); }

// ================================================================ access control
// CSRF protection: any site a client visits could submit a form to our panel, and the browser
// would attach the Basic Auth password automatically. So POSTs are only accepted from our own
// pages: the Origin / Referer header (set by the browser) must name the same host.
static bool sameOrigin() {
  if (server.method() != HTTP_POST) return true;
  String src = server.header("Origin");
  if (!src.length()) src = server.header("Referer");
  if (!src.length()) return true;                // old clients / curl send neither — allow
  int s = src.indexOf("://");
  if (s < 0) return false;
  s += 3;
  int e = src.indexOf('/', s);
  String host = e < 0 ? src.substring(s) : src.substring(s, e);
  return host.equalsIgnoreCase(server.hostHeader());
}

// Panel login (HTTP Basic Auth). The check runs only when the login switch is on.
static bool credsOk() {
  const Config::Settings &s = Config::settings;
  return !s.webAuth || server.authenticate(s.webUser.c_str(), s.webPass.c_str());
}

bool accessOk() { return sameOrigin() && credsOk(); }

// Refused requests can come in floods: at most one log line each 10 s. When the window ends,
// the next request logs how many refusals the window skipped.
static uint32_t s_refT;
static unsigned s_refMore;

static void refused(const char *what) {
  if (s_refT && millis() - s_refT < 10000) { s_refMore++; return; }
  s_refT = millis() | 1;
  LOGW("web", "%s %s from %s", what, server.uri().c_str(), server.client().remoteIP().toString().c_str());
}

// false: the refusal is already sent
static bool allowed() {
  if (s_refMore && millis() - s_refT >= 10000) {
    LOGW("web", "%u more refused requests", s_refMore);
    s_refMore = 0;
  }
  if (!sameOrigin()) {
    refused("refused cross-site");
    server.send(403, "text/plain", "Forbidden: cross-site request");
  } else if (!credsOk()) {
    // The browser asks first without a password: log only a wrong password
    if (server.hasHeader("Authorization")) refused("wrong password for");
    server.requestAuthentication(BASIC_AUTH, "P5 Portal");
  } else {
    return true;
  }
  return false;
}

void route(const char *uri, HTTPMethod method, void (*handler)()) {
  server.on(uri, method, [handler]() { if (allowed()) handler(); });
}

// The chunks arrive before the normal handler runs. Access is checked BEFORE the first chunk
// is used, so a foreign file can never get flashed or imported. One request runs at a time.
void routeUpload(const char *uri, Upload &h) {
  server.on(uri, HTTP_POST, [&h]() { if (allowed()) h.done(); }, [&h]() {
    static bool on = false;                      // the current file was accepted
    HTTPUpload &u = server.upload();
    if (u.status == UPLOAD_FILE_START) {
      on = accessOk() && h.begin();
    } else if (!on) {
      return;                                    // refused: ignore the rest of the file
    } else if (u.status == UPLOAD_FILE_WRITE) {
      h.data(u.buf, u.currentSize);
      dns.loop();                                // keep DNS and the LED running during the upload
      Board::loop();
    } else if (u.status == UPLOAD_FILE_END || u.status == UPLOAD_FILE_ABORTED) {
      on = false;
      h.end(u.status == UPLOAD_FILE_ABORTED);
    }
  });
}

// ================================================================ page frame
// Header state: dot/chip colour class + text (also sent by /api/status, so it stays live)
const char *hdrState(const char *&cls) {
  if (!Config::settings.netCount) { cls = "mut";  return T(HDR_NO_ROUTER_CFG); }
  if (!Net::staConnected())       { cls = "bad";  return T(HDR_NO_ROUTER); }
  if (!Net::internetOk())         { cls = "warn"; return T(HDR_NO_INTERNET); }
  cls = "ok";
  return T(HDR_ONLINE);
}

// Pages are streamed: beginPage() sends the HTTP header and the page frame, then each card is
// built in a small String and sent with flushPage(), endPage() closes. No whole-page String.
void beginStream(const char *type, int code) {
  server.setContentLength(CONTENT_LENGTH_UNKNOWN);
  server.send(code, type, "");
}

void endStream() { server.sendContent(""); }    // an empty chunk ends the chunked response

void beginPage(const char *title, const char *active, int code, const char *extraHead) {
  beginStream("text/html; charset=utf-8", code);
  String h;
  h.reserve(1200);
  h += "<!DOCTYPE html><html lang=en><head><meta charset=utf-8><meta name=viewport content='width=device-width,initial-scale=1'>";
  h += extraHead;
  h += "<title>";
  h += title;
  // ?v=version + build time: after a firmware update the browser fetches fresh styles, not cached ones
#define P5_ASSET_V FW_VERSION "-" __DATE__ __TIME__
  h += " · P5 Portal</title><link rel=stylesheet href='/style.css?v=" P5_ASSET_V "'>"
       "<script defer src='/app.js?v=" P5_ASSET_V "'></script></head><body><header><div class=top>";

  const char *cls, *txt = hdrState(cls);
  h += "<span class=brand><span class='dot ";
  h += cls;
  h += "' data-k=hd></span>P5 Portal</span><span class=chip data-k=ht>";
  h += txt;
  h += "</span><span class=chip>";
  h += T(HDR_CLIENTS);
  h += "<span data-k=cl>" + String(WiFi.softAPgetStationNum()) + "</span></span>";
  h += "</div><nav>";

  static const struct { const char *path; I18n::Str label; } MENU[] = {
    {"/", I18n::MENU_STATUS}, {"/dns", I18n::MENU_FILTER}, {"/bypass", I18n::MENU_GUARD}, {"/config", I18n::MENU_SETTINGS},
    {"/log", I18n::MENU_LOG},
  };
  for (auto &m : MENU) {
    h += "<a href='";
    h += m.path;
    h += strcmp(m.path, active) == 0 ? "' class=on>" : "'>";
    h += I18n::t(m.label);
    h += "</a>";
  }
  h += "</nav></header><main>";
  // Open panel: the warning is on Status and Settings only
  if (!Config::settings.webAuth && (!active[1] || !strcmp(active, "/config"))) h += String("<div class=alert>") + T(WEB_OPEN_WARN) + "</div>";   // open panel
  if (server.hasArg("msg")) h += "<div class=note>" + esc(server.arg("msg")) + "</div>";   // result of the last action
  server.sendContent(h);
}

// An empty chunk would end the chunked response, so it is never sent here
void flushPage(String &p, size_t over) {
  if (p.length() <= over) return;
  server.sendContent(p);
  p = "";                                        // keeps the buffer for the next card
  dns.loop();                                    // keep answering DNS while the page is generated
}

void endPage(String &p) {
  p += "</main></body></html>";
  flushPage(p);
  endStream();
}

void sendPage(const char *title, const char *active, const String &body, int code, const char *extraHead) {
  beginPage(title, active, code, extraHead);
  if (body.length()) server.sendContent(body);
  String e;
  endPage(e);
}

String fetchErrText(const NetFetch::Status &st) {
  using namespace NetFetch;
  switch (st.err) {
    case E_BUSY:     return T(FW_E_BUSY);
    case E_HEAP:     return T(FW_E_HEAP) + String(st.code) + T(ST_KB);
    case E_TASK:     return T(FW_E_TASK);
    case E_CONNECT:  return T(FW_E_CONNECT) + String("(") + st.detail + ")";
    case E_HTTP:     return T(FW_E_HTTP) + String(st.code);
    case E_SIZE:     return T(FW_E_SIZE);
    case E_TOO_BIG:  return T(FW_E_TOO_BIG) + String(st.code) + T(ST_KB) + T(FW_E_TOO_BIG_USB);
    case E_TIMEOUT:  return T(FW_E_TIMEOUT);
    case E_FLASH:    return T(FW_E_FLASH) + String(st.detail);
    case E_SPACE:    return T(FW_E_SPACE) + String(st.code) + T(FW_E_SPACE_FREE) + st.detail + T(FW_E_SPACE_OFF);
    case E_BAD_FILE: return T(FW_E_BAD_FILE);
    case E_FS:       return T(FW_E_FS);
    case E_MEM:      return T(FW_E_MEM);
    default:         return "";
  }
}

void sendError(const String &msg, const char *back) {
  sendPage(T(ERROR_TITLE), "", card(T(ERROR_TITLE)) + "<p class=bad>" + esc(msg) +
           "</p><div class=actions><a class='btn g' href='" + back + "'>" + T(BACK) + "</a></div></section>", 400);
}

// #rs makes app.js poll the board and reopen "/" as soon as it answers; meta refresh is the fallback
void sendRestartPage(const char *heading, const String &apSsid) {
  String b = card(heading);
  if (apSsid.length()) b += String("<div class=alert>") + T(RESTART_CONNECT) + "<b>" + esc(apSsid) + "</b></div>";
  b += String("<p id=rs>") + T(RESTART_TEXT) + "</p></section>";
  sendPage(T(RESTART_TITLE), "", b, 200, "<meta http-equiv=refresh content='12;url=/'>");
  delay(800);
  ESP.restart();
}

void redirect(const String &url) {
  server.sendHeader("Location", url, true);
  server.send(303, "text/plain", "");
}

void redirectMsg(const char *url, const String &msg) {
  redirect(String(url) + (strchr(url, '?') ? "&" : "?") + "msg=" + urlEncode(msg));
}

void redirectBack(const char *def, const String &msg) {
  String b = server.arg("back");
  redirectMsg(b == "/" || b == "/dns" || b == "/bypass" || b == "/config" ? b.c_str() : def, msg);
}

// ================================================================ HTML pieces
String esc(const char *s) {
  String o;
  o.reserve(strlen(s) + 8);
  for (; *s; s++) {
    char c = *s;
    if      (c == '<')  o += "&lt;";
    else if (c == '>')  o += "&gt;";
    else if (c == '&')  o += "&amp;";
    else if (c == '"')  o += "&quot;";
    else if (c == '\'') o += "&#39;";
    else o += c;
  }
  return o;
}

// The framework only has urlDecode, so encoding is done here (Cyrillic, spaces -> %XX)
String urlEncode(const String &s) {
  static const char HEX_[] = "0123456789ABCDEF";
  String o;
  for (unsigned i = 0; i < s.length(); i++) {
    uint8_t c = s[i];
    if (isalnum(c) || c == '-' || c == '_' || c == '.' || c == '~') o += (char)c;
    else { o += '%'; o += HEX_[c >> 4]; o += HEX_[c & 15]; }
  }
  return o;
}

// A one-button POST form with an optional hidden field (its value is escaped here)
String postBtn(const char *action, const char *label, const char *cls, const char *name,
               const String &val, const char *confirmText) {
  String f = String("<form class=i method=POST action='") + action + "'";
  if (confirmText) f += String(" data-confirm='") + esc(confirmText) + "'";   // handled by app.js
  f += ">";
  if (name) f += String("<input type=hidden name=") + name + " value='" + esc(val) + "'>";
  f += String("<button class='") + cls + "'>" + label + "</button></form>";
  return f;
}

// An empty title gives no header: a card that starts with a switch uses the switch row as its title
String card(const char *title, const char *attrs) {
  return String("<section class=card") + attrs + ">" + (*title ? String("<h3>") + title + "</h3>" : String());
}

String tag(const char *text, const char *cls) { return String("<span class='tag ") + cls + "'>" + text + "</span>"; }

static String dataK(const char *key) { return key ? String(" data-k=") + key : String(); }

String tile(const String &value, const String &label, const char *cls, const char *vk, const char *lk) {
  return String("<div class=tile><b class='") + cls + "'" + dataK(vk) + ">" + value + "</b><span" + dataK(lk) + ">" +
         label + "</span></div>";
}

String histStart(const char *set, const char *title) {
  return card(title, (String(" data-hist=") + set + " data-n='" + T(HI_NOW) + "' data-m='" + T(HI_MIN) +
                      "' data-e='" + T(HI_SEC) + "' data-o='" + T(HI_OK) + "' data-c='" + T(HI_WAIT) +
                      "' data-v='" + T(HI_ARIA) + "'").c_str()) +
         "<div class=chs>";
}

String chart(const char *keys, const char *title, const char *unit, const char *scale, const char *bands,
             const char *words, bool bars, const char *legend) {
  return String("<div class=ch data-s=") + keys + (bars ? " data-g=1" : "") + " data-t='" + title + "' data-u='" +
         unit + "' data-y=" + scale + " data-b='" + bands + "' data-w='" + words + "' data-l='" + legend + "'></div>";
}

String liveSpan(const char *key, const String &v) { return "<span" + dataK(key) + ">" + v + "</span>"; }

String row(const String &k, const String &v) { return "<tr><td class=k>" + k + "</td><td>" + v + "</td></tr>"; }

// On/off setting: the only way to show one. Title (+ hint: what "on" does) on the left, switch on the right.
// The switch alone shows the state: do not add a state text or tag next to it. The whole row is the label.
// The checkbox has no name: the action just flips the setting.
// app.js submits the form on change; without JS a small button is shown instead.
String toggleRow(const char *title, bool on, const char *action, const char *hint) {
  return String("<form method=POST action='") + action + "'><label class=sw><span><b>" + title + "</b>" +
         (hint ? String("<small class=hint>") + hint + "</small>" : String()) + "</span><input type=checkbox role=switch" +
         (on ? " checked" : "") + "></label><noscript><button class='g s'>" + (on ? T(TURN_OFF) : T(TURN_ON)) +
         "</button></noscript></form>";
}

String saveAlert(const RuleList &l) {
  if (l.truncated()) return String("<div class=alert>") + T(LIST_TRUNCATED) + "</div>";
  return l.lastSaveOk() ? String() : String("<div class=alert>") + T(SAVE_FAILED) + "</div>";
}

String blockedLabel() {
  char buf[96];
  snprintf(buf, sizeof(buf), T(ST_BLOCKED_FMT), (unsigned)pct(dns.statBlocked, dns.statTotal));
  return buf;
}

// Rule list table (declared in web.h)
void ruleTable(String &p, const RuleList &l, const char *page, const char *delAction) {
  const size_t PER = 20;
  String q = server.arg("q");
  q.toLowerCase();
  p += "<form method=GET action='" + String(page) + "#list' class=row>"
       "<input name=q value='" + esc(q) + "' placeholder='" + T(LIST_SEARCH) + "'><button class=g>" +
       T(LIST_FIND) + "</button></form>";

  size_t matched, pg = server.arg("p").toInt();
  auto rules = l.page(q, pg, PER, matched);      // pg moves to the last page if the list shrank
  size_t pages = matched ? (matched + PER - 1) / PER : 1;

  p += "<div class=tw><table>";
  for (const std::string *r : rules) {
    const String e = esc(r->c_str());
    // Icon-only ghost button (✕): the word goes into title / aria-label
    p += "<tr><td>";
    p += e;
    p += "</td><td class=a><form class=i method=POST action='";
    p += delAction;
    p += "'><input type=hidden name=domain value='";
    p += e;
    p += "'><button class='gh s' title='";
    p += T(DELETE);
    p += "' aria-label='";
    p += T(DELETE);
    p += "'>&#10005;</button></form></td></tr>";
    flushPage(p, 1000);
  }
  if (rules.empty()) p += String("<tr><td class=mut>") + (q.length() ? T(LIST_NOTHING_FOUND) : T(LIST_EMPTY)) + "</td></tr>";
  p += "</table></div>";
  // Pager below the list: Previous and Next are always there (disabled at the ends)
  if (pages > 1) {
    String base = String(page) + "?q=" + urlEncode(q) + "&p=";
    auto btn = [&](bool on, size_t to, const char *text) {
      p += on ? "<a class='btn g s' href='" + base + String(to) + "#list'>" + text + "</a>"
              : String("<button class='g s' disabled>") + text + "</button>";
    };
    p += "<div class=row>";
    btn(pg > 0, pg - 1, T(LIST_PREV));
    char info[48];
    snprintf(info, sizeof(info), T(LIST_PAGE_FMT), (unsigned)(pg + 1), (unsigned)pages);
    p += String("<span class=hint>") + info + "</span>";
    btn(pg + 1 < pages, pg + 1, T(LIST_NEXT));
    p += "</div>";
  }
}

// ================================================================ shared actions
// ". <why>" when the last change was not saved to flash, else ""
static String notSaved(const RuleList &l) {
  if (l.truncated()) return String(". ") + T(LIST_TRUNCATED);
  return l.lastSaveOk() ? String() : String(". ") + T(SAVE_FAILED);
}

void ruleAdd(RuleList &l, const char *page) {
  int n = l.add(server.arg("domains"));
  String m = n ? T(RULES_ADDED) + String(n) : String(T(RULES_NONE_ADDED));
  if (l.limitHit()) m = T(RULES_ADDED) + String(n) + T(RULES_LIMIT);
  if (n) m += notSaved(l);
  redirectBack(page, m);
}

void ruleDel(RuleList &l, const char *page) {
  String r = server.arg("domain");
  redirectBack(page, l.remove(r) ? T(RULE_REMOVED) + r + notSaved(l) : String(T(RULE_NOT_FOUND)));
}

void ruleExport(const RuleList &l, const char *name, const char *file) {
  server.sendHeader("Content-Disposition", String("attachment; filename=") + file);
  server.sendHeader("Cache-Control", "no-store");
  beginStream("text/plain; charset=utf-8");
  String p;
  p.reserve(1100);
  p += "# P5 Portal ";
  p += name;
  p += " export " FW_VERSION "\n";                // never empty: an empty chunk would end the response
  l.forEach([&p](const std::string &r) {
    p.concat(r.data(), r.size());
    p += '\n';
    flushPage(p, 1000);                          // send in ~1 KB chunks, answer DNS meanwhile
  });
  flushPage(p);
  endStream();
}

// Rule file import: the list parses the file chunk by chunk
struct RuleImport : Upload {
  RuleList &l;
  const char *page;
  bool ran = false, aborted = false;             // a file was parsed / it broke off
  RuleImport(RuleList &list, const char *pg) : l(list), page(pg) {}
  bool begin() override {
    ran = aborted = false;
    l.importBegin(server.arg("replace") == "1"); // form fields before the file are already parsed
    return true;
  }
  void data(const uint8_t *buf, size_t len) override { l.importData(buf, len); }
  void end(bool ab) override {
    aborted = ab;
    if (ab) l.importAbort();                     // a partial file must not replace the saved list
    else l.importEnd();
    ran = true;
  }
  void done() override {                         // access is already checked
    const bool wasRun = ran, wasAborted = aborted;
    ran = aborted = false;
    if (!wasRun) return redirectMsg(page, T(RULES_NONE_ADDED));
    if (wasAborted) return redirectMsg(page, T(IMP_ABORTED));
    String m = T(IMP_ADDED) + String(l.importAdded()) + T(IMP_SKIPPED) + String(l.importSkipped());
    if (l.limitHit()) m += T(RULES_LIMIT);
    if (l.importAdded()) m += notSaved(l);
    redirectMsg(page, m);
  }
};

void routeRuleImport(const char *uri, RuleList &l, const char *page) {
  routeUpload(uri, *new RuleImport(l, page));    // made once at start, never freed
}

String ruleIo(const char *page, const String &extra) {
  return String("<details><summary>") + T(LIST_IO) + "</summary><form method=POST action='" + page +
         "/import' enctype='multipart/form-data'><label class=cb><input type=checkbox name=replace value=1>" +
         T(IMP_REPLACE) + "</label><div class=row><input type=file name=f accept='.txt,text/plain' required><button>" +
         T(IMP_BTN) + "</button></div><p class=hint>" + T(IMP_HINT) + "</p></form><div class=actions><a class='btn g' href='" +
         page + "/export'>" + T(LIST_EXPORT) + "</a></div>" + extra + "</details>";
}

void finishToggle(const char *page, bool on, const char *onMsg, const char *offMsg) {
  Config::save();
  redirectMsg(page, on ? onMsg : offMsg);
}

// ================================================================ formatting
String fmtDur(uint32_t s) {
  uint32_t d = s / 86400, h = s / 3600 % 24, m = s / 60 % 60;
  if (d) return String(d) + T(DUR_D) + " " + String(h) + T(DUR_H) + " " + String(m) + T(DUR_M);
  if (h) return String(h) + T(DUR_H) + " " + String(m) + T(DUR_M);
  if (m) return String(m) + T(DUR_M) + " " + String(s % 60) + T(DUR_S);
  return String(s) + T(DUR_S);
}

uint32_t pct(uint32_t part, uint32_t total) { return total ? (uint64_t)part * 100 / total : 0; }

// Wi-Fi signal quality (dBm: closer to 0 is better)
const char *rssiText(int rssi) {
  if (rssi >= -55) return T(RSSI_EXCELLENT);
  if (rssi >= -67) return T(RSSI_GOOD);
  if (rssi >= -75) return T(RSSI_WEAK);
  return T(RSSI_POOR);
}

const char *rssiClass(int rssi) { return rssi >= -67 ? "ok" : rssi >= -75 ? "warn" : "bad"; }

String macStr(const uint8_t *m) {
  char b[18];
  snprintf(b, sizeof(b), "%02X:%02X:%02X:%02X:%02X:%02X", m[0], m[1], m[2], m[3], m[4], m[5]);
  return b;
}

// ================================================================ start
void begin() {
  // WebServer only keeps the headers it was asked for; these two are needed for CSRF checks
  const char *hdrs[] = {"Origin", "Referer"};
  server.collectHeaders(hdrs, 2);

  registerStatusPage();
  registerDnsPage();
  registerGuardPage();
  registerConfigPage();
  registerLogPage();
  server.on("/style.css", HTTP_GET, handleCss);   // styles and script: no password needed, nothing secret
  server.on("/app.js",    HTTP_GET, handleJs);
  server.onNotFound([]() { server.send(404, "text/plain", "404"); });
  server.begin();
  LOGI("web", "http://%s", Config::AP_IP.toString().c_str());
}

}  // namespace Web

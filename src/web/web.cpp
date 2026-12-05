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

// DNS rebinding protection: a foreign site can make its own name point to our IP. The browser then
// sends that name in the Host header. So only a Host that is an IPv4 address is accepted.
static bool hostOk() {
  String h = server.hostHeader();
  int c = h.indexOf(':');
  if (c >= 0) h.remove(c);
  IPAddress a;
  return a.fromString(h);
}

// Panel login (HTTP Basic Auth). The check runs only when the login switch is on.
static bool credsOk() {
  const Config::Settings &s = Config::settings;
  return !s.webAuth || server.authenticate(s.webUser.c_str(), s.webPass.c_str());
}

// Login limit: after LOCK_N different wrong passwords, one client IP gets 429 for LOCK_MS.
// The same wrong value again does not count: open tabs keep polling with old credentials.
// The table keeps 4 IPs. A locked entry is never replaced: when all are locked, a wrong
// password from a new IP also gets 429, but a correct password still works.
static const uint8_t  LOCK_N   = 5;
static const uint32_t LOCK_MS  = 30000;
static const uint32_t FORGET_MS = 600000;          // forget the count after 10 min without a failure
struct LoginFail { uint32_t ip, t, h; uint8_t n; };   // t = time of the last counted failure, h = its hash
static LoginFail s_fail[4];

static uint32_t age(const LoginFail &f) { return millis() - f.t; }
static bool locked(const LoginFail &f) { return f.n >= LOCK_N && age(f) < LOCK_MS; }

// The entry of ip, or nullptr. An expired lock or an old count starts again from 0.
static LoginFail *failOf(uint32_t ip) {
  for (auto &f : s_fail)
    if (f.ip == ip) {
      if ((f.n >= LOCK_N && age(f) >= LOCK_MS) || age(f) >= FORGET_MS) f.n = 0;
      return &f;
    }
  return nullptr;
}

static uint32_t clientIp() { return (uint32_t)server.client().remoteIP(); }

static uint32_t secsLeft(const LoginFail &f) { return (LOCK_MS - age(f) + 999) / 1000; }

// Seconds of lock left for this client, 0 = not locked
static uint32_t lockLeft() {
  if (!Config::settings.webAuth) return 0;
  LoginFail *f = failOf(clientIp());
  return f && locked(*f) ? secsLeft(*f) : 0;
}

// Counts a wrong password. Returns 0, or the seconds of a global lock (all entries locked).
static uint32_t loginFailed() {
  const String &a = server.header("Authorization");
  uint32_t h = 2166136261u;                        // FNV-1a of the Authorization value
  for (size_t i = 0; i < a.length(); i++) h = (h ^ (uint8_t)a[i]) * 16777619u;
  const uint32_t ip = clientIp();
  LoginFail *f = failOf(ip);
  if (!f) {                                        // a new IP: a free entry, else the oldest unlocked one
    uint32_t left = UINT32_MAX;
    for (auto &e : s_fail) {
      if (locked(e)) { left = min(left, secsLeft(e)); continue; }
      if (!f || !e.ip || (f->ip && age(e) > age(*f))) f = &e;
    }
    if (!f) return left;
    *f = {ip, 0, 0, 0};
  }
  if (f->n && f->h == h) return 0;                 // the same wrong value again
  f->h = h;
  f->t = millis();
  if (++f->n == LOCK_N) LOGW("web", "login locked for 30 s: %s", server.client().remoteIP().toString().c_str());
  return 0;
}

bool accessOk() { return hostOk() && sameOrigin() && !lockLeft() && credsOk(); }

// Refused requests can come in floods: at most one log line each 10 s. When the window ends,
// the next request logs how many refusals the window skipped.
static uint32_t s_refT;
static unsigned s_refMore;

static void refused(const char *what) {
  if (s_refT && millis() - s_refT < 10000) { s_refMore++; return; }
  s_refT = millis() | 1;
  LOGW("web", "%s %s from %s", what, server.uri().c_str(), server.client().remoteIP().toString().c_str());
}

// false: the refusal is already sent. true: the security headers are set for the reply.
static bool allowed() {
  if (s_refMore && millis() - s_refT >= 10000) {
    LOGW("web", "%u more refused requests", s_refMore);
    s_refMore = 0;
  }
  uint32_t left;
  if (!hostOk()) {
    refused("refused host");
    server.send(403, "text/plain", T(WEB_FORBIDDEN_HOST));
  } else if (!sameOrigin()) {
    refused("refused cross-site");
    server.send(403, "text/plain", T(WEB_FORBIDDEN_XSITE));
  } else if ((left = lockLeft())) {
    server.sendHeader("Retry-After", String(left));
    server.send(429, "text/plain", T(WEB_TOO_MANY));
  } else if (!credsOk()) {
    // The browser asks first without a password: count and log only a wrong password
    if (server.hasHeader("Authorization")) {
      refused("wrong password for");
      if ((left = loginFailed())) {
        server.sendHeader("Retry-After", String(left));
        server.send(429, "text/plain", T(WEB_TOO_MANY));
        return false;
      }
    }
    server.requestAuthentication(BASIC_AUTH, "P5 Portal");
  } else {
    if (Config::settings.webAuth)
      if (LoginFail *f = failOf(clientIp())) f->n = 0;   // a correct password resets the count
    server.sendHeader("X-Frame-Options", "DENY");
    server.sendHeader("Content-Security-Policy", "frame-ancestors 'none'; form-action 'self'; base-uri 'none'");
    server.sendHeader("X-Content-Type-Options", "nosniff");
    return true;
  }
  return false;
}

void route(const char *uri, HTTPMethod method, std::function<void()> handler) {
  server.on(uri, method, [handler]() { if (allowed()) handler(); });
}

static const uint32_t UPLOAD_MAX_MS = 60000;     // time limit of one uploaded file

// The chunks arrive before the normal handler runs. Access is checked BEFORE the first chunk
// is used, so a foreign file can never get flashed or imported. One request runs at a time.
void routeUpload(const char *uri, Upload &h) {
  server.on(uri, HTTP_POST, [&h]() { if (allowed()) h.done(); }, [&h]() {
    static bool on = false;                      // the current file was accepted
    static uint32_t startMs;                     // start of the current file
    static size_t total;                         // bytes of the current file until now
    HTTPUpload &u = server.upload();
    feedWdt();                                   // a slow client can take longer than the loop watchdog
    if (u.status == UPLOAD_FILE_START) {
      on = accessOk() && h.begin();
      startMs = millis();
      total = 0;
    } else if (!on) {
      return;                                    // refused: ignore the rest of the file
    } else if (u.status == UPLOAD_FILE_WRITE) {
      // One upload must not hold the single web thread for long, and must not be endless
      total += u.currentSize;
      const bool slow = millis() - startMs > UPLOAD_MAX_MS;
      if (slow || total > h.maxBytes()) {
        on = false;
        h.end(true);                             // the file is not used
        LOGW("web", "upload stopped: %s", slow ? "too slow" : "too large");
        server.send(slow ? 408 : 413, "text/plain", slow ? T(WEB_UP_SLOW) : T(WEB_UP_BIG));
        server.client().stop();                  // the rest of the file is not read
        return;
      }
      h.data(u.buf, u.currentSize);
      Board::loop();                             // keep the LED running during the upload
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

// The pages of the menu. redirectBack() accepts only these paths.
static const struct { const char *path; const char *label; } MENU[] = {
  {"/", T(MENU_STATUS)}, {"/dns", T(MENU_FILTER)}, {"/devices", T(MENU_DEVICES)},
  {"/bypass", T(MENU_GUARD)}, {"/config", T(MENU_SETTINGS)}, {"/log", T(MENU_LOG)},
};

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
  h += "' data-k=hd></span>P5 Portal</span><span class=chip data-k=ht data-off='";
  h += T(DV_OFFLINE);
  h += "'>";
  h += txt;
  h += "</span><span class=chip>";
  h += T(HDR_CLIENTS);
  h += "<span data-k=cl>" + String(WiFi.softAPgetStationNum()) + "/" + String(Config::AP_MAX_CLIENTS) + "</span></span>";
  h += "</div><nav>";

  for (auto &m : MENU) {
    h += "<a href='";
    h += m.path;
    h += strcmp(m.path, active) == 0 ? "' class=on>" : "'>";
    h += m.label;
    h += "</a>";
  }
  h += "</nav></header><main>";
  // Open panel: the warning is on Status and Settings only
  if (server.hasArg("msg")) h += "<div class=note>" + esc(server.arg("msg")) + "</div>";   // result of the last action
  server.sendContent(h);
}

// An empty chunk would end the chunked response, so it is never sent here
void flushPage(String &p, size_t over) {
  if (p.length() <= over) return;
  server.sendContent(p);
  p = "";                                        // keeps the buffer for the next card
  feedWdt();                                     // long pages and exports to a slow client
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
    case E_NOT_P5:   return T(FW_E_NOT_P5);
    case E_NO_TAG:   return T(FW_E_NO_TAG);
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
  confirmNow();                                  // marks the RUNNING image only, never a new OTA image
  Net::beforeRestart();                          // the uplink drop is planned
  Log::flush();                                  // keep the last lines of this run
  ESP.restart();
}

void redirect(const String &url) {
  server.sendHeader("Location", url, true);
  server.send(303, "text/plain", "");
}

void noStore() { server.sendHeader("Cache-Control", "no-store"); }

void redirectMsg(const char *url, const String &msg) {
  redirect(String(url) + (strchr(url, '?') ? "&" : "?") + "msg=" + urlEncode(msg));
}

void redirectBack(const char *def, const String &msg) {
  const String b = server.arg("back");
  for (auto &m : MENU)
    if (b == m.path) return redirectMsg(m.path, msg);
  redirectMsg(def, msg);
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

String countTitle(const char *text, size_t n) { return join(text, " (", n, ")"); }

String field(const char *label, const String &control) { return join("<label class=f><span>", label, "</span>", control, "</label>"); }

String checkbox(const char *name, bool on, const char *text) {
  return join("<label class=cb><input type=checkbox name=", name, " value=1", on ? " checked" : "", ">", text, "</label>");
}

String saveActions(const char *text, const char *cls) {
  return join("<div class=actions><button", *cls ? " class=" : "", cls, ">", text, "</button></div>");
}

String options(const char *const *labels, uint8_t n, uint8_t first, int sel) {
  String r;
  for (uint8_t i = 0; i < n; i++) cat(r, "<option value=", first + i, first + i == sel ? " selected>" : ">", labels[i]);
  return r;
}

String tag(const char *text, const char *cls) { return String("<span class='tag ") + cls + "'>" + text + "</span>"; }

static String dataK(const char *key) { return key ? String(" data-k=") + key : String(); }

String tile(const String &value, const String &label, const char *cls, const char *vk, const char *lk, const char *href) {
  const char *t = href ? "a" : "div";
  return String("<") + t + " class=tile" + (href ? String(" href='") + href + "'" : String()) + "><b class='" + cls + "'" +
         dataK(vk) + ">" + value + "</b><span" + dataK(lk) + ">" + label + "</span></" + t + ">";
}

String histStart(const char *set, const char *title) {
  return card(title, (String(" data-hist=") + set + " data-n='" + T(HI_NOW) + "' data-m='" + T(HI_MIN) +
                      "' data-e='" + T(DUR_S) + "' data-o='" + T(HI_OK) + "' data-c='" + T(HI_WAIT) +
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

// Why the last change of the list is not in flash, or nullptr when all is well
static const char *saveProblem(const RuleList &l) {
  if (l.truncated()) return T(LIST_TRUNCATED);
  return l.lastSaveOk() ? nullptr : T(SAVE_FAILED);
}

String saveAlert(const RuleList &l) {
  const char *m = saveProblem(l);
  return m ? join("<div class=alert>", m, "</div>") : String();
}

// Filter row of the DNS log and the event log. The input comes first and wraps to its own line on phones.
// extra = the controls after it (checkbox, selects, buttons).
String logFilter(const String &extra) {
  return join("<div class=row><input id=lf aria-label='", T(DNS_LOG_FILTER), "' placeholder='", T(DNS_LOG_FILTER),
              "' oninput=lgf(0)><span class=actions>", extra, "</span></div>");
}

// Pager of the same two logs (lgf() in app.js fills the page text and the "nothing found" row)
String jsPager() {
  return join("<div class=row id=lgp><button class='g s' onclick=lgf(-1)>", T(DNS_NEWER),
              "</button><span class=hint id=lgn data-a='", T(DNS_JS_PAGE), "' data-b='", T(ST_OF), "' data-c='",
              T(DNS_JS_ENTRIES), "' data-f='", T(LIST_NOTHING_FOUND), "'></span><button class='g s' onclick=lgf(1)>",
              T(DNS_OLDER), "</button></div>");
}

String blockedLabel() {
  char buf[96];
  snprintf(buf, sizeof(buf), T(ST_BLOCKED_FMT), (unsigned)pct(dns.statBlocked, dns.statTotal));
  return buf;
}

// Rule list table: search (?q=), pages of 20 (?p=), a ghost "✕" (delete) button per rule.
// pre = prefix of the two query names, so two lists can be on one page (pre "a": ?aq= and ?ap=).
// Streamed: sends p in chunks (flushPage) while the rows are built.
static void ruleTable(String &p, const ListUi &ui) {
  const size_t PER = 20;
  const RuleList &l = ui.list;
  const char *page = ui.page, *pre = ui.pre;
  const String delAction = join(ui.base, "/del");
  const String kq = String(pre) + "q", kp = String(pre) + "p", anchor = String("#") + pre + "list";
  String q = server.arg(kq);
  q.toLowerCase();
  cat(p, "<form method=GET action='", page, anchor, "' class=row><input name=", kq, " value='", esc(q), "' placeholder='",
      T(LIST_SEARCH), "' aria-label='", T(LIST_SEARCH), "'><button class=g>", T(LIST_FIND), "</button></form>");

  size_t matched, pg = server.arg(kp).toInt();
  auto rules = l.page(q, pg, PER, matched);      // pg moves to the last page if the list shrank
  size_t pages = matched ? (matched + PER - 1) / PER : 1;

  if (q.length()) {                              // a search is active: show the number of matches
    char fb[40];
    snprintf(fb, sizeof(fb), T(LIST_FOUND_FMT), (unsigned)matched, (unsigned)l.size());
    cat(p, "<p class=hint>", fb, "</p>");
  }
  p += "<div class=tw><table>";
  for (const std::string *r : rules) {
    const String e = esc(r->c_str());
    // Icon-only ghost button (✕): the word goes into title / aria-label
    cat(p, "<tr><td>", e, "</td><td class=a><form class=i method=POST action='", delAction,
        "'><input type=hidden name=domain value='", e, "'><button class='gh s' title='", T(DELETE), "' aria-label='",
        T(DELETE), "'>&#10005;</button></form></td></tr>");
    flushPage(p, CHUNK);
  }
  if (rules.empty()) cat(p, "<tr><td class=mut>", q.length() ? T(LIST_NOTHING_FOUND) : ui.emptyText ? ui.emptyText : T(LIST_EMPTY), "</td></tr>");
  p += "</table></div>";
  // Pager below the list: Previous and Next are always there (disabled at the ends)
  if (pages > 1) {
    String base = join(page, "?", kq, "=", urlEncode(q), "&", kp, "=");
    auto btn = [&](bool on, size_t to, const char *text) {
      if (on) cat(p, "<a class='btn g s' href='", base, to, anchor, "'>", text, "</a>");
      else cat(p, "<button class='g s' disabled>", text, "</button>");
    };
    p += "<div class=row>";
    btn(pg > 0, pg - 1, T(LIST_PREV));
    char info[48];
    snprintf(info, sizeof(info), T(LIST_PAGE_FMT), (unsigned)(pg + 1), (unsigned)pages);
    cat(p, "<span class=hint>", info, "</span>");
    btn(pg + 1 < pages, pg + 1, T(LIST_NEXT));
    p += "</div>";
  }
}

// ================================================================ shared actions
// ". <why>" when the last change was not saved to flash, else ""
static String notSaved(const RuleList &l) {
  const char *m = saveProblem(l);
  return m ? String(". ") + m : String();
}

static void ruleAdd(RuleList &l, const char *page) {
  const String &text = server.arg("domains");
  if (text.length() > 16384) return sendError(T(WEB_TOO_LONG), page);   // one line has 253 characters at most
  int n = l.add(text);
  String m = n ? T(RULES_ADDED) + String(n) : String(T(RULES_NONE_ADDED));
  if (l.limitHit()) m = T(RULES_ADDED) + String(n) + T(RULES_LIMIT);
  if (n) m += notSaved(l);
  redirectBack(page, m);
}

static void ruleDel(RuleList &l, const char *page) {
  String r = server.arg("domain");
  redirectBack(page, l.remove(r) ? T(RULE_REMOVED) + r + notSaved(l) : String(T(RULE_NOT_FOUND)));
}

// Export: streamed text file, one rule per line
static void ruleExport(const RuleList &l, const char *name, const char *file) {
  server.sendHeader("Content-Disposition", String("attachment; filename=") + file);
  noStore();
  beginStream("text/plain; charset=utf-8");
  String p;
  p.reserve(1100);
  p += "# P5 Portal ";
  p += name;
  p += " export " FW_VERSION "\n";                // never empty: an empty chunk would end the response
  l.forEach([&p](const std::string &r) {
    p.concat(r.data(), r.size());
    p += '\n';
    flushPage(p, CHUNK);                          // send in ~1 KB chunks, answer DNS meanwhile
  });
  flushPage(p);
  endStream();
}

// Import: an upload route. The list parses the file chunk by chunk (merge, or replace with the
// "replace" field). done() reports the counts.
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
  size_t maxBytes() override { return 8 * 1024 * 1024; }   // parsed as a stream: only the time limit counts
  void data(const uint8_t *buf, size_t len) override {
    if (!l.limitHit()) l.importData(buf, len);     // at the limit the rest of the file is read but not parsed
  }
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

// Export link + import form (+ extra) in a <details>
static String ruleIo(const char *base, const String &extra) {
  return String("<details><summary>") + T(LIST_IO) + "</summary><form method=POST action='" + base +
         "/import' enctype='multipart/form-data'>" + checkbox("replace", false, T(IMP_REPLACE)) +
         "<div class=row><input type=file name=f accept='.txt,text/plain' required><button>" + T(IMP_BTN) +
         "</button></div><p class=hint>" + T(IMP_HINT) + "</p></form><div class=actions><a class='btn g' href='" + base +
         "/export'>" + T(LIST_EXPORT) + "</a></div>" + extra + "</details>";
}

void registerRuleList(const ListUi &ui) {
  route(join(ui.base, "/add").c_str(), HTTP_POST, [ui]() { ruleAdd(ui.list, ui.page); });
  route(join(ui.base, "/del").c_str(), HTTP_POST, [ui]() { ruleDel(ui.list, ui.page); });
  route(join(ui.base, "/export").c_str(), HTTP_GET, [ui]() { ruleExport(ui.list, ui.exportName, ui.file); });
  routeUpload(join(ui.base, "/import").c_str(), *new RuleImport(ui.list, ui.page));   // made once at start, never freed
}

void listCard(String &p, const ListUi &ui, const String &extraIo) {
  ruleTable(p, ui);
  cat(p, ruleIo(ui.base, extraIo), "</section>");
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
  registerDevicesPage();
  registerLogPage();
  server.on("/style.css", HTTP_GET, handleCss);   // styles and script: no password needed, nothing secret
  server.on("/app.js",    HTTP_GET, handleJs);
  server.onNotFound([]() { server.send(404, "text/plain", "404"); });
  server.begin();
  LOGI("web", "http://%s", Config::AP_IP.toString().c_str());
}

}  // namespace Web

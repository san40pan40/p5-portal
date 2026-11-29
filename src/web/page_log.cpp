// Event log page (/log): filter row, table of the log lines, Download (/api/log) and Clear.
// app.js shows the newest line first, filters and pages in the browser, and adds new lines each 5 s.
#include "web.h"
#include "log.h"

namespace Web {

static const char *const TAGS[] = {"sys", "cfg", "net", "dns", "list", "ota", "web", "idf"};

// One log line "  12.345 W net  text" -> one table row. data-l = level (1..4), data-t = tag.
struct Rows { String p; bool any = false; };

static void addRow(const char *l, size_t, void *ctx) {
  Rows &r = *(Rows *)ctx;
  String &p = r.p;
  r.any = true;
  while (*l == ' ') l++;
  const char *sp = strchr(l, ' ');
  if (!sp || !sp[1] || sp[2] != ' ') return;     // not a log line (cut or garbage)
  static const char LV[] = "EWID";
  const char *lv = strchr(LV, sp[1]), *tg = sp + 3, *te = strchr(tg, ' ');
  int n = lv && sp[1] ? lv - LV + 1 : 3;         // unknown letter: show as info
  static const I18n::Str W[] = {I18n::LOG_E, I18n::LOG_W, I18n::LOG_I, I18n::LOG_D};
  static const char *const C[] = {"bad", "warn", "", ""};
  String tagName = te ? String(tg).substring(0, te - tg) : String(tg);
  const char *text = te ? te : "";
  while (*text == ' ') text++;
  p += String("<tr data-l=") + n + " data-t=" + esc(tagName) + "><td class=n>" + esc(fmtDur(strtoul(l, nullptr, 10))) +
       "</td><td>" + tag(I18n::t(W[n - 1]), C[n - 1]) + "</td><td class=mut>" + esc(tagName) + "</td><td>" +
       esc(text) + "</td></tr>";
  flushPage(p, 1024);
}

static void handleLog() {
  uint32_t e = Log::end();
  if (server.hasArg("from")) {                   // app.js: only the rows after `from`
    server.sendHeader("Cache-Control", "no-store");
    server.sendHeader("X-End", String(e));
    beginStream("text/html; charset=utf-8");
    Rows r;
    Log::forEach(server.arg("from").toInt(), e, addRow, &r);
    flushPage(r.p);
    endStream();
    return;
  }
  beginPage(T(MENU_LOG), "/log");
  // Filter row: on phones the input wraps to its own line, the selects go below it
  Rows r;
  String &p = r.p;
  p = card(T(LOG_CARD)) + "<div class=row><input id=lf aria-label='" + T(DNS_LOG_FILTER) + "' placeholder='" +
             T(DNS_LOG_FILTER) + "' oninput=lgf(0)><span class=actions><select id=ll aria-label='" + T(LOG_COL_LEVEL) +
             "' onchange=lgf(0)><option value=9>" + T(LOG_ALL_LEVELS) + "<option value=1>" + T(LOG_ERRORS) +
             "<option value=2>" + T(LOG_WARNINGS) + "<option value=3>" + T(LOG_INFOS) + "</select><select id=lt aria-label='" +
             T(LOG_COL_TAG) + "' onchange=lgf(0)><option value=''>" + T(LOG_ALL_TAGS);
  for (const char *t : TAGS) p += String("<option>") + t;
  p += String("</select></span></div><div class=tw><table id=lg data-e=") + e + "><tr><th class=n>" + T(LOG_COL_TIME) +
       "</th><th>" + T(LOG_COL_LEVEL) + "</th><th>" + T(LOG_COL_TAG) + "</th><th>" + T(LOG_COL_TEXT) + "</th></tr>";
  Log::forEach(0, e, addRow, &r);
  if (!r.any) p += String("<tr id=l0><td colspan=4 class=mut>") + T(LOG_EMPTY) + "</td></tr>";
  p += String("</table></div><div class=row id=lgp><button class='g s' onclick=lgf(-1)>") + T(DNS_NEWER) +
       "</button><span class=hint id=lgn data-a='" + T(DNS_JS_PAGE) + "' data-b='" + T(DNS_JS_OF) + "' data-c='" +
       T(DNS_JS_ENTRIES) + "'></span><button class='g s' onclick=lgf(1)>" + T(DNS_OLDER) + "</button></div>"
       "<p class=hint>" + T(LOG_HINT) + "</p><div class=row><a class='btn g' href='/api/log' download=p5-log.txt>" +
       T(LOG_DOWNLOAD) + "</a></div><details><summary>" + T(LOG_CLEAR) + "</summary>" +
       postBtn("/log/clear", T(LOG_CLEAR_BTN), "r", nullptr, "", T(LOG_CLEAR_Q)) + "</details></section>";
  endPage(p);
}

// GET /api/log[?from=N]: plain text, one line each. X-End = the `from` of the next call (dev.py log -f).
static void handleApiLog() {
  uint32_t e = Log::end();
  server.sendHeader("Cache-Control", "no-store");
  server.sendHeader("X-End", String(e));
  server.sendHeader("X-Boot", String(Log::boots()));   // dev.py log -f: a new value = the board restarted
  beginStream("text/plain; charset=utf-8");
  String p;
  Log::forEach(server.arg("from").toInt(), e, [](const char *l, size_t n, void *ctx) {
    String &p = *(String *)ctx;
    p.concat(l, n);
    p += '\n';
    flushPage(p, 1024);
  }, &p);
  flushPage(p);
  endStream();
}

static void handleClear() {
  Log::clear();
  LOGI("web", "log cleared");
  redirectMsg("/log", T(LOG_CLEARED));
}

void registerLogPage() {
  route("/log",       HTTP_GET,  handleLog);
  route("/log/clear", HTTP_POST, handleClear);
  route("/api/log",   HTTP_GET,  handleApiLog);
}

}  // namespace Web

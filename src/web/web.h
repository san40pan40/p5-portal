#pragma once
/*
 * Web — shared parts of the web panel: page frame (header + menu), styles, access control
 * (password + CSRF), routing and small HTML helpers. Each page lives in its own page_*.cpp
 * and registers its routes through route()/routeUpload(), so access control cannot be forgotten.
 *
 * Pages: /  Status · /dns  DNS filter · /bypass  Guard · /config  Settings (+ OTA) · /log  Log · /devices  Devices
 */
#include <Arduino.h>
#include <functional>
#include "app.h"
#include "app_config.h"
#include "rule_list.h"
#include "i18n.h"
#include "net_fetch.h"

namespace Web {

void begin();                 // register all pages and start the HTTP server

// Each page group registers its own routes (defined in page_*.cpp)
void registerStatusPage();   // also GET /api/status
void registerDnsPage();
void registerGuardPage();
void registerConfigPage();
void registerDevicesPage();
void registerLogPage();      // also GET /api/log

// ---- Routing and access control ----
// Every route goes through the same check: same-origin POST (CSRF) + panel password.
void route(const char *uri, HTTPMethod method, std::function<void()> handler);
// File upload. The access check runs before the first chunk. If it fails, the file is ignored.
// begin() can refuse the file (false): then data() and end() are not called for it.
// end() closes an accepted file (aborted = the upload broke off). done() sends the reply.
struct Upload {
  virtual bool begin() = 0;
  virtual void data(const uint8_t *buf, size_t len) = 0;
  virtual void end(bool aborted) = 0;
  virtual void done() = 0;
  virtual size_t maxBytes() { return 256 * 1024; }   // the upload stops when the file is larger
};
void routeUpload(const char *uri, Upload &u);   // u must stay valid (a static object)
bool accessOk();              // the single access rule, without sending any response

// ---- Page output ----
// Chunked reply of unknown length: beginStream(), then server.sendContent()..., then endStream()
void beginStream(const char *type, int code = 200);
void endStream();
// Streamed pages: beginPage() (HTTP header + frame), then build a card in a String and
// flushPage() it (sent only if longer than `over`; also serves DNS meanwhile), endPage() closes.
void beginPage(const char *title, const char *active, int code = 200, const char *extraHead = "");
void flushPage(String &p, size_t over = 0);
constexpr size_t CHUNK = 1024;                  // flushPage(p, CHUNK): send in chunks of about 1 KB
const char *hdrState(const char *&cls);         // header text; cls = colour class (ok/warn/bad/mut)
void endPage(String &p);
// Small pages built in one String
void sendPage(const char *title, const char *active, const String &body, int code = 200,
              const char *extraHead = "");
void sendError(const String &msg, const char *back);
String fetchErrText(const NetFetch::Status &st);   // why a NetFetch job failed (firmware or list)
// Reply, then reboot. apSsid set: the AP name/password changed — tell the user to reconnect to it.
void sendRestartPage(const char *heading, const String &apSsid = "");
void redirect(const String &url);                          // 303 to url
void redirectMsg(const char *url, const String &msg);      // 303 + green note on the next page
void redirectBack(const char *def, const String &msg);     // to ?back= (a menu page only) or def
void noStore();                                            // header "Cache-Control: no-store"

// ---- HTML pieces ----
// Append all parts to p, one after the other. A part can be a const char*, a String or a number.
// This makes no temporary String for each "+" of a long chain.
inline void cat(String &) {}
template <class A, class... R> inline void cat(String &p, const A &a, const R &...r) { p += a; cat(p, r...); }
// The same, but it returns the new String
template <class... A> String join(const A &...a) { String r; cat(r, a...); return r; }
String esc(const char *s);                       // HTML-escape (domains come from the network)
inline String esc(const String &s) { return esc(s.c_str()); }
// Card start: <section class=card ATTRS><h3>title</h3>. The caller closes it with "</section>".
String card(const char *title, const char *attrs = "");
String urlEncode(const String &s);
String postBtn(const char *action, const char *label, const char *cls = "", const char *name = nullptr,
               const String &val = "", const char *confirmText = nullptr);
String tag(const char *text, const char *cls = "");
String countTitle(const char *text, size_t n);   // "Text (n)"
// Form parts
String field(const char *label, const String &control);              // label text above its control
String checkbox(const char *name, bool on, const char *text);
String saveActions(const char *text = T(SAVE), const char *cls = "");  // <div class=actions><button>text</button></div>
// <option> list: value first + i, text labels[i]; sel = the selected value. No closing tags.
String options(const char *const *labels, uint8_t n, uint8_t first, int sel);
// vk / lk: data-k keys of the value / label, updated live by app.js from /api/status
String tile(const String &value, const String &label, const char *cls = "", const char *vk = nullptr,
            const char *lk = nullptr, const char *href = nullptr);   // href: the tile is a link
String row(const String &k, const String &v);
String liveSpan(const char *key, const String &v);     // <span data-k=key>v</span>
String toggleRow(const char *title, bool on, const char *action, const char *hint = nullptr);   // on/off switch form
String saveAlert(const RuleList &l);
String blockedLabel();                           // "blocked · N% of queries" (live key "bll")
// History charts card (drawn by app.js from /api/hist?set=...): histStart, chart()..., "</div></section>".
// keys = series of /api/hist (comma-separated). unit follows the value (" %", " dBm", "/min").
// scale = "lo,hi": the fixed value range; data outside it extends the range.
// bands = "w" (above w is worse) or "w,b" (past w warn, past b bad; b < w = lower is worse).
// words = status words for the bands, split by '|'. bars: per-minute bars; with 2 keys the
// second key is a part of the first (stacked), legend names the two parts.
String histStart(const char *set, const char *title);
String chart(const char *keys, const char *title, const char *unit, const char *scale, const char *bands = "",
             const char *words = "", bool bars = false, const char *legend = "");

// ---- Rule lists ----
// One editable rule list on a page. registerRuleList() adds the routes base/add, base/del (POST),
// base/export (GET) and base/import (upload). All of them go back to `page`.
// The card of the list needs id=<pre>list. pre = prefix of the query names of its table (see ruleTable).
struct ListUi {
  RuleList &list;
  const char *base;
  const char *page;
  const char *pre;
  const char *exportName;                        // name in the first line of the export
  const char *file;                              // file name of the download
  const char *emptyText = nullptr;               // table text of an empty list (default: LIST_EMPTY)
};
void registerRuleList(const ListUi &ui);
// Table (search, pages, delete buttons) + export / import block + "</section>". extraIo: more content in the block.
void listCard(String &p, const ListUi &ui, const String &extraIo = String());
void finishToggle(const char *page, Config::Flag flag, bool on, const char *onMsg, const char *offMsg);  // save + redirect

// ---- Formatting ----
String      fmtDur(uint32_t seconds);            // 93784 -> "1d 2h 3m"
uint32_t    pct(uint32_t part, uint32_t total);  // 64-bit safe percentage
const char *rssiText(int rssi);
const char *rssiClass(int rssi);
String      macStr(const uint8_t *m);

// Filter row and pager of the browser-side logs (DNS log, event log): see lgf() in app.js
String logFilter(const String &extra);
String jsPager();

}  // namespace Web

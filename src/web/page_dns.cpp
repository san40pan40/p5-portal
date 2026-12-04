// DNS filter page (/dns): on/off, upstream, query log, add rules, blocklist
#include "web.h"
#include "app_network.h"
#include "app_config.h"
#include "devices.h"
#include "metrics.h"
#include "preset_lists.h"

namespace Web {

// Client cell: the device name and the IP; a new device gets a link to /devices
static String whoCell(uint32_t ip) {
  String s = IPAddress(ip).toString();
  if (const char *nm = Devices::nameForIp(ip)) return "<b>" + esc(nm) + "</b> <small class=mut>" + s + "</small>";
  if (Devices::isNewIp(ip)) s += String(" <a href='/devices'>") + T(DV_ALLOW) + "</a>";
  return s;
}

// Top-10 card: header row of the table (name, count, %, action), or a hint while there is no data yet
static void topStart(String &p, const char *title, int n, const char *c1, const char *c2) {
  p += card(title);
  if (!n) {
    p += "<p class=hint>";
    p += T(TOP_EMPTY);
    p += "</p>";
    return;
  }
  p += "<div class=tw><table><tr><th>";
  p += c1;
  p += "</th><th class=n>";
  p += c2;
  p += "</th><th class=n>%</th><th></th></tr>";
}

// Count and percent cells of a top-10 row
static void topNums(String &p, uint32_t n, uint32_t of) {
  p += "</td><td class=n>";
  p += n;
  p += "</td><td class='n mut'>";
  p += pct(n, of);
  p += "%</td><td class=a>";
}

static void topEnd(String &p, int n) { p += n ? "</table></div></section>" : "</section>"; }

// Streamed card by card: the blocklist can be large
// Read-only text under the upstream field: the fallback server and its state
static String fallbackHint() {
  const IPAddress sec = dns.secondary();
  if (!(uint32_t)sec) return T(DNS_UP_FB_NONE);
  return String(T(DNS_UP_FALLBACK)) + sec.toString() + (dns.primaryDown() ? T(DNS_UP_FB_DOWN) : T(DNS_UP_FB_HINT));
}

// Read-only text: answer cache size and hit rate
static String cacheHint() {
  uint32_t hit, miss;
  dns.cacheHitMiss(hit, miss);                    // hit and miss together: see dns_filter.h
  const uint32_t all = hit + miss;
  return String(T(DNS_CACHE)) + dns.cacheEntries() + T(DNS_CACHE_ENTRIES) + (all ? (uint32_t)((uint64_t)hit * 100 / all) : 0) +
         T(DNS_CACHE_HITS);
}

static void handleDns() {
  beginPage(T(MENU_FILTER), "/dns");
  String p;
  p.reserve(1200);                               // one buffer, reused for every card
  auto flush = [&p](bool force = false) { flushPage(p, force ? 0 : 1000); };

  p += saveAlert(dns.blocklist());
  if (!Net::staConnected()) p += String("<div class=alert>") + T(DNS_NO_ROUTER) + "</div>";

  // ---- Tiles ----
  uint32_t tot = dns.statTotal;
  p += "<div class=tiles>";
  p += tile(String(tot), T(DNS_QUERIES), "", "dt");              // live via /api/status
  p += tile(String(dns.statBlocked), blockedLabel(), "", "bl", "bll");
  p += tile(String(dns.statForwarded), T(DNS_FORWARDED), "", "df");
  p += tile(String(dns.statFailed), T(DNS_FAILED), dns.statFailed ? "warn" : "", "dx");
  p += tile(String(dns.blocklist().size()), T(DNS_RULES));
  p += "</div>";
  // ---- History charts (last hour) ----
  p += histStart("dns", T(HI_DNS));
  p += chart("q,b", T(HI_QUERIES), T(HI_PERMIN), "0,10", "", "", true, T(HI_QB));
  p += chart("x", T(DNS_FAILED), T(HI_PERMIN), "0,10", "", "", true);
  p += chart("ms", T(HI_UPMS), " ms", "0,100");
  p += "</div></section>";
  flush(true);

  // ---- Top 10 (since boot) ----
  Metrics::TopDomain td[10];
  int n = Metrics::topBlocked(td);
  p += "<div class=grid>";
  topStart(p, T(TOP_BLOCKED), n, T(DNS_COL_DOMAIN), T(TOP_TIMES));
  for (int i = 0; i < n; i++) {
    const char *d = td[i].d;
    size_t len = strlen(d);
    p += "<tr><td>";
    p += esc(d);
    topNums(p, td[i].n, dns.statBlocked);
    // "Allow" removes the rule that matched (a truncated name may not match it any more)
    const std::string *r = nullptr;
    const char *act = nullptr;
    if (len < Metrics::DOMAIN_LEN - 1) {
      if ((r = dns.blocklist().match(d, len))) act = "/dns/del";
      else if ((r = dns.bypassList().match(d, len))) act = "/bypass/del?back=/dns";
    }
    if (act) p += postBtn(act, T(DNS_ALLOW_BTN), "gh s", "domain", r->c_str());
    p += "</td></tr>";
  }
  topEnd(p, n);
  Metrics::TopIp tc[10];
  n = Metrics::topClients(tc);
  topStart(p, T(TOP_CLIENTS), n, T(DNS_COL_WHO), T(TOP_QUERIES));
  for (int i = 0; i < n; i++) {
    p += "<tr><td>";
    p += whoCell(tc[i].ip);
    topNums(p, tc[i].n, tot);
    p += "</td></tr>";
  }
  topEnd(p, n);
  p += "</div>";
  flush(true);

  // ---- On/off and upstream | add rules (side by side) ----
  p += "<div class=grid>" + card("") +
       toggleRow(T(MENU_FILTER), dns.enabled(), "/dns/toggle") + "<form method=POST action='/dns/upstream'><label class=f><span>" +
       T(DNS_UPSTREAM_LABEL) + "</span><span class=row><input name=up value='" + dns.upstream().toString() + "'><button>" +
       T(SAVE) + "</button></span></label><p class=hint>" + fallbackHint() + "</p><p class=hint>" + cacheHint() + "</p></form>";
  if (dns.enabled()) {                           // pause: not saved, a restart ends it
    if (const uint32_t left = dns.pauseLeftS())
      p += String("<p class=hint>") + T(DNS_PAUSED) + (left + 59) / 60 + T(DNS_PAUSED_LEFT) + "</p><div class=actions>" +
           postBtn("/dns/resume", T(DNS_RESUME), "g") + "</div>";
    else
      p += String("<div class=actions>") + postBtn("/dns/pause", T(DNS_PAUSE_10), "g", "min", "10") +
           postBtn("/dns/pause", T(DNS_PAUSE_60), "g", "min", "60") + "</div>";
  }
  p += toggleRow(T(DNS_SAFE), dns.safeSearch(), "/dns/safe", T(DNS_SAFE_HINT));
  p += "</section>";
  flush(true);

  p += card(T(DNS_BLOCK_CARD)) + "<form method=POST action='/dns/add'><label class=f><span>" + T(DNS_DOMAINS) +
       "</span><textarea name=domains rows=3 placeholder='ads.example.com&#10;*.tracker.net&#10;*adserver.com'></textarea>"
       "</label><p class=hint>" + T(DNS_ADD_HINT) + "</p><div class=actions><button>" + T(DNS_ADD_BTN) + "</button></div></form>"
       "<details><summary>" + T(DNS_HOWTO) + "</summary><table>"
       "<tr><td><code>site.com</code></td><td>" + T(DNS_RULE_PLAIN) + "</td></tr>"
       "<tr><td><code>*.site.com</code></td><td>" + T(DNS_RULE_SUB) + "</td></tr>"
       "<tr><td><code>*site.com</code></td><td>" + T(DNS_RULE_SUFFIX) + "</td></tr>"
       "</table><p class=hint>" + T(DNS_RULES_HINT) + "</p></details></section></div>";
  flush(true);

  // ---- Preset list: a switch. While a job runs or the list waits, app.js polls /api/update.
  // It reloads the page when "bl" (the state code) is not the same as data-r. ----
  const PresetLists::Info l = PresetLists::info();
  p += card("", PresetLists::pending() ? (" id=bl data-r=" + String(PresetLists::stateCode())).c_str() : " id=bl") +
       toggleRow(T(BL_CARD), l.state != PresetLists::OFF, "/dns/bl?id=p5", esc(l.name).c_str()) +
       "<p class=hint>";
  if (!strncmp(l.homepage, "https://", 8)) p += "<a href='" + esc(l.homepage) + "' target=_blank rel=noopener>" + esc(l.license) + "</a>";
  else p += esc(l.license);
  if (l.count) p += String(" · ") + l.count + T(BL_DOMAINS);
  if (l.bytes) p += String(" · ") + (l.bytes + 1023) / 1024 + T(ST_KB);
  if (l.updated[0]) p += String(" · ") + T(BL_UPDATED) + esc(l.updated);
  p += " ";
  // The switch shows on/off. Only a state that differs from "on and in use" gets a tag.
  if (l.state == PresetLists::OFF) {
    // nothing more
  } else if (l.loading) {
    p += tag((String(T(BL_LOADING)) + "<b data-p>" + l.progress + "%</b>").c_str());
  } else if (l.err) {                             // the list tries again in an hour
    p += "<br><span class=bad>" + String(T(BL_FAILED)) + esc(fetchErrText(*l.err)) + "</span>";
  } else if (l.state != PresetLists::READY) {
    p += tag(T(BL_QUEUED), "warn");
  }
  p += "</p>";
  p += String("<p class=hint>") + T(BL_FREE) + PresetLists::freeKb() + T(BL_OF) + PresetLists::totalKb() + T(ST_KB) +
       ". " + T(BL_HINT) + "</p></section>";
  flush(true);

  // ---- Recent queries ----
  // Filter row: on phones the input wraps to its own line, the checkbox and Refresh go below it
  p += card(T(DNS_RECENT)) + "<div class=row>"
       "<input id=lf aria-label='" + T(DNS_LOG_FILTER) + "' placeholder='" + T(DNS_LOG_FILTER) + "' oninput=lgf(0)>"
       "<span class=actions><label class=cb><input type=checkbox id=lb onchange=lgf(0)>" + T(DNS_ONLY_BLOCKED) + "</label>"
       "<a class='btn g' href='/dns'>" + T(REFRESH) + "</a></span></div>"
       "<div class=tw><table id=lg><tr><th>" + T(DNS_COL_WHEN) + "</th><th>" + T(DNS_COL_WHO) + "</th><th>" + T(DNS_COL_DOMAIN) +
       "</th><th></th></tr>";
  uint32_t now = millis();
  DnsLogEntry e;
  for (int i = 0; dns.logCopy(i, e); i++) {
    bool blocked = e.src != RuleSource::None;
    p += "<tr data-d='" + esc(e.domain) + "'" + (blocked ? " class=b" : "") + "><td class=mut>" +
         fmtDur((now - e.ms) / 1000) + "</td><td class=mut>" + whoCell((uint32_t)e.client) + "</td><td>" + esc(e.domain) +
         (blocked ? " " + tag(T(DNS_TAG_BLOCKED), "bad") : String());
    if (blocked && strcmp(e.rule, e.domain) != 0) p += String("<br><small class=mut>") + T(DNS_RULE) + esc(e.rule) + "</small>";
    p += "</td><td class=a>";
    // A name that filled the log buffer is cut short: a button would add or delete the wrong rule
    bool cut = strlen(e.domain) >= sizeof(e.domain) - 1 || strlen(e.rule) >= sizeof(e.rule) - 1;
    if (!cut) switch (e.src) {                    // the button depends on which list matched
      case RuleSource::None:      p += postBtn("/dns/add", T(DNS_BLOCK_BTN), "gh s", "domains", e.domain); break;
      case RuleSource::Blocklist: p += postBtn("/dns/del", T(DNS_ALLOW_BTN), "gh s", "domain", e.rule); break;
      case RuleSource::Bypass:    p += postBtn("/bypass/del?back=/dns", T(DNS_ALLOW_BTN), "gh s", "domain", e.rule); break;
      case RuleSource::Device:    p += tag(T(DNS_DEVICE_TAG)); break;   // set on /devices, no button
      case RuleSource::Canary:    p += tag(T(DNS_CANARY_TAG)); break;   // a fixed name, no button
      case RuleSource::Preset:    p += postBtn("/dns/padd", T(DNS_ALLOW_BTN), "gh s", "domains", e.domain); break;
    }
    p += "</td></tr>";
    flush();
  }
  if (dns.logCount() == 0) p += String("<tr><td colspan=4 class=mut>") + T(DNS_LOG_EMPTY) + "</td></tr>";
  // Filter + pages of 20 run in the browser (lgf() in app.js), so the search covers the whole log
  p += String("</table></div><div class=row id=lgp><button class='g s' onclick=lgf(-1)>") +
       T(DNS_NEWER) + "</button><span class=hint id=lgn data-a='" + T(DNS_JS_PAGE) + "' data-b='" + T(DNS_JS_OF) +
       "' data-c='" + T(DNS_JS_ENTRIES) + "'></span><button class='g s' onclick=lgf(1)>" + T(DNS_OLDER) +
       "</button></div></section>";
  flush(true);

  // ---- Blocklist ----
  p += card((String(T(DNS_BLOCKLIST)) + " (" + dns.blocklist().size() + ")").c_str(), " id=list");
  ruleTable(p, dns.blocklist(), "/dns", "/dns/del");
  p += ruleIo("/dns") + "</section>";
  flush(true);

  // ---- Names allowed from the preset lists (small list: no search, no pages) ----
  p += card((String(T(DNS_PALLOW)) + " (" + dns.presetAllow().size() + ")").c_str());
  p += String("<p class=hint>") + T(DNS_PALLOW_HINT) + "</p><div class=tw><table>";
  const size_t SHOW = 50;                        // the list is small; a long one shows its first rows only
  size_t seen = 0;
  dns.presetAllow().forEach([&](const std::string &r) {
    if (seen++ >= SHOW) return;
    const String e = esc(r.c_str());
    p += "<tr><td>" + e + "</td><td class=a><form class=i method=POST action='/dns/pdel'><input type=hidden name=domain value='" + e +
         "'><button class='gh s' title='" + T(DELETE) + "' aria-label='" + T(DELETE) + "'>&#10005;</button></form></td></tr>";
    flush();
  });
  p += "</table></div>";
  if (seen > SHOW) p += String("<p class=hint>") + (seen - SHOW) + T(DNS_PALLOW_MORE) + "</p>";
  p += ruleIo("/dns/pa") + "</section>";
  endPage(p);
}

static void handleAdd() { ruleAdd(dns.blocklist(), "/dns"); }
static void handleDel() { ruleDel(dns.blocklist(), "/dns"); }
static void handleExport() { ruleExport(dns.blocklist(), "blocklist", "p5-blocklist.txt"); }

static void handlePAdd() { ruleAdd(dns.presetAllow(), "/dns"); }
static void handlePDel() { ruleDel(dns.presetAllow(), "/dns"); }
static void handlePExport() { ruleExport(dns.presetAllow(), "preset allowlist", "p5-allow.txt"); }

static void handleToggle() {
  dns.setEnabled(!dns.enabled());
  finishToggle("/dns", dns.enabled(), T(DNS_TURNED_ON), T(DNS_TURNED_OFF));
}

static void handleSafe() {
  dns.setSafeSearch(!dns.safeSearch());
  finishToggle("/dns", dns.safeSearch(), T(DNS_SAFE_ON), T(DNS_SAFE_OFF));
}

static void handlePause() {
  dns.pause(server.arg("min") == "60" ? 3600 : 600);
  redirectMsg("/dns", T(DNS_PAUSE_MSG));
}

static void handleResume() {
  dns.resume();
  redirectMsg("/dns", T(DNS_RESUME_MSG));
}

// Switch of the preset list: on queues the download (refused when it cannot fit), off deletes the file
static void handleList() {
  if (server.arg("id") != PresetLists::ID) return sendError(T(BL_UNKNOWN), "/dns");
  const bool on = PresetLists::info().state == PresetLists::OFF;
  if (uint32_t need = PresetLists::setEnabled(on))
    return sendError(T(FW_E_SPACE) + String(need) + T(FW_E_SPACE_FREE) + PresetLists::freeKb() + T(FW_E_SPACE_OFF), "/dns");
  redirectMsg("/dns", on ? T(BL_ON) : T(BL_OFF));
}

static void handleUpstream() {
  IPAddress ip;
  if (!ip.fromString(server.arg("up"))) return sendError(T(DNS_UP_BAD_FORMAT), "/dns");
  // The filter itself knows every forbidden case (loops, special addresses) and explains why
  if (const char *why = dns.setUpstream(ip))
    return sendError(String(T(DNS_UP_REJECTED)) + why + T(DNS_UP_SUGGEST), "/dns");
  Config::save();
  redirectMsg("/dns", T(DNS_UP_SET) + ip.toString());
}

void registerDnsPage() {
  route("/dns",          HTTP_ANY,  handleDns);
  route("/dns/add",      HTTP_POST, handleAdd);
  route("/dns/del",      HTTP_POST, handleDel);
  route("/dns/export",   HTTP_GET,  handleExport);
  routeRuleImport("/dns/import", dns.blocklist(), "/dns");
  route("/dns/padd",     HTTP_POST, handlePAdd);
  route("/dns/pdel",     HTTP_POST, handlePDel);
  route("/dns/pa/export", HTTP_GET, handlePExport);
  routeRuleImport("/dns/pa/import", dns.presetAllow(), "/dns");
  route("/dns/toggle",   HTTP_POST, handleToggle);
  route("/dns/safe",     HTTP_POST, handleSafe);
  route("/dns/pause",    HTTP_POST, handlePause);
  route("/dns/resume",   HTTP_POST, handleResume);
  route("/dns/upstream", HTTP_POST, handleUpstream);
  route("/dns/bl",       HTTP_POST, handleList);
}

}  // namespace Web

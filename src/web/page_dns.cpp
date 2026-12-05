// DNS filter page (/dns): on/off, upstream, query log, add rules, blocklist
#include "web.h"
#include "app_network.h"
#include "app_config.h"
#include "devices.h"
#include "metrics.h"
#include "preset_lists.h"
#include "list_hash.h"

namespace Web {

// Client cell: the device name and the IP; a new device gets a link to /devices
static String whoCell(uint32_t ip) {
  String s = IPAddress(ip).toString();
  if (const char *nm = Devices::nameForIp(ip)) return join("<b>", esc(nm), "</b> <small class=mut>", s, "</small>");
  if (Devices::isNewIp(ip)) cat(s, " <a href='/devices'>", T(DNS_ALLOW_BTN), "</a>");
  return s;
}

// The button of a log or top-10 row. It depends on the list that matched.
// "Allow" removes the rule that matched (rule). A preset list hit has no rule of ours:
// "Allow" adds the name to the preset allowlist. A name with no match gets "Block".
static String actionFor(RuleSource src, const char *domain, const char *rule) {
  static const char BTN[] = "gh s";
  switch (src) {
    case RuleSource::None:      return postBtn("/dns/add", T(DNS_BLOCK_BTN), BTN, "domains", domain);
    case RuleSource::Blocklist: return postBtn("/dns/del", T(DNS_ALLOW_BTN), BTN, "domain", rule);
    case RuleSource::Bypass:    return postBtn("/bypass/del?back=/dns", T(DNS_ALLOW_BTN), BTN, "domain", rule);
    case RuleSource::Preset:    return postBtn("/dns/pa/add", T(DNS_ALLOW_BTN), BTN, "domains", domain);
    case RuleSource::Device:    return tag(T(DNS_DEVICE_TAG));   // set on /devices, no button
    case RuleSource::Canary:    return tag(T(DNS_CANARY_TAG));   // a fixed name, no button
  }
  return String();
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
  return join(T(DNS_UP_FALLBACK), sec.toString(), dns.primaryDown() ? T(DNS_UP_FB_DOWN) : T(DNS_UP_FB_HINT));
}

// Read-only text: answer cache size and hit rate
static String cacheHint() {
  uint32_t hit, miss;
  dns.cacheHitMiss(hit, miss);                    // hit and miss together: see dns_filter.h
  return join(T(DNS_CACHE), dns.cacheEntries(), T(DNS_CACHE_ENTRIES), pct(hit, hit + miss), T(DNS_CACHE_HITS));
}

// The two lists of this page. The routes of the blocklist are /dns/add ..., of the preset allowlist /dns/pa/add ...
static const ListUi &blockUi() {
  static const ListUi u{dns.blocklist(), "/dns", "/dns", "", "blocklist", "p5-blocklist.txt"};
  return u;
}
static const ListUi &presetAllowUi() {
  static const ListUi u{dns.presetAllow(), "/dns/pa", "/dns", "a", "preset allowlist", "p5-preset-allow.txt", T(LIST_EMPTY_PALLOW)};
  return u;
}

static void handleDns() {
  beginPage(T(MENU_FILTER), "/dns");
  String p;
  p.reserve(1200);                               // one buffer, reused for every card
  auto flush = [&p](bool force = false) { flushPage(p, force ? 0 : 1000); };

  p += saveAlert(dns.blocklist());
  if (!Net::staConnected()) cat(p, "<div class=alert>", T(DNS_NO_ROUTER), "</div>");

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
    // A truncated name may not match its rule any more: such a name gets no button
    RuleSource src = RuleSource::None;
    const char *rule = d;
    if (len < Metrics::DOMAIN_LEN - 1) {
      size_t off;
      if (const std::string *r = dns.blocklist().match(d, len)) { src = RuleSource::Blocklist; rule = r->c_str(); }
      else if (const std::string *b = dns.bypassList().match(d, len)) { src = RuleSource::Bypass; rule = b->c_str(); }
      else if (PresetLists::match(d, len, off, ListHash::h48(d, len)) >= 0 && !dns.presetAllow().match(d, len)) src = RuleSource::Preset;
    }
    if (src != RuleSource::None) p += actionFor(src, d, rule);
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
  cat(p, "<div class=grid>", card(""), toggleRow(T(MENU_FILTER), dns.enabled(), "/dns/toggle"),
      "<form method=POST action='/dns/upstream'>",
      field(T(DNS_UPSTREAM_LABEL), join("<span class=row><input name=up value='", dns.upstream().toString(), "'><button>",
                                        T(SAVE), "</button></span>")),
      "<p class=hint>", fallbackHint(), "</p><p class=hint>", cacheHint(), "</p></form>");
  if (dns.enabled()) {                           // pause: not saved, a restart ends it
    if (const uint32_t left = dns.pauseLeftS())
      cat(p, "<p class=hint>", T(DNS_PAUSED), (left + 59) / 60, T(DNS_PAUSED_LEFT), "</p><div class=actions>",
          postBtn("/dns/resume", T(DNS_RESUME), "g"), "</div>");
    else
      cat(p, "<div class=actions>", postBtn("/dns/pause", T(DNS_PAUSE_10), "g", "min", "10"),
          postBtn("/dns/pause", T(DNS_PAUSE_60), "g", "min", "60"), "</div>");
  }
  p += toggleRow(T(DNS_SAFE), dns.safeSearch(), "/dns/safe", T(DNS_SAFE_HINT));
  p += "</section>";
  flush(true);

  cat(p, card(T(DNS_BLOCK_CARD)), "<form method=POST action='/dns/add'>",
      field(T(DNS_DOMAINS), "<textarea name=domains rows=3 placeholder='ads.example.com&#10;*.tracker.net&#10;*adserver.com'></textarea>"),
      "<p class=hint>", T(DNS_ADD_HINT), "</p>", saveActions(T(DNS_ADD_BTN)), "</form>"
      "<details><summary>", T(DNS_HOWTO), "</summary><table>"
      "<tr><td><code>site.com</code></td><td>", T(DNS_RULE_PLAIN), "</td></tr>"
      "<tr><td><code>*.site.com</code></td><td>", T(DNS_RULE_SUB), "</td></tr>"
      "<tr><td><code>*site.com</code></td><td>", T(DNS_RULE_SUFFIX), "</td></tr>"
      "</table><p class=hint>", T(DNS_RULES_HINT), "</p></details></section></div>");
  flush(true);

  // ---- Preset list: a switch. While a job runs or the list waits, app.js polls /api/update.
  // It reloads the page when "bl" (the state code) is not the same as data-r. ----
  const PresetLists::Info l = PresetLists::info();
  String attrs = " id=bl";
  if (PresetLists::pending()) cat(attrs, " data-r=", PresetLists::stateCode());
  cat(p, card("", attrs.c_str()), toggleRow(T(BL_CARD), l.state != PresetLists::OFF, "/dns/bl?id=p5", esc(l.name).c_str()),
      "<p class=hint>");
  if (!strncmp(l.homepage, "https://", 8)) cat(p, "<a href='", esc(l.homepage), "' target=_blank rel=noopener>", esc(l.license), "</a>");
  else p += esc(l.license);
  if (l.count) cat(p, " · ", l.count, T(BL_DOMAINS));
  if (l.bytes) cat(p, " · ", (l.bytes + 1023) / 1024, T(ST_KB));
  if (l.updated[0]) cat(p, " · ", T(BL_UPDATED), esc(l.updated));
  p += " ";
  // The switch shows on/off. Only a state that differs from "on and in use" gets a tag.
  if (l.state == PresetLists::OFF) {
    // nothing more
  } else if (l.loading) {
    String t;
    cat(t, T(BL_LOADING), "<b data-p>", l.progress, "%</b>");
    p += tag(t.c_str());
  } else if (l.err) {                             // the list tries again in an hour
    cat(p, "<br><span class=bad>", T(BL_FAILED), esc(fetchErrText(*l.err)), "</span>");
  } else if (l.state != PresetLists::READY) {
    p += tag(T(BL_QUEUED), "warn");
  }
  p += "</p>";
  cat(p, "<p class=hint>", T(BL_FREE), PresetLists::freeKb(), T(BL_OF), PresetLists::totalKb(), T(ST_KB), "</p></section>");
  flush(true);

  // ---- Recent queries ----
  // Filter row: on phones the input wraps to its own line, the checkbox and Refresh go below it
  cat(p, card(T(DNS_RECENT)),
      logFilter(join("<label class=cb><input type=checkbox id=lb onchange=lgf(0)>", T(DNS_ONLY_BLOCKED),
                     "</label><a class='btn g' href='/dns'>", T(REFRESH), "</a>")),
      "<div class=tw><table id=lg><tr><th>", T(DNS_COL_WHEN), "</th><th>", T(DNS_COL_WHO), "</th><th>", T(DNS_COL_DOMAIN),
      "</th><th></th></tr>");
  uint32_t now = millis();
  DnsLogEntry e;
  for (int i = 0; dns.logCopy(i, e); i++) {
    bool blocked = e.src != RuleSource::None;
    cat(p, "<tr data-d='", esc(e.domain), "'", blocked ? " class=b" : "", "><td class=mut>", fmtDur((now - e.ms) / 1000),
        "</td><td class=mut>", whoCell((uint32_t)e.client), "</td><td>", esc(e.domain));
    if (blocked) cat(p, " ", tag(T(DNS_TAG_BLOCKED), "bad"));
    if (blocked && strcmp(e.rule, e.domain) != 0) cat(p, "<br><small class=mut>", T(DNS_RULE), esc(e.rule), "</small>");
    p += "</td><td class=a>";
    // A name that filled the log buffer is cut short: a button would add or delete the wrong rule
    bool cut = strlen(e.domain) >= sizeof(e.domain) - 1 || strlen(e.rule) >= sizeof(e.rule) - 1;
    if (!cut) p += actionFor(e.src, e.domain, e.rule);
    p += "</td></tr>";
    flush();
  }
  if (dns.logCount() == 0) cat(p, "<tr><td colspan=4 class=mut>", T(DNS_LOG_EMPTY), "</td></tr>");
  // Filter + pages of 20 run in the browser (lgf() in app.js), so the search covers the whole log
  cat(p, "</table></div>", jsPager(), "</section>");
  flush(true);

  // ---- Blocklist ----
  p += card(countTitle(T(DNS_BLOCKLIST), dns.blocklist().size()).c_str(), " id=list");
  listCard(p, blockUi());
  flush(true);

  // ---- Names allowed from the preset lists ----
  cat(p, card(countTitle(T(DNS_PALLOW), dns.presetAllow().size()).c_str(), " id=alist"), "<p class=hint>", T(DNS_PALLOW_HINT), "</p>");
  listCard(p, presetAllowUi());
  endPage(p);
}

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
  if (uint32_t need = PresetLists::setEnabled(on)) {
    NetFetch::Status st;                          // the same text as a refused download
    st.err = NetFetch::E_SPACE;
    st.code = need;
    snprintf(st.detail, sizeof(st.detail), "%u", (unsigned)PresetLists::freeKb());
    return sendError(fetchErrText(st), "/dns");
  }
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
  registerRuleList(blockUi());
  registerRuleList(presetAllowUi());
  route("/dns/toggle",   HTTP_POST, handleToggle);
  route("/dns/safe",     HTTP_POST, handleSafe);
  route("/dns/pause",    HTTP_POST, handlePause);
  route("/dns/resume",   HTTP_POST, handleResume);
  route("/dns/upstream", HTTP_POST, handleUpstream);
  route("/dns/bl",       HTTP_POST, handleList);
}

}  // namespace Web

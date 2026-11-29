// Guard page (/bypass): stops clients from bypassing the DNS filter
#include "web.h"
#include "app_config.h"
#include "anti_bypass.h"

namespace Web {

static void handleGuard() {
  bool on = AntiBypass::enabled(), dip = AntiBypass::blockDohIps();
  RuleList &bl = dns.bypassList();
  beginPage(T(MENU_GUARD), "/bypass");
  String p;
  p.reserve(1200);                               // one buffer, reused for every card

  p += saveAlert(bl);
  auto cnt = [](uint32_t n, const char *label) { return tile(String(n), label, n ? "warn" : ""); };
  p += "<div class=tiles>";
  p += cnt(AntiBypass::blocked53(), T(GD_DROP53));
  p += cnt(AntiBypass::blocked853(), T(GD_DROP853));
  p += cnt(AntiBypass::blockedDoh(), T(GD_DROPDOH));
  p += "</div><div class=cols>";

  // Switch cards have no header: the switch row is the title
  p += card("") + toggleRow(T(GD_CARD), on, "/bypass/toggle") +
       "<p class=hint>" + T(GD_INTRO) + "</p><ul class=hint><li>" + T(GD_LI53) + "</li><li>" + T(GD_LI853) +
       "</li><li>" + T(GD_LIDOH) + "</li><li>" + T(GD_LIFF) + "</li></ul><p class=hint>" + T(GD_OUTRO) + "</p></section>";
  flushPage(p);

  p += card("") + toggleRow(T(GD_STRICT_CARD), dip, "/bypass/ip") +
       "<p class=hint>" + T(GD_STRICT_TEXT) + "</p><p class=hint>" + T(GD_STRICT_WARN) + "</p></section>";
  flushPage(p);

  p += card(T(GD_ATTEMPTS));
  if (AntiBypass::logCount()) {
    const IPAddress &ap = Config::AP_IP;
    p += String("<div class=tw><table><tr><th>") + T(DNS_COL_WHEN) + "</th><th>" + T(DNS_COL_WHO) + "</th><th>" + T(GD_COL_TARGET) + "</th></tr>";
    uint32_t t = millis();
    for (int i = 0; i < AntiBypass::logCount(); i++) {
      AntiBypass::Attempt a = AntiBypass::logAt(i);
      const char *what = a.port == 53 ? "DNS" : a.port == 853 ? "DoT" : "DoH";
      p += "<tr class=b><td class=mut>" + fmtDur((t - a.ms) / 1000) + "</td><td>" +
           IPAddress(ap[0], ap[1], ap[2], a.client).toString() + "</td><td>" +
           IPAddress(a.dst).toString() + ":" + String(a.port) + " " + tag(what, "bad") + "</td></tr>";
      flushPage(p, 1000);
    }
    p += "</table></div>";
  } else {
    p += String("<p class=hint>") + T(GD_NO_ATTEMPTS) + "</p>";
  }
  p += "</section>";
  flushPage(p);

  // ---- Editable DoH/DoT server list ----
  p += card((String(T(GD_SERVERS)) + " (" + bl.size() + ")").c_str(), " id=list") +
       "<form method=POST action='/bypass/add'><div class=row><input name=domains placeholder='dns.example.com'>"
       "<button>" + T(ADD) + "</button></div></form><p class=hint>" + T(GD_RULES_HINT) + "<br><code>" +
       DnsFilter::firefoxCanary().c_str() + "</code>" + T(GD_CANARY_HINT) + "</p>";
  ruleTable(p, bl, "/bypass", "/bypass/del");
  // Restore defaults is rare and destructive: inside the Export / import block
  p += ruleIo("/bypass", "<div class=actions>" + postBtn("/bypass/reset", T(GD_RESET_LIST), "r s", nullptr, "", T(GD_RESET_CONFIRM)) +
                         "</div>") + "</section></div>";
  endPage(p);
}

static void handleToggle() {
  AntiBypass::setEnabled(!AntiBypass::enabled());
  finishToggle("/bypass", AntiBypass::enabled(), T(GD_ON), T(GD_OFF));
}

static void handleIpToggle() {
  AntiBypass::setBlockDohIps(!AntiBypass::blockDohIps());
  finishToggle("/bypass", AntiBypass::blockDohIps(), T(GD_STRICT_ON), T(GD_STRICT_OFF));
}

static void handleAdd() { ruleAdd(dns.bypassList(), "/bypass"); }
static void handleDel() { ruleDel(dns.bypassList(), "/bypass"); }
static void handleExport() { ruleExport(dns.bypassList(), "DoH list", "p5-doh.txt"); }

static void handleReset() {
  dns.bypassList().resetToDefaults();
  redirectMsg("/bypass", T(GD_LIST_RESET));
}

void registerGuardPage() {
  route("/bypass",        HTTP_ANY,  handleGuard);
  route("/bypass/toggle", HTTP_POST, handleToggle);
  route("/bypass/ip",     HTTP_POST, handleIpToggle);
  route("/bypass/add",    HTTP_POST, handleAdd);
  route("/bypass/del",    HTTP_POST, handleDel);
  route("/bypass/export", HTTP_GET,  handleExport);
  routeRuleImport("/bypass/import", dns.bypassList(), "/bypass");
  route("/bypass/reset",  HTTP_POST, handleReset);
}

}  // namespace Web

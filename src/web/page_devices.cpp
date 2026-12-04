// Devices page (/devices): connected clients and remembered devices
#include "web.h"
#include "app_config.h"
#include "devices.h"

namespace Web {

static const I18n::Str MODE_TEXT[] = {I18n::DV_M0, I18n::DV_M1, I18n::DV_M2};
static const char *MODE_CLS[] = {"ok", "bad", "warn"};

static String hiddenMac(const uint8_t *mac) { return "<input type=hidden name=mac value='" + macStr(mac) + "'>"; }

static String title(I18n::Str s, unsigned n) { return String(I18n::t(s)) + " (" + n + ")"; }

static void connectedCard(String &p) {
  p += card(title(I18n::DV_CONNECTED, Devices::clientCount()).c_str());
  if (!Devices::clientCount()) {
    p += String("<p class=hint>") + T(DV_NONE_CONN) + "</p>";
  } else {
    p += String("<div class=tw><table><tr><th>") + T(DV_COL_DEVICE) + "</th><th>IP</th><th>" + T(DV_COL_SIGNAL) +
         "</th><th>" + T(DV_COL_TIME) + "</th><th></th></tr>";
    for (uint8_t i = 0; i < Devices::clientCount(); i++) {
      const Devices::Client &c = Devices::client(i);
      const int k = Devices::findKnown(c.mac);
      const String mac = macStr(c.mac);
      String who = k >= 0 && Devices::known(k).name[0] ? "<b>" + esc(Devices::known(k).name) + "</b>" : mac;
      if (k < 0) who += " " + tag(T(DV_NEW), "bad");
      p += "<tr><td>" + who + "</td><td>" + (c.ip ? IPAddress(c.ip).toString() : String("—")) + "</td><td class=" +
           rssiClass(c.rssi) + ">" + String(c.rssi) + " dBm</td><td class=mut>" + fmtDur((millis() - c.sinceMs) / 1000) +
           "</td><td>" + (k < 0 ? postBtn("/devices/allow", T(DV_ALLOW), "gh s", "mac", mac)
                                : postBtn("/devices/kick", T(DV_KICK), "gh s", "mac", mac)) + "</td></tr>";
    }
    p += "</table></div>";
  }
  p += String("<p class=hint>") + T(DV_HINT_NEW) + "</p></section>";
}

static void knownCard(String &p) {
  p += card(title(I18n::DV_REMEMBERED, Devices::knownCount()).c_str());
  if (!Devices::knownCount()) p += String("<p class=hint>") + T(DV_NONE_KNOWN) + "</p>";
  p += "<div>";
  for (uint8_t i = 0; i < Devices::knownCount(); i++) {
    const Devices::Known &d = Devices::known(i);
    const String mac = macStr(d.mac);
    p += "<details class=nr name=d><summary class=ln><span class=nm><b>" + (d.name[0] ? esc(d.name) : mac) + "</b> " +
         tag(I18n::t(MODE_TEXT[d.mode]), MODE_CLS[d.mode]) + (d.name[0] ? "<br><small class=mut>" + mac + "</small>" : String()) +
         "</span><span class='btn gh s'>" + T(DV_EDIT) + "</span></summary>"
         "<form method=POST action='/devices/mode'>" + hiddenMac(d.mac) + "<label class=f><span>" + T(DV_ACCESS) +
         "</span><select name=mode>";
    for (uint8_t m = 0; m < 3; m++)
      p += String("<option value=") + m + (m == d.mode ? " selected>" : ">") + I18n::t(MODE_TEXT[m]) + "</option>";
    p += String("</select></label><div class=actions><button>") + T(SAVE) + "</button></div></form>"
         "<details><summary>" + T(DV_RENAME) + "</summary><form method=POST action='/devices/rename'>" + hiddenMac(d.mac) +
         "<label class=f><span>" + T(DV_NAME) + "</span><input name=name maxlength=24 value='" + esc(d.name) +
         "'></label><div class=actions><button class=g>" + T(DV_RENAME) + "</button></div></form></details>"
         "<div class=actions>" + postBtn("/devices/forget", T(DV_FORGET), "r", "mac", mac, T(DV_FORGET_CONFIRM)) +
         "</div></details>";
  }
  p += "</div></section>";
}

static void handleDevices() {
  beginPage(T(MENU_DEVICES), "/devices");
  String p;
  p.reserve(1500);
  p += "<div class=cols>";
  connectedCard(p);
  flushPage(p);
  knownCard(p);
  flushPage(p);
  p += card("") + "<p class=hint>" + T(DV_HINT_PRIVATE) + "</p><p class=hint>" + T(DV_HINT_SCOPE) + " " + T(DV_HINT_KICK) +
       "</p></section></div>";
  flushPage(p);
  p += card((String(T(DV_ALLOWLIST)) + " (" + dns.allowList().size() + ")").c_str(), " id=list") +
       "<p class=hint>" + T(DV_ALLOWLIST_HINT) + "</p>";
  ruleTable(p, dns.allowList(), "/devices", "/devices/adel");
  p += "<form method=POST action='/devices/aadd'><label class=f><span>" + String(T(DNS_DOMAINS)) +
       "</span><textarea name=domains rows=2 placeholder='example.com&#10;*.example.com'></textarea></label>"
       "<div class=actions><button>" + T(DNS_ADD_BTN) + "</button></div></form>" + ruleIo("/devices") + "</section>";
  endPage(p);
}

// Reads the mac field. On error it sends the redirect and returns false.
static bool readMac(uint8_t *mac) {
  if (Devices::parseMac(server.arg("mac").c_str(), mac)) return true;
  redirectMsg("/devices", T(DV_MSG_BAD));
  return false;
}

static void handleAllow() {
  uint8_t mac[6];
  if (!readMac(mac)) return;
  const bool ok = Devices::remember(mac, "");
  redirectMsg("/devices", ok ? T(DV_MSG_ALLOWED) : Devices::findKnown(mac) >= 0 ? T(DV_MSG_SAVED) : T(DV_MSG_FULL));
}

static void handleKick() {
  uint8_t mac[6];
  if (!readMac(mac)) return;
  redirectMsg("/devices", Devices::kick(mac) ? T(DV_MSG_KICKED) : T(DV_MSG_BAD));
}

static void handleForget() {
  uint8_t mac[6];
  if (!readMac(mac)) return;
  redirectMsg("/devices", Devices::forget(mac) ? T(DV_MSG_FORGOTTEN) : T(DV_MSG_BAD));
}

static void handleMode() {
  uint8_t mac[6];
  if (!readMac(mac)) return;
  redirectMsg("/devices", Devices::setMode(mac, (uint8_t)server.arg("mode").toInt()) ? T(DV_MSG_SAVED) : T(DV_MSG_BAD));
}

static void handleRename() {
  uint8_t mac[6];
  if (!readMac(mac)) return;
  String n = server.arg("name");
  n.trim();
  redirectMsg("/devices", Devices::rename(mac, n.c_str()) ? T(DV_MSG_SAVED) : T(DV_MSG_BAD));
}

static void handleAAdd() { ruleAdd(dns.allowList(), "/devices"); }
static void handleADel() { ruleDel(dns.allowList(), "/devices"); }
static void handleAExport() { ruleExport(dns.allowList(), "allowlist", "p5-allowlist.txt"); }

void registerDevicesPage() {
  route("/devices",        HTTP_GET,  handleDevices);
  route("/devices/allow",  HTTP_POST, handleAllow);
  route("/devices/kick",   HTTP_POST, handleKick);
  route("/devices/forget", HTTP_POST, handleForget);
  route("/devices/mode",   HTTP_POST, handleMode);
  route("/devices/rename", HTTP_POST, handleRename);
  route("/devices/aadd",   HTTP_POST, handleAAdd);
  route("/devices/adel",   HTTP_POST, handleADel);
  route("/devices/export", HTTP_GET,  handleAExport);
  routeRuleImport("/devices/import", dns.allowList(), "/devices");
}

}  // namespace Web

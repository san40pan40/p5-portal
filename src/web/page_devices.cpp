// Devices page (/devices): connected clients and remembered devices
#include "web.h"
#include "app_config.h"
#include "devices.h"

namespace Web {

static const I18n::Str MODE_TEXT[] = {I18n::DV_M0, I18n::DV_M1, I18n::DV_M2};
static const char *MODE_CLS[] = {"ok", "bad", "warn"};

static String hiddenMac(const uint8_t *mac) { return join("<input type=hidden name=mac value='", macStr(mac), "'>"); }

// Name cell: user name, else host name (muted), else MAC. The MAC and the IP go below the name.
static String whoCell(const uint8_t *mac, const char *userName) {
  const char *host = Devices::hostName(mac);
  String r;
  if (userName[0]) cat(r, "<b>", esc(userName), "</b>");
  else if (host) cat(r, "<b class=mut><i>", esc(host), "</i></b>");
  else cat(r, "<b>", macStr(mac), "</b>");
  if (mac[0] & 0x02) cat(r, " ", tag(T(DV_RANDOM)));
  return r;
}

// Second line: MAC (when the name shows something else) and the IP
static String subLine(const uint8_t *mac, bool nameShown, const String &ip) {
  String r = "<br><small class=mut>";
  if (nameShown) cat(r, macStr(mac));
  if (nameShown && ip.length()) r += " · ";
  r += ip;
  r += "</small>";
  return r;
}

static String title(I18n::Str s, unsigned n) { return join(I18n::t(s), " (", n, ")"); }

static void connectedCard(String &p) {
  p += card(title(I18n::DV_CONNECTED, Devices::clientCount()).c_str());
  if (!Devices::clientCount()) {
    cat(p, "<p class=hint>", T(DV_NONE_CONN), "</p>");
  } else {
    cat(p, "<div class=tw><table id=cl><tr><th>", T(DV_COL_DEVICE), "</th><th class=n>", T(DV_COL_SIGNAL),
        "</th><th class=n>", T(DV_COL_TIME), "</th><th></th></tr>");
    for (uint8_t i = 0; i < Devices::clientCount(); i++) {
      const Devices::Client &c = Devices::client(i);
      const int k = Devices::findKnown(c.mac);
      const String mac = macStr(c.mac);
      const char *un = k >= 0 ? Devices::known(k).name : "";
      const String ip = c.ip ? IPAddress(c.ip).toString() : String("—");
      String who = whoCell(c.mac, un);
      if (k < 0) cat(who, " ", tag(T(DV_NEW), "bad"));
      cat(who, subLine(c.mac, un[0] || Devices::hostName(c.mac), ip));
      cat(p, "<tr><td>", who, "</td><td class='n ", rssiClass(c.rssi), "'>", c.rssi, " dBm</td><td class='n mut'>",
          fmtDur((millis() - c.sinceMs) / 1000), "</td><td class=a>",
          k < 0 ? join(postBtn("/devices/allow", T(DV_ALLOW), "gh s", "mac", mac), " ",
                       postBtn("/devices/keep", T(DV_KEEP), "gh s", "mac", mac))
                : postBtn("/devices/kick", T(DV_KICK), "gh s", "mac", mac), "</td></tr>");
    }
    p += "</table></div>";
  }
  cat(p, "<details><summary>", T(HOW_IT_WORKS), "</summary><p class=hint>", T(DV_HINT_NEW), "</p><p class=hint>",
      T(DV_HINT_PRIVATE), "</p><p class=hint>", T(DV_HINT_SCOPE), " ", T(DV_HINT_KICK), "</p></details></section>");
}

static void knownCard(String &p) {
  p += card(title(I18n::DV_REMEMBERED, Devices::knownCount()).c_str());
  if (!Devices::knownCount()) cat(p, "<p class=hint>", T(DV_NONE_KNOWN), "</p>");
  p += "<div>";
  for (uint8_t i = 0; i < Devices::knownCount(); i++) {
    const Devices::Known &d = Devices::known(i);
    const String mac = macStr(d.mac);
    cat(p, "<details class=nr name=d><summary class=ln><span class=nm><b>");
    const char *host = Devices::hostName(d.mac);
    if (d.name[0]) p += esc(d.name);
    else if (host) cat(p, "<span class=mut><i>", esc(host), "</i></span>");
    else p += mac;
    const bool on = Devices::isOnline(d.mac);
    const uint32_t seen = Devices::lastSeenMs(d.mac);
    cat(p, "</b> ", tag(I18n::t(MODE_TEXT[d.mode]), MODE_CLS[d.mode]), " ",
        tag(on ? T(DV_ONLINE) : T(DV_OFFLINE), on ? "ok" : ""));
    if (d.mac[0] & 0x02) cat(p, " ", tag(T(DV_RANDOM)));
    cat(p, "<br><small class=mut>");
    if (d.name[0] || host) cat(p, mac, " · ");
    cat(p, T(DV_COL_SEEN), " ", on ? String(T(DV_NOW)) : !seen ? String("—")
        : join(fmtDur((millis() - seen) / 1000), " ", T(DV_AGO)), "</small>");
    cat(p, "</span><span class='btn gh s'>", T(DV_EDIT), "</span></summary>"
        "<form method=POST action='/devices/mode'>", hiddenMac(d.mac), "<label class=f><span>", T(DV_ACCESS),
        "</span><select name=mode>");
    for (uint8_t m = 0; m < 3; m++)
      cat(p, "<option value=", m, m == d.mode ? " selected>" : ">", I18n::t(MODE_TEXT[m]), "</option>");
    cat(p, "</select></label><div class=actions><button>", T(SAVE), "</button></div></form>"
        "<details><summary>", T(DV_RENAME), "</summary><form method=POST action='/devices/rename'>", hiddenMac(d.mac),
        "<label class=f><span>", T(DV_NAME), "</span><input name=name maxlength=24 value='", esc(d.name),
        "'></label><div class=actions><button class=g>", T(DV_RENAME), "</button></div></form></details>"
        "<div class=actions>", postBtn("/devices/forget", T(DV_FORGET), "r ml", "mac", mac, T(DV_FORGET_CONFIRM)),
        "</div></details>");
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
  p += "</div>";
  flushPage(p);
  cat(p, card(join(T(DV_ALLOWLIST), " (", dns.allowList().size(), ")").c_str(), " id=list"), "<p class=hint>",
      T(DV_ALLOWLIST_HINT), "</p>");
  cat(p, "<form method=POST action='/devices/aadd'><label class=f><span>", T(DNS_DOMAINS),
      "</span><textarea name=domains rows=2 placeholder='example.com&#10;*.example.com'></textarea></label>"
      "<div class=actions><button>", T(DNS_ADD_BTN), "</button></div></form>");
  ruleTable(p, dns.allowList(), "/devices", "/devices/adel");
  cat(p, ruleIo("/devices"), "</section>");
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

static void handleKeep() {
  uint8_t mac[6];
  if (!readMac(mac)) return;
  const bool ok = Devices::remember(mac, "", Devices::NO_INTERNET);
  redirectMsg("/devices", ok ? T(DV_MSG_KEPT) : Devices::findKnown(mac) >= 0 ? T(DV_MSG_SAVED) : T(DV_MSG_FULL));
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
  const long mode = server.arg("mode").toInt();   // range check before the cast: 256 must not become 0
  redirectMsg("/devices", mode >= 0 && mode <= 255 && Devices::setMode(mac, (uint8_t)mode) ? T(DV_MSG_SAVED) : T(DV_MSG_BAD));
}

static void handleRename() {
  uint8_t mac[6];
  if (!readMac(mac)) return;
  String n = server.arg("name");
  n.trim();
  if (n.length() > 96) return sendError(T(WEB_TOO_LONG), "/devices");   // 24 characters of up to 4 bytes
  redirectMsg("/devices", Devices::rename(mac, n.c_str()) ? T(DV_MSG_SAVED) : T(DV_MSG_BAD));
}

static void handleAAdd() { ruleAdd(dns.allowList(), "/devices"); }
static void handleADel() { ruleDel(dns.allowList(), "/devices"); }
static void handleAExport() { ruleExport(dns.allowList(), "allowlist", "p5-allowlist.txt"); }

void registerDevicesPage() {
  route("/devices",        HTTP_GET,  handleDevices);
  route("/devices/allow",  HTTP_POST, handleAllow);
  route("/devices/keep",   HTTP_POST, handleKeep);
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

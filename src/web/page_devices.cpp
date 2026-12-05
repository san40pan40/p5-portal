// Devices page (/devices): connected clients and remembered devices
#include "web.h"
#include "app_config.h"
#include "devices.h"

namespace Web {

static const char *const MODE_TEXT[] = {T(DV_M0), T(DV_M1), T(DV_M2)};
static const char *const MODE_CLS[] = {"ok", "bad", "warn"};

static String hiddenMac(const uint8_t *mac) { return join("<input type=hidden name=mac value='", macStr(mac), "'>"); }

// Name cell: user name, else host name (muted), else MAC. A random MAC gets a tag.
static String whoCell(const uint8_t *mac, const char *userName) {
  const char *host = Devices::hostName(mac);
  String r;
  if (userName[0]) cat(r, "<b>", esc(userName), "</b>");
  else if (host) cat(r, "<b class=mut><i>", esc(host), "</i></b>");
  else cat(r, "<b>", macStr(mac), "</b>");
  if (mac[0] & 0x02) cat(r, " ", tag(T(DV_RANDOM)));
  return r;
}

// Second line: the MAC (when the name shows something else) and info (the IP, or the last seen time)
static String subLine(const uint8_t *mac, const String &info) {
  const bool nameShown = Devices::displayName(mac)[0];
  return join("<br><small class=mut>", nameShown ? macStr(mac) : String(), nameShown && info.length() ? " · " : "", info,
              "</small>");
}

static void connectedCard(String &p) {
  p += card(countTitle(T(DV_CONNECTED), Devices::clientCount()).c_str());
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
      cat(who, subLine(c.mac, ip));
      cat(p, "<tr><td>", who, "</td><td class='n ", rssiClass(c.rssi), "'>", c.rssi, " dBm</td><td class='n mut'>",
          fmtDur((millis() - c.sinceMs) / 1000), "</td><td class=a>",
          k < 0 ? join(postBtn("/devices/allow", T(DNS_ALLOW_BTN), "gh s", "mac", mac), " ",
                       postBtn("/devices/keep", T(DV_KEEP), "gh s", "mac", mac))
                : postBtn("/devices/kick", T(DV_KICK), "gh s", "mac", mac), "</td></tr>");
    }
    p += "</table></div>";
  }
  cat(p, "<details><summary>", T(HOW_IT_WORKS), "</summary><p class=hint>", T(DV_HINT_NEW), "</p><p class=hint>",
      T(DV_HINT_PRIVATE), "</p><p class=hint>", T(DV_HINT_SCOPE), " ", T(DV_HINT_KICK), "</p></details></section>");
}

static void knownCard(String &p) {
  p += card(countTitle(T(DV_REMEMBERED), Devices::knownCount()).c_str());
  if (!Devices::knownCount()) cat(p, "<p class=hint>", T(DV_NONE_KNOWN), "</p>");
  p += "<div>";
  for (uint8_t i = 0; i < Devices::knownCount(); i++) {
    const Devices::Known &d = Devices::known(i);
    const bool on = Devices::isOnline(d.mac);
    const uint32_t seen = Devices::lastSeenMs(d.mac);
    const String seenText = join(T(DV_COL_SEEN), " ", on ? String(T(HI_NOW)) : !seen ? String("—")
                                 : join(fmtDur((millis() - seen) / 1000), " ", T(DV_AGO)));
    cat(p, "<details class=nr name=d><summary class=ln><span class=nm>", whoCell(d.mac, d.name), " ",
        tag(MODE_TEXT[d.mode], MODE_CLS[d.mode]), " ", tag(on ? T(HDR_ONLINE) : T(DV_OFFLINE), on ? "ok" : ""),
        subLine(d.mac, seenText), "</span><span class='btn gh s'>", T(DV_EDIT), "</span></summary>"
        "<form method=POST action='/devices/mode'>", hiddenMac(d.mac),
        field(T(DV_ACCESS), join("<select name=mode>", options(MODE_TEXT, 3, 0, d.mode), "</select>")),
        saveActions(), "</form><details><summary>", T(DV_RENAME), "</summary><form method=POST action='/devices/rename'>",
        hiddenMac(d.mac),
        field(T(DV_NAME), join("<input name=name maxlength=24 value='", esc(d.name), "'>")),
        saveActions(T(DV_RENAME), "g"), "</form></details><div class=actions>",
        postBtn("/devices/forget", T(DV_FORGET), "r ml", "mac", macStr(d.mac), T(DV_FORGET_CONFIRM)), "</div></details>");
  }
  p += "</div></section>";
}

static const ListUi &allowUi() {
  static const ListUi u{dns.allowList(), "/devices", "/devices", "", "allowlist", "p5-allowlist.txt"};
  return u;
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
  cat(p, card(countTitle(T(DV_ALLOWLIST), dns.allowList().size()).c_str(), " id=list"), "<p class=hint>",
      T(DV_ALLOWLIST_HINT), "</p>");
  cat(p, "<form method=POST action='/devices/add'>",
      field(T(DNS_DOMAINS), "<textarea name=domains rows=2 placeholder='example.com&#10;*.example.com'></textarea>"),
      saveActions(T(DV_ADD_BTN)), "</form>");
  listCard(p, allowUi());
  endPage(p);
}

// A POST route with a MAC. fn returns the message for the redirect, or nullptr when it sent the reply itself.
static void routeMac(const char *uri, const char *(*fn)(const uint8_t *mac)) {
  route(uri, HTTP_POST, [fn]() {
    uint8_t mac[6];
    if (!Devices::parseMac(server.arg("mac").c_str(), mac)) return redirectMsg("/devices", T(DV_MSG_BAD));
    if (const char *msg = fn(mac)) redirectMsg("/devices", msg);
  });
}

// Allow: remember with full access. Keep: remember without internet.
static const char *rememberMsg(const uint8_t *mac, uint8_t mode, const char *okMsg) {
  const bool ok = Devices::remember(mac, "", mode);
  return ok ? okMsg : Devices::findKnown(mac) >= 0 ? T(DV_MSG_SAVED) : T(DV_MSG_FULL);
}

static const char *handleMode(const uint8_t *mac) {
  const long mode = server.arg("mode").toInt();   // range check before the cast: 256 must not become 0
  return mode >= 0 && mode <= 255 && Devices::setMode(mac, (uint8_t)mode) ? T(DV_MSG_SAVED) : T(DV_MSG_BAD);
}

static const char *handleRename(const uint8_t *mac) {
  String n = server.arg("name");
  n.trim();
  if (n.length() > 96) {                          // 24 characters of up to 4 bytes
    sendError(T(WEB_TOO_LONG), "/devices");
    return nullptr;
  }
  return Devices::rename(mac, n.c_str()) ? T(DV_MSG_SAVED) : T(DV_MSG_BAD);
}

void registerDevicesPage() {
  route("/devices", HTTP_GET, handleDevices);
  routeMac("/devices/allow", [](const uint8_t *m) { return rememberMsg(m, Devices::NORMAL, T(DV_MSG_ALLOWED)); });
  routeMac("/devices/keep", [](const uint8_t *m) { return rememberMsg(m, Devices::NO_INTERNET, T(DV_MSG_KEPT)); });
  routeMac("/devices/kick", [](const uint8_t *m) { return Devices::kick(m) ? T(DV_MSG_KICKED) : T(DV_MSG_BAD); });
  routeMac("/devices/forget", [](const uint8_t *m) { return Devices::forget(m) ? T(DV_MSG_FORGOTTEN) : T(DV_MSG_BAD); });
  routeMac("/devices/mode", handleMode);
  routeMac("/devices/rename", handleRename);
  registerRuleList(allowUi());
}

}  // namespace Web

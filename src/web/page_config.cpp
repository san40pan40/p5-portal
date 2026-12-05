// Settings page (/config): known uplink networks (+ nearby scan), access point, panel password,
// system (firmware, OTA update, reboot). Each card is its own form; only the AP form restarts.
#include "web.h"
#include "log.h"
#include <WiFi.h>
#include <Update.h>        // OTA: writes the new firmware into the second app partition
#include "app_config.h"
#include "app_network.h"
#include "app_board.h"
#include "net_fetch.h"
#include "preset_lists.h"
#include "version_gen.h"
#include "parse_min.h"

using Config::settings;

namespace Web {

// Field: label text above its control (style.css .f)
static String field(I18n::Str text, const String &control) {
  String r;
  cat(r, "<label class=f><span>", I18n::t(text), "</span>", control, "</label>");
  return r;
}
static String checkbox(const char *name, bool on, const char *text) {
  String r;
  cat(r, "<label class=cb><input type=checkbox name=", name, " value=1", on ? " checked" : "", ">", text, "</label>");
  return r;
}

// Password input. It never carries the stored value. app.js adds a show/hide button.
static String passInput(const char *name, const char *extra) {
  String r;
  cat(r, "<input name=", name, " type=password autocomplete=new-password data-sh='", T(CF_SHOW_PASS), "'", extra, ">");
  return r;
}

// Stored password: a collapsed "Change password" block with the state tag on its line. app.js (data-x)
// disables the field while the block is closed and makes it required while it is open. Without JS
// the field is sent empty and the server keeps the stored password. .pf hides it for an open network.
static String passChange(const char *state, I18n::Str label, const char *name, const char *len) {
  String x(" data-x"), r;
  x += len;
  cat(r, "<details class=pf><summary>", T(CF_PASS_CHANGE), " ", tag(state), "</summary>",
      field(label, passInput(name, x.c_str())), "</details>");
  return r;
}

static const char IP_ATTR[] = " inputmode=decimal pattern='((25[0-5]|2[0-4]\\d|1?\\d?\\d)\\.){3}(25[0-5]|2[0-4]\\d|1?\\d?\\d)'";
static const char WIFI_LEN[] = " minlength=8 maxlength=63";

// Static IP block of a network form. Static on: the stored values. Static off on the active network:
// what DHCP gave us, so the user only ticks the box and saves. Else the stored values (can be empty).
static void staticFields(String &b, const Config::KnownNet &n, bool live) {
  const bool dhcp = live && !n.st.on;
  auto val = [dhcp](IPAddress a, IPAddress cur) {
    if (dhcp && (uint32_t)cur) a = cur;
    return (uint32_t)a ? a.toString() : String();
  };
  cat(b, "<details", n.st.on ? " open" : "", "><summary>", T(CF_STATIC_ADV), "</summary>",
      checkbox("st_on", n.st.on, T(CF_STATIC_ON)));
  String f;                                      // one input, wrapped by field()
  cat(f, "<input name=st_ip", IP_ATTR, " placeholder='192.168.1.53' value='", val(n.st.ip, WiFi.localIP()), "'>");
  b += field(I18n::CF_BOARD_IP, f);
  f = "";
  cat(f, "<input name=st_mask", IP_ATTR, " value='",
      val((uint32_t)n.st.mask ? n.st.mask : IPAddress(255, 255, 255, 0), WiFi.subnetMask()), "'>");
  b += field(I18n::CF_MASK, f);
  f = "";
  cat(f, "<input name=st_gw", IP_ATTR, " placeholder='192.168.1.1' value='", val(n.st.gw, WiFi.gatewayIP()), "'>");
  b += field(I18n::CF_GW, f);
  cat(b, "<p class=hint>", T(CF_STATIC_HINT1), "<code>", WiFi.macAddress(), "</code>", T(CF_STATIC_HINT2), "</p>",
      "<p class=hint>", T(CF_SECONDARY_HINT), "</p></details>");
}

static String saveActions() {
  String r;
  cat(r, "<div class=actions><button>", T(SAVE), "</button></div>");
  return r;
}

// Known networks card. Saved networks: one row each; the row opens its edit form (<details class=nr>).
// Below: the scan button and its results (a row opens a small add form), then the collapsed manual add form.
static void netsCard(String &b) {
  const Config::Settings &s = settings;
  const int8_t act = Net::activeNet();
  cat(b, card(T(CF_NETS_CARD), " id=nets"), "<div>");
  if (!s.netCount) cat(b, "<p class=hint>", T(CF_NETS_NONE), "</p>");
  for (uint8_t i = 0; i < s.netCount; i++) {
    const Config::KnownNet &n = s.nets[i];
    const bool live = i == act && Net::staConnected();
    const String id = String(i);
    // Summary = the row: name + state tags, address below, Edit (only Edit opens the form, style.css).
    // All network forms share name=n: opening one closes the others.
    // Delete is in the form, apart from Save; it submits the hidden form #ndN by its form= attribute.
    cat(b, "<details class=nr name=n><summary class=ln><span class=nm><b>", esc(n.ssid), "</b> ");
    if (live) cat(b, tag(T(CF_NET_CONNECTED), "ok"), " ");
    if (Net::inScan(n.ssid.c_str())) cat(b, tag(T(CF_NET_IN_RANGE)), " ");
    if (!live && Net::failReason() && Net::failIsPass(Net::failReason()) && n.ssid == Net::failSsid())
      cat(b, tag(T(CF_NET_BADPASS), "bad"), " ");
    if (n.st.on) b += tag(T(CF_NET_STATIC));
    cat(b, "<br><small class=mut>");
    if (n.st.on) b += n.st.ip.toString(); else b += T(CF_NET_DHCP);
    cat(b, "</small></span><span class='btn gh s'>", T(CF_NET_EDIT), "</span></summary><form method=POST action='/net/save'>"
        "<input type=hidden name=i value=", id, "><input type=hidden name=os value='", esc(n.ssid), "'>",
        checkbox("open", !n.pass.length(), T(CF_NET_OPEN)),
        passChange(n.pass.length() ? T(CF_PASS_SAVED) : T(CF_PASS_NONE), I18n::CF_AP_PASS, "pass", WIFI_LEN));
    staticFields(b, n, live);
    cat(b, "<div class=actions><button>", T(SAVE), "</button><button form=nd", id, " class='r ml'>",
        T(CF_NET_DELETE), "</button></div></form><form hidden id=nd", id, " method=POST action='/net/del' data-confirm='",
        esc(T(CF_NET_DEL_CONFIRM)), "'><input type=hidden name=i value=", id, "><input type=hidden name=os value='",
        esc(n.ssid), "'></form></details>");
    flushPage(b, 1000);
  }
  cat(b, "</div><div class=actions>", postBtn("/net/scan", T(CF_SCAN_BTN)), "</div>");
  flushPage(b);

  // Nearby networks: the scan runs in the background, the page refreshes itself until it is done
  if (server.hasArg("scan")) {
    cat(b, "<h3 id=scan class=sub>", T(CF_SCAN_CARD), "</h3>");
    if (Net::scanning()) {
      cat(b, "<p class=hint>", T(CF_SCANNING), "</p>");
    } else {
      uint8_t cnt, shown = 0;
      const Net::Seen *seen = Net::seen(cnt);
      b += "<div>";
      for (uint8_t k = 0; k < cnt; k++) {
        const Net::Seen &a = seen[k];
        if (!a.ssid[0]) continue;
        bool dup = false;                          // one row per SSID (the strongest BSSID comes first)
        for (uint8_t j = 0; j < k && !dup; j++) dup = !strcmp(seen[j].ssid, a.ssid);
        if (dup) continue;
        shown++;
        String info;
        cat(info, "<span class=nm><b>", esc(a.ssid), "</b> <small class='", rssiClass(a.rssi), "'>", a.rssi, " dBm</small> ");
        if (a.open) info += tag(T(CF_SCAN_OPEN)); else info += "&#128274;";
        info += "</span>";
        if (Net::knownIndex(a.ssid) >= 0) {
          cat(b, "<div class='nr ln'>", info, tag(T(CF_NET_KNOWN), "ok"), "</div>");
        } else {
          // Add form for this network only: the password (open network: none), then Save
          cat(b, "<details class=nr name=n><summary class=ln>", info, "<span class='btn gh s'>", T(CF_SCAN_ADD),
              "</span></summary><form method=POST action='/net/save'><input type=hidden name=ssid value='", esc(a.ssid), "'>");
          if (a.open) b += "<input type=hidden name=open value=1>";
          else b += field(I18n::CF_AP_PASS, passInput("pass", " required minlength=8 maxlength=63"));
          cat(b, saveActions(), "</form></details>");
        }
        flushPage(b, 1000);
      }
      if (!shown) cat(b, "<p class=hint>", T(LIST_NOTHING_FOUND), "</p>");
      b += "</div>";
    }
  }
  flushPage(b);

  // Manual add (rare): collapsed. "Open network" hides the password field (style.css .pf), app.js disables it.
  static const Config::KnownNet EMPTY;
  cat(b, "<details name=n><summary>", T(CF_NET_ADD), "</summary><form method=POST action='/net/save'>",
      field(I18n::CF_NET_SSID, "<input name=ssid required maxlength=32>"),
      "<label class='f pf'><span>", T(CF_AP_PASS), "</span>", passInput("pass", " required data-x minlength=8 maxlength=63"),
      "</label>", checkbox("open", false, T(CF_NET_OPEN)));
  staticFields(b, EMPTY, false);
  cat(b, saveActions(), "</form></details></section>");
  flushPage(b);
}

// ---------------------------------------------------------------- online update (GitHub releases)
// NetFetch runs the HTTPS job in its own task; the page shows its status, app.js polls /api/update
// while a job runs (#fw[data-r]) and reloads when it ends. #fwr (installed) is submitted by app.js.

// Leading "v1.2.3" of a version as major * 1000000 + minor * 1000 + patch (the same as FW_VER_NUM);
// a suffix ("-dirty", "-3-gabc") is ignored. 0 for anything without a tag ("4dc7444", "dev").
static uint32_t parseVer(const char *v) {
  uint32_t n[3];
  if (*v == 'v' || *v == 'V') v++;
  const int used = ParseMin::ver3(v, n);
  if (!used) return 0;
  if (v[used] && v[used] != '-' && v[used] != '+') return 0;
  return n[0] * 1000000 + n[1] * 1000 + n[2];
}

// 1 = latest is newer, 0 = same, 2 = older, -1 = not comparable (install is offered anyway).
// Same numbers: a pre-release build ("v0.3.0-rc1") is older than the release. A build after the tag
// ("v0.2.0-4-gabc" or "-dirty") is newer. A plain release is the same.
static int fwNewer(const char *latest) {
  const uint32_t a = parseVer(latest);
  if (!a || !FW_VER_NUM) return -1;
  if (a != FW_VER_NUM) return a > FW_VER_NUM ? 1 : 2;
  return FW_IS_PRERELEASE ? 1 : FW_IS_RELEASE ? 0 : 2;
}

static NetFetch::Status s_fw;                    // the last firmware job (check / install); the NetFetch task writes it

// Returns true when the block shows the primary Install button
static bool fwBlock(String &b) {
  using namespace NetFetch;
  const Status st = s_fw;                        // snapshot; preset list jobs are on the DNS page
  const bool run = st.state == RUNNING, inst = st.job == JOB_FW_INSTALL;
  bool offer = false;
  cat(b, "<div id=fw", run ? " data-r=1>" : ">");
  if (run && inst) {
    cat(b, "<p class=hint>", T(FW_INSTALLING), "<b data-p>", st.progress, "%</b></p>");
  } else if (run) {
    cat(b, "<p class=hint>", T(FW_CHECKING), "</p>");
  } else if (st.state == DONE && inst) {
    cat(b, "<p class=ok>", T(FW_INSTALLED), "</p><form id=fwr method=POST action='/reboot'><button>",
        T(ST_REBOOT), "</button></form>");
  } else if (st.state == DONE && !st.latest[0]) {
    cat(b, "<p class=hint>", T(FW_NO_REL), "</p>");
  } else if (st.state == DONE) {
    const int nw = fwNewer(st.latest);
    cat(b, "<p class=hint>", T(FW_LATEST), "<b>", esc(st.latest), "</b> ");
    if (nw == 1) b += tag(T(FW_NEWER), "warn");
    else if (nw == 0) b += tag(T(FW_UPTODATE), "ok");
    else if (nw == 2) b += tag(T(FW_OLDER));
    b += "</p>";
    offer = nw == 1 || nw == -1;
    if (offer)
      cat(b, "<div class=actions>", postBtn("/fw/install", T(FW_INSTALL_BTN), "", nullptr, "", T(FW_INSTALL_CONFIRM)), "</div>");
  } else if (st.state == FAILED) {
    String why;
    if (inst) cat(why, T(OTA_FAIL), fetchErrText(st), T(OTA_OLD_RUNS));
    else cat(why, T(FW_CHECK_FAIL), fetchErrText(st));
    cat(b, "<p class=bad>", esc(why), "</p>");
  }
  b += "</div>";
  return offer;
}

// A new image waits for its check (main.cpp): IDF refuses an update until then
static String verifyText(uint32_t s) {
  String r;
  cat(r, T(FW_VERIFYING), s, T(FW_VERIFYING_S));
  return r;
}

static void fwStart(NetFetch::Job job) {
  if (uint32_t w = verifyWaitSec()) return sendError(verifyText(w), "/config");
  // Other refusals (low RAM...) are kept in the status and shown in the System card
  const NetFetch::Err e = NetFetch::start(job, &s_fw);
  if (e == NetFetch::E_BUSY)   return sendError(T(FW_E_BUSY), "/config");
  if (e == NetFetch::E_NO_TAG) return sendError(T(FW_E_NO_TAG), "/config");
  redirect("/config#sys");
}
static void handleFwCheck()   { fwStart(NetFetch::JOB_FW_CHECK); }
static void handleFwInstall() { fwStart(NetFetch::JOB_FW_INSTALL); }

// GET /api/update (polled by app.js): state (idle|run|done|fail) and progress of the last firmware job,
// bl = preset list state code, blp = progress of the list download
static void handleApiUpdate() {
  static const char *const STATE[] = {"idle", "run", "done", "fail"};
  const PresetLists::Info l = PresetLists::info();
  char j[96];
  snprintf(j, sizeof(j), "{\"state\":\"%s\",\"progress\":%u,\"bl\":%u,\"blp\":%u}", STATE[s_fw.state],
           (unsigned)s_fw.progress, (unsigned)PresetLists::stateCode(), (unsigned)l.progress);
  server.send(200, "application/json", j);
}

static void handleConfig() {
  const Config::Settings &s = settings;
  // While a scan runs the page reloads itself until the results are in
  const bool scanning = server.hasArg("scan") && Net::scanning();
  // The refresh URL changes each time: a reload to the same URL + #fragment would not load the page again
  char head[80] = "";
  if (scanning) snprintf(head, sizeof(head), "<meta http-equiv=refresh content='2;url=/config?scan=%lu#scan'>", millis());
  beginPage(T(MENU_SETTINGS), "/config", 200, head);
  String b;
  b.reserve(1200);                               // one buffer, reused for every card
  netsCard(b);
  b += "<div class=cols>";
  flushPage(b);

  String f;                                      // one input, wrapped by field()
  cat(b, card(T(CF_AP_CARD)), "<form method=POST action='/save/ap' data-confirm='", esc(T(CF_AP_CONFIRM)), "'>");
  cat(f, "<input name=ap_ssid minlength=1 maxlength=32 required value='", esc(s.apSsid), "'>");
  cat(b, field(I18n::CF_AP_SSID, f), passChange(T(CF_PASS_SAVED), I18n::CF_AP_PASS, "ap_pass", WIFI_LEN),
      "<p class=hint>", T(CF_SAVE_HINT), "</p><div class=actions><button>", T(CF_SAVE_BTN), "</button></div></form>");
  b += "</section>";
  flushPage(b);
  // Login and password first (the hint says: change them before the login is on), the switch below
  f = "";
  cat(f, "<input name=web_user minlength=1 maxlength=32 required value='", esc(s.webUser), "'>");
  cat(b, card(T(CF_WEB_CARD), " id=web"), "<form method=POST action='/save/web'>", field(I18n::CF_WEB_USER, f),
      passChange(T(CF_PASS_SAVED), I18n::CF_WEB_PASS, "web_pass", " minlength=1 maxlength=64"), "<p class=hint>",
      T(CF_WEB_HINT), "</p>", saveActions(), "</form>");
  if (!s.webAuth) cat(b, "<p class=hint>", T(WEB_OPEN_WARN), "</p>");   // only here, not as a banner
  cat(b, toggleRow(T(CF_WEB_AUTH), s.webAuth, "/save/web/auth", T(CF_WEB_AUTH_HINT)), "</section>");
  flushPage(b);

  // System: firmware info, OTA (file upload form), reboot, password recovery
  cat(b, card(T(CF_SYS_CARD), " id=sys"), "<p class=hint>", T(CF_OTA_BUILD), "<b>" FW_VERSION "</b> (" __DATE__ ")",
      T(CF_OTA_FREE), ESP.getFreeSketchSpace() / 1024, T(ST_KB), ".</p>",
      toggleRow(T(CF_LED), s.led, "/save/led", T(CF_LED_HINT)));
  // Transmit power: its own form, it applies at once without a restart
  {
    static const I18n::Str TXP_TEXT[] = {I18n::CF_TXP_NORMAL, I18n::CF_TXP_AUTO, I18n::CF_TXP_LOW};
    b += "<form method=POST action='/save/txp'>";
    String sel = "<select name=txp>";
    for (uint8_t i = 0; i < 3; i++)
      cat(sel, "<option value=", i, s.txPower == i ? " selected>" : ">", I18n::t(TXP_TEXT[i]));
    sel += "</select>";
    // Power in use: dBm and mW, the limit of the chip, and the mode. The quarter-dBm value is rounded to a whole dBm for the table.
    static const uint8_t MW[] = {1, 1, 2, 2, 3, 3, 4, 5, 6, 8, 10, 13, 16, 20, 25, 32, 40, 50, 63, 79, 100};
    const int8_t q = Net::txPowerQ();
    const int dbm = constrain((q + 2) / 4, 0, 20);
    String now;
    cat(now, q / 4, q % 4 ? ".5" : "", " dBm (", MW[dbm], " mW)", T(CF_TXP_OF), "20 dBm · ", I18n::t(TXP_TEXT[s.txPower]));
    cat(b, field(I18n::CF_TXP, sel), "<p class=hint>", T(CF_TXP_HINT), "</p><table>", row(T(CF_TXP_NOW), now),
        "</table><div class=actions><button class=g>", T(SAVE), "</button></div></form>");
  }
  // Log level: its own form, it applies at once
  {
    static const I18n::Str LV_TEXT[] = {I18n::CF_LOGLV_E, I18n::CF_LOGLV_W, I18n::CF_LOGLV_I};
    String sel = "<select name=lv>";
    for (uint8_t i = 1; i <= 3; i++) cat(sel, "<option value=", i, s.logLevel == i ? " selected>" : ">", I18n::t(LV_TEXT[i - 1]));
    cat(b, "<form method=POST action='/save/loglv'>", field(I18n::CF_LOGLV, sel + "</select>"), "<p class=hint>",
        T(CF_LOGLV_HINT), "</p><div class=actions><button class=g>", T(SAVE), "</button></div></form>");
  }
  // Actions: Check for updates (primary unless Install is offered), Restart apart on the right.
  // The manual file upload and the password recovery are rare: collapsed.
  const bool inst = fwBlock(b);
  b += "<div class=actions>";
  if (!NetFetch::busy()) b += postBtn("/fw/check", T(FW_CHECK_BTN), inst ? "g" : "");
  cat(b, postBtn("/reboot", T(ST_REBOOT), "r ml", nullptr, "", T(ST_REBOOT_CONFIRM)), "</div><details><summary>",
      T(CF_OTA_CARD), "</summary><form method=POST action='/update' enctype='multipart/form-data' "
      "onsubmit=\"this.querySelector('button').disabled=true;this.querySelector('span').textContent='",
      T(CF_OTA_UPLOADING), "'\"><div class=row><input type=file name=fw accept='.bin' required><button class=g>",
      T(CF_OTA_BTN), "</button><span class=hint></span></div><p class=hint>", T(CF_OTA_HINT), "</p></form></details>",
      "<details><summary>", T(CF_FORGOT_CARD), "</summary><p class=hint>", T(CF_FORGOT_1), "<code>",
      Config::DEFAULT_AP_SSID, "</code> / <code>", Config::DEFAULT_AP_PASS, "</code>", T(CF_FORGOT_2),
      "</p><p class=hint>", T(CF_FORGOT_3), "</p></details></section></div>");
  endPage(b);
}

// ---------------------------------------------------------------- known networks
// Password rules: "open" = no password. Else a non-empty "pass" is the new password; an empty or
// missing one keeps the stored password (the "Change password" block was closed or JS is off).
// The result must have 8-63 characters, so a new network needs "pass" or "open".
static void handleNetSave() {
  Config::Settings &s = settings;
  if (Config::netsReadOnly()) return sendError(T(CF_NET_READONLY), "/config");
  String ssid = server.arg("ssid"), pass = server.arg("pass"), si = server.arg("i");
  const bool open = server.hasArg("open");

  // Editing: the index must still point at the network the page showed (the list may have changed).
  // An edit does not change the SSID.
  int i = si.length() ? si.toInt() : -1;
  if (si.length() && (i < 0 || i >= s.netCount || s.nets[i].ssid != server.arg("os")))
    return sendError(T(CF_NET_STALE), "/config");
  if (i >= 0) ssid = s.nets[i].ssid;

  // The SSID is used as typed (spaces are valid in a network name); only blank is rejected
  String blank = ssid;
  blank.trim();
  if (!blank.length() || ssid.length() > 32) return sendError(T(CF_ERR_STA), "/config");

  const int dup = Net::knownIndex(ssid.c_str());
  // A known SSID added again: update only its password. The add form must not erase its static IP.
  const bool keepSt = i < 0 && dup >= 0;
  if (i < 0) i = dup;
  if (open) pass = "";
  else if (!pass.length() && i >= 0) pass = s.nets[i].pass;
  if (!open && (pass.length() < 8 || pass.length() > 63)) return sendError(T(CF_ERR_STA), "/config");
  if (i < 0 && s.netCount >= Config::MAX_NETS) return sendError(T(CF_NETS_FULL), "/config");

  // Static IP: parse into a temporary; switched on only if valid
  Config::StaticIp st;
  st.on = server.hasArg("st_on");
  String sIp = server.arg("st_ip"), sMask = server.arg("st_mask"), sGw = server.arg("st_gw");
  sIp.trim(); sMask.trim(); sGw.trim();
  String err = Config::checkStatic(sIp, sMask, sGw, st);
  if (st.on && err.length()) return sendError(err, "/config");

  const bool force = i >= 0 && i == Net::activeNet();   // the uplink in use was edited: reconnect
  if (i < 0) {
    i = s.netCount++;
    s.nets[i] = Config::KnownNet();
  }
  Config::KnownNet &n = s.nets[i];
  n.pass = pass;
  n.ssid = ssid;
  if (!keepSt) n.st = st;
  Config::save();
  Net::reselect(force);
  redirectMsg("/config", T(CF_NET_SAVED) + ssid);
}

static void handleNetDel() {
  Config::Settings &s = settings;
  if (Config::netsReadOnly()) return sendError(T(CF_NET_READONLY), "/config");
  String si = server.arg("i");
  int i = si.toInt();
  // The index must still point at the network the page showed (the list may have changed)
  if (!si.length() || i < 0 || i >= s.netCount || s.nets[i].ssid != server.arg("os"))
    return sendError(T(CF_NET_STALE), "/config");
  String name = s.nets[i].ssid;
  for (uint8_t j = i; j + 1 < s.netCount; j++) s.nets[j] = s.nets[j + 1];
  s.nets[--s.netCount] = Config::KnownNet();
  Config::save();
  Net::reselect();
  redirectMsg("/config", T(CF_NET_DELETED) + name);
}

static void handleNetScan() {
  Net::startScan();
  redirect("/config?scan=1#scan");
}

// ---------------------------------------------------------------- AP and panel password
// Validate BEFORE saving, so we never store settings the AP cannot start with
static void handleSaveAp() {
  Config::Settings &s = settings;
  String ssid = server.arg("ap_ssid"), pass = server.arg("ap_pass");
  const bool setPass = pass.length();              // empty or no field = keep the stored password
  ssid.trim();
  if (!Config::validApConfig(ssid, setPass ? pass : s.apPass)) return sendError(T(CF_ERR_AP), "/config");
  const bool changed = ssid != s.apSsid || setPass;
  s.apSsid = ssid;
  if (setPass) s.apPass = pass;
  Config::save();
  sendRestartPage(T(CF_SAVED), changed ? ssid : String());
}

// Transmit power: saved and applied at once, no restart
static void handleSaveTxp() {
  const long v = server.arg("txp").toInt();
  if (v < Config::TXP_NORMAL || v > Config::TXP_LOW) return redirect("/config");
  settings.txPower = v;
  Config::saveTxPower();
  Net::applyTxPower();
  redirectMsg("/config", T(CF_SAVED));
}

// Log level: saved and applied at once, no restart
static void handleSaveLogLevel() {
  const long v = server.arg("lv").toInt();
  if (v < Log::ERR || v > Log::INFO) return redirect("/config");
  settings.logLevel = v;
  Log::level = v;
  Config::saveLogLevel();
  redirectMsg("/config", T(CF_SAVED));
}

// Login and password. An empty or missing password keeps the current one. A ':' cannot be in a Basic Auth login.
static void handleSaveWeb() {
  Config::Settings &s = settings;
  String user = server.arg("web_user"), pass = server.arg("web_pass");
  const bool setPass = pass.length();
  if (!user.length() || user.length() > 32 || user.indexOf(':') >= 0 || pass.length() > 64)
    return sendError(T(CF_ERR_WEB), "/config#web");
  s.webUser = user;
  if (setPass) s.webPass = pass;
  Config::save();
  redirectMsg("/config", T(CF_SAVED));
}

// Status LED switch: applies at once (Board::loop reads the setting)
static void handleLed() {
  settings.led = !settings.led;
  finishToggle("/config", settings.led, T(CF_LED_ON), T(CF_LED_OFF));
}

// Login switch. After "on" the browser asks for the login on the next page.
static void handleWebAuth() {
  settings.webAuth = !settings.webAuth;
  finishToggle("/config", settings.webAuth, T(CF_AUTH_ON), T(CF_AUTH_OFF));
}

// ---------------------------------------------------------------- OTA
// The file arrives in chunks (routeUpload), then done() sends the reply. begin() runs only after the
// access check, so a foreign file can never get flashed. end() runs only if begin() started Update.
struct OtaUpload : Upload {
  String err;
  bool wait = false;                              // refused: the running image is not checked yet
  bool led = false;                               // this upload set the purple LED (the online install may own it)
  void ledOff() {
    if (led) Board::setActivity(Board::IDLE);
    led = false;
  }
  bool begin() override {
    err = "";
    if (uint32_t w = verifyWaitSec()) { err = verifyText(w); wait = true; return false; }
    wait = false;
    if (NetFetch::busy()) { err = T(FW_E_BUSY); return false; }   // an online update may be writing
    LOGI("ota", "start: %s", server.upload().filename.c_str());
    Board::setActivity(Board::UPDATE);
    led = true;
    if (Update.begin(UPDATE_SIZE_UNKNOWN)) {
      NetFetch::markReset();                      // only after begin(): a refused upload must not reset a running one
      return true;
    }
    err = Update.errorString();
    ledOff();
    return false;
  }
  void data(const uint8_t *buf, size_t len) override {
    NetFetch::markFeed(buf, len);
    if (!err.length() && Update.write((uint8_t *)buf, len) != len) err = Update.errorString();
  }
  void end(bool aborted) override {
    if (err.length()) Update.abort();             // a write failed
    else if (aborted) { Update.abort(); err = T(OTA_ABORTED); }   // no done() follows an abort
    // end(true): verify the image and mark the new partition as the boot partition
    else if (!Update.end(true)) err = Update.errorString();
    else if (!NetFetch::imageIsOurs()) err = T(FW_E_NOT_P5);   // the boot partition stays the running one
    else LOGI("ota", "written %u bytes", (unsigned)server.upload().totalSize);
    if (aborted) ledOff();
  }
  size_t maxBytes() override { return ESP.getFreeSketchSpace(); }   // the size of the new app partition
  void done() override {
    ledOff();
    const String e = err;
    err = "";
    if (wait) { wait = false; return sendError(e, "/config"); }
    if (e.length() || !Update.isFinished())
      return sendError(T(OTA_FAIL) + (e.length() ? e : String(T(OTA_NO_FILE))) + T(OTA_OLD_RUNS), "/config");
    sendRestartPage(T(OTA_OK));
  }
};
static OtaUpload s_ota;

void registerConfigPage() {
  route("/config",   HTTP_ANY,  handleConfig);
  route("/net/save", HTTP_POST, handleNetSave);
  route("/net/del",  HTTP_POST, handleNetDel);
  route("/net/scan", HTTP_POST, handleNetScan);
  route("/save/ap",  HTTP_POST, handleSaveAp);
  route("/save/txp", HTTP_POST, handleSaveTxp);
  route("/save/loglv", HTTP_POST, handleSaveLogLevel);
  route("/save/web", HTTP_POST, handleSaveWeb);
  route("/save/web/auth", HTTP_POST, handleWebAuth);
  route("/save/led",      HTTP_POST, handleLed);
  routeUpload("/update", s_ota);
  route("/fw/check",   HTTP_POST, handleFwCheck);
  route("/fw/install", HTTP_POST, handleFwInstall);
  route("/api/update", HTTP_GET,  handleApiUpdate);
}

}  // namespace Web

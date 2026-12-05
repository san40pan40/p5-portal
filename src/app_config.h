#pragma once
/*
 * Config — persistent settings stored in NVS (non-volatile storage), plus the rules that
 * validate them. The same validation is used for values loaded from NVS and for values
 * submitted from the web form, so a bad value can never stop the access point from starting.
 */
#include <Arduino.h>
#include <IPAddress.h>

namespace Config {

// Factory defaults (first boot and after a password reset)
extern const char *const DEFAULT_AP_SSID;
extern const char *const DEFAULT_AP_PASS;
extern const char *const DEFAULT_WEB_USER;   // "admin"
extern const char *const DEFAULT_WEB_PASS;   // "admin"

// Our own access point network
constexpr uint32_t AP_IP_U32   = 0x0104A8C0;   // 192.168.4.1 as an IPAddress uint32 (first byte lowest)
constexpr uint32_t AP_MASK_U32 = 0x00FFFFFF;   // 255.255.255.0
extern const IPAddress AP_IP;       // 192.168.4.1 — also the panel and DNS address for AP clients
extern const IPAddress AP_MASK;
extern const IPAddress DHCP_START;
constexpr uint8_t AP_MAX_CLIENTS = 8;   // the DHCP server has 8 leases

// Fixed address in the router's network, so the router can use the board as its DNS server
struct StaticIp {
  bool      on = false;
  IPAddress ip, mask, gw;
};

// One known uplink network (home Wi-Fi) with its own optional static address
struct KnownNet {
  String   ssid, pass;
  StaticIp st;
};
constexpr uint8_t MAX_NETS = 5;

// Wi-Fi transmit power (NVS "txp"). One radio serves the AP and the uplink, so it applies to both.
enum TxPower : uint8_t { TXP_NORMAL = 0, TXP_AUTO = 1, TXP_LOW = 2 };

struct Settings {
  String   apSsid, apPass;    // our access point
  KnownNet nets[MAX_NETS];    // uplink networks; netCount == 0 = do not connect
  uint8_t  netCount = 0;
  bool     webAuth = false;   // web panel asks for a login (HTTP Basic Auth)
  String   webUser, webPass;  // panel login and password (never empty)
  uint8_t  txPower = TXP_AUTO; // TxPower
  bool     led = true;        // status LED on (off: dark 30 s after boot)
};

extern Settings settings;

void load();          // read settings from NVS (invalid values fall back to defaults)
void loadDns();       // apply DNS / anti-bypass settings — call after dns.begin()
void save();          // write everything (including DNS state) to NVS
void resetPasswords();// AP name/password to defaults, panel login off and admin / admin
bool presetListOn();   // the preset list "p5" is on (NVS "bl")
void setPresetListOn(bool on);
size_t loadDevices(uint8_t *buf, size_t max);       // NVS "devs" blob; returns its length, 0 = none
void saveDevices(const uint8_t *buf, size_t len);
void saveLogLevel();   // write only Log::level
// On/off switches: write one key, not the whole settings
enum Flag : uint8_t { F_DNS_ON, F_SAFE, F_GUARD_ON, F_GUARD_DOH, F_LED, F_WEB_AUTH };
void saveFlag(Flag f, bool on);
void saveTxPower();    // write only settings.txPower (applies without a restart)

// ---- Validation (shared by NVS loading and the web form) ----
bool sameNet(IPAddress a, IPAddress b, IPAddress mask);
bool netsReadOnly();   // the saved networks use a newer format: do not edit
// In the AP subnet (an IPAddress converts to uint32_t). Lock-free: safe in the Wi-Fi RX hook.
inline bool inApSubnet(uint32_t ip) { return ((ip ^ AP_IP_U32) & AP_MASK_U32) == 0; }
inline bool apHost(uint32_t ip) { return ip && inApSubnet(ip); }
bool validApConfig(const String &ssid, const String &pass);
// Parses the strings into out. Returns an error message, or "" if the address is usable.
String checkStatic(const String &ip, const String &mask, const String &gw, StaticIp &out);
String checkStatic(const StaticIp &st);   // same checks on already parsed addresses

}  // namespace Config

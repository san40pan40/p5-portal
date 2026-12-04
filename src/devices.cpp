#include "devices.h"
#include <atomic>
#include <esp_wifi.h>
#include <esp_netif.h>
#include <WiFi.h>
#include "app_config.h"
#include "log.h"

namespace Devices {

static constexpr uint32_t REFRESH_MS = 5000;

static Known    s_known[MAX_KNOWN];
static uint8_t  s_knownN = 0;
static Client   s_cli[ESP_WIFI_MAX_CONN_NUM];
static uint8_t  s_cliN = 0;
static uint32_t s_last = 0;
static std::atomic<uint8_t> s_ipMode[256];   // by the last IP byte; written by loopTask only

static void save() {
  uint8_t buf[DevBlob::MAX_BLOB];
  const size_t n = DevBlob::build(s_known, s_knownN, buf);
  Config::saveDevices(buf, n);
}

// Join of the Wi-Fi station list (MAC, signal) and the DHCP leases (IP), then the mode table
static void refresh() {
  Client old[ESP_WIFI_MAX_CONN_NUM];
  const uint8_t oldN = s_cliN;
  memcpy(old, s_cli, sizeof(old));
  s_cliN = 0;
  wifi_sta_list_t sl;
  if (esp_wifi_ap_get_sta_list(&sl) == ESP_OK && sl.num > 0) {
    esp_netif_pair_mac_ip_t pairs[ESP_WIFI_MAX_CONN_NUM];
    const int n = sl.num > ESP_WIFI_MAX_CONN_NUM ? ESP_WIFI_MAX_CONN_NUM : sl.num;
    for (int i = 0; i < n; i++) {
      memcpy(pairs[i].mac, sl.sta[i].mac, 6);
      pairs[i].ip.addr = 0;
    }
    esp_netif_dhcps_get_clients_by_mac(WiFi.AP.netif(), n, pairs);
    for (int i = 0; i < n; i++) {
      Client &c = s_cli[s_cliN++];
      memcpy(c.mac, sl.sta[i].mac, 6);
      c.ip = pairs[i].ip.addr;
      c.rssi = sl.sta[i].rssi;
      c.sinceMs = millis();
      for (uint8_t k = 0; k < oldN; k++)
        if (!memcmp(old[k].mac, c.mac, 6)) c.sinceMs = old[k].sinceMs;
    }
  }
  for (auto &m : s_ipMode) m.store(0, std::memory_order_relaxed);
  for (uint8_t i = 0; i < s_cliN; i++) {
    if (!s_cli[i].ip) continue;
    const int k = findKnown(s_cli[i].mac);
    // A client without a record is new: it has no internet until the user allows it
    s_ipMode[s_cli[i].ip >> 24].store(k >= 0 ? s_known[k].mode : (uint8_t)NO_INTERNET, std::memory_order_relaxed);
  }
}

void begin() {
  uint8_t buf[DevBlob::MAX_BLOB];
  const size_t len = Config::loadDevices(buf, sizeof(buf));
  s_knownN = (uint8_t)DevBlob::parse(buf, len, s_known, MAX_KNOWN);
  if (len && !s_knownN) LOGW("dev", "stored device list is unreadable - ignoring it");
  LOGI("dev", "%u remembered devices", (unsigned)s_knownN);
}

void loop() {
  if (millis() - s_last < REFRESH_MS) return;
  s_last = millis();
  refresh();
}

uint8_t knownCount() { return s_knownN; }
const Known &known(uint8_t i) { return s_known[i]; }

int findKnown(const uint8_t *mac) {
  for (uint8_t i = 0; i < s_knownN; i++)
    if (!memcmp(s_known[i].mac, mac, 6)) return i;
  return -1;
}

static void setName(Known &k, const char *name) {
  memset(k.name, 0, sizeof(k.name));
  strlcpy(k.name, name, sizeof(k.name));
}

bool remember(const uint8_t *mac, const char *name) {
  if (s_knownN >= MAX_KNOWN || findKnown(mac) >= 0) return false;
  Known &k = s_known[s_knownN++];
  memset(&k, 0, sizeof(k));
  memcpy(k.mac, mac, 6);
  setName(k, name);
  save();
  refresh();
  return true;
}

bool rename(const uint8_t *mac, const char *name) {
  const int i = findKnown(mac);
  if (i < 0) return false;
  setName(s_known[i], name);
  save();
  return true;
}

bool forget(const uint8_t *mac) {
  const int i = findKnown(mac);
  if (i < 0) return false;
  memmove(&s_known[i], &s_known[i + 1], (s_knownN - i - 1) * sizeof(Known));
  s_knownN--;
  save();
  refresh();
  return true;
}

bool setMode(const uint8_t *mac, uint8_t mode) {
  const int i = findKnown(mac);
  if (i < 0 || mode > DevBlob::MODE_MAX) return false;
  s_known[i].mode = mode;
  save();
  refresh();
  return true;
}

bool parseMac(const char *s, uint8_t *mac) {
  unsigned v[6];
  char tail;
  if (sscanf(s, "%2x:%2x:%2x:%2x:%2x:%2x%c", &v[0], &v[1], &v[2], &v[3], &v[4], &v[5], &tail) != 6) return false;
  for (int i = 0; i < 6; i++) mac[i] = (uint8_t)v[i];
  return true;
}

uint8_t clientCount() { return s_cliN; }
const Client &client(uint8_t i) { return s_cli[i]; }

bool kick(const uint8_t *mac) {
  wifi_sta_list_t sl;
  if (esp_wifi_ap_get_sta_list(&sl) != ESP_OK) return false;
  for (int i = 0; i < sl.num; i++) {
    if (memcmp(sl.sta[i].mac, mac, 6)) continue;
    uint16_t aid = 0;
    if (esp_wifi_ap_get_sta_aid(mac, &aid) != ESP_OK || !aid) return false;
    return esp_wifi_deauth_sta(aid) == ESP_OK;
  }
  return false;
}

// Only addresses in the AP subnet map to a device
static int slotForIp(uint32_t ip) {
  if (!ip || (ip & 0x00FFFFFF) != ((uint32_t)Config::AP_IP & 0x00FFFFFF)) return -1;
  for (uint8_t i = 0; i < s_cliN; i++) {
    if (s_cli[i].ip != ip) continue;
    return findKnown(s_cli[i].mac);
  }
  return -1;
}

const char *nameForIp(uint32_t ip) {
  const int k = slotForIp(ip);
  return k >= 0 && s_known[k].name[0] ? s_known[k].name : nullptr;
}

uint8_t modeForIp(uint32_t ip) {
  if (!ip || (ip & 0x00FFFFFF) != ((uint32_t)Config::AP_IP & 0x00FFFFFF)) return 0;
  return s_ipMode[ip >> 24].load(std::memory_order_relaxed);
}

}  // namespace Devices

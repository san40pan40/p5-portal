#include "anti_bypass.h"
#include "ring.h"
#include "devices.h"
#include "dhcp_min.h"
#include "app_config.h"
#include <WiFi.h>
#include <esp_netif.h>
#include <esp_private/wifi.h>   // esp_wifi_internal_reg_rxcb, esp_wifi_internal_free_rx_buffer
#include <iterator>             // std::size

namespace AntiBypass {

// Well-known public DoH servers (Google, Cloudflare, Quad9, AdGuard, OpenDNS)
static const uint8_t DOH_IPS[][4] = {
  {8, 8, 8, 8},     {8, 8, 4, 4},          {1, 1, 1, 1},     {1, 0, 0, 1},
  {9, 9, 9, 9},     {149, 112, 112, 112},  {94, 140, 14, 14}, {94, 140, 15, 15},
  {208, 67, 222, 222}, {208, 67, 220, 220},
};
static const int DOH_COUNT = std::size(DOH_IPS);

static constexpr uint32_t s_apIp = Config::AP_IP_U32;   // a plain constant: the RX hook calls no function
static uint32_t      s_dohIps[DOH_COUNT];
static esp_netif_t  *s_netif = nullptr;
static volatile bool s_enabled = true;
static volatile bool s_blockDohIps = false;
static volatile uint32_t s_cnt53 = 0, s_cnt853 = 0, s_cntDoh = 0;

// The log is written from the Wi-Fi driver task and read by the web server — hence the lock
static portMUX_TYPE        s_mux = portMUX_INITIALIZER_UNLOCKED;
static Ring<Attempt, 20>   s_log;

static void note(uint8_t client, uint32_t dst, uint16_t port) {
  portENTER_CRITICAL(&s_mux);
  s_log.push({client, dst, port, millis()});
  portEXIT_CRITICAL(&s_mux);
}

static bool isDohIp(uint32_t ip) {
  for (int i = 0; i < DOH_COUNT; i++)
    if (s_dohIps[i] == ip) return true;
  return false;
}

// Device modes (the Guard switch does not matter here). Key = source MAC of the frame.
// Mode 1, or no lease known yet: only ARP and IPv4 to the AP or to broadcast pass.
// Mode 2: DNS to a foreign server, DoT and DoH IPs drop.
// Mode 2: the source IP must be the leased IP (or 0.0.0.0 for DHCP). Mode 1: see the source IP check below.
static bool deviceDrop(const uint8_t *b, uint16_t len) {
  if (len < 14) return false;
  uint32_t lease;
  uint8_t mode = Devices::modeForMac(b + 6, &lease);
  if (mode == Devices::NORMAL) return false;
  if (b[12] == 0x08 && b[13] == 0x06) return false;       // ARP
  if (b[12] != 0x08 || b[13] != 0x00 || len < 14 + 20) return true;   // IPv6 and others
  const uint8_t *ip = b + 14;
  uint32_t src, dst;
  memcpy(&src, ip + 12, 4);
  memcpy(&dst, ip + 16, 4);
  // No lease known (a device that is not remembered, or no DHCP yet): treat it as mode 1.
  if (!lease) mode = Devices::NO_INTERNET;
  // Mode 1: only the board itself and broadcasts.
  if (mode == Devices::NO_INTERNET) {
    if (dst != s_apIp && dst != 0xFFFFFFFFu && !((dst >> 24) == 0xFF && Config::inApSubnet(dst)))
      return true;
    // Source IP: the board DNS finds the mode by the IP. An IP with mode 0 (no lease, or a lease of a
    // mode-0 device) would get full DNS (a DNS tunnel). Allow only 0.0.0.0, an IP that has a restricted
    // mode, and DHCP to the board (a renew in the first seconds, before the IP table has the lease).
    if (!src || (Config::apHost(src) && Devices::modeForIp(src) != Devices::NORMAL)) return false;
    const int ihl = (ip[0] & 0x0F) * 4;
    return !(ip[9] == 17 && ihl >= 20 && 14 + ihl + 4 <= len && dst == s_apIp &&
             ((ip[ihl + 2] << 8) | ip[ihl + 3]) == 67);
  }
  // Mode 2 with a known lease: a foreign source IP could get the DNS answers of another device
  if (src && src != lease) return true;
  const int ihl = (ip[0] & 0x0F) * 4;
  if (ihl < 20 || 14 + ihl + 4 > len || (ip[6] & 0x1F) || ip[7]) return false;
  if (ip[9] != 6 && ip[9] != 17) return false;
  const uint16_t dport = (ip[ihl + 2] << 8) | ip[ihl + 3];
  return (dport == 53 && dst != s_apIp) || dport == 853 || (dport == 443 && isDohIp(dst));
}

// Should this frame be dropped? Frame = Ethernet II: [dst MAC 6][src MAC 6][type 2][IPv4...]
static bool shouldDrop(const uint8_t *b, uint16_t len) {
  if (len < 14 + 20 + 4) return false;
  if (b[12] != 0x08 || b[13] != 0x00) return false;    // not IPv4
  const uint8_t *ip = b + 14;
  if ((ip[0] >> 4) != 4) return false;
  int ihl = (ip[0] & 0x0F) * 4;                        // IP header length
  if (ihl < 20 || 14 + ihl + 4 > len) return false;
  if (((ip[6] & 0x1F) << 8) | ip[7]) return false;     // not the first fragment — no ports
  uint8_t proto = ip[9];
  if (proto != 6 && proto != 17) return false;         // TCP and UDP only

  uint32_t dst;
  memcpy(&dst, ip + 16, 4);                            // same byte order as IPAddress
  if (dst == s_apIp) return false;                     // addressed to us — always allow

  const uint8_t *l4 = ip + ihl;
  uint16_t dport = (l4[2] << 8) | l4[3];
  uint8_t client = ip[15];                             // last byte of the sender IP

  if (dport == 53)  { s_cnt53  = s_cnt53 + 1;  note(client, dst, dport); return true; }
  if (dport == 853) { s_cnt853 = s_cnt853 + 1; note(client, dst, dport); return true; }
  if (dport == 443 && s_blockDohIps && isDohIp(dst)) {
    s_cntDoh = s_cntDoh + 1;
    note(client, dst, dport);
    return true;
  }
  return false;
}

// Our hook: the Wi-Fi driver calls it for EVERY frame from AP clients.
// It must be very fast — just a few comparisons.
static esp_err_t rxHook(void *buffer, uint16_t len, void *eb) {
  {   // DHCP always passes. A client message with a host name goes to the Devices table.
    const uint8_t *b = (const uint8_t *)buffer;
    if (len >= 14 + 20 + 8 + 240 && b[12] == 0x08 && b[13] == 0x00 && b[23] == 17) {   // cheap test first
      uint8_t mac[6];
      char name[DhcpMin::HOST_LEN];
      if (DhcpMin::hostName(b, len, mac, name)) Devices::postHostName(mac, name);
    }
  }
  if (deviceDrop((const uint8_t *)buffer, len) ||
      (s_enabled && shouldDrop((const uint8_t *)buffer, len))) {
    esp_wifi_internal_free_rx_buffer(eb);              // dropped: free the driver buffer
    return ESP_OK;
  }
  return esp_netif_receive(s_netif, buffer, len, eb);  // as usual — into the network stack
}

// (Re)register the hook with the driver
static void attach() {
  s_netif = WiFi.AP.netif();
  if (s_netif) esp_wifi_internal_reg_rxcb(WIFI_IF_AP, rxHook);
}

static volatile bool s_reattach = false;

static void onApStart(arduino_event_id_t, arduino_event_info_t) { s_reattach = true; }

void begin() {
  for (int i = 0; i < DOH_COUNT; i++)
    s_dohIps[i] = (uint32_t)IPAddress(DOH_IPS[i][0], DOH_IPS[i][1], DOH_IPS[i][2], DOH_IPS[i][3]);
  attach();
  WiFi.onEvent(onApStart, ARDUINO_EVENT_WIFI_AP_START);
}

// ESP-IDF registers its own handler every time the AP (re)starts, overwriting ours.
// The event callback runs in the arduino_events task: it only sets a flag.
// loop() then puts our hook back.
void loop() {
  if (s_reattach) {
    s_reattach = false;
    attach();
  }
}

void setEnabled(bool on)    { s_enabled = on; }
bool enabled()              { return s_enabled; }
void setBlockDohIps(bool on) { s_blockDohIps = on; }
bool blockDohIps()          { return s_blockDohIps; }

uint32_t blocked53()  { return s_cnt53; }
uint32_t blocked853() { return s_cnt853; }
uint32_t blockedDoh() { return s_cntDoh; }

int logCount() {
  portENTER_CRITICAL(&s_mux);
  int n = s_log.count();
  portEXIT_CRITICAL(&s_mux);
  return n;
}

Attempt logAt(int i) {
  portENTER_CRITICAL(&s_mux);
  Attempt a = s_log.at(i);
  portEXIT_CRITICAL(&s_mux);
  return a;
}

}  // namespace AntiBypass

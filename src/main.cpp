/*
 * P5 Portal — Wi-Fi access point with DNS-based ad blocking ("mini Pi-hole") on an ESP32-S3.
 * Board: Waveshare ESP32-S3-Zero. Framework: Arduino-ESP32 3.x (PlatformIO + pioarduino).
 *
 * Modules:
 *   app_config  — settings in NVS + validation
 *   app_network — access point, home router uplink, NAT, internet checks
 *   app_board   — status LED and BOOT button (password reset)
 *   (the app_ prefix avoids clashes with framework headers: on Windows "network.h" == "Network.h")
 *   dns_filter  — DNS server with blocklists (rule_list) and the Firefox DoH canary
 *   preset_lists — big downloaded blocklists (hashes on LittleFS), net_fetch downloads them
 *   anti_bypass — "Guard": drops attempts to bypass our DNS (ports 53/853, DoH)
 *   web/        — web panel pages
 */
#include <Arduino.h>
#include "log.h"
#include <LittleFS.h>
#include "app.h"
#include "app_config.h"
#include "app_network.h"
#include "app_board.h"
#include "anti_bypass.h"
#include "metrics.h"
#include "net_fetch.h"
#include "preset_lists.h"
#include "web/web.h"

WebServer server(80);
DnsFilter dns;

void setup() {
  Serial.begin(115200);
  delay(300);
  Log::begin();                             // first: the boot line and the previous run tail
  Board::begin();
  Config::load();
  LOGI("sys", "firmware marker %s", NetFetch::P5_FW_MAGIC);

  // Filesystem for the rule lists. true = format on first boot
  if (!LittleFS.begin(true)) LOGE("sys", "LittleFS mount failed");

  Net::begin();

  // DNS on port 53 (AP clients + home network); allowed queries go to the upstream resolver
  dns.loadLists();
  PresetLists::begin();                     // downloaded blocklists (/bl), checked after the user's list
  dns.begin(Config::AP_IP, Config::AP_MASK);
  AntiBypass::begin(Config::AP_IP);         // frame hook for AP clients
  Config::loadDns();
  LOGI("dns", "filter %s, rules: %u, DoH servers: %u, upstream %s",
                dns.enabled() ? "on" : "off", (unsigned)dns.blocklist().size(),
                (unsigned)dns.bypassList().size(), dns.upstream().toString().c_str());

  Web::begin();
}

void loop() {
  dns.loop();
  server.handleClient();
  Net::loop();
  Board::loop();
  AntiBypass::loop();
  Metrics::loop();                          // chart samples every 10 s
  Log::loop();                              // hourly heap and stack marks
  PresetLists::loop();                      // list downloads + swap (never during a DNS lookup)
  delay(1);                                 // yield the CPU to other tasks (Wi-Fi, netcheck)
}

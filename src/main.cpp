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
#include <WiFi.h>
#include <esp_ota_ops.h>
#include <esp_task_wdt.h>
#include "app.h"
#include "dns_lock.h"
#include "app_config.h"
#include "app_network.h"
#include "app_board.h"
#include "anti_bypass.h"
#include "devices.h"
#include "metrics.h"
#include "net_fetch.h"
#include "preset_lists.h"
#include "web/web.h"

WebServer server(80);
DnsFilter dns;

// Loop watchdog: a loop() pass that takes longer than this restarts the board (panic)
static constexpr uint32_t WDT_MS = 30000;
// A new OTA image must run this long with the AP and DNS up before it becomes valid
static constexpr uint32_t VERIFY_S = 60;

extern TaskHandle_t loopTaskHandle;      // Arduino core
extern bool loopTaskWDTEnabled;

void feedWdt() {
  if (loopTaskWDTEnabled && xTaskGetCurrentTaskHandle() == loopTaskHandle) esp_task_wdt_reset();
}

// ---- OTA rollback ----
// The core must not mark a new image valid at boot: confirmImage() does it after VERIFY_S.
// If the board restarts before that, the bootloader starts the previous image again.
extern "C" bool verifyRollbackLater() { return true; }

static constexpr uint32_t PEND_MAGIC = 0x50355256;
static RTC_NOINIT_ATTR uint32_t s_pendMagic, s_pendAddr;   // the image that waited for verify at the last boot
static bool s_pendVerify = false;

static void checkImage() {
  const esp_partition_t *run = esp_ota_get_running_partition();
  const esp_partition_t *bad = esp_ota_get_last_invalid_partition();
  esp_ota_img_states_t st;
  s_pendVerify = esp_ota_get_state_partition(run, &st) == ESP_OK && st == ESP_OTA_IMG_PENDING_VERIFY;
  // The last boot ran an unverified image, and now the other partition runs: the bootloader rolled back
  if (s_pendMagic == PEND_MAGIC && bad && bad->address == s_pendAddr && run->address != s_pendAddr) {
    LOGW("sys", "rollback: image in %s failed, running %s again", bad->label, run->label);
    Log::noteRollback();
  }
  s_pendMagic = s_pendVerify ? PEND_MAGIC : 0;
  s_pendAddr = run->address;
  if (s_pendVerify) LOGI("sys", "rollback: image in %s pending verify", run->label);
}

uint32_t verifyWaitSec() {
  if (!s_pendVerify) return 0;
  const uint32_t up = Net::uptimeSec();
  return up < VERIFY_S ? VERIFY_S - up : 1;    // past VERIFY_S: AP or DNS not up yet
}

// Marks the running image valid when the AP and DNS run. Returns false when it is still pending.
static bool markValid(const char *why) {
  if (!s_pendVerify) return true;
  if (!WiFi.AP.started() || !dns.listening()) return false;
  s_pendVerify = false;
  s_pendMagic = 0;
  if (esp_ota_mark_app_valid_cancel_rollback() == ESP_OK) LOGI("sys", "rollback: image marked valid%s", why);
  else LOGE("sys", "rollback: could not mark the image valid");
  return true;
}

// A planned restart means the firmware runs: without this, the bootloader would roll it back
bool confirmNow() { return markValid(" (planned restart)"); }

// Call this for each planned restart, never ESP.restart() alone
void restartNow() {
  confirmNow();                // marks the RUNNING image only, never a new OTA image
  Net::beforeRestart();        // the uplink drop is planned
  Log::flush();                // keep the last lines of this run
  ESP.restart();
}

static void confirmImage() {
  if (s_pendVerify && Net::uptimeSec() >= VERIFY_S) markValid("");
}

void setup() {
  Serial.begin(115200);
  delay(300);
  Log::begin();                             // first: the boot line and the previous run tail
  // The core starts the task watchdog with 5 s for the idle task of CPU0. Give the loop 30 s.
  const esp_task_wdt_config_t wdt = {WDT_MS, 1 << 0, true};
  if (esp_task_wdt_reconfigure(&wdt) != ESP_OK) LOGE("sys", "watchdog setup failed");
  checkImage();
  Board::begin();
  Config::load();
  LOGI("sys", "firmware marker %s", NetFetch::P5_FW_MAGIC);

  // Filesystem for the rule lists. true = format on first boot
  if (!Log::fsMounted()) LOGE("sys", "LittleFS mount failed");   // Log::begin() mounts it

  Net::begin();

  // DNS on port 53 (AP clients + home network); allowed queries go to the upstream resolver
  DnsLock::begin();                         // before the first list load
  dns.loadLists();
  PresetLists::begin();                     // downloaded blocklists (/bl), checked after the user's list
  Devices::begin();                         // remembered devices, before DNS and the frame hook
  dns.begin();
  AntiBypass::begin();       // frame hook for AP clients
  Config::loadDns();
  LOGI("dns", "filter %s, rules: %u, DoH servers: %u, upstream %s",
                dns.enabled() ? "on" : "off", (unsigned)dns.blocklist().size(),
                (unsigned)dns.bypassList().size(), dns.upstream().toString().c_str());

  Web::begin();
  enableLoopWDT();                          // from now on loop() must finish each pass in 30 s
}

void loop() {
  server.handleClient();
  Net::loop();
  Board::loop();
  AntiBypass::loop();
  Devices::loop();                          // client list + IP to device, every 5 s
  Metrics::loop();                          // chart samples every 10 s
  Log::loop();                              // heap and stack marks, every 6 h
  PresetLists::loop();                      // list downloads + swap (never during a DNS lookup)
  confirmImage();                           // a new OTA image: mark it valid after 60 s
  delay(1);                                 // yield the CPU to other tasks (Wi-Fi, netcheck)
}

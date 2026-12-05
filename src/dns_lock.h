#pragma once
/*
 * DnsLock — one mutex for the data that the DNS path reads and loopTask writes:
 * the rule sets of both RuleLists and the hash table of the preset list.
 * The mutex has priority inheritance. It is not recursive: never take it twice.
 * Never hold it during LittleFS access, server.*, LOG*, sendto, delay or a portMUX.
 *   DNS side:  DnsLock::Read  r(500); if (!r) -> answer SERVFAIL.
 *   Writers:   DnsLock::Write w;      (loopTask only, waits without a limit)
 */
#include <Arduino.h>
#include <freertos/FreeRTOS.h>
#include <freertos/semphr.h>
#ifdef P5_PROFILE
#include "log.h"
#endif

extern TaskHandle_t loopTaskHandle;               // the Arduino core starts loopTask

namespace DnsLock {

inline SemaphoreHandle_t s_mx;

inline void begin() {                             // first in setup(), before the lists load
  if (!s_mx) s_mx = xSemaphoreCreateMutex();
  configASSERT(s_mx);
}

inline bool take(uint32_t ms) {                   // false = timeout
  return xSemaphoreTake(s_mx, ms == portMAX_DELAY ? portMAX_DELAY : pdMS_TO_TICKS(ms)) == pdTRUE;
}

inline void give() { xSemaphoreGive(s_mx); }

class Read {
public:
  explicit Read(uint32_t ms) : _ok(take(ms)) {}
  ~Read() { if (_ok) give(); }
  explicit operator bool() const { return _ok; }
  Read(const Read &) = delete;
  Read &operator=(const Read &) = delete;
private:
  bool _ok;
};

class Write {
public:
  Write() {
    configASSERT(xTaskGetCurrentTaskHandle() == loopTaskHandle);   // all rule writes run on loopTask
    take(portMAX_DELAY);
#ifdef P5_PROFILE
    _t0 = micros();
#endif
  }
  ~Write() {
#ifdef P5_PROFILE
    const uint32_t us = micros() - _t0;
#endif
    give();
#ifdef P5_PROFILE
    static uint32_t s_max;                        // the longest hold since boot
    if (us > s_max) {
      s_max = us;
      LOGI("dns", "lock hold max %u us", (unsigned)us);   // after give(): no LOG under the mutex
    }
#endif
  }
  Write(const Write &) = delete;
  Write &operator=(const Write &) = delete;
#ifdef P5_PROFILE
private:
  uint32_t _t0;
#endif
};

}  // namespace DnsLock

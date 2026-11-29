#include "dns_lock.h"
#include <Arduino.h>
#ifdef P5_PROFILE
#include "log.h"
#endif

extern TaskHandle_t loopTaskHandle;               // the Arduino core starts loopTask

namespace DnsLock {

static SemaphoreHandle_t s_mx;

void begin() {
  if (!s_mx) s_mx = xSemaphoreCreateMutex();
  configASSERT(s_mx);
}

bool take(uint32_t ms) {
  return xSemaphoreTake(s_mx, ms == portMAX_DELAY ? portMAX_DELAY : pdMS_TO_TICKS(ms)) == pdTRUE;
}

void give() { xSemaphoreGive(s_mx); }

Write::Write() {
  configASSERT(xTaskGetCurrentTaskHandle() == loopTaskHandle);   // all rule writes run on loopTask
  take(portMAX_DELAY);
#ifdef P5_PROFILE
  _t0 = micros();
#endif
}

Write::~Write() {
#ifdef P5_PROFILE
  const uint32_t us = micros() - _t0;
#endif
  give();
#ifdef P5_PROFILE
  static uint32_t s_max;                          // the longest hold since boot
  if (us > s_max) {
    s_max = us;
    LOGI("dns", "lock hold max %u us", (unsigned)us);   // after give(): no LOG under the mutex
  }
#endif
}

}  // namespace DnsLock

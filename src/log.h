#pragma once
/*
 * Log — one event log for all modules: LOGE / LOGW / LOGI / LOGD(tag, fmt, ...).
 * Tag = module: sys, cfg, net, dns, list, ota, web, idf, dev. A line: "uptime level tag text".
 * Lines go to a ring in PSRAM (old lines are overwritten) and to Serial.
 * The last 4 KB also go to RTC memory. They stay after a crash or a software restart,
 * and the next run starts its log with them. Writes are thread-safe and never allocate.
 * Do not call it from an ISR or from the Wi-Fi RX hook (anti_bypass).
 */
#include <Arduino.h>
#include "version_gen.h"

namespace Log {

enum Level : uint8_t { ERR = 1, WARN, INFO, DBG };
extern uint8_t level;          // lines above this level are not stored (default INFO)

void begin();                  // first in setup(): ring, previous run tail, boot line, IDF capture
void loop();                   // once each hour: heap and stack marks
void write(Level lv, const char *tag, const char *fmt, ...) __attribute__((format(printf, 3, 4)));

// Calls f(line, len, ctx) for each complete line in [from, to), without the newline. from = 0: the oldest line.
// Take `to` from end() first: then end() is the `from` of the next call, and no line comes twice.
typedef void (*LineFn)(const char *line, size_t len, void *ctx);
uint32_t end();
uint32_t boots();              // runs since the last power-on (1 = first run)
void forEach(uint32_t from, uint32_t to, LineFn f, void *ctx);
void clear();

const char *resetText();       // reason of the last restart, for the UI
bool resetBad();               // the last restart was a crash: panic, watchdog, brownout or rollback
void noteRollback();           // the bootloader started the previous image: resetText() then says so

}  // namespace Log

#define LOGE(tag, ...) Log::write(Log::ERR, tag, __VA_ARGS__)
#define LOGW(tag, ...) Log::write(Log::WARN, tag, __VA_ARGS__)
#define LOGI(tag, ...) Log::write(Log::INFO, tag, __VA_ARGS__)
#if FW_IS_RELEASE
#define LOGD(tag, ...) do {} while (0)
#else
#define LOGD(tag, ...) Log::write(Log::DBG, tag, __VA_ARGS__)
#endif

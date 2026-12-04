#include "log.h"
#include <esp_attr.h>
#include <esp_log.h>
#include <esp_rom_crc.h>
#include <esp_system.h>
#include <esp_task_wdt.h>
#include "i18n.h"

namespace Log {

uint8_t level = INFO;

// ---- Main ring: text lines, each ends with '\n' ----
static char *s_buf;                     // PSRAM, or a small internal ring without PSRAM
static uint32_t s_size;                 // power of two
static uint32_t s_end;                  // bytes written since boot (position of the next line)
static uint32_t s_clear;                // Clear hides the lines before this position
static portMUX_TYPE s_mux = portMUX_INITIALIZER_UNLOCKED;

// ---- RTC tail: survives a crash or a software restart (not a power loss) ----
static constexpr uint32_t RTC_MAGIC = 0x50354C47, TAIL = 4096;
struct RtcLog {
  uint32_t magic, end, boots, crc;      // crc of the three fields before it
  uint32_t pmagic, pc, bt[8];           // last crash (written by onPanic)
  char why[32];                         // crash reason text
  uint32_t pcrc;                        // crc of pc, bt and why
  char tail[TAIL];
};
static RTC_NOINIT_ATTR RtcLog r;

static uint32_t hdrCrc() { return esp_rom_crc32_le(0, (const uint8_t *)&r, 12); }
static IRAM_ATTR uint32_t panicCrc() { return esp_rom_crc32_le(0, (const uint8_t *)&r.pc, 9 * 4 + 32); }

static esp_reset_reason_t s_reason;
static vprintf_like_t s_idfOut;         // the original IDF log output (console)
static void onPanic(arduino_panic_info_t *info, void *);
static volatile bool s_twdt;            // the task watchdog fired: the panic that follows is its abort()

// Copies a line into the ring. rtc: also into the RTC tail. Caller holds no lock.
static void append(const char *b, size_t n, bool rtc) {
  portENTER_CRITICAL_SAFE(&s_mux);
  for (size_t i = 0; i < n;) {          // at most two pieces: up to the ring end, then from 0
    uint32_t at = (s_end + i) & (s_size - 1), k = min<uint32_t>(n - i, s_size - at);
    memcpy(s_buf + at, b + i, k);
    i += k;
  }
  s_end += n;
  if (rtc) {
    for (size_t i = 0; i < n; i++) r.tail[(r.end + i) & (TAIL - 1)] = b[i];
    r.end += n;
    r.crc = hdrCrc();
  }
  portEXIT_CRITICAL_SAFE(&s_mux);
}

// Line header "  12.345 W net  " into b; returns its length
static size_t header(char *b, size_t cap, Level lv, const char *tag) {
  uint32_t ms = millis();
  int h = snprintf(b, cap, "%5lu.%03u %c %-4s ", (unsigned long)(ms / 1000), (unsigned)(ms % 1000),
                   "?EWID"[lv <= DBG ? lv : 0], tag);
  return h < 0 ? 0 : min<size_t>(h, cap - 1);
}

// The text (t chars from b + h, maybe cut) becomes one line with '\n'. cap = size of b. Returns the length.
static size_t finish(char *b, size_t cap, size_t h, int t) {
  size_t n = h + (t < 0 ? 0 : min<size_t>(t, cap - h - 2));
  while (n > h && (b[n - 1] == '\n' || b[n - 1] == '\r')) n--;
  for (size_t i = h; i < n; i++) if (b[i] == '\n' || b[i] == '\r') b[i] = ' ';   // one line per entry
  b[n++] = '\n';
  return n;
}

// Web warnings (refused requests) can come in floods: keep them out of the RTC tail, it keeps crash evidence
static void put(const char *b, size_t n, Level lv, const char *tag, bool serial) {
  if (serial) Serial.write((const uint8_t *)b, n);
  append(b, n, !(lv == WARN && !strcmp(tag, "web")));
}

void write(Level lv, const char *tag, const char *fmt, ...) {
  if (lv > level || !s_buf) return;
  char b[192];
  size_t h = header(b, sizeof(b), lv, tag);
  va_list ap;
  va_start(ap, fmt);
  int t = vsnprintf(b + h, sizeof(b) - h - 1, fmt, ap);
  va_end(ap);
  put(b, finish(b, sizeof(b), h, t), lv, tag, true);
}

// Only into the main ring (the mark after the previous run tail)
static void mark(const char *text) {
  char b[96];
  size_t h = header(b, sizeof(b), INFO, "sys");
  int t = snprintf(b + h, sizeof(b) - h - 1, "%s", text);
  append(b, finish(b, sizeof(b), h, t), false);
}

// IDF messages ("E (123) wifi: text"): the console still gets them; errors and warnings also go to the ring.
// One buffer: the IDF text goes in at offset 24, then our header goes just before "wifi: text".
static int idfHook(const char *fmt, va_list ap) {
  va_list a2;
  va_copy(a2, ap);
  int ret = s_idfOut ? s_idfOut(fmt, ap) : 0;
  static volatile bool busy;            // no loop if our own output makes an IDF message
  if (!xPortInIsrContext() && !busy && s_buf) {
    busy = true;
    char b[184];
    char *p = b + 24;
    int t = vsnprintf(p, sizeof(b) - 24 - 1, fmt, a2);
    if (t > (int)sizeof(b) - 26) t = sizeof(b) - 26;
    if (*p == '\033') p = strchr(p, 'm') ? strchr(p, 'm') + 1 : p;   // colour code
    char *x = (p[0] == 'E' || p[0] == 'W') && p[1] == ' ' ? strstr(p, ") ") : nullptr;
    if (x && t > 0) {
      Level lv = p[0] == 'E' ? ERR : WARN;
      if (char *e = strchr(x, '\033')) *e = 0;   // colour reset at the end
      char *s = x + 2;                  // "wifi: text"
      int len = strlen(s);
      char hd[24];
      size_t h = header(hd, sizeof(hd), lv, "idf");
      if (lv <= level && (size_t)(s - b) >= h) {
        memcpy(s - h, hd, h);
        char *l = s - h;
        put(l, finish(l, sizeof(b) - (l - b), h, len), lv, "idf", false);   // the console has it already
      }
    }
    busy = false;
  }
  va_end(a2);
  return ret;
}

uint32_t boots() { return r.boots; }

uint32_t end() {
  portENTER_CRITICAL(&s_mux);
  uint32_t e = s_end;
  portEXIT_CRITICAL(&s_mux);
  return e;
}

void forEach(uint32_t from, uint32_t to, LineFn f, void *ctx) {
  char line[200], chunk[128];
  size_t n = 0;
  bool skip = false;                    // inside a line that is partly overwritten
  uint32_t pos = from;
  bool first = true;
  if (!s_buf) return;
  for (;;) {
    uint32_t got;
    portENTER_CRITICAL(&s_mux);
    uint32_t lo = s_end > s_size ? s_end - s_size : 0;
    if (pos < s_clear && s_clear >= lo) pos = s_clear, n = 0, skip = false;
    else if (pos < lo) pos = lo, n = 0, skip = true;   // the ring went past us: go to the next full line
    uint32_t stop = min(to, s_end);
    if (pos > stop) pos = stop;         // `from` of an older run
    // `from` inside a line (a wrong value, or of an older run): start at the next line
    if (first && pos > lo && pos > s_clear && s_buf[(pos - 1) & (s_size - 1)] != '\n') skip = true;
    first = false;
    got = min<uint32_t>(sizeof(chunk), stop - pos);
    for (uint32_t i = 0; i < got; i++) chunk[i] = s_buf[(pos + i) & (s_size - 1)];
    portEXIT_CRITICAL(&s_mux);
    if (!got) return;
    pos += got;
    for (uint32_t i = 0; i < got; i++) {
      char c = chunk[i];
      if (skip) { skip = c != '\n'; continue; }
      if (c != '\n') { if (n < sizeof(line) - 1) line[n++] = c; continue; }
      line[n] = 0;
      f(line, n, ctx);
      n = 0;
    }
  }
}

void clear() {
  portENTER_CRITICAL(&s_mux);
  s_clear = s_end;
  portEXIT_CRITICAL(&s_mux);
}

static bool s_rolledBack;

void noteRollback() { s_rolledBack = true; }

const char *resetText() {
  if (s_rolledBack) return T(RST_ROLLBACK);
  switch (s_reason) {
    case ESP_RST_POWERON:  return T(RST_POWER);
    case ESP_RST_SW:       return T(RST_SW);
    case ESP_RST_PANIC:    return T(RST_PANIC);
    case ESP_RST_TASK_WDT: return T(RST_TASK_WDT);
    case ESP_RST_INT_WDT:
    case ESP_RST_WDT:      return T(RST_WDT);
    case ESP_RST_BROWNOUT: return T(RST_BROWNOUT);
    case ESP_RST_EXT:      return T(RST_PIN);
    case ESP_RST_USB:      return T(RST_USB);
    default:               return T(RST_OTHER);
  }
}

bool resetBad() {
  return s_rolledBack || s_reason == ESP_RST_PANIC || s_reason == ESP_RST_INT_WDT || s_reason == ESP_RST_TASK_WDT ||
         s_reason == ESP_RST_WDT || s_reason == ESP_RST_BROWNOUT;
}

void begin() {
  s_size = 32768;
  s_buf = (char *)ps_malloc(s_size);
  if (!s_buf) s_buf = (char *)malloc(s_size = 4096);   // no PSRAM: a small ring in internal RAM
  if (!s_buf) return;
  s_reason = esp_reset_reason();

  // RTC memory after a power loss holds random bytes: the magic and the crc find that
  bool kept = s_reason != ESP_RST_POWERON && r.magic == RTC_MAGIC && r.crc == hdrCrc();
  uint32_t boots = kept ? r.boots + 1 : 1;
  if (kept && r.end) {
    uint32_t n = min(r.end, TAIL), at = r.end - n;
    bool skip = r.end > TAIL;           // the oldest line is cut: drop it
    for (uint32_t i = 0; i < n; i++) {
      char c = r.tail[(at + i) & (TAIL - 1)];
      if (skip) { skip = c != '\n'; continue; }
      if (c != '\n' && (c < 32 || c > 126)) c = '?';
      append(&c, 1, false);
    }
    // One mark that reads right in both orders: oldest first (download) and newest first (page)
    mark("---- restart: older lines are from the previous run ----");
  }
  r.magic = RTC_MAGIC;
  r.end = 0;
  r.boots = boots;
  r.crc = hdrCrc();

  LOGI("sys", "boot #%u, reset: %s (%d), fw " FW_VERSION ", heap %u B, PSRAM %u B", (unsigned)boots, resetText(),
       (int)s_reason, (unsigned)ESP.getFreeHeap(), (unsigned)ESP.getFreePsram());
  // onPanic() saved the crash point: "dev.py log --decode" turns the addresses into code lines
  if (s_reason != ESP_RST_POWERON && r.pmagic == RTC_MAGIC && r.pcrc == panicCrc()) {
    r.why[sizeof(r.why) - 1] = 0;
    LOGE("sys", "crash: %s, PC 0x%08lx", r.why, (unsigned long)r.pc);
    char b[8 * 11 + 1], *p = b;
    for (int i = 0; i < 8 && r.bt[i]; i++) p += sprintf(p, " 0x%08lx", (unsigned long)r.bt[i]);
    *p = 0;
    LOGE("sys", "backtrace:%s", b);
  }
  r.pmagic = 0;
  set_arduino_panic_handler(onPanic, nullptr);
  s_idfOut = esp_log_set_vprintf(idfHook);
}

void loop() {
  static uint32_t last;
  static bool first = true;
  // First line 60 s after boot, then every 6 hours
  if (millis() - last < (first ? 60000UL : 21600000UL)) return;
  first = false;
  last = millis();
  TaskHandle_t dnsTask = xTaskGetHandle("dns");
  TaskHandle_t chk = xTaskGetHandle("netcheck"), fet = xTaskGetHandle("fetch");   // fetch runs only during a job
  LOGI("sys", "heap %u B (min %u B, largest %u B), PSRAM %u B, stack left: loop %u B, dns %u B, netcheck %u B, fetch %u B",
       (unsigned)ESP.getFreeHeap(), (unsigned)ESP.getMinFreeHeap(), (unsigned)ESP.getMaxAllocHeap(),
       (unsigned)ESP.getFreePsram(), (unsigned)uxTaskGetStackHighWaterMark(NULL),
       dnsTask ? (unsigned)uxTaskGetStackHighWaterMark(dnsTask) : 0u,
       chk ? (unsigned)uxTaskGetStackHighWaterMark(chk) : 0u, fet ? (unsigned)uxTaskGetStackHighWaterMark(fet) : 0u);
}

// Crash hook. The Arduino core already wraps esp_panic_handler: it collects the PC and the backtrace,
// calls this function, and then runs the normal IDF panic handler. Save the crash point into RTC memory.
static void IRAM_ATTR onPanic(arduino_panic_info_t *info, void *) {
  for (int i = 0; i < 8; i++) r.bt[i] = i < (int)info->backtrace_len ? info->backtrace[i] : 0;
  r.pc = (uint32_t)info->pc;
  size_t n = 0;
  // A task watchdog panic only says "abort() was called": use a clear reason
  const char *why = s_twdt ? "task watchdog" : info->reason;
  for (const char *s = why; s && *s && n < sizeof(r.why) - 1; s++) r.why[n++] = *s;
  while (n < sizeof(r.why)) r.why[n++] = 0;
  r.pcrc = panicCrc();
  r.pmagic = RTC_MAGIC;
}

}  // namespace Log

// The task watchdog ISR calls this hook before its abort(). Only set a flag here: no log, no lock.
extern "C" void IRAM_ATTR esp_task_wdt_isr_user_handler(void) { Log::s_twdt = true; }

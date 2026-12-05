#include "log.h"
#include <esp_attr.h>
#include <esp_log.h>
#include <esp_rom_crc.h>
#include <esp_system.h>
#include <esp_task_wdt.h>
#include <LittleFS.h>
#include <time.h>
#include "i18n.h"
#include "app_network.h"      // internetOk(): start NTP
#include "parse_min.h"
#include "rule_list.h"        // fsFree(), fsChanged()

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

// ---- Flash copy: /log0.txt (current) and /log1.txt (older). A file is rotated at FILE_MAX bytes. ----
static constexpr const char *P0 = "/log0.txt", *P1 = "/log1.txt";
static constexpr uint32_t FILE_MAX = 32768, MIN_FREE = 8192, KEEP_S = 7UL * 86400;
static constexpr time_t MIN_TIME = 1735689600;  // 2025-01-01: an earlier clock is not set yet
static bool s_fsOk;                     // LittleFS is mounted
static uint32_t s_saved;                // ring position up to which lines are in the file
static uint32_t s_sz0;                  // size of /log0.txt
static uint32_t s_lastFlush;            // millis() of the last flush
static volatile bool s_urgent;          // a warning or an error came: save soon
static bool s_warnedFull, s_ntp, s_timeOk;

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

// Line header "  12.345 W net  " (uptime) or "2026-12-05T14:03:22 W net  " (UTC, clock set) into b; returns its length
static size_t header(char *b, size_t cap, Level lv, const char *tag) {
  const char L = "?EWID"[lv <= DBG ? lv : 0];
  time_t t = time(nullptr);
  int h;
  if (t >= MIN_TIME) {
    struct tm tm;
    gmtime_r(&t, &tm);
    h = snprintf(b, cap, "%04d-%02d-%02dT%02d:%02d:%02d %c %-4s ", tm.tm_year + 1900, tm.tm_mon + 1, tm.tm_mday,
                 tm.tm_hour, tm.tm_min, tm.tm_sec, L, tag);
  } else {
    uint32_t ms = millis();
    h = snprintf(b, cap, "%5lu.%03u %c %-4s ", (unsigned long)(ms / 1000), (unsigned)(ms % 1000), L, tag);
  }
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

// Noisy warnings (refused web requests) can come in floods: no urgent save, and keep them out of
// the RTC tail, because it keeps crash evidence
static void put(const char *b, size_t n, Level lv, bool noisy, bool serial) {
  if (serial) Serial.write((const uint8_t *)b, n);
  if (lv <= WARN && !noisy) s_urgent = true;
  append(b, n, !noisy);
}

static void vwrite(Level lv, bool noisy, const char *tag, const char *fmt, va_list ap) {
  if (lv > level || !s_buf) return;
  char b[192];
  size_t h = header(b, sizeof(b), lv, tag);
  int t = vsnprintf(b + h, sizeof(b) - h - 1, fmt, ap);
  put(b, finish(b, sizeof(b), h, t), lv, noisy, true);
}

void write(Level lv, const char *tag, const char *fmt, ...) {
  va_list ap;
  va_start(ap, fmt);
  vwrite(lv, false, tag, fmt, ap);
  va_end(ap);
}

void writeNoisy(const char *tag, const char *fmt, ...) {
  va_list ap;
  va_start(ap, fmt);
  vwrite(WARN, true, tag, fmt, ap);
  va_end(ap);
}

// The mark after the previous run lines
static void mark(const char *text) {
  char b[96];
  size_t h = header(b, sizeof(b), INFO, "sys");
  int t = snprintf(b + h, sizeof(b) - h - 1, "%s", text);
  append(b, finish(b, sizeof(b), h, t), true);   // also in the RTC tail: a crash before the next save keeps it
}

// IDF messages ("E (123) wifi: text"): the console still gets them; errors and warnings also go to the ring.
// One buffer: the IDF text goes in at offset 32, then our header goes just before "wifi: text".
static int idfHook(const char *fmt, va_list ap) {
  va_list a2;
  va_copy(a2, ap);
  int ret = s_idfOut ? s_idfOut(fmt, ap) : 0;
  static volatile bool busy;            // no loop if our own output makes an IDF message
  if (!xPortInIsrContext() && !busy && s_buf) {
    busy = true;
    char b[192];
    char *p = b + 32;
    int t = vsnprintf(p, sizeof(b) - 32 - 1, fmt, a2);
    if (t > (int)sizeof(b) - 34) t = sizeof(b) - 34;
    if (*p == '\033') p = strchr(p, 'm') ? strchr(p, 'm') + 1 : p;   // colour code
    char *x = (p[0] == 'E' || p[0] == 'W') && p[1] == ' ' ? strstr(p, ") ") : nullptr;
    if (x && t > 0) {
      Level lv = p[0] == 'E' ? ERR : WARN;
      if (char *e = strchr(x, '\033')) *e = 0;   // colour reset at the end
      char *s = x + 2;                  // "wifi: text"
      int len = strlen(s);
      char hd[32];
      size_t h = header(hd, sizeof(hd), lv, "idf");
      if (lv <= level && (size_t)(s - b) >= h) {
        memcpy(s - h, hd, h);
        char *l = s - h;
        put(l, finish(l, sizeof(b) - (l - b), h, len), lv, false, false);   // the console has it already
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

bool fsMounted() { return s_fsOk; }

void clear() {
  portENTER_CRITICAL(&s_mux);
  s_clear = s_end;
  s_saved = s_end;
  r.end = 0;                            // the RTC tail too, else Clear comes back after a restart
  r.crc = hdrCrc();
  portEXIT_CRITICAL(&s_mux);
  if (s_fsOk) {                         // the saved lines go too, else they come back after a restart
    fsRemove(P0);
    fsRemove(P1);
    s_sz0 = 0;
  }
}

// ---- Save to flash (loopTask only) ----

// "2026-12-05T14:03:22 ..." -> seconds since 1970 (UTC). No scanf: it is big.
static bool parseDate(const char *l, size_t n, time_t &out) {
  if (n < 21 || l[4] != '-' || l[7] != '-' || l[10] != 'T' || l[13] != ':' || l[16] != ':' || l[19] != ' ') return false;
  int v[5], k = 0;                        // month, day, hour, minute, second
  for (int i : {5, 8, 11, 14, 17}) {
    const char *s = l + i;
    uint32_t x;
    if (!ParseMin::num(s, 10, 2, x) || s != l + i + 2) return false;
    v[k++] = x;
  }
  const char *s = l;
  uint32_t u;
  if (!ParseMin::num(s, 10, 4, u) || s != l + 4) return false;
  const int y = u;
  if (y < 2025 || v[0] < 1 || v[0] > 12 || v[1] < 1 || v[1] > 31) return false;
  // Days since 1970 (civil date algorithm)
  int m = v[0], yy = m <= 2 ? y - 1 : y;
  int era = yy / 400, yoe = yy - era * 400, doy = (153 * (m + (m > 2 ? -3 : 9)) + 2) / 5 + v[1] - 1;
  long days = (long)era * 146097 + yoe * 365 + yoe / 4 - yoe / 100 + doy - 719468;
  out = (time_t)days * 86400 + v[2] * 3600 + v[3] * 60 + v[4];
  return true;
}

// Date of the last dated line of a file. false = no dated line (the clock was not set yet).
static bool lastDate(const char *path, time_t &out) {
  File f = LittleFS.open(path, "r");
  if (!f) return false;
  char b[513];
  size_t sz = f.size(), at = sz > 512 ? sz - 512 : 0;
  f.seek(at);
  size_t n = f.read((uint8_t *)b, 512);
  f.close();
  b[n] = 0;
  bool ok = false;
  for (char *l = b; l && *l;) {
    char *nl = strchr(l, '\n');
    time_t t;
    if (nl && parseDate(l, nl - l, t)) {
      out = t;
      ok = true;
    }
    l = nl ? nl + 1 : nullptr;
  }
  return ok;
}

// Remove the older file when its last line is older than 7 days. Lines with no date count by size only.
static void retention() {
  time_t now = time(nullptr), last;
  if (!s_fsOk || now < MIN_TIME || !LittleFS.exists(P1) || !lastDate(P1, last)) return;
  if (now - last > (time_t)KEEP_S) {
    fsRemove(P1);
  }
}

static void rotate() {
  if (!fsReplace(P0, P1)) fsRemove(P0);   // never let log0 grow past FILE_MAX
  s_sz0 = 0;
  retention();
}

void flush() {
  s_urgent = false;
  s_lastFlush = millis();
  if (!s_buf || !s_fsOk) return;
  bool more;
  portENTER_CRITICAL(&s_mux);
  more = s_saved < s_end;
  portEXIT_CRITICAL(&s_mux);
  if (!more) return;
  size_t fr = fsFree();
  if (fr < 2 * MIN_FREE) {              // near the limit: the cache can be too high, count again
    fsChanged();
    fr = fsFree();
  }
  if (fr < MIN_FREE) {                  // no space: skip the write, tell it once
    if (!s_warnedFull) {
      s_warnedFull = true;
      LOGW("sys", "flash is full: new log lines are not saved");
    }
    return;
  }
  File f;
  char ch[512];
  const uint32_t sz0 = s_sz0;
  bool skipping = false;                // the ring went past the saved position: drop the cut first line
  for (;;) {
    uint32_t got;
    portENTER_CRITICAL(&s_mux);
    uint32_t lo = s_end > s_size ? s_end - s_size : 0;
    if (s_saved < lo) {
      s_saved = lo;
      skipping = true;                  // the byte before lo is overwritten: always drop the first (cut) line
    }
    got = min<uint32_t>(sizeof(ch), s_end - s_saved);
    for (uint32_t i = 0; i < got; i++) ch[i] = s_buf[(s_saved + i) & (s_size - 1)];
    portEXIT_CRITICAL(&s_mux);
    if (!got) break;
    uint32_t off = 0, last = 0;         // write ch[off, last): whole lines only
    if (skipping) {
      while (off < got && ch[off] != '\n') off++;
      if (off == got) { s_saved += got; continue; }
      off++;
      skipping = false;
    }
    for (uint32_t i = off; i < got; i++) if (ch[i] == '\n') last = i + 1;
    if (last <= off) {
      if (got < sizeof(ch)) break;      // no complete line yet
      s_saved += got;                   // a line longer than the chunk: cannot happen, but never loop
      continue;
    }
    if (s_sz0 >= FILE_MAX) {
      if (f) f.close();
      f = File();
      rotate();
    }
    if (!f) f = LittleFS.open(P0, "a");
    if (!f || f.write((const uint8_t *)ch + off, last - off) != last - off) {
      s_saved += last;                  // count these lines as lost: a retry would write them twice
      if (!s_warnedFull) {
        s_warnedFull = true;
        LOGW("sys", "log write to flash failed: new lines are not saved");
      }
      break;
    }
    s_sz0 += last - off;
    s_saved += last;
    s_warnedFull = false;               // a write works again: tell the next failure too
  }
  if (f) f.close();
  if (s_sz0 > sz0) fsGrew(((s_sz0 + 4095) / 4096 - (sz0 + 4095) / 4096) * 4096);   // after a rotate fsReplace did fsChanged()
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

// Copies the saved files into the ring, the older file first. At most half of the ring: new lines need room.
// Returns true when the ring has lines from the files.
static bool loadSaved() {
  File a = LittleFS.open(P1, "r"), b = LittleFS.open(P0, "r");
  uint32_t sa = a ? a.size() : 0, sb = b ? b.size() : 0, limit = s_size / 2;
  s_sz0 = sb;
  uint32_t drop = sa + sb > limit ? sa + sb - limit : 0;   // bytes to skip at the start
  bool any = false;
  char ch[256];
  for (int k = 0; k < 2; k++) {
    File &f = k ? b : a;
    uint32_t sz = k ? sb : sa, skip = min(drop, sz);
    drop -= skip;
    if (!f || skip >= sz) continue;
    f.seek(skip);
    bool cut = skip > 0;                // we start inside a line: drop it
    for (uint32_t left = sz - skip; left;) {
      size_t n = f.read((uint8_t *)ch, min<uint32_t>(sizeof(ch), left));
      if (!n) break;
      left -= n;
      for (size_t i = 0; i < n; i++) {
        if (cut) { cut = ch[i] != '\n'; continue; }
        if (ch[i] != '\n' && (ch[i] < 32 || ch[i] > 126)) ch[i] = '?';
        append(ch + i, 1, false);
        any = true;
      }
    }
    if (any && s_end && s_buf[(s_end - 1) & (s_size - 1)] != '\n') append("\n", 1, false);   // a cut last line
  }
  return any;
}

// true when the ring holds this line (a whole line, without the newline) in its last `win` bytes before `to`
static bool ringHas(const char *l, uint32_t n, uint32_t to, uint32_t win) {
  uint32_t m = s_size - 1, from = to > win ? to - win : 0;
  for (uint32_t p = from; p + n + 1 <= to; p++) {
    if (p && s_buf[(p - 1) & m] != '\n') continue;
    uint32_t i = 0;
    while (i < n && s_buf[(p + i) & m] == l[i]) i++;
    if (i == n && s_buf[(p + n) & m] == '\n') return true;
  }
  return false;
}

void begin() {
  s_size = 131072;
  s_buf = (char *)ps_malloc(s_size);
  if (!s_buf) s_buf = (char *)malloc(s_size = 4096);   // no PSRAM: a small ring in internal RAM
  if (!s_buf) return;
  s_reason = esp_reset_reason();

  // RTC memory after a power loss holds random bytes: the magic and the crc find that
  bool kept = s_reason != ESP_RST_POWERON && r.magic == RTC_MAGIC && r.crc == hdrCrc();
  uint32_t boots = kept ? r.boots + 1 : 1;
  // The saved lines come first. The RTC tail holds the newest lines: some may be saved already (a planned
  // restart saves them) and some not (a crash). Take the lines after the last one that the files have.
  s_fsOk = LittleFS.begin(true);
  if (s_fsOk) retention();
  bool old = s_fsOk && loadSaved();
  s_saved = s_end;
  if (kept && r.end) {
    uint32_t n = min(r.end, TAIL), at = r.end - n;
    bool skip = r.end > TAIL;           // the oldest line is cut: drop it
    char line[200];
    uint32_t len = 0, cut = 0;   // cut = where the new lines start in the tail (a position in 0..n)
    for (uint32_t i = 0; i < n; i++) {
      char c = r.tail[(at + i) & (TAIL - 1)];
      if (skip) { skip = c != '\n'; cut = i + 1; continue; }
      if (c == '\n') {
        if (len < sizeof(line) && old && ringHas(line, len, s_saved, 16384)) cut = i + 1;
        len = 0;
      } else {
        if (c < 32 || c > 126) c = '?';
        if (len < sizeof(line)) line[len] = c;
        len++;
      }
    }
    for (uint32_t i = cut; i < n; i++) {
      char c = r.tail[(at + i) & (TAIL - 1)];
      if (c != '\n' && (c < 32 || c > 126)) c = '?';
      append(&c, 1, false);
    }
    old = old || cut < n;
  }
  // One mark that reads right in both orders: oldest first (download) and newest first (page)
  if (old) mark("---- restart: older lines are from the previous run ----");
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
  static uint32_t last, lastT;
  static bool first = true;
  const uint32_t now = millis();
  // Save the new lines: at once (10 s apart at most) after a warning or an error, else every 5 minutes
  if (now - s_lastFlush >= (s_urgent ? 10000UL : 300000UL)) flush();
  // NTP: start with the first working uplink, then watch for the first valid time
  if (!(s_ntp && s_timeOk) && now - lastT >= 1000) {
    lastT = now;
    if (!s_ntp && Net::internetOk()) {
      configTime(0, 0, "pool.ntp.org", "time.google.com");
      s_ntp = true;
    }
    if (!s_timeOk && time(nullptr) >= MIN_TIME) {
      s_timeOk = true;
      LOGI("sys", "clock set by NTP (UTC)");
      retention();
    }
  }
  // First line 60 s after boot, then every 6 hours
  if (now - last < (first ? 60000UL : 21600000UL)) return;
  first = false;
  last = millis();
  retention();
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

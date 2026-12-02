#include "preset_lists.h"
#include "log.h"
#include <LittleFS.h>
#include <esp_heap_caps.h>
#include <esp_rom_crc.h>
#include "app.h"              // feedWdt()
#include "dns_lock.h"         // the DNS path reads s_hs/s_count under it
#include "app_config.h"       // on/off in NVS
#include "app_network.h"      // Net::internetOk(): downloads only while the internet is up
#include "rule_list.h"        // fsReplace(), fsFree(), fsChanged()
#include "json_min.h"         // index.json reader
#include "list_hash.h"        // 48-bit hash, binary search

namespace PresetLists {

using NetFetch::Err;
using NetFetch::Status;

// GitHub release "lists". Override for a local test server (plain http works there too):
// -DP5_LISTS_BASE=\"http://192.168.50.x:8000/\"
#ifdef P5_LISTS_BASE
#define LISTS_BASE P5_LISTS_BASE
#else
#define LISTS_BASE "https://github.com/san40pan40/p5-portal/releases/download/lists/"
#endif

static const uint32_t DAY_MS    = 24UL * 3600 * 1000;
static const uint32_t HOUR_MS   = 3600UL * 1000;
using ListHash::ES;                                    // entry size: 48-bit hashes
static const size_t   CHUNK     = 16 * 1024;          // load step; DNS is served between the steps
static const size_t   INDEX_MAX = 8192;
static const char *PATH_BIN = "/bl/p5.bin", *PATH_TMP = "/bl/p5.tmp";
static const char *PATH_INDEX = "/bl/index.json", *PATH_INDEX_TMP = "/bl/index.tmp";

struct Meta {                                         // the "p5" entry of index.json
  char     id[24], name[64], license[24], homepage[64], updated[12];
  uint32_t count, bytes, crc;                         // 0 = unknown
};

// Known before the first index.json is downloaded (names on the page)
static Meta s_meta = {"p5", "StevenBlack hosts (base) + HaGeZi Multi LIGHT", "MIT + GPL-3.0",
                      "https://github.com/san40pan40/p5-portal/releases/tag/lists", "", 0, 0, 0};

enum Run : uint8_t { RUN_NONE, RUN_INDEX, RUN_FILE };   // the NetFetch job we started and wait for

static State    s_state = OFF;
static Run      s_run = RUN_NONE;
static Status   s_job;                                // status of our job (the NetFetch task writes it)
static Status   s_err;                                // the last failed attempt (state FAILED = show it)
static uint8_t *s_hs;                                 // all hashes (ES bytes each, LE), PSRAM; null = not active
static uint32_t s_count, s_crc, s_bytes;              // of the loaded file
static uint32_t s_nextTry, s_lastCheck;               // millis()
static bool     s_wait;                               // wait for s_nextTry (after a failure); false = act now
static bool     s_checkDue;                           // fetch index.json at the next chance

uint32_t totalKb() { return LittleFS.totalBytes() / 1024; }
uint32_t freeKb() {
  const size_t fr = fsFree();
  return fr > FS_RESERVE ? (fr - FS_RESERVE) / 1024 : 0;
}

// ================================================================ load / lookup
// Replaces the active table under DnsLock and frees the old one after the unlock
static void swapHashes(uint8_t *hs, uint32_t cnt) {
  uint8_t *old;
  {
    DnsLock::Write w;
    old = s_hs;
    s_hs = hs;
    s_count = cnt;
  }
  free(old);
}

// Loads the file p into a new PSRAM buffer and checks its header and crc. Then it frees the old
// buffer. It reads CHUNK bytes per step; the old data stays in use until the swap.
// On failure the old data stays active.
// verifyOnly: check the header and crc through a small heap buffer; no PSRAM, no swap.
// Returns E_NONE, E_FS (no file), E_BAD_FILE (the file is deleted) or E_MEM (no memory).
static Err load(const char *p, bool verifyOnly = false) {
  using namespace NetFetch;
  File f = LittleFS.open(p, "r");
  if (!f) return E_FS;
#ifdef P5_PROFILE
  const uint32_t t0 = millis();
#endif
  const size_t len = f.size();
  uint8_t h[HDR_SIZE];
  uint32_t cnt = 0, crc = 0, c = 0;
  bool ok = f.read(h, HDR_SIZE) == HDR_SIZE && !memcmp(h, "P5BL", 4) && h[4] == 1 && h[5] == ES * 8;
  if (ok) {
    memcpy(&cnt, h + 8, 4);                           // little-endian, like the ESP32
    memcpy(&crc, h + 12, 4);
    ok = cnt && (uint64_t)cnt * ES + HDR_SIZE == len;
  }
  const size_t n = ok ? cnt * ES : 0, step = verifyOnly ? 2048 : CHUNK;
  uint8_t *hs = !ok ? nullptr : verifyOnly ? (uint8_t *)malloc(step) : (uint8_t *)ps_malloc(n);
  Err e = !ok ? E_BAD_FILE : hs ? E_NONE : E_MEM;
  for (size_t o = 0; e == E_NONE && o < n; o += step) {
    const size_t k = min(step, n - o);
    uint8_t *d = verifyOnly ? hs : hs + o;
    if (f.read(d, k) != k) e = E_BAD_FILE;
    c = esp_rom_crc32_le(c, d, k);                    // same as zlib.crc32 of the payload
    feedWdt();                                        // a big list takes several seconds
  }
  f.close();
  if (e == E_NONE && c != crc) e = E_BAD_FILE;
  if (e != E_NONE || verifyOnly) {
    free(hs);
    if (e == E_BAD_FILE) {
      LOGW("list", "%s: bad file, deleted", p);
      LittleFS.remove(p);
      fsChanged();
    }
    return e;
  }
  swapHashes(hs, cnt);                                // the new data replaces the old data
  s_crc = crc;
  s_bytes = len;
  LOGI("list", "%u hashes loaded, PSRAM free %u", (unsigned)cnt, (unsigned)ESP.getFreePsram());
#ifdef P5_PROFILE
  LOGI("list", "load took %u ms", (unsigned)(millis() - t0));
#endif
  return E_NONE;
}

// h = FNV-1a 64 of each suffix; the list stores (h ^ h >> 48) & 0xFFFFFFFFFFFF (see build_lists.py).
// fullHash: the hash of the full name (o = 0), already computed by the caller.
static int lookup(const char *name, size_t n, size_t &off, uint64_t fullHash) {
  for (size_t o = 0;;) {
    const char *dot = (const char *)memchr(name + o, '.', n - o);
    if (!dot) return -1;                              // a bare TLD is never looked up
    const uint64_t h = o ? ListHash::h48(name + o, n - o) : fullHash;
    if (ListHash::find(s_hs, s_count, h)) {
      off = o;
      return 0;
    }
    o = dot - name + 1;
  }
}

#ifdef P5_PROFILE
static uint32_t s_profUs, s_profMax, s_profCnt;       // only the DNS task uses them
static bool     s_profDue;

void profileLog() {
  if (!s_profDue) return;
  s_profDue = false;
  LOGI("list", "lookup avg %u us, max %u us (%u queries), heap %u, PSRAM %u", (unsigned)(s_profUs / s_profCnt),
       (unsigned)s_profMax, (unsigned)s_profCnt, (unsigned)ESP.getFreeHeap(), (unsigned)ESP.getFreePsram());
}
#endif

int match(const char *name, size_t n, size_t &off, uint64_t h48) {
  if (!s_hs) return -1;
#ifdef P5_PROFILE                                     // lookup timing; profileLog() prints it
  const uint32_t t0 = micros();
  const int hit = lookup(name, n, off, h48);
  const uint32_t us = micros() - t0;
  s_profUs += us;
  s_profMax = max(s_profMax, us);
  if (++s_profCnt % 50 == 0) s_profDue = true;
  return hit;
#else
  return lookup(name, n, off, h48);
#endif
}

// ================================================================ index.json (minimal JSON reader)
// Only what index.json needs: {"lists":[{flat object}, ...]}. The reader is in json_min.h.
using JsonMin::ws;

static bool readEntry(const char *&p, Meta &e) {
  return JsonMin::object(p, [&e](const char *k, const char *&p) {
    struct { const char *k; char *dst; size_t n; } S[] = {{"id", e.id, sizeof(e.id)}, {"name", e.name, sizeof(e.name)},
        {"license", e.license, sizeof(e.license)}, {"homepage", e.homepage, sizeof(e.homepage)},
        {"updated", e.updated, sizeof(e.updated)}};
    for (auto &s : S)
      if (!strcmp(k, s.k)) return *p == '"' ? JsonMin::str(p, s.dst, s.n) : true;
    uint32_t *num = !strcmp(k, "count") ? &e.count : !strcmp(k, "bytes") ? &e.bytes : !strcmp(k, "crc") ? &e.crc : nullptr;
    if (num && isdigit((unsigned char)*p)) *num = strtoul(p, (char **)&p, 10);
    return true;
  });
}

// Reads /bl/index.json in one step and keeps its "p5" entry
static void parseIndex() {
  File f = LittleFS.open(PATH_INDEX, "r");
  if (!f) return;
  const size_t n = f.size();
  char *js = n <= INDEX_MAX ? (char *)malloc(n + 1) : nullptr;
  const bool got = js && f.read((uint8_t *)js, n) == n;
  f.close();
  if (!got) return free(js);
  js[n] = 0;
  const char *p = js;
  bool ok = JsonMin::object(p, [](const char *k, const char *&p) {
    if (strcmp(k, "lists")) return true;
    if (*p++ != '[') return false;
    for (;;) {
      ws(p);
      if (*p == ']') {
        p++;
        return true;
      }
      Meta e{};
      if (!readEntry(p, e)) return false;
      if (!strcmp(e.id, ID)) {
        if (!e.name[0]) strlcpy(e.name, ID, sizeof(e.name));
        s_meta = e;
      }
      ws(p);
      if (*p == ',') p++;
    }
  });
  free(js);
  LOGI("list", "index.json %s", ok ? "ok" : "malformed");
}

// ================================================================ state
// Result of a download or a load: READY, or a new try in an hour.
// NEED_LOAD when only PSRAM was missing (the file is good). st = the failed job, if any.
static void finish(Err e, const Status *st = nullptr) {
  if (e == NetFetch::E_NONE) {
    s_state = READY;
    s_err = Status();
    return;
  }
  s_err = st ? *st : Status();
  s_err.err = e;
  s_err.state = NetFetch::FAILED;
  s_state = e == NetFetch::E_MEM ? NEED_LOAD : NEED_FILE;
  s_nextTry = millis() + HOUR_MS;
  s_wait = true;
  LOGW("list", "failed (err %u), %s, retry in 1 h", e, s_hs ? "old data stays active" : "not active");
}

// Load the local file. No file or a bad file: download it now.
static void loadBin() {
  const Err e = load(PATH_BIN);
  if (e == NetFetch::E_NONE || e == NetFetch::E_MEM) return finish(e);
  s_state = NEED_FILE;
  s_wait = false;
}

void begin() {
  LittleFS.mkdir("/bl");
  LittleFS.remove(PATH_TMP);                          // a download cut off by a reboot
  parseIndex();
  if (Config::presetListOn()) {
    loadBin();
    s_checkDue = true;
  } else {
    LittleFS.remove(PATH_BIN);                        // a list that is off keeps no file
  }
  fsChanged();
}

uint32_t setEnabled(bool on) {
  if (on == (s_state != OFF)) return 0;
  if (on) {
    const uint32_t need = (s_meta.bytes + 1023) / 1024;   // 0 = size unknown yet: the download checks it
    if (need > freeKb()) return need;
    s_state = NEED_FILE;
    s_wait = false;
    if (s_run != RUN_INDEX) s_checkDue = true;      // a running index job already brings the news
  } else {
    swapHashes(nullptr, 0);
    LittleFS.remove(PATH_BIN);
    fsChanged();
    s_state = OFF;
    LOGI("list", "off, free %u KB", (unsigned)freeKb());
  }
  s_err = Status();
  Config::setPresetListOn(on);
  return 0;
}

Info info() {
  const bool a = s_hs;
  return {s_meta.name, s_meta.license, s_meta.homepage, s_meta.updated, a ? s_count : s_meta.count,
          a ? s_bytes : s_meta.bytes, s_state, s_run == RUN_FILE, s_job.progress, a,
          s_err.state == NetFetch::FAILED ? &s_err : nullptr};
}

uint32_t stateCode() { return s_state | (s_run != RUN_NONE) << 2 | (s_err.state == NetFetch::FAILED) << 3; }

bool pending() { return s_run != RUN_NONE || (s_state == NEED_FILE && s_err.state != NetFetch::FAILED); }

// ================================================================ scheduler (loop thread)
// index.json is in PATH_INDEX_TMP: keep it, and queue a download when the list file changed
static void indexDone() {
  if (s_job.state != NetFetch::DONE || !fsReplace(PATH_INDEX_TMP, PATH_INDEX)) {
    s_lastCheck = millis() - DAY_MS + HOUR_MS;        // no index (offline, no release): try again in an hour
    return;
  }
  s_lastCheck = millis();
  parseIndex();
  if (s_state == READY && s_meta.crc && s_meta.crc != s_crc) {
    s_state = NEED_FILE;                              // a new version: download it now
    s_wait = false;
  }
}

// The list file is in PATH_TMP. Its header and crc are checked first (no PSRAM needed). Only a good
// file replaces PATH_BIN; on a failure the old file and the old PSRAM data stay. The old data stays
// active until the new data is in PSRAM. If there is no PSRAM for the old and the new data together,
// the old data is freed first (a short gap in the filter).
// A good file that does not fit PSRAM is kept (NEED_LOAD tries to load it again).
static void fileDone() {
  using namespace NetFetch;
  if (s_state == OFF) {                               // switched off during the download
    LittleFS.remove(PATH_TMP);
    return fsChanged();
  }
  if (s_job.state != DONE) return finish(s_job.err, &s_job);   // NetFetch deleted the partial file
  Err e = load(PATH_TMP, true);                       // deletes a bad file
  if (e != E_NONE) {
    LittleFS.remove(PATH_TMP);
    fsChanged();
    return finish(e == E_MEM ? E_FS : e);             // retry the download in an hour; the old data stays
  }
  if (!fsReplace(PATH_TMP, PATH_BIN)) return finish(E_FS);
  e = load(PATH_BIN);
  if (e == E_MEM && s_hs) {
    swapHashes(nullptr, 0);
    e = load(PATH_BIN);
  }
  finish(e);
}

static bool startJob(Run r, const char *url, const char *path, size_t maxLen) {
  if (NetFetch::start(NetFetch::JOB_GET, &s_job, url, path, maxLen) == NetFetch::E_BUSY) return false;
  s_run = r;                                          // other refusals: the result is in s_job
  return true;
}

void loop() {
  if (s_run != RUN_NONE) {
    if (NetFetch::busy()) return;
    const Run r = s_run;
    s_run = RUN_NONE;
    r == RUN_INDEX ? indexDone() : fileDone();
    return;
  }
  static uint32_t lastTry;
  if (s_state == OFF || millis() - lastTry < 1000) return;
  lastTry = millis();
  if (s_wait && (int32_t)(millis() - s_nextTry) >= 0) s_wait = false;   // checked every second: no wrap
  const bool due = !s_wait;
  if (s_state == NEED_LOAD) {
    if (due) loadBin();
    return;
  }
  if (NetFetch::busy() || !Net::internetOk()) return;
  if (s_checkDue || millis() - s_lastCheck > DAY_MS) {
    if (startJob(RUN_INDEX, LISTS_BASE "index.json", PATH_INDEX_TMP, INDEX_MAX)) s_checkDue = false;
    return;                                           // E_BUSY: a file OTA upload, try again later
  }
  if (s_state != NEED_FILE || !due) return;
  // An update with no room for two files: delete the old file. Its PSRAM data stays active.
  // With too little RAM for TLS, start() refuses the job. Then the file must stay.
  if (s_hs && (s_meta.bytes + 1023) / 1024 > freeKb() &&
      heap_caps_get_largest_free_block(MALLOC_CAP_INTERNAL) >= NetFetch::MIN_HEAP) {
    LittleFS.remove(PATH_BIN);
    fsChanged();
  }
  startJob(RUN_FILE, LISTS_BASE "p5.bin", PATH_TMP, (size_t)freeKb() * 1024);
}

}  // namespace PresetLists

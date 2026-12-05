#include "net_fetch.h"
#include "log.h"
#include <atomic>
#include <NetworkClientSecure.h>
#include <HTTPClient.h>
#include <Update.h>
#include <esp_ota_ops.h>
#include <esp_heap_caps.h>
#include <LittleFS.h>
#include "app_board.h"
#include "rule_list.h"         // fsRemove(), fsChanged()
#include "version_gen.h"

namespace NetFetch {

static const char    *URL_LATEST = "https://github.com/san40pan40/p5-portal/releases/latest";
static const char     URL_FW[]   = "https://github.com/san40pan40/p5-portal/releases/download/%s/firmware.bin";
static const uint32_t TIMEOUT_MS = 10000;
static const uint32_t STACK      = 10240;      // TLS handshake is stack-hungry; ~2 KB margin over 8 KB

// s points to the caller's status record of the current job. The job task writes *s while s_busy
// is set. The task fills the text fields BEFORE it sets the final state.
static Status            *s;
static std::atomic<bool> s_busy{false};
static char              s_url[160], s_path[32];   // JOB_GET
static size_t            s_max;

bool busy() { return s_busy; }

static void finish(State st, Err e = E_NONE, int code = 0, const char *detail = "") {
  s->err  = e;
  s->code = code;
  strlcpy(s->detail, detail, sizeof(s->detail));
  s->state.store(st, std::memory_order_release);   // last: the reader then sees the fields above
  if (st == FAILED) LOGW("ota", "job %u failed: err %u code %d %s", s->job, e, code, detail);
}

static void httpFail(int code) {
  if (code < 0) finish(FAILED, E_CONNECT, code, HTTPClient::errorToString(code).c_str());
  else          finish(FAILED, E_HTTP, code);
}

// GitHub answers /releases/latest with a redirect to .../releases/tag/<tag>, or to .../releases
// when there are no releases. Only the Location header is read: no API, no rate limit.
static void runCheck(NetworkClient &c, HTTPClient &h) {
  h.setFollowRedirects(HTTPC_DISABLE_FOLLOW_REDIRECTS);
  if (!h.begin(c, URL_LATEST)) return finish(FAILED, E_CONNECT);
  int code = h.GET();
  if (code != 301 && code != 302) return httpFail(code);
  const String &loc = h.getLocation();
  int i = loc.indexOf("/releases/tag/");
  size_t n = 0;
  if (i >= 0)                                    // keep only safe tag characters (shown in HTML/JSON)
    for (const char *p = loc.c_str() + i + 14; *p && n + 1 < sizeof(s->latest); p++) {
      if (!isalnum((unsigned char)*p) && !strchr(".-_+", *p)) break;
      s->latest[n++] = *p;
    }
  s->latest[n] = 0;
  LOGI("ota", "latest release: %s", n ? s->latest : "(none)");
  finish(DONE);
}

// Reads a body of len bytes from h in chunks of up to 1 KB into sink, updating s->progress.
// Stops on a sink error (E_FLASH), a stalled or closed connection (E_TIMEOUT). got = bytes read.
static Err pump(HTTPClient &h, int len, bool (*sink)(const uint8_t *, size_t), int &got) {
  uint8_t *buf = (uint8_t *)malloc(1024);
  NetworkClient *st = h.getStreamPtr();
  Err e = buf ? E_NONE : E_FLASH;
  uint32_t last = millis();
  got = 0;
  while (e == E_NONE && got < len) {
    int a = st->available();
    int r = a > 0 ? st->read(buf, a < 1024 ? a : 1024) : 0;
    if (r > 0) {
      if (!sink(buf, r)) e = E_FLASH;
      got += r;
      last = millis();
      s->progress = (uint64_t)got * 100 / len;
      delay(1);                                  // yield: let the web/DNS loop and IDLE run
    } else if (!st->connected() || millis() - last > TIMEOUT_MS) {
      e = E_TIMEOUT;                             // nothing read: stalled or closed — never spin forever
    } else {
      delay(2);
    }
  }
  free(buf);
  return e;
}

// Fixed for all P5 Portal versions. "used" and the boot log keep it in the image.
extern "C" const char P5_FW_MAGIC[] __attribute__((used)) = "#P5PORTAL-FW-MAGIC-v1:78e6b512b9af4ddf";
static size_t s_mark;                            // matched marker bytes; == strlen = found

void markReset() { s_mark = 0; }

// The first marker character is unique in the marker: on a mismatch, a new match can start only there
void markFeed(const uint8_t *b, size_t n) {
  const size_t len = sizeof(P5_FW_MAGIC) - 1;
  for (size_t i = 0; i < n && s_mark < len; i++) {
    if (b[i] == (uint8_t)P5_FW_MAGIC[s_mark]) s_mark++;
    else s_mark = b[i] == (uint8_t)P5_FW_MAGIC[0];
  }
}

bool fwSink(const uint8_t *b, size_t n) {
  markFeed(b, n);
  return Update.write((uint8_t *)b, n) == n;
}

static bool imageIsOurs() {
  if (s_mark == sizeof(P5_FW_MAGIC) - 1) return true;
  LOGW("ota", "no P5 Portal marker in the image: refused");
  esp_ota_set_boot_partition(esp_ota_get_running_partition());
  return false;
}

Err fwEnd() {
  if (!Update.end(true)) return E_FLASH;
  return imageIsOurs() ? E_NONE : E_NOT_P5;
}

// Download the release asset (GitHub redirects to its asset CDN) straight into the OTA partition.
// Update.end(true) verifies the image; on any failure the running firmware stays the boot one.
static void runInstall(NetworkClient &c, HTTPClient &h) {
  char url[sizeof(URL_FW) + 112];
  snprintf(url, sizeof(url), URL_FW, s->latest);   // the tag that the check found
  h.setFollowRedirects(HTTPC_FORCE_FOLLOW_REDIRECTS);
  if (!h.begin(c, url)) return finish(FAILED, E_CONNECT);
  int code = h.GET();
  if (code != 200) return httpFail(code);
  const int len = h.getSize();
  const esp_partition_t *part = esp_ota_get_next_update_partition(NULL);
  if (len <= 0) return finish(FAILED, E_SIZE);
  if (!part || (size_t)len > part->size) return finish(FAILED, E_TOO_BIG, len / 1024);
  LOGI("ota", "firmware %d bytes -> %s", len, part->label);

  Board::setActivity(Board::UPDATE);          // purple LED
  if (!Update.begin(len)) {
    Board::setActivity(Board::IDLE);
    return finish(FAILED, E_FLASH, 0, Update.errorString());
  }
  markReset();                                   // only after begin(): Update now belongs to this job
  int got;
  Err e = pump(h, len, fwSink, got);
  if (e == E_NONE) e = fwEnd();
  if (e == E_NOT_P5) {
    Board::setActivity(Board::IDLE);
    return finish(FAILED, E_NOT_P5);
  }
  if (e != E_NONE) {
    String err = Update.errorString();           // read before abort() resets it
    Update.abort();
    Board::setActivity(Board::IDLE);
    return finish(FAILED, e, got / 1024, e == E_FLASH ? err.c_str() : "");
  }
  LOGI("ota", "firmware written, %d bytes", got);
  finish(DONE);                                  // the web layer offers the restart; LED stays purple
}

// ---- JOB_GET: s_url -> s_path, at most s_max bytes
static File s_file;

static bool fileSink(const uint8_t *b, size_t n) { return s_file.write(b, n) == n; }

static void runGet(NetworkClient &c, HTTPClient &h) {
  h.setFollowRedirects(HTTPC_FORCE_FOLLOW_REDIRECTS);
  if (!h.begin(c, s_url)) return finish(FAILED, E_CONNECT);
  int code = h.GET();
  if (code != 200) return httpFail(code);
  const int len = h.getSize();
  if (len <= 0) return finish(FAILED, E_SIZE);
  fsRemove(s_path);                              // a leftover of a failed attempt
  if ((size_t)len > s_max) {
    char d[12];
    snprintf(d, sizeof(d), "%u", (unsigned)(s_max / 1024));
    return finish(FAILED, E_SPACE, (len + 1023) / 1024, d);
  }
  s_file = LittleFS.open(s_path, "w");
  if (!s_file) return finish(FAILED, E_FS);
  int got;
  Err e = pump(h, len, fileSink, got);
  s_file.close();
  if (e != E_NONE) fsRemove(s_path);
  else fsChanged();                              // the free space changed
  if (e != E_NONE) return finish(FAILED, e == E_FLASH ? E_FS : e);
  LOGI("ota", "%s: %d bytes", s_path, got);
  finish(DONE);
}

static void task(void *) {
  {
    NetworkClientSecure c;
    c.useBuiltinCACertBundle();
    c.setHandshakeTimeout(TIMEOUT_MS / 1000);    // seconds
    HTTPClient h;
    h.setUserAgent("P5-Portal/" FW_VERSION);
    h.setConnectTimeout(TIMEOUT_MS);
    h.setTimeout(TIMEOUT_MS);
    if (s->job == JOB_FW_CHECK)        runCheck(c, h);
    else if (s->job == JOB_FW_INSTALL) runInstall(c, h);
#ifdef P5_LISTS_BASE                             // a local test server may use plain http
    else if (!strncmp(s_url, "http:", 5)) {
      NetworkClient plain;
      runGet(plain, h);
    }
#endif
    else runGet(c, h);
    h.end();
  }                                              // TLS context freed here
#ifdef P5_PROFILE
  LOGI("ota", "done, stack left %u B, heap %u B", (unsigned)uxTaskGetStackHighWaterMark(NULL),
                (unsigned)heap_caps_get_free_size(MALLOC_CAP_INTERNAL));
#endif
  s_busy = false;
  vTaskDelete(NULL);
}

Err start(Job job, Status *out, const char *url, const char *path, size_t maxLen) {
  bool expected = false;
  if (!s_busy.compare_exchange_strong(expected, true)) return E_BUSY;
  if (Update.isRunning()) { s_busy = false; return E_BUSY; }    // a file OTA upload is in progress
  const size_t blk = heap_caps_get_largest_free_block(MALLOC_CAP_INTERNAL);
  Status n;                                       // fresh status; an install keeps the tag it installs
  if (job == JOB_FW_INSTALL) strlcpy(n.latest, out->latest, sizeof(n.latest));
  if (job == JOB_FW_INSTALL && !n.latest[0]) { s_busy = false; return E_NO_TAG; }   // out is unchanged
  n.job = job;
  s = out;
  *s = n;
  strlcpy(s_url, url, sizeof(s_url));
  strlcpy(s_path, path, sizeof(s_path));
  s_max = maxLen;
  if (blk < MIN_HEAP) {
    finish(FAILED, E_HEAP, blk / 1024);
    s_busy = false;
    return E_HEAP;
  }
  s->state = RUNNING;
  LOGI("ota", "job %u start, largest internal block %u B", job, (unsigned)blk);
  if (xTaskCreate(task, "fetch", STACK, nullptr, 1, nullptr) != pdPASS) {
    finish(FAILED, E_TASK);
    s_busy = false;
    return E_TASK;
  }
  return E_NONE;
}

}  // namespace NetFetch

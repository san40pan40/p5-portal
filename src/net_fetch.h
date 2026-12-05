#pragma once
/*
 * NetFetch — HTTPS jobs in one background FreeRTOS task, so loop() (web panel, DNS) keeps
 * running while a TLS session is open. One job (one TLS session) at a time; the task is
 * created per job and deletes itself when done. CA check: the built-in Mozilla bundle.
 *
 * Jobs: firmware version check (GitHub "latest release" redirect), firmware install
 * (asset firmware.bin of the checked tag -> Update), and a GET of a URL into a file (PresetLists uses it
 * for index.json and the list file; it verifies the file itself).
 * The caller owns the Status record of its job and reads it; texts for errors live in the web layer (i18n).
 */
#include <Arduino.h>
#include <atomic>

namespace NetFetch {

enum Job : uint8_t { JOB_NONE, JOB_FW_CHECK, JOB_FW_INSTALL, JOB_GET };
enum State : uint8_t { IDLE, RUNNING, DONE, FAILED };
enum Err : uint8_t {
  E_NONE,
  E_BUSY,      // another job / an OTA upload is running
  E_HEAP,      // not enough internal RAM for TLS (code = largest free block, KB)
  E_TASK,      // could not create the task
  E_CONNECT,   // connection / TLS failed (code = HTTPClient error, detail = its text)
  E_HTTP,      // unexpected HTTP status (code)
  E_SIZE,      // the server did not send the file size
  E_TOO_BIG,   // the file does not fit the OTA partition (code = size, KB)
  E_TIMEOUT,   // download stalled or the connection dropped
  E_FLASH,     // Update error (detail = Update.errorString())
  E_SPACE,     // GET: the file is larger than the limit (code = needed KB, detail = limit KB)
  E_BAD_FILE,  // list file: bad header, length or crc
  E_FS,        // could not write the file
  E_MEM,       // not enough PSRAM to load the list
  E_NOT_P5,    // the image has a different project name: not P5 Portal firmware
  E_NO_TAG,    // install: no checked release tag is known
};

constexpr size_t MIN_HEAP = 60 * 1024;   // TLS needs ~45-55 KB of internal RAM in one piece

// The fetch task writes the fields and then stores `state` (release). A reader loads `state` first
// (acquire, also in a copy): the other fields are then final when state != RUNNING.
struct Status {
  Job     job      = JOB_NONE;
  std::atomic<State> state{IDLE};
  Err     err      = E_NONE;
  uint8_t progress = 0;        // install / GET: 0..100
  int     code     = 0;        // see Err
  char    latest[40] = "";     // check: latest release tag, "" = no releases yet
  char    detail[48] = "";

  Status() = default;
  Status(const Status &o) { *this = o; }
  Status &operator=(const Status &o) {
    const State st = o.state.load(std::memory_order_acquire);
    job = o.job;
    err = o.err;
    progress = o.progress;
    code = o.code;
    memcpy(latest, o.latest, sizeof(latest));
    memcpy(detail, o.detail, sizeof(detail));
    state.store(st, std::memory_order_release);
    return *this;
  }
};

// Starts a job. Returns E_NONE (started) or the reason. On E_BUSY and E_NO_TAG nothing changes; on the other errors
// *out holds the failure. The task writes *out until busy() is false: out must stay valid.
// The text fields are final once state != RUNNING. An install keeps out->latest.
// JOB_GET: url -> path (a partial file is deleted); maxLen = size limit in bytes (E_SPACE).
Err  start(Job job, Status *out, const char *url = "", const char *path = "", size_t maxLen = 0);
bool busy();

// Firmware marker: each P5 Portal image contains this string. An upload without it is refused.
// The first character occurs only once in the marker, so a simple byte matcher finds it.
extern "C" const char P5_FW_MAGIC[];

// Firmware writers call markReset() before the first chunk and markFeed() for each written chunk.
void markReset();
void markFeed(const uint8_t *b, size_t n);

// Writes one chunk of a firmware image (marker scan + Update.write). false = the write failed.
bool fwSink(const uint8_t *b, size_t n);

// Ends and verifies the image (Update.end(true)) and checks the marker. E_NONE = good image.
// E_FLASH: Update failed (read Update.errorString()). E_NOT_P5: no marker; the running
// partition is the boot partition again.
Err fwEnd();

}  // namespace NetFetch

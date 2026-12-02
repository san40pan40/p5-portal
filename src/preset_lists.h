#pragma once
/*
 * PresetLists — the ready-made blocklist "p5" (StevenBlack + HaGeZi), built by scripts/build_lists.py
 * and downloaded from the GitHub release "lists" into LittleFS (/bl/p5.bin).
 *
 * The file is a sorted array of FNV-1a hashes of domains, folded to 48 bits (format: see
 * build_lists.py). When the list is on, the file is loaded into PSRAM as is (6 bytes per entry).
 * A lookup is a binary search there. Reading 1 KB blocks from LittleFS per lookup was measured at
 * ~1.7 ms per suffix (too slow). Every entry also blocks its subdomains: match() walks the parents
 * of the queried name.
 *
 * Everything except the download runs on the loop() thread (DNS + web). loop() is a small
 * scheduler: it starts NetFetch jobs (index.json, then the list file). It verifies and loads a
 * downloaded file, then swaps it in. Thus a lookup never sees a half-written file.
 * On/off is stored in NVS through Config (key "bl").
 */
#include <Arduino.h>
#include "net_fetch.h"

namespace PresetLists {

constexpr size_t HDR_SIZE   = 16;
constexpr size_t FS_RESERVE = 64 * 1024;   // kept free in LittleFS for the user's rule lists
constexpr const char *ID    = "p5";        // list id: URL /dns/bl?id=p5, NVS value, log tag

// OFF: the list is off. NEED_FILE: download the file. NEED_LOAD: the file is good, but there was no
// PSRAM for it (try again later). READY: the data is in PSRAM and up to date.
enum State : uint8_t { OFF, NEED_FILE, NEED_LOAD, READY };

struct Info {                     // snapshot for the web page
  const char *name, *license, *homepage, *updated;   // "" = unknown
  uint32_t count, bytes;          // the data in PSRAM if active, otherwise the index.json values (0 = unknown)
  State    state;
  bool     loading;               // the download runs
  uint8_t  progress;              // loading: 0..100
  bool     active;                // the data is in PSRAM and blocks names (also while an update waits)
  const NetFetch::Status *err;    // the last attempt failed: why (the list tries again in an hour); nullptr = no error
};

void begin();                     // after LittleFS.begin(): load the list if it is on, read the cached index.json
void loop();                      // scheduler: daily index check, download, load
Info info();
// Turn the list on (queue the download) or off (free the data, delete the file). On: returns 0, or the
// KB the file needs when it does not fit (then nothing changes); freeKb() tells what is free.
uint32_t setEnabled(bool on);
uint32_t freeKb();                // LittleFS free space minus the reserve, KB
uint32_t totalKb();
bool pending();                   // a job runs or the list waits for its download (the page polls /api/update)
uint32_t stateCode();             // changes when the state changes or a job starts or ends

// 0 if the list blocks this name (lowercase, no trailing dot), otherwise -1. off = start of the
// matching suffix in name (the "rule"). h48: ListHash::h48(name, n), already computed by the
// caller for the answer-cache key; reused here for the full name instead of hashing it again.
// The DNS path calls it under DnsLock::Read.
int match(const char *name, size_t n, size_t &off, uint64_t h48);
#ifdef P5_PROFILE
void profileLog();                                    // lookup timing; call after DnsLock is free
#endif

}  // namespace PresetLists

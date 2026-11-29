#pragma once
/*
 * DnsLock — one mutex for the data that the DNS path reads and loopTask writes:
 * the rule sets of both RuleLists and the hash table of the preset list.
 * The mutex has priority inheritance. It is not recursive: never take it twice.
 * Never hold it during LittleFS access, server.*, LOG*, sendto, delay or a portMUX.
 *   DNS side:  DnsLock::Read  r(500); if (!r) -> answer SERVFAIL.
 *   Writers:   DnsLock::Write w;      (loopTask only, waits without a limit)
 */
#include <freertos/FreeRTOS.h>
#include <freertos/semphr.h>

namespace DnsLock {

void begin();                                     // first in setup(), before the lists load
bool take(uint32_t ms);                           // false = timeout
void give();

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
  Write();                                        // asserts that the caller is loopTask
  ~Write();
  Write(const Write &) = delete;
  Write &operator=(const Write &) = delete;
#ifdef P5_PROFILE
private:
  uint32_t _t0;
#endif
};

}  // namespace DnsLock

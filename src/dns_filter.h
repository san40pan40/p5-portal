#pragma once
/*
 * DnsFilter — a simplified "Pi-hole" for the ESP32.
 *
 * Listens for DNS queries on port 53 (all interfaces: AP clients and the home network).
 *   - domain on a blocklist -> answer 0.0.0.0 / ::  ("sinkhole")
 *   - otherwise             -> forward the query to a real DNS server (upstream)
 *                              and relay its answer to the client
 *
 * Two rule lists (see rule_list.h):
 *   blocklist  — the user's blocklist (/blocklist.txt)
 *   allowList  — the only names a device in mode 2 may resolve (/allow_only.txt)
 *   presetAllow — names of the preset lists that are allowed (/allow.txt); the user blocklist wins
 *   bypassList — DoH/DoT servers for the Guard (/doh.txt), active only while the Guard is on
 * then the preset lists (preset_lists.h), checked after the user's blocklist.
 * An own FreeRTOS task (core 1, priority 3) serves the sockets, so a slow web client cannot stop DNS.
 * The task reads the rule sets under DnsLock; loopTask writes them.
 * Plus the canaries (Firefox DoH, iCloud Private Relay -> NXDOMAIN): the client then uses us.
 * Local answers without the upstream: private reverse zones, home.arpa, localhost, _dns.resolver.arpa.
 */
#include <Arduino.h>
#include <atomic>
#include <esp_timer.h>
#include <freertos/FreeRTOS.h>          // portMUX_TYPE
#include "rule_list.h"
#include "ring.h"

// Which list matched (for the log and the buttons on the page)
enum class RuleSource : uint8_t { None, Blocklist, Bypass, Canary, Preset, Device };

struct DnsLogEntry {
  char       domain[64];   // truncated if longer
  char       rule[64];     // matching rule ("" = allowed), truncated if longer
  RuleSource src;
  uint8_t    list;      // Preset: index in PresetLists
  IPAddress  client;    // who asked
  uint32_t   ms;        // millis() of the query
};

class DnsFilter {
public:
  static IPAddress defaultUpstream() { return IPAddress(1, 1, 1, 1); }   // Cloudflare
  static const std::string &firefoxCanary();     // use-application-dns.net

  DnsFilter();
  // AP address + mask, so the upstream can't be us. Starts the DNS task: call after loadLists().
  void begin(IPAddress apIp, IPAddress apMask);
  bool loadLists();

  RuleList &blocklist()  { return _block; }
  RuleList &bypassList() { return _bypass; }
  RuleList &presetAllow(){ return _pallow; }    // names the preset list may not block (/allow.txt)
  RuleList &allowList()  { return _allow; }     // names for devices in mode 2 (/allow_only.txt)

  // ---- Settings ----
  // The bypass list only applies while the Guard is on (AntiBypass::enabled())
  // Filter off: the cache is cleared, so names blocked again later have no old answers
  void setEnabled(bool e)    { if (!e) _pauseEnd = 0; if (!e && _enabled) _flushReq = true; _enabled = e; }
  bool enabled() const       { return _enabled.load(); }
  // SafeSearch: Google, YouTube and Bing names get the address of their safe-search server
  void setSafeSearch(bool on) { _safe = on; }
  bool safeSearch() const    { return _safe.load(); }
  // Pause: the user blocklist and the preset lists do not block for a time. Not saved.
  // The canary, the Guard list, the device modes and SafeSearch stay on.
  void pause(uint32_t sec)   { _pauseEnd = nowS() + sec; }
  void resume()              { _pauseEnd = 0; }
  uint32_t pauseLeftS() const {                  // 0 = not paused
    const uint32_t e = _pauseEnd.load(), now = nowS();
    return e > now ? e - now : 0;
  }
  bool listening() const     { return _listening.load(); }
  // Board and router addresses in the home network: they can never be the upstream (loop).
  // The home subnet (self + mask) may send queries. self = 0: not connected.
  // Returns true if the current upstream had to be reset to the default.
  bool setStaAddrs(IPAddress self, IPAddress gateway, IPAddress mask);
  // nullptr = accepted; otherwise the reason the address is not allowed (then it is not changed)
  const char *setUpstream(IPAddress ip);
  IPAddress upstream() const { return IPAddress(_upstream.load()); }
  // Fallback server for the upstream: 1.1.1.1 for Quad9, else 9.9.9.9; 0.0.0.0 for a private upstream
  static IPAddress secondaryFor(IPAddress primary);
  IPAddress secondary() const { return secondaryFor(upstream()); }
  // The upstream missed 3 answers (at most one per second): for 60 s queries go to the secondary first
  bool primaryDown() const { return _primDown.load(); }

  // ---- Statistics and log ----
  // statFailed: upstream did not answer, was unreachable, or the query was evicted from a full queue
  uint32_t statTotal = 0, statBlocked = 0, statForwarded = 0, statFailed = 0;
  // Written together under _statMux; a reader that needs both for one derived value (an average,
  // a rate) must use the matching copy-out below, not read the two fields directly.
  uint32_t statUpMs = 0, statUpN = 0;            // sum / count of upstream answer times (for the average)
  uint32_t statLockMiss = 0;                     // DnsLock timeouts: the query got SERVFAIL
  uint32_t statLimited = 0;                      // client over its rate (dropped) or with 16 open queries (SERVFAIL)
  uint32_t statSpoof = 0;                        // upstream packets that match no open query (dropped)
  uint32_t statFallback = 0;                     // queries sent to the second server
  uint32_t statCacheHit = 0, statCacheMiss = 0;  // answer cache lookups of forwarded names; see _statMux above
  uint32_t statStale = 0;                        // expired cache answers sent because both servers failed
  uint32_t cacheEntries() const { return _cacheUsed; }
  int  logCount() const { return _log.count(); }
  bool logCopy(int i, DnsLogEntry &out) const;   // 0 = newest; false = no such entry
  uint32_t stackFree() const;                    // lowest free stack of the DNS task in bytes
  // Consistent pairs for a reader on another task (loopTask): a plain read of statUpMs right after
  // statUpN, for example, can catch the sum updated but not yet the count (or the other way round).
  void upstreamTime(uint32_t &ms, uint32_t &n) const;      // sum and count of upstream answer times
  void cacheHitMiss(uint32_t &hit, uint32_t &miss) const;  // answer cache hits and misses

private:
  // ---- Answer cache (PSRAM): 32 sets x 4 ways of 512 bytes, set = h48 & 31 ----
  static const int CACHE_SETS = 32, CACHE_WAYS = 4, CACHE_SLOT = 512;
  enum Kind : uint8_t { K_FREE, K_POS, K_NEG, K_FAIL };
  enum CFlag : uint8_t { CF_OPT = 1, CF_DO = 2, CF_CD = 4, CF_NONE = 0x80 };   // CF_NONE: do not cache
  struct CacheHdr {                               // 16 bytes at the start of each slot
    uint32_t hlo;                                 // h48 bits 0-31
    uint16_t hhi;                                 // h48 bits 32-47
    uint16_t qtype;
    uint32_t storedMs;                            // millis() of the store
    uint32_t life : 17, flags : 3, kind : 2, len : 10;   // life in seconds; len = packet bytes
  };
  static const int CACHE_PKT = CACHE_SLOT - sizeof(CacheHdr);   // larger answers are not cached

  static const int RAW_MAX = 320;                 // bytes of a query kept in its raw slot (PSRAM)
  enum State : uint8_t { FREE, WAIT1, WAIT2 };    // WAIT1: only srv1 asked; WAIT2: both asked (or no srv2)
  // Bits of Pending::bad: which server answered SERVFAIL/REFUSED, which was actually sent the query.
  enum SendState : uint8_t { SRV1_BAD = 1, SRV2_BAD = 2, SRV1_SENT = 4, SRV2_SENT = 8 };
  struct Pending {                                // a query waiting for the upstream answer
    State     state = FREE;
    uint8_t   bad = 0;                            // SendState bits (SRV1_BAD, SRV2_BAD, SRV1_SENT, SRV2_SENT)
    uint16_t  newId = 0, origId = 0;
    IPAddress ip;                                 // client
    uint16_t  port = 0;
    IPAddress srv1, srv2;                         // first and second server; srv2 = 0.0.0.0: no fallback
    uint32_t  t0 = 0;                             // millis() of the first send
    int       fd = -1;                            // upstream socket of the query: the reply must come on it
    uint64_t  h48 = 0;                            // question hash, type and class: the reply must repeat them
    uint16_t  qtype = 0, qclass = 0;
    int8_t    cli = -1;                           // index in _cli
    bool      opt = false;                        // the query had an EDNS0 OPT record
    uint8_t   cf = CF_NONE;                       // cache key flags (CFlag)
    uint16_t  len = 0;                            // query bytes in the raw slot; 0 = too long to send again
    uint16_t  qEnd = 0;                           // end of the question: the slot always holds it (for SERVFAIL)
  };
  static const int MAX_PENDING = 64;              // queries come from the AP and the home network
  // A slot just freed: a late reply that still matches one is a normal race (the other server
  // answered first), not spoofing. Kept for FREED_VALID_MS after release().
  static const int FREED_N = 12;
  struct Freed {
    int       fd = -1;
    uint16_t  id = 0;
    uint64_t  h48 = 0;
    uint16_t  qtype = 0, qclass = 0;
    IPAddress srv1, srv2;                         // only the server(s) actually asked; 0 = not asked
    uint32_t  freedMs = 0;
  };
  struct Ask {                                    // the parsed client query, for forward()
    IPAddress ip;
    uint16_t  port, qtype, qclass;
    int       qEnd;
    uint64_t  h48;
    bool      opt;
    int8_t    cli;
    uint8_t   cf;                                 // cache key flags (CFlag)
  };
  struct Client {                                 // rate limit of one client address
    uint32_t ip = 0;                              // 0 = free slot
    uint32_t milliTok = 0;                        // tokens x 1000: one query costs 1000
    uint32_t lastMs = 0;
    uint8_t  pend = 0;                            // open upstream queries
  };
  static const int MAX_CLIENTS = 24;
  static const int UP_SOCKS = 4;                  // upstream sockets, each on a random port

  const char *forbiddenUpstream(IPAddress ip) const;   // reason or nullptr
  static void taskMain(void *self);
  void run();                                     // the DNS task: never returns
  void openSockets();                             // binds the sockets that are not open yet
  bool readSocket(int fd, bool client);           // up to 8 packets; true = 8 read, more can wait
  void rotate(uint32_t now);                      // gives one upstream socket a new random port
  void closeDrain();                              // closes the drain socket
  void expire(uint32_t now);
  bool allowedSource(IPAddress ip) const;         // AP subnet or home subnet
  // Negative return of clientSlot(): its own rate limit, or the whole table is full (SERVFAIL).
  static constexpr int CLIENT_RATE_LIMITED = -1, CLIENT_TABLE_FULL = -2;
  int  clientSlot(uint32_t ip, uint32_t now);     // CLIENT_RATE_LIMITED, CLIENT_TABLE_FULL, else a slot index
  void release(Pending &p);
  // True if (fd, from, id, qkey) matches a slot freed within FREED_VALID_MS
  bool freedMatch(int fd, IPAddress from, uint16_t id, uint64_t h48, uint16_t qtype, uint16_t qclass) const;
  uint8_t *raw(const Pending &p) { return _raw + (&p - _pend) * RAW_MAX; }
  bool sendUp(Pending &p, IPAddress srv, const uint8_t *b, int len);   // false = not sent
  void escalate(Pending &p);                      // asks srv2; SERVFAIL if that is not possible
  void fail(Pending &p);                          // SERVFAIL to the client, frees the slot
  // The way in set matching (h48, qtype, cf), or nullptr. Shared by cacheFind and cacheStore.
  static CacheHdr *cacheMatch(uint8_t *set, uint64_t h48, uint16_t qtype, uint8_t cf);
  // expired entries only with stale (then K_POS only)
  CacheHdr *cacheFind(uint64_t h48, uint16_t qtype, uint8_t cf, bool stale);
  bool cacheAnswer(uint64_t h48, uint16_t qtype, uint8_t cf, int qEnd, IPAddress ip, uint16_t port, bool stale);
  void cacheStore(const Pending &p, int len);
  void cacheFlush();
  void cacheSweep(uint32_t now);                  // frees entries past life + MAX_STALE_S (serve-stale cap)
  void primaryMiss(uint32_t now);
  void primaryAnswered();
  void sendTo(const uint8_t *b, int len, IPAddress ip, uint16_t port);
  void handleQuery(int len, IPAddress ip, uint16_t port);
  void handleUpstreamReply(int fd, int len, IPAddress from, uint16_t port);
  // Address in an A/AAAA answer with rcode 0: none (NODATA), 0.0.0.0 / :: (block), 127.0.0.1 / ::1
  enum Addr : uint8_t { ADDR_NONE, ADDR_SINK, ADDR_LOOP };
  // zone: offset of the SOA owner in the question name, -1 = root.
  // src: ID + question to echo back, qEnd bytes; nullptr = _buf (the query just received).
  void sendReply(int qEnd, uint16_t qtype, IPAddress ip, uint16_t port, uint8_t rcode, bool opt,
                 int zone = -1, Addr addr = ADDR_NONE, const uint8_t *src = nullptr, uint32_t ip4 = 0);   // ip4: A answer address, host order
  void sendHeaderOnly(IPAddress ip, uint16_t port, uint8_t rcode);
  void forward(int len, const Ask &a);
  Pending *findPending(uint16_t id);
  void addLog(const char *domain, const char *rule, RuleSource src, IPAddress ip, uint8_t list);

  // Only the DNS task uses the sockets, _buf, _pend and _key
  int       _fdSrv = -1;                          // client socket (port 53, all interfaces)
  int       _fdUp[UP_SOCKS] = {-1, -1, -1, -1};   // upstream sockets; a random one per query
  uint16_t  _portUp[UP_SOCKS] = {};
  int       _fdDrain = -1;                        // the last rotated-out socket: gets late answers for 3 s
  uint32_t  _drainMs = 0, _rotMs = 0, _rotLogMs = 0, _spoofLogMs = 0, _sweepMs = 0;
  Freed     _freed[FREED_N];                      // ring of recently-freed slots, oldest overwritten first
  uint8_t   _freedNext = 0;
  uint8_t   _rotNext = 0;
  uint8_t   _missRun = 0;                         // WAIT1 timeouts of the primary in a row (one per second)
  uint32_t  _missMs = 0;                          // when the last miss counted
  uint32_t  _downMs = 0;                          // when the primary went down
  std::atomic<bool> _primDown{false};
  uint8_t  *_cache = nullptr;                     // CACHE_SETS x CACHE_WAYS slots (PSRAM); nullptr = no cache
  uint32_t  _cacheUsed = 0;                       // slots with an entry
  uint8_t  *_raw = nullptr;                       // MAX_PENDING raw slots of RAW_MAX bytes (PSRAM)
  Client    _cli[MAX_CLIENTS];
  TaskHandle_t _task = nullptr;
  IPAddress _apIp, _apMask, _staSelf, _staGw;
  std::atomic<uint32_t> _staNet{0}, _staMask{0};  // home subnet; written by loopTask, read by the DNS task
  std::atomic<uint32_t> _upstream{(uint32_t)defaultUpstream()};   // read by the DNS path, written by loopTask
  std::atomic<bool>     _flushReq{false};        // upstream, home address or filter changed: reset upstream state, clear cache
  std::string _key;                              // lookup buffer of the DNS path (no malloc per query)
  static uint32_t nowS() { return (uint32_t)(esp_timer_get_time() / 1000000); }   // seconds since boot
  std::atomic<uint32_t> _pauseEnd{0};             // nowS() when the pause ends; 0 = none
  std::atomic<bool> _safe{false};
  std::atomic<bool> _enabled{true};
  std::atomic<bool> _listening{false};           // the port 53 socket is bound
  uint8_t   _buf[1500];
  Pending   _pend[MAX_PENDING];
  RuleList  _block, _bypass, _allow, _pallow;
  Ring<DnsLogEntry, 60> _log;
  mutable portMUX_TYPE  _logMux = portMUX_INITIALIZER_UNLOCKED;   // _log: only memcpy inside
  mutable portMUX_TYPE  _statMux = portMUX_INITIALIZER_UNLOCKED;  // statUpMs/statUpN, statCacheHit/statCacheMiss
};

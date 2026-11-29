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
 *   bypassList — DoH/DoT servers for the Guard (/doh.txt), active only while the Guard is on
 * then the preset lists (preset_lists.h), checked after the user's blocklist.
 * An own FreeRTOS task (core 1, priority 3) serves the sockets, so a slow web client cannot stop DNS.
 * The task reads the rule sets under DnsLock; loopTask writes them.
 * Plus the canaries (Firefox DoH, iCloud Private Relay -> NXDOMAIN): the client then uses us.
 * Local answers without the upstream: private reverse zones, home.arpa, localhost, _dns.resolver.arpa.
 */
#include <Arduino.h>
#include <atomic>
#include <freertos/FreeRTOS.h>          // portMUX_TYPE
#include "rule_list.h"
#include "ring.h"

// Which list matched (for the log and the buttons on the page)
enum class RuleSource : uint8_t { None, Blocklist, Bypass, Canary, Preset };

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

  // ---- Settings ----
  // The bypass list only applies while the Guard is on (AntiBypass::enabled())
  void setEnabled(bool e)    { _enabled = e; }
  bool enabled() const       { return _enabled.load(); }
  bool listening() const     { return _listening.load(); }
  // Board and router addresses in the home network: they can never be the upstream (loop).
  // Returns true if the current upstream had to be reset to the default.
  bool setStaAddrs(IPAddress self, IPAddress gateway);
  // nullptr = accepted; otherwise the reason the address is not allowed (then it is not changed)
  const char *setUpstream(IPAddress ip);
  IPAddress upstream() const { return IPAddress(_upstream.load()); }

  // ---- Statistics and log ----
  // statFailed: upstream did not answer, was unreachable, or the query was evicted from a full queue
  uint32_t statTotal = 0, statBlocked = 0, statForwarded = 0, statFailed = 0;
  uint32_t statUpMs = 0, statUpN = 0;            // sum / count of upstream answer times (for the average)
  uint32_t statLockMiss = 0;                     // DnsLock timeouts: the query got SERVFAIL
  int  logCount() const { return _log.count(); }
  bool logCopy(int i, DnsLogEntry &out) const;   // 0 = newest; false = no such entry
  uint32_t stackFree() const;                    // lowest free stack of the DNS task in bytes

private:
  static const int Q_MAX = 64;                    // longest question we keep for a SERVFAIL
  struct Pending {                                // a query waiting for the upstream answer
    bool      used = false;
    uint16_t  newId = 0, origId = 0;
    IPAddress ip, upstream;                       // client, and the server we forwarded to
    uint16_t  port = 0;
    uint32_t  ms = 0;
    uint8_t   flags = 0;                          // header byte 2 of the query (opcode, RD)
    bool      opt = false;                        // the query had an EDNS0 OPT record
    uint8_t   qLen = 0;                           // question bytes in q; 0 = too long, no SERVFAIL
    uint8_t   q[Q_MAX];                           // question: name + type + class (for SERVFAIL)
  };
  static const int MAX_PENDING = 64;              // queries come from the AP and the home network

  const char *forbiddenUpstream(IPAddress ip) const;   // reason or nullptr
  static void taskMain(void *self);
  void run();                                     // the DNS task: never returns
  void openSockets();                             // binds the sockets that are not open yet
  void readSocket(int fd, bool client);           // up to 8 packets
  void expire(uint32_t now);
  void sendTo(const uint8_t *b, int len, IPAddress ip, uint16_t port);
  void handleQuery(int len, IPAddress ip, uint16_t port);
  void handleUpstreamReply(int len, IPAddress from);
  // Address in an A/AAAA answer with rcode 0: none (NODATA), 0.0.0.0 / :: (block), 127.0.0.1 / ::1
  enum Addr : uint8_t { ADDR_NONE, ADDR_SINK, ADDR_LOOP };
  // zone: offset of the SOA owner in the question name, -1 = root
  void sendReply(int qEnd, uint16_t qtype, IPAddress ip, uint16_t port, uint8_t rcode, bool opt,
                 int zone = -1, Addr addr = ADDR_NONE);
  void sendHeaderOnly(IPAddress ip, uint16_t port, uint8_t rcode);
  void forward(int len, int qEnd, uint16_t qtype, IPAddress ip, uint16_t port, bool opt);
  Pending *findPending(uint16_t id);
  void addLog(const char *domain, const char *rule, RuleSource src, IPAddress ip, uint8_t list);

  // Only the DNS task uses the sockets, _buf, _pend and _key
  int       _fdSrv = -1;                          // client socket (port 53, all interfaces)
  int       _fdUp = -1;                           // upstream socket
  TaskHandle_t _task = nullptr;
  IPAddress _apIp, _apMask, _staSelf, _staGw;
  std::atomic<uint32_t> _upstream{(uint32_t)defaultUpstream()};   // read by the DNS path, written by loopTask
  std::atomic<bool>     _flushReq{false};        // the upstream changed: the DNS path resets its upstream state
  std::string _key;                              // lookup buffer of the DNS path (no malloc per query)
  std::atomic<bool> _enabled{true};
  std::atomic<bool> _listening{false};           // the port 53 socket is bound
  uint8_t   _buf[1500];
  Pending   _pend[MAX_PENDING];
  RuleList  _block, _bypass;
  Ring<DnsLogEntry, 60> _log;
  mutable portMUX_TYPE  _logMux = portMUX_INITIALIZER_UNLOCKED;   // _log: only memcpy inside
};

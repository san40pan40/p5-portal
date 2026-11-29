#include "dns_filter.h"
#include "anti_bypass.h"      // AntiBypass::enabled() — whether the DoH list applies
#include "dns_lock.h"         // the rule sets and the preset table are read under it
#include "dns_wire.h"         // DnsWire:: name parser, local zones, canaries, OPT check
#include "i18n.h"             // UI texts: why the filter rejects an upstream
#include "metrics.h"          // charts history + top tables
#include "preset_lists.h"     // big downloaded blocklists, checked after the user's list
#include "log.h"
#include <esp_random.h>
#include <esp_task_wdt.h>
#include <fcntl.h>
#include <lwip/sockets.h>
#include <iterator>           // std::size
#include <lwip/prot/dns.h>    // DNS constants from lwIP: SIZEOF_DNS_HDR, DNS_RRTYPE_A, ...

// Default blocklist — a few well-known ad/tracking domains
static const char *const DEFAULT_BLOCKLIST[] = {
  "doubleclick.net", "googlesyndication.com", "googleadservices.com",
  "adservice.google.com", "app-measurement.com", "ads.yahoo.com",
  "adnxs.com", "taboola.com", "outbrain.com", "criteo.com",
};
// Default DoH/DoT servers for the Guard. A browser or phone first resolves their address through
// the system DNS (us); on 0.0.0.0 it falls back to plain DNS.
static const char *const DEFAULT_BYPASS[] = {
  "dns.google", "cloudflare-dns.com", "one.one.one.one", "doh.opendns.com",
  "dns.quad9.net", "dns.adguard.com", "dns.adguard-dns.com", "dns.nextdns.io",
  "doh.cleanbrowsing.org", "dns.mullvad.net", "doh.dns.sb", "dns.twnic.tw",
};

static const uint16_t PORT_BASE = 49152;          // upstream sockets bind to a random port in 49152-65535
static const uint32_t ROTATE_MS = 15000;          // one upstream socket gets a new port: each port lives 60 s
static const uint32_t DRAIN_MS = 3000;            // a rotated-out socket stays open for late answers
static const uint32_t LOG_EVERY_MS = 60000;       // rotation and spoof log lines: at most one per minute
static const uint32_t TOK_MAX = 100000;           // client rate limit: burst of 100 queries...
static const uint32_t TOK_PER_MS = 50;            // ...then 50 queries per second
static const uint32_t TOK_COST = 1000;
static const uint8_t  PEND_MAX = 16;              // more open upstream queries from one client: SERVFAIL
static const uint32_t WAIT1_MS = 900;            // no answer from the first server: ask the second one
static const uint32_t GIVEUP_MS = 2500;          // no answer from both: the client gets SERVFAIL
static const uint8_t  DOWN_MISSES = 3;           // first-server timeouts of the primary in a row: primary down
static const uint32_t DOWN_MS = 60000;           // primary down: the secondary is asked first for this time
static const uint32_t LOCK_WAIT_MS = 500;       // longest wait for DnsLock; then the query gets SERVFAIL
static const uint32_t TASK_STACK = 6144;        // bytes; builds with P5_PROFILE log the free part
static const uint32_t BIND_RETRY_MS = 5000;     // retry a failed socket bind
static const uint32_t IDLE_WAIT_MS = 1000;      // longest select() wait: the watchdog gets its reset
static const uint8_t  RRTYPE_OPT = 41;          // EDNS0 OPT record (lwIP has no constant for it)
static const uint32_t LOCAL_TTL = 60;           // TTL of our own records and SOA MINIMUM (negative cache time)
// Largest UDP answer we ask the upstream for. 1232 is the "DNS Flag Day 2020" value:
// such a packet always fits into a single Wi-Fi frame.
static const uint16_t MAX_EDNS_UDP = 1232;
// Response codes (RCODE)
static const uint8_t RC_OK = 0, RC_FORMERR = 1, RC_SERVFAIL = 2, RC_NXDOMAIN = 3, RC_NOTIMP = 4, RC_REFUSED = 5;

// DNS is big-endian: most significant byte first
static inline uint16_t rd16(const uint8_t *p) { return (p[0] << 8) | p[1]; }
static inline void     wr16(uint8_t *p, uint16_t v) { p[0] = v >> 8; p[1] = v & 0xFF; }
static inline void     wr32(uint8_t *p, uint32_t v) { wr16(p, v >> 16); wr16(p + 2, v & 0xFFFF); }

// Built on first use (safe regardless of global initialisation order)
const std::string &DnsFilter::firefoxCanary() {
  static const std::string s("use-application-dns.net");
  return s;
}

DnsFilter::DnsFilter()
  : _block("/blocklist.txt", DEFAULT_BLOCKLIST, std::size(DEFAULT_BLOCKLIST)),
    _bypass("/doh.txt", DEFAULT_BYPASS, std::size(DEFAULT_BYPASS)) {}

bool DnsFilter::loadLists() { return _block.load() & _bypass.load(); }   // `&`, not `&&`: always load both

// ================================================================ start and upstream
void DnsFilter::begin(IPAddress apIp, IPAddress apMask) {
  _apIp   = apIp;
  _apMask = apMask;
  const size_t rawBytes = MAX_PENDING * RAW_MAX;
  _raw = (uint8_t *)heap_caps_malloc(rawBytes, MALLOC_CAP_SPIRAM);
  if (!_raw) _raw = (uint8_t *)malloc(rawBytes);   // no PSRAM: 20 KB of internal RAM
  if (!_raw) {
    LOGE("dns", "no memory for the query slots");
    return;
  }
  if (xTaskCreatePinnedToCore(taskMain, "dns", TASK_STACK, this, 3, &_task, 1) != pdPASS)
    LOGE("dns", "task start failed");
}

// Opens and binds a UDP socket on all interfaces, non-blocking. -1 on failure.
static int udpSocket(uint16_t port) {
  const int fd = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
  if (fd < 0) return -1;
  sockaddr_in a = {};
  a.sin_family      = AF_INET;
  a.sin_port        = htons(port);
  a.sin_addr.s_addr = htonl(INADDR_ANY);
  if (bind(fd, (sockaddr *)&a, sizeof(a)) < 0 || fcntl(fd, F_SETFL, O_NONBLOCK) < 0) {
    close(fd);
    return -1;
  }
  return fd;
}

// A socket on a random port in 49152-65535 (never port 0). 8 tries if the port is in use.
static int randomSocket(uint16_t &port) {
  for (int i = 0; i < 8; i++) {
    port = PORT_BASE + esp_random() % 16384;
    const int fd = udpSocket(port);
    if (fd >= 0) return fd;
  }
  return -1;
}

void DnsFilter::openSockets() {
  if (_fdSrv < 0 && (_fdSrv = udpSocket(DNS_SERVER_PORT)) < 0) LOGW("dns", "port 53 bind failed, retry in 5 s");
  for (int i = 0; i < UP_SOCKS; i++)
    if (_fdUp[i] < 0 && (_fdUp[i] = randomSocket(_portUp[i])) < 0) LOGW("dns", "upstream socket failed, retry in 5 s");
  _listening = _fdSrv >= 0;
}

// Closes the drain socket. Its open queries can get no answer now: they time out.
void DnsFilter::closeDrain() {
  for (auto &p : _pend)
    if (p.state && p.fd == _fdDrain) p.fd = -1;  // a new socket can get this fd number
  close(_fdDrain);
  _fdDrain = -1;
}

// Every ROTATE_MS one upstream socket gets a new port. The new socket opens first.
// The old one goes to the drain slot for DRAIN_MS, so late answers still arrive.
void DnsFilter::rotate(uint32_t now) {
  if (_fdDrain >= 0 && now - _drainMs >= DRAIN_MS) closeDrain();
  // Signed: _rotMs = now | 1 can be 1 ms after now
  if (!_rotMs || (int32_t)(now - _rotMs) < (int32_t)ROTATE_MS) return;
  _rotMs = now | 1;
  const int i = _rotNext;
  if (_fdUp[i] < 0) return;                      // the slot waits for openSockets
  uint16_t port;
  const int fd = randomSocket(port);
  if (fd < 0) return;
  if (_fdDrain >= 0) closeDrain();
  if (!_rotLogMs || now - _rotLogMs >= LOG_EVERY_MS) {
    _rotLogMs = now | 1;
    LOGI("dns", "upstream port %u -> %u", (unsigned)_portUp[i], (unsigned)port);
  }
  _fdDrain = _fdUp[i];
  _drainMs = now;
  _fdUp[i] = fd;
  _portUp[i] = port;
  _rotNext = (i + 1) % UP_SOCKS;
}

void DnsFilter::sendTo(const uint8_t *b, int len, IPAddress ip, uint16_t port) {
  sockaddr_in a = {};
  a.sin_family      = AF_INET;
  a.sin_port        = htons(port);
  a.sin_addr.s_addr = (uint32_t)ip;
  sendto(_fdSrv, b, len, 0, (sockaddr *)&a, sizeof(a));
}

uint32_t DnsFilter::stackFree() const { return _task ? uxTaskGetStackHighWaterMark(_task) : 0; }

// The upstream must not be ourselves or the router that asks us (a loop), nor 0.0.0.0,
// loopback or multicast/broadcast. Returns a reason (shown on the page) or nullptr.
// This is the ONLY place with these rules: setUpstream and setStaAddrs guarantee that
// _upstream is never forbidden, so forwarding does not re-check it.
const char *DnsFilter::forbiddenUpstream(IPAddress ip) const {
  if (ip[0] == 0 || ip[0] == 127 || ip[0] >= 224) return T(UP_SPECIAL);
  if (((uint32_t)ip & (uint32_t)_apMask) == ((uint32_t)_apIp & (uint32_t)_apMask)) return T(UP_AP_NET);
  if ((uint32_t)_staSelf && ip == _staSelf) return T(UP_SELF);
  if ((uint32_t)_staGw && ip == _staGw) return T(UP_ROUTER);
  return nullptr;
}

IPAddress DnsFilter::secondaryFor(IPAddress p) {
  // Private, shared (100.64/10) or link-local: a LAN resolver can know local names. No fallback.
  if (p[0] == 10 || (p[0] == 172 && (p[1] & 0xF0) == 16) || (p[0] == 192 && p[1] == 168) ||
      (p[0] == 100 && (p[1] & 0xC0) == 64) || (p[0] == 169 && p[1] == 254))
    return IPAddress(0, 0, 0, 0);
  const bool quad9 = (p[0] == 9 && p[1] == 9 && p[2] == 9 && p[3] >= 9 && p[3] <= 11) ||
                     (p[0] == 149 && p[1] == 112 && p[2] == 112 && (p[3] == 112 || p[3] == 10 || p[3] == 11));
  return quad9 ? IPAddress(1, 1, 1, 1) : IPAddress(9, 9, 9, 9);
}

const char *DnsFilter::setUpstream(IPAddress ip) {
  const char *why = forbiddenUpstream(ip);
  if (!why && (uint32_t)ip != _upstream.load()) {
    _upstream = (uint32_t)ip;
    _flushReq = true;
  }
  return why;
}

bool DnsFilter::setStaAddrs(IPAddress self, IPAddress gateway, IPAddress mask) {
  _staSelf = self;
  _staGw   = gateway;
  const uint32_t m = (uint32_t)self ? (uint32_t)mask : 0;   // mask 0 = no home subnet
  _staMask = m;
  _staNet  = (uint32_t)self & m;
  if (!forbiddenUpstream(upstream())) return false;
  _upstream = (uint32_t)defaultUpstream();
  _flushReq = true;
  return true;
}

// ================================================================ DNS task
void DnsFilter::taskMain(void *self) { static_cast<DnsFilter *>(self)->run(); }

void DnsFilter::run() {
  esp_task_wdt_add(nullptr);                     // a stuck task restarts the board
  uint32_t lastBind = 0;
#ifdef P5_PROFILE
  uint32_t stackMin = UINT32_MAX;
#endif
  for (;;) {
    esp_task_wdt_reset();
    const uint32_t now = millis();
    bool missing = _fdSrv < 0;
    for (int fd : _fdUp) missing |= fd < 0;
    if (missing && (!lastBind || now - lastBind >= BIND_RETRY_MS)) {
      lastBind = now | 1;
      openSockets();
      if (!_rotMs) _rotMs = now | 1;
    }
    rotate(now);
    // The upstream changed: forget its down state. The answer cache comes later.
    if (_flushReq.exchange(false)) {
      _missRun = 0;
      _primDown = false;
    }

    // Wait for a packet, the next pending deadline or IDLE_WAIT_MS
    uint32_t wait = IDLE_WAIT_MS;
    for (auto &p : _pend) {
      if (!p.state) continue;
      const uint32_t age = now - p.t0, limit = p.state == WAIT1 ? WAIT1_MS : GIVEUP_MS;
      const uint32_t left = age >= limit ? 0 : limit - age;
      if (left < wait) wait = left;
    }
    fd_set rd;
    FD_ZERO(&rd);
    int maxFd = -1;
    const int fds[] = {_fdSrv, _fdUp[0], _fdUp[1], _fdUp[2], _fdUp[3], _fdDrain};
    static_assert(UP_SOCKS == 4, "fds[] lists each upstream socket");
    for (int fd : fds) {
      if (fd < 0) continue;
      FD_SET(fd, &rd);
      if (fd > maxFd) maxFd = fd;
    }
    if (maxFd < 0) {
      vTaskDelay(pdMS_TO_TICKS(wait) + 1);
    } else {
      timeval tv = {(time_t)(wait / 1000), (suseconds_t)((wait % 1000) * 1000)};
      if (select(maxFd + 1, &rd, nullptr, nullptr, &tv) > 0) {
        bool full = false;
        for (int fd : fds)
          if (fd >= 0 && FD_ISSET(fd, &rd)) full |= readSocket(fd, fd == _fdSrv);
        // A flood keeps select() ready all the time. Then give one tick to the lower tasks
        // on this core (loopTask, web), so the loop watchdog does not restart the board.
        if (full) vTaskDelay(1);
      }
    }
    expire(millis());
#ifdef P5_PROFILE
    const uint32_t sf = stackFree();
    if (sf < stackMin) {
      stackMin = sf;
      LOGI("dns", "task stack free %u B", (unsigned)sf);
    }
#endif
  }
}

// Client queries or upstream answers: at most 8 per pass, then the other socket gets its turn.
// Returns true if the socket had 8 packets (it can have more).
bool DnsFilter::readSocket(int fd, bool client) {
  for (int i = 0; i < 8; i++) {
    sockaddr_in from;
    socklen_t fl = sizeof(from);
    const int len = recvfrom(fd, _buf, sizeof(_buf), 0, (sockaddr *)&from, &fl);
    if (len < 0) return false;                   // EWOULDBLOCK: no more packets
    const IPAddress ip(from.sin_addr.s_addr);
    if (client) handleQuery(len, ip, ntohs(from.sin_port));
    else handleUpstreamReply(fd, len, ip, ntohs(from.sin_port));
  }
  return true;
}

// Queries come only from the AP subnet or the home subnet. Others are dropped without an answer.
bool DnsFilter::allowedSource(IPAddress ip) const {
  const uint32_t a = (uint32_t)ip, am = (uint32_t)_apMask;
  if ((a & am) == ((uint32_t)_apIp & am)) return true;
  const uint32_t sm = _staMask.load();
  return sm && (a & sm) == _staNet.load();
}

// Token bucket per client address. A new address takes a free slot or the oldest idle one.
int DnsFilter::clientSlot(uint32_t ip, uint32_t now) {
  int slot = -1, idle = -1;
  for (int i = 0; i < MAX_CLIENTS; i++) {
    if (_cli[i].ip == ip) { slot = i; break; }
    if (_cli[i].pend) continue;
    if (idle < 0 || !_cli[i].ip || (_cli[idle].ip && now - _cli[i].lastMs > now - _cli[idle].lastMs)) idle = i;
  }
  if (slot < 0) {
    if (idle < 0) return -1;                     // all slots wait for the upstream
    slot = idle;
    _cli[slot].ip = ip;
    _cli[slot].milliTok = TOK_MAX;
    _cli[slot].lastMs = now;
  }
  Client &c = _cli[slot];
  const uint32_t dt = now - c.lastMs;
  c.milliTok = (dt >= TOK_MAX / TOK_PER_MS || c.milliTok + dt * TOK_PER_MS >= TOK_MAX)
               ? TOK_MAX : c.milliTok + dt * TOK_PER_MS;
  c.lastMs = now;
  if (c.milliTok < TOK_COST) return -1;
  c.milliTok -= TOK_COST;
  return slot;
}

// Frees a pending slot and the open-query count of its client
void DnsFilter::release(Pending &p) {
  p.state = FREE;
  if (p.cli >= 0 && _cli[p.cli].pend) _cli[p.cli].pend--;
}

// Sends the query b to srv. A socket closed by the rotation is replaced by a random one.
bool DnsFilter::sendUp(Pending &p, IPAddress srv, const uint8_t *b, int len) {
  if (p.fd < 0) p.fd = _fdUp[esp_random() % UP_SOCKS];
  for (int i = 0; p.fd < 0 && i < UP_SOCKS; i++) p.fd = _fdUp[i];
  if (p.fd < 0) return false;
  sockaddr_in to = {};
  to.sin_family      = AF_INET;
  to.sin_port        = htons(DNS_SERVER_PORT);
  to.sin_addr.s_addr = (uint32_t)srv;
  return sendto(p.fd, b, len, 0, (sockaddr *)&to, sizeof(to)) == len;
}

// The first server did not answer in time, or answered SERVFAIL/REFUSED: ask the second one.
// The same socket and ID stay. If that is not possible, the query waits for the first server,
// or gets SERVFAIL at once when the first server failed (bad bit 0).
void DnsFilter::escalate(Pending &p) {
  p.state = WAIT2;
  if ((uint32_t)p.srv2 && p.len && sendUp(p, p.srv2, raw(p), p.len)) statFallback++;
  else if (p.bad & 1) fail(p);
}

// SERVFAIL from the question in the raw slot, so the client does not wait for its own timeout
void DnsFilter::fail(Pending &p) {
  release(p);
  statFailed++;
  memcpy(_buf, raw(p), p.qEnd);
  wr16(_buf, p.origId);
  sendReply(p.qEnd, p.qtype, p.ip, p.port, RC_SERVFAIL, p.opt);
}

void DnsFilter::primaryMiss(uint32_t now) {
  if (++_missRun < DOWN_MISSES || _primDown) return;
  _primDown = true;
  _downMs = now;
  LOGW("dns", "upstream %s does not answer: %s first for 60 s", upstream().toString().c_str(),
       secondary().toString().c_str());
}

void DnsFilter::primaryAnswered() {
  _missRun = 0;
  if (!_primDown) return;
  _primDown = false;
  LOGI("dns", "upstream %s answers again", upstream().toString().c_str());
}

// Moves the open queries on: WAIT1 -> second server at 900 ms, WAIT2 -> SERVFAIL at 2500 ms
void DnsFilter::expire(uint32_t now) {
  if (_primDown && now - _downMs >= DOWN_MS) {
    _primDown = false;                           // try the primary first again
    _missRun = 0;
  }
  const uint32_t prim = _upstream.load();
  for (auto &p : _pend) {
    if (p.state == WAIT1 && now - p.t0 >= WAIT1_MS) {
      if ((uint32_t)p.srv1 == prim) primaryMiss(now);
      escalate(p);
    } else if (p.state == WAIT2 && now - p.t0 >= GIVEUP_MS) {
      fail(p);
    }
  }
}

// ================================================================ client query
void DnsFilter::handleQuery(int len, IPAddress ip, uint16_t port) {
  if (len < SIZEOF_DNS_HDR) return;              // shorter than a header — garbage
  if (_buf[2] & DNS_FLAG1_RESPONSE) return;      // an answer, not a query
  if (!allowedSource(ip)) return;
  const int cli = clientSlot((uint32_t)ip, millis());
  if (cli < 0) { statLimited++; return; }        // over the rate: drop, the client asks again later
  if ((_buf[2] >> 3) & 0x0F) return sendHeaderOnly(ip, port, RC_NOTIMP);   // UPDATE, NOTIFY... unsupported
  if (rd16(_buf + 4) != 1) return sendHeaderOnly(ip, port, RC_FORMERR);    // exactly one question

  int off = SIZEOF_DNS_HDR;
  char name[256];
  size_t n;
  if (!DnsWire::parseName(_buf, len, off, name, n) || off + 4 > len) return sendHeaderOnly(ip, port, RC_FORMERR);
  uint16_t qtype = rd16(_buf + off);
  const uint16_t qclass = rd16(_buf + off + 2);
  int qEnd = off + 4;                            // end of the question section
  bool opt = DnsWire::hasOpt(_buf, len, qEnd);

  statTotal++;
  // Local names get a local answer, with the filter on or off: they must not go to the Internet
  size_t zone;
  if (DnsWire::Local loc = DnsWire::localZone(name, n, zone)) {
    addLog(name, nullptr, RuleSource::None, ip, 0);
    Metrics::dnsQuery((uint32_t)ip, nullptr);
    return sendReply(qEnd, qtype, ip, port, loc == DnsWire::LOCAL_NXDOMAIN ? RC_NXDOMAIN : RC_OK, opt,
                     (int)zone, loc == DnsWire::LOCAL_LOOPBACK ? ADDR_LOOP : ADDR_NONE);
  }
  const char *ruleTxt = nullptr;                 // for the log: rule text, or the matching suffix of a preset
  char ruleBuf[sizeof(DnsLogEntry::rule)];       // copy of the rule text: the rule may go after the unlock
  int list = -1;
  size_t sfx = 0;
  RuleSource src = RuleSource::None;
  uint8_t rcode = RC_OK;
  if (_enabled) {
    // One short critical section: matches and the rule copy only. No log, no send inside.
    DnsLock::Read lk(LOCK_WAIT_MS);
    if (!lk) {
      statLockMiss++;
      return sendReply(qEnd, qtype, ip, port, RC_SERVFAIL, opt);
    }
    const std::string *rule = nullptr;
    if (DnsWire::isCanary(name, n)) {
      ruleTxt = name;                            // canary -> "does not exist": the client uses us
      src = RuleSource::Canary;
      rcode = RC_NXDOMAIN;
    } else if (AntiBypass::enabled() && (rule = _bypass.match(name, n, _key))) {
      src = RuleSource::Bypass;                  // DoH/DoT server
    } else if ((rule = _block.match(name, n, _key))) {
      src = RuleSource::Blocklist;               // user blocklist
    } else if ((list = PresetLists::match(name, n, sfx)) >= 0) {
      src = RuleSource::Preset;                  // downloaded preset list
      ruleTxt = name + sfx;
    }
    if (rule) {
      strlcpy(ruleBuf, rule->c_str(), sizeof(ruleBuf));
      ruleTxt = ruleBuf;
    }
  }
#ifdef P5_PROFILE
  PresetLists::profileLog();                     // outside the lock: no LOG under DnsLock
#endif
  addLog(name, ruleTxt, src, ip, list < 0 ? 0 : list);
  Metrics::dnsQuery((uint32_t)ip, ruleTxt ? name : nullptr);

  if (ruleTxt) {
    statBlocked++;
    sendReply(qEnd, qtype, ip, port, rcode, opt, -1, ADDR_SINK);
  } else {
    forward(len, Ask{ip, port, qtype, qclass, qEnd, ListHash::h48(name, n), opt, (int8_t)cli});
  }
}

// Build an answer from the query in _buf: copy ID and question, set rcode.
// rcode=0: A/AAAA get an address record (see Addr), ANY gets HINFO (RFC 8482), other types no record.
// A negative answer (NXDOMAIN or no record) gets an SOA (RFC 2308), owner = zone in the name or root.
// The answer echoes the EDNS0 OPT record if the query had one.
void DnsFilter::sendReply(int qEnd, uint16_t qtype, IPAddress ip, uint16_t port, uint8_t rcode, bool opt,
                          int zone, Addr addr) {
  uint8_t r[336];                                // question (max 280) + SOA (34) + OPT (11)
  if (qEnd > 280) return;
  memcpy(r, _buf, qEnd);                         // ID + question as-is
  r[2] = DNS_FLAG1_RESPONSE | (_buf[2] & 0x79);  // response, same opcode and RD
  r[3] = 0x80 | rcode;                           // RA=1 + response code

  int rdlen = 0;
  if (rcode == RC_OK) {
    if (qtype == DNS_RRTYPE_ANY) rdlen = 9;
    else if (addr != ADDR_NONE && qtype == DNS_RRTYPE_A) rdlen = 4;
    else if (addr != ADDR_NONE && qtype == DNS_RRTYPE_AAAA) rdlen = 16;
  }
  int p = qEnd;
  bool soa = !rdlen && (rcode == RC_OK || rcode == RC_NXDOMAIN);
  if (rdlen) {
    r[p++] = 0xC0; r[p++] = SIZEOF_DNS_HDR;      // name = pointer to the question
    wr16(r + p, rdlen == 9 ? DNS_RRTYPE_HINFO : qtype); p += 2;
    wr16(r + p, DNS_RRCLASS_IN);                 p += 2;
    wr32(r + p, LOCAL_TTL);                      p += 4;
    wr16(r + p, rdlen);                          p += 2;
    memset(r + p, 0, rdlen);                     // 0.0.0.0 or ::
    if (rdlen == 9) {
      memcpy(r + p, "\7RFC8482", 8);            // HINFO: CPU "RFC8482", OS ""
    } else if (addr == ADDR_LOOP) {
      if (rdlen == 4) r[p] = 127;                // 127.0.0.1 or ::1
      r[p + rdlen - 1] = 1;
    }
    p += rdlen;
  } else if (soa) {
    if (zone < 0) r[p++] = 0;                    // root
    else { wr16(r + p, 0xC000 | (SIZEOF_DNS_HDR + zone)); p += 2; }
    wr16(r + p, DNS_RRTYPE_SOA);                 p += 2;
    wr16(r + p, DNS_RRCLASS_IN);                 p += 2;
    wr32(r + p, LOCAL_TTL);                      p += 4;
    wr16(r + p, 22);                             p += 2;
    r[p++] = 0; r[p++] = 0;                      // MNAME and RNAME: root
    wr32(r + p, 1);                              p += 4;   // serial
    wr32(r + p, 3600);                           p += 4;   // refresh
    wr32(r + p, 600);                            p += 4;   // retry
    wr32(r + p, 86400);                          p += 4;   // expire
    wr32(r + p, LOCAL_TTL);                      p += 4;   // minimum = negative cache time
  }
  if (opt) {                                     // OPT: root name, type 41, UDP size, no flags, no data
    r[p++] = 0;
    wr16(r + p, RRTYPE_OPT);                     p += 2;
    wr16(r + p, MAX_EDNS_UDP);                   p += 2;
    wr32(r + p, 0);                              p += 4;
    wr16(r + p, 0);                              p += 2;
  }
  wr16(r + 4, 1);                                // 1 question
  wr16(r + 6, rdlen ? 1 : 0);                    // answer
  wr16(r + 8, soa ? 1 : 0);                      // authority
  wr16(r + 10, opt ? 1 : 0);                     // additional
  sendTo(r, p, ip, port);
}

// Header-only answer (for queries we do not parse)
void DnsFilter::sendHeaderOnly(IPAddress ip, uint16_t port, uint8_t rcode) {
  uint8_t r[SIZEOF_DNS_HDR];
  memcpy(r, _buf, 2);                            // same ID
  r[2] = DNS_FLAG1_RESPONSE | (_buf[2] & 0x79);
  r[3] = 0x80 | rcode;
  memset(r + 4, 0, 8);                           // no sections
  sendTo(r, sizeof(r), ip, port);
}

DnsFilter::Pending *DnsFilter::findPending(uint16_t id) {
  for (auto &p : _pend)
    if (p.state && p.newId == id) return &p;
  return nullptr;
}

// Forward to the upstream. The ID is replaced with ours so queries from different clients never mix.
void DnsFilter::forward(int len, const Ask &a) {
  const int qEnd = a.qEnd;
  if (_cli[a.cli].pend >= PEND_MAX || !_raw) {   // one client must not fill the queue
    statLimited++;
    return sendReply(qEnd, a.qtype, a.ip, a.port, RC_SERVFAIL, a.opt);
  }
  // A free slot; if all are busy, evict the oldest (by age now-ms, which stays correct
  // across millis() overflow) and count it as a failure
  uint32_t now = millis();
  int slot = -1, oldest = 0;
  uint32_t oldestAge = 0;
  for (int i = 0; i < MAX_PENDING; i++) {
    if (!_pend[i].state) { slot = i; break; }
    uint32_t age = now - _pend[i].t0;
    if (age >= oldestAge) { oldestAge = age; oldest = i; }
  }
  if (slot < 0) { slot = oldest; release(_pend[slot]); statFailed++; }

  // Random ID, so a spoofed answer cannot be guessed
  uint16_t id;
  do { id = esp_random() & 0xFFFF; } while (findPending(id));

  // The primary first; while it is down, the secondary first and the primary as the probe
  const IPAddress prim = upstream(), sec = secondaryFor(prim);
  const bool swap = (uint32_t)sec && _primDown;
  Pending &p = _pend[slot];
  p.state    = (uint32_t)sec ? WAIT1 : WAIT2;
  p.bad      = 0;
  p.origId   = rd16(_buf);
  p.newId    = id;
  p.ip       = a.ip;
  p.port     = a.port;
  p.t0       = now;
  p.srv1     = swap ? sec : prim;
  p.srv2     = swap ? prim : sec;
  p.fd       = -1;                               // sendUp picks a random socket: a random source port
  p.h48      = a.h48;
  p.qtype    = a.qtype;
  p.qclass   = a.qclass;
  p.cli      = a.cli;
  _cli[a.cli].pend++;
  p.opt      = a.opt;

  // EDNS0: if the client allows large answers, clamp to 1232 bytes — larger packets would not
  // pass through us intact. The OPT record follows the question (exactly one, checked in
  // handleQuery): name 0x00, type 41, "class" = max UDP size.
  static_assert(MAX_EDNS_UDP <= sizeof(_buf), "the buffer must hold the largest answer");
  if (a.opt && rd16(_buf + qEnd + 3) > MAX_EDNS_UDP) {
    wr16(_buf + qEnd + 3, MAX_EDNS_UDP);
  }

  // The raw slot keeps the query as sent (our ID), for the second server and for SERVFAIL.
  // A query longer than RAW_MAX keeps only its question: it goes to one server only.
  wr16(_buf, id);
  static_assert(SIZEOF_DNS_HDR + 4 + 256 <= RAW_MAX, "a slot must hold the longest question");
  p.qEnd = qEnd;
  p.len  = len <= RAW_MAX ? len : 0;
  memcpy(raw(p), _buf, p.len ? len : qEnd);
  if (!p.len) p.state = WAIT2;                   // the slot cannot send it again: one server only
  if (sendUp(p, p.srv1, _buf, len)) {
    statForwarded++;
    return;
  }
  // Could not send (no route): the next step at once, so the client does not wait
  if (p.srv1 == prim && (uint32_t)p.srv2) primaryMiss(now);
  p.bad |= 1;
  escalate(p);
}

// Upstream answer: accept it only if it matches an open query in all points (socket, server
// address and port 53, ID, the same question). Then restore the original ID and pass it on.
void DnsFilter::handleUpstreamReply(int fd, int len, IPAddress from, uint16_t port) {
  Pending *p = len >= SIZEOF_DNS_HDR ? findPending(rd16(_buf)) : nullptr;
  int qEnd;
  uint64_t h48;
  uint16_t qtype, qclass;
  if (!p || fd != p->fd || port != DNS_SERVER_PORT || !(_buf[2] & DNS_FLAG1_RESPONSE) ||
      !(from == p->srv1 || (p->state == WAIT2 && (uint32_t)p->srv2 && from == p->srv2)) ||
      !DnsWire::questionKey(_buf, len, qEnd, h48, qtype, qclass) || h48 != p->h48 || qtype != p->qtype ||
      qclass != p->qclass) {
    statSpoof++;                                 // a late, broken or forged answer: drop it
    const uint32_t now = millis();
    if (!_spoofLogMs || now - _spoofLogMs >= LOG_EVERY_MS) {
      _spoofLogMs = now | 1;
      LOGW("dns", "dropped upstream packet from %s:%u (%u in total)", from.toString().c_str(), (unsigned)port,
           (unsigned)statSpoof);
    }
    return;
  }
  if ((uint32_t)from == _upstream.load()) primaryAnswered();
  // SERVFAIL or REFUSED: ask the other server, or wait for it. Pass it on when both failed.
  const uint8_t rc = _buf[3] & 0x0F;
  if ((rc == RC_SERVFAIL || rc == RC_REFUSED) && (uint32_t)p->srv2 && p->len) {
    p->bad |= from == p->srv1 ? 1 : 2;
    if (p->state == WAIT1) return escalate(*p);
    if (p->bad != 3) return;
  }
  wr16(_buf, p->origId);
  sendTo(_buf, len, p->ip, p->port);
  release(*p);
  statUpMs += millis() - p->t0;
  statUpN++;
}

// ================================================================ log
// The entry is filled outside the mux; only the copy into the ring runs inside it
void DnsFilter::addLog(const char *domain, const char *rule, RuleSource src, IPAddress ip, uint8_t list) {
  DnsLogEntry e;
  strlcpy(e.domain, domain, sizeof(e.domain));
  strlcpy(e.rule, rule ? rule : "", sizeof(e.rule));
  e.src    = src;
  e.list   = list;
  e.client = ip;
  e.ms     = millis();
  portENTER_CRITICAL(&_logMux);
  memcpy((void *)&_log.next(), &e, sizeof(e));
  portEXIT_CRITICAL(&_logMux);
}

bool DnsFilter::logCopy(int i, DnsLogEntry &out) const {
  portENTER_CRITICAL(&_logMux);
  const bool ok = i >= 0 && i < _log.count();
  if (ok) memcpy((void *)&out, &_log.at(i), sizeof(out));
  portEXIT_CRITICAL(&_logMux);
  return ok;
}

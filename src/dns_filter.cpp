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

static const uint16_t UPSTREAM_LOCAL_PORT = 53530;
static const uint32_t UPSTREAM_TIMEOUT_MS = 3000;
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
static const uint8_t RC_OK = 0, RC_FORMERR = 1, RC_SERVFAIL = 2, RC_NXDOMAIN = 3, RC_NOTIMP = 4;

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

void DnsFilter::openSockets() {
  if (_fdSrv < 0 && (_fdSrv = udpSocket(DNS_SERVER_PORT)) < 0) LOGW("dns", "port 53 bind failed, retry in 5 s");
  if (_fdUp < 0 && (_fdUp = udpSocket(UPSTREAM_LOCAL_PORT)) < 0) LOGW("dns", "upstream socket failed, retry in 5 s");
  _listening = _fdSrv >= 0;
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

const char *DnsFilter::setUpstream(IPAddress ip) {
  const char *why = forbiddenUpstream(ip);
  if (!why && (uint32_t)ip != _upstream.load()) {
    _upstream = (uint32_t)ip;
    _flushReq = true;
  }
  return why;
}

bool DnsFilter::setStaAddrs(IPAddress self, IPAddress gateway) {
  _staSelf = self;
  _staGw   = gateway;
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
    if ((_fdSrv < 0 || _fdUp < 0) && (!lastBind || now - lastBind >= BIND_RETRY_MS)) {
      lastBind = now | 1;
      openSockets();
    }
    // The upstream changed. Nothing to reset yet: the answer cache and the fallback state come later.
    _flushReq.exchange(false);

    // Wait for a packet, the next pending deadline or IDLE_WAIT_MS
    uint32_t wait = IDLE_WAIT_MS;
    for (auto &p : _pend) {
      if (!p.used) continue;
      const uint32_t age = now - p.ms;
      const uint32_t left = age >= UPSTREAM_TIMEOUT_MS ? 0 : UPSTREAM_TIMEOUT_MS - age;
      if (left < wait) wait = left;
    }
    fd_set rd;
    FD_ZERO(&rd);
    int maxFd = -1;
    for (int fd : {_fdSrv, _fdUp}) {
      if (fd < 0) continue;
      FD_SET(fd, &rd);
      if (fd > maxFd) maxFd = fd;
    }
    if (maxFd < 0) {
      vTaskDelay(pdMS_TO_TICKS(wait) + 1);
    } else {
      timeval tv = {(time_t)(wait / 1000), (suseconds_t)((wait % 1000) * 1000)};
      if (select(maxFd + 1, &rd, nullptr, nullptr, &tv) > 0) {
        if (_fdSrv >= 0 && FD_ISSET(_fdSrv, &rd)) readSocket(_fdSrv, true);
        if (_fdUp >= 0 && FD_ISSET(_fdUp, &rd)) readSocket(_fdUp, false);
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

// Client queries or upstream answers: at most 8 per pass, then the other socket gets its turn
void DnsFilter::readSocket(int fd, bool client) {
  for (int i = 0; i < 8; i++) {
    sockaddr_in from;
    socklen_t fl = sizeof(from);
    const int len = recvfrom(fd, _buf, sizeof(_buf), 0, (sockaddr *)&from, &fl);
    if (len < 0) break;                          // EWOULDBLOCK: no more packets
    const IPAddress ip(from.sin_addr.s_addr);
    if (client) handleQuery(len, ip, ntohs(from.sin_port));
    else if (ntohs(from.sin_port) == DNS_SERVER_PORT) handleUpstreamReply(len, ip);   // else: stray packet
  }
}

// Queries the upstream never answered get SERVFAIL, so the client does not wait for its own timeout
void DnsFilter::expire(uint32_t now) {
  for (auto &p : _pend) {
    if (p.used && now - p.ms >= UPSTREAM_TIMEOUT_MS) {
      p.used = false;
      statFailed++;
      if (!p.qLen) continue;                     // the question did not fit: stay silent
      // Rebuild the query in _buf and answer SERVFAIL
      wr16(_buf, p.origId);
      _buf[2] = p.flags;
      memcpy(_buf + SIZEOF_DNS_HDR, p.q, p.qLen);
      sendReply(SIZEOF_DNS_HDR + p.qLen, 0, p.ip, p.port, RC_SERVFAIL, p.opt);
    }
  }
}

// ================================================================ client query
void DnsFilter::handleQuery(int len, IPAddress ip, uint16_t port) {
  if (len < SIZEOF_DNS_HDR) return;              // shorter than a header — garbage
  if (_buf[2] & DNS_FLAG1_RESPONSE) return;      // an answer, not a query
  if ((_buf[2] >> 3) & 0x0F) return sendHeaderOnly(ip, port, RC_NOTIMP);   // UPDATE, NOTIFY... unsupported
  if (rd16(_buf + 4) != 1) return sendHeaderOnly(ip, port, RC_FORMERR);    // exactly one question

  int off = SIZEOF_DNS_HDR;
  char name[256];
  size_t n;
  if (!DnsWire::parseName(_buf, len, off, name, n) || off + 4 > len) return sendHeaderOnly(ip, port, RC_FORMERR);
  uint16_t qtype = rd16(_buf + off);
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
    forward(len, qEnd, qtype, ip, port, opt);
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
    if (p.used && p.newId == id) return &p;
  return nullptr;
}

// Forward to the upstream. The ID is replaced with ours so queries from different clients never mix.
void DnsFilter::forward(int len, int qEnd, uint16_t qtype, IPAddress ip, uint16_t port, bool opt) {
  // A free slot; if all are busy, evict the oldest (by age now-ms, which stays correct
  // across millis() overflow) and count it as a failure
  uint32_t now = millis();
  int slot = -1, oldest = 0;
  uint32_t oldestAge = 0;
  for (int i = 0; i < MAX_PENDING; i++) {
    if (!_pend[i].used) { slot = i; break; }
    uint32_t age = now - _pend[i].ms;
    if (age >= oldestAge) { oldestAge = age; oldest = i; }
  }
  if (slot < 0) { slot = oldest; statFailed++; }

  // Random ID, so a spoofed answer cannot be guessed
  uint16_t id;
  do { id = esp_random() & 0xFFFF; } while (findPending(id));

  Pending &p = _pend[slot];
  p.used     = true;
  p.origId   = rd16(_buf);
  p.newId    = id;
  p.ip       = ip;
  p.port     = port;
  p.ms       = now;
  p.upstream = upstream();
  p.flags    = _buf[2];
  p.opt      = opt;
  const int qn = qEnd - SIZEOF_DNS_HDR;          // name + type + class
  p.qLen     = qn <= Q_MAX ? qn : 0;
  if (p.qLen) memcpy(p.q, _buf + SIZEOF_DNS_HDR, qn);

  // EDNS0: if the client allows large answers, clamp to 1232 bytes — larger packets would not
  // pass through us intact. The OPT record follows the question (exactly one, checked in
  // handleQuery): name 0x00, type 41, "class" = max UDP size.
  static_assert(MAX_EDNS_UDP <= sizeof(_buf), "the buffer must hold the largest answer");
  if (opt && rd16(_buf + qEnd + 3) > MAX_EDNS_UDP) {
    wr16(_buf + qEnd + 3, MAX_EDNS_UDP);
  }

  wr16(_buf, id);
  sockaddr_in a = {};
  a.sin_family      = AF_INET;
  a.sin_port        = htons(DNS_SERVER_PORT);
  a.sin_addr.s_addr = (uint32_t)p.upstream;
  if (_fdUp >= 0 && sendto(_fdUp, _buf, len, 0, (sockaddr *)&a, sizeof(a)) == len) {
    statForwarded++;
    return;
  }
  // Could not send (no router): answer SERVFAIL right away so the client does not wait 5 s
  p.used = false;
  wr16(_buf, p.origId);
  statFailed++;
  sendReply(qEnd, qtype, ip, port, RC_SERVFAIL, opt);
}

// Upstream answer: find whose query it is (and that the same server we asked replied),
// restore the original ID and pass it to the client
void DnsFilter::handleUpstreamReply(int len, IPAddress from) {
  if (len < SIZEOF_DNS_HDR) return;
  Pending *p = findPending(rd16(_buf));
  if (!p || p->upstream != from) return;
  wr16(_buf, p->origId);
  sendTo(_buf, len, p->ip, p->port);
  p->used = false;
  statUpMs += millis() - p->ms;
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

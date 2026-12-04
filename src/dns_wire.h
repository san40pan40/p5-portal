#pragma once
/*
 * DNS wire format helpers. Pure C++: no Arduino, no lwIP.
 * The native tests (test/test_dns_name, test/test_dns_wire) build this header on the host.
 */
#include <cstddef>
#include <cstdint>
#include <cstring>
#include "list_hash.h"

namespace DnsWire {

// Decode a name from a DNS packet: [3]ads[6]google[3]com[0] -> "ads.google.com".
// Writes into a caller buffer (out, at least 256 bytes): no heap allocation per query.
// Returns false for compression, a name past the packet end, a name longer than 253 bytes,
// or a label that contains '.' or a byte below 0x21 (the caller answers FORMERR).
inline bool parseName(const uint8_t *b, int len, int &off, char *out, size_t &n) {
  n = 0;
  while (off < len) {
    uint8_t l = b[off++];
    if (l == 0) { out[n] = 0; return true; }      // end of name
    if (l & 0xC0) return false;                   // compression is not expected in a question
    if (off + l > len || n + l + 1 > 253) return false;
    if (n) out[n++] = '.';
    for (int i = 0; i < l; i++) {
      const uint8_t u = b[off + i];
      if (u < 0x21 || u == '.') return false;     // the text form would be ambiguous
      char c = (char)u;
      if (c >= 'A' && c <= 'Z') c += 32;          // DNS names are case-insensitive
      out[n++] = c;
    }
    off += l;
  }
  return false;
}

// True if name is zone itself or a name under zone. zlen = strlen(zone) (caller-supplied, so a
// fixed zone string need not be re-measured on every call). at = offset of zone in name.
// The text offset is also the offset in the wire form of the name.
inline bool under(const char *name, size_t n, const char *zone, size_t zlen, size_t &at) {
  if (n < zlen || memcmp(name + n - zlen, zone, zlen) != 0) return false;
  if (n > zlen && name[n - zlen - 1] != '.') return false;
  at = n - zlen;
  return true;
}

// Names the board answers itself, without the upstream
enum Local : uint8_t { LOCAL_NONE, LOCAL_NXDOMAIN, LOCAL_LOOPBACK, LOCAL_NODATA };

// Classify a lowercase name. zone = offset of the zone apex in name (the SOA owner).
// RFC 6303 private reverse zones and home.arpa -> NXDOMAIN, localhost -> loopback,
// _dns.resolver.arpa (RFC 9462) -> NODATA.
inline Local localZone(const char *name, size_t n, size_t &zone) {
  // Each zone string paired with its length, computed once at compile time (sizeof, not strlen).
  struct Zone { const char *s; uint8_t len; };
  static const Zone NX[] = {
    {"10.in-addr.arpa", sizeof("10.in-addr.arpa") - 1},
    {"168.192.in-addr.arpa", sizeof("168.192.in-addr.arpa") - 1},
    {"254.169.in-addr.arpa", sizeof("254.169.in-addr.arpa") - 1},
    {"127.in-addr.arpa", sizeof("127.in-addr.arpa") - 1},
    {"d.f.ip6.arpa", sizeof("d.f.ip6.arpa") - 1},
    {"8.e.f.ip6.arpa", sizeof("8.e.f.ip6.arpa") - 1},
    {"9.e.f.ip6.arpa", sizeof("9.e.f.ip6.arpa") - 1},
    {"a.e.f.ip6.arpa", sizeof("a.e.f.ip6.arpa") - 1},
    {"b.e.f.ip6.arpa", sizeof("b.e.f.ip6.arpa") - 1},
    {"home.arpa", sizeof("home.arpa") - 1},
  };
  for (const Zone &z : NX)
    if (under(name, n, z.s, z.len, zone)) return LOCAL_NXDOMAIN;
  size_t at;
  static constexpr size_t ARPA172_LEN = sizeof("172.in-addr.arpa") - 1;
  if (under(name, n, "172.in-addr.arpa", ARPA172_LEN, at) && at >= 3 && name[at - 1] == '.') {
    // 16.172.in-addr.arpa .. 31.172.in-addr.arpa: the label before must be "16".."31"
    const size_t s = at - 3;
    const char a = name[s], b = name[s + 1];
    if ((s == 0 || name[s - 1] == '.') && a >= '1' && a <= '3' && b >= '0' && b <= '9') {
      const int v = (a - '0') * 10 + (b - '0');
      if (v >= 16 && v <= 31) { zone = s; return LOCAL_NXDOMAIN; }
    }
  }
  static constexpr size_t LOCALHOST_LEN = sizeof("localhost") - 1;
  if (under(name, n, "localhost", LOCALHOST_LEN, zone)) return LOCAL_LOOPBACK;
  if (n == 18 && memcmp(name, "_dns.resolver.arpa", 18) == 0) { zone = 5; return LOCAL_NODATA; }
  return LOCAL_NONE;
}

inline constexpr char FIREFOX_CANARY[] = "use-application-dns.net";

// Canary names that tell a client to use the system DNS: the Firefox DoH canary
// and the iCloud Private Relay names. The filter answers them with NXDOMAIN.
inline bool isCanary(const char *name, size_t n) {
  struct Canary { const char *s; uint8_t len; };
  static const Canary C[] = {
    {FIREFOX_CANARY, sizeof(FIREFOX_CANARY) - 1},
    {"mask.icloud.com", sizeof("mask.icloud.com") - 1},
    {"mask-h2.icloud.com", sizeof("mask-h2.icloud.com") - 1},
  };
  for (const Canary &c : C)
    if (c.len == n && memcmp(name, c.s, n) == 0) return true;
  return false;
}

// SafeSearch: the IPv4 address (host order) that replaces the real answer for a search name, or 0.
// Google search (www.google.com, www.google.<tld>, www.google.com.<cc>, www.google.co.<cc>) and
// YouTube go to the Google restrict servers; Bing goes to strict.bing.com.
inline uint32_t safeSearchAddr(const char *name, size_t n) {
  static const uint32_t GOOGLE = 0xD8EF2678u, BING = 0xCC4FC5DCu;   // 216.239.38.120, 204.79.197.220
  static const char *const YT[] = {"www.youtube.com", "m.youtube.com", "youtubei.googleapis.com",
                                   "youtube.googleapis.com", "www.youtube-nocookie.com"};
  auto is = [&](const char *s) { return n == strlen(s) && memcmp(name, s, n) == 0; };
  if (is("www.bing.com")) return BING;
  for (const char *y : YT)
    if (is(y)) return GOOGLE;
  if (n < 13 || memcmp(name, "www.google.", 11) != 0) return 0;
  const char *r = name + 11;                      // after "www.google."
  size_t m = n - 11;
  if (!memchr(r, '.', m)) return (m == 2 || m == 3) ? GOOGLE : 0;   // com, de, fr ...
  if (m > 3 && memcmp(r, "com.", 4) == 0) { r += 4; m -= 4; }       // com.ua, com.br ...
  else if (m > 2 && memcmp(r, "co.", 3) == 0) { r += 3; m -= 3; }  // co.uk, co.jp ...
  else return 0;
  return (m == 2 && !memchr(r, '.', m)) ? GOOGLE : 0;
}

// True if the query has an EDNS0 OPT record right after the question (qEnd).
// Only the simple form: no answer or authority records, the OPT is the first additional one.
inline bool hasOpt(const uint8_t *b, int len, int qEnd) {
  auto r16 = [](const uint8_t *p) { return (uint16_t)((p[0] << 8) | p[1]); };
  return len >= 12 && r16(b + 10) && !r16(b + 6) && !r16(b + 8) && qEnd + 11 <= len &&
         b[qEnd] == 0 && r16(b + qEnd + 1) == 41;
}

// ---- Reply helpers: answer cache and reply matching (no allocation, bounds checked) ----

inline uint16_t rd16(const uint8_t *p) { return (uint16_t)((p[0] << 8) | p[1]); }
inline void     wr16(uint8_t *p, uint16_t v) { p[0] = (uint8_t)(v >> 8); p[1] = (uint8_t)v; }
inline uint32_t rd32(const uint8_t *p) {
  return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | p[3];
}
inline void wr32(uint8_t *p, uint32_t v) {
  p[0] = (uint8_t)(v >> 24); p[1] = (uint8_t)(v >> 16); p[2] = (uint8_t)(v >> 8); p[3] = (uint8_t)v;
}

static constexpr uint16_t TYPE_SOA = 6;
static constexpr uint16_t TYPE_OPT = 41;
static constexpr int MAX_LABELS = 128;

// Sections of the records after the question
enum Section : uint8_t { SEC_ANSWER, SEC_AUTHORITY, SEC_ADDITIONAL };

// Move off past one name. A compression pointer (2 bytes) ends the name.
// The function does not follow pointers, so a pointer loop cannot occur.
// Returns false for a name past the packet end, a reserved label type or more than 128 labels.
inline bool skipName(const uint8_t *b, int len, int &off) {
  for (int labels = 0; labels <= MAX_LABELS; labels++) {
    if (off >= len) return false;
    const uint8_t l = b[off];
    if (l == 0) { off++; return true; }
    if ((l & 0xC0) == 0xC0) {                     // pointer: 2 bytes, end of the name
      if (off + 2 > len) return false;
      off += 2;
      return true;
    }
    if (l & 0xC0) return false;                   // 0x40 and 0x80 are reserved label types
    if (off + 1 + l > len) return false;
    off += 1 + l;
  }
  return false;                                   // too many labels
}

// Read the only question of a packet (QDCOUNT must be 1).
// h48 = ListHash::h48 of the lowercase dotted name; qEnd = offset after QCLASS.
// Returns false for a bad header, a bad name (see parseName) or a truncated question.
inline bool questionKey(const uint8_t *b, int len, int &qEnd, uint64_t &h48, uint16_t &qtype,
                        uint16_t &qclass) {
  if (len < 12 || rd16(b + 4) != 1) return false;
  char name[256];
  size_t n = 0;
  int off = 12;
  if (!parseName(b, len, off, name, n) || off + 4 > len) return false;
  h48 = ListHash::h48(name, n);
  qtype = rd16(b + off);
  qclass = rd16(b + off + 2);
  qEnd = off + 4;
  return true;
}

// Walk the answer, authority and additional records from off (the end of the questions).
// fn(Section sec, uint16_t type, int ttlOff, int rdOff, uint16_t rdlen) runs for each record.
// Returns false if a record is malformed or the packet ends before the last record.
template <class F>
inline bool walkFrom(const uint8_t *b, int len, int off, F &&fn) {
  if (len < 12) return false;
  const uint16_t cnt[3] = { rd16(b + 6), rd16(b + 8), rd16(b + 10) };
  for (int s = 0; s < 3; s++) {
    for (uint16_t i = 0; i < cnt[s]; i++) {
      if (!skipName(b, len, off) || off + 10 > len) return false;
      const uint16_t type = rd16(b + off);
      const uint16_t rdlen = rd16(b + off + 8);
      const int rdOff = off + 10;
      if (rdOff + rdlen > len) return false;
      fn((Section)s, type, off + 4, rdOff, rdlen);
      off = rdOff + rdlen;
    }
  }
  return true;
}

// Skip all questions, then walk the records (see walkFrom)
template <class F>
inline bool walkRRs(const uint8_t *b, int len, F &&fn) {
  if (len < 12) return false;
  int off = 12;
  for (uint16_t i = rd16(b + 4); i > 0; i--)
    if (!skipName(b, len, off) || (off += 4) > len) return false;
  return walkFrom(b, len, off, fn);
}

// Set each record TTL to max(min(ttl, cap) - age, 1). The OPT pseudo-record keeps its TTL field
// (it holds the EDNS flags). A TTL with the top bit set counts as 0 (RFC 2181).
// validate = true checks the packet first (a malformed one is left unchanged, returns false).
// validate = false skips that walk: use it only for a cache hit, where the stored packet already
// passed the validating walk at store time and is never changed in between, so re-checking it on
// this hot path is redundant work. Always returns true then.
inline bool rewriteTtls(uint8_t *b, int len, uint32_t age, uint32_t cap, bool validate = true) {
  if (validate && !walkRRs(b, len, [](Section, uint16_t, int, int, uint16_t) {})) return false;
  return walkRRs(b, len, [&](Section, uint16_t type, int ttlOff, int, uint16_t) {
    if (type == TYPE_OPT) return;
    uint32_t t = rd32(b + ttlOff);
    if (t & 0x80000000u) t = 0;
    if (t > cap) t = cap;
    wr32(b + ttlOff, t > age ? t - age : 1);
  });
}

// TTL of a negative answer (RFC 2308): min(SOA record TTL, SOA MINIMUM).
// MINIMUM is the last 4 bytes of the SOA data. Uses the first SOA in the authority section.
// Returns false if the packet is malformed or has no such SOA.
inline bool negTtl(const uint8_t *b, int len, uint32_t &ttl) {
  bool found = false;
  const bool ok = walkRRs(b, len, [&](Section sec, uint16_t type, int ttlOff, int rdOff, uint16_t rdlen) {
    if (found || sec != SEC_AUTHORITY || type != TYPE_SOA || rdlen < 22) return;   // 2 names + 20
    uint32_t t = rd32(b + ttlOff);
    if (t & 0x80000000u) t = 0;
    const uint32_t m = rd32(b + rdOff + rdlen - 4);
    ttl = t < m ? t : m;
    found = true;
  });
  return ok && found;
}

// EDNS state of a packet with one question that ends at qEnd.
// opt = an OPT record is in the additional section; doBit = its DO flag (DNSSEC OK).
// Returns false if a record is malformed.
inline bool ednsInfo(const uint8_t *b, int len, int qEnd, bool &opt, bool &doBit) {
  opt = doBit = false;
  return walkFrom(b, len, qEnd, [&](Section sec, uint16_t type, int ttlOff, int, uint16_t) {
    if (opt || sec != SEC_ADDITIONAL || type != TYPE_OPT) return;
    opt = true;
    doBit = (b[ttlOff + 2] & 0x80) != 0;            // TTL field: ext-RCODE, version, flags (DO = top bit)
  });
}

}  // namespace DnsWire

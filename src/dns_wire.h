#pragma once
/*
 * DNS wire format helpers. Pure C++: no Arduino, no lwIP.
 * The native tests (test/test_dns_name) build this header on the host.
 */
#include <cstddef>
#include <cstdint>
#include <cstring>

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

// True if name is zone itself or a name under zone. at = offset of zone in name.
// The text offset is also the offset in the wire form of the name.
inline bool under(const char *name, size_t n, const char *zone, size_t &at) {
  size_t z = 0;
  while (zone[z]) z++;
  if (n < z || memcmp(name + n - z, zone, z) != 0) return false;
  if (n > z && name[n - z - 1] != '.') return false;
  at = n - z;
  return true;
}

// Names the board answers itself, without the upstream
enum Local : uint8_t { LOCAL_NONE, LOCAL_NXDOMAIN, LOCAL_LOOPBACK, LOCAL_NODATA };

// Classify a lowercase name. zone = offset of the zone apex in name (the SOA owner).
// RFC 6303 private reverse zones and home.arpa -> NXDOMAIN, localhost -> loopback,
// _dns.resolver.arpa (RFC 9462) -> NODATA.
inline Local localZone(const char *name, size_t n, size_t &zone) {
  static const char *const NX[] = {
    "10.in-addr.arpa", "168.192.in-addr.arpa", "254.169.in-addr.arpa", "127.in-addr.arpa",
    "d.f.ip6.arpa", "8.e.f.ip6.arpa", "9.e.f.ip6.arpa", "a.e.f.ip6.arpa", "b.e.f.ip6.arpa",
    "home.arpa",
  };
  for (const char *z : NX)
    if (under(name, n, z, zone)) return LOCAL_NXDOMAIN;
  size_t at;
  if (under(name, n, "172.in-addr.arpa", at) && at >= 3 && name[at - 1] == '.') {
    // 16.172.in-addr.arpa .. 31.172.in-addr.arpa: the label before must be "16".."31"
    const size_t s = at - 3;
    const char a = name[s], b = name[s + 1];
    if ((s == 0 || name[s - 1] == '.') && a >= '1' && a <= '3' && b >= '0' && b <= '9') {
      const int v = (a - '0') * 10 + (b - '0');
      if (v >= 16 && v <= 31) { zone = s; return LOCAL_NXDOMAIN; }
    }
  }
  if (under(name, n, "localhost", zone)) return LOCAL_LOOPBACK;
  if (n == 18 && memcmp(name, "_dns.resolver.arpa", 18) == 0) { zone = 5; return LOCAL_NODATA; }
  return LOCAL_NONE;
}

// Canary names that tell a client to use the system DNS: the Firefox DoH canary
// and the iCloud Private Relay names. The filter answers them with NXDOMAIN.
inline bool isCanary(const char *name, size_t n) {
  static const char *const C[] = { "use-application-dns.net", "mask.icloud.com", "mask-h2.icloud.com" };
  for (const char *c : C)
    if (strlen(c) == n && memcmp(name, c, n) == 0) return true;
  return false;
}

// True if the query has an EDNS0 OPT record right after the question (qEnd).
// Only the simple form: no answer or authority records, the OPT is the first additional one.
inline bool hasOpt(const uint8_t *b, int len, int qEnd) {
  auto r16 = [](const uint8_t *p) { return (uint16_t)((p[0] << 8) | p[1]); };
  return len >= 12 && r16(b + 10) && !r16(b + 6) && !r16(b + 8) && qEnd + 11 <= len &&
         b[qEnd] == 0 && r16(b + qEnd + 1) == 41;
}

}  // namespace DnsWire

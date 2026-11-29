#pragma once
/*
 * DNS wire format helpers. Pure C++: no Arduino, no lwIP.
 * The native tests (test/test_dns_name) build this header on the host.
 */
#include <cstddef>
#include <cstdint>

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

}  // namespace DnsWire

// Small pure parsers. They replace sscanf, which is large. Unity tests in test/test_parse.
#pragma once
#include <stdint.h>
#include <ctype.h>

namespace ParseMin {

// Read 1 to maxDigits digits in the given base. Return false when there is no digit.
static inline bool num(const char *&s, int base, int maxDigits, uint32_t &out) {
  uint32_t v = 0;
  int n = 0;
  while (n < maxDigits) {
    const int c = (unsigned char)*s;
    int d = isdigit(c) ? c - '0' : (base == 16 && isxdigit(c)) ? (tolower(c) - 'a' + 10) : -1;
    if (d < 0) break;
    v = v * base + d;
    s++;
    n++;
  }
  out = v;
  return n > 0;
}

// "aa:bb:cc:dd:ee:ff" -> 6 bytes. Each field has 1 or 2 hex digits. Nothing may follow.
static inline bool mac(const char *s, uint8_t *out) {
  for (int i = 0; i < 6; i++) {
    uint32_t v;
    if (!num(s, 16, 2, v)) return false;
    out[i] = (uint8_t)v;
    if (i < 5 && *s++ != ':') return false;
  }
  return *s == 0;
}

// "1.2.3" at the start of s. Returns the number of characters used, or 0 on error.
static inline int ver3(const char *s, uint32_t *n) {
  const char *p = s;
  for (int i = 0; i < 3; i++) {
    if (!num(p, 10, 9, n[i])) return 0;
    if (i < 2 && *p++ != '.') return 0;
  }
  return (int)(p - s);
}

}  // namespace ParseMin

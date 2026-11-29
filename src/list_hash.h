#pragma once
/*
 * Hashes of the preset blocklist. Pure C++: no Arduino.
 * scripts/build_lists.py makes the same values; tests/hash_vectors.txt holds known pairs.
 */
#include <cstddef>
#include <cstdint>
#include <cstring>

namespace ListHash {

static constexpr size_t ES = 6;                       // entry size: 48-bit hashes, little-endian

// FNV-1a 64 of s[0..n), folded to 48 bits: (h ^ h >> 48) & 0xFFFFFFFFFFFF
inline uint64_t h48(const char *s, size_t n) {
  uint64_t h = 0xcbf29ce484222325ULL;
  for (size_t i = 0; i < n; i++) h = (h ^ (uint8_t)s[i]) * 0x100000001b3ULL;
  return (h ^ (h >> 48)) & 0xFFFFFFFFFFFFULL;
}

// Binary search for h in a sorted table of `count` entries (ES bytes each)
inline bool find(const uint8_t *hs, uint32_t count, uint64_t h) {
  int a = 0, b = count - 1;
  while (a <= b) {
    int m = (a + b) / 2;
    uint64_t v = 0;
    memcpy(&v, hs + (size_t)m * ES, ES);              // little-endian entry
    if (v == h) return true;
    if (v < h) a = m + 1; else b = m - 1;
  }
  return false;
}

}  // namespace ListHash

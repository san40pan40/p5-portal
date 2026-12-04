#pragma once
/*
 * DevBlob — pure parser and builder for the NVS blob "devs" (remembered devices).
 * Layout: [ver][n] then n records of {mac[6], mode, name[25]}. No Arduino code here,
 * so the native tests can build it.
 */
#include <stddef.h>
#include <stdint.h>
#include <string.h>

namespace DevBlob {

constexpr uint8_t VER = 1;
constexpr uint8_t MAX = 24;       // remembered devices (the AP has 8 clients at most)
constexpr uint8_t NAME_LEN = 25;  // with the NUL
constexpr uint8_t MODE_MAX = 2;   // 0 normal, 1 no internet, 2 allowed domains only

struct Rec {
  uint8_t mac[6];
  uint8_t mode;
  char    name[NAME_LEN];
};
static_assert(sizeof(Rec) == 32, "Rec must have no padding");

constexpr size_t MAX_BLOB = 2 + MAX * sizeof(Rec);

// Reads a blob. A bad version or length gives 0 records. Returns the record count.
inline size_t parse(const uint8_t *b, size_t len, Rec *out, size_t max) {
  if (!b || len < 2 || b[0] != VER) return 0;
  const size_t n = b[1];
  if (n > max || len != 2 + n * sizeof(Rec)) return 0;
  memcpy(out, b + 2, n * sizeof(Rec));
  for (size_t i = 0; i < n; i++) {
    out[i].name[NAME_LEN - 1] = 0;
    if (out[i].mode > MODE_MAX) out[i].mode = 1;   // unknown mode: the safe one
  }
  return n;
}

// Writes a blob to out (MAX_BLOB bytes at most). Returns its length.
inline size_t build(const Rec *r, size_t n, uint8_t *out) {
  if (n > MAX) n = MAX;
  out[0] = VER;
  out[1] = (uint8_t)n;
  memcpy(out + 2, r, n * sizeof(Rec));
  return 2 + n * sizeof(Rec);
}

}  // namespace DevBlob

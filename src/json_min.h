#pragma once
/*
 * Minimal JSON reader (no ArduinoJson). Pure C++: no Arduino.
 * Only what index.json needs: objects, arrays, strings; numbers and literals are skipped.
 * Unknown keys and values are skipped. Escapes keep the escaped char (\" -> ").
 */
#include <cstddef>
#include <cstring>

namespace JsonMin {

inline void ws(const char *&p) { while (*p == ' ' || *p == '\n' || *p == '\r' || *p == '\t') p++; }

// String at p into out (n bytes; n = 0: just skip). Escapes keep the escaped char (\" -> ").
inline bool str(const char *&p, char *out, size_t n) {
  if (*p != '"') return false;
  size_t k = 0;
  for (p++; *p != '"'; p++) {
    if (!*p || (*p == '\\' &&!*++p)) return false;
    if (k + 1 < n) out[k++] = *p;
  }
  p++;
  if (n) out[k] = 0;
  return true;
}

// Skips one value at p
inline bool skip(const char *&p) {
  if (*p == '"') return str(p, nullptr, 0);
  if (*p == '{' || *p == '[') {
    int depth = 0;
    do {
      if (*p == '"') {
        if (!str(p, nullptr, 0)) return false;
        continue;
      }
      if (!*p) return false;
      if (*p == '{' || *p == '[') depth++;
      else if (*p == '}' || *p == ']') depth--;
      p++;
    } while (depth);
    return true;
  }
  while (*p && !strchr(",}] \r\n\t", *p)) p++;       // number / true / false / null
  return true;
}

// Calls f(key, p) with p at each member's value; a value f does not read is skipped.
// Keys longer than 15 chars are cut.
template <class F> inline bool object(const char *&p, F f) {
  ws(p);
  if (*p++ != '{') return false;
  ws(p);
  if (*p == '}') {
    p++;
    return true;
  }
  for (;;) {
    char key[16];
    ws(p);
    if (!str(p, key, sizeof(key))) return false;
    ws(p);
    if (*p++ != ':') return false;
    ws(p);
    const char *v = p;
    if (!f(key, p) || (p == v && !skip(p))) return false;
    ws(p);
    if (*p == ',') { p++; continue; }
    return *p++ == '}';
  }
}

// Calls f(p) with p at each element of the array at p ("[" ... "]"). f must read the element.
template <class F> inline bool array(const char *&p, F f) {
  ws(p);
  if (*p++ != '[') return false;
  for (;;) {
    ws(p);
    if (*p == ']') {
      p++;
      return true;
    }
    if (!f(p)) return false;
    ws(p);
    if (*p == ',') p++;
  }
}

}  // namespace JsonMin

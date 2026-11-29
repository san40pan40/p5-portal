#include "rule_list.h"
#include "log.h"
#include "app.h"            // feedWdt()
#include <LittleFS.h>
#include <algorithm>

// "*site.com" is a raw suffix rule; "*.site.com" is subdomains-only (found by hash lookup)
static inline bool isRawWild(const std::string &r) { return r.size() > 1 && r[0] == '*' && r[1] != '.'; }

static bool isIpLiteral(const char *t, size_t n) {
  char b[48];                                    // IPv6 too: hosts files use "::1"
  if (n >= sizeof(b)) return false;
  memcpy(b, t, n);
  b[n] = 0;
  IPAddress ip;
  return ip.fromString(b);
}

// Token separators in a rule line
static inline bool isSep(char c) { return c == ' ' || c == '\t' || c == '\r'; }

// ================================================================ lookup
// Walk the domain's suffixes: "a.b.site.com" -> "b.site.com" -> "site.com" -> "com".
// For each suffix: a hash lookup of "site.com" (domain + subdomains) and of "*.site.com"
// (subdomains only — so only when at least one more label is on the left).
// Finally, scan the raw *suffix rules.
const std::string *RuleList::match(const char *name, size_t len) const {
  for (size_t pos = 0; pos < len;) {
    _key.assign(name + pos, len - pos);
    auto it = _set.find(_key);
    if (it != _set.end()) return &*it;
    if (pos > 0) {
      _key.insert(0, "*.");
      it = _set.find(_key);
      if (it != _set.end()) return &*it;
    }
    const char *dot = (const char *)memchr(name + pos, '.', len - pos);
    if (!dot) break;
    pos = dot - name + 1;
  }
  for (const std::string *r : _wild) {
    size_t sl = r->size() - 1;                     // suffix without the star
    if (len >= sl && memcmp(name + len - sl, r->data() + 1, sl) == 0) return r;
  }
  return nullptr;
}

// ================================================================ changes
bool RuleList::insert(const std::string &rule, bool heapFloor) {
  if (_set.size() >= MAX_RULES || (heapFloor && ESP.getFreeHeap() < MIN_FREE_HEAP)) {
    _full = true;
    return false;
  }
  auto res = _set.insert(rule);
  if (res.second && isRawWild(*res.first)) _wild.push_back(&*res.first);
  return res.second;
}

bool RuleList::erase(const std::string &rule) {
  auto it = _set.find(rule);
  if (it == _set.end()) return false;
  _wild.erase(std::remove(_wild.begin(), _wild.end(), &*it), _wild.end());
  _set.erase(it);
  return true;
}

// One token -> a rule in `out`, false if invalid.
// Accepts: "ads.com", "ADS.com.", "*.ads.com", "*ads.com"
bool RuleList::normalize(const char *t, size_t n, std::string &out) {
  while (n && isspace((unsigned char)*t)) t++, n--;
  while (n && isspace((unsigned char)t[n - 1])) n--;
  while (n && t[n - 1] == '.') n--;

  const bool wild = n && *t == '*';              // a star is only allowed at the start
  const char *b = t + wild;
  const size_t bl = n - wild;
  if (bl < 3 || bl > 253 || !memchr(b, '.', bl)) return false;   // needs at least one dot
  if (!wild && *b == '.') return false;
  for (size_t i = 0; i < bl; i++) {
    const char c = b[i];
    if (!(isalnum((unsigned char)c) || c == '-' || c == '.' || c == '_')) return false;
    if (c == '.' && i + 1 < bl && b[i + 1] == '.') return false;   // empty label
  }
  if (!wild && isIpLiteral(b, bl)) return false; // "0.0.0.0" is not a domain
  out.assign(t, n);
  for (char &c : out) c = tolower((unsigned char)c);
  return true;
}

// One line: "domain", "*.domain", "domain1 domain2", hosts format "0.0.0.0 domain1 domain2"
// (a leading IP is skipped) or AdBlock "||domain^". "# ..." after a space and whole "!" lines are comments;
// AdBlock cosmetic rules ("site.com##.ad") are skipped whole — cutting them at '#' would block the site.
// Counts every rule token as added or skipped (invalid, duplicate, or over the limit).
void RuleList::addLine(const char *s, size_t n, int &added, int &skipped) {
  if (const char *h = (const char *)memchr(s, '#', n)) {
    if (h > s && h[-1] != ' ' && h[-1] != '\t') {
      skipped++;
      return;
    }
    n = h - s;
  }
  bool first = true;
  std::string rule;
  for (size_t p = 0; p < n && !_full;) {
    if (isSep(s[p])) { p++; continue; }
    const char *t = s + p;
    while (p < n && !isSep(s[p])) p++;
    size_t tl = s + p - t;
    if (first) {
      first = false;
      if (*t == '!') return;                     // AdBlock comment line
      if (isIpLiteral(t, tl)) continue;          // hosts-file format
    }
    if (tl >= 2 && t[0] == '|' && t[1] == '|') { // AdBlock: ||host^ (options after ^ are ignored)
      const char *c = (const char *)memchr(t, '^', tl);
      tl = (c ? c - t : tl) - 2;
      t += 2;
    }
    const bool ok = normalize(t, tl, rule);
    if (ok && _impReplace) {                     // import "replace": clear only once a valid rule arrives,
      _impReplace = false;                       // so an empty or wrong file does not wipe the list
      clearRules();
    }
    if (ok && insert(rule)) added++;
    else skipped++;
  }
}

// Many lines (the add form)
int RuleList::add(const String &text) {
  int added = 0, skipped = 0;
  _full = false;
  for (const char *s = text.c_str(), *end = s + text.length(); !_full;) {
    const char *nl = (const char *)memchr(s, '\n', end - s);
    addLine(s, (nl ? nl : end) - s, added, skipped);
    if (!nl) break;
    s = nl + 1;
  }
  if (added) save();
  return added;
}

// ================================================================ line splitter (file and upload)
void RuleList::splitLines(const uint8_t *buf, size_t len, void (RuleList::*onLine)()) {
  for (size_t i = 0; i < len && !_full; i++) {
    const char c = (char)buf[i];
    if (c == '\n') {
      (this->*onLine)();
      _line.clear();
      _lineLong = false;
    } else if (_line.size() < LINE_CAP) {
      _line += c;
    } else {
      _lineLong = true;                          // a line this long is no rule: skip it
    }
  }
}

void RuleList::lastLine(void (RuleList::*onLine)()) {
  if (_lineLong || (!_full && !_line.empty())) (this->*onLine)();
  std::string().swap(_line);                     // give the buffer back
  _lineLong = false;
}

// ================================================================ streamed import (file upload)
void RuleList::importBegin(bool replace) {
  _line.clear();
  _lineLong = false;
  _impAdded = _impSkipped = 0;
  _impFirst = true;
  _impReplace = replace;
  _full = false;
}

// One complete line of the upload; a UTF-8 BOM at the very start of the file is dropped
void RuleList::importLine() {
  const char *p = _line.data();
  size_t n = _line.size();
  if (_impFirst && n >= 3 && !memcmp(p, "\xEF\xBB\xBF", 3)) p += 3, n -= 3;
  _impFirst = false;
  if (_lineLong) _impSkipped++;
  else addLine(p, n, _impAdded, _impSkipped);
}

void RuleList::importData(const uint8_t *buf, size_t len) { splitLines(buf, len, &RuleList::importLine); }

bool RuleList::importEnd() {
  lastLine(&RuleList::importLine);
  _impReplace = false;
  if (_impAdded) save();
  return _impAdded > 0;
}

// The upload broke off: drop what was parsed (replace may have cleared the list) and reload the file
void RuleList::importAbort() {
  std::string().swap(_line);
  _lineLong = false;
  _impReplace = false;
  _impAdded = _impSkipped = 0;
  load();
}

void RuleList::clearRules() {
  _wild.clear();
  _set.clear();
  _full = false;
  _truncated = false;                            // an explicit reset/replace may rewrite the file
}

bool RuleList::remove(const String &rule) {
  std::string r;
  if (!normalize(rule.c_str(), rule.length(), r) || !erase(r)) return false;
  save();
  return true;
}

void RuleList::resetToDefaults() {
  clearRules();
  for (size_t i = 0; i < _defaultCount; i++) insert(_defaults[i]);
  save();
}

void RuleList::forEach(const std::function<void(const std::string &)> &f) const {
  for (auto &s : _set) f(s);
}

std::vector<const std::string *> RuleList::page(const String &q, size_t &pg, size_t per,
                                                size_t &matched) const {
  std::vector<const std::string *> v;
  for (auto &s : _set)
    if (!q.length() || s.find(q.c_str()) != std::string::npos) v.push_back(&s);
  matched = v.size();
  const size_t pages = matched ? (matched + per - 1) / per : 1;
  if (pg >= pages) pg = pages - 1;
  // partial_sort orders only the first `end` elements — cheaper than a full sort
  const size_t offset = pg * per, end = std::min(offset + per, v.size());
  std::partial_sort(v.begin(), v.begin() + end, v.end(),
                    [](const std::string *a, const std::string *b) { return *a < *b; });
  v.resize(end);
  v.erase(v.begin(), v.begin() + offset);        // keep just the requested page
  return v;
}

// ================================================================ file
// Atomic save: write a temp file and replace the real one only if it was written COMPLETELY.
// A partial write (full flash, failure) leaves the old list untouched.
bool RuleList::save() {
  if (_truncated) return _saveOk = false;        // would cut the file down to what fit in RAM
  String tmp = String(_file) + ".tmp";
  File f = LittleFS.open(tmp, "w");
  if (!f) return _saveOk = false;
  bool ok = true;
  size_t n = 0;
  for (auto &s : _set) {                         // order in the file does not matter
    if (!(++n & 511)) feedWdt();                 // a full flash makes writes slow
    if (f.write((const uint8_t *)s.data(), s.size()) != s.size() || f.write('\n') != 1) {
      ok = false;
      break;
    }
  }
  f.close();
  if (!ok) {
    LittleFS.remove(tmp);
    return _saveOk = false;
  }
  return _saveOk = fsReplace(tmp.c_str(), _file);
}

// ================================================================ shared LittleFS helpers
static size_t s_fsFree;
static volatile bool s_fsStale = true;           // the NetFetch task also sets it

void fsChanged() { s_fsStale = true; }

size_t fsFree() {
  if (s_fsStale) {
    s_fsStale = false;
    s_fsFree = LittleFS.totalBytes() - LittleFS.usedBytes();
  }
  return s_fsFree;
}

bool fsReplace(const char *tmp, const char *dst) {
  LittleFS.remove(dst);
  const bool ok = LittleFS.rename(tmp, dst);
  fsChanged();
  return ok;
}

// Only save() writes the file, so the rules are already normalised: no re-validation.
// Only MAX_RULES applies here, not the heap floor: the rules in the file fitted RAM when the user added them.
// A short heap low (for example a TLS session) must not cut the list and stop saving until a restart.
void RuleList::loadLine() {
  while (!_line.empty() && (_line.back() == '\r' || _line.back() == ' ')) _line.pop_back();
  if (!_line.empty() && !_lineLong) insert(_line, false);
}

bool RuleList::load() {
  _wild.clear();
  _set.clear();
  _full = false;
  _truncated = false;
  // If power was lost between remove and rename, only the temp file exists
  String tmp = String(_file) + ".tmp";
  String path = LittleFS.exists(_file) ? String(_file) : LittleFS.exists(tmp) ? tmp : String();
  if (!path.length()) {
    resetToDefaults();
    return _saveOk;
  }
  File f = LittleFS.open(path, "r");
  if (!f) return false;
  _set.reserve(f.size() / 16 + 16);              // ~16 bytes per rule — fewer rehashes
  // Read in 1 KB blocks and split lines ourselves (byte-by-byte Stream reads are very slow).
  uint8_t buf[1024];
  _line.clear();
  _lineLong = false;
  while (!_full) {                               // at the limit: keep what fits, skip the rest
    size_t n = f.read(buf, sizeof(buf));
    if (!n) break;
    splitLines(buf, n, &RuleList::loadLine);
  }
  lastLine(&RuleList::loadLine);
  f.close();
  _truncated = _full;
  if (_full) LOGW("list", "%s: limit reached, loaded %u rules, saving disabled", _file, (unsigned)_set.size());
  return true;
}

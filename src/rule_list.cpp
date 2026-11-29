#include "rule_list.h"
#include "log.h"
#include "app.h"            // feedWdt()
#include <LittleFS.h>

// ================================================================ platform hooks of RuleCore
bool ruleIsIpLiteral(const char *t, size_t n) {
  char b[48];                                    // IPv6 too: hosts files use "::1"
  if (n >= sizeof(b)) return false;
  memcpy(b, t, n);
  b[n] = 0;
  IPAddress ip;
  return ip.fromString(b);
}

uint32_t ruleFreeHeap() { return ESP.getFreeHeap(); }

// ================================================================ changes
// Many lines (the add form)
int RuleList::add(const String &text) {
  const int added = addText(text.c_str(), text.length());
  if (added) save();
  return added;
}

bool RuleList::importEnd() {
  importFinish();
  if (importAdded()) save();
  return importAdded() > 0;
}

// The upload broke off: drop what was parsed (replace may have cleared the list) and reload the file
void RuleList::importAbort() {
  importReset();
  load();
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

bool RuleList::load() {
  clearRules();
  // If power was lost between remove and rename, only the temp file exists
  String tmp = String(_file) + ".tmp";
  String path = LittleFS.exists(_file) ? String(_file) : LittleFS.exists(tmp) ? tmp : String();
  if (!path.length()) {
    resetToDefaults();
    return _saveOk;
  }
  File f = LittleFS.open(path, "r");
  if (!f) return false;
  loadBegin(f.size());
  // Read in 1 KB blocks and split lines ourselves (byte-by-byte Stream reads are very slow).
  uint8_t buf[1024];
  while (!_full) {                               // at the limit: keep what fits, skip the rest
    size_t n = f.read(buf, sizeof(buf));
    if (!n) break;
    loadData(buf, n);
  }
  loadEnd();
  f.close();
  if (_full) LOGW("list", "%s: limit reached, loaded %u rules, saving disabled", _file, (unsigned)size());
  return true;
}

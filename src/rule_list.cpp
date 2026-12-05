#include "rule_list.h"
#include "log.h"
#include "app.h"            // feedWdt()
#include "dns_lock.h"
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
// The DNS task must never see a half-built list. A replace import and load() build the new set
// apart (no lock) and swap it in under one short lock. An add only grows the live set, so a
// partial state is a subset of the final one: the lock covers each chunk, not the whole parse.
void RuleList::swapIn(RuleCore &fresh) {
  DnsLock::Write w;
  swapRules(fresh);
}                                                // the old rules die in `fresh`, after the lock

// Many lines (the add form).
int RuleList::add(const String &text) {
  static const size_t CHUNK = 1024;
  const char *s = text.c_str();
  size_t n = text.length();
  int added = 0;
  while (n) {
    size_t take = n;
    if (take > CHUNK) {
      size_t cut = CHUNK;
      while (cut && s[cut - 1] != '\n') cut--;   // do not split a line across two lock sections
      if (cut) {
        take = cut;
      } else {                                  // one line longer than CHUNK: take only that line
        size_t end = CHUNK;
        while (end < n && s[end] != '\n') end++;
        take = end < n ? end + 1 : n;
      }
    }
    {
      DnsLock::Write w;
      added += addText(s, take);
    }
    s += take;
    n -= take;
  }
  if (added) save();
  return added;
}

void RuleList::importBegin(bool replace) {
  _stage.reset();
  if (replace) {                                 // new set apart; the live list stays until importEnd
    _stage.reset(new RuleCore());
    _stage->importBegin(false);
  } else {
    DnsLock::Write w;
    RuleCore::importBegin(false);
  }
}

size_t RuleList::importData(const uint8_t *buf, size_t len) {
  if (_stage) {
    const size_t used = _stage->importData(buf, len);
    if (_stage->limitHit() && _stage->size() > 0 && _stage->size() < MAX_RULES) {
      // Free heap ended the parse: there is no room for two lists. Put the new rules in place of
      // the old list now and parse the rest in place. The list is partial until the import ends.
      std::string failed = _stage->pendingLine() + "\n";   // the line that hit the limit
      copyImportCounts(*_stage);
      swapIn(*_stage);                           // the stage now holds the old rules
      _stage.reset();                            // free them
      const int added = importAdded(), skipped = importSkipped();
      DnsLock::Write w;
      RuleCore::importBegin(false);              // clear the full flag and the line buffer
      setImportCounts(added, skipped);
      RuleCore::importData((const uint8_t *)failed.data(), failed.size());
      RuleCore::importData(buf + used, len - used);
    }
    return len;
  }
  DnsLock::Write w;
  return RuleCore::importData(buf, len);
}

bool RuleList::importEnd() {
  if (_stage) {
    _stage->importFinish();
    copyImportCounts(*_stage);
    if (importAdded()) swapIn(*_stage);          // no valid rule: keep the old list
    _stage.reset();
  } else {
    {
      DnsLock::Write w;
      importFinish();
    }
  }
  if (importAdded()) save();
  return importAdded() > 0;
}

// The upload broke off: drop the new set. A replace never touched the live list.
void RuleList::importAbort() {
  if (_stage) {
    _stage.reset();
  } else {
    {
      DnsLock::Write w;
      importReset();
    }
    load();                                      // an add may have changed the RAM list: reload the file
  }
}

bool RuleList::remove(const String &rule) {
  std::string r;
  if (!normalize(rule.c_str(), rule.length(), r)) return false;
  {
    DnsLock::Write w;
    if (!erase(r)) return false;
  }
  save();
  return true;
}

void RuleList::resetToDefaults() {
  {
    DnsLock::Write w;
    clearRules();
    for (size_t i = 0; i < _defaultCount; i++) insert(_defaults[i]);
  }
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
static size_t s_fsUsed, s_fsTotal;
static volatile bool s_fsStale = true;           // the NetFetch task also sets it

void fsChanged() { s_fsStale = true; }

// One cache for the free-space check and the Status page
void fsUsage(size_t &used, size_t &total) {
  if (s_fsStale) {
    s_fsStale = false;
    s_fsUsed = LittleFS.usedBytes();
    s_fsTotal = LittleFS.totalBytes();
  }
  used = s_fsUsed;
  total = s_fsTotal;
}

size_t fsFree() {
  size_t u, t;
  fsUsage(u, t);
  return t - u;
}

bool fsRemove(const char *path) {
  const bool ok = LittleFS.remove(path);
  fsChanged();
  return ok;
}

// A file grew by whole blocks: update the cached value, no recount
void fsGrew(size_t bytes) {
  if (!s_fsStale) s_fsUsed += bytes;
}

bool fsReplace(const char *tmp, const char *dst) {
  LittleFS.remove(dst);
  const bool ok = LittleFS.rename(tmp, dst);
  fsChanged();
  return ok;
}

// The new set is built apart from the live one; one short lock swaps it in.
bool RuleList::load() {
  // If power was lost between remove and rename, only the temp file exists
  String tmp = String(_file) + ".tmp";
  String path = LittleFS.exists(_file) ? String(_file) : LittleFS.exists(tmp) ? tmp : String();
  if (!path.length()) {
    resetToDefaults();
    return _saveOk;
  }
  File f = LittleFS.open(path, "r");
  if (!f) return false;
  RuleCore fresh;
  fresh.loadBegin(f.size());
  // Read in 1 KB blocks and split lines ourselves (byte-by-byte Stream reads are very slow).
  uint8_t buf[1024];
  while (!fresh.limitHit()) {                    // at the limit: keep what fits, skip the rest
    size_t n = f.read(buf, sizeof(buf));
    if (!n) break;
    fresh.loadData(buf, n);
    feedWdt();
  }
  fresh.loadEnd();
  f.close();
  swapIn(fresh);
  if (_full) LOGW("list", "%s: limit reached, loaded %u rules, saving disabled", _file, (unsigned)size());
  return true;
}

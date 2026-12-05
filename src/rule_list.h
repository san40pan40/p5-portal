#pragma once
/*
 * RuleList — a list of domain-blocking rules stored in a file on LittleFS.
 * Used for 4 lists: the blocklist, the DoH/DoT server list, the allowlist and the preset allowlist.
 * The rule set itself (types, parsing, matching) is in rule_core.h.
 * The DNS path reads the rule set under DnsLock. All writes run on loopTask: each write takes
 * DnsLock::Write only around the RAM change, never around a file access.
 * Reads on loopTask (pages, export, save) need no lock: no other task writes.
 */
#include <Arduino.h>
#include "rule_core.h"
#include <memory>

class RuleList : protected RuleCore {
public:
  // Read API (no lock on loopTask; the DNS path holds DnsLock::Read)
  using RuleCore::size;
  using RuleCore::forEach;
  using RuleCore::page;
  using RuleCore::match;
  using RuleCore::limitHit;
  using RuleCore::truncated;
  using RuleCore::importAdded;
  using RuleCore::importSkipped;

  RuleList(const char *file, const char *const *defaults, size_t defaultCount)
    : _file(file), _defaults(defaults), _defaultCount(defaultCount) {}

  bool load();                                    // from the file; no file -> the default list
  void resetToDefaults();                         // restore the default list and save it
  int  add(const String &text);                   // many rules (hosts format too); returns how many were added
  void importBegin(bool replace);                 // replace: parse apart, swap in at importEnd. Add: in place
  size_t importData(const uint8_t *buf, size_t len);
  bool importEnd();                               // true if anything was added; saves once
  void importAbort();                             // upload broke off: drop the new set, save nothing
  bool remove(const String &rule);
  std::vector<const std::string *> page(const String &q, size_t &pg, size_t per, size_t &matched) const {
    return RuleCore::page(q.c_str(), pg, per, matched);
  }
  bool   lastSaveOk() const { return _saveOk; }   // false also when a truncated list refused to save

private:
  bool save();
  void swapIn(RuleCore &fresh);                   // one short DnsLock::Write

  const char        *_file;
  const char *const *_defaults;
  size_t             _defaultCount;
  bool               _saveOk = true;
  std::unique_ptr<RuleCore> _stage;               // replace import in progress: the new set
};

// Shared LittleFS helpers (all modules that write files use them)
bool   fsReplace(const char *tmp, const char *dst);   // delete dst, rename tmp to dst; false = rename failed
size_t fsFree();                                      // free bytes; cached, recalculated after fsChanged()
void   fsUsage(size_t &used, size_t &total);                // same cache as fsFree()
bool   fsRemove(const char *path);                            // remove a file and call fsChanged()
void   fsGrew(size_t bytes);                                 // a file grew: add to the cached used bytes, no recount
void   fsChanged();                                   // call after a file write or delete

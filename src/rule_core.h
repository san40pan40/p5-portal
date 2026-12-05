#pragma once
/*
 * RuleCore — the rule set of a RuleList: parse, normalize, store, match. Pure C++: no Arduino
 * String, no LittleFS. RuleList (rule_list.h) adds the file and the web part.
 * The native tests (test/test_rules) build this part on the host.
 *
 * Rule types:
 *   site.com     -> the domain and all subdomains   (site.com, ads.site.com)
 *   *.site.com   -> subdomains only                  (ads.site.com, but NOT site.com)
 *   *site.com    -> anything ending with it          (site.com, mysite.com, x.badsite.com)
 *
 * The first two are matched by hash lookups over the domain's suffixes (fast for any list size).
 * The third ("raw" suffix) is a linear scan, so keep such rules few.
 */
#include <cstddef>
#include <cstdint>
#include <functional>
#include <string>
#include <unordered_set>
#include <vector>

// Platform hooks. The firmware defines them in rule_list.cpp. The native tests define their own.
bool     ruleIsIpLiteral(const char *t, size_t n);   // an IPv4 or IPv6 address ("0.0.0.0", "::1")
uint32_t ruleFreeHeap();                              // free internal heap in bytes

class RuleCore {
public:
  // Rules live in internal RAM (about 52 bytes each). Hard cap per list. A user add or import also stops
  // while free internal heap is below MIN_FREE_HEAP, so a huge paste or file cannot starve Wi-Fi/lwIP.
  // A load applies only the cap: the saved rules fitted RAM when the user added them.
  static constexpr size_t   MAX_RULES     = 5000;
  static constexpr uint32_t MIN_FREE_HEAP = 40 * 1024;

  int  addText(const char *s, size_t n);          // many rules (hosts format too); returns how many were added
  bool limitHit() const { return _full; }         // the last add, load or import stopped at the limit
  bool truncated() const { return _truncated; }   // a load hit the limit: saving is refused
  // Streamed import (file upload): importBegin, importData per chunk (lines may span chunks),
  // importFinish after the last chunk. replace: the old rules go when the first valid rule arrives.
  void importBegin(bool replace);
  // Returns how many bytes it used. It stops early when the limit is hit: pendingLine() is then the line
  // that hit it (without '\n'), and the bytes after the used part are not parsed.
  size_t importData(const uint8_t *buf, size_t len);
  const std::string &pendingLine() const { return _line; }
  void importFinish();                            // the last line without '\n'
  void importReset();                             // upload broke off: forget the import state
  int  importAdded() const { return _impAdded; }
  int  importSkipped() const { return _impSkipped; }
  // Load of a saved file: loadBegin, loadData per block until limitHit(), loadEnd.
  // The rules are already normalised: no re-validation, no heap floor.
  void loadBegin(size_t fileSize);
  void loadData(const uint8_t *buf, size_t len);
  void loadEnd();
  void forEach(const std::function<void(const std::string &)> &f) const;   // every rule, any order
  // Matching rule or nullptr. key: the caller's lookup buffer (reused: no malloc per query).
  const std::string *match(const char *name, size_t len, std::string &key) const;
  const std::string *match(const char *name, size_t len) const {
    std::string key;
    return match(name, len, key);
  }
  // A page for display: rules containing q (empty = all), alphabetical, page number pg of
  // `per` items. pg past the end moves to the last page. `matched` = total matches.
  // Only sorts up to the end of the requested page, not the whole list.
  std::vector<const std::string *> page(const char *q, size_t &pg, size_t per, size_t &matched) const;
  size_t size() const { return _set.size(); }
  static bool normalize(const char *t, size_t n, std::string &out);   // token -> rule; false if invalid
  bool erase(const std::string &rule);
  void clearRules();
  // Exchange the rules with another set in O(1). Pointers to rules stay valid (they follow the nodes).
  // RuleList builds a new set apart and swaps it in under one short lock.
  void swapRules(RuleCore &o);
  void copyImportCounts(const RuleCore &o) { _impAdded = o._impAdded; _impSkipped = o._impSkipped; }
  void setImportCounts(int added, int skipped) { _impAdded = added; _impSkipped = skipped; }

protected:
  bool insert(const std::string &rule, bool heapFloor = true);   // into _set and, if needed, _wild

  bool               _full = false;
  bool               _truncated = false;          // the file holds more than was loaded
  // unordered_set never moves its elements, so pointers to them stay valid
  std::unordered_set<std::string>  _set;

private:
  static constexpr size_t LINE_CAP = 300;         // a longer line in a file is no rule
  void addLine(const char *s, size_t n, int &added, int &skipped);
  // Splits file bytes into lines (a line may span two chunks) and calls onLine for each one
  size_t splitLines(const uint8_t *buf, size_t len, void (RuleCore::*onLine)());
  void lastLine(void (RuleCore::*onLine)());      // the line without '\n' at the end of the file
  void loadLine();
  void importLine();

  bool               _impReplace = false, _impFirst = false;
  int                _impAdded = 0, _impSkipped = 0;
  std::string        _line;                       // splitLines(): the current line
  bool               _lineLong = false;           // ...it was longer than LINE_CAP
  std::vector<const std::string *> _wild;         // raw *suffix rules only
};

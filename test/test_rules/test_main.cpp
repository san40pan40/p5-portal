// Unit tests of RuleCore (rule_core.cpp): normalize, add, match, import, load, limits.
#include <unity.h>
#include <cstdlib>
#include <cstring>
#include <string>
#include "rule_core.h"

// ================================================================ platform hooks (host versions)
static uint32_t g_freeHeap = 1u << 30;

uint32_t ruleFreeHeap() { return g_freeHeap; }

// IPv4 "a.b.c.d" (0..255 each) or an IPv6 form (hex digits and colons, at least two colons).
// The firmware uses IPAddress::fromString; these tests use only simple addresses.
bool ruleIsIpLiteral(const char *t, size_t n) {
  int dots = 0, acc = -1;
  bool v4 = n > 0;
  for (size_t i = 0; i < n && v4; i++) {
    const char c = t[i];
    if (c >= '0' && c <= '9') {
      acc = (acc < 0 ? 0 : acc * 10) + (c - '0');
      v4 = acc <= 255;
    } else if (c == '.') {
      v4 = acc >= 0 && ++dots <= 3;
      acc = -1;
    } else {
      v4 = false;
    }
  }
  if (v4 && dots == 3 && acc >= 0) return true;
  int colons = 0;
  for (size_t i = 0; i < n; i++) {
    const char c = t[i];
    if (c == ':') colons++;
    else if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F'))) return false;
  }
  return colons >= 2;
}

void setUp() { g_freeHeap = 1u << 30; }
void tearDown() {}

static bool norm(const char *in, std::string &out) { return RuleCore::normalize(in, strlen(in), out); }
static int addStr(RuleCore &r, const char *s) { return r.addText(s, strlen(s)); }
static bool hit(const RuleCore &r, const char *name) { return r.match(name, strlen(name)) != nullptr; }
static void feed(RuleCore &r, const char *s, bool load) {
  if (load) r.loadData((const uint8_t *)s, strlen(s));
  else r.importData((const uint8_t *)s, strlen(s));
}

// ================================================================ normalize
static void test_normalize_valid() {
  std::string o;
  TEST_ASSERT_TRUE(norm("ads.com", o));
  TEST_ASSERT_EQUAL_STRING("ads.com", o.c_str());
  TEST_ASSERT_TRUE(norm("  ADS.Com.  ", o));
  TEST_ASSERT_EQUAL_STRING("ads.com", o.c_str());
  TEST_ASSERT_TRUE(norm("*.ads.com", o));
  TEST_ASSERT_EQUAL_STRING("*.ads.com", o.c_str());
  TEST_ASSERT_TRUE(norm("*ads.com", o));
  TEST_ASSERT_EQUAL_STRING("*ads.com", o.c_str());
  TEST_ASSERT_TRUE(norm("a_b-c.example.org", o));
}

static void test_normalize_invalid() {
  std::string o;
  TEST_ASSERT_FALSE(norm("", o));
  TEST_ASSERT_FALSE(norm("ab", o));
  TEST_ASSERT_FALSE(norm("localhost", o));       // needs a dot
  TEST_ASSERT_FALSE(norm("a..com", o));          // empty label
  TEST_ASSERT_FALSE(norm(".ads.com", o));
  TEST_ASSERT_FALSE(norm("a*b.com", o));         // a star only at the start
  TEST_ASSERT_FALSE(norm("ads.com/path", o));
  TEST_ASSERT_FALSE(norm("0.0.0.0", o));         // an address is not a domain
  std::string longName(250, 'a');
  longName += ".com";                            // 254 chars
  TEST_ASSERT_FALSE(norm(longName.c_str(), o));
}

// ================================================================ match
static void test_match_types() {
  RuleCore r;
  TEST_ASSERT_EQUAL_INT(3, addStr(r, "site.com\n*.sub.org\n*bad.net"));
  TEST_ASSERT_TRUE(hit(r, "site.com"));
  TEST_ASSERT_TRUE(hit(r, "ads.site.com"));
  TEST_ASSERT_FALSE(hit(r, "mysite.com"));
  TEST_ASSERT_FALSE(hit(r, "site.com.evil"));
  TEST_ASSERT_TRUE(hit(r, "a.sub.org"));
  TEST_ASSERT_TRUE(hit(r, "x.y.sub.org"));
  TEST_ASSERT_FALSE(hit(r, "sub.org"));          // subdomains only
  TEST_ASSERT_TRUE(hit(r, "bad.net"));
  TEST_ASSERT_TRUE(hit(r, "verybad.net"));
  TEST_ASSERT_TRUE(hit(r, "x.bad.net"));
  TEST_ASSERT_FALSE(hit(r, "bad.network"));
  const std::string *m = r.match("ads.site.com", 12);
  TEST_ASSERT_NOT_NULL(m);
  TEST_ASSERT_EQUAL_STRING("site.com", m->c_str());
}

static void test_erase() {
  RuleCore r;
  addStr(r, "*bad.net\nsite.com");
  TEST_ASSERT_TRUE(r.erase("*bad.net"));
  TEST_ASSERT_FALSE(hit(r, "verybad.net"));      // gone from the suffix scan too
  TEST_ASSERT_FALSE(r.erase("*bad.net"));
  TEST_ASSERT_TRUE(hit(r, "site.com"));
  TEST_ASSERT_EQUAL_UINT32(1, r.size());
}

// ================================================================ line formats
static void test_line_formats() {
  RuleCore r;
  const char *text =
      "0.0.0.0 a.com b.com # comment\n"
      "::1 c.com\n"
      "||d.com^$third-party\n"
      "! AdBlock comment e.com\n"
      "site.com##.ad\n"
      "# whole comment f.com\n"
      "a.com\n";                                 // a duplicate
  TEST_ASSERT_EQUAL_INT(4, addStr(r, text));
  TEST_ASSERT_EQUAL_UINT32(4, r.size());
  TEST_ASSERT_TRUE(hit(r, "a.com"));
  TEST_ASSERT_TRUE(hit(r, "b.com"));
  TEST_ASSERT_TRUE(hit(r, "c.com"));
  TEST_ASSERT_TRUE(hit(r, "d.com"));
  TEST_ASSERT_FALSE(hit(r, "e.com"));
  TEST_ASSERT_FALSE(hit(r, "site.com"));         // a cosmetic rule is skipped whole
  TEST_ASSERT_FALSE(hit(r, "f.com"));
}

// ================================================================ page
static void test_page() {
  RuleCore r;
  addStr(r, "d.com\nb.com\na.com\nc.com\nx.org");
  size_t pg = 0, matched = 0;
  auto v = r.page("", pg, 2, matched);
  TEST_ASSERT_EQUAL_UINT32(5, matched);
  TEST_ASSERT_EQUAL_UINT32(2, v.size());
  TEST_ASSERT_EQUAL_STRING("a.com", v[0]->c_str());
  TEST_ASSERT_EQUAL_STRING("b.com", v[1]->c_str());
  pg = 9;                                        // past the end: moves to the last page
  v = r.page("", pg, 2, matched);
  TEST_ASSERT_EQUAL_UINT32(2, pg);
  TEST_ASSERT_EQUAL_UINT32(1, v.size());
  TEST_ASSERT_EQUAL_STRING("x.org", v[0]->c_str());
  pg = 0;
  v = r.page(".com", pg, 10, matched);
  TEST_ASSERT_EQUAL_UINT32(4, matched);
  pg = 0;
  v = r.page("zzz", pg, 10, matched);
  TEST_ASSERT_EQUAL_UINT32(0, matched);
  TEST_ASSERT_EQUAL_UINT32(0, pg);
  TEST_ASSERT_EQUAL_UINT32(0, v.size());
}

// ================================================================ import
static void test_import_chunks_bom_replace() {
  RuleCore r;
  addStr(r, "old.com");
  r.importBegin(true);
  feed(r, "\xEF\xBB\xBFnot a rule!\n", false);   // invalid: the old list stays
  TEST_ASSERT_TRUE(hit(r, "old.com"));
  feed(r, "new.com\nne", false);                 // a line spans two chunks
  feed(r, "w2.com", false);
  r.importFinish();
  TEST_ASSERT_EQUAL_INT(2, r.importAdded());
  TEST_ASSERT_EQUAL_INT(3, r.importSkipped());  // "not", "a", "rule!"
  TEST_ASSERT_FALSE(hit(r, "old.com"));
  TEST_ASSERT_TRUE(hit(r, "new.com"));
  TEST_ASSERT_TRUE(hit(r, "new2.com"));
}

static void test_import_bom_first_line() {
  RuleCore r;
  r.importBegin(false);
  feed(r, "\xEF\xBB\xBF" "first.com\n", false);
  r.importFinish();
  TEST_ASSERT_EQUAL_INT(1, r.importAdded());
  TEST_ASSERT_TRUE(hit(r, "first.com"));
}

static void test_import_replace_keeps_on_no_rule() {
  RuleCore r;
  addStr(r, "old.com");
  r.importBegin(true);
  feed(r, "# only comments\n\n!x\n", false);
  r.importFinish();
  TEST_ASSERT_EQUAL_INT(0, r.importAdded());
  TEST_ASSERT_TRUE(hit(r, "old.com"));
}

static void test_import_long_line() {
  RuleCore r;
  std::string s(400, 'a');
  s += ".com\nok.com\n";
  r.importBegin(false);
  feed(r, s.c_str(), false);
  r.importFinish();
  TEST_ASSERT_EQUAL_INT(1, r.importAdded());
  TEST_ASSERT_EQUAL_INT(1, r.importSkipped());
}

// ================================================================ load and limits
static void test_load() {
  RuleCore r;
  r.loadBegin(64);
  feed(r, "a.com\r\nb.com \n*c.org\nlast.net", true);
  r.loadEnd();
  TEST_ASSERT_EQUAL_UINT32(4, r.size());
  TEST_ASSERT_TRUE(hit(r, "x.a.com"));
  TEST_ASSERT_TRUE(hit(r, "b.com"));
  TEST_ASSERT_TRUE(hit(r, "abc.org"));
  TEST_ASSERT_TRUE(hit(r, "last.net"));
  TEST_ASSERT_FALSE(r.truncated());
}

static void test_limit_max_rules() {
  RuleCore r;
  std::string s;
  for (size_t i = 0; i <= RuleCore::MAX_RULES; i++) s += "d" + std::to_string(i) + ".com\n";
  r.loadBegin(s.size());
  feed(r, s.c_str(), true);
  r.loadEnd();
  TEST_ASSERT_EQUAL_UINT32(RuleCore::MAX_RULES, r.size());
  TEST_ASSERT_TRUE(r.limitHit());
  TEST_ASSERT_TRUE(r.truncated());
  r.clearRules();
  TEST_ASSERT_FALSE(r.truncated());
  TEST_ASSERT_EQUAL_UINT32(0, r.size());
}

static void test_heap_floor() {
  RuleCore r;
  g_freeHeap = RuleCore::MIN_FREE_HEAP - 1;
  TEST_ASSERT_EQUAL_INT(0, addStr(r, "a.com"));  // a user add stops at the heap floor
  TEST_ASSERT_TRUE(r.limitHit());
  r.clearRules();                                // like RuleList::load()
  r.loadBegin(0);
  feed(r, "a.com\n", true);                      // a load ignores the heap floor
  r.loadEnd();
  TEST_ASSERT_EQUAL_UINT32(1, r.size());
}

static void test_import_stop_resume() {
  RuleCore r;
  r.importBegin(false);
  g_freeHeap = RuleCore::MIN_FREE_HEAP - 1;
  const char *in = "a.com\nb.com\nc.co";
  const size_t used = r.importData((const uint8_t *)in, strlen(in));
  TEST_ASSERT_TRUE(r.limitHit());
  TEST_ASSERT_EQUAL_UINT32(6, used);             // stops after the line that hit the limit
  TEST_ASSERT_EQUAL_STRING("a.com", r.pendingLine().c_str());
  g_freeHeap = 1u << 30;
  const std::string again = r.pendingLine() + "\n";   // resume in place
  r.importBegin(false);
  r.importData((const uint8_t *)again.data(), again.size());
  r.importData((const uint8_t *)in + used, strlen(in) - used);
  r.importData((const uint8_t *)"m\n", 2);
  r.importFinish();
  TEST_ASSERT_TRUE(hit(r, "a.com"));
  TEST_ASSERT_TRUE(hit(r, "b.com"));
  TEST_ASSERT_TRUE(hit(r, "c.com"));
}

static void test_swap_rules() {
  RuleCore a, b;
  addStr(a, "old.com");
  addStr(b, "*raw.net\nnew.com");
  a.swapRules(b);
  TEST_ASSERT_TRUE(hit(a, "new.com"));
  TEST_ASSERT_TRUE(hit(a, "x.raw.net"));          // the raw-suffix list moved with the set
  TEST_ASSERT_FALSE(hit(a, "old.com"));
  TEST_ASSERT_TRUE(hit(b, "old.com"));
  TEST_ASSERT_FALSE(hit(b, "x.raw.net"));
  TEST_ASSERT_TRUE(a.erase("*raw.net"));          // pointers in the raw list stay valid
  TEST_ASSERT_FALSE(hit(a, "x.raw.net"));
}

int main(int, char **) {
  UNITY_BEGIN();
  RUN_TEST(test_normalize_valid);
  RUN_TEST(test_normalize_invalid);
  RUN_TEST(test_match_types);
  RUN_TEST(test_erase);
  RUN_TEST(test_line_formats);
  RUN_TEST(test_page);
  RUN_TEST(test_import_chunks_bom_replace);
  RUN_TEST(test_import_bom_first_line);
  RUN_TEST(test_import_replace_keeps_on_no_rule);
  RUN_TEST(test_import_long_line);
  RUN_TEST(test_load);
  RUN_TEST(test_limit_max_rules);
  RUN_TEST(test_heap_floor);
  RUN_TEST(test_import_stop_resume);
  RUN_TEST(test_swap_rules);
  return UNITY_END();
}

// Unit tests of the DnsWire reply helpers (dns_wire.h):
// skipName, questionKey, walkRRs, rewriteTtls, negTtl, ednsInfo.
#include <unity.h>
#include <cstring>
#include <vector>
#include "dns_wire.h"
#include "list_hash.h"

void setUp() {}
void tearDown() {}

using Bytes = std::vector<uint8_t>;

// Reply to "Ads.Example.COM" type A, with one answer and one OPT record (DO set).
// Offsets are in the comments. Total length 60.
static Bytes replyA() {
  return {
    0x12, 0x34,                         //  0 ID
    0x81, 0x80,                         //  2 flags: QR RD RA, RCODE 0
    0x00, 0x01,                         //  4 QDCOUNT 1
    0x00, 0x01,                         //  6 ANCOUNT 1
    0x00, 0x00,                         //  8 NSCOUNT 0
    0x00, 0x01,                         // 10 ARCOUNT 1
    3, 'A', 'd', 's',                   // 12 question name (mixed case)
    7, 'E', 'x', 'a', 'm', 'p', 'l', 'e',
    3, 'C', 'O', 'M',
    0,                                  // 28 end of name
    0x00, 0x01,                         // 29 QTYPE A
    0x00, 0x01,                         // 31 QCLASS IN; qEnd = 33
    0xC0, 0x0C,                         // 33 answer owner: pointer to offset 12
    0x00, 0x01,                         // 35 type A
    0x00, 0x01,                         // 37 class IN
    0x00, 0x00, 0x01, 0x2C,             // 39 TTL 300
    0x00, 0x04,                         // 43 RDLENGTH 4
    1, 2, 3, 4,                         // 45 RDATA 1.2.3.4
    0x00,                               // 49 OPT owner: root
    0x00, 0x29,                         // 50 type 41 (OPT)
    0x10, 0x00,                         // 52 class = UDP size 4096
    0x00, 0x00, 0x80, 0x00,             // 54 TTL field: ext-RCODE 0, version 0, flags DO
    0x00, 0x00,                         // 58 RDLENGTH 0; end = 60
  };
}

// NXDOMAIN reply to "x.com" type A, with one SOA record in the authority section.
// SOA TTL 3600, SOA MINIMUM 300. Total length 59.
static Bytes replyNx() {
  return {
    0xAB, 0xCD,                         //  0 ID
    0x81, 0x83,                         //  2 flags: QR RD RA, RCODE 3 (NXDOMAIN)
    0x00, 0x01,                         //  4 QDCOUNT 1
    0x00, 0x00,                         //  6 ANCOUNT 0
    0x00, 0x01,                         //  8 NSCOUNT 1
    0x00, 0x00,                         // 10 ARCOUNT 0
    1, 'x',                             // 12 question name
    3, 'c', 'o', 'm',                   // 14 "com"
    0,                                  // 18 end of name
    0x00, 0x01,                         // 19 QTYPE A
    0x00, 0x01,                         // 21 QCLASS IN; qEnd = 23
    0xC0, 0x0E,                         // 23 SOA owner: pointer to "com" (offset 14)
    0x00, 0x06,                         // 25 type SOA
    0x00, 0x01,                         // 27 class IN
    0x00, 0x00, 0x0E, 0x10,             // 29 TTL 3600
    0x00, 0x18,                         // 33 RDLENGTH 24
    0xC0, 0x0E,                         // 35 MNAME: pointer
    0xC0, 0x0E,                         // 37 RNAME: pointer
    0x00, 0x00, 0x00, 0x01,             // 39 SERIAL
    0x00, 0x00, 0x1C, 0x20,             // 43 REFRESH
    0x00, 0x00, 0x0E, 0x10,             // 47 RETRY
    0x00, 0x09, 0x3A, 0x80,             // 51 EXPIRE
    0x00, 0x00, 0x01, 0x2C,             // 55 MINIMUM 300; end = 59
  };
}

static uint32_t ttlAt(const Bytes &b, int off) { return DnsWire::rd32(b.data() + off); }

static void test_packets_have_the_expected_length() {
  TEST_ASSERT_EQUAL_UINT32(60, replyA().size());
  TEST_ASSERT_EQUAL_UINT32(59, replyNx().size());
}

static void test_skip_name_labels_and_pointer() {
  Bytes b = replyA();
  int off = 12;
  TEST_ASSERT_TRUE(DnsWire::skipName(b.data(), (int)b.size(), off));
  TEST_ASSERT_EQUAL_INT(29, off);               // after the zero byte at 28
  off = 33;
  TEST_ASSERT_TRUE(DnsWire::skipName(b.data(), (int)b.size(), off));
  TEST_ASSERT_EQUAL_INT(35, off);               // a pointer is 2 bytes and ends the name
  off = 49;
  TEST_ASSERT_TRUE(DnsWire::skipName(b.data(), (int)b.size(), off));
  TEST_ASSERT_EQUAL_INT(50, off);               // root name: 1 byte
}

static void test_skip_name_pointer_loop() {
  // The pointer at offset 0 points to itself. skipName does not follow it.
  const uint8_t self[] = {0xC0, 0x00};
  int off = 0;
  TEST_ASSERT_TRUE(DnsWire::skipName(self, 2, off));
  TEST_ASSERT_EQUAL_INT(2, off);
  // Two pointers that point to each other: the same, each name ends after its pointer
  const uint8_t pair[] = {0xC0, 0x02, 0xC0, 0x00};
  off = 0;
  TEST_ASSERT_TRUE(DnsWire::skipName(pair, 4, off));
  TEST_ASSERT_EQUAL_INT(2, off);
}

static void test_skip_name_bad() {
  int off = 0;
  const uint8_t halfPtr[] = {1, 'a', 0xC0};     // pointer cut after its first byte
  TEST_ASSERT_FALSE(DnsWire::skipName(halfPtr, 3, off));
  off = 0;
  const uint8_t r40[] = {0x40, 0x00};           // reserved label type 0x40
  TEST_ASSERT_FALSE(DnsWire::skipName(r40, 2, off));
  off = 0;
  const uint8_t r80[] = {0x80, 0x00};           // reserved label type 0x80
  TEST_ASSERT_FALSE(DnsWire::skipName(r80, 2, off));
  off = 0;
  const uint8_t cut[] = {3, 'a', 'b'};          // label past the end
  TEST_ASSERT_FALSE(DnsWire::skipName(cut, 3, off));
  off = 0;
  const uint8_t noEnd[] = {1, 'a'};             // no zero byte
  TEST_ASSERT_FALSE(DnsWire::skipName(noEnd, 2, off));
  off = 0;
  TEST_ASSERT_FALSE(DnsWire::skipName(noEnd, 0, off));   // empty
}

static void test_skip_name_label_limit() {
  Bytes b;
  for (int i = 0; i < 128; i++) { b.push_back(1); b.push_back('a'); }
  b.push_back(0);
  int off = 0;
  TEST_ASSERT_TRUE(DnsWire::skipName(b.data(), (int)b.size(), off));   // 128 labels: ok
  TEST_ASSERT_EQUAL_INT((int)b.size(), off);
  b.insert(b.begin(), {1, 'a'});                                       // 129 labels
  off = 0;
  TEST_ASSERT_FALSE(DnsWire::skipName(b.data(), (int)b.size(), off));
}

static void test_question_key_mixed_case() {
  Bytes b = replyA();
  int qEnd = 0;
  uint64_t h = 0;
  uint16_t qt = 0, qc = 0;
  TEST_ASSERT_TRUE(DnsWire::questionKey(b.data(), (int)b.size(), qEnd, h, qt, qc));
  TEST_ASSERT_EQUAL_INT(33, qEnd);
  TEST_ASSERT_EQUAL_UINT16(1, qt);
  TEST_ASSERT_EQUAL_UINT16(1, qc);
  TEST_ASSERT_TRUE(h == ListHash::h48("ads.example.com", 15));
  // Change the case of all letters: the key stays the same
  Bytes u = b;
  for (int i = 12; i < 28; i++)
    if (u[i] >= 'a' && u[i] <= 'z') u[i] -= 32; else if (u[i] >= 'A' && u[i] <= 'Z') u[i] += 32;
  uint64_t h2 = 0;
  TEST_ASSERT_TRUE(DnsWire::questionKey(u.data(), (int)u.size(), qEnd, h2, qt, qc));
  TEST_ASSERT_TRUE(h == h2);
  // A different name gives a different key
  u[13] = 'b';                                  // "bds.example.com"
  TEST_ASSERT_TRUE(DnsWire::questionKey(u.data(), (int)u.size(), qEnd, h2, qt, qc));
  TEST_ASSERT_FALSE(h == h2);
}

static void test_question_key_bad() {
  Bytes b = replyA();
  int qEnd;
  uint64_t h;
  uint16_t qt, qc;
  TEST_ASSERT_FALSE(DnsWire::questionKey(b.data(), 32, qEnd, h, qt, qc));   // QCLASS cut
  TEST_ASSERT_FALSE(DnsWire::questionKey(b.data(), 11, qEnd, h, qt, qc));   // header cut
  b[5] = 0;                                                                 // QDCOUNT 0
  TEST_ASSERT_FALSE(DnsWire::questionKey(b.data(), (int)b.size(), qEnd, h, qt, qc));
  b[5] = 2;                                                                 // QDCOUNT 2
  TEST_ASSERT_FALSE(DnsWire::questionKey(b.data(), (int)b.size(), qEnd, h, qt, qc));
}

struct Rec { int sec; uint16_t type; int ttlOff, rdOff; uint16_t rdlen; };

static bool walk(const Bytes &b, int len, std::vector<Rec> &out) {
  out.clear();
  return DnsWire::walkRRs(b.data(), len, [&](DnsWire::Section s, uint16_t t, int to, int ro, uint16_t rl) {
    out.push_back({(int)s, t, to, ro, rl});
  });
}

static void test_walk_records() {
  Bytes b = replyA();
  std::vector<Rec> r;
  TEST_ASSERT_TRUE(walk(b, (int)b.size(), r));
  TEST_ASSERT_EQUAL_UINT32(2, r.size());
  TEST_ASSERT_EQUAL_INT(DnsWire::SEC_ANSWER, r[0].sec);
  TEST_ASSERT_EQUAL_UINT16(1, r[0].type);
  TEST_ASSERT_EQUAL_INT(39, r[0].ttlOff);
  TEST_ASSERT_EQUAL_INT(45, r[0].rdOff);
  TEST_ASSERT_EQUAL_UINT16(4, r[0].rdlen);
  TEST_ASSERT_EQUAL_INT(DnsWire::SEC_ADDITIONAL, r[1].sec);
  TEST_ASSERT_EQUAL_UINT16(41, r[1].type);
  TEST_ASSERT_EQUAL_INT(54, r[1].ttlOff);
  TEST_ASSERT_EQUAL_UINT16(0, r[1].rdlen);

  Bytes n = replyNx();
  TEST_ASSERT_TRUE(walk(n, (int)n.size(), r));
  TEST_ASSERT_EQUAL_UINT32(1, r.size());
  TEST_ASSERT_EQUAL_INT(DnsWire::SEC_AUTHORITY, r[0].sec);
  TEST_ASSERT_EQUAL_UINT16(6, r[0].type);
  TEST_ASSERT_EQUAL_INT(35, r[0].rdOff);
  TEST_ASSERT_EQUAL_UINT16(24, r[0].rdlen);
}

static void test_walk_truncated() {
  Bytes b = replyA();
  std::vector<Rec> r;
  TEST_ASSERT_FALSE(walk(b, 59, r));            // OPT RDLENGTH cut
  TEST_ASSERT_FALSE(walk(b, 47, r));            // A RDATA cut
  TEST_ASSERT_FALSE(walk(b, 42, r));            // A record header cut
  TEST_ASSERT_FALSE(walk(b, 34, r));            // answer owner pointer cut
  TEST_ASSERT_FALSE(walk(b, 31, r));            // question cut
  b[44] = 0x05;                                 // RDLENGTH 5: RDATA runs into the OPT record
  TEST_ASSERT_FALSE(walk(b, (int)b.size(), r)); // the OPT record is now cut
  Bytes c = replyA();
  c[7] = 2;                                     // ANCOUNT 2, but only one answer is there
  TEST_ASSERT_FALSE(walk(c, (int)c.size(), r));
}

static void test_walk_pointer_loop_in_record() {
  // Answer owner points to itself (offset 33). The walk does not follow it.
  Bytes b = replyA();
  b[34] = 33;
  std::vector<Rec> r;
  TEST_ASSERT_TRUE(walk(b, (int)b.size(), r));
  TEST_ASSERT_EQUAL_UINT32(2, r.size());
}

static void test_rewrite_ttls() {
  Bytes b = replyA();
  TEST_ASSERT_TRUE(DnsWire::rewriteTtls(b.data(), (int)b.size(), 100, 86400));
  TEST_ASSERT_EQUAL_UINT32(200, ttlAt(b, 39));               // 300 - 100
  TEST_ASSERT_EQUAL_UINT32(0x00008000u, ttlAt(b, 54));       // OPT flags unchanged

  b = replyA();
  TEST_ASSERT_TRUE(DnsWire::rewriteTtls(b.data(), (int)b.size(), 10, 60));
  TEST_ASSERT_EQUAL_UINT32(50, ttlAt(b, 39));                // min(300, 60) - 10

  b = replyA();
  TEST_ASSERT_TRUE(DnsWire::rewriteTtls(b.data(), (int)b.size(), 300, 86400));
  TEST_ASSERT_EQUAL_UINT32(1, ttlAt(b, 39));                 // 0 becomes 1
  b = replyA();
  TEST_ASSERT_TRUE(DnsWire::rewriteTtls(b.data(), (int)b.size(), 5000, 86400));
  TEST_ASSERT_EQUAL_UINT32(1, ttlAt(b, 39));                 // age past the TTL
  TEST_ASSERT_EQUAL_UINT32(0x00008000u, ttlAt(b, 54));

  b = replyA();
  b[39] = 0x80;                                              // TTL 0x8000012C: top bit set = 0
  TEST_ASSERT_TRUE(DnsWire::rewriteTtls(b.data(), (int)b.size(), 0, 86400));
  TEST_ASSERT_EQUAL_UINT32(1, ttlAt(b, 39));

  Bytes n = replyNx();
  TEST_ASSERT_TRUE(DnsWire::rewriteTtls(n.data(), (int)n.size(), 600, 86400));
  TEST_ASSERT_EQUAL_UINT32(3000, ttlAt(n, 29));              // SOA record TTL
  TEST_ASSERT_EQUAL_UINT32(300, ttlAt(n, 55));               // SOA MINIMUM is data, not a TTL
}

// rewriteTtls(..., false) (used only for a known-valid cache-hit packet) must change TTLs exactly
// like rewriteTtls(..., true), for every case above.
static void test_rewrite_ttls_fast_matches_checked() {
  struct Case { uint32_t age, cap; };
  const Case cases[] = { {100, 86400}, {10, 60}, {300, 86400}, {5000, 86400}, {0, 86400} };
  for (const Case &c : cases) {
    Bytes checked = replyA(), fast = replyA();
    TEST_ASSERT_TRUE(DnsWire::rewriteTtls(checked.data(), (int)checked.size(), c.age, c.cap, true));
    TEST_ASSERT_TRUE(DnsWire::rewriteTtls(fast.data(), (int)fast.size(), c.age, c.cap, false));
    TEST_ASSERT_TRUE(checked == fast);
  }
  Bytes checkedN = replyNx(), fastN = replyNx();
  TEST_ASSERT_TRUE(DnsWire::rewriteTtls(checkedN.data(), (int)checkedN.size(), 600, 86400, true));
  TEST_ASSERT_TRUE(DnsWire::rewriteTtls(fastN.data(), (int)fastN.size(), 600, 86400, false));
  TEST_ASSERT_TRUE(checkedN == fastN);
}

static void test_rewrite_malformed_changes_nothing() {
  Bytes b = replyA();
  b[7] = 2;                                     // ANCOUNT 2: the walk fails at the end
  const Bytes before = b;
  TEST_ASSERT_FALSE(DnsWire::rewriteTtls(b.data(), (int)b.size(), 100, 86400));
  TEST_ASSERT_TRUE(b == before);
}

static void test_neg_ttl() {
  uint32_t t = 0;
  Bytes n = replyNx();
  TEST_ASSERT_TRUE(DnsWire::negTtl(n.data(), (int)n.size(), t));
  TEST_ASSERT_EQUAL_UINT32(300, t);             // min(3600, MINIMUM 300)
  n[31] = 0x00; n[32] = 0x3C;                   // SOA TTL 60
  TEST_ASSERT_TRUE(DnsWire::negTtl(n.data(), (int)n.size(), t));
  TEST_ASSERT_EQUAL_UINT32(60, t);              // min(60, 300)
  Bytes a = replyA();
  TEST_ASSERT_FALSE(DnsWire::negTtl(a.data(), (int)a.size(), t));   // no SOA
  n = replyNx();
  TEST_ASSERT_FALSE(DnsWire::negTtl(n.data(), 58, t));              // SOA cut
  n[34] = 21;                                   // RDLENGTH 21 < 22: too short for a SOA
  n.resize(23 + 12 + 21);
  TEST_ASSERT_FALSE(DnsWire::negTtl(n.data(), (int)n.size(), t));
}

static void test_edns_info() {
  bool opt = false, dob = false;
  Bytes b = replyA();
  TEST_ASSERT_TRUE(DnsWire::ednsInfo(b.data(), (int)b.size(), 33, opt, dob));
  TEST_ASSERT_TRUE(opt);
  TEST_ASSERT_TRUE(dob);
  b[56] = 0x00;                                 // clear DO
  TEST_ASSERT_TRUE(DnsWire::ednsInfo(b.data(), (int)b.size(), 33, opt, dob));
  TEST_ASSERT_TRUE(opt);
  TEST_ASSERT_FALSE(dob);
  b[11] = 0;                                    // ARCOUNT 0: the OPT bytes are ignored
  TEST_ASSERT_TRUE(DnsWire::ednsInfo(b.data(), (int)b.size(), 33, opt, dob));
  TEST_ASSERT_FALSE(opt);
  TEST_ASSERT_FALSE(dob);
  Bytes c = replyA();
  TEST_ASSERT_FALSE(DnsWire::ednsInfo(c.data(), 59, 33, opt, dob));   // OPT cut

  // A query: header with QDCOUNT 1, ARCOUNT 1; question [1]a[0] A IN; OPT without DO
  const uint8_t q[] = {
    0x00, 0x07, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01,
    1, 'a', 0, 0x00, 0x01, 0x00, 0x01,          // question; qEnd = 19
    0x00, 0x00, 0x29, 0x04, 0xD0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
  };
  TEST_ASSERT_TRUE(DnsWire::ednsInfo(q, sizeof(q), 19, opt, dob));
  TEST_ASSERT_TRUE(opt);
  TEST_ASSERT_FALSE(dob);
}

static uint32_t safe(const char *s) { return DnsWire::safeSearchAddr(s, strlen(s)); }

void test_safesearch_names() {
  TEST_ASSERT_EQUAL_HEX32(0xD8EF2678u, safe("www.google.com"));
  TEST_ASSERT_EQUAL_HEX32(0xD8EF2678u, safe("www.google.de"));
  TEST_ASSERT_EQUAL_HEX32(0xD8EF2678u, safe("www.google.co.uk"));
  TEST_ASSERT_EQUAL_HEX32(0xD8EF2678u, safe("www.google.com.ua"));
  TEST_ASSERT_EQUAL_HEX32(0xD8EF2678u, safe("www.youtube.com"));
  TEST_ASSERT_EQUAL_HEX32(0xD8EF2678u, safe("youtubei.googleapis.com"));
  TEST_ASSERT_EQUAL_HEX32(0xCC4FC5DCu, safe("www.bing.com"));
  TEST_ASSERT_EQUAL_HEX32(0, safe("google.com"));
  TEST_ASSERT_EQUAL_HEX32(0, safe("www.google."));
  TEST_ASSERT_EQUAL_HEX32(0, safe("www.google.com.evil.net"));
  TEST_ASSERT_EQUAL_HEX32(0, safe("www.google.x.y"));
  TEST_ASSERT_EQUAL_HEX32(0, safe("www.google.comx"));
  TEST_ASSERT_EQUAL_HEX32(0, safe("a.www.bing.com"));
  TEST_ASSERT_EQUAL_HEX32(0, safe("www.googleapis.com"));
}

int main(int, char **) {
  UNITY_BEGIN();
  RUN_TEST(test_packets_have_the_expected_length);
  RUN_TEST(test_skip_name_labels_and_pointer);
  RUN_TEST(test_skip_name_pointer_loop);
  RUN_TEST(test_skip_name_bad);
  RUN_TEST(test_skip_name_label_limit);
  RUN_TEST(test_question_key_mixed_case);
  RUN_TEST(test_question_key_bad);
  RUN_TEST(test_walk_records);
  RUN_TEST(test_walk_truncated);
  RUN_TEST(test_walk_pointer_loop_in_record);
  RUN_TEST(test_rewrite_ttls);
  RUN_TEST(test_rewrite_ttls_fast_matches_checked);
  RUN_TEST(test_rewrite_malformed_changes_nothing);
  RUN_TEST(test_neg_ttl);
  RUN_TEST(test_edns_info);
  RUN_TEST(test_safesearch_names);
  return UNITY_END();
}

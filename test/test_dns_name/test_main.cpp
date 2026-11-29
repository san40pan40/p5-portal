// Unit tests of DnsWire::parseName (dns_wire.h).
#include <unity.h>
#include <cstring>
#include <string>
#include <vector>
#include "dns_wire.h"

void setUp() {}
void tearDown() {}

// Builds the wire form of a dotted name: "ads.com" -> [3]ads[3]com[0]
static std::vector<uint8_t> wire(const std::vector<std::string> &labels) {
  std::vector<uint8_t> b;
  for (auto &l : labels) {
    b.push_back((uint8_t)l.size());
    b.insert(b.end(), l.begin(), l.end());
  }
  b.push_back(0);
  return b;
}

static bool parse(const std::vector<uint8_t> &b, std::string &name, int &off) {
  char out[256];
  size_t n = 0;
  off = 0;
  const bool ok = DnsWire::parseName(b.data(), (int)b.size(), off, out, n);
  if (ok) {
    name.assign(out, n);
    TEST_ASSERT_EQUAL_UINT32(strlen(out), n);   // the output is null-terminated
  }
  return ok;
}

static void test_simple_and_lowercase() {
  std::string name;
  int off;
  auto b = wire({"Ads", "GOOGLE", "com"});
  TEST_ASSERT_TRUE(parse(b, name, off));
  TEST_ASSERT_EQUAL_STRING("ads.google.com", name.c_str());
  TEST_ASSERT_EQUAL_INT((int)b.size(), off);    // off is after the final zero byte
}

static void test_root_name() {
  std::string name;
  int off;
  TEST_ASSERT_TRUE(parse({0}, name, off));
  TEST_ASSERT_EQUAL_UINT32(0, name.size());
  TEST_ASSERT_EQUAL_INT(1, off);
}

static void test_offset_in_packet() {
  std::vector<uint8_t> b(12, 0xEE);              // a fake header
  auto q = wire({"a", "b"});
  b.insert(b.end(), q.begin(), q.end());
  b.push_back(0x00);                             // QTYPE starts here
  char out[256];
  size_t n;
  int off = 12;
  TEST_ASSERT_TRUE(DnsWire::parseName(b.data(), (int)b.size(), off, out, n));
  TEST_ASSERT_EQUAL_STRING("a.b", out);
  TEST_ASSERT_EQUAL_INT(12 + 5, off);
}

static void test_compression_rejected() {
  std::string name;
  int off;
  TEST_ASSERT_FALSE(parse({3, 'a', 'b', 'c', 0xC0, 0x0C}, name, off));
  TEST_ASSERT_FALSE(parse({0x40}, name, off));   // 0x40 is a reserved label type
}

static void test_truncated_rejected() {
  std::string name;
  int off;
  TEST_ASSERT_FALSE(parse({3, 'a', 'b'}, name, off));        // label past the end
  TEST_ASSERT_FALSE(parse({3, 'a', 'b', 'c'}, name, off));   // no final zero byte
  TEST_ASSERT_FALSE(parse({}, name, off));
}

static void test_length_limit() {
  std::string name;
  int off;
  const std::string l63(63, 'a');
  TEST_ASSERT_TRUE(parse(wire({l63, l63, l63, std::string(61, 'b')}), name, off));
  TEST_ASSERT_EQUAL_UINT32(253, name.size());
  TEST_ASSERT_FALSE(parse(wire({l63, l63, l63, std::string(62, 'b')}), name, off));
}

static void test_bad_label_bytes() {
  std::string name;
  int off;
  TEST_ASSERT_FALSE(parse(wire({"a.b", "com"}), name, off));       // a dot inside a label
  TEST_ASSERT_FALSE(parse(wire({"a b", "com"}), name, off));       // space (0x20)
  TEST_ASSERT_FALSE(parse(wire({std::string("a\0b", 3), "com"}), name, off));
  TEST_ASSERT_FALSE(parse(wire({"a\tb", "com"}), name, off));
  TEST_ASSERT_TRUE(parse(wire({"!", "com"}), name, off));          // 0x21 is the lowest allowed byte
  TEST_ASSERT_TRUE(parse(wire({"_dmarc", "x-y", "com"}), name, off));
  TEST_ASSERT_TRUE(parse(wire({"\xC3\xA9t\xC3\xA9", "com"}), name, off));   // bytes >= 0x80 pass
}

int main(int, char **) {
  UNITY_BEGIN();
  RUN_TEST(test_simple_and_lowercase);
  RUN_TEST(test_root_name);
  RUN_TEST(test_offset_in_packet);
  RUN_TEST(test_compression_rejected);
  RUN_TEST(test_truncated_rejected);
  RUN_TEST(test_length_limit);
  RUN_TEST(test_bad_label_bytes);
  return UNITY_END();
}

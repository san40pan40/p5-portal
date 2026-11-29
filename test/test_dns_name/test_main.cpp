// Unit tests of DnsWire (dns_wire.h): parseName, localZone, isCanary, hasOpt.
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

static DnsWire::Local local(const char *name, size_t &zone) {
  zone = 999;
  return DnsWire::localZone(name, strlen(name), zone);
}

static void test_local_reverse_zones() {
  size_t z;
  TEST_ASSERT_EQUAL(DnsWire::LOCAL_NXDOMAIN, local("1.0.0.10.in-addr.arpa", z));
  TEST_ASSERT_EQUAL_UINT32(6, z);                                // zone "10.in-addr.arpa"
  TEST_ASSERT_EQUAL(DnsWire::LOCAL_NXDOMAIN, local("10.in-addr.arpa", z));
  TEST_ASSERT_EQUAL_UINT32(0, z);
  TEST_ASSERT_EQUAL(DnsWire::LOCAL_NXDOMAIN, local("1.168.192.in-addr.arpa", z));
  TEST_ASSERT_EQUAL(DnsWire::LOCAL_NXDOMAIN, local("5.4.254.169.in-addr.arpa", z));
  TEST_ASSERT_EQUAL(DnsWire::LOCAL_NXDOMAIN, local("1.0.0.127.in-addr.arpa", z));
  TEST_ASSERT_EQUAL(DnsWire::LOCAL_NXDOMAIN, local("1.0.16.172.in-addr.arpa", z));
  TEST_ASSERT_EQUAL_UINT32(4, z);                                // zone "16.172.in-addr.arpa"
  TEST_ASSERT_EQUAL(DnsWire::LOCAL_NXDOMAIN, local("31.172.in-addr.arpa", z));
  TEST_ASSERT_EQUAL_UINT32(0, z);
  TEST_ASSERT_EQUAL(DnsWire::LOCAL_NONE, local("1.0.15.172.in-addr.arpa", z));
  TEST_ASSERT_EQUAL(DnsWire::LOCAL_NONE, local("1.0.32.172.in-addr.arpa", z));
  TEST_ASSERT_EQUAL(DnsWire::LOCAL_NONE, local("1.0.116.172.in-addr.arpa", z));
  TEST_ASSERT_EQUAL(DnsWire::LOCAL_NONE, local("172.in-addr.arpa", z));
  TEST_ASSERT_EQUAL(DnsWire::LOCAL_NONE, local("8.8.8.8.in-addr.arpa", z));
  TEST_ASSERT_EQUAL(DnsWire::LOCAL_NONE, local("110.in-addr.arpa", z));   // label boundary
  TEST_ASSERT_EQUAL(DnsWire::LOCAL_NXDOMAIN, local("1.0.d.f.ip6.arpa", z));
  TEST_ASSERT_EQUAL(DnsWire::LOCAL_NXDOMAIN, local("0.8.e.f.ip6.arpa", z));
  TEST_ASSERT_EQUAL(DnsWire::LOCAL_NXDOMAIN, local("b.e.f.ip6.arpa", z));
  TEST_ASSERT_EQUAL(DnsWire::LOCAL_NONE, local("c.e.f.ip6.arpa", z));
  TEST_ASSERT_EQUAL(DnsWire::LOCAL_NONE, local("ip6.arpa", z));
}

static void test_local_names() {
  size_t z;
  TEST_ASSERT_EQUAL(DnsWire::LOCAL_NXDOMAIN, local("x.home.arpa", z));
  TEST_ASSERT_EQUAL_UINT32(2, z);
  TEST_ASSERT_EQUAL(DnsWire::LOCAL_LOOPBACK, local("localhost", z));
  TEST_ASSERT_EQUAL_UINT32(0, z);
  TEST_ASSERT_EQUAL(DnsWire::LOCAL_LOOPBACK, local("a.b.localhost", z));
  TEST_ASSERT_EQUAL_UINT32(4, z);
  TEST_ASSERT_EQUAL(DnsWire::LOCAL_NONE, local("mylocalhost", z));
  TEST_ASSERT_EQUAL(DnsWire::LOCAL_NONE, local("localhost.com", z));
  TEST_ASSERT_EQUAL(DnsWire::LOCAL_NODATA, local("_dns.resolver.arpa", z));
  TEST_ASSERT_EQUAL_UINT32(5, z);
  TEST_ASSERT_EQUAL(DnsWire::LOCAL_NONE, local("x._dns.resolver.arpa", z));
  TEST_ASSERT_EQUAL(DnsWire::LOCAL_NONE, local("example.com", z));
  TEST_ASSERT_EQUAL(DnsWire::LOCAL_NONE, local("", z));
}

static void test_canary() {
  auto c = [](const char *s) { return DnsWire::isCanary(s, strlen(s)); };
  TEST_ASSERT_TRUE(c("use-application-dns.net"));
  TEST_ASSERT_TRUE(c("mask.icloud.com"));
  TEST_ASSERT_TRUE(c("mask-h2.icloud.com"));
  TEST_ASSERT_FALSE(c("icloud.com"));
  TEST_ASSERT_FALSE(c("x.mask.icloud.com"));
  TEST_ASSERT_FALSE(c("mask.icloud.co"));
}

static void test_has_opt() {
  // Header: 1 question, 1 additional; question [1]a[0] type A class IN; then OPT
  std::vector<uint8_t> b = {0, 1, 1, 0, 0, 1, 0, 0, 0, 0, 0, 1, 1, 'a', 0, 0, 1, 0, 1};
  const int qEnd = (int)b.size();
  const uint8_t opt[] = {0, 0, 41, 0x10, 0, 0, 0, 0, 0, 0, 0};
  b.insert(b.end(), opt, opt + sizeof(opt));
  TEST_ASSERT_TRUE(DnsWire::hasOpt(b.data(), (int)b.size(), qEnd));
  TEST_ASSERT_FALSE(DnsWire::hasOpt(b.data(), (int)b.size() - 1, qEnd));   // truncated
  b[11] = 0;                                     // ARCOUNT 0
  TEST_ASSERT_FALSE(DnsWire::hasOpt(b.data(), (int)b.size(), qEnd));
  b[11] = 1;
  b[qEnd + 2] = 1;                               // type 1, not OPT
  TEST_ASSERT_FALSE(DnsWire::hasOpt(b.data(), (int)b.size(), qEnd));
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
  RUN_TEST(test_local_reverse_zones);
  RUN_TEST(test_local_names);
  RUN_TEST(test_canary);
  RUN_TEST(test_has_opt);
  return UNITY_END();
}

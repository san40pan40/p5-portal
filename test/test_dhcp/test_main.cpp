// Unit tests of dhcp_min.h.
#include <unity.h>
#include <vector>
#include "dhcp_min.h"

void setUp() {}
void tearDown() {}

// Build a DHCP DISCOVER frame with the given options
static std::vector<uint8_t> frame(const std::vector<uint8_t> &opts, uint8_t ihl = 20) {
  std::vector<uint8_t> f(14 + ihl + 8 + 240, 0);
  const uint8_t src[6] = {0x02, 1, 2, 3, 4, 5};
  memcpy(&f[6], src, 6);
  f[12] = 0x08;
  f[13] = 0x00;
  f[14] = 0x40 | (ihl / 4);
  f[14 + 9] = 17;
  f[14 + ihl + 2] = 0;
  f[14 + ihl + 3] = 67;
  const size_t d = 14 + ihl + 8;
  f[d] = 1;
  f[d + 236] = 99; f[d + 237] = 130; f[d + 238] = 83; f[d + 239] = 99;
  f.insert(f.end(), opts.begin(), opts.end());
  return f;
}

static void test_ok() {
  auto f = frame({53, 1, 1, 12, 5, 'p', 'h', 'o', 'n', 'e', 255});
  uint8_t mac[6];
  char n[32];
  TEST_ASSERT_TRUE(DhcpMin::hostName(f.data(), f.size(), mac, n));
  TEST_ASSERT_EQUAL_STRING("phone", n);
  TEST_ASSERT_EQUAL(0x02, mac[0]);
  TEST_ASSERT_EQUAL(5, mac[5]);
}

static void test_ihl24() {
  auto f = frame({53, 1, 3, 12, 2, 'a', 'b', 255}, 24);
  uint8_t mac[6];
  char n[32];
  TEST_ASSERT_TRUE(DhcpMin::hostName(f.data(), f.size(), mac, n));
  TEST_ASSERT_EQUAL_STRING("ab", n);
}

static void test_sanitize() {
  auto f = frame({53, 1, 1, 12, 6, 'a', 0x01, 'b', 0xC3, 'c', ' ', 255});
  uint8_t mac[6];
  char n[32];
  TEST_ASSERT_TRUE(DhcpMin::hostName(f.data(), f.size(), mac, n));
  TEST_ASSERT_EQUAL_STRING("abc", n);
  std::vector<uint8_t> o = {53, 1, 1, 12, 40};
  for (int i = 0; i < 40; i++) o.push_back('x');
  o.push_back(255);
  f = frame(o);
  TEST_ASSERT_TRUE(DhcpMin::hostName(f.data(), f.size(), mac, n));
  TEST_ASSERT_EQUAL(31, strlen(n));
}

static void test_reject() {
  uint8_t mac[6];
  char n[32];
  auto f = frame({53, 1, 2, 12, 1, 'a', 255});                 // OFFER type
  TEST_ASSERT_FALSE(DhcpMin::hostName(f.data(), f.size(), mac, n));
  f = frame({53, 1, 1, 255});                                  // no host name
  TEST_ASSERT_FALSE(DhcpMin::hostName(f.data(), f.size(), mac, n));
  f = frame({53, 1, 1, 12, 0, 255});                           // empty host name
  TEST_ASSERT_FALSE(DhcpMin::hostName(f.data(), f.size(), mac, n));
  f = frame({53, 1, 1, 12, 20, 'a', 'b'});                     // option runs outside the frame
  TEST_ASSERT_FALSE(DhcpMin::hostName(f.data(), f.size(), mac, n));
  f = frame({53, 1, 1, 12, 1, 'a', 255});
  f[14 + 20 + 3] = 68;                                         // wrong port
  TEST_ASSERT_FALSE(DhcpMin::hostName(f.data(), f.size(), mac, n));
  f = frame({53, 1, 1, 12, 1, 'a', 255});
  TEST_ASSERT_FALSE(DhcpMin::hostName(f.data(), 100, mac, n)); // truncated
  TEST_ASSERT_FALSE(DhcpMin::hostName(f.data(), 10, mac, n));
}

int main() {
  UNITY_BEGIN();
  RUN_TEST(test_ok);
  RUN_TEST(test_ihl24);
  RUN_TEST(test_sanitize);
  RUN_TEST(test_reject);
  return UNITY_END();
}

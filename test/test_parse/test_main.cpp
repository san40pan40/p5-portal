// Unit tests of parse_min.h.
#include <unity.h>
#include "parse_min.h"

void setUp() {}
void tearDown() {}

static void test_mac() {
  uint8_t m[6];
  TEST_ASSERT_TRUE(ParseMin::mac("aa:BB:0c:01:02:ff", m));
  TEST_ASSERT_EQUAL(0xaa, m[0]);
  TEST_ASSERT_EQUAL(0xbb, m[1]);
  TEST_ASSERT_EQUAL(0xff, m[5]);
  TEST_ASSERT_FALSE(ParseMin::mac("aa:bb:cc:dd:ee", m));
  TEST_ASSERT_FALSE(ParseMin::mac("aa:bb:cc:dd:ee:ff:00", m));
  TEST_ASSERT_FALSE(ParseMin::mac("aa:bb:cc:dd:ee:fg", m));
  TEST_ASSERT_FALSE(ParseMin::mac("aa-bb-cc-dd-ee-ff", m));
  TEST_ASSERT_FALSE(ParseMin::mac("", m));
}

static void test_ver() {
  uint32_t n[3];
  TEST_ASSERT_EQUAL(5, ParseMin::ver3("1.2.3", n));
  TEST_ASSERT_EQUAL(1, n[0]);
  TEST_ASSERT_EQUAL(2, n[1]);
  TEST_ASSERT_EQUAL(3, n[2]);
  TEST_ASSERT_EQUAL(6, ParseMin::ver3("0.12.3-rc1", n));
  TEST_ASSERT_EQUAL(12, n[1]);
  TEST_ASSERT_EQUAL(0, ParseMin::ver3("1.2", n));
  TEST_ASSERT_EQUAL(0, ParseMin::ver3("dev", n));
  TEST_ASSERT_EQUAL(0, ParseMin::ver3("1..3", n));
}

int main() {
  UNITY_BEGIN();
  RUN_TEST(test_mac);
  RUN_TEST(test_ver);
  return UNITY_END();
}

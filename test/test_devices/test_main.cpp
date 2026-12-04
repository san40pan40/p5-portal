// Unit tests of the devices NVS blob parser (devices_blob.h).
#include <unity.h>
#include <string.h>
#include "devices_blob.h"

void setUp() {}
void tearDown() {}

static void test_roundtrip() {
  DevBlob::Rec in[2] = {};
  in[0].mac[0] = 1; in[0].mode = 1; strcpy(in[0].name, "Phone");
  in[1].mac[5] = 9; in[1].mode = 2;
  uint8_t buf[DevBlob::MAX_BLOB];
  const size_t len = DevBlob::build(in, 2, buf);
  TEST_ASSERT_EQUAL(2 + 64, len);
  DevBlob::Rec out[DevBlob::MAX];
  TEST_ASSERT_EQUAL(2, DevBlob::parse(buf, len, out, DevBlob::MAX));
  TEST_ASSERT_EQUAL_STRING("Phone", out[0].name);
  TEST_ASSERT_EQUAL(2, out[1].mode);
  TEST_ASSERT_EQUAL(9, out[1].mac[5]);
}

static void test_bad_input() {
  DevBlob::Rec out[DevBlob::MAX];
  uint8_t b[DevBlob::MAX_BLOB] = {};
  TEST_ASSERT_EQUAL(0, DevBlob::parse(nullptr, 0, out, DevBlob::MAX));
  TEST_ASSERT_EQUAL(0, DevBlob::parse(b, 1, out, DevBlob::MAX));
  b[0] = 2; b[1] = 0;
  TEST_ASSERT_EQUAL(0, DevBlob::parse(b, 2, out, DevBlob::MAX));      // newer version
  b[0] = 1; b[1] = 1;
  TEST_ASSERT_EQUAL(0, DevBlob::parse(b, 2 + 31, out, DevBlob::MAX)); // short
  TEST_ASSERT_EQUAL(0, DevBlob::parse(b, 2 + 33, out, DevBlob::MAX)); // long
  b[1] = DevBlob::MAX + 1;
  TEST_ASSERT_EQUAL(0, DevBlob::parse(b, sizeof(b), out, DevBlob::MAX)); // too many
}

static void test_sanitize() {
  uint8_t b[2 + 32];
  memset(b, 'x', sizeof(b));
  b[0] = 1; b[1] = 1; b[2 + 6] = 7;   // bad mode, name without NUL
  DevBlob::Rec out[1];
  TEST_ASSERT_EQUAL(1, DevBlob::parse(b, sizeof(b), out, 1));
  TEST_ASSERT_EQUAL(1, out[0].mode);
  TEST_ASSERT_EQUAL(24, strlen(out[0].name));
}

int main(int, char **) {
  UNITY_BEGIN();
  RUN_TEST(test_roundtrip);
  RUN_TEST(test_bad_input);
  RUN_TEST(test_sanitize);
  return UNITY_END();
}

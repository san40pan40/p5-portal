// Unit tests of the preset blocklist hash (list_hash.h).
// The vectors come from tests/hash_vectors.txt, the same file as the Python test of build_lists.py.
#include <unity.h>
#include <algorithm>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>
#include "list_hash.h"

void setUp() {}
void tearDown() {}

// pio test can start the program in the project folder or in the build folder
static FILE *openVectors() {
  static const char *const paths[] = {"tests/hash_vectors.txt", "../tests/hash_vectors.txt",
                                      "../../tests/hash_vectors.txt", "../../../tests/hash_vectors.txt",
                                      "../../../../tests/hash_vectors.txt"};
  for (const char *p : paths)
    if (FILE *f = fopen(p, "r")) return f;
  return nullptr;
}

static void test_vectors() {
  FILE *f = openVectors();
  TEST_ASSERT_NOT_NULL_MESSAGE(f, "tests/hash_vectors.txt not found");
  char line[512];
  int n = 0;
  while (fgets(line, sizeof(line), f)) {
    char domain[300];
    unsigned long long want = 0;
    if (line[0] == '#' || sscanf(line, "%299s %llx", domain, &want) != 2) continue;
    TEST_ASSERT_EQUAL_HEX64_MESSAGE(want, ListHash::h48(domain, strlen(domain)), domain);
    n++;
  }
  fclose(f);
  TEST_ASSERT_GREATER_OR_EQUAL_INT(3, n);
}

static void test_fold_to_48_bits() {
  TEST_ASSERT_EQUAL_UINT64(0, ListHash::h48("example.com", 11) >> 48);
  TEST_ASSERT_EQUAL_UINT64(0, ListHash::h48("", 0) >> 48);
}

// A sorted table of ES-byte little-endian entries, like p5.bin after its header
static std::vector<uint8_t> table(std::vector<uint64_t> v) {
  std::sort(v.begin(), v.end());
  std::vector<uint8_t> b;
  for (uint64_t h : v)
    for (size_t i = 0; i < ListHash::ES; i++) b.push_back((uint8_t)(h >> (8 * i)));
  return b;
}

static void test_find() {
  const char *names[] = {"a.com", "doubleclick.net", "example.com", "x.y.z.org", "ads.example.net"};
  std::vector<uint64_t> hs;
  for (const char *s : names) hs.push_back(ListHash::h48(s, strlen(s)));
  const auto t = table(hs);
  const uint32_t count = (uint32_t)hs.size();
  for (const char *s : names) TEST_ASSERT_TRUE_MESSAGE(ListHash::find(t.data(), count, ListHash::h48(s, strlen(s))), s);
  TEST_ASSERT_FALSE(ListHash::find(t.data(), count, ListHash::h48("b.com", 5)));
  TEST_ASSERT_FALSE(ListHash::find(t.data(), count, 0));
  TEST_ASSERT_FALSE(ListHash::find(t.data(), count, 0xFFFFFFFFFFFFULL));
  TEST_ASSERT_FALSE(ListHash::find(t.data(), 0, hs[0]));    // an empty table
  const auto one = table({42});
  TEST_ASSERT_TRUE(ListHash::find(one.data(), 1, 42));
  TEST_ASSERT_FALSE(ListHash::find(one.data(), 1, 41));
}

int main(int, char **) {
  UNITY_BEGIN();
  RUN_TEST(test_vectors);
  RUN_TEST(test_fold_to_48_bits);
  RUN_TEST(test_find);
  return UNITY_END();
}

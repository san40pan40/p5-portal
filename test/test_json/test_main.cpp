// Unit tests of the minimal JSON reader (json_min.h), shaped like the index.json reader.
#include <unity.h>
#include <cstdlib>
#include <cstring>
#include "json_min.h"

void setUp() {}
void tearDown() {}

struct Entry {
  char     id[24], name[16];
  unsigned count;
};

// Like readEntry() in preset_lists.cpp: strings into fixed buffers, one number
static bool readEntry(const char *&p, Entry &e) {
  return JsonMin::object(p, [&e](const char *k, const char *&p) {
    if (!strcmp(k, "id")) return *p == '"' ? JsonMin::str(p, e.id, sizeof(e.id)) : true;
    if (!strcmp(k, "name")) return *p == '"' ? JsonMin::str(p, e.name, sizeof(e.name)) : true;
    if (!strcmp(k, "count") && *p >= '0' && *p <= '9') e.count = strtoul(p, (char **)&p, 10);
    return true;
  });
}

// {"lists":[{...}, ...]}: returns the number of entries, or -1 when malformed. last = the last entry.
static int readIndex(const char *js, Entry &last) {
  const char *p = js;
  int n = 0;
  const bool ok = JsonMin::object(p, [&](const char *k, const char *&p) {
    if (strcmp(k, "lists")) return true;
    if (*p++ != '[') return false;
    for (;;) {
      JsonMin::ws(p);
      if (*p == ']') {
        p++;
        return true;
      }
      Entry e{};
      if (!readEntry(p, e)) return false;
      last = e;
      n++;
      JsonMin::ws(p);
      if (*p == ',') p++;
    }
  });
  return ok ? n : -1;
}

static void test_index_shape() {
  Entry e{};
  const char *js =
      "{ \"version\": 2, \"skip\": {\"a\": [1, {\"b\": \"}]\"}], \"t\": true},\n"
      "  \"lists\": [ {\"id\": \"x\", \"count\": 5},\n"
      "             {\"id\": \"p5\", \"name\": \"P5 list\", \"count\": 123456, \"extra\": null} ],\n"
      "  \"tail\": false }";
  TEST_ASSERT_EQUAL_INT(2, readIndex(js, e));
  TEST_ASSERT_EQUAL_STRING("p5", e.id);
  TEST_ASSERT_EQUAL_STRING("P5 list", e.name);
  TEST_ASSERT_EQUAL_UINT32(123456, e.count);
}

static void test_empty_object_and_list() {
  Entry e{};
  TEST_ASSERT_EQUAL_INT(0, readIndex("{}", e));
  TEST_ASSERT_EQUAL_INT(0, readIndex("{\"lists\": []}", e));
}

static void test_string_escapes_and_cut() {
  const char *p = "\"a\\\"b\\\\c\" rest";
  char out[16];
  TEST_ASSERT_TRUE(JsonMin::str(p, out, sizeof(out)));
  TEST_ASSERT_EQUAL_STRING("a\"b\\c", out);     // an escape keeps the escaped char
  TEST_ASSERT_EQUAL_STRING(" rest", p);
  p = "\"abcdefgh\"";
  char small[4];
  TEST_ASSERT_TRUE(JsonMin::str(p, small, sizeof(small)));
  TEST_ASSERT_EQUAL_STRING("abc", small);        // cut to the buffer
  p = "\"skip me\",";
  TEST_ASSERT_TRUE(JsonMin::str(p, nullptr, 0));
  TEST_ASSERT_EQUAL_CHAR(',', *p);
}

static void test_long_key_cut() {
  Entry e{};
  // A key longer than 15 chars is cut, so it does not match "lists"
  TEST_ASSERT_EQUAL_INT(0, readIndex("{\"listsXXXXXXXXXXXXXXX\": [{\"id\": \"p5\"}]}", e));
}

static void test_malformed() {
  Entry e{};
  TEST_ASSERT_EQUAL_INT(-1, readIndex("", e));
  TEST_ASSERT_EQUAL_INT(-1, readIndex("[]", e));
  TEST_ASSERT_EQUAL_INT(-1, readIndex("{\"lists\": [", e));
  TEST_ASSERT_EQUAL_INT(-1, readIndex("{\"lists\": [{\"id\": \"p5}]}", e));   // no closing quote
  TEST_ASSERT_EQUAL_INT(-1, readIndex("{\"a\" 1}", e));                     // no colon
  TEST_ASSERT_EQUAL_INT(-1, readIndex("{\"a\": {\"b\": 1}", e));           // no closing brace
  TEST_ASSERT_EQUAL_INT(-1, readIndex("{\"a\": \"x\\", e));                 // escape at the end
}

int main(int, char **) {
  UNITY_BEGIN();
  RUN_TEST(test_index_shape);
  RUN_TEST(test_empty_object_and_list);
  RUN_TEST(test_string_escapes_and_cut);
  RUN_TEST(test_long_key_cut);
  RUN_TEST(test_malformed);
  return UNITY_END();
}

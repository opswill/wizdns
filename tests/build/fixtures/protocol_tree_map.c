/* Native stream index balance, allocation failure and node lifetime regression. */
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>

#define MAP nghttp2_map
#define MAP_NODE map_node
#define MAP_KEY uint64_t
#define MAP_MEM Memory
#define MEM_MALLOC allocate
#define MEM_FREE release
#define ERR_NOMEM -901
#define ERR_INVALID -501
#define QUAL

typedef struct Memory {
  size_t live, calls;
  int fail;
} Memory;
typedef struct map {
  struct map_node *root;
  Memory *mem;
  size_t size;
} nghttp2_map;

static void *allocate(Memory *mem, size_t size) {
  ++mem->calls;
  if (mem->fail) return NULL;
  void *ptr = malloc(size);
  assert(ptr);
  ++mem->live;
  return ptr;
}
static void release(Memory *mem, void *ptr) {
  if (!ptr) return;
  assert(mem->live);
  --mem->live;
  free(ptr);
}
#include "build_support/protocol_tree_map.c"

static int verify(Node *node, uint64_t lo, uint64_t hi) {
  if (!node) return 0;
  assert(node->key >= lo && node->key < hi);
  int left = verify(node->left, lo, node->key);
  int right = verify(node->right, node->key + 1, hi);
  assert(abs(left - right) <= 1);
  assert(node->height == 1 + (left > right ? left : right));
  return node->height;
}
static uint64_t random_value(uint64_t *state) {
  *state ^= *state << 13;
  *state ^= *state >> 7;
  *state ^= *state << 17;
  return *state;
}
static int count(void *ptr, void *userdata) {
  assert(ptr);
  ++*(size_t *)userdata;
  return 0;
}
static int stop(void *ptr, void *userdata) {
  (void)ptr;
  (void)userdata;
  return 17;
}
static int free_payload(void *ptr, void *userdata) {
  (void)userdata;
  free(ptr);
  return 0;
}
int main(void) {
  Memory mem = {0};
  nghttp2_map map;
  nghttp2_map_init(&map, 0, &mem);
  uint64_t seed = 1234;
  uint8_t present[4096] = {0};
  for (size_t i = 0; i < 30000; ++i) {
    uint64_t key = random_value(&seed) % 4096;
    if (i % 3) {
      int rv = nghttp2_map_insert(&map, key, present[key] ? (void *)UINTPTR_MAX
                                                       : (void *)(uintptr_t)(key + 1));
      assert(rv == (present[key] ? ERR_INVALID : 0));
      present[key] = 1;
    } else {
      size_t calls = mem.calls;
      mem.fail = 1;
      int rv = nghttp2_map_remove(&map, key);
      assert(rv == (present[key] ? 0 : ERR_INVALID));
      present[key] = 0;
      assert(calls == mem.calls);
      mem.fail = 0;
    }
    assert(mem.live == map.size);
    verify(map.root, 0, UINT64_MAX);
    assert(nghttp2_map_find(&map, key) ==
           (present[key] ? (void *)(uintptr_t)(key + 1) : NULL));
  }
  size_t count_entries = 0;
  assert(!nghttp2_map_each(&map, count, &count_entries));
  assert(count_entries == map.size);
  assert(nghttp2_map_each(&map, stop, NULL) == 17);
  mem.fail = 1;
  size_t before = map.size;
  assert(nghttp2_map_insert(&map, 10000, (void *)1) == ERR_NOMEM);
  assert(map.size == before);
  verify(map.root, 0, UINT64_MAX);
  mem.fail = 0;
  nghttp2_map_clear(&map);
  assert(!map.root && !map.size && !mem.live);

  for (size_t i = 0; i < 4096; ++i)
    assert(!nghttp2_map_insert(&map, i, (void *)(uintptr_t)(i + 1)));
  verify(map.root, 0, UINT64_MAX);
  mem.fail = 1;
  for (size_t i = 0; i < 4096; ++i) {
    assert(!nghttp2_map_remove(&map, i));
    verify(map.root, 0, UINT64_MAX);
  }
  assert(!map.root && !map.size && !mem.live);
  mem.fail = 0;

  uint64_t edges[] = {0, UINT64_C(1) << 63, UINT64_MAX};
  for (size_t i = 0; i < 3; ++i)
    assert(!nghttp2_map_insert(&map, edges[i], (void *)(uintptr_t)(i + 1)));
  for (size_t i = 0; i < 3; ++i)
    assert(nghttp2_map_find(&map, edges[i]) == (void *)(uintptr_t)(i + 1));
  for (size_t i = 0; i < 3; ++i) assert(!nghttp2_map_remove(&map, edges[i]));
  assert(!mem.live);

  for (size_t i = 0; i < 512; ++i) {
    void *payload = malloc(1);
    assert(payload);
    assert(!nghttp2_map_insert(&map, i, payload));
  }
  assert(!nghttp2_map_each(&map, free_payload, NULL));
  nghttp2_map_free(&map);
  assert(!mem.live);
  puts("balance, duplicate, full keys, OOM rollback, payload lifetime and allocation-free removal passed");
}

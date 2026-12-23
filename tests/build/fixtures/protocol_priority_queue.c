/* Protocol heap positions, reordering and non-traversing teardown regression. */
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#define PQ Queue
#define ENTRY Entry
#define MEM Memory
#ifdef TEST_H2
#define QUAL
#define HAS_CLEAR 1
#else
#define QUAL const
#define HAS_CLEAR 1
#endif
typedef struct Entry Entry;
typedef int (*Less)(const Entry *, const Entry *);
#define LESS Less
typedef struct Entry {
  size_t index;
  struct Entry *parent, *left, *right;
} Entry;
typedef struct { Entry *root; size_t length; Less less; } Queue;
typedef struct { int unused; } Memory;
#include "build_support/protocol_priority_queue.c"
#define COUNT 513
typedef struct { Entry entry; uint64_t key; size_t id; int active; } Item;
static Item items[COUNT];
static uint64_t rng = 123456789;
static uint64_t random_value(void) {
  rng ^= rng << 13; rng ^= rng >> 7; rng ^= rng << 17; return rng;
}
static int less(const Entry *a, const Entry *b) {
  const Item *lhs = (const Item *)a, *rhs = (const Item *)b;
  return ((lhs->key - rhs->key) & (UINT64_C(1) << 63)) != 0;
}
static void verify(const Queue *pq) {
  size_t count = 0;
  const Item *best = NULL;
  for (size_t i = 0; i < COUNT; ++i) if (items[i].active) {
    Entry *entry = &items[i].entry;
    ++count;
    assert(entry->index < pq->length);
    assert(entry_at(pq, entry->index) == entry);
    if (!best || less(entry, &best->entry)) best = &items[i];
    if (!entry->index) assert(entry == pq->root && !entry->parent);
    else assert(entry->parent == entry_at(pq, (entry->index - 1) / 2));
    assert(entry->left == (2*entry->index+1 < pq->length ? entry_at(pq,2*entry->index+1) : NULL));
    assert(entry->right == (2*entry->index+2 < pq->length ? entry_at(pq,2*entry->index+2) : NULL));
    if (entry->parent) assert(!less(entry, entry->parent));
  }
  assert(count == pq->length);
  assert((best == NULL) == (pq->root == NULL));
  if (best) assert(((Item *)pq->root)->key == best->key);
}
int main(void) {
  Queue pq;
  Queue_init(&pq, less, NULL);
  for (size_t i = 0; i < COUNT; ++i) items[i].id = i;
  for (size_t n = 0; n < 50000; ++n) {
    Item *item = &items[random_value() % COUNT];
    if (n % 11 == 0 && pq.root) item = (Item *)pq.root;
    if (item->active) {
      size_t index = item->entry.index;
      if (n % 3 == 0) item->key = random_value() % 4096;
      Queue_remove(&pq, &item->entry);
      item->active = 0;
      assert(item->entry.index == index);
      assert(!item->entry.parent && !item->entry.left && !item->entry.right);
    } else {
      item->key = random_value() % 4096;
      item->entry.parent = item->entry.left = item->entry.right = (Entry *)(uintptr_t)1;
      assert(Queue_push(&pq, &item->entry) == 0);
      item->active = 1;
    }
    verify(&pq);
  }
  while (!Queue_empty(&pq)) { ((Item *)Queue_top(&pq))->active = 0; Queue_pop(&pq); verify(&pq); }
  for (size_t i = 0; i < COUNT; ++i) {
    items[i].key = i * 4;
    items[i].active = 1;
    assert(!Queue_push(&pq, &items[i].entry));
  }
  verify(&pq);
  for (size_t n = 0; n < 2000; ++n) {
    Item *item = &items[random_value() % COUNT];
    if (n & 1) {
      item->key += 1 + (random_value() % 1024);
      Queue_sift_down(&pq, &item->entry);
    } else {
      item->key -= 1 + (random_value() % 1024);
      Queue_sift_up(&pq, &item->entry);
    }
    verify(&pq);
  }
  while (!Queue_empty(&pq)) { ((Item *)Queue_top(&pq))->active = 0; Queue_pop(&pq); verify(&pq); }
  for (size_t i = 0; i < COUNT; ++i) {
    items[i].key = UINT64_MAX - COUNT/2 + i;
    items[i].active = 1;
    assert(!Queue_push(&pq, &items[i].entry));
  }
  verify(&pq);
  Item *parent_of_last = (Item *)entry_at(&pq, (pq.length - 2) / 2);
  Queue_remove(&pq, &parent_of_last->entry);
  parent_of_last->active = 0;
  verify(&pq);
  assert(!Queue_push(&pq, &parent_of_last->entry));
  parent_of_last->active = 1;
  verify(&pq);
  while (pq.root) { ((Item *)pq.root)->active = 0; Queue_pop(&pq); verify(&pq); }
  for (size_t i = 0; i < COUNT; ++i) {
    items[i].key = 7; items[i].active = 1; assert(!Queue_push(&pq,&items[i].entry));
  }
  while (pq.root) { ((Item *)pq.root)->active = 0; Queue_pop(&pq); verify(&pq); }
  for (size_t i = 0; i < COUNT; ++i) {
    items[i].active = 1;
    assert(!Queue_push(&pq, &items[i].entry));
  }
#if HAS_CLEAR
  Queue_clear(&pq);
#else
  Queue_free(&pq);
  Queue_init(&pq, less, NULL);
#endif
  for (size_t i = 0; i < COUNT; ++i) items[i].active = 0;
  verify(&pq);
  for (size_t i = 0; i < COUNT; ++i) {
    items[i].active = 1;
    assert(!Queue_push(&pq, &items[i].entry));
    verify(&pq);
  }
  while (pq.root) { ((Item *)pq.root)->active = 0; Queue_pop(&pq); verify(&pq); }
  pq.root = (Entry *)(uintptr_t)1; pq.length = COUNT;
#if HAS_CLEAR
  Queue_clear(&pq);
  assert(!pq.root && !pq.length);
  pq.root = (Entry *)(uintptr_t)1; pq.length = COUNT;
#endif
  Queue_free(&pq);
  assert(!pq.root && !pq.length);
  Queue_pop(&pq);
  puts("heap positions, mutable removal, wraparound, ties, reuse and teardown passed");
}

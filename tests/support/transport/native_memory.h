// Shared native allocator counters for standalone protocol memory ledgers.
#ifndef WIZDNS_NATIVE_MEMORY_H
#define WIZDNS_NATIVE_MEMORY_H
#ifdef NDEBUG
#error This ledger requires assertions
#endif
#include <assert.h>
#include <stddef.h>
#include <stdint.h>
#include <stdatomic.h>
#include <stdlib.h>
#include <string.h>

typedef union { max_align_t alignment; size_t size; } NativeHeader;
typedef struct NativeMemory NativeMemory;
struct NativeMemory { _Atomic size_t live, peak, calls; size_t fail_after; NativeMemory *aggregate; };
static void native_peak(NativeMemory *m, size_t live) {
  size_t peak=atomic_load_explicit(&m->peak,memory_order_relaxed);
  while (peak<live && !atomic_compare_exchange_weak_explicit(&m->peak,&peak,live,memory_order_relaxed,memory_order_relaxed)) {}
}
static void native_add_live(NativeMemory *m, size_t size) {
  native_peak(m,atomic_fetch_add_explicit(&m->live,size,memory_order_relaxed)+size);
  if (m->aggregate) native_peak(m->aggregate,atomic_fetch_add_explicit(&m->aggregate->live,size,memory_order_relaxed)+size);
}
static void native_remove_live(NativeMemory *m, size_t size) {
  size_t old=atomic_fetch_sub_explicit(&m->live,size,memory_order_relaxed);
  assert(old>=size);
  if (m->aggregate) {
    old=atomic_fetch_sub_explicit(&m->aggregate->live,size,memory_order_relaxed);
    assert(old>=size);
  }
}
static void *native_allocate(size_t size, void *ctx) {
  NativeMemory *m=ctx;
  if (atomic_fetch_add_explicit(&m->calls,1,memory_order_relaxed)>=m->fail_after || size>SIZE_MAX-sizeof(NativeHeader)) return NULL;
  NativeHeader *h=malloc(sizeof(*h)+size);
  if (!h) return NULL;
  h->size=size;
  native_add_live(m,size);
  return h+1;
}
static void native_release(void *ptr, void *ctx) {
  if (!ptr) return;
  NativeMemory *m=ctx;
  NativeHeader *h=(NativeHeader *)ptr-1;
  native_remove_live(m,h->size);
  free(h);
}
static inline void *native_zero(size_t n, size_t size, void *ctx) {
  if (n && size>SIZE_MAX/n) return NULL;
  void *ptr=native_allocate(n*size,ctx);
  if (ptr) memset(ptr,0,n*size);
  return ptr;
}
static inline void *native_resize(void *ptr, size_t size, void *ctx) {
  if (!ptr) return native_allocate(size,ctx);
  if (!size) { native_release(ptr,ctx); return NULL; }
  NativeMemory *m=ctx;
  if (atomic_fetch_add_explicit(&m->calls,1,memory_order_relaxed)>=m->fail_after || size>SIZE_MAX-sizeof(NativeHeader)) return NULL;
  NativeHeader *h=(NativeHeader *)ptr-1;
  size_t old=h->size;
  h=realloc(h,sizeof(*h)+size);
  if (!h) return NULL;
  h->size=size;
  if (size>=old) native_add_live(m,size-old); else native_remove_live(m,old-size);
  return h+1;
}
#endif

// C allocator bridge for the locked BoringSSL C++ handshake implementation.
#include <openssl/mem.h>
#include "../support/transport/native_memory.h"

static NativeMemory memory={.fail_after=SIZE_MAX};

void *OPENSSL_memory_alloc(size_t size) { return native_allocate(size,&memory); }
size_t OPENSSL_memory_get_size(void *ptr) { return ((NativeHeader *)ptr-1)->size; }
void OPENSSL_memory_free(void *ptr) {
  OPENSSL_cleanse(ptr,OPENSSL_memory_get_size(ptr));
  native_release(ptr,&memory);
}

size_t tls_live(void) { return memory.live; }
size_t tls_peak(void) { return memory.peak; }
void tls_reset_peak(void) { memory.peak=memory.live; }

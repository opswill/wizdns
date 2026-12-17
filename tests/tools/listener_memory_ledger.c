// Standalone ELF listener ledger counts production application and protocol allocator ownership together.
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <pthread.h>
#include <ngtcp2/ngtcp2.h>
#include <nghttp3/nghttp3.h>
#include <nghttp2/nghttp2.h>
#define PCRE2_CODE_UNIT_WIDTH 8
#include <pcre2.h>
#include "../support/transport/native_memory.h"
#ifndef __ELF__
#error This ledger requires BoringSSL ELF allocator overrides
#endif
#ifdef NDEBUG
#error This ledger requires assertions
#endif
static NativeMemory total={.fail_after=SIZE_MAX};
static NativeMemory application={.fail_after=SIZE_MAX,.aggregate=&total};
static NativeMemory tls={.fail_after=SIZE_MAX,.aggregate=&total};
static NativeMemory tls_buffer={.fail_after=SIZE_MAX,.aggregate=&total};
static NativeMemory quic={.fail_after=SIZE_MAX,.aggregate=&total};
static NativeMemory h2={.fail_after=SIZE_MAX,.aggregate=&total};
static NativeMemory h3={.fail_after=SIZE_MAX,.aggregate=&total};
static NativeMemory regex={.fail_after=SIZE_MAX,.aggregate=&total};
static NativeMemory *const pools[]={&application,&tls,&tls_buffer,&quic,&h2,&h3,&regex};
static const char *const names[]={"application","tls","tls_buffer","quic","h2","h3","regex"};
enum { POOLS=sizeof(pools)/sizeof(*pools) };
static pthread_mutex_t accounting_mutex=PTHREAD_MUTEX_INITIALIZER;
static size_t joint_peak_seen, regex_peak_seen;
static size_t joint_peak_live[POOLS], regex_peak_live[POOLS];
static void capture_peaks(void) {
  size_t *snapshot=NULL;
  if (total.live>joint_peak_seen) {
    joint_peak_seen=total.live;
    snapshot=joint_peak_live;
    for (size_t i=0; i<POOLS; ++i) snapshot[i]=pools[i]->live;
  }
  if (regex.live>regex_peak_seen) {
    regex_peak_seen=regex.live;
    snapshot=regex_peak_live;
    for (size_t i=0; i<POOLS; ++i) snapshot[i]=pools[i]->live;
  }
  if (snapshot) {
    size_t sum=0;
    for (size_t i=0; i<POOLS; ++i) sum+=snapshot[i];
    assert(sum==total.live);
  }
}
static void lock(void) { assert(pthread_mutex_lock(&accounting_mutex)==0); }
static void unlock(void) { assert(pthread_mutex_unlock(&accounting_mutex)==0); }
static void *allocate(size_t n, void *ctx) {
  lock(); void *p=native_allocate(n,ctx); capture_peaks(); unlock(); return p;
}
static void release(void *p, void *ctx) {
  lock(); native_release(p,ctx); unlock();
}
static void *zero(size_t n, size_t size, void *ctx) {
  lock(); void *p=native_zero(n,size,ctx); capture_peaks(); unlock(); return p;
}
static void *resize(void *p, size_t size, void *ctx) {
  lock(); p=native_resize(p,size,ctx); capture_peaks(); unlock(); return p;
}
void wizdns_memory_add(size_t n) { lock(); native_add_live(&application,n); capture_peaks(); unlock(); }
void wizdns_memory_remove(size_t n) { lock(); native_remove_live(&application,n); unlock(); }
void *wizdns_tls_buffer_malloc(size_t n) { return allocate(n,&tls_buffer); }
void wizdns_tls_buffer_free(void *p) { release(p,&tls_buffer); }
size_t wizdns_regex_calls(void) { return regex.calls; }
void *wizdns_regex_malloc(size_t n) { return allocate(n,&regex); }
void wizdns_regex_free(void *p) { release(p,&regex); }
void *OPENSSL_memory_alloc(size_t n) { return allocate(n,&tls); }
size_t OPENSSL_memory_get_size(void *p) { return ((NativeHeader *)p-1)->size; }
void OPENSSL_memory_free(void *p) {
  NativeHeader *h=(NativeHeader *)p-1;
  size_t n=h->size;
  lock(); native_remove_live(&tls,n); unlock();
  volatile unsigned char *bytes=(void *)h;
  for (size_t i=0; i<sizeof(*h)+n; ++i) bytes[i]=0;
  free(h);
}
const ngtcp2_mem *ngtcp2_mem_default(void) {
  static const ngtcp2_mem mem={&quic,allocate,release,zero,resize};
  return &mem;
}
const nghttp3_mem *nghttp3_mem_default(void) {
  static const nghttp3_mem mem={&h3,allocate,release,zero,resize};
  return &mem;
}
nghttp2_mem *nghttp2_mem_default(void) {
  static nghttp2_mem mem={&h2,allocate,release,zero,resize};
  return &mem;
}
size_t wizdns_memory_application_live(void) { return application.live; }
static void regex_compile_check(const char *pattern) {
  assert(regex.live==0);
  int error;
  PCRE2_SIZE offset;
  size_t before=regex.calls;
  pcre2_code *code=pcre2_compile((const unsigned char *)pattern,strlen(pattern),PCRE2_CASELESS,&error,&offset,NULL);
  assert(code);
  size_t allocations=regex.calls-before,code_size;
  assert(pcre2_pattern_info(code,PCRE2_INFO_SIZE,&code_size)==0 && code_size==regex.live);
  pcre2_code_free(code);
  assert(regex.live==0);
  for (size_t i=0; i<allocations; ++i) {
    regex.fail_after=regex.calls+i;
    code=pcre2_compile((const unsigned char *)pattern,strlen(pattern),PCRE2_CASELESS,&error,&offset,NULL);
    assert(!code && error==PCRE2_ERROR_HEAP_FAILED && regex.live==0);
  }
  regex.fail_after=SIZE_MAX;
}
void wizdns_memory_self_check(void) {
  assert(!total.live);
  nghttp2_mem *two=nghttp2_mem_default();
  const nghttp3_mem *three=nghttp3_mem_default();
  const ngtcp2_mem *transport=ngtcp2_mem_default();
  void *a=two->malloc(16,two->mem_user_data);
  void *b=three->calloc(2,16,three->user_data);
  void *c=transport->malloc(8,transport->user_data);
  void *d=OPENSSL_memory_alloc(4);
  assert(a && b && c && d && total.live==60 && OPENSSL_memory_get_size(d)==4);
  void *e=wizdns_tls_buffer_malloc(12);
  assert(e && tls_buffer.live==12 && total.live==72);
  a=two->realloc(a,64,two->mem_user_data);
  assert(a && total.live==120);
  a=two->realloc(a,8,two->mem_user_data);
  assert(a && total.live==64);
  h3.fail_after=h3.calls;
  assert(!three->realloc(b,128,three->user_data) && total.live==64);
  h3.fail_after=SIZE_MAX;
  assert(!three->calloc(SIZE_MAX,2,three->user_data) && total.live==64);
  tls_buffer.fail_after=tls_buffer.calls;
  assert(!wizdns_tls_buffer_malloc(32) && tls_buffer.live==12 && total.live==64);
  tls_buffer.fail_after=SIZE_MAX;
  assert(!two->realloc(a,0,two->mem_user_data));
  transport->free(c,transport->user_data);
  three->free(b,three->user_data);
  OPENSSL_memory_free(d);
  assert(total.live==12);
  wizdns_tls_buffer_free(e);
  wizdns_tls_buffer_free(NULL);
  assert(!total.live);
  int error;
  PCRE2_SIZE offset;
  const unsigned char pattern[]="^a(b+)$";
  regex.fail_after=regex.calls;
  assert(!pcre2_compile(pattern,sizeof(pattern)-1,0,&error,&offset,NULL));
  assert(error==PCRE2_ERROR_HEAP_FAILED && !regex.live);
  regex.fail_after=SIZE_MAX;
  pcre2_code *code=pcre2_compile(pattern,sizeof(pattern)-1,0,&error,&offset,NULL);
  assert(code && regex.live);
  size_t code_size;
  size_t info_calls=regex.calls;
  assert(pcre2_pattern_info(code,PCRE2_INFO_SIZE,&code_size)==0 && code_size==regex.live && regex.calls==info_calls);
  pcre2_match_data *data=pcre2_match_data_create(1,NULL);
  pcre2_match_context *context=pcre2_match_context_create(NULL);
  assert(data && context);
  assert(!pcre2_set_match_limit(context,10000) && !pcre2_set_depth_limit(context,256));
  size_t before_match=regex.live;
  assert(pcre2_match(code,(const unsigned char *)"abbb",4,0,0,data,context)>=0);
  assert(regex.live>before_match);
  pcre2_match_context_free(context);
  pcre2_match_data_free(data);
  pcre2_code_free(code);
  wizdns_regex_free(NULL);
  assert(!regex.live && !total.live);
  char named[4096];
  size_t length=0;
  for (size_t i=0; i<160; ++i) {
    int n=snprintf(named+length,sizeof(named)-length,"(?<g%zu>a)",i);
    assert(n>0 && (size_t)n<sizeof(named)-length);
    length+=(size_t)n;
  }
  // UTF is a start directive; the class and lookbehind retain separate compile workspaces.
  char unicode[sizeof(named)+64];
  int n=snprintf(unicode,sizeof(unicode),"(*UTF)%s(?<=a)[\\x{100}-\\x{2ff}]",named);
  assert(n>0 && (size_t)n<sizeof(unicode));
  regex_compile_check(unicode);
  regex_compile_check("(a)(*scs:(1)a)");
  regex_compile_check("(?(DEFINE)(?<fn>(?<out>a)))(?&fn('out'))");
  size_t sum=0;
  for (size_t i=0; i<POOLS; ++i) sum+=joint_peak_live[i];
  assert(sum==total.peak && joint_peak_seen==total.peak);
  assert(regex_peak_live[POOLS-1]==regex.peak && regex_peak_seen==regex.peak);
  NativeMemory *reset[]={&total,&application,&tls,&tls_buffer,&quic,&h2,&h3,&regex};
  for (size_t i=0; i<sizeof(reset)/sizeof(*reset); ++i) {
    assert(!reset[i]->live);
    reset[i]->peak=0;
    reset[i]->calls=0;
  }
  joint_peak_seen=regex_peak_seen=0;
  memset(joint_peak_live,0,sizeof(joint_peak_live));
  memset(regex_peak_live,0,sizeof(regex_peak_live));
}
void wizdns_memory_report(void) {
  assert(!application.live && !tls_buffer.live && !quic.live && !h2.live && !h3.live && !regex.live);
  assert(total.live==tls.live);
  const char *path=getenv("WIZDNS_MEMORY_REPORT");
  assert(path);
  FILE *out=fopen(path,"a");
  assert(out);
  assert(fprintf(out,"{\"pid\":%ld,\"joint_peak_bytes\":%zu,\"joint_retained_bytes\":%zu",(long)getpid(),total.peak,total.live)>0);
  size_t sum=0;
  for (size_t i=0; i<POOLS; ++i) sum+=joint_peak_live[i];
  assert(sum==total.peak && joint_peak_seen==total.peak);
  assert(regex_peak_live[POOLS-1]==regex.peak && regex_peak_seen==regex.peak);
  const size_t *snapshots[]={joint_peak_live,regex_peak_live};
  const char *keys[]={"at_joint_peak","at_regex_peak"};
  for (size_t s=0; s<sizeof(snapshots)/sizeof(*snapshots); ++s) {
    assert(fprintf(out,",\"%s\":{",keys[s])>0);
    for (size_t i=0; i<POOLS; ++i) assert(fprintf(out,"%s\"%s\":%zu",i ? "," : "",names[i],snapshots[s][i])>0);
    assert(fputc('}',out)!=EOF);
  }
  for (size_t i=0; i<POOLS; ++i) {
    assert(fprintf(out,",\"%s\":{\"live_bytes\":%zu,\"peak_bytes\":%zu",names[i],pools[i]->live,pools[i]->peak)>0);
    if (i) assert(fprintf(out,",\"allocation_calls\":%zu",pools[i]->calls)>0);
    assert(fputc('}',out)!=EOF);
  }
  assert(fputs("}\n",out)>=0 && fclose(out)==0);
}

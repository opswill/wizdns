// Manual ngtcp2 reorder and retransmission metadata ledger against managed private headers.
#include <assert.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "ngtcp2_conn.h"
#include "ngtcp2_frame_chain.h"
#include "ngtcp2_rob.h"
#include "ngtcp2_rtb.h"
#ifndef NOMEMPOOL
#error Compile against the managed library with NOMEMPOOL
#endif
#ifdef NDEBUG
#error This ledger requires assertions
#endif

#include "../support/transport/native_memory.h"

static int reorder_wave(ngtcp2_rob *rob, size_t chunks, uint64_t base) {
  uint8_t bytes[8192];
  memset(bytes, 0xa5, sizeof(bytes));
  for (size_t j=chunks; j; --j) {
    ngtcp2_ssize rv = ngtcp2_rob_push(rob, base+j*sizeof(bytes)-1, bytes, 1);
    if (rv < 0) return (int)rv;
    assert(rv == 1);
  }
  assert(ngtcp2_rob_first_gap_offset(rob) == base);
  for (size_t j=0; j<chunks; ++j) {
    uint64_t offset = base+j*sizeof(bytes);
    ngtcp2_ssize rv = ngtcp2_rob_push(rob, offset, bytes, sizeof(bytes));
    if (rv < 0) return (int)rv;
    assert(rv == (ngtcp2_ssize)(sizeof(bytes)-1));
    const uint8_t *data = NULL;
    assert(ngtcp2_rob_data_at(rob, &data, offset) == sizeof(bytes));
    assert(memcmp(data, bytes, sizeof(bytes)) == 0);
    ngtcp2_rob_pop(rob, offset, sizeof(bytes));
  }
  assert(!ngtcp2_rob_data_buffered(rob));
  assert(ngtcp2_rob_first_gap_offset(rob) == base+chunks*sizeof(bytes));
  return 0;
}

static size_t reorder(size_t instances, size_t chunks) {
  NativeMemory memory = {.fail_after=SIZE_MAX};
  ngtcp2_mem mem = (ngtcp2_mem){.user_data=&memory,.malloc=native_allocate,.free=native_release,.calloc=native_zero,.realloc=native_resize};
  ngtcp2_rob *robs = calloc(instances, sizeof(*robs));
  assert(robs);
  for (size_t i=0; i<instances; ++i) assert(ngtcp2_rob_init(&robs[i], 8192, &mem) == 0);
  size_t cold=memory.live, idle=0;
  for (size_t wave=0; wave<3; ++wave) {
    for (size_t i=0; i<instances; ++i) assert(reorder_wave(&robs[i], chunks, wave*chunks*8192) == 0);
    if (!wave) idle=memory.live;
    else assert(memory.live == idle);
  }
  printf("{\"kind\":\"reorder\",\"instances\":%zu,\"chunks_per_hot_instance\":%zu,\"instance_struct_bytes\":%zu,\"cold_bytes\":%zu,\"idle_bytes\":%zu,\"peak_bytes\":%zu,\"allocation_calls\":%zu}\n",instances,chunks,instances*sizeof(*robs),cold,idle,memory.peak,memory.calls);
  for (size_t i=0; i<instances; ++i) ngtcp2_rob_free(&robs[i]);
  free(robs);
  assert(memory.live == 0);
  return idle;
}

static int packets(ngtcp2_rtb *rtb, ngtcp2_objalloc *entries, ngtcp2_objalloc *frames, ngtcp2_conn_stat *stat, size_t n, size_t wave, size_t vectors, size_t chains) {
  static uint8_t payload[32];
  for (size_t i=0; i<n; ++i) {
    ngtcp2_frame_chain *head=NULL, **tail=&head;
    int rv=0;
    for (size_t f=0; f<chains; ++f) {
      ngtcp2_frame_chain *frc;
      rv=ngtcp2_frame_chain_stream_datacnt_objalloc_new(&frc,vectors,frames,rtb->mem);
      if (rv) { ngtcp2_frame_chain_list_objalloc_del(head,frames,rtb->mem); return rv; }
      ngtcp2_vec *vec=frc->fr.stream.data;
      frc->fr.stream=(ngtcp2_stream){.type=NGTCP2_FRAME_STREAM,.stream_id=(int64_t)(f*4),.offset=i*sizeof(payload)*vectors,.datacnt=vectors,.data=vec};
      for (size_t j=0; j<vectors; ++j) vec[j]=(ngtcp2_vec){.base=payload,.len=sizeof(payload)};
      *tail=frc;
      tail=&frc->next;
    }
    ngtcp2_pkt_hd hd;
    ngtcp2_pkt_hd_init(&hd,0,NGTCP2_PKT_1RTT,NULL,NULL,(int64_t)(wave*n+i),1,NGTCP2_PROTO_VER_V1);
    ngtcp2_rtb_entry *ent;
    rv=ngtcp2_rtb_entry_objalloc_new(&ent,&hd,head,1,1200,NGTCP2_RTB_ENTRY_FLAG_NONE,entries);
    if (rv) { ngtcp2_frame_chain_list_objalloc_del(head,frames,rtb->mem); return rv; }
    rv=ngtcp2_rtb_add(rtb,ent,stat);
    if (rv) { ngtcp2_rtb_entry_objalloc_del(ent,entries,frames,rtb->mem); return rv; }
  }
  assert(ngtcp2_ksl_len(&rtb->ents) == n);
  return 0;
}

typedef struct { ngtcp2_rtb rtb; ngtcp2_rst rst; ngtcp2_cc cc; ngtcp2_conn_stat stat; ngtcp2_objalloc entries,frames; ngtcp2_log log; } Space;
static void space_init(Space *s, const ngtcp2_mem *mem) {
  memset(s,0,sizeof(*s));
  s->stat.cwnd=12000;
  s->stat.max_tx_udp_payload_size=1200;
  s->stat.min_rtt=UINT64_MAX;
  ngtcp2_rst_init(&s->rst);
  ngtcp2_log_init(&s->log,NULL,NULL,NULL,NULL,0,NULL);
  ngtcp2_objalloc_init(&s->entries,1024,mem);
  ngtcp2_objalloc_init(&s->frames,1024,mem);
  ngtcp2_rtb_init(&s->rtb,&s->rst,&s->cc,0,&s->log,NULL,&s->entries,&s->frames,mem);
}
static void space_free(Space *s) {
  ngtcp2_rtb_free(&s->rtb);
  ngtcp2_objalloc_free(&s->entries);
  ngtcp2_objalloc_free(&s->frames);
}
static size_t retransmission(size_t instances, size_t n, size_t vectors, size_t chains) {
  NativeMemory memory={.fail_after=SIZE_MAX};
  ngtcp2_mem mem=(ngtcp2_mem){.user_data=&memory,.malloc=native_allocate,.free=native_release,.calloc=native_zero,.realloc=native_resize};
  Space *spaces=calloc(instances,sizeof(*spaces));
  assert(spaces);
  for (size_t i=0; i<instances; ++i) space_init(&spaces[i],&mem);
  size_t idle=0;
  for (size_t wave=0; wave<3; ++wave) {
    for (size_t i=0; i<instances; ++i) {
      Space *s=&spaces[i];
      assert(packets(&s->rtb,&s->entries,&s->frames,&s->stat,n,wave,vectors,chains) == 0);
      ngtcp2_ack ack={.largest_ack=(int64_t)((wave+1)*n-1),.first_ack_range=n-1};
      ngtcp2_pktns pktns={0};
      // The library unit path measures metadata release, without RTT or stream callbacks.
      assert(ngtcp2_rtb_recv_ack(&s->rtb,&ack,&s->stat,NULL,&pktns,1000,1000) == (ngtcp2_ssize)n);
      assert(ngtcp2_rtb_empty(&s->rtb));
      assert(s->stat.bytes_in_flight == 0);
    }
    if (!wave) idle=memory.live;
    else assert(memory.live == idle);
  }
  printf("{\"kind\":\"rtb\",\"instances\":%zu,\"packets_per_hot_instance\":%zu,\"vectors_per_frame\":%zu,\"frames_per_packet\":%zu,\"rtb_struct_bytes\":%zu,\"entry_size\":%zu,\"frame_chain_size\":%zu,\"idle_bytes\":%zu,\"peak_bytes\":%zu,\"allocation_calls\":%zu}\n",instances,n,vectors,chains,instances*sizeof(ngtcp2_rtb),sizeof(ngtcp2_rtb_entry),sizeof(ngtcp2_frame_chain),idle,memory.peak,memory.calls);
  for (size_t i=0; i<instances; ++i) space_free(&spaces[i]);
  free(spaces);
  assert(memory.live == 0);
  return idle;
}

static void failures(void) {
  size_t rob_calls=0,rtb_calls[3]={0};
  for (size_t stop=0; ; ++stop) {
    NativeMemory memory={.fail_after=stop};
    ngtcp2_mem mem=(ngtcp2_mem){.user_data=&memory,.malloc=native_allocate,.free=native_release,.calloc=native_zero,.realloc=native_resize};
    ngtcp2_rob rob;
    int rv=ngtcp2_rob_init(&rob,8192,&mem);
    if (!rv) { rv=reorder_wave(&rob,33,0); ngtcp2_rob_free(&rob); }
    assert(rv == 0 || rv == NGTCP2_ERR_NOMEM);
    assert(memory.live == 0);
    if (!rv) { rob_calls=stop; break; }
  }
  for (size_t v=0; v<3; ++v) for (size_t stop=0; ; ++stop) {
    NativeMemory memory={.fail_after=stop};
    ngtcp2_mem mem=(ngtcp2_mem){.user_data=&memory,.malloc=native_allocate,.free=native_release,.calloc=native_zero,.realloc=native_resize};
    Space space;
    space_init(&space,&mem);
    int rv=packets(&space.rtb,&space.entries,&space.frames,&space.stat,33,0,v == 1 ? 16 : 1,v == 2 ? 16 : 1);
    space_free(&space);
    assert(rv == 0 || rv == NGTCP2_ERR_NOMEM);
    assert(memory.live == 0);
    if (!rv) { rtb_calls[v]=stop; break; }
  }
  printf("{\"kind\":\"allocation_failure\",\"reorder_positions\":%zu,\"rtb_inline_positions\":%zu,\"rtb_extra_vectors_positions\":%zu,\"rtb_chain_positions\":%zu,\"final_live_bytes\":0}\n",rob_calls,rtb_calls[0],rtb_calls[1],rtb_calls[2]);
}
int main(void) {
  const ngtcp2_info *info=ngtcp2_version(0);
  assert(info);
  printf("{\"kind\":\"metadata\",\"ngtcp2\":\"%s\",\"pointer_bytes\":%zu,\"chunk_bytes\":8192,\"scope\":\"native requested bytes; allocator bookkeeping and borrowed payload excluded\"}\n",info->version_str,sizeof(void *));
  const size_t counts[]={1,64};
  const size_t chunks[]={1,8,16,32,128,1280};
  const size_t packets_per_space[]={1,33,512};
  size_t rob_idle[2],rtb_idle[2];
  for (size_t i=0; i<2; ++i) {
    rob_idle[i]=reorder(counts[i],chunks[0]);
    for (size_t j=1; j<sizeof(chunks)/sizeof(chunks[0]); ++j) assert(reorder(counts[i],chunks[j]) == rob_idle[i]);
    rtb_idle[i]=retransmission(counts[i],packets_per_space[0],1,1);
    for (size_t j=1; j<3; ++j) assert(retransmission(counts[i],packets_per_space[j],1,1) == rtb_idle[i]);
    assert(retransmission(counts[i],512,16,1) == rtb_idle[i]);
    assert(retransmission(counts[i],512,1,16) == rtb_idle[i]);
  }
  assert(rob_idle[1] == counts[1]*rob_idle[0]);
  assert(rtb_idle[1] == counts[1]*rtb_idle[0]);
  failures();
  return 0;
}

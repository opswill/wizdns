// Native H2/HPACK paused buffers, table retention, and allocation-failure ledger.
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <nghttp2/nghttp2.h>
#include "../support/transport/native_memory.h"
#ifdef NDEBUG
#error This ledger requires assertions
#endif

typedef struct {
  nghttp2_session *session;
  int32_t stream;
  uint32_t close_error;
  size_t remaining,received,max_read,max_data_frame,closed,goaway;
} Endpoint;
typedef struct { Endpoint client,server; } Pair;
static nghttp2_session_callbacks *callbacks;
static uint8_t value[65000];

static nghttp2_nv nv(const char *name, const void *bytes, size_t len) {
  return (nghttp2_nv){(uint8_t *)name,(uint8_t *)bytes,strlen(name),len,NGHTTP2_NV_FLAG_NO_INDEX};
}
static nghttp2_ssize body(nghttp2_session *session, int32_t stream, uint8_t *buf, size_t len, uint32_t *flags, nghttp2_data_source *source, void *user) {
  (void)session; (void)source;
  Endpoint *e=user;
  assert(stream==e->stream && e->remaining);
  if (e->max_read<len) e->max_read=len;
  size_t n=e->remaining<len ? e->remaining : len;
  memset(buf,0xa5,n);
  e->remaining-=n;
  if (!e->remaining) *flags|=NGHTTP2_DATA_FLAG_EOF;
  return (nghttp2_ssize)n;
}
static int data(nghttp2_session *session, uint8_t flags, int32_t stream, const uint8_t *bytes, size_t len, void *user) {
  (void)session; (void)flags;
  Endpoint *e=user;
  assert(stream==e->stream);
  for (size_t i=0; i<len; ++i) assert(bytes[i]==0xa5);
  e->received+=len;
  return 0;
}
static int frame(nghttp2_session *session, const nghttp2_frame *f, void *user) {
  (void)session;
  Endpoint *e=user;
  if (f->hd.type==NGHTTP2_DATA && e->max_data_frame<f->hd.length) e->max_data_frame=f->hd.length;
  if (f->hd.type==NGHTTP2_GOAWAY) ++e->goaway;
  return 0;
}
static int closed(nghttp2_session *session, int32_t stream, uint32_t error, void *user) {
  (void)session;
  Endpoint *e=user;
  assert(stream==e->stream);
  e->close_error=error;
  ++e->closed;
  return 0;
}
static int send_one(Endpoint *from, Endpoint *to) {
  const uint8_t *bytes=NULL;
  nghttp2_ssize n=nghttp2_session_mem_send2(from->session,&bytes);
  if (n<=0) return (int)n;
  nghttp2_ssize read=nghttp2_session_mem_recv2(to->session,bytes,(size_t)n);
  if (read<0) return (int)read;
  assert(read==n);
  return 1;
}
static int pump(Pair *p) {
  for (size_t i=0; i<1024; ++i) {
    int a=send_one(&p->client,&p->server);
    if (a<0) return a;
    int b=send_one(&p->server,&p->client);
    if (b<0) return b;
    if (!a && !b) return 0;
  }
  assert(!"H2 exchange did not settle");
  return 0;
}
static int create(Pair *p, NativeMemory *memory, uint32_t peer_frame) {
  nghttp2_mem mem={memory,native_allocate,native_release,native_zero,native_resize};
  nghttp2_option *options=NULL;
  assert(nghttp2_option_new(&options)==0);
  nghttp2_option_set_max_deflate_dynamic_table_size(options,0);
  int rv=nghttp2_session_client_new3(&p->client.session,callbacks,&p->client,options,&mem);
  if (!rv) rv=nghttp2_session_server_new3(&p->server.session,callbacks,&p->server,options,&mem);
  nghttp2_option_del(options);
  if (rv) return rv;
  nghttp2_settings_entry client[]={{NGHTTP2_SETTINGS_HEADER_TABLE_SIZE,0},{NGHTTP2_SETTINGS_ENABLE_PUSH,0}};
  nghttp2_settings_entry server[]={{NGHTTP2_SETTINGS_MAX_CONCURRENT_STREAMS,512},{NGHTTP2_SETTINGS_INITIAL_WINDOW_SIZE,INT32_MAX},{NGHTTP2_SETTINGS_MAX_FRAME_SIZE,peer_frame}};
  rv=nghttp2_submit_settings(p->client.session,0,client,sizeof(client)/sizeof(client[0]));
  if (!rv) rv=nghttp2_submit_settings(p->server.session,0,server,sizeof(server)/sizeof(server[0]));
  if (!rv) rv=nghttp2_submit_window_update(p->server.session,0,0,INT32_MAX-65535);
  return rv ? rv : pump(p);
}
static void destroy(Pair *p) {
  nghttp2_session_del(p->client.session);
  nghttp2_session_del(p->server.session);
}
static int request(Pair *p, size_t padding, size_t payload) {
  char length[16];
  int length_len=snprintf(length,sizeof(length),"%zu",payload);
  assert(length_len>0 && (size_t)length_len<sizeof(length));
  nghttp2_nv headers[]={nv(":method",payload ? "POST" : "GET",payload ? 4 : 3),nv(":scheme","https",5),nv(":authority","dns.test",8),nv(":path","/dns-query",10),nv("content-length",length,(size_t)length_len),nv("x-padding",value,padding)};
  nghttp2_data_provider2 provider={.read_callback=body};
  p->client.remaining=payload;
  p->client.max_read=p->server.received=p->server.max_data_frame=0;
  int32_t id=nghttp2_submit_request2(p->client.session,NULL,headers,sizeof(headers)/sizeof(headers[0]),payload ? &provider : NULL,&p->client);
  if (id<0) return id;
  p->client.stream=p->server.stream=id;
  int rv=send_one(&p->client,&p->server);
  if (rv<0) return rv;
  assert(rv==1 && nghttp2_session_get_stream_user_data(p->client.session,id)==&p->client);
  return 0;
}
static int cancel(Pair *p) {
  size_t client_closed=p->client.closed,server_closed=p->server.closed;
  int rv=nghttp2_submit_rst_stream(p->client.session,0,p->client.stream,NGHTTP2_CANCEL);
  if (rv) return rv;
  rv=pump(p);
  if (rv) return rv;
  assert(p->client.closed==client_closed+1 && p->server.closed==server_closed+1);
  assert(p->client.close_error==NGHTTP2_CANCEL && p->server.close_error==NGHTTP2_CANCEL);
  return 0;
}
static void ledger(size_t count, uint32_t peer_frame) {
  NativeMemory memory={.fail_after=SIZE_MAX};
  Pair pairs[64]={0};
  assert(count<=64);
  for (size_t i=0; i<count; ++i) assert(create(&pairs[i],&memory,peer_frame)==0);
  size_t cold=memory.live;
  for (size_t i=0; i<count; ++i) {
    assert(request(&pairs[i],1,0)==0 && pump(&pairs[i])==0 && cancel(&pairs[i])==0);
  }
  size_t idle=memory.live;
  const size_t paddings[]={1,32700,65000,1};
  for (size_t wave=0; wave<3; ++wave) for (size_t shape=0; shape<4; ++shape) {
    size_t payload=shape==3 ? 65535 : 0;
    memory.peak=idle;
    for (size_t i=0; i<count; ++i) assert(request(&pairs[i],paddings[shape],payload)==0);
    size_t held=memory.live;
    size_t max_read=0,max_frame=0;
    for (size_t i=0; i<count; ++i) {
      assert(pump(&pairs[i])==0);
      assert(pairs[i].client.remaining==0 && pairs[i].server.received==payload);
      if (max_read<pairs[i].client.max_read) max_read=pairs[i].client.max_read;
      if (max_frame<pairs[i].server.max_data_frame) max_frame=pairs[i].server.max_data_frame;
      assert(nghttp2_session_get_hd_deflate_dynamic_table_size(pairs[i].client.session)==0);
      assert(nghttp2_session_get_hd_inflate_dynamic_table_size(pairs[i].server.session)==0);
      assert(cancel(&pairs[i])==0);
    }
    assert(memory.live==idle && max_read<=16384 && max_frame<=16384);
    printf("{\"kind\":\"session\",\"pairs\":%zu,\"peer_frame\":%u,\"wave\":%zu,\"header_value_bytes\":%zu,\"body_bytes\":%zu,\"cold_bytes\":%zu,\"idle_bytes\":%zu,\"paused_bytes\":%zu,\"peak_bytes\":%zu,\"max_data_read\":%zu,\"max_data_frame\":%zu}\n",count,peer_frame,wave,paddings[shape],payload,cold,idle,held,memory.peak,max_read,max_frame);
  }
  for (size_t i=0; i<count; ++i) destroy(&pairs[i]);
  assert(memory.live==0);
}
static int partial_goaway(Pair *p, int finish) {
  uint8_t bytes[16393];
  memset(bytes,'g',sizeof(bytes));
  memset(bytes,0,17);
  bytes[1]=0x40;
  bytes[3]=NGHTTP2_GOAWAY;
  nghttp2_ssize rv=nghttp2_session_mem_recv2(p->client.session,bytes,17);
  if (rv<0) return (int)rv;
  assert(rv==17 && !p->client.goaway);
  if (finish) {
    rv=nghttp2_session_mem_recv2(p->client.session,bytes+17,sizeof(bytes)-17);
    if (rv<0) return (int)rv;
    assert(rv==(nghttp2_ssize)(sizeof(bytes)-17) && p->client.goaway==1);
  }
  return 0;
}
static void goaway(size_t count, int finish) {
  NativeMemory memory={.fail_after=SIZE_MAX};
  Pair pairs[64]={0};
  for (size_t i=0; i<count; ++i) assert(create(&pairs[i],&memory,16384)==0);
  size_t idle=memory.live;
  for (size_t i=0; i<count; ++i) assert(partial_goaway(&pairs[i],finish)==0);
  assert(memory.live==idle+(finish ? 0 : count*16376));
  printf("{\"kind\":\"goaway\",\"pairs\":%zu,\"finish\":%d,\"idle_bytes\":%zu,\"held_bytes\":%zu,\"peak_bytes\":%zu}\n",count,finish,idle,memory.live,memory.peak);
  for (size_t i=0; i<count; ++i) destroy(&pairs[i]);
  assert(memory.live==0);
}
static void failures(void) {
  size_t failed=0;
  for (size_t limit=0; ; ++limit) {
    NativeMemory memory={.fail_after=limit};
    Pair p={0};
    int rv=create(&p,&memory,16777215);
    if (!rv) rv=request(&p,sizeof(value),65535);
    if (!rv) rv=pump(&p);
    if (!rv) rv=cancel(&p);
    if (!rv) rv=partial_goaway(&p,0);
    destroy(&p);
    assert(memory.live==0);
    if (!rv) break;
    assert(rv==NGHTTP2_ERR_NOMEM);
    ++failed;
  }
  printf("{\"kind\":\"allocation_failures\",\"failed_positions\":%zu,\"final_live_bytes\":0}\n",failed);
}
typedef struct { nghttp2_hd_deflater *encoder; nghttp2_hd_inflater *decoder; int failed_stage; } Codec;
static int codec_create(Codec *c, nghttp2_mem *mem, size_t limit) {
  int rv=nghttp2_hd_deflate_new2(&c->encoder,limit,mem);
  if (!rv) rv=nghttp2_hd_inflate_new2(&c->decoder,mem);
  if (!rv) rv=nghttp2_hd_inflate_change_table_size(c->decoder,limit);
  return rv;
}
static void codec_destroy(Codec *c) {
  if (c->encoder) nghttp2_hd_deflate_del(c->encoder);
  if (c->decoder) nghttp2_hd_inflate_del(c->decoder);
}
static int header(Codec *c, size_t index) {
  char text[9];
  assert(snprintf(text,sizeof(text),"~~~~%04zx",index)==8);
  nghttp2_nv input={(uint8_t *)"x-history",(uint8_t *)text,9,8,NGHTTP2_NV_FLAG_NONE};
  uint8_t encoded[256];
  assert(nghttp2_hd_deflate_bound(c->encoder,&input,1)<=sizeof(encoded));
  nghttp2_ssize length=nghttp2_hd_deflate_hd2(c->encoder,encoded,sizeof(encoded),&input,1);
  if (length<0) { c->failed_stage=1; return (int)length; }
  size_t pos=0,emitted=0;
  while (1) {
    nghttp2_nv output;
    int flags=0;
    nghttp2_ssize n=nghttp2_hd_inflate_hd3(c->decoder,&output,&flags,encoded+pos,(size_t)length-pos,1);
    if (n<0) { c->failed_stage=2; return (int)n; }
    pos+=(size_t)n;
    if (flags & NGHTTP2_HD_INFLATE_EMIT) {
      assert(output.namelen==9 && !memcmp(output.name,"x-history",9));
      assert(output.valuelen==8 && !memcmp(output.value,text,8));
      ++emitted;
    }
    if (flags & NGHTTP2_HD_INFLATE_FINAL) break;
    assert(n || (flags & NGHTTP2_HD_INFLATE_EMIT));
  }
  assert(pos==(size_t)length && emitted==1);
  return nghttp2_hd_inflate_end_headers(c->decoder);
}
static void hpack(size_t count, size_t limit) {
  NativeMemory memory={.fail_after=SIZE_MAX};
  nghttp2_mem mem={&memory,native_allocate,native_release,native_zero,native_resize};
  Codec codecs[64]={0};
  for (size_t i=0; i<count; ++i) assert(codec_create(&codecs[i],&mem,limit)==0);
  size_t cold=memory.live;
  for (size_t i=0; i<count; ++i) for (size_t j=0; j<512; ++j) assert(header(&codecs[i],j)==0);
  size_t idle=memory.live;
  for (size_t wave=0; wave<3; ++wave) {
    memory.peak=idle;
    for (size_t i=0; i<count; ++i) for (size_t j=0; j<512; ++j) {
      assert(header(&codecs[i],(wave+1)*512+j)==0);
      assert(nghttp2_hd_deflate_get_dynamic_table_size(codecs[i].encoder)<=limit);
      assert(nghttp2_hd_inflate_get_dynamic_table_size(codecs[i].decoder)<=limit);
    }
    assert(memory.live==idle);
    printf("{\"kind\":\"hpack\",\"pairs\":%zu,\"table_limit\":%zu,\"wave\":%zu,\"fields_per_pair\":512,\"cold_bytes\":%zu,\"idle_bytes\":%zu,\"peak_bytes\":%zu,\"encoder_table_bytes\":%zu,\"decoder_table_bytes\":%zu}\n",count,limit,wave,cold,idle,memory.peak,nghttp2_hd_deflate_get_dynamic_table_size(codecs[0].encoder),nghttp2_hd_inflate_get_dynamic_table_size(codecs[0].decoder));
  }
  for (size_t i=0; i<count; ++i) codec_destroy(&codecs[i]);
  assert(memory.live==0);
}
static void hpack_failures(void) {
  size_t failed=0,collapsed=0,stages[3]={0};
  for (size_t limit=0; ; ++limit) {
    NativeMemory memory={.fail_after=limit};
    nghttp2_mem mem={&memory,native_allocate,native_release,native_zero,native_resize};
    Codec c={0};
    int rv=codec_create(&c,&mem,4096);
    for (size_t j=0; !rv && j<128; ++j) rv=header(&c,j);
    codec_destroy(&c);
    assert(memory.live==0);
    if (!rv) break;
    assert(memory.calls>limit);
    if (rv==NGHTTP2_ERR_HEADER_COMP) { assert(c.failed_stage==1); ++collapsed; }
    else assert(rv==NGHTTP2_ERR_NOMEM);
    ++stages[c.failed_stage];
    ++failed;
  }
  printf("{\"kind\":\"hpack_allocation_failures\",\"failed_positions\":%zu,\"init_failures\":%zu,\"encode_failures\":%zu,\"decode_failures\":%zu,\"collapsed_encoder_oom\":%zu,\"final_live_bytes\":0}\n",failed,stages[0],stages[1],stages[2],collapsed);
}
static void literals(void) {
  uint8_t payload[65536];
  size_t huffman_allocation=0;
  for (int is_value=0; is_value<2; ++is_value) for (int huffman=0; huffman<2; ++huffman) for (int oversized=0; oversized<2; ++oversized) {
    NativeMemory memory={.fail_after=SIZE_MAX};
    nghttp2_mem mem={&memory,native_allocate,native_release,native_zero,native_resize};
    nghttp2_hd_inflater *decoder=NULL;
    assert(nghttp2_hd_inflate_new2(&decoder,&mem)==0);
    size_t cold=memory.live;
    nghttp2_nv output;
    int flags=0;
    const uint8_t initial[]={0,1,'x'};
    size_t initial_len=is_value ? sizeof(initial) : 1;
    assert(nghttp2_hd_inflate_hd3(decoder,&output,&flags,initial,initial_len,0)==(nghttp2_ssize)initial_len);
    size_t before=memory.live,calls=memory.calls;
    uint8_t length[]={huffman ? 0xff : 0x7f,oversized ? 0x82 : 0x81,0xff,3};
    if (oversized) memory.fail_after=calls;
    nghttp2_ssize rv=nghttp2_hd_inflate_hd3(decoder,&output,&flags,length,sizeof(length),0);
    size_t waiting=memory.live,allocated=waiting-before,decoded=0;
    if (oversized) {
      assert(rv==NGHTTP2_ERR_HEADER_COMP && memory.calls==calls && memory.live==before);
    } else {
      assert(rv==sizeof(length) && !(flags & NGHTTP2_HD_INFLATE_EMIT) && memory.calls==calls+1);
      if (!is_value && huffman) huffman_allocation=allocated;
      memset(payload,huffman ? 0 : 'z',sizeof(payload));
      if (huffman) payload[sizeof(payload)-1]=7;
      rv=nghttp2_hd_inflate_hd3(decoder,&output,&flags,payload,sizeof(payload),is_value);
      assert(rv==sizeof(payload));
      if (!is_value) {
        const uint8_t empty=0;
        rv=nghttp2_hd_inflate_hd3(decoder,&output,&flags,&empty,1,1);
        assert(rv==1);
      }
      assert(flags & NGHTTP2_HD_INFLATE_EMIT);
      decoded=is_value ? output.valuelen : output.namelen;
      const uint8_t *bytes=is_value ? output.value : output.name;
      assert(decoded==(huffman ? 104857U : 65536U));
      for (size_t i=0; i<decoded; ++i) assert(bytes[i]==(huffman ? '0' : 'z'));
      assert(nghttp2_hd_inflate_hd3(decoder,&output,&flags,length+sizeof(length),0,1)==0);
      assert(flags & NGHTTP2_HD_INFLATE_FINAL);
      assert(nghttp2_hd_inflate_end_headers(decoder)==0 && memory.live==cold);
    }
    nghttp2_hd_inflate_del(decoder);
    assert(memory.live==0);
    printf("{\"kind\":\"hpack_literal\",\"value\":%d,\"huffman\":%d,\"oversized\":%d,\"cold_bytes\":%zu,\"waiting_bytes\":%zu,\"literal_allocation_bytes\":%zu,\"decoded_bytes\":%zu,\"final_live_bytes\":0}\n",is_value,huffman,oversized,cold,waiting,allocated,decoded);
  }
  NativeMemory memory={.fail_after=SIZE_MAX};
  nghttp2_mem mem={&memory,native_allocate,native_release,native_zero,native_resize};
  nghttp2_hd_inflater *decoder=NULL;
  assert(nghttp2_hd_inflate_new2(&decoder,&mem)==0);
  size_t cold=memory.live;
  nghttp2_nv output;
  int flags=0;
  const uint8_t prefix[]={0,0xff,0x81,0xff,3};
  assert(nghttp2_hd_inflate_hd3(decoder,&output,&flags,prefix,sizeof(prefix),0)==sizeof(prefix));
  memset(payload,0,sizeof(payload));
  payload[sizeof(payload)-1]=7;
  assert(nghttp2_hd_inflate_hd3(decoder,&output,&flags,payload,sizeof(payload),0)==sizeof(payload));
  assert(nghttp2_hd_inflate_hd3(decoder,&output,&flags,prefix+1,sizeof(prefix)-1,0)==sizeof(prefix)-1);
  assert(!(flags & NGHTTP2_HD_INFLATE_EMIT));
  size_t held=memory.live;
  assert(held==cold+2*huffman_allocation);
  nghttp2_hd_inflate_del(decoder);
  assert(memory.live==0);
  printf("{\"kind\":\"hpack_joint_literals\",\"cold_bytes\":%zu,\"held_bytes\":%zu,\"final_live_bytes\":0}\n",cold,held);
}
int main(void) {
  assert(setvbuf(stdout,NULL,_IOLBF,0)==0);
  for (size_t i=0; i<sizeof(value); ++i) value[i]=(uint8_t)('!'+i*73%94);
  assert(nghttp2_session_callbacks_new(&callbacks)==0);
  nghttp2_session_callbacks_set_on_data_chunk_recv_callback(callbacks,data);
  nghttp2_session_callbacks_set_on_frame_recv_callback(callbacks,frame);
  nghttp2_session_callbacks_set_on_stream_close_callback(callbacks,closed);
  printf("{\"kind\":\"metadata\",\"nghttp2\":\"%s\",\"scope\":\"native allocator bytes; session pair=client/server, HPACK pair=encoder/decoder; excludes options callbacks input payload TLS and RSS\"}\n",nghttp2_version(0)->version_str);
  ledger(1,16384);
  ledger(64,16384);
  ledger(1,16777215);
  ledger(64,16777215);
  goaway(1,0); goaway(64,0); goaway(1,1); goaway(64,1);
  failures();
  hpack(1,0); hpack(64,0); hpack(1,4096); hpack(64,4096);
  hpack_failures();
  literals();
  nghttp2_session_callbacks_del(callbacks);
  return 0;
}

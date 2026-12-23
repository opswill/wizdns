// Native QPACK feedback, partial HTTP3 fields and control-pressure retention and failure ledger.
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <nghttp3/nghttp3.h>
#include "../support/transport/native_memory.h"

_Static_assert(SIZE_MAX>=((UINT64_C(1)<<62)-1), "This ledger requires 64-bit size_t");
typedef struct { nghttp3_buf prefix,fields,instructions; } Buffers;
typedef struct { size_t cold,idle,pending; } Totals;
static nghttp3_nv field(uint8_t flags, int64_t id) {
  static const char *values[]={"405","413","502"};
  return (nghttp3_nv){.name=(uint8_t *)":status",.namelen=7,.value=(uint8_t *)values[(uint64_t)id/4%3],.valuelen=3,.flags=flags};
}
static void buffers_free(Buffers *b, const nghttp3_mem *mem) {
  nghttp3_buf_free(&b->prefix,mem);
  nghttp3_buf_free(&b->fields,mem);
  nghttp3_buf_free(&b->instructions,mem);
}
static int encode(nghttp3_qpack_encoder *encoder, Buffers *b, int64_t id, int literal) {
  nghttp3_buf_reset(&b->prefix);
  nghttp3_buf_reset(&b->fields);
  nghttp3_buf_reset(&b->instructions);
  nghttp3_nv nv=field(literal ? NGHTTP3_NV_FLAG_NEVER_INDEX : NGHTTP3_NV_FLAG_NONE,id);
  return nghttp3_qpack_encoder_encode(encoder,&b->prefix,&b->fields,&b->instructions,id,&nv,1);
}
static int references(const Buffers *b) { return nghttp3_buf_len(&b->prefix)>0 && b->prefix.begin[0]!=0; }
static void inserted(nghttp3_qpack_encoder *encoder) {
  const uint8_t increment=1;
  assert(nghttp3_qpack_encoder_read_decoder(encoder,&increment,1)==1);
}
static void feedback(nghttp3_qpack_encoder *encoder, uint64_t id, int cancel) {
  uint8_t bytes[10];
  uint8_t prefix=cancel ? 63 : 127;
  size_t len=1;
  bytes[0]=(cancel ? 0x40 : 0x80) | (uint8_t)(id<prefix ? id : prefix);
  if (id>=prefix) {
    id-=prefix;
    while (id>=128) { bytes[len++]=(uint8_t)(id & 127) | 0x80; id>>=7; }
    bytes[len++]=(uint8_t)id;
  }
  assert(nghttp3_qpack_encoder_read_decoder(encoder,bytes,len)==(nghttp3_ssize)len);
}
static void create(nghttp3_qpack_encoder **encoder, const nghttp3_mem *mem, size_t hard, size_t peer) {
  assert(nghttp3_qpack_encoder_new2(encoder,hard,1,mem)==0);
  nghttp3_qpack_encoder_set_max_dtable_capacity(*encoder,peer);
  nghttp3_qpack_encoder_set_max_blocked_streams(*encoder,100);
}
static Totals ledger(size_t instances, size_t peer) {
  NativeMemory memory={.fail_after=SIZE_MAX};
  const nghttp3_mem mem={&memory,native_allocate,native_release,native_zero,native_resize};
  nghttp3_qpack_encoder *encoders[64];
  nghttp3_settings settings;
  nghttp3_settings_default(&settings);
  assert(instances<=64);
  for (size_t i=0; i<instances; ++i) create(&encoders[i],&mem,settings.qpack_encoder_max_dtable_capacity,peer);
  size_t cold=memory.live;
  Buffers b={0};
  for (size_t i=0; i<instances; ++i) {
    for (size_t j=0; j<3; ++j) {
      assert(encode(encoders[i],&b,(int64_t)(4*j),0)==0);
      if (references(&b)) {
        inserted(encoders[i]);
        feedback(encoders[i],4*j,0);
      }
    }
  }
  buffers_free(&b,&mem);
  b=(Buffers){0};
  size_t idle=memory.live;
  memory.peak=idle;
  size_t pending=0;
  for (size_t wave=0; wave<3; ++wave) {
    int64_t base=(int64_t)((wave+1)*65536);
    size_t refs=0,field_bytes=0,instruction_bytes=0;
    for (size_t j=0; j<instances; ++j) {
      size_t per_encoder=0,plateau=0;
      for (size_t i=0; i<4096; ++i) {
        assert(encode(encoders[j],&b,base+(int64_t)(4*i),0)==0);
        if (references(&b)) ++per_encoder;
        field_bytes+=nghttp3_buf_len(&b.prefix)+nghttp3_buf_len(&b.fields);
        instruction_bytes+=nghttp3_buf_len(&b.instructions);
        if (i==2047) plateau=memory.live;
      }
      assert(per_encoder==(peer ? 2000U : 0U));
      assert(memory.live==plateau);
      refs+=per_encoder;
    }
    size_t retained=memory.live;
    size_t output_bytes=(size_t)(b.prefix.end-b.prefix.begin)+(size_t)(b.fields.end-b.fields.begin);
    if (b.instructions.begin) output_bytes+=(size_t)(b.instructions.end-b.instructions.begin);
    if (!wave) pending=retained-output_bytes;
    else if (wave==1) assert(pending==retained-output_bytes);
    for (size_t j=0; j<instances; ++j) for (size_t i=0; i<(peer ? 2000U : 0U); ++i) {
      feedback(encoders[j],(uint64_t)(base+(int64_t)(4*i)),wave==1 || (wave==2 && i%2));
      // Interleave outgoing literals, preserving the native uninterrupted-decoder byte guard.
      assert(encode(encoders[j],&b,base+32768+(int64_t)(4*i),1)==0);
      assert(!references(&b));
    }
    buffers_free(&b,&mem);
    b=(Buffers){0};
    if (!wave) assert(memory.live==idle);
    else assert(memory.live>=idle);
    printf("{\"kind\":\"qpack\",\"instances\":%zu,\"peer_capacity\":%zu,\"hard_capacity\":%zu,\"feedback\":\"%s\",\"fields_per_instance\":4096,\"output_buffer_bytes\":%zu,\"pending_references\":%zu,\"cold_bytes\":%zu,\"idle_bytes\":%zu,\"retained_bytes\":%zu,\"peak_bytes\":%zu,\"field_block_bytes\":%zu,\"encoder_instruction_bytes\":%zu}\n",instances,peer,settings.qpack_encoder_max_dtable_capacity,wave==0 ? "ack" : wave==1 ? "cancel" : "mixed",output_bytes,refs,cold,idle,retained,memory.peak,field_bytes,instruction_bytes);
  }
  for (size_t i=0; i<instances; ++i) nghttp3_qpack_encoder_del(encoders[i]);
  assert(memory.live==0);
  return (Totals){cold,idle,pending};
}
static void allocation_failures(void) {
  size_t failures=0;
  for (size_t fail_after=0; ; ++fail_after) {
    NativeMemory memory={.fail_after=fail_after};
    const nghttp3_mem mem={&memory,native_allocate,native_release,native_zero,native_resize};
    nghttp3_qpack_encoder *encoder=NULL;
    Buffers b={0};
    int rv=nghttp3_qpack_encoder_new2(&encoder,4096,1,&mem);
    if (!rv) {
      nghttp3_qpack_encoder_set_max_dtable_capacity(encoder,4096);
      nghttp3_qpack_encoder_set_max_blocked_streams(encoder,100);
      for (size_t i=0; i<64; ++i) {
        rv=encode(encoder,&b,(int64_t)(4*i),0);
        if (rv) break;
        if (!i) { assert(references(&b)); inserted(encoder); }
      }
    }
    buffers_free(&b,&mem);
    nghttp3_qpack_encoder_del(encoder);
    assert(memory.live==0);
    if (!rv) break;
    assert(rv==NGHTTP3_ERR_NOMEM);
    ++failures;
  }
  printf("{\"kind\":\"allocation_failures\",\"failed_positions\":%zu,\"final_live_bytes\":0}\n",failures);
}
static int received_field(nghttp3_conn *conn, int64_t id, int32_t token, nghttp3_rcbuf *name, nghttp3_rcbuf *value, uint8_t flags, void *user, void *stream) {
  (void)conn; (void)id; (void)token; (void)name; (void)value; (void)flags; (void)stream;
  ++*(size_t *)user;
  return 0;
}
static int receiver_new(nghttp3_conn **conn, const nghttp3_mem *mem, size_t *emitted) {
  const nghttp3_callbacks callbacks={.recv_header=received_field};
  nghttp3_settings settings;
  nghttp3_settings_default(&settings);
  settings.qpack_max_dtable_capacity=0;
  settings.qpack_blocked_streams=0;
  return nghttp3_conn_server_new(conn,&callbacks,&settings,mem,emitted);
}
static int receive_partial(nghttp3_conn *conn, int64_t id) {
  uint8_t packet[270]={1,0x80,2,0,0,0,0,0x27,0xf9,1};
  memset(packet+10,'a',256);
  memcpy(packet+266,(const uint8_t[]){0x7f,0x81,0xff,3},4);
  nghttp3_ssize n=nghttp3_conn_read_stream2(conn,id,packet,sizeof(packet),0,0);
  if (n<0) return (int)n;
  assert(n==sizeof(packet));
  return 0;
}
static Totals receive_ledger(size_t instances, size_t streams) {
  NativeMemory memory={.fail_after=SIZE_MAX};
  const nghttp3_mem mem={&memory,native_allocate,native_release,native_zero,native_resize};
  nghttp3_conn *connections[64];
  size_t emitted=0;
  assert(instances<=64 && streams%instances==0);
  for (size_t i=0; i<instances; ++i) assert(receiver_new(&connections[i],&mem,&emitted)==0);
  Totals totals={.cold=memory.live};
  for (size_t wave=0; wave<3; ++wave) {
    for (size_t i=0; i<instances; ++i) nghttp3_conn_set_max_client_streams_bidi(connections[i],(wave+1)*streams/instances);
    for (size_t i=0; i<streams; ++i) {
      int64_t id=(int64_t)(4*(wave*streams/instances+i/instances));
      assert(receive_partial(connections[i%instances],id)==0);
    }
    assert(emitted==0);
    size_t pending=memory.live;
    size_t calls=memory.calls;
    for (size_t i=0; i<streams; ++i) {
      int64_t id=(int64_t)(4*(wave*streams/instances+i/instances));
      assert(nghttp3_conn_close_stream2(connections[i%instances],NGHTTP3_STREAM_CLOSE_FLAG_RX_APP_ERROR_CODE_SET | NGHTTP3_STREAM_CLOSE_FLAG_TX_APP_ERROR_CODE_SET,id,NGHTTP3_H3_REQUEST_CANCELLED,NGHTTP3_H3_REQUEST_CANCELLED)==0);
    }
    assert(memory.calls==calls);
    if (!wave) { totals.idle=memory.live; totals.pending=pending; }
    else { assert(totals.idle==memory.live && totals.pending==pending); }
    printf("{\"kind\":\"partial_headers\",\"connections\":%zu,\"streams\":%zu,\"wave\":%zu,\"cold_bytes\":%zu,\"pending_bytes\":%zu,\"idle_bytes\":%zu,\"emitted_fields\":%zu}\n",instances,streams,wave,totals.cold,pending,memory.live,emitted);
  }
  for (size_t i=0; i<instances; ++i) nghttp3_conn_del(connections[i]);
  assert(memory.live==0);
  printf("{\"kind\":\"partial_headers_closed\",\"connections\":%zu,\"streams\":%zu,\"final_live_bytes\":0}\n",instances,streams);
  return totals;
}
static void receive_failures(void) {
  size_t failures=0;
  for (size_t fail_after=0; ; ++fail_after) {
    NativeMemory memory={.fail_after=fail_after};
    const nghttp3_mem mem={&memory,native_allocate,native_release,native_zero,native_resize};
    size_t emitted=0;
    nghttp3_conn *conn=NULL;
    int rv=receiver_new(&conn,&mem,&emitted);
    if (!rv) nghttp3_conn_set_max_client_streams_bidi(conn,2);
    if (!rv) rv=receive_partial(conn,0);
    if (!rv) rv=receive_partial(conn,4);
    if (conn) nghttp3_conn_del(conn);
    assert(memory.live==0 && emitted==0);
    if (!rv) break;
    assert(rv==NGHTTP3_ERR_NOMEM);
    ++failures;
  }
  printf("{\"kind\":\"partial_headers_allocation_failures\",\"failed_positions\":%zu,\"final_live_bytes\":0}\n",failures);
}
static void consume(nghttp3_conn *conn, int64_t id, const uint8_t *bytes, size_t len, size_t fragment, uint64_t ts) {
  while (len) {
    size_t n=len<fragment ? len : fragment;
    assert(nghttp3_conn_read_stream2(conn,id,bytes,n,0,ts)==(nghttp3_ssize)n);
    bytes+=n;
    len-=n;
  }
}
static void control_ledger(size_t instances, size_t streams, size_t fragment, int attack) {
  NativeMemory memory={.fail_after=SIZE_MAX};
  const nghttp3_mem mem={&memory,native_allocate,native_release,native_zero,native_resize};
  nghttp3_conn *connections[64];
  size_t emitted=0;
  assert(instances<=64 && streams%instances==0);
  for (size_t i=0; i<instances; ++i) assert(receiver_new(&connections[i],&mem,&emitted)==0);
  size_t cold=memory.live;
  for (size_t i=0; i<instances; ++i) {
    nghttp3_conn *conn=connections[i];
    nghttp3_conn_set_max_client_streams_bidi(conn,streams/instances);
    // One SETTINGS frame: 4096 distinct unknown four-byte IDs and eight-byte values.
    consume(conn,2,(const uint8_t[]){0,4,0x80,0,0xc0,0},6,fragment,0);
    size_t settings_live=memory.live,settings_calls=memory.calls;
    for (uint32_t j=0; j<4096; ++j) {
      uint32_t id=65536+j;
      uint8_t setting[12]={0x80 | (uint8_t)(id>>24),(uint8_t)(id>>16),(uint8_t)(id>>8),(uint8_t)id};
      memset(setting+4,0xff,8);
      consume(conn,2,setting,sizeof(setting),fragment,0);
    }
    assert(memory.live==settings_live && memory.calls==settings_calls);
    if (attack) consume(conn,6,(const uint8_t[]){attack==1 ? 2 : 3},1,fragment,0);
    // nghttp3 >= 1.20 initializes cancel_idtr on the first decoder stream cancellation.
    if (attack==2) consume(conn,6,(const uint8_t[]){0x40},1,fragment,0);
    for (size_t j=0; j<streams/instances; ++j) assert(receive_partial(conn,(int64_t)(4*j))==0);
  }
  size_t pending=memory.live,calls=memory.calls;
  memory.fail_after=calls;
  uint64_t ts=0;
  uint8_t ignored[4096];
  memset(ignored,0xa5,sizeof(ignored));
  for (size_t wave=0; wave<3; ++wave) {
    for (size_t j=0; j<16; ++j) {
      ts+=NGHTTP3_SECONDS;
      for (size_t i=0; i<instances; ++i) {
        consume(connections[i],2,(const uint8_t[]){0x21,0x50,0},3,fragment,ts);
        consume(connections[i],2,ignored,sizeof(ignored),fragment,ts);
      }
    }
    assert(memory.live==pending && memory.calls==calls && emitted==0);
    printf("{\"kind\":\"control_partial_headers\",\"connections\":%zu,\"streams\":%zu,\"fragment_bytes\":%zu,\"attack\":%d,\"wave\":%zu,\"unknown_settings_per_connection\":4096,\"ignored_payload_per_connection\":%zu,\"cold_bytes\":%zu,\"pending_bytes\":%zu,\"peak_bytes\":%zu,\"allocation_calls_after_prepare\":0,\"emitted_fields\":0}\n",instances,streams,fragment,attack,wave,(wave+1)*16*sizeof(ignored),cold,pending,memory.peak);
  }
  ts+=NGHTTP3_SECONDS;
  size_t accepted=0;
  int expected;
  uint64_t app_error;
  if (attack) {
    // Locked nghttp3 guards uninterrupted encoder input at 128 KiB and bounds repeated decoder cancellations.
    size_t limit=attack==1 ? 128*1024 : 4*1024;
    uint8_t instruction=attack==1 ? 0x20 : 0x40;
    uint8_t trigger=attack==1 ? 0x20 : 0x00;
    memset(ignored,instruction,sizeof(ignored));
    expected=attack==1 ? NGHTTP3_ERR_QPACK_ENCODER_STREAM_ERROR : NGHTTP3_ERR_QPACK_DECODER_STREAM_ERROR;
    app_error=attack==1 ? NGHTTP3_QPACK_ENCODER_STREAM_ERROR : NGHTTP3_QPACK_DECODER_STREAM_ERROR;
    for (size_t i=0; i<instances; ++i) {
      for (size_t j=0; j<limit; j+=sizeof(ignored)) consume(connections[i],6,ignored,sizeof(ignored),fragment,ts);
      assert(nghttp3_conn_read_stream2(connections[i],6,&trigger,1,0,ts)==expected);
    }
    accepted=limit;
  } else {
    nghttp3_settings defaults;
    nghttp3_settings_default(&defaults);
    expected=NGHTTP3_ERR_H3_EXCESSIVE_LOAD;
    app_error=NGHTTP3_H3_EXCESSIVE_LOAD;
    for (size_t i=0; i<instances; ++i) {
      for (uint64_t j=0; j<defaults.glitch_ratelim_burst; ++j) consume(connections[i],2,(const uint8_t[]){0x21,0},2,fragment,ts);
      assert(nghttp3_conn_read_stream2(connections[i],2,(const uint8_t[]){0x21,0},2,0,ts)==expected);
    }
    accepted=(size_t)defaults.glitch_ratelim_burst;
  }
  assert(nghttp3_err_infer_quic_app_error_code(expected)==app_error);
  assert(memory.live==pending && memory.calls==calls && emitted==0);
  printf("{\"kind\":\"control_pressure_error\",\"connections\":%zu,\"streams\":%zu,\"fragment_bytes\":%zu,\"attack\":%d,\"accepted_per_connection\":%zu,\"native_error\":%d,\"application_error\":%llu,\"pending_bytes\":%zu,\"allocation_calls_after_prepare\":0}\n",instances,streams,fragment,attack,accepted,expected,(unsigned long long)app_error,memory.live);
  for (size_t i=0; i<instances; ++i) nghttp3_conn_del(connections[i]);
  assert(memory.live==0 && memory.calls==calls);
  printf("{\"kind\":\"control_pressure_closed\",\"connections\":%zu,\"streams\":%zu,\"fragment_bytes\":%zu,\"attack\":%d,\"final_live_bytes\":0}\n",instances,streams,fragment,attack);
}
int main(void) {
  assert(setvbuf(stdout,NULL,_IOLBF,0)==0);
  printf("{\"kind\":\"metadata\",\"nghttp3\":\"%s\",\"pointer_bytes\":%zu,\"scope\":\"native QPACK encoder, partial HTTP3 HEADERS and control pressure requested bytes; no QUIC TLS or RSS\"}\n",nghttp3_version(0)->version_str,sizeof(void *));
  const size_t peers[]={0,4096,((UINT64_C(1)<<62)-1)};
  for (size_t i=0; i<sizeof(peers)/sizeof(peers[0]); ++i) {
    Totals one=ledger(1,peers[i]);
    Totals many=ledger(64,peers[i]);
    assert(many.cold==64*one.cold && many.idle==64*one.idle && many.pending==64*one.pending);
  }
  allocation_failures();
  Totals single=receive_ledger(1,1);
  Totals independent=receive_ledger(64,64);
  assert(independent.cold==64*single.cold && independent.idle==64*single.idle && independent.pending==64*single.pending);
  (void)receive_ledger(1,128);
  (void)receive_ledger(64,128);
  receive_failures();
  const size_t connections[]={1,64},fragments[]={1,64};
  for (size_t i=0; i<2; ++i) for (size_t j=0; j<2; ++j) for (int attack=0; attack<3; ++attack) control_ledger(connections[i],128,fragments[j],attack);
  return 0;
}

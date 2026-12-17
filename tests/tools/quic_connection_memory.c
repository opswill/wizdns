// Encrypted QUIC/TLS flights, shared-context stream waves and simultaneous native/backing allocation counters.
#include <arpa/inet.h>
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "ngtcp2_conn.h"
#include "ngtcp2_frame_chain.h"
// The private and public crypto headers use the same upstream include guard.
#undef NGTCP2_CRYPTO_H
#include <ngtcp2/ngtcp2_crypto.h>
#include <ngtcp2/ngtcp2_crypto_boringssl.h>
#include <openssl/bn.h>
#include <openssl/pool.h>
#include <openssl/rand.h>
#include <openssl/rsa.h>
#include <openssl/ssl.h>
#include <openssl/ec.h>
#include <openssl/ecdsa.h>
#include <openssl/evp.h>
#include <openssl/err.h>
#include "../support/transport/native_memory.h"
#ifndef __ELF__
#error This ledger requires the BoringSSL ELF allocation override
#endif
#ifndef NOMEMPOOL
#error Compile against the managed library with NOMEMPOOL
#endif
#ifdef NDEBUG
#error This ledger requires assertions
#endif
_Static_assert(ATOMIC_LONG_LOCK_FREE == 2, "TLS allocation counters must not acquire locks");
static NativeMemory tls_memory={.fail_after=SIZE_MAX};
static NativeMemory tls_buffer_memory={.fail_after=SIZE_MAX};
void *wizdns_tls_buffer_malloc(size_t size) { return native_allocate(size,&tls_buffer_memory); }
void wizdns_tls_buffer_free(void *ptr) { native_release(ptr,&tls_buffer_memory); }
void *OPENSSL_memory_alloc(size_t size) { return native_allocate(size,&tls_memory); }
size_t OPENSSL_memory_get_size(void *ptr) { return ((NativeHeader *)ptr-1)->size; }
void OPENSSL_memory_free(void *ptr) {
  NativeHeader *h=(NativeHeader *)ptr-1;
  size_t size=h->size;
  native_remove_live(&tls_memory,size);
  volatile uint8_t *bytes=(void *)h;
  for (size_t i=0; i<sizeof(*h)+size; ++i) bytes[i]=0;
  free(h);
}

typedef struct {
  int64_t id;
  size_t received,acked,closed,tx_offset,tx_size;
  int fin;
  uint8_t *data;
  NativeMemory *backing;
} Stream;
typedef struct { SSL_CTX *client,*server; } Contexts;
typedef struct {
  ngtcp2_conn *conn;
  SSL_CTX *ctx;
  SSL *ssl;
  ngtcp2_crypto_conn_ref ref;
  ngtcp2_path path;
  struct sockaddr_in address;
  ngtcp2_cid scid,dcid;
  NativeMemory memory;
  ngtcp2_mem mem;
  const ngtcp2_mem *external_memory;
  int server;
  Stream single,*streams;
  size_t stream_count;
  size_t pto_max,pto_events,last_pto;
} Endpoint;
typedef struct { Endpoint client,server; uint64_t now; int drop_initial,drop_data; size_t dropped_initial,dropped_data,handshake_tx_peak; } Pair;
static uint8_t payload[65537];

static Stream *stream_state(Endpoint *e, int64_t id) {
  assert(e->stream_count && id>=e->streams[0].id);
  uint64_t index=(uint64_t)(id-e->streams[0].id)/4;
  assert(index<e->stream_count && e->streams[index].id==id);
  return &e->streams[index];
}
static void ok(int rv, const char *stage) {
  if (rv) { fprintf(stderr,"%s: %s (%d)\n",stage,ngtcp2_strerror(rv),rv); abort(); }
}
static ngtcp2_conn *crypto_conn(ngtcp2_crypto_conn_ref *ref) { return ((Endpoint *)ref->user_data)->conn; }
static void random_bytes(uint8_t *dest, size_t len, const ngtcp2_rand_ctx *ctx) {
  (void)ctx;
  assert(RAND_bytes(dest,len) == 1);
}
static int new_cid(ngtcp2_conn *conn, ngtcp2_cid *cid, ngtcp2_stateless_reset_token *token, size_t len, void *user) {
  (void)conn; (void)user;
  uint8_t bytes[NGTCP2_MAX_CIDLEN];
  assert(len<=sizeof(bytes));
  assert(RAND_bytes(bytes,len) == 1);
  ngtcp2_cid_init(cid,bytes,len);
  assert(RAND_bytes(token->data,sizeof(token->data)) == 1);
  return 0;
}
static int received(ngtcp2_conn *conn, uint32_t flags, int64_t id, uint64_t offset, const uint8_t *bytes, size_t len, void *user, void *stream) {
  (void)conn; (void)stream;
  Endpoint *e=user;
  Stream *s=stream_state(e,id);
  assert(offset==s->received);
  for (size_t i=0; i<len; ++i) assert(bytes[i]==0xa5);
  s->received+=len;
  ngtcp2_conn_extend_max_offset(conn,len);
  if (flags & NGTCP2_STREAM_DATA_FLAG_FIN) s->fin=1;
  return 0;
}
static int acknowledged(ngtcp2_conn *conn, int64_t id, uint64_t offset, uint64_t len, void *user, void *stream) {
  (void)conn; (void)offset; (void)stream;
  Stream *s=stream_state(user,id);
  s->acked+=len;
  assert(s->acked<=s->tx_size);
  if (s->acked==s->tx_size && s->backing) {
    native_release(s->data,s->backing);
    s->data=NULL;
    s->backing=NULL;
  }
  return 0;
}
static int closed(ngtcp2_conn *conn, uint32_t flags, int64_t id, uint64_t error, void *user, void *stream) {
  (void)flags; (void)stream;
  Endpoint *e=user;
  Stream *s=stream_state(e,id);
  assert(!error && !s->closed);
  assert(!s->backing);
  s->closed=1;
  if (e->server) ngtcp2_conn_extend_max_streams_bidi(conn,1);
  return 0;
}
static int alpn(SSL *ssl, const uint8_t **out, uint8_t *outlen, const uint8_t *in, unsigned inlen, void *arg) {
  (void)ssl; (void)arg;
  static const uint8_t protocol[]={3,'d','o','q'};
  return SSL_select_next_proto((uint8_t **)out,outlen,protocol,sizeof(protocol),in,inlen)==OPENSSL_NPN_NEGOTIATED ? SSL_TLSEXT_ERR_OK : SSL_TLSEXT_ERR_ALERT_FATAL;
}
static SSL_CTX *context_new(int server) {
  SSL_CTX *ctx=SSL_CTX_new(server ? TLS_server_method() : TLS_client_method());
  assert(ctx);
  if (server) {
    SSL_CTX_set_session_cache_mode(ctx,SSL_SESS_CACHE_OFF);
    assert(SSL_CTX_use_certificate_file(ctx,"tests/fixtures/tls/server.crt",SSL_FILETYPE_PEM)==1);
    assert(SSL_CTX_use_PrivateKey_file(ctx,"tests/fixtures/tls/server.key",SSL_FILETYPE_PEM)==1);
    SSL_CTX_set_alpn_select_cb(ctx,alpn,NULL);
  } else {
    SSL_CTX_set_verify(ctx,SSL_VERIFY_NONE,NULL);
    static const uint8_t protocol[]={3,'d','o','q'};
    assert(SSL_CTX_set_alpn_protos(ctx,protocol,sizeof(protocol))==0);
  }
  return ctx;
}
static Contexts contexts_new(void) {
  Contexts contexts={context_new(0),context_new(1)};
  ok(ngtcp2_crypto_boringssl_configure_client_context(contexts.client),"client QUIC context");
  ok(ngtcp2_crypto_boringssl_configure_server_context(contexts.server),"server QUIC context");
  return contexts;
}
static void contexts_free(Contexts *c) { SSL_CTX_free(c->client); SSL_CTX_free(c->server); }
static void endpoint_init(Endpoint *e, Endpoint *peer, uint64_t now, SSL_CTX *ctx, size_t stream_limit) {
  e->memory.fail_after=SIZE_MAX;
  e->mem=(ngtcp2_mem){.user_data=&e->memory,.malloc=native_allocate,.free=native_release,.calloc=native_zero,.realloc=native_resize};
  e->ctx=ctx;
  e->streams=&e->single;
  e->stream_count=1;
  e->ssl=SSL_new(e->ctx);
  assert(e->ssl);
  SSL_set_shed_handshake_config(e->ssl,1);
  if (e->server) SSL_set_accept_state(e->ssl); else SSL_set_connect_state(e->ssl);
  SSL_set_quic_use_legacy_codepoint(e->ssl,0);
  e->ref=(ngtcp2_crypto_conn_ref){.get_conn=crypto_conn,.user_data=e};
  SSL_set_app_data(e->ssl,&e->ref);
  e->path=(ngtcp2_path){.local={(ngtcp2_sockaddr *)&e->address,sizeof(e->address)},.remote={(ngtcp2_sockaddr *)&peer->address,sizeof(peer->address)}};
  ngtcp2_callbacks cb={0};
  if (e->server) cb.recv_client_initial=ngtcp2_crypto_recv_client_initial_cb;
  else { cb.client_initial=ngtcp2_crypto_client_initial_cb; cb.recv_retry=ngtcp2_crypto_recv_retry_cb; }
  cb.recv_crypto_data=ngtcp2_crypto_recv_crypto_data_cb;
  cb.encrypt=ngtcp2_crypto_encrypt_cb;
  cb.decrypt=ngtcp2_crypto_decrypt_cb;
  cb.hp_mask=ngtcp2_crypto_hp_mask_cb;
  cb.update_key=ngtcp2_crypto_update_key_cb;
  cb.delete_crypto_aead_ctx=ngtcp2_crypto_delete_crypto_aead_ctx_cb;
  cb.delete_crypto_cipher_ctx=ngtcp2_crypto_delete_crypto_cipher_ctx_cb;
  cb.get_path_challenge_data2=ngtcp2_crypto_get_path_challenge_data2_cb;
  cb.version_negotiation=ngtcp2_crypto_version_negotiation_cb;
  cb.rand=random_bytes;
  cb.get_new_connection_id2=new_cid;
  cb.recv_stream_data=received;
  cb.acked_stream_data_offset=acknowledged;
  cb.stream_close=closed;
  ngtcp2_settings settings;
  ngtcp2_settings_default(&settings);
  settings.initial_ts=now;
  ngtcp2_transport_params params;
  ngtcp2_transport_params_default(&params);
  params.initial_max_stream_data_bidi_local=e->server ? 0 : 65537;
  params.initial_max_stream_data_bidi_remote=e->server ? 65537 : 0;
  params.initial_max_data=20*1024*1024;
  params.initial_max_streams_bidi=e->server ? stream_limit : 0;
  params.max_idle_timeout=30*NGTCP2_SECONDS;
  if (e->server) { params.original_dcid_present=1; params.original_dcid=peer->dcid; }
  const ngtcp2_mem *memory=e->external_memory ? e->external_memory : &e->mem;
  int rv=e->server ? ngtcp2_conn_server_new(&e->conn,&peer->scid,&e->scid,&e->path,NGTCP2_PROTO_VER_V1,&cb,&settings,&params,memory,e) : ngtcp2_conn_client_new(&e->conn,&e->dcid,&e->scid,&e->path,NGTCP2_PROTO_VER_V1,&cb,&settings,&params,memory,e);
  ok(rv,"connection new");
  ngtcp2_conn_set_tls_native_handle(e->conn,e->ssl);
}
static void endpoint_free(Endpoint *e) {
  ngtcp2_conn_del(e->conn);
  assert(e->memory.live==0);
  SSL_free(e->ssl);
}
static void observe(Endpoint *e) {
  size_t count=e->conn->cstat.pto_count;
  if (e->pto_max<count) e->pto_max=count;
  if (count>e->last_pto) e->pto_events+=count-e->last_pto;
  e->last_pto=count;
}
static size_t crypto_tx_bytes(const ngtcp2_pktns *space) {
  size_t bytes=0;
  if (space) for (ngtcp2_buf_chain *chain=space->crypto.tx.data; chain; chain=chain->next) bytes+=sizeof(*chain)+(size_t)(chain->buf.end-chain->buf.begin);
  return bytes;
}
static size_t crypto_owned(Endpoint *e) {
  return crypto_tx_bytes(e->conn->in_pktns)+crypto_tx_bytes(e->conn->hs_pktns)+crypto_tx_bytes(&e->conn->pktns);
}
static size_t flush(Pair *p, Endpoint *e, Endpoint *peer) {
  size_t total=0;
  for (size_t i=0; i<64; ++i) {
    uint8_t packet[1252];
    ngtcp2_path path=e->path;
    ngtcp2_pkt_info info={0};
    ngtcp2_ssize n,consumed=-1;
    Stream *stream=NULL;
    for (size_t j=0; j<e->stream_count; ++j) if (e->streams[j].tx_offset<e->streams[j].tx_size) { stream=&e->streams[j]; break; }
    if (stream) {
      ngtcp2_vec vec={stream->data+stream->tx_offset,stream->tx_size-stream->tx_offset};
      n=ngtcp2_conn_writev_stream(e->conn,&path,&info,packet,sizeof(packet),&consumed,NGTCP2_WRITE_STREAM_FLAG_FIN,stream->id,&vec,1,p->now);
      if (consumed>0) stream->tx_offset+=(size_t)consumed;
    } else n=ngtcp2_conn_write_pkt(e->conn,&path,&info,packet,sizeof(packet),p->now);
    if (n<0) ok((int)n,"write packet");
    if (!n) break;
    ++total;
    ngtcp2_conn_update_pkt_tx_time(e->conn,p->now);
    if (e==&p->server && p->drop_initial && !e->pto_events) {
      size_t owned=crypto_owned(e);
      if (p->handshake_tx_peak<owned) p->handshake_tx_peak=owned;
      ++p->dropped_initial; continue;
    }
    if (e==&p->server && p->drop_initial) p->drop_initial=0;
    if (e==&p->client && p->drop_data && consumed>0) { p->drop_data=0; ++p->dropped_data; continue; }
    ngtcp2_path incoming=peer->path;
    ngtcp2_pkt_info received_info={0};
    ok(ngtcp2_conn_read_pkt(peer->conn,&incoming,&received_info,packet,(size_t)n,p->now),"read packet");
    observe(e); observe(peer);
  }
  return total;
}
static void advance(Pair *p, int hold_client) {
  uint64_t next=ngtcp2_conn_get_expiry2(p->server.conn);
  if (!hold_client) {
    uint64_t client=ngtcp2_conn_get_expiry2(p->client.conn);
    if (client<next) next=client;
  }
  assert(next!=UINT64_MAX);
  p->now=next>p->now ? next : p->now+1;
  if (ngtcp2_conn_get_expiry2(p->server.conn)<=p->now) ok(ngtcp2_conn_handle_expiry(p->server.conn,p->now),"server expiry");
  if (!hold_client && ngtcp2_conn_get_expiry2(p->client.conn)<=p->now) ok(ngtcp2_conn_handle_expiry(p->client.conn,p->now),"client expiry");
  observe(&p->server); observe(&p->client);
}
static int flights_empty(Pair *p) { return p->client.conn->cstat.bytes_in_flight==0 && p->server.conn->cstat.bytes_in_flight==0; }
static void handshake(Pair *p) {
  for (size_t turn=0; turn<10000; ++turn) {
    flush(p,&p->client,&p->server);
    flush(p,&p->server,&p->client);
    if (ngtcp2_conn_get_handshake_completed2(p->client.conn) && ngtcp2_conn_get_handshake_completed2(p->server.conn) && flights_empty(p) && !crypto_owned(&p->client) && !crypto_owned(&p->server)) return;
    advance(p,0);
  }
  assert(!"handshake did not settle");
}
static void reset_stream(Endpoint *e, int64_t id, size_t tx_size) {
  e->single.id=id;
  e->single.received=e->single.acked=e->single.closed=e->single.tx_offset=0;
  e->single.tx_size=tx_size;
  e->single.fin=0;
  e->single.data=payload;
}
static size_t skip_records(Endpoint *e) {
  size_t count=0;
  for (ngtcp2_ksl_it it=ngtcp2_ksl_begin(&e->conn->pktns.rtb.ents); !ngtcp2_ksl_it_end(&it); ngtcp2_ksl_it_next(&it)) {
    ngtcp2_rtb_entry *ent=ngtcp2_ksl_it_get(&it);
    assert(ent->flags & (NGTCP2_RTB_ENTRY_FLAG_SKIP | NGTCP2_RTB_ENTRY_FLAG_LOST_RETRANSMITTED));
    count+=(ent->flags & NGTCP2_RTB_ENTRY_FLAG_SKIP)!=0;
  }
  return count;
}
typedef struct { size_t live,retired; } References;
static References stream_references(Endpoint *e) {
  References bytes={0};
  for (ngtcp2_ksl_it it=ngtcp2_ksl_begin(&e->conn->pktns.rtb.ents); !ngtcp2_ksl_it_end(&it); ngtcp2_ksl_it_next(&it)) {
    ngtcp2_rtb_entry *ent=ngtcp2_ksl_it_get(&it);
    for (ngtcp2_frame_chain *frc=ent->frc; frc; frc=frc->next) if (frc->fr.hd.type==NGTCP2_FRAME_STREAM) {
      if (!ngtcp2_conn_find_stream(e->conn,frc->fr.stream.stream_id)) {
        assert(ent->flags & (NGTCP2_RTB_ENTRY_FLAG_LOST_RETRANSMITTED | NGTCP2_RTB_ENTRY_FLAG_SKIP));
        for (size_t i=0; i<frc->fr.stream.datacnt; ++i) bytes.retired+=frc->fr.stream.data[i].len;
        continue;
      }
      Stream *s=stream_state(e,frc->fr.stream.stream_id);
      for (size_t i=0; i<frc->fr.stream.datacnt; ++i) {
        ngtcp2_vec vec=frc->fr.stream.data[i];
        assert((uintptr_t)vec.base>=(uintptr_t)s->data && vec.len<=s->tx_size && (uintptr_t)vec.base-(uintptr_t)s->data<=s->tx_size-vec.len);
        bytes.live+=vec.len;
      }
    }
  }
  return bytes;
}
static void send_request(Pair *p, size_t request_bytes) {
  int64_t id;
  for (size_t turn=0; !ngtcp2_conn_get_streams_bidi_left2(p->client.conn); ++turn) {
    assert(turn<10000);
    flush(p,&p->client,&p->server);
    flush(p,&p->server,&p->client);
    advance(p,0);
  }
  ok(ngtcp2_conn_open_bidi_stream(p->client.conn,&id,NULL),"open stream");
  reset_stream(&p->client,id,request_bytes);
  reset_stream(&p->server,id,0);
  for (size_t turn=0; ; ++turn) {
    assert(turn<10000);
    flush(p,&p->client,&p->server);
    flush(p,&p->server,&p->client);
    if (p->server.single.fin && p->server.single.received==request_bytes && p->client.single.acked==request_bytes && flights_empty(p)) break;
    advance(p,0);
  }
}
static void exchange(Pair *p, int hold_ack, int close_borrowed, size_t request_bytes, size_t response_bytes) {
  send_request(p,request_bytes);
  p->server.single.tx_size=response_bytes;
  for (size_t turn=0; !p->client.single.fin; ++turn) {
    assert(turn<10000);
    flush(p,&p->server,&p->client);
    if (hold_ack) { if (!p->client.single.fin) advance(p,1); }
    else { flush(p,&p->client,&p->server); if (!p->client.single.fin) advance(p,0); }
  }
  assert(p->client.single.received==response_bytes);
  if (hold_ack) {
    assert(!p->server.single.acked && !p->server.single.closed && p->server.conn->cstat.bytes_in_flight>0);
    assert(p->client.single.closed && ngtcp2_map_size(&p->client.conn->strms)==0);
    assert(ngtcp2_map_size(&p->server.conn->strms)==1);
    size_t before=p->server.pto_events;
    for (size_t turn=0; p->server.pto_events==before; ++turn) {
      assert(turn<10000);
      advance(p,1);
      flush(p,&p->server,&p->client);
    }
    assert(p->server.pto_max>0);
    size_t borrowed=stream_references(&p->server).live;
    assert(borrowed>=response_bytes);
    printf("{\"kind\":\"withheld_ack\",\"server_quic_bytes\":%zu,\"tls_bytes\":%zu,\"rtb_entries\":%zu,\"borrowed_references_bytes\":%zu,\"pto_count\":%zu,\"new_pto_events\":%zu}\n",p->server.memory.live,tls_memory.live,ngtcp2_ksl_len(&p->server.conn->pktns.rtb.ents),borrowed,p->server.pto_max,p->server.pto_events-before);
    if (close_borrowed) return;
  }
  for (size_t turn=0; ; ++turn) {
    assert(turn<10000);
    flush(p,&p->client,&p->server);
    flush(p,&p->server,&p->client);
    if (p->client.single.closed && p->server.single.closed && p->server.single.acked==response_bytes && flights_empty(p)) break;
    advance(p,0);
  }
  assert(ngtcp2_map_size(&p->client.conn->strms)==0);
  assert(ngtcp2_map_size(&p->server.conn->strms)==0);
  (void)skip_records(&p->client);
  (void)skip_records(&p->server);
}
static void pair_init(Pair *p, int loss, Contexts *ctx, size_t stream_limit) {
  p->now=NGTCP2_SECONDS;
  p->drop_initial=loss;
  p->server.server=1;
  p->client.address=(struct sockaddr_in){.sin_family=AF_INET,.sin_port=htons(10000),.sin_addr={htonl(INADDR_LOOPBACK)}};
  p->server.address=(struct sockaddr_in){.sin_family=AF_INET,.sin_port=htons(10001),.sin_addr={htonl(INADDR_LOOPBACK)}};
  uint8_t cid[18];
  assert(RAND_bytes(cid,sizeof(cid))==1); ngtcp2_cid_init(&p->client.scid,cid,sizeof(cid));
  assert(RAND_bytes(cid,sizeof(cid))==1); ngtcp2_cid_init(&p->client.dcid,cid,sizeof(cid));
  assert(RAND_bytes(cid,sizeof(cid))==1); ngtcp2_cid_init(&p->server.scid,cid,sizeof(cid));
  endpoint_init(&p->client,&p->server,p->now,ctx->client,stream_limit);
  endpoint_init(&p->server,&p->client,p->now,ctx->server,stream_limit);
}
// A control-only write can consume the only wakeup for an unsent response.
static void pacing_deadline(void) {
  Pair p={0};
  Contexts ctx=contexts_new();
  pair_init(&p,0,&ctx,1);
  handshake(&p);
  send_request(&p,32);
  ngtcp2_conn *conn=p.server.conn;
  p.server.single.tx_size=1024;
  const uint64_t due=p.now+NGTCP2_MILLISECONDS;
  conn->tx.pacing.next_ts=due;
  assert(!flush(&p,&p.server,&p.client));
  assert(ngtcp2_conn_get_expiry2(conn)==due && flights_empty(&p));
  p.now=due;
  uint8_t packet[1252];
  ngtcp2_path path=p.server.path;
  ngtcp2_pkt_info info={0};
  assert(ngtcp2_conn_write_pkt(conn,&path,&info,packet,sizeof(packet),p.now)==0);
  assert(ngtcp2_conn_get_expiry2(conn)>due && !p.client.single.received);
  assert(flush(&p,&p.server,&p.client)>0);
  assert(p.client.single.fin && p.client.single.received==1024);
  endpoint_free(&p.client);
  endpoint_free(&p.server);
  contexts_free(&ctx);
}
static void connection(int loss) {
  Pair p={0};
  Contexts ctx=contexts_new();
  pair_init(&p,loss,&ctx,8);
  handshake(&p);
  size_t handshake_bytes=p.client.memory.live+p.server.memory.live;
  assert(SSL_version(p.client.ssl)==TLS1_3_VERSION && SSL_version(p.server.ssl)==TLS1_3_VERSION);
  const uint8_t *negotiated=NULL;
  unsigned protocol_len=0;
  SSL_get0_alpn_selected(p.client.ssl,&negotiated,&protocol_len);
  assert(protocol_len==3 && !memcmp(negotiated,"doq",3));
  assert(tls_memory.calls>0);
  if (loss) assert(p.dropped_initial>0 && p.server.pto_events>0 && p.handshake_tx_peak>0);
  uint64_t lost_before=p.client.conn->cstat.pkt_lost;
  printf("{\"kind\":\"crypto_flight\",\"loss\":%d,\"dropped_datagrams\":%zu,\"tx_bytes_while_dropped\":%zu,\"tx_bytes_after_handshake\":%zu}\n",loss,p.dropped_initial,p.handshake_tx_peak,crypto_owned(&p.client)+crypto_owned(&p.server));
  p.drop_data=loss;
  exchange(&p,1,0,32768,1024);
  size_t idle_client=p.client.memory.live,idle_server=p.server.memory.live;
  size_t min_client=idle_client,max_client=idle_client,min_server=idle_server,max_server=idle_server;
  size_t client_rtb_peak=0,server_rtb_peak=0,client_lost_peak=0,server_lost_peak=0;
  size_t client_packet_gap_peak=0,server_packet_gap_peak=0,client_ack_peak=0,server_ack_peak=0;
  for (size_t i=0; i<1024; ++i) {
    p.drop_data=loss;
    exchange(&p,0,0,32768,1024);
    size_t client_rtb=ngtcp2_ksl_len(&p.client.conn->pktns.rtb.ents),server_rtb=ngtcp2_ksl_len(&p.server.conn->pktns.rtb.ents);
    if (client_rtb_peak<client_rtb) client_rtb_peak=client_rtb;
    if (server_rtb_peak<server_rtb) server_rtb_peak=server_rtb;
    size_t client_lost=p.client.conn->pktns.rtb.num_lost_pkts,server_lost=p.server.conn->pktns.rtb.num_lost_pkts;
    if (client_lost_peak<client_lost) client_lost_peak=client_lost;
    if (server_lost_peak<server_lost) server_lost_peak=server_lost;
    assert(client_lost<=256 && server_lost<=256);
    size_t client_gaps=ngtcp2_ksl_len(&p.client.conn->pktns.rx.pngap.gap),server_gaps=ngtcp2_ksl_len(&p.server.conn->pktns.rx.pngap.gap);
    size_t client_acks=ngtcp2_ksl_len(&p.client.conn->pktns.acktr.ents),server_acks=ngtcp2_ksl_len(&p.server.conn->pktns.acktr.ents);
    assert(client_gaps<=256 && server_gaps<=256);
    assert(client_acks<=NGTCP2_ACKTR_MAX_ENT && server_acks<=NGTCP2_ACKTR_MAX_ENT);
    if (client_packet_gap_peak<client_gaps) client_packet_gap_peak=client_gaps;
    if (server_packet_gap_peak<server_gaps) server_packet_gap_peak=server_gaps;
    if (client_ack_peak<client_acks) client_ack_peak=client_acks;
    if (server_ack_peak<server_acks) server_ack_peak=server_acks;
    size_t client=p.client.memory.live,server=p.server.memory.live;
    if (min_client>client) min_client=client;
    if (max_client<client) max_client=client;
    if (min_server>server) min_server=server;
    if (max_server<server) max_server=server;
  }
  printf("{\"kind\":\"reuse\",\"loss\":%d,\"exchanges\":1025,\"client_min_bytes\":%zu,\"client_max_bytes\":%zu,\"server_min_bytes\":%zu,\"server_max_bytes\":%zu,\"client_skip_records\":%zu,\"server_skip_records\":%zu,\"server_session_cache\":%zu}\n",loss,min_client,max_client,min_server,max_server,skip_records(&p.client),skip_records(&p.server),SSL_CTX_sess_number(p.server.ctx));
  if (loss) assert(server_packet_gap_peak==256);
  size_t lost_to_expire=p.client.conn->pktns.rtb.num_lost_pkts+p.server.conn->pktns.rtb.num_lost_pkts;
  for (size_t turn=0; p.client.conn->pktns.rtb.num_lost_pkts || p.server.conn->pktns.rtb.num_lost_pkts; ++turn) {
    assert(turn<10000);
    advance(&p,0);
    flush(&p,&p.client,&p.server);
    flush(&p,&p.server,&p.client);
  }
  assert(flights_empty(&p));
  assert(!stream_references(&p.client).live && !stream_references(&p.server).live);
  printf("{\"kind\":\"loss_history\",\"loss\":%d,\"exchanges\":1025,\"dropped_data_datagrams\":%zu,\"client_drained_rtb_peak\":%zu,\"server_drained_rtb_peak\":%zu,\"client_drained_lost_peak\":%zu,\"server_drained_lost_peak\":%zu,\"client_packet_gap_peak\":%zu,\"server_packet_gap_peak\":%zu,\"client_ack_range_peak\":%zu,\"server_ack_range_peak\":%zu,\"lost_before_expiry\":%zu,\"lost_after_expiry\":0,\"client_bytes_after_expiry\":%zu,\"server_bytes_after_expiry\":%zu}\n",loss,p.dropped_data,client_rtb_peak,server_rtb_peak,client_lost_peak,server_lost_peak,client_packet_gap_peak,server_packet_gap_peak,client_ack_peak,server_ack_peak,lost_to_expire,p.client.memory.live,p.server.memory.live);
  exchange(&p,0,0,sizeof(payload),sizeof(payload));
  printf("{\"kind\":\"max_framed_exchange\",\"loss\":%d,\"request_bytes\":%zu,\"response_bytes\":%zu,\"client_streams\":%zu,\"server_streams\":%zu}\n",loss,p.server.single.received,p.client.single.received,ngtcp2_map_size(&p.client.conn->strms),ngtcp2_map_size(&p.server.conn->strms));
  if (loss) assert(p.dropped_data==1025 && p.client.conn->cstat.pkt_lost>=lost_before+1025);
  printf("{\"kind\":\"connection\",\"loss\":%d,\"handshake_quic_bytes\":%zu,\"idle_client_bytes\":%zu,\"idle_server_bytes\":%zu,\"final_client_bytes\":%zu,\"final_server_bytes\":%zu,\"peak_client_bytes\":%zu,\"peak_server_bytes\":%zu,\"tls_live_bytes\":%zu,\"tls_peak_bytes\":%zu,\"client_pto\":%zu,\"server_pto\":%zu,\"lost_packets\":%llu,\"dropped_data_datagrams\":%zu}\n",loss,handshake_bytes,idle_client,idle_server,p.client.memory.live,p.server.memory.live,p.client.memory.peak,p.server.memory.peak,tls_memory.live,tls_memory.peak,p.client.pto_max,p.server.pto_max,(unsigned long long)p.client.conn->cstat.pkt_lost,p.dropped_data);
  endpoint_free(&p.client);
  endpoint_free(&p.server);
  contexts_free(&ctx);
  printf("{\"kind\":\"closed\",\"loss\":%d,\"tls_retained_bytes\":%zu}\n",loss,tls_memory.live);
}
static int control_challenge(Pair *p) {
  ngtcp2_frame frame={0};
  frame.path_challenge.type=NGTCP2_FRAME_PATH_CHALLENGE;
  memset(frame.path_challenge.data.data,0xa5,sizeof(frame.path_challenge.data.data));
  uint8_t packet[1252];
  ngtcp2_pkt_info pi={0};
  ngtcp2_ssize n=ngtcp2_conn_write_single_frame_pkt(p->client.conn,&pi,packet,sizeof(packet),NGTCP2_PKT_1RTT,NGTCP2_WRITE_PKT_FLAG_NONE,&p->client.conn->dcid.current.cid,&frame,NGTCP2_RTB_ENTRY_FLAG_ACK_ELICITING|NGTCP2_RTB_ENTRY_FLAG_PTO_ELICITING,&p->client.path,p->now);
  assert(n>0);
  ngtcp2_conn_update_pkt_tx_time(p->client.conn,p->now);
  ngtcp2_path incoming=p->server.path;
  return ngtcp2_conn_read_pkt(p->server.conn,&incoming,&pi,packet,(size_t)n,p->now);
}
static int control_flush(Pair *p, Endpoint *e, Endpoint *peer) {
  for (size_t i=0; i<64; ++i) {
    uint8_t packet[1252];
    ngtcp2_path path=e->path;
    ngtcp2_pkt_info pi={0};
    ngtcp2_ssize n=ngtcp2_conn_write_pkt(e->conn,&path,&pi,packet,sizeof(packet),p->now);
    if (n<0) return (int)n;
    if (!n) return 0;
    ngtcp2_conn_update_pkt_tx_time(e->conn,p->now);
    ngtcp2_path incoming=peer->path;
    int rv=ngtcp2_conn_read_pkt(peer->conn,&incoming,&pi,packet,(size_t)n,p->now);
    if (rv) return rv;
    observe(e); observe(peer);
  }
  return 0;
}
static void control_flight(void) {
  Pair p={0};
  Contexts ctx=contexts_new();
  pair_init(&p,0,&ctx,1);
  handshake(&p);
  size_t challenges=0;
  for (size_t wave=0; wave<9; ++wave) {
    size_t burst=(size_t)32<<wave,peak_entries=0;
    for (size_t i=0; i<burst; ++i) {
      ok(control_challenge(&p),"control packet read");
      ++challenges;
      ok(control_flush(&p,&p.server,&p.client),"control server flush");
      size_t entries=ngtcp2_ksl_len(&p.server.conn->pktns.rtb.ents);
      if (peak_entries<entries) peak_entries=entries;
      p.now+=1000;
      if (ngtcp2_conn_get_expiry2(p.server.conn)<=p.now) ok(ngtcp2_conn_handle_expiry(p.server.conn,p.now),"control packet expiry");
    }
    assert(!ngtcp2_map_size(&p.client.conn->strms) && !ngtcp2_map_size(&p.server.conn->strms));
    assert(!stream_references(&p.client).live && !stream_references(&p.server).live);
    size_t entries=ngtcp2_ksl_len(&p.server.conn->pktns.rtb.ents),lost=p.server.conn->pktns.rtb.num_lost_pkts;
    assert(entries>=lost);
    printf("{\"kind\":\"control_flight\",\"wave\":%zu,\"burst_challenges\":%zu,\"total_challenges\":%zu,\"application_streams\":0,\"server_rtb_entries\":%zu,\"server_active_rtb_entries\":%zu,\"server_lost_rtb_entries\":%zu,\"server_rtb_peak\":%zu,\"server_native_bytes\":%zu,\"server_bytes_in_flight\":%llu,\"server_cwnd\":%llu}\n",wave,burst,challenges,entries,entries-lost,lost,peak_entries,p.server.memory.live,(unsigned long long)p.server.conn->cstat.bytes_in_flight,(unsigned long long)p.server.conn->cstat.cwnd);
    for (size_t turn=0; ; ++turn) {
      assert(turn<10000);
      ok(control_flush(&p,&p.client,&p.server),"control client flush");
      ok(control_flush(&p,&p.server,&p.client),"control server flush");
      if (flights_empty(&p) && !ngtcp2_ringbuf_len(&p.server.conn->rx.path_challenge.rb)) break;
      advance(&p,0);
    }
    (void)skip_records(&p.client);
    (void)skip_records(&p.server);
    printf("{\"kind\":\"control_drained\",\"wave\":%zu,\"application_streams\":0,\"server_native_bytes\":%zu,\"server_retained_rtb_entries\":%zu,\"server_bytes_in_flight\":0}\n",wave,p.server.memory.live,ngtcp2_ksl_len(&p.server.conn->pktns.rtb.ents));
  }
  endpoint_free(&p.client);
  endpoint_free(&p.server);
  contexts_free(&ctx);
  printf("{\"kind\":\"control_closed\",\"total_challenges\":%zu,\"native_live_bytes\":0,\"tls_retained_bytes\":%zu}\n",challenges,tls_memory.live);
}
// Called by the Zig manual bridge with the actual production native allocator.
void wizdns_quic_memory_pressure(const ngtcp2_mem *memory, size_t (*used)(void *), void (*set_limit)(void *,size_t), size_t limit) {
  memset(payload,0xa5,sizeof(payload));
  uint8_t entropy[32];
  assert(RAND_bytes(entropy,sizeof(entropy))==1);
  size_t warm=tls_memory.live;
  Contexts ctx=contexts_new();
  Pair p={0};
  p.server.external_memory=memory;
  pair_init(&p,0,&ctx,1);
  handshake(&p);
  size_t challenges=0,peak=used(memory->user_data);
  int failure=0;
  for (size_t wave=0; wave<9 && !failure; ++wave) {
    for (size_t i=0; i<((size_t)32<<wave); ++i) {
      failure=control_challenge(&p);
      ++challenges;
      if (!failure) failure=control_flush(&p,&p.server,&p.client);
      size_t live=used(memory->user_data);
      assert(live<=limit);
      if (peak<live) peak=live;
      if (failure) break;
      p.now+=1000;
      if (ngtcp2_conn_get_expiry2(p.server.conn)<=p.now) ok(ngtcp2_conn_handle_expiry(p.server.conn,p.now),"bounded control expiry");
    }
    if (failure) break;
    for (size_t turn=0; ; ++turn) {
      assert(turn<10000);
      ok(control_flush(&p,&p.client,&p.server),"bounded control client flush");
      ok(control_flush(&p,&p.server,&p.client),"bounded control server flush");
      if (flights_empty(&p) && !ngtcp2_ringbuf_len(&p.server.conn->rx.path_challenge.rb)) break;
      advance(&p,0);
    }
  }
  assert(failure==NGTCP2_ERR_NOMEM && challenges>0);
  assert(!ngtcp2_map_size(&p.client.conn->strms) && !ngtcp2_map_size(&p.server.conn->strms));
  set_limit(memory->user_data,used(memory->user_data));
  ngtcp2_ccerr error;
  ngtcp2_ccerr_default(&error);
  ngtcp2_ccerr_set_liberr(&error,failure,NULL,0);
  uint8_t packet[1252];
  ngtcp2_pkt_info pi={0};
  ngtcp2_path outgoing=p.server.path;
  ngtcp2_ssize length=ngtcp2_conn_write_connection_close(p.server.conn,&outgoing,&pi,packet,sizeof(packet),&error,p.now);
  assert(length>0);
  ngtcp2_path incoming=p.client.path;
  int rv=ngtcp2_conn_read_pkt(p.client.conn,&incoming,&pi,packet,(size_t)length,p.now);
  assert(rv==0 || rv==NGTCP2_ERR_DRAINING);
  assert(ngtcp2_conn_in_draining_period2(p.client.conn));
  const ngtcp2_ccerr *received=ngtcp2_conn_get_ccerr2(p.client.conn);
  assert(received->type==NGTCP2_CCERR_TYPE_TRANSPORT && received->error_code==NGTCP2_INTERNAL_ERROR);
  endpoint_free(&p.client);
  endpoint_free(&p.server);
  assert(used(memory->user_data)==0);
  set_limit(memory->user_data,limit);
  p=(Pair){0};
  p.server.external_memory=memory;
  pair_init(&p,0,&ctx,1);
  handshake(&p);
  exchange(&p,0,0,32768,1024);
  endpoint_free(&p.client);
  endpoint_free(&p.server);
  assert(used(memory->user_data)==0);
  contexts_free(&ctx);
  assert(tls_memory.live==warm);
  printf("{\"kind\":\"bounded_control\",\"limit_bytes\":%zu,\"sampled_peak_bytes\":%zu,\"challenges\":%zu,\"native_error\":%d,\"close_code\":%u,\"replacement_query\":true,\"final_bytes\":0}\n",limit,peak,challenges,failure,NGTCP2_INTERNAL_ERROR);
}
static void abort_connection(int borrowed) {
  Pair p={0};
  Contexts ctx=contexts_new();
  pair_init(&p,!borrowed,&ctx,8);
  if (borrowed) {
    handshake(&p);
    exchange(&p,1,1,32768,1024);
    assert(!p.server.single.closed && stream_references(&p.server).live>=1024);
  } else {
    for (size_t turn=0; ; ++turn) {
      assert(turn<10000);
      flush(&p,&p.client,&p.server);
      flush(&p,&p.server,&p.client);
      if (crypto_owned(&p.server)>0 && p.dropped_initial>0) break;
      advance(&p,0);
    }
    assert(!ngtcp2_conn_get_handshake_completed2(p.client.conn));
  }
  printf("{\"kind\":\"abort\",\"borrowed_response\":%d,\"client_quic_bytes\":%zu,\"server_quic_bytes\":%zu,\"crypto_tx_bytes\":%zu,\"tls_bytes\":%zu}\n",borrowed,p.client.memory.live,p.server.memory.live,crypto_owned(&p.client)+crypto_owned(&p.server),tls_memory.live);
  endpoint_free(&p.client);
  endpoint_free(&p.server);
  contexts_free(&ctx);
  printf("{\"kind\":\"abort_closed\",\"borrowed_response\":%d,\"tls_retained_bytes\":%zu}\n",borrowed,tls_memory.live);
}
static void invalid_stream(int server, int uni, uint64_t offset) {
  Pair p={0};
  Contexts ctx=contexts_new();
  pair_init(&p,0,&ctx,8);
  handshake(&p);
  Endpoint *sender=server ? &p.server : &p.client;
  Endpoint *receiver=server ? &p.client : &p.server;
  int64_t id;
  int rv=uni ? ngtcp2_conn_open_uni_stream(sender->conn,&id,NULL) : ngtcp2_conn_open_bidi_stream(sender->conn,&id,NULL);
  assert(rv==NGTCP2_ERR_STREAM_ID_BLOCKED);
  assert(ngtcp2_map_size(&sender->conn->strms)==0);
  // Corrupt only the test peer's send limits to generate an authenticated protocol violation.
  if (uni) sender->conn->tx.uni.max_streams=1;
  else sender->conn->tx.bidi.max_streams=1;
  ok(uni ? ngtcp2_conn_open_uni_stream(sender->conn,&id,NULL) : ngtcp2_conn_open_bidi_stream(sender->conn,&id,NULL),"open forbidden stream");
  ngtcp2_strm *stream=ngtcp2_conn_find_stream(sender->conn,id);
  assert(stream);
  stream->tx.offset=offset;
  stream->tx.max_offset=offset+1;
  uint8_t packet[1252];
  ngtcp2_path path=sender->path;
  ngtcp2_pkt_info info={0};
  ngtcp2_vec vec={payload,1};
  ngtcp2_ssize consumed=-1,n=0;
  for (size_t turn=0; ; ++turn) {
    assert(turn<10000);
    path=sender->path;
    memset(&info,0,sizeof(info));
    n=ngtcp2_conn_writev_stream(sender->conn,&path,&info,packet,sizeof(packet),&consumed,NGTCP2_WRITE_STREAM_FLAG_FIN,id,&vec,1,p.now);
    if (n<0) ok((int)n,"write forbidden stream");
    if (consumed==1) break;
    if (n>0) {
      ngtcp2_conn_update_pkt_tx_time(sender->conn,p.now);
      path=receiver->path;
      ok(ngtcp2_conn_read_pkt(receiver->conn,&path,&info,packet,(size_t)n,p.now),"read control packet");
    }
    advance(&p,0);
  }
  assert(n>0);
  ngtcp2_conn_update_pkt_tx_time(sender->conn,p.now);
  assert(ngtcp2_map_size(&receiver->conn->strms)==0);
  size_t before=receiver->memory.live,calls=receiver->memory.calls;
  path=receiver->path;
  memset(&info,0,sizeof(info));
  rv=ngtcp2_conn_read_pkt(receiver->conn,&path,&info,packet,(size_t)n,p.now);
  assert(rv==NGTCP2_ERR_STREAM_LIMIT);
  assert(receiver->memory.live==before && receiver->memory.calls==calls);
  assert(ngtcp2_map_size(&receiver->conn->strms)==0);
  assert(!receiver->single.received && !receiver->single.fin && !receiver->single.closed);
  printf("{\"kind\":\"forbidden_stream\",\"server_initiated\":%d,\"unidirectional\":%d,\"offset\":%llu,\"error\":%d,\"native_bytes_before\":%zu,\"native_bytes_after\":%zu,\"allocation_calls\":%zu,\"receiver_streams\":%zu}\n",server,uni,(unsigned long long)offset,rv,before,receiver->memory.live,receiver->memory.calls-calls,ngtcp2_map_size(&receiver->conn->strms));
  endpoint_free(&p.client);
  endpoint_free(&p.server);
  contexts_free(&ctx);
}
static void aggregate_check(void) {
  NativeMemory total={.fail_after=SIZE_MAX};
  NativeMemory first={.fail_after=SIZE_MAX,.aggregate=&total};
  NativeMemory second={.fail_after=SIZE_MAX,.aggregate=&total};
  void *a=native_allocate(16,&first),*b=native_zero(2,16,&second);
  assert(a && b && total.live==48 && total.peak==48);
  a=native_resize(a,64,&first);
  assert(a && total.live==96 && total.peak==96);
  b=native_resize(b,8,&second);
  assert(b && total.live==72 && total.peak==96);
  first.fail_after=first.calls;
  assert(!native_resize(a,128,&first) && total.live==72 && first.live==64);
  assert(!native_zero(SIZE_MAX,2,&second) && total.live==72);
  native_release(a,&first);
  assert(!native_resize(b,0,&second));
  assert(!first.live && !second.live && !total.live && total.peak==96);
}
static int streams_done(Endpoint *e, int requests) {
  for (size_t i=0; i<e->stream_count; ++i) {
    Stream *s=&e->streams[i];
    if (requests ? !s->fin || s->received!=1 : !s->closed || s->acked!=s->tx_size) return 0;
  }
  return 1;
}
static void settle_streams(Pair *p, int requests) {
  for (size_t turn=0; ; ++turn) {
    assert(turn<10000);
    flush(p,&p->client,&p->server);
    flush(p,&p->server,&p->client);
    int done=requests ? streams_done(&p->server,1) : streams_done(&p->server,0) && streams_done(&p->client,0);
    if (done && flights_empty(p) && (requests || ngtcp2_conn_get_streams_bidi_left2(p->client.conn)>=p->client.stream_count)) return;
    advance(p,0);
  }
}
static size_t quic_live(Pair *pairs, size_t count) {
  size_t live=0;
  for (size_t i=0; i<count; ++i) live+=pairs[i].client.memory.live+pairs[i].server.memory.live;
  return live;
}
typedef struct { SSL_SESSION *owned; size_t updates; } SessionCache;
static int new_session(SSL *ssl, SSL_SESSION *session) {
  SessionCache *cache=SSL_CTX_get_ex_data(SSL_get_SSL_CTX(ssl),0);
  SSL_SESSION_free(cache->owned);
  cache->owned=session;
  ++cache->updates;
  return 1;
}
static void joint_connections(size_t count, size_t stream_count, size_t response_size, int abort_borrowed, int reordered, int resume) {
  assert(count && stream_count>=count && stream_count%count==0 && stream_count/count<=128);
  assert(!reordered || stream_count==2*count);
  size_t warm=tls_memory.live;
  NativeMemory total={.live=warm,.peak=warm,.fail_after=SIZE_MAX};
  NativeMemory bodies={.fail_after=SIZE_MAX,.aggregate=&total};
  Pair *pairs=calloc(count,sizeof(*pairs));
  Stream *client=calloc(stream_count,sizeof(*client)),*server=calloc(stream_count,sizeof(*server));
  assert(pairs && client && server);
  tls_memory.aggregate=&total;
  Contexts contexts=contexts_new();
  SessionCache cache={0};
  SSL_SESSION *first=NULL;
  if (resume) {
    SSL_CTX_set_session_cache_mode(contexts.client,SSL_SESS_CACHE_CLIENT);
    assert(SSL_CTX_set_ex_data(contexts.client,0,&cache)==1);
    SSL_CTX_sess_set_new_cb(contexts.client,new_session);
    Pair seed={0};
    seed.client.memory.aggregate=seed.server.memory.aggregate=&total;
    pair_init(&seed,0,&contexts,128);
    handshake(&seed);
    assert(!SSL_session_reused(seed.client.ssl) && cache.owned);
    first=cache.owned;
    assert(SSL_SESSION_up_ref(first)==1);
    endpoint_free(&seed.client);
    endpoint_free(&seed.server);
    assert(total.live==tls_memory.live);
  }
  size_t per_connection=stream_count/count;
  for (size_t i=0; i<count; ++i) {
    Pair *p=&pairs[i];
    p->client.memory.aggregate=p->server.memory.aggregate=&total;
    pair_init(p,0,&contexts,128);
    p->client.streams=client+i*per_connection;
    p->server.streams=server+i*per_connection;
    p->client.stream_count=p->server.stream_count=per_connection;
    SSL_SESSION *borrowed=cache.owned;
    size_t tickets=cache.updates;
    if (resume) {
      assert(borrowed && SSL_SESSION_up_ref(borrowed)==1);
      assert(SSL_set_session(p->client.ssl,borrowed)==1);
    }
    handshake(p);
    assert(SSL_session_reused(p->client.ssl)==resume && SSL_session_reused(p->server.ssl)==resume);
    if (resume) assert(cache.owned!=borrowed && cache.updates>tickets && SSL_SESSION_is_resumable(cache.owned));
    SSL_SESSION_free(borrowed);
  }
  size_t ready=total.live,setup_peak=total.peak;
  assert(total.live==quic_live(pairs,count)+tls_memory.live);
  for (size_t wave=0; wave<3; ++wave) {
    for (size_t i=0; i<count; ++i) {
      Pair *p=&pairs[i];
      p->client.stream_count=p->server.stream_count=per_connection-(size_t)reordered;
      for (size_t j=0; j<p->client.stream_count; ++j) {
        Stream *c=&p->client.streams[j],*s=&p->server.streams[j];
        int64_t id;
        ok(ngtcp2_conn_open_bidi_stream(p->client.conn,&id,c),"joint open stream");
        *c=(Stream){.id=id,.tx_size=1,.data=payload};
        *s=(Stream){.id=id};
        assert(!j || id==p->client.streams[0].id+(int64_t)(4*j));
      }
      settle_streams(p,1);
      for (size_t j=0; j<p->client.stream_count; ++j) assert(p->client.streams[j].acked==1);
    }
    for (size_t i=0; i<stream_count; ++i) {
      if (reordered && i%per_connection==per_connection-1) continue;
      server[i].data=native_allocate(response_size,&bodies);
      assert(server[i].data);
      memset(server[i].data,0xa5,response_size);
      server[i].tx_size=response_size;
      server[i].backing=&bodies;
    }
    if (reordered) for (size_t i=0; i<count; ++i) {
      Pair *p=&pairs[i];
      Stream *c=&p->client.streams[1],*s=&p->server.streams[1];
      int64_t id;
      ok(ngtcp2_conn_open_bidi_stream(p->client.conn,&id,c),"joint gap stream");
      *c=(Stream){.id=id,.tx_size=32768,.data=payload};
      *s=(Stream){.id=id};
      p->client.stream_count=p->server.stream_count=2;
      p->drop_data=1;
      for (size_t turn=0; ; ++turn) {
        assert(turn<10000);
        flush(p,&p->client,&p->server);
        ngtcp2_strm *native=ngtcp2_conn_find_stream(p->server.conn,id);
        if (native && native->rx.rob && ngtcp2_rob_data_buffered(native->rx.rob)) break;
        advance(p,0);
      }
      assert(p->dropped_data==wave+1 && !s->received && !s->fin);
    }
    size_t rtb=0,borrowed=0,client_streams=0,server_streams=0,pto=0,sent=0,rob_streams=0,rob_chunks=0;
    for (size_t i=0; i<count; ++i) {
      Pair *p=&pairs[i];
      size_t before=p->server.pto_events;
      flush(p,&p->server,&p->client);
      for (size_t turn=0; p->server.pto_events==before; ++turn) {
        assert(turn<10000);
        advance(p,1);
        flush(p,&p->server,&p->client);
      }
      pto+=p->server.pto_events-before;
      for (size_t j=0; j<per_connection; ++j) {
        Stream *s=&p->server.streams[j];
        assert(!s->acked && !s->closed);
        sent+=s->tx_offset;
      }
      if (reordered) {
        Stream *gap=&p->server.streams[1];
        ngtcp2_strm *native=ngtcp2_conn_find_stream(p->server.conn,gap->id);
        assert(native && native->rx.rob && !gap->received && !gap->fin);
        ++rob_streams;
        rob_chunks+=ngtcp2_ksl_len(&native->rx.rob->dataksl);
      }
      assert(p->server.conn->cstat.bytes_in_flight>0);
      rtb+=ngtcp2_ksl_len(&p->server.conn->pktns.rtb.ents);
      borrowed+=stream_references(&p->server).live;
      client_streams+=ngtcp2_map_size(&p->client.conn->strms);
      server_streams+=ngtcp2_map_size(&p->server.conn->strms);
    }
    assert(server_streams==stream_count && bodies.live==(stream_count-count*(size_t)reordered)*response_size && borrowed>0 && pto>=count);
    assert(total.live==quic_live(pairs,count)+tls_memory.live+bodies.live);
    printf("{\"kind\":\"joint_borrowed\",\"resume\":%d,\"resumed_handshakes\":%zu,\"ticket_updates\":%zu,\"connections\":%zu,\"streams\":%zu,\"response_bytes_per_stream\":%zu,\"wave\":%zu,\"abort\":%d,\"reordered_requests\":%zu,\"server_rob_streams\":%zu,\"server_rob_data_chunks\":%zu,\"ready_joint_bytes\":%zu,\"setup_joint_peak_bytes\":%zu,\"quic_bytes\":%zu,\"tls_bytes\":%zu,\"response_backing_bytes\":%zu,\"joint_bytes\":%zu,\"joint_peak_bytes\":%zu,\"server_streams\":%zu,\"client_streams\":%zu,\"server_rtb_entries\":%zu,\"borrowed_reference_bytes\":%zu,\"response_submitted_bytes\":%zu,\"pto_events\":%zu,\"fixture_array_bytes\":%zu}\n",resume,resume ? count : 0,cache.updates,count,stream_count,response_size,wave,abort_borrowed,count*(size_t)reordered,rob_streams,rob_chunks,ready,setup_peak,quic_live(pairs,count),tls_memory.live,bodies.live,total.live,total.peak,server_streams,client_streams,rtb,borrowed,sent,pto,count*sizeof(Pair)+2*stream_count*sizeof(Stream));
    if (abort_borrowed) break;
    for (size_t i=0; i<count; ++i) {
      Pair *p=&pairs[i];
      if (reordered) {
        Stream *gap=&p->server.streams[1];
        for (size_t turn=0; !gap->fin; ++turn) {
          assert(turn<10000);
          flush(p,&p->client,&p->server);
          flush(p,&p->server,&p->client);
          if (!gap->fin) advance(p,0);
        }
        assert(gap->received==32768);
        gap->data=payload;
        gap->tx_size=1;
      }
      settle_streams(p,0);
    }
    for (size_t i=0; i<stream_count; ++i) {
      int gap=reordered && i%per_connection==per_connection-1;
      assert(server[i].acked==(gap ? 1 : response_size) && server[i].closed && client[i].closed);
      if (gap) continue;
      assert(!server[i].data && !server[i].backing);
    }
    size_t idle_rtb=0,retired_references=0;
    for (size_t i=0; i<count; ++i) {
      assert(!ngtcp2_map_size(&pairs[i].client.conn->strms) && !ngtcp2_map_size(&pairs[i].server.conn->strms));
      References c=stream_references(&pairs[i].client),s=stream_references(&pairs[i].server);
      assert(!c.live && !s.live);
      retired_references+=c.retired+s.retired;
      (void)skip_records(&pairs[i].client);
      (void)skip_records(&pairs[i].server);
      idle_rtb+=ngtcp2_ksl_len(&pairs[i].client.conn->pktns.rtb.ents)+ngtcp2_ksl_len(&pairs[i].server.conn->pktns.rtb.ents);
    }
    assert(!bodies.live && total.live==quic_live(pairs,count)+tls_memory.live);
    printf("{\"kind\":\"joint_drained\",\"resume\":%d,\"resumed_handshakes\":%zu,\"ticket_updates\":%zu,\"connections\":%zu,\"streams\":%zu,\"response_bytes_per_stream\":%zu,\"wave\":%zu,\"reordered_requests\":%zu,\"quic_bytes\":%zu,\"tls_bytes\":%zu,\"response_backing_bytes\":%zu,\"joint_bytes\":%zu,\"joint_peak_bytes\":%zu,\"retained_rtb_entries\":%zu,\"retired_reference_bytes\":%zu}\n",resume,resume ? count : 0,cache.updates,count,stream_count,response_size,wave,count*(size_t)reordered,quic_live(pairs,count),tls_memory.live,bodies.live,total.live,total.peak,idle_rtb,retired_references);
  }
  for (size_t i=0; i<count; ++i) { endpoint_free(&pairs[i].client); endpoint_free(&pairs[i].server); }
  if (abort_borrowed) for (size_t i=0; i<stream_count; ++i) if (server[i].backing) native_release(server[i].data,server[i].backing);
  assert(!bodies.live && !quic_live(pairs,count));
  assert(SSL_CTX_sess_number(contexts.client)==0 && SSL_CTX_sess_number(contexts.server)==0);
  if (resume) {
    SSL_CTX_sess_set_new_cb(contexts.client,NULL);
    assert(SSL_CTX_set_ex_data(contexts.client,0,NULL)==1);
  }
  contexts_free(&contexts);
  size_t retained_sessions=tls_memory.live-warm;
  if (resume) assert(SSL_SESSION_get_protocol_version(first)==TLS1_3_VERSION && SSL_SESSION_is_resumable(cache.owned));
  SSL_SESSION_free(first);
  SSL_SESSION_free(cache.owned);
  assert(tls_memory.live==warm && total.live==warm);
  tls_memory.aggregate=NULL;
  printf("{\"kind\":\"joint_closed\",\"resume\":%d,\"resumed_handshakes\":%zu,\"ticket_updates\":%zu,\"connections\":%zu,\"streams\":%zu,\"response_bytes_per_stream\":%zu,\"abort\":%d,\"reordered_requests\":%zu,\"quic_bytes\":0,\"response_backing_bytes\":0,\"sessions_after_context_free_bytes\":%zu,\"tls_retained_bytes\":%zu,\"joint_bytes\":%zu,\"joint_peak_bytes\":%zu}\n",resume,resume ? count : 0,cache.updates,count,stream_count,response_size,abort_borrowed,count*(size_t)reordered,retained_sessions,tls_memory.live,total.live,total.peak);
  free(client); free(server); free(pairs);
}
static void session_history(int resume) {
  size_t warm=tls_memory.live;
  NativeMemory total={.live=warm,.peak=warm,.fail_after=SIZE_MAX};
  tls_memory.aggregate=&total;
  Contexts contexts=contexts_new();
  SessionCache cache={0};
  SSL_CTX_set_session_cache_mode(contexts.client,SSL_SESS_CACHE_CLIENT);
  assert(SSL_CTX_set_ex_data(contexts.client,0,&cache)==1);
  SSL_CTX_sess_set_new_cb(contexts.client,new_session);
  size_t contexts_bytes=tls_memory.live,idle_min=SIZE_MAX,idle_max=0,tickets=0;
  SSL_SESSION *first=NULL;
  for (size_t i=0; i<257; ++i) {
    Pair p={0};
    p.client.memory.aggregate=p.server.memory.aggregate=&total;
    pair_init(&p,0,&contexts,8);
    SSL_SESSION *borrowed=cache.owned;
    if (borrowed) {
      assert(SSL_SESSION_up_ref(borrowed)==1);
      if (resume) assert(SSL_set_session(p.client.ssl,borrowed)==1);
    }
    handshake(&p);
    assert(SSL_session_reused(p.client.ssl)==(resume && i!=0));
    assert(SSL_session_reused(p.server.ssl)==(resume && i!=0));
    assert(cache.owned && cache.owned!=borrowed && cache.updates>tickets);
    assert(SSL_SESSION_is_resumable(cache.owned));
    tickets=cache.updates;
    if (!first) { first=cache.owned; assert(SSL_SESSION_up_ref(first)==1); }
    exchange(&p,0,0,32768,1024);
    endpoint_free(&p.client);
    endpoint_free(&p.server);
    assert(SSL_SESSION_get_protocol_version(first)==TLS1_3_VERSION);
    SSL_SESSION_free(borrowed);
    assert(SSL_CTX_sess_number(contexts.client)==0 && SSL_CTX_sess_number(contexts.server)==0);
    assert(!p.client.memory.live && !p.server.memory.live && total.live==tls_memory.live);
    if (i) {
      if (idle_min>tls_memory.live) idle_min=tls_memory.live;
      if (idle_max<tls_memory.live) idle_max=tls_memory.live;
    }
  }
  assert(idle_min==idle_max);
  printf("{\"kind\":\"session_history\",\"resume\":%d,\"handshakes\":257,\"resumed_handshakes\":%zu,\"ticket_updates\":%zu,\"cache_owned_sessions\":1,\"held_first_session\":1,\"contexts_bytes\":%zu,\"idle_tls_min_bytes\":%zu,\"idle_tls_max_bytes\":%zu,\"joint_peak_bytes\":%zu,\"client_internal_sessions\":%zu,\"server_internal_sessions\":%zu}\n",resume,resume ? (size_t)256 : 0,cache.updates,contexts_bytes,idle_min,idle_max,total.peak,SSL_CTX_sess_number(contexts.client),SSL_CTX_sess_number(contexts.server));
  SSL_CTX_sess_set_new_cb(contexts.client,NULL);
  assert(SSL_CTX_set_ex_data(contexts.client,0,NULL)==1);
  contexts_free(&contexts);
  assert(SSL_SESSION_get_protocol_version(first)==TLS1_3_VERSION && SSL_SESSION_is_resumable(cache.owned));
  size_t borrowed_only=tls_memory.live;
  SSL_SESSION_free(cache.owned);
  SSL_SESSION_free(first);
  assert(tls_memory.live==warm && total.live==warm);
  tls_memory.aggregate=NULL;
  printf("{\"kind\":\"session_history_closed\",\"resume\":%d,\"sessions_after_context_free_bytes\":%zu,\"tls_retained_bytes\":%zu,\"joint_bytes\":%zu,\"joint_peak_bytes\":%zu}\n",resume,borrowed_only,tls_memory.live,total.live,total.peak);
}
static void handshake_snapshot(Pair *pairs, size_t count, size_t chain_entries, int abort_pending, const char *phase, size_t contexts_bytes, size_t crypto_bytes, NativeMemory *total) {
  size_t native=quic_live(pairs,count);
  assert(total->live==tls_memory.live+native);
  printf("{\"kind\":\"handshake_storage\",\"connections\":%zu,\"chain_entries\":%zu,\"abort_pending\":%d,\"phase\":\"%s\",\"configured_contexts_tls_bytes\":%zu,\"tls_bytes\":%zu,\"quic_bytes\":%zu,\"crypto_owned_bytes\":%zu,\"joint_bytes\":%zu,\"joint_peak_bytes\":%zu}\n",count,chain_entries,abort_pending,phase,contexts_bytes,tls_memory.live,native,crypto_bytes,total->live,total->peak);
}
static void joint_handshakes(size_t count, size_t chain_entries, int abort_pending) {
  size_t warm=tls_memory.live;
  NativeMemory total={.live=warm,.peak=warm,.fail_after=SIZE_MAX};
  tls_memory.aggregate=&total;
  Contexts contexts=contexts_new();
  X509 *certificate=SSL_CTX_get0_certificate(contexts.server);
  assert(certificate);
  int der_bytes=i2d_X509(certificate,NULL);
  assert(der_bytes>0);
  for (size_t i=1; i<chain_entries; ++i) assert(SSL_CTX_add1_chain_cert(contexts.server,certificate)==1);
  size_t cold_contexts_bytes=tls_memory.live-warm;
  Pair prepare={0};
  prepare.client.memory.aggregate=prepare.server.memory.aggregate=&total;
  pair_init(&prepare,0,&contexts,1);
  handshake(&prepare);
  endpoint_free(&prepare.client);
  endpoint_free(&prepare.server);
  size_t contexts_bytes=tls_memory.live-warm;
  assert(contexts_bytes>=cold_contexts_bytes && total.live==tls_memory.live);
  printf("{\"kind\":\"handshake_contexts\",\"connections\":%zu,\"chain_entries\":%zu,\"abort_pending\":%d,\"chain_der_bytes\":%zu,\"warmup_handshakes\":1,\"shed_handshake_config\":true,\"cold_contexts_tls_bytes\":%zu,\"warm_contexts_tls_bytes\":%zu,\"tls_global_baseline_bytes\":%zu,\"setup_joint_peak_bytes\":%zu}\n",count,chain_entries,abort_pending,chain_entries*(size_t)der_bytes,cold_contexts_bytes,contexts_bytes,warm,(size_t)total.peak);
  Pair *pairs=calloc(count,sizeof(*pairs));
  assert(pairs);
  size_t crypto_bytes=0;
  for (size_t i=0; i<count; ++i) {
    Pair *p=&pairs[i];
    p->client.memory.aggregate=p->server.memory.aggregate=&total;
    pair_init(p,0,&contexts,1);
    // Hold server output while pacing completes the ClientHello and prepares its certificate flight.
    for (size_t turn=0; turn<10000 && !crypto_owned(&p->server); ++turn) {
      flush(p,&p->client,&p->server);
      if (!crypto_owned(&p->server)) advance(p,0);
    }
    assert(!ngtcp2_conn_get_handshake_completed2(p->client.conn) && !ngtcp2_conn_get_handshake_completed2(p->server.conn));
    assert(sk_CRYPTO_BUFFER_num(SSL_get0_chain(p->server.ssl))==chain_entries);
    assert(crypto_owned(&p->server)>chain_entries*(size_t)der_bytes);
    crypto_bytes+=crypto_owned(&p->client)+crypto_owned(&p->server);
  }
  handshake_snapshot(pairs,count,chain_entries,abort_pending,"pending",contexts_bytes,crypto_bytes,&total);
  if (!abort_pending) {
    for (size_t i=0; i<count; ++i) {
      Pair *p=&pairs[i];
      handshake(p);
      assert(!SSL_get0_chain(p->server.ssl) && !SSL_get0_chain(p->client.ssl));
      assert(!crypto_owned(&p->server) && !crypto_owned(&p->client));
    }
    handshake_snapshot(pairs,count,chain_entries,abort_pending,"settled",contexts_bytes,0,&total);
  }
  for (size_t i=0; i<count; ++i) {
    endpoint_free(&pairs[i].client);
    endpoint_free(&pairs[i].server);
  }
  assert(tls_memory.live==warm+contexts_bytes);
  handshake_snapshot(pairs,count,chain_entries,abort_pending,"connections_closed",contexts_bytes,0,&total);
  contexts_free(&contexts);
  assert(total.live==warm && tls_memory.live==warm);
  handshake_snapshot(pairs,count,chain_entries,abort_pending,"closed",contexts_bytes,0,&total);
  tls_memory.aggregate=NULL;
  free(pairs);
}
typedef struct { SSL *client,*server; BIO *client_io,*server_io; } BioPair;
static int bio_result(SSL *ssl, int result) {
  if (result>0) return SSL_ERROR_NONE;
  int error=SSL_get_error(ssl,result);
  if (error!=SSL_ERROR_WANT_READ && error!=SSL_ERROR_WANT_WRITE) ERR_print_errors_fp(stderr);
  assert(error==SSL_ERROR_WANT_READ || error==SSL_ERROR_WANT_WRITE);
  return error;
}
static Contexts bio_contexts(int version) {
  Contexts contexts={context_new(0),context_new(1)};
  assert(SSL_CTX_set_min_proto_version(contexts.client,version)==1 && SSL_CTX_set_max_proto_version(contexts.client,version)==1);
  assert(SSL_CTX_set_min_proto_version(contexts.server,version)==1 && SSL_CTX_set_max_proto_version(contexts.server,version)==1);
  assert(SSL_CTX_set_num_tickets(contexts.server,6)==1);
  return contexts;
}
static BioPair bio_pair(Contexts *contexts) {
  BioPair p={.client=SSL_new(contexts->client),.server=SSL_new(contexts->server)};
  assert(p.client && p.server);
  SSL_set_shed_handshake_config(p.client,1);
  SSL_set_shed_handshake_config(p.server,1);
  SSL_set_connect_state(p.client);
  SSL_set_accept_state(p.server);
  assert(BIO_new_bio_pair(&p.client_io,1024,&p.server_io,1024)==1);
  SSL_set_bio(p.client,p.client_io,p.client_io);
  SSL_set_bio(p.server,p.server_io,p.server_io);
  return p;
}
static void bio_block(BioPair *p, size_t chain_entries) {
  int blocked=0;
  for (size_t turn=0; turn<10000 && !blocked; ++turn) {
    bio_result(p->client,SSL_do_handshake(p->client));
    blocked=bio_result(p->server,SSL_do_handshake(p->server))==SSL_ERROR_WANT_WRITE;
  }
  assert(blocked && BIO_ctrl_get_write_guarantee(p->server_io)==0);
  size_t pending=BIO_ctrl_pending(p->client_io);
  assert(pending>0 && sk_CRYPTO_BUFFER_num(SSL_get0_chain(p->server))==chain_entries);
  assert(bio_result(p->server,SSL_do_handshake(p->server))==SSL_ERROR_WANT_WRITE);
  assert(BIO_ctrl_pending(p->client_io)==pending);
}
static void bio_finish(BioPair *p) {
  int client_done=0,server_done=0;
  for (size_t turn=0; turn<10000 && (!client_done || !server_done); ++turn) {
    if (!client_done) client_done=bio_result(p->client,SSL_do_handshake(p->client))==SSL_ERROR_NONE;
    else {
      uint8_t byte;
      int result=SSL_read(p->client,&byte,1);
      assert(result<=0);
      bio_result(p->client,result);
    }
    if (!server_done) server_done=bio_result(p->server,SSL_do_handshake(p->server))==SSL_ERROR_NONE;
  }
  assert(client_done && server_done);
  int written=0,read=0;
  uint8_t out[4];
  for (size_t turn=0; turn<10000 && !read; ++turn) {
    if (!written) {
      int result=SSL_write(p->server,"ping",4);
      if (result>0) { assert(result==4); written=1; } else bio_result(p->server,result);
    }
    int result=SSL_read(p->client,out,sizeof(out));
    if (result>0) { assert(result==4 && !memcmp(out,"ping",4)); read=1; } else bio_result(p->client,result);
  }
  assert(written && read);
}
static void bio_snapshot(size_t count, size_t chain_entries, int version, int abort_pending, const char *phase, NativeMemory *total) {
  assert(total->live==tls_memory.live+tls_buffer_memory.live);
  printf("{\"kind\":\"tls_bio_storage\",\"connections\":%zu,\"chain_entries\":%zu,\"tls_version\":%d,\"abort_pending\":%d,\"phase\":\"%s\",\"bio_write_capacity\":1024,\"tls_bytes\":%zu,\"tls_record_bytes\":%zu,\"tls_record_peak_bytes\":%zu,\"joint_bytes\":%zu,\"joint_peak_bytes\":%zu}\n",count,chain_entries,version,abort_pending,phase,(size_t)tls_memory.live,(size_t)tls_buffer_memory.live,(size_t)tls_buffer_memory.peak,(size_t)total->live,(size_t)total->peak);
}
static void bio_handshakes(size_t count, size_t chain_entries, int version, int abort_pending) {
  size_t warm=tls_memory.live;
  assert(tls_buffer_memory.live==0);
  size_t record_calls=tls_buffer_memory.calls;
  tls_buffer_memory.peak=0;
  NativeMemory total={.live=warm,.peak=warm,.fail_after=SIZE_MAX};
  tls_memory.aggregate=tls_buffer_memory.aggregate=&total;
  Contexts contexts=bio_contexts(version);
  X509 *certificate=SSL_CTX_get0_certificate(contexts.server);
  assert(certificate);
  for (size_t i=1; i<chain_entries; ++i) assert(SSL_CTX_add1_chain_cert(contexts.server,certificate)==1);
  size_t cold_contexts=tls_memory.live-warm;
  BioPair prepare=bio_pair(&contexts);
  bio_finish(&prepare);
  SSL_free(prepare.client);
  SSL_free(prepare.server);
  size_t contexts_bytes=tls_memory.live-warm;
  assert(tls_buffer_memory.live==0 && tls_buffer_memory.calls>record_calls);
  printf("{\"kind\":\"tls_bio_contexts\",\"connections\":%zu,\"chain_entries\":%zu,\"tls_version\":%d,\"abort_pending\":%d,\"cold_contexts_tls_bytes\":%zu,\"warm_contexts_tls_bytes\":%zu,\"tls_global_baseline_bytes\":%zu,\"warmup_handshakes\":1,\"server_tickets\":6}\n",count,chain_entries,version,abort_pending,cold_contexts,contexts_bytes,warm);
  BioPair *pairs=calloc(count,sizeof(*pairs));
  assert(pairs);
  for (size_t i=0; i<count; ++i) {
    BioPair *p=&pairs[i];
    *p=bio_pair(&contexts);
    bio_block(p,chain_entries);
  }
  bio_snapshot(count,chain_entries,version,abort_pending,"blocked",&total);
  for (size_t i=0; i<count; ++i) {
    bio_result(pairs[i].client,SSL_do_handshake(pairs[i].client));
    assert(SSL_get0_chain(pairs[i].server));
  }
  assert(tls_buffer_memory.live>0);
  bio_snapshot(count,chain_entries,version,abort_pending,"partial_record",&total);
  if (!abort_pending) {
    for (size_t i=0; i<count; ++i) {
      bio_finish(&pairs[i]);
      assert(!SSL_get0_chain(pairs[i].server));
    }
    bio_snapshot(count,chain_entries,version,abort_pending,"settled",&total);
  }
  for (size_t i=0; i<count; ++i) { SSL_free(pairs[i].client); SSL_free(pairs[i].server); }
  assert(tls_memory.live==warm+contexts_bytes && tls_buffer_memory.live==0);
  bio_snapshot(count,chain_entries,version,abort_pending,"connections_closed",&total);
  contexts_free(&contexts);
  assert(tls_memory.live==warm && total.live==warm);
  bio_snapshot(count,chain_entries,version,abort_pending,"closed",&total);
  tls_memory.aggregate=tls_buffer_memory.aggregate=NULL;
  free(pairs);
}
static void bio_certificate(SSL_CTX *ctx, int nid) {
  int ec=nid==NID_X9_62_prime256v1 || nid==NID_secp384r1 || nid==NID_secp521r1;
  EVP_PKEY_CTX *generator=EVP_PKEY_CTX_new_id(ec ? EVP_PKEY_EC : nid,NULL);
  assert(generator && EVP_PKEY_keygen_init(generator)==1);
  if (ec) assert(EVP_PKEY_CTX_set_ec_paramgen_curve_nid(generator,nid)==1);
  EVP_PKEY *key=NULL;
  assert(EVP_PKEY_keygen(generator,&key)==1);
  EVP_PKEY_CTX_free(generator);
  X509 *cert=X509_new();
  assert(cert && X509_set_version(cert,2)==1 && ASN1_INTEGER_set(X509_get_serialNumber(cert),1)==1);
  assert(X509_gmtime_adj(X509_get_notBefore(cert),0) && X509_gmtime_adj(X509_get_notAfter(cert),3600));
  assert(X509_set_pubkey(cert,key)==1);
  X509_NAME *name=X509_get_subject_name(cert);
  assert(X509_NAME_add_entry_by_txt(name,"CN",MBSTRING_ASC,(const uint8_t *)"localhost",-1,-1,0)==1);
  assert(X509_set_issuer_name(cert,name)==1 && X509_sign(cert,key,ec ? EVP_sha256() : NULL)>0);
  assert(SSL_CTX_use_certificate(ctx,cert)==1 && SSL_CTX_use_PrivateKey(ctx,key)==1);
  X509_free(cert);
  EVP_PKEY_free(key);
}
static void bio_crypto(size_t count, int version, const char *group, int auth_nid, uint16_t signature, int abort_pending) {
  size_t warm=tls_memory.live;
  assert(!tls_buffer_memory.live);
  tls_buffer_memory.peak=0;
  NativeMemory total={.live=warm,.peak=warm,.fail_after=SIZE_MAX};
  tls_memory.aggregate=tls_buffer_memory.aggregate=&total;
  Contexts contexts=bio_contexts(version);
  if (auth_nid!=NID_rsaEncryption) bio_certificate(contexts.server,auth_nid);
  X509 *cert=SSL_CTX_get0_certificate(contexts.server);
  assert(cert && X509_STORE_add_cert(SSL_CTX_get_cert_store(contexts.client),cert)==1);
  SSL_CTX_set_verify(contexts.client,SSL_VERIFY_PEER,NULL);
  // Model an external peer accepting all server credentials, beyond local client defaults.
  assert(SSL_CTX_set1_groups_list(contexts.client,"X25519MLKEM768:X25519:P-256:P-384:P-521")==1);
  assert(SSL_CTX_set_verify_algorithm_prefs(contexts.client,&signature,1)==1);
  assert(SSL_CTX_set1_groups_list(contexts.server,group)==1);
  // Repeated fixture DER makes every credential's flight exceed the fixed BIO capacity.
  for (size_t i=1; i<8; ++i) assert(SSL_CTX_add1_chain_cert(contexts.server,cert)==1);
  size_t cold_context_bytes=tls_memory.live-warm;
  int der_bytes=i2d_X509(cert,NULL);
  assert(der_bytes>0);
  BioPair prepare=bio_pair(&contexts);
  bio_finish(&prepare);
  uint16_t group_id=SSL_get_group_id(prepare.client);
  int hrr=SSL_used_hello_retry_request(prepare.client);
  assert(hrr==(version==TLS1_3_VERSION && (group_id==SSL_GROUP_SECP256R1 || group_id==SSL_GROUP_SECP384R1)));
  assert(group_id && SSL_get_peer_signature_algorithm(prepare.client)==signature && SSL_get_verify_result(prepare.client)==X509_V_OK);
  SSL_free(prepare.client); SSL_free(prepare.server);
  size_t context_bytes=tls_memory.live-warm,setup_peak=total.peak;
  total.peak=total.live;
  BioPair *pairs=calloc(count,sizeof(*pairs));
  assert(pairs);
  for (size_t i=0; i<count; ++i) { pairs[i]=bio_pair(&contexts); bio_block(&pairs[i],8); }
  printf("{\"kind\":\"tls_crypto_storage\",\"phase\":\"blocked\",\"connections\":%zu,\"tls_version\":%d,\"group\":\"%s\",\"group_id\":%u,\"auth_nid\":%d,\"signature_algorithm\":%u,\"abort_pending\":%d,\"verify_peer\":true,\"peer_signature_prefs_explicit\":true,\"hello_retry_request\":%d,\"chain_entries\":8,\"chain_der_bytes\":%zu,\"cold_contexts_tls_bytes\":%zu,\"warm_contexts_tls_bytes\":%zu,\"setup_joint_peak_bytes\":%zu,\"tls_bytes\":%zu,\"tls_record_bytes\":%zu,\"joint_bytes\":%zu,\"joint_peak_bytes\":%zu}\n",count,version,group,(unsigned)group_id,auth_nid,(unsigned)signature,abort_pending,hrr,8*(size_t)der_bytes,cold_context_bytes,context_bytes,setup_peak,(size_t)tls_memory.live,(size_t)tls_buffer_memory.live,(size_t)total.live,(size_t)total.peak);
  assert(total.live==tls_memory.live+tls_buffer_memory.live);
  if (!abort_pending) for (size_t i=0; i<count; ++i) {
    bio_finish(&pairs[i]);
    assert(SSL_get_group_id(pairs[i].client)==group_id && SSL_get_peer_signature_algorithm(pairs[i].client)==signature);
    assert(SSL_get_verify_result(pairs[i].client)==X509_V_OK && !SSL_get0_chain(pairs[i].server));
    assert(SSL_used_hello_retry_request(pairs[i].client)==hrr);
  }
  for (size_t i=0; i<count; ++i) { SSL_free(pairs[i].client); SSL_free(pairs[i].server); }
  assert(tls_memory.live==warm+context_bytes && !tls_buffer_memory.live);
  contexts_free(&contexts);
  assert(tls_memory.live==warm && total.live==warm);
  printf("{\"kind\":\"tls_crypto_storage\",\"phase\":\"closed\",\"connections\":%zu,\"tls_version\":%d,\"group\":\"%s\",\"auth_nid\":%d,\"abort_pending\":%d,\"joint_bytes\":%zu}\n",count,version,group,auth_nid,abort_pending,(size_t)total.live);
  tls_memory.aggregate=tls_buffer_memory.aggregate=NULL;
  free(pairs);
}
typedef struct {
  size_t calls,max_chain,joint_live_max;
  int expected_depth,error;
} CaObservation;
static CaObservation ca_observation;
static int ca_observe(int ok, X509_STORE_CTX *ctx) {
  assert(X509_VERIFY_PARAM_get_depth(X509_STORE_CTX_get0_param(ctx))==ca_observation.expected_depth);
  size_t length=sk_X509_num(X509_STORE_CTX_get0_chain(ctx));
  if (length>ca_observation.max_chain) ca_observation.max_chain=length;
  size_t live=tls_memory.live+tls_buffer_memory.live;
  if (live>ca_observation.joint_live_max) ca_observation.joint_live_max=live;
  ca_observation.calls++;
  if (!ok) ca_observation.error=X509_STORE_CTX_get_error(ctx);
  return ok;
}
static void ca_extension(X509 *cert, int nid, const char *value) {
  X509_EXTENSION *extension=X509V3_EXT_nconf_nid(NULL,NULL,nid,value);
  assert(extension && X509_add_ext(cert,extension,-1)==1);
  X509_EXTENSION_free(extension);
}
typedef struct { size_t length,dns_names; int error; } CaPath;

static void check_dns_names(X509 *leaf, size_t count) {
  size_t base=tls_memory.live;
  GENERAL_NAMES *empty=sk_GENERAL_NAME_new_null();
  assert(empty);
  size_t header=tls_memory.live-base-4*sizeof(void *);
  sk_GENERAL_NAME_free(empty);
  GENERAL_NAMES *names=X509_get_ext_d2i(leaf,NID_subject_alt_name,NULL,NULL);
  assert(names && sk_GENERAL_NAME_num(names)==count);
  size_t capacity=4;
  while (capacity<=count) capacity*=2;
  size_t expected=header+capacity*sizeof(void *)+count*(sizeof(GENERAL_NAME)+sizeof(ASN1_STRING)+11);
  assert(tls_memory.live==base+expected);
  GENERAL_NAMES_free(names);
  assert(tls_memory.live==base);
}

static size_t ca_configure(Contexts *contexts, CaPath path) {
  size_t length=path.length;
  EVP_PKEY *key=SSL_CTX_get0_privatekey(contexts->server);
  assert(key);
  X509 **certs=calloc(length,sizeof(*certs));
  assert(certs);
  size_t peer_der_bytes=0;
  for (size_t i=length; i-->0;) {
    X509 *cert=certs[i]=X509_new();
    assert(cert && X509_set_version(cert,2)==1 && ASN1_INTEGER_set(X509_get_serialNumber(cert),(long)i+1)==1);
    assert(X509_gmtime_adj(X509_get_notBefore(cert),0) && X509_gmtime_adj(X509_get_notAfter(cert),3600));
    assert(X509_set_pubkey(cert,key)==1);
    char name[32];
    int n=snprintf(name,sizeof(name),"chain-%zu",i);
    assert(n>0 && (size_t)n<sizeof(name));
    assert(X509_NAME_add_entry_by_txt(X509_get_subject_name(cert),"CN",MBSTRING_ASC,(const uint8_t *)name,-1,-1,0)==1);
    X509 *issuer=i+1==length ? cert : certs[i+1];
    assert(X509_set_issuer_name(cert,X509_get_subject_name(issuer))==1);
    ca_extension(cert,NID_basic_constraints,i ? "critical,CA:TRUE" : "critical,CA:FALSE");
    ca_extension(cert,NID_key_usage,i ? "critical,keyCertSign,cRLSign" : "critical,digitalSignature,keyEncipherment");
    if (i) ca_extension(cert,NID_name_constraints,"critical,permitted;DNS:.test");
    else {
      ca_extension(cert,NID_ext_key_usage,"serverAuth");
      // Keep each DNS name ten bytes long and put the match last.
      size_t stride=sizeof("DNS:chain.test");
      char *names=malloc(path.dns_names*stride);
      assert(names);
      for (size_t j=0; j+1<path.dns_names; ++j) {
        assert(snprintf(names+j*stride,stride+1,"DNS:n%04zu.test,",j)==(int)stride);
      }
      memcpy(names+(path.dns_names-1)*stride,"DNS:chain.test",stride);
      ca_extension(cert,NID_subject_alt_name,names);
      free(names);
      check_dns_names(cert,path.dns_names);
    }
    assert(X509_sign(cert,key,EVP_sha256())>0);
    int der_bytes=i2d_X509(cert,NULL);
    assert(der_bytes>0);
    if (i+1<length) peer_der_bytes+=(size_t)der_bytes;
  }
  assert(SSL_CTX_use_certificate(contexts->server,certs[0])==1 && SSL_CTX_check_private_key(contexts->server)==1);
  for (size_t i=1; i+1<length; ++i) assert(SSL_CTX_add1_chain_cert(contexts->server,certs[i])==1);
  assert(X509_STORE_add_cert(SSL_CTX_get_cert_store(contexts->client),certs[length-1])==1);
  for (size_t i=0; i<length; ++i) X509_free(certs[i]);
  free(certs);
  return peer_der_bytes;
}
static void ca_reject(BioPair *p, int expected_error) {
  for (size_t turn=0; turn<10000; ++turn) {
    int result=SSL_do_handshake(p->client);
    assert(result<=0);
    int error=SSL_get_error(p->client,result);
    if (error==SSL_ERROR_SSL) {
      assert(SSL_get_verify_result(p->client)==expected_error);
      ERR_clear_error();
      return;
    }
    assert(error==SSL_ERROR_WANT_READ || error==SSL_ERROR_WANT_WRITE);
    bio_result(p->server,SSL_do_handshake(p->server));
  }
  assert(0 && "expected verification failure");
}
static void ca_snapshot(size_t count, CaPath path, int version, const char *phase, size_t der_bytes, size_t context_bytes, size_t setup_peak, NativeMemory *total) {
  assert(total->live==tls_memory.live+tls_buffer_memory.live);
  printf("{\"kind\":\"tls_ca_storage\",\"phase\":\"%s\",\"connections\":%zu,\"path_certificates\":%zu,\"dns_names\":%zu,\"peer_certificates\":%zu,\"tls_version\":%d,\"peer_der_bytes\":%zu,\"warm_contexts_tls_bytes\":%zu,\"setup_joint_peak_bytes\":%zu,\"verify_calls\":%zu,\"verify_chain_max\":%zu,\"verify_callback_joint_live_max\":%zu,\"verify_error\":%d,\"tls_bytes\":%zu,\"tls_record_bytes\":%zu,\"joint_bytes\":%zu,\"joint_peak_bytes\":%zu}\n",phase,count,path.length,path.dns_names,path.length-1,version,der_bytes,context_bytes,setup_peak,ca_observation.calls,ca_observation.max_chain,ca_observation.joint_live_max,ca_observation.error,(size_t)tls_memory.live,(size_t)tls_buffer_memory.live,(size_t)total->live,(size_t)total->peak);
}
static void ca_identity(SSL *client, const char *host) {
  assert(SSL_set1_host(client,host)==1 && SSL_set_tlsext_host_name(client,host)==1);
}
static void bio_ca(size_t count, CaPath path, int version) {
  size_t length=path.length;
  size_t warm=tls_memory.live;
  assert(!tls_buffer_memory.live);
  NativeMemory total={.live=warm,.peak=warm,.fail_after=SIZE_MAX};
  tls_memory.aggregate=tls_buffer_memory.aggregate=&total;
  Contexts contexts=bio_contexts(version);
  SSL_CTX_set_verify(contexts.client,SSL_VERIFY_PEER,ca_observe);
  size_t der_bytes=ca_configure(&contexts,path);
  size_t message_bytes=der_bytes+3+3*(length-1);
  if (version==TLS1_3_VERSION) message_bytes+=1+2*(length-1);
  assert(message_bytes<=SSL_CTX_get_max_cert_list(contexts.client));
  BioPair prepare=bio_pair(&contexts);
  // Warm shared key/store caches even when the measured path exceeds the default depth.
  SSL_set_verify_depth(prepare.client,(int)length);
  ca_identity(prepare.client,"chain.test");
  ca_observation=(CaObservation){.expected_depth=(int)length};
  bio_finish(&prepare);
  assert(SSL_get_verify_result(prepare.client)==X509_V_OK && ca_observation.max_chain==length);
  SSL_free(prepare.client); SSL_free(prepare.server);
  size_t context_bytes=tls_memory.live-warm,setup_peak=total.peak;
  total.peak=total.live;
  ca_observation=(CaObservation){.expected_depth=100};
  BioPair *pairs=calloc(count,sizeof(*pairs));
  assert(pairs);
  for (size_t i=0; i<count; ++i) {
    pairs[i]=bio_pair(&contexts);
    ca_identity(pairs[i].client,path.error==X509_V_ERR_HOSTNAME_MISMATCH ? "other.test" : "chain.test");
    bio_block(&pairs[i],length-1);
  }
  ca_snapshot(count,path,version,"blocked",der_bytes,context_bytes,setup_peak,&total);
  for (size_t i=0; i<count; ++i) {
    if (path.error) ca_reject(&pairs[i],path.error);
    else {
      bio_finish(&pairs[i]);
      assert(SSL_get_verify_result(pairs[i].client)==X509_V_OK && !SSL_get0_chain(pairs[i].server));
    }
  }
  assert(ca_observation.max_chain==(length>102 ? 102 : length));
  assert(ca_observation.error==path.error);
  assert(ca_observation.calls==count*(path.error ? 1 : length));
  assert(ca_observation.joint_live_max>0 && ca_observation.joint_live_max<=total.peak);
  ca_snapshot(count,path,version,path.error ? "rejected" : "verified",der_bytes,context_bytes,setup_peak,&total);
  for (size_t i=0; i<count; ++i) { SSL_free(pairs[i].client); SSL_free(pairs[i].server); }
  assert(tls_memory.live==warm+context_bytes && !tls_buffer_memory.live);
  contexts_free(&contexts);
  assert(tls_memory.live==warm && total.live==warm);
  ca_snapshot(count,path,version,"closed",der_bytes,context_bytes,setup_peak,&total);
  tls_memory.aggregate=tls_buffer_memory.aggregate=NULL;
  free(pairs);
}
static void bn_workspace(void) {
  size_t warm=tls_memory.live;
  BN_CTX *ctx=BN_CTX_new();
  assert(ctx);
  size_t base=tls_memory.live;
  // Cross both vectors' first growth boundary, then reuse the same high water.
  for (int pass=0; pass<2; ++pass) {
    size_t calls=tls_memory.calls;
    for (size_t i=0; i<17; ++i) {
      BN_CTX_start(ctx);
      tls_memory.peak=tls_memory.live;
      BIGNUM *bn=BN_CTX_get(ctx);
      assert(bn && BN_is_zero(bn));
      if (!pass && i==16) assert(tls_memory.peak==tls_memory.live+16*sizeof(BIGNUM *));
      assert(BN_set_bit(bn,2047));
      tls_memory.peak=tls_memory.live;
      assert(BN_set_bit(bn,16383));
      assert(tls_memory.peak==tls_memory.live+(pass ? 0 : 256));
    }
    for (size_t i=0; i<17; ++i) BN_CTX_end(ctx);
    assert(tls_memory.live==base+32*(sizeof(size_t)+sizeof(BIGNUM *))+17*(sizeof(BIGNUM)+2048));
    if (pass) assert(tls_memory.calls==calls);
  }
  BN_CTX_free(ctx);
  assert(tls_memory.live==warm);
}

enum signature_action { SIGN_MESSAGE, REJECT_MESSAGE, VERIFY_MESSAGE };

static size_t signature_workspace(EVP_PKEY *key, uint16_t algorithm, enum signature_action action,
                                  uint8_t *signature, size_t *len) {
  static const uint8_t message[]="listener signing workspace";
  size_t base=tls_memory.live;
  tls_memory.peak=base;
  EVP_MD_CTX md;
  EVP_MD_CTX_init(&md);
  EVP_PKEY_CTX *op;
  const EVP_MD *digest=SSL_get_signature_algorithm_digest(algorithm);
  if (action==SIGN_MESSAGE) {
    *len=EVP_PKEY_size(key);
    assert(EVP_DigestSignInit(&md,&op,digest,NULL,key)==1);
  } else {
    assert(EVP_DigestVerifyInit(&md,&op,digest,NULL,key)==1);
  }
  if (SSL_is_signature_algorithm_rsa_pss(algorithm)) {
    assert(EVP_PKEY_CTX_set_rsa_padding(op,RSA_PKCS1_PSS_PADDING)==1);
    assert(EVP_PKEY_CTX_set_rsa_pss_saltlen(op,RSA_PSS_SALTLEN_DIGEST)==1);
  }
  if (action==SIGN_MESSAGE) {
    assert(EVP_DigestSign(&md,signature,len,message,sizeof(message)-1)==1);
    assert(*len && *len<=(size_t)EVP_PKEY_size(key));
  } else {
    size_t message_len=sizeof(message)-1-(action==REJECT_MESSAGE);
    assert(EVP_DigestVerify(&md,signature,*len,message,message_len)==(action==VERIFY_MESSAGE));
    ERR_clear_error();
  }
  EVP_MD_CTX_cleanup(&md);
  return tls_memory.peak-base;
}

static void certificate_workspace(int nid, uint16_t algorithm) {
  size_t warm=tls_memory.live;
  SSL_CTX *ctx=context_new(1);
  if (nid!=NID_rsaEncryption) bio_certificate(ctx,nid);
  EVP_PKEY *private_key=SSL_CTX_get0_privatekey(ctx);
  assert(private_key);
  size_t before=tls_memory.live;
  size_t signature_len;
  uint8_t *signature=malloc(EVP_PKEY_size(private_key));
  assert(signature);
  size_t first_peak=signature_workspace(private_key,algorithm,SIGN_MESSAGE,signature,&signature_len);
  size_t after=tls_memory.live;
  size_t repeat_peak=signature_workspace(private_key,algorithm,SIGN_MESSAGE,signature,&signature_len);
  assert(after>=before && tls_memory.live==after);
  X509 *source=SSL_CTX_get0_certificate(ctx);
  int len=i2d_X509(source,NULL);
  assert(len>0);
  uint8_t *der;
  CRYPTO_BUFFER *buf=CRYPTO_BUFFER_alloc(&der,(size_t)len);
  assert(buf && i2d_X509(source,&der)==len);
  SSL_CTX_free(ctx);

  size_t base=tls_memory.live;
  tls_memory.peak=base;
  X509 *cert=X509_parse_from_buffer(buf);
  assert(cert);
  size_t parsed=tls_memory.live,parse_peak=tls_memory.peak;
  tls_memory.peak=parsed;
  uint32_t flags=X509_get_extension_flags(cert);
  assert(!(flags&EXFLAG_INVALID));
  size_t cached=tls_memory.live,cache_peak=tls_memory.peak,calls=tls_memory.calls;
  assert(X509_get_extension_flags(cert)==flags && tls_memory.calls==calls);
  EVP_PKEY *key=X509_get0_pubkey(cert);
  assert(key);
  EVP_PKEY_CTX *op=EVP_PKEY_CTX_new(key,NULL);
  assert(op);
  size_t wrapper=tls_memory.live-cached;
  EVP_PKEY_CTX_free(op);
  assert(tls_memory.live==cached);
  tls_memory.peak=cached;
  assert(X509_verify(cert,key)==1);
  size_t verified=tls_memory.live,verify_peak=tls_memory.peak;
  assert(X509_verify(cert,key)==1 && tls_memory.live==verified);
  size_t reject_peak=signature_workspace(key,algorithm,REJECT_MESSAGE,signature,&signature_len);
  assert(tls_memory.live==verified);
  size_t accept_peak=signature_workspace(key,algorithm,VERIFY_MESSAGE,signature,&signature_len);
  assert(tls_memory.live==verified);
  free(signature);
  if (nid==NID_ED25519) {
    assert(first_peak==wrapper && repeat_peak==wrapper && reject_peak==wrapper && accept_peak==wrapper);
  } else if (EVP_PKEY_id(key)==EVP_PKEY_EC) {
    size_t word=sizeof(BN_ULONG),scalar=(EVP_PKEY_bits(key)+7)/8;
    size_t fixed=2*wrapper+sizeof(ECDSA_SIG)+2*sizeof(BIGNUM);
    size_t sign=fixed+2*((scalar+word-1)/word)*word;
    assert(first_peak==sign && repeat_peak==sign);
    size_t verify=fixed+signature_len-6+2*(word-1)+3*signature_len;
    assert(reject_peak<=verify && accept_peak<=verify);
  }
  printf("{\"kind\":\"tls_certificate_workspace\",\"auth_nid\":%d,\"der_bytes\":%d,\"buffer_bytes\":%zu,\"parse_live\":%zu,\"parse_peak\":%zu,\"extensions_live\":%zu,\"extensions_peak\":%zu,\"pkey_ctx_bytes\":%zu,\"verify_live\":%zu,\"verify_peak\":%zu,\"signature_algorithm\":%u,\"sign_live\":%zu,\"sign_peak\":%zu,\"repeat_sign_peak\":%zu,\"signature_bytes\":%zu,\"reject_peak\":%zu,\"accept_peak\":%zu}\n",
         nid,len,base-warm,parsed-base,parse_peak-base,cached-parsed,cache_peak-parsed,
         wrapper,verified-cached,verify_peak-cached,(unsigned)algorithm,after-before,first_peak,repeat_peak,signature_len,reject_peak,accept_peak);
  CRYPTO_BUFFER_free(buf);
  X509_free(cert);
  assert(tls_memory.live==warm);
}

int main(void) {
  assert(setvbuf(stdout,NULL,_IOLBF,0)==0);
  aggregate_check();
  memset(payload,0xa5,sizeof(payload));
  uint8_t entropy[32];
  assert(RAND_bytes(entropy,sizeof(entropy))==1);
  size_t warm=tls_memory.live;
  printf("{\"kind\":\"metadata\",\"ngtcp2\":\"%s\",\"tls_global_baseline_bytes\":%zu,\"receive_profile\":\"DoQ client bidi_local/server bidi_remote 65537; other directions zero\",\"clock\":\"native expiry with virtual timestamps\",\"tls_record_buffer_tracking\":true,\"bio_write_capacity\":1024,\"bio_fixture_in_tls_bytes\":true,\"joint_peer_bidi_credit\":128,\"joint_tls_contexts\":2,\"resumed_stream_matrix\":true,\"per_exchange_data_loss\":true,\"static_payload_bytes\":%zu,\"joint_peak_scope\":\"allocation events for ngtcp2, TLS override and unique response backing; excludes fixture arrays, stack, allocator headers and RSS\"}\n",ngtcp2_version(0)->version_str,warm,sizeof(payload));
  pacing_deadline();
  assert(tls_memory.live==warm);
  connection(0);
  assert(tls_memory.live==warm);
  tls_memory.peak=warm;
  connection(1);
  assert(tls_memory.live==warm);
  control_flight();
  assert(tls_memory.live==warm);
  abort_connection(0);
  assert(tls_memory.live==warm);
  abort_connection(1);
  assert(tls_memory.live==warm);
  const struct { int server,uni; } forbidden[]={{0,1},{1,0},{1,1}};
  for (size_t i=0; i<sizeof(forbidden)/sizeof(forbidden[0]); ++i) {
    for (uint64_t offset=0; offset<=8192; offset+=8192) {
      invalid_stream(forbidden[i].server,forbidden[i].uni,offset);
      assert(tls_memory.live==warm);
    }
  }
  const size_t shapes[][2]={{1,1},{64,64},{1,128},{64,128},{2,256},{64,256}};
  const size_t sizes[]={1024,65537};
  for (int resume=0; resume<=1; ++resume) {
    for (size_t i=0; i<sizeof(shapes)/sizeof(shapes[0]); ++i) for (size_t j=0; j<sizeof(sizes)/sizeof(sizes[0]); ++j) {
      joint_connections(shapes[i][0],shapes[i][1],sizes[j],0,0,resume);
      assert(tls_memory.live==warm);
    }
    joint_connections(1,128,65537,1,0,resume);
    joint_connections(64,128,65537,1,0,resume);
    joint_connections(2,256,65537,1,0,resume);
    joint_connections(64,256,65537,1,0,resume);
    joint_connections(1,2,65537,0,1,resume);
    joint_connections(64,128,65537,0,1,resume);
    joint_connections(1,2,65537,1,1,resume);
    joint_connections(64,128,65537,1,1,resume);
  }
  session_history(0);
  session_history(1);
  const size_t handshakes[]={1,64},chains[]={1,64};
  for (size_t i=0; i<sizeof(handshakes)/sizeof(*handshakes); ++i) for (size_t j=0; j<sizeof(chains)/sizeof(*chains); ++j) {
    for (int abort_pending=0; abort_pending<=1; ++abort_pending) joint_handshakes(handshakes[i],chains[j],abort_pending);
    const int versions[]={TLS1_2_VERSION,TLS1_3_VERSION};
    for (size_t v=0; v<sizeof(versions)/sizeof(*versions); ++v) for (int abort_pending=0; abort_pending<=1; ++abort_pending) bio_handshakes(handshakes[i],chains[j],versions[v],abort_pending);
  }
  const struct { int nid; uint16_t signature; int min_version; } auth[]={
    {NID_rsaEncryption,SSL_SIGN_RSA_PSS_RSAE_SHA256,TLS1_2_VERSION},
    {NID_X9_62_prime256v1,SSL_SIGN_ECDSA_SECP256R1_SHA256,TLS1_2_VERSION},
    {NID_secp384r1,SSL_SIGN_ECDSA_SECP384R1_SHA384,TLS1_2_VERSION},
    {NID_secp521r1,SSL_SIGN_ECDSA_SECP521R1_SHA512,TLS1_2_VERSION},
    {NID_ED25519,SSL_SIGN_ED25519,TLS1_2_VERSION},
    {NID_ML_DSA_44,SSL_SIGN_ML_DSA_44,TLS1_3_VERSION},
    {NID_ML_DSA_65,SSL_SIGN_ML_DSA_65,TLS1_3_VERSION},
    {NID_ML_DSA_87,SSL_SIGN_ML_DSA_87,TLS1_3_VERSION},
  };
  const char *groups[]={"X25519MLKEM768","X25519","P-256","P-384"};
  const int versions[]={TLS1_2_VERSION,TLS1_3_VERSION};
  for (size_t a=0; a<sizeof(auth)/sizeof(*auth); ++a) for (size_t g=0; g<sizeof(groups)/sizeof(*groups); ++g) for (size_t v=0; v<sizeof(versions)/sizeof(*versions); ++v) {
    if (versions[v]==TLS1_2_VERSION && g==0) continue;
    if (versions[v]<auth[a].min_version) continue;
    for (size_t c=0; c<sizeof(handshakes)/sizeof(*handshakes); ++c) for (int abort_pending=0; abort_pending<=1; ++abort_pending) bio_crypto(handshakes[c],versions[v],groups[g],auth[a].nid,auth[a].signature,abort_pending);
  }
  const CaPath paths[]={
    {2,1,X509_V_OK},{8,1,X509_V_OK},{102,1,X509_V_OK},{103,1,X509_V_ERR_CERT_CHAIN_TOO_LONG},
    {8,256,X509_V_OK},{8,256,X509_V_ERR_HOSTNAME_MISMATCH},
  };
  for (size_t c=0; c<sizeof(handshakes)/sizeof(*handshakes); ++c) {
    for (size_t p=0; p<sizeof(paths)/sizeof(*paths); ++p) {
      for (size_t v=0; v<sizeof(versions)/sizeof(*versions); ++v) {
        bio_ca(handshakes[c],paths[p],versions[v]);
      }
    }
  }
  bn_workspace();
  for (size_t a=0; a<sizeof(auth)/sizeof(*auth); ++a) certificate_workspace(auth[a].nid,auth[a].signature);
  return 0;
}

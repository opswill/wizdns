// Linux x86_64 GNU request sizes. Link the same archives as the listener.
#include "ssl/internal.h"
#include "crypto/bytestring/internal.h"
#include "crypto/evp/internal.h"
#include "crypto/fipsmodule/bn/internal.h"
#include "crypto/fipsmodule/ec/internal.h"
#include "crypto/x509/internal.h"
#include <cstdio>
#include <openssl/rand.h>
#include <openssl/rsa.h>

#ifdef NDEBUG
#error This ledger requires assertions
#endif

using namespace bssl;
extern "C" size_t tls_live(), tls_peak(), OPENSSL_memory_get_size(void *);
extern "C" void tls_reset_peak();

static void exchange(SSL_CTX *ctx, uint16_t group) {
  UniquePtr<SSL> client(SSL_new(ctx));
  assert(client);
  SSL_set_connect_state(client.get());
  auto *hs = FromOpaque(client.get())->s3->hs.get();
  hs->max_version = TLS1_3_VERSION;
  const size_t base = tls_live();
  tls_reset_peak();
  assert(ssl_setup_key_shares(hs, 0));
  assert(hs->key_shares.size() == 2 && hs->key_share_bytes.size() == 1256);
  assert(OPENSSL_memory_get_size(hs->key_share_bytes.data()) == 2376);
  assert(tls_live() == base + 10232 && tls_peak() == base + 11380);

  const bool retry = group == SSL_GROUP_SECP256R1 || group == SSL_GROUP_SECP384R1;
  const size_t field = group == SSL_GROUP_SECP384R1 ? 48 : 32;
  const size_t scalar = sizeof(BIGNUM) + field;
  if (retry) {
    tls_reset_peak();
    assert(ssl_setup_key_shares(hs, group));
    assert(hs->key_shares.size() == 1 && tls_peak() == base + 10232);
    assert(tls_live() == base + 32 + scalar + 128);
  }

  CBS shares, pub;
  CBS_init(&shares, hs->key_share_bytes.data(), hs->key_share_bytes.size());
  uint16_t id;
  do {
    assert(CBS_get_u16(&shares, &id) && CBS_get_u16_length_prefixed(&shares, &pub));
  } while (id != group);

  const size_t before = tls_live();
  tls_reset_peak();
  Array<uint8_t> secret, ciphertext, received;
  uint8_t alert = 0;
  {
    auto key = SSLKeyShare::Create(group);
    ScopedCBB out;
    assert(key);
    assert(CBB_init(out.get(), 32));
    assert(key->Encap(out.get(), &secret, &alert, Span(CBS_data(&pub), CBS_len(&pub))));
    assert(CBBFinishArray(out.get(), &ciphertext));
  }
  const size_t server_peak = tls_peak() - before;
  const size_t backing = OPENSSL_memory_get_size(ciphertext.data());
  assert(tls_live() == before + backing + secret.size());
  const size_t decap = secret.size() + (retry ? 2 * sizeof(EC_POINT) + scalar : 0);
  if (retry) {
    assert(server_peak == 32 + scalar + backing + decap);
    ssl_done_writing_client_hello(hs);
  } else {
    assert(server_peak == (group == SSL_GROUP_X25519 ? 104 : 11144));
  }

  uint8_t wire[4 + 1120];
  CBB ext;
  CBB_init_fixed(&ext, wire, sizeof(wire));
  assert(CBB_add_u16(&ext, group) && CBB_add_u16(&ext, ciphertext.size()));
  assert(CBB_add_bytes(&ext, ciphertext.data(), ciphertext.size()));
  CBS contents;
  CBS_init(&contents, wire, CBB_len(&ext));
  hs->new_session.reset(FromOpaque(SSL_SESSION_new(ctx)));
  assert(hs->new_session);
  const size_t client_base = tls_live();
  tls_reset_peak();
  assert(ssl_ext_key_share_parse_serverhello(hs, &received, &alert, &contents));
  assert(tls_peak() == client_base + decap);
  assert(received.size() == secret.size() && !memcmp(received.data(), secret.data(), secret.size()));
  assert(hs->key_shares.empty() && hs->key_share_bytes.size() == (retry ? 0 : 1256));
  printf("group=%u server_peak=%zu ciphertext_capacity=%zu client_decap_peak=%zu\n",
         unsigned(group), server_peak, backing, decap);
}

// Isolate the three Montgomery contexts from the surrounding signature.
static size_t montgomery(const RSA *key, size_t words) {
  const size_t base = tls_live();
  UniquePtr<BN_CTX> ctx(BN_CTX_new());
  assert(ctx);
  const size_t ctx_bytes = tls_live() - base;
  const BIGNUM *n = RSA_get0_n(key);
  tls_reset_peak();
  UniquePtr<BN_MONT_CTX> modulus(BN_MONT_CTX_new_for_modulus(n, ctx.get()));
  assert(modulus && modulus->RR.dmax == int(2 * words + 1));
  const size_t public_bytes = sizeof(BN_MONT_CTX) + (n->width + 2 * words + 1) * sizeof(BN_ULONG);
  const size_t div_peak = tls_peak() - base;
  const size_t fixed = ctx_bytes + 16 * (sizeof(size_t) + sizeof(BIGNUM *));
  assert(div_peak <= public_bytes + fixed + 4 * sizeof(BIGNUM) +
                     5 * (2 * words + 3) * sizeof(BN_ULONG));
  ctx.reset();
  assert(tls_live() == base + public_bytes);
  size_t total = public_bytes;
  printf("mont_n=%zu mont_n_peak=%zu\n", public_bytes, div_peak);
  for (auto prime : {RSA_get0_p(key), RSA_get0_q(key)}) {
    const size_t before = tls_live();
    ctx.reset(BN_CTX_new());
    assert(ctx);
    tls_reset_peak();
    UniquePtr<BN_MONT_CTX> factor(BN_MONT_CTX_new_consttime(prime, ctx.get()));
    assert(factor && factor->RR.dmax == factor->N.width);
    const size_t held = sizeof(BN_MONT_CTX) + (prime->width + factor->N.width) * sizeof(BN_ULONG);
    const size_t peak = tls_peak() - before;
    assert(peak <= held + fixed + sizeof(BIGNUM) + 3 * factor->N.width * sizeof(BN_ULONG));
    ctx.reset();
    assert(tls_live() == before + held);
    total += held;
    printf("factor=%zu factor_peak=%zu\n", held, peak);
  }
  return total;
}

static void shared_key(SSL_CTX *ctx) {
  RSA *key = EVP_PKEY_get0_RSA(SSL_CTX_get0_privatekey(ctx));
  assert(key);
  auto words = [](const BIGNUM *bn) { return (BN_num_bits(bn) + BN_BITS2 - 1) / BN_BITS2; };
  const int n = words(RSA_get0_n(key)), p = words(RSA_get0_p(key)), q = words(RSA_get0_q(key));
  const size_t limbs = std::max(n, RSA_get0_d(key)->width) + std::max(p, RSA_get0_dmp1(key)->width) +
                       std::max(q, RSA_get0_dmq1(key)->width) + p;
  const size_t base = tls_live();
  const size_t retained = montgomery(key, n) + 4 * sizeof(BIGNUM) + limbs * sizeof(BN_ULONG);
  assert(tls_live() == base);
  for (int i = 0; i < 2; ++i) {
    UniquePtr<SSL> ssl(SSL_new(ctx));
    assert(ssl && EVP_PKEY_get0_RSA(SSL_get_privatekey(ssl.get())) == key);
    const size_t before = tls_live();
    uint8_t digest[32] = {}, signature[256];
    size_t len;
    tls_reset_peak();
    assert(RSA_sign_pss_mgf1(key, &len, signature, sizeof(signature), digest, sizeof(digest),
                             EVP_sha256(), nullptr, RSA_PSS_SALTLEN_DIGEST));
    assert(len == sizeof(signature));
    printf("sign=%d retained=%zu peak=%zu\n", i + 1, tls_live() - before, tls_peak() - before);
    ssl.reset();
    assert(tls_live() == base + retained);
  }
}

// Keep the same attributes and vary only how they are grouped into RDNs.
static void name_workspace(bool together) {
  UniquePtr<X509_NAME> source(X509_NAME_new());
  assert(source);
  constexpr size_t count = 8;
  uint8_t value[64];
  memset(value, 0xe9, sizeof(value));
  for (size_t i = 0; i < count; ++i) {
    value[0] = uint8_t(0xf8 - i);
    assert(X509_NAME_add_entry_by_NID(source.get(), NID_organizationalUnitName,
                                      V_ASN1_T61STRING, value, sizeof(value), -1,
                                      together && i ? -1 : 0));
  }
  const uint8_t *der;
  size_t len;
  assert(X509_NAME_get0_der(source.get(), &der, &len));
  CBS input;
  CBS_init(&input, der, len);
  X509Name name;
  const size_t base = tls_live();
  tls_reset_peak();
  assert(x509_parse_name(&input, &name) && !CBS_len(&input));
  auto *cache = name.cache.load();
  assert(cache && cache->der.size() == len && cache->canon.size() <= 2 * len);
  const size_t raw = OPENSSL_memory_get_size(cache->der.data());
  const size_t canon = OPENSSL_memory_get_size(cache->canon.data());
  assert(raw <= 2 * len && canon <= 4 * len);
  const size_t oid = OBJ_length(OBJ_nid2obj(NID_organizationalUnitName));
  const size_t entry = sizeof(X509NameEntry) + sizeof(ASN1_OBJECT) + oid + sizeof(value) + 1;
  const size_t held = OPENSSL_memory_get_size(name.entries.get()) + 16 * sizeof(void *) +
                      count * entry + sizeof(X509NameCache) + raw + canon;
  assert(tls_live() == base + held);
  CBS sets, rdn;
  CBS_init(&sets, cache->canon.data(), cache->canon.size());
  assert(CBS_get_asn1(&sets, &rdn, CBS_ASN1_SET));
  if (together) {
    assert(!CBS_len(&sets));
    assert(tls_peak() == tls_live() + CBS_len(&rdn) + count * sizeof(CBS));
  } else {
    assert(CBS_len(&sets) && tls_peak() <= tls_live() + canon / 2);
  }
  printf("rdns=%zu der=%zu canonical=%zu retained=%zu peak=%zu\n",
         together ? size_t{1} : count, len, cache->canon.size(), held, tls_peak() - base);
}

// P-224 compressed points use BN_mod_sqrt. See docs/listener-tls-memory.md.
static size_t p224_sqrt_workspace() {
  const size_t base = tls_live();
  UniquePtr<BN_CTX> ctx(BN_CTX_new());
  assert(ctx);
  constexpr size_t n = (224 + BN_BITS2 - 1) / BN_BITS2;
  constexpr size_t slot = (2 * n + 3) * sizeof(BN_ULONG);
  return tls_live() - base + 32 * sizeof(BIGNUM *) + 16 * sizeof(size_t) +
         17 * (sizeof(BIGNUM) + slot) + std::max(16 * sizeof(BIGNUM *), slot) +
         2 * sizeof(BIGNUM) + sizeof(BN_MONT_CTX) + 4 * n * sizeof(BN_ULONG);
}

static void public_key_workspace(EVP_PKEY *key, bool compressed = false) {
  ScopedCBB der;
  assert(CBB_init(der.get(), 64));
  if (compressed) {
    assert(EVP_marshal_public_key_with_ec_point_format(der.get(), key, POINT_CONVERSION_COMPRESSED));
  } else {
    assert(EVP_marshal_public_key(der.get(), key));
  }
  const size_t sqrt_heap = compressed && EVP_PKEY_bits(key) == 224 ? p224_sqrt_workspace() : 0;
  const size_t len = CBB_len(der.get());
  const auto algorithms = GetDefaultEVPAlgorithms();
  const size_t base = tls_live();
  size_t fields = 0;
  for (size_t count : {size_t{0}, algorithms.size()}) {
    CBS input;
    CBS_init(&input, CBB_data(der.get()), len);
    X509Pubkey parsed;
    tls_reset_peak();
    assert(x509_parse_public_key(&input, &parsed, Span(algorithms.data(), count)));
    const size_t peak = tls_peak() - base;
    assert(!CBS_len(&input) && parsed.public_key.get()->length > 0);
    size_t decoded = sizeof(EvpPkey), temporary = 0;
    if (!count) {
      assert(!parsed.pkey);
      fields = tls_live() - base;
    } else {
      assert(parsed.pkey && EVP_PKEY_cmp(parsed.pkey.get(), key) == 1);
      decoded += OPENSSL_memory_get_size(FromOpaque(parsed.pkey.get())->pkey);
      if (EVP_PKEY_id(key) == EVP_PKEY_RSA) {
        const RSA *rsa = EVP_PKEY_get0_RSA(parsed.pkey.get());
        const size_t limbs = RSA_get0_n(rsa)->width + RSA_get0_e(rsa)->width;
        decoded += 2 * sizeof(BIGNUM) + limbs * sizeof(BN_ULONG);
      } else if (EVP_PKEY_id(key) == EVP_PKEY_EC) {
        decoded += sizeof(EC_POINT);
        temporary = std::max(sizeof(EC_POINT), sqrt_heap);
      }
      assert(tls_live() == base + fields + decoded);
    }
    const size_t capacity = std::max(size_t{64}, 2 * len);
    assert(peak <= fields + capacity + std::max(len, decoded + temporary));
    printf("key=%d spki=%zu decoded=%d retained=%zu peak=%zu\n",
           EVP_PKEY_id(key), len, int(bool(parsed.pkey)), tls_live() - base, peak);
  }
  assert(tls_live() == base);
}

// A failed rebuild releases the local chain and leaves the published one intact.
static void certificate_chain(SSL_CTX *ctx) {
  auto *buf = sk_CRYPTO_BUFFER_value(SSL_CTX_get0_chain(ctx), 0);
  assert(buf && CRYPTO_BUFFER_len(buf) > 1);
  UniquePtr<SSLSession> session(FromOpaque(SSL_SESSION_new(ctx)));
  assert(session);
  session->is_server = false;
  session->certs.reset(sk_CRYPTO_BUFFER_new_null());
  auto *certs = session->certs.get();
  const auto cache = session->x509_method->session_cache_objects;
  assert(certs && PushToStack(certs, UpRef(buf)));
  const size_t empty = tls_live();
  assert(cache(session.get()));
  const size_t header = OPENSSL_memory_get_size(session->x509_chain);
  const size_t entry = tls_live() - empty - header - 4 * sizeof(X509 *);
  auto *original = session->x509_peer;
  assert(original && sk_X509_num(session->x509_chain) == 1);
  for (size_t i = 1; i < 7; ++i) assert(PushToStack(certs, UpRef(buf)));
  UniquePtr<CRYPTO_BUFFER> partial(CRYPTO_BUFFER_new(
      CRYPTO_BUFFER_data(buf), CRYPTO_BUFFER_len(buf) - 1, nullptr));
  assert(partial && PushToStack(certs, std::move(partial)));
  const size_t before = tls_live();
  tls_reset_peak();
  assert(!cache(session.get()));
  ERR_clear_error();
  const size_t failed = tls_peak() - before;
  assert(tls_live() == before && session->x509_peer == original);
  assert(failed == header + 8 * sizeof(X509 *) + 7 * entry + OPENSSL_memory_get_size(original));
  assert(sk_X509_num(session->x509_chain) == 1 && sk_CRYPTO_BUFFER_num(certs) == 8);
  CRYPTO_BUFFER_free(sk_CRYPTO_BUFFER_pop(certs));
  assert(PushToStack(certs, UpRef(buf)));
  const size_t retry = tls_live();
  tls_reset_peak();
  assert(cache(session.get()) && sk_X509_num(session->x509_chain) == 8);
  assert(session->x509_peer == sk_X509_value(session->x509_chain, 0));
  const size_t added = tls_live() - retry;
  assert(added == 7 * entry + (16 - 4) * sizeof(X509 *));
  assert(tls_peak() - retry == header + (8 + 16) * sizeof(X509 *) + 8 * entry);
  printf("chain_failed_peak=%zu chain_replaced_live=%zu chain_replaced_peak=%zu\n",
         failed, added, tls_peak() - retry);
}

static size_t client_contexts(bool shared) {
  const size_t base = tls_live();
  UniquePtr<SSL_CTX> clients[64];
  for (auto &ctx : clients) {
    ctx.reset(SSL_CTX_new(TLS_client_method()));
    assert(ctx);
    if (shared && ctx != clients[0]) {
      SSL_CTX_set_cert_store(ctx.get(), X509_STORE_dup_ref(SSL_CTX_get_cert_store(clients[0].get())));
    } else {
      assert(SSL_CTX_load_verify_locations(ctx.get(), "tests/fixtures/tls/server.crt", nullptr));
    }
  }
  return tls_live() - base;
}

int main() {
  uint8_t entropy[32];
  assert(RAND_bytes(entropy, sizeof(entropy)) == 1);
  const size_t warm = tls_live();
  UniquePtr<SSL_CTX> ctx(SSL_CTX_new(TLS_method()));
  assert(ctx);
  for (auto group : {SSL_GROUP_X25519_MLKEM768, SSL_GROUP_X25519,
                     SSL_GROUP_SECP256R1, SSL_GROUP_SECP384R1}) {
    const size_t base = tls_live();
    exchange(ctx.get(), group);
    assert(tls_live() == base);
  }
  assert(SSL_CTX_use_certificate_file(ctx.get(), "tests/fixtures/tls/server.crt", SSL_FILETYPE_PEM));
  assert(SSL_CTX_use_PrivateKey_file(ctx.get(), "tests/fixtures/tls/server.key", SSL_FILETYPE_PEM));
  const size_t configured = tls_live();
  name_workspace(false);
  name_workspace(true);
  public_key_workspace(SSL_CTX_get0_privatekey(ctx.get()));
  for (auto alg : {EVP_pkey_ec_p224(), EVP_pkey_ec_p256(), EVP_pkey_ec_p384(), EVP_pkey_ec_p521(),
                   EVP_pkey_ed25519(), EVP_pkey_x25519(), EVP_pkey_ml_dsa_44(), EVP_pkey_ml_dsa_65(),
                   EVP_pkey_ml_dsa_87(), EVP_pkey_ml_kem_768(), EVP_pkey_ml_kem_1024()}) {
    UniquePtr<EVP_PKEY> key(EVP_PKEY_generate_from_alg(alg));
    assert(key);
    public_key_workspace(key.get());
    if (EVP_PKEY_id(key.get()) == EVP_PKEY_EC) public_key_workspace(key.get(), true);
  }
  certificate_chain(ctx.get());
  const size_t separate = client_contexts(false);
  assert(tls_live() == configured);
  const size_t shared = client_contexts(true);
  assert(shared < separate);
  printf("contexts=64 separate_ca_live=%zu shared_ca_live=%zu\n", separate, shared);
  assert(tls_live() == configured);
  shared_key(ctx.get());
  ctx.reset();
  assert(tls_live() == warm);
}

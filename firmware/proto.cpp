#include "proto.h"
#include <mbedtls/md.h>
#include <mbedtls/ecp.h>
#include <mbedtls/ecdh.h>
#include <esp_random.h>
#include <Curve25519.h>
#include <string.h>
#include "kat.h"

Ops g_ops;
uint8_t g_kd[32];
uint8_t g_ticket[32];

static mbedtls_ecp_group g_grp;
static mbedtls_mpi g_d;
static uint8_t g_priv[32];
int g_x25519_impl = X25519_MBEDTLS;
const char* x25519_impl_name(int impl) { return impl == X25519_CRYPTO ? "crypto" : "mbedtls"; }
static void clamp(uint8_t k[32]) { k[0] &= 248; k[31] &= 127; k[31] |= 64; }
static uint8_t g_ns[16], g_nd[16];
static const mbedtls_md_info_t* g_md;
static bool g_ready = false;

static int rng_cb(void*, unsigned char* out, size_t n) { esp_fill_random(out, n); return 0; }

bool proto_init() {
  mbedtls_ecp_group_init(&g_grp);
  mbedtls_mpi_init(&g_d);
  g_md = mbedtls_md_info_from_type(MBEDTLS_MD_SHA256);
  g_ready = g_md && mbedtls_ecp_group_load(&g_grp, MBEDTLS_ECP_DP_CURVE25519) == 0;
  return g_ready;
}

void H(uint8_t out[32], const uint8_t* key, size_t klen, const uint8_t* msg, size_t mlen) {
  g_ops.hmac++;
  mbedtls_md_hmac(g_md, key, klen, msg, mlen, out);
}

void rand_bytes(uint8_t* p, size_t n) { g_ops.rand++; esp_fill_random(p, n); }

bool x25519_base_mbedtls(uint8_t pub[32]) {
  mbedtls_ecp_point Q; mbedtls_ecp_point_init(&Q);
  size_t olen = 0;
  bool ok = mbedtls_ecp_mul(&g_grp, &Q, &g_d, &g_grp.G, rng_cb, nullptr) == 0 &&
            mbedtls_ecp_point_write_binary(&g_grp, &Q, MBEDTLS_ECP_PF_UNCOMPRESSED, &olen, pub, 32) == 0 && olen == 32;
  mbedtls_ecp_point_free(&Q);
  return ok;
}

bool x25519_var_mbedtls(uint8_t z[32], const uint8_t peer[32]) {
  mbedtls_ecp_point P; mbedtls_ecp_point_init(&P);
  mbedtls_mpi zz; mbedtls_mpi_init(&zz);
  bool ok = mbedtls_ecp_point_read_binary(&g_grp, &P, peer, 32) == 0 &&
            mbedtls_ecdh_compute_shared(&g_grp, &zz, &P, &g_d, rng_cb, nullptr) == 0 &&
            mbedtls_mpi_write_binary_le(&zz, z, 32) == 0;
  mbedtls_ecp_point_free(&P); mbedtls_mpi_free(&zz);
  return ok;
}

bool x25519_base_crypto(uint8_t pub[32]) { return Curve25519::eval(pub, g_priv, nullptr); }

bool x25519_var_crypto(uint8_t z[32], const uint8_t peer[32]) {
  if (!Curve25519::eval(z, g_priv, peer)) return false;
  uint8_t acc = 0; for (int i = 0; i < 32; i++) acc |= z[i];
  return acc != 0;
}

void x25519_priv_import(const uint8_t priv[32]) {
  memcpy(g_priv, priv, 32);
  mbedtls_mpi_read_binary_le(&g_d, priv, 32);
}
void x25519_priv_export(uint8_t priv[32]) { memcpy(priv, g_priv, 32); }

bool x25519_gen(uint8_t pub[32]) {
  g_ops.x25519++;
  if (g_x25519_impl == X25519_MBEDTLS) {
    mbedtls_ecp_point Q; mbedtls_ecp_point_init(&Q);
    size_t olen = 0;
    bool ok = mbedtls_ecdh_gen_public(&g_grp, &g_d, &Q, rng_cb, nullptr) == 0 &&
              mbedtls_ecp_point_write_binary(&g_grp, &Q, MBEDTLS_ECP_PF_UNCOMPRESSED, &olen, pub, 32) == 0 && olen == 32;
    mbedtls_ecp_point_free(&Q);
    if (ok) mbedtls_mpi_write_binary_le(&g_d, g_priv, 32);
    return ok;
  }
  esp_fill_random(g_priv, 32); clamp(g_priv);
  return x25519_base_crypto(pub);
}

bool x25519_set_priv(const uint8_t priv_le[32], uint8_t pub[32]) {
  g_ops.x25519++;
  uint8_t k[32]; memcpy(k, priv_le, 32); clamp(k);
  x25519_priv_import(k);
  return g_x25519_impl == X25519_MBEDTLS ? x25519_base_mbedtls(pub) : x25519_base_crypto(pub);
}

bool x25519_shared(uint8_t z[32], const uint8_t peer[32]) {
  g_ops.x25519++;
  return g_x25519_impl == X25519_MBEDTLS ? x25519_var_mbedtls(z, peer) : x25519_var_crypto(z, peer);
}

void hkdf_wrap_sk(uint8_t kwrap[32], uint8_t sk[32], const uint8_t ns[16], const uint8_t nd[16], const uint8_t z[32]) {
  static const uint8_t INFO[8] = {'w', 'r', 'a', 'p', '-', 's', 'e', 's'};
  uint8_t salt[32], prk[32], buf[48];
  memcpy(salt, ns, 16); memcpy(salt + 16, nd, 16);
  H(prk, salt, 32, z, 32);
  memcpy(buf, INFO, 8); buf[8] = 1;
  H(kwrap, prk, 32, buf, 9);
  memcpy(buf, kwrap, 32); memcpy(buf + 32, INFO, 8); buf[40] = 2;
  H(sk, prk, 32, buf, 41);
}

void dev_build_msg3(uint8_t msg3[96], const uint8_t ns[16], const uint8_t nd[16], const uint8_t x_pub[32], Phases* ph) {
  uint8_t in[1 + 16 + 16 + 32 + 32], mac[32];
  uint32_t t0 = cyc();
  in[0] = 3; memcpy(in + 1, ns, 16); memcpy(in + 17, nd, 16); memcpy(in + 33, x_pub, 32); memcpy(in + 65, g_ticket, 32);
  H(mac, g_kd, 32, in, sizeof(in));
  memcpy(msg3, g_ticket, 32); memcpy(msg3 + 32, nd, 16); memcpy(msg3 + 48, x_pub, 32); memcpy(msg3 + 80, mac, 16);
  memcpy(g_ns, ns, 16); memcpy(g_nd, nd, 16);
  if (ph) ph->tag3 = cyc() - t0;
}

void dev_new_session(uint8_t msg3[96], const uint8_t ns[16], Phases* ph) {
  uint8_t nd[16], x_pub[32];
  uint32_t t0 = cyc();
  rand_bytes(nd, 16);
  x25519_gen(x_pub);
  g_ops.rand++;
  if (ph) ph->keygen = cyc() - t0;
  dev_build_msg3(msg3, ns, nd, x_pub, ph);
}

bool dev_on_msg4(const uint8_t m4[80], uint8_t sk[32], Phases* ph) {
  uint8_t in[1 + 16 + 16 + 32 + 32 + 32], mac[32], z[32], kwrap[32], next[32];
  uint32_t t0 = cyc();
  in[0] = 4; memcpy(in + 1, g_ns, 16); memcpy(in + 17, g_nd, 16); memcpy(in + 33, m4, 32); memcpy(in + 65, m4 + 32, 32); memcpy(in + 97, g_ticket, 32);
  H(mac, g_kd, 32, in, sizeof(in));
  uint8_t diff = 0; for (int i = 0; i < 16; i++) diff |= mac[i] ^ m4[64 + i];
  if (ph) ph->tag4 = cyc() - t0;
  if (diff) return false;
  t0 = cyc();
  bool ok = x25519_shared(z, m4);
  if (ph) ph->ecdh = cyc() - t0;
  if (!ok) return false;
  t0 = cyc();
  hkdf_wrap_sk(kwrap, sk, g_ns, g_nd, z);
  if (ph) ph->hkdf = cyc() - t0;
  for (int i = 0; i < 32; i++) next[i] = m4[32 + i] ^ kwrap[i];
  memcpy(g_ticket, next, 32);
  return true;
}

static bool eq(const uint8_t* a, const uint8_t* b, size_t n) { return memcmp(a, b, n) == 0; }

static void hex2bin(const char* h, uint8_t* out, size_t n) {
  for (size_t i = 0; i < n; i++) { char b[3] = {h[2 * i], h[2 * i + 1], 0}; out[i] = (uint8_t)strtoul(b, nullptr, 16); }
}

static void report(const char* impl, const char* name, bool ok, bool* all) {
  Serial.printf("#KAT,%s.%s,%s\n", impl, name, ok ? "ok" : "FAIL"); *all &= ok;
}

static bool selftest_impl(int impl) {
  g_x25519_impl = impl;
  const char* nm = x25519_impl_name(impl);
  bool all = true;
  uint8_t save_kd[32], save_t[32];
  memcpy(save_kd, g_kd, 32); memcpy(save_t, g_ticket, 32);

  uint8_t a_priv[32], a_pub[32], b_pub[32], k[32], pub[32], z[32];
  hex2bin("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a", a_priv, 32);
  hex2bin("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a", a_pub, 32);
  hex2bin("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f", b_pub, 32);
  hex2bin("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742", k, 32);
  bool ok = x25519_set_priv(a_priv, pub) && eq(pub, a_pub, 32);
  report(nm, "rfc7748_public_key", ok, &all);
  ok = x25519_shared(z, b_pub) && eq(z, k, 32);
  report(nm, "rfc7748_shared_secret", ok, &all);
  uint8_t zero[32] = {0};
  ok = !x25519_shared(z, zero);
  report(nm, "low_order_point_rejected", ok, &all);

  memcpy(g_kd, KAT_KD, 32); memcpy(g_ticket, KAT_T, 32);
  uint8_t xpub[32], msg3[96], sk[32];
  ok = x25519_set_priv(KAT_X_PRIV, xpub) && eq(xpub, KAT_MSG3 + 48, 32);
  report(nm, "x25519_public", ok, &all);
  dev_build_msg3(msg3, KAT_NS, KAT_ND, xpub, nullptr);
  report(nm, "msg3", eq(msg3, KAT_MSG3, 96), &all);
  ok = dev_on_msg4(KAT_MSG4, sk, nullptr) && eq(sk, KAT_SK, 32);
  report(nm, "msg4_and_session_key", ok, &all);
  report(nm, "next_ticket", eq(g_ticket, KAT_T2, 32), &all);

  uint8_t bad[80]; memcpy(bad, KAT_MSG4, 80); bad[79] ^= 1; memcpy(g_ticket, KAT_T, 32);
  x25519_set_priv(KAT_X_PRIV, xpub);
  dev_build_msg3(msg3, KAT_NS, KAT_ND, xpub, nullptr);
  ok = !dev_on_msg4(bad, sk, nullptr) && eq(g_ticket, KAT_T, 32);
  report(nm, "forged_msg4_rejected_ticket_kept", ok, &all);

  uint8_t pa[32], pb[32], da[32], db[32], za[32], zb[32];
  x25519_gen(pa); x25519_priv_export(da);
  x25519_gen(pb); x25519_priv_export(db);
  x25519_priv_import(da); bool o1 = x25519_shared(za, pb);
  x25519_priv_import(db); bool o2 = x25519_shared(zb, pa);
  report(nm, "random_dh_agreement", o1 && o2 && eq(za, zb, 32), &all);

  memcpy(g_kd, save_kd, 32); memcpy(g_ticket, save_t, 32);
  return all;
}

static bool selftest_cross() {
  bool all = true; uint8_t priv[32], peer_priv[32], peer_pub[32], m_pub[32], c_pub[32], m_z[32], c_z[32];
  int save = g_x25519_impl;
  for (int t = 0; t < 8; t++) {
    esp_fill_random(priv, 32); clamp(priv); esp_fill_random(peer_priv, 32); clamp(peer_priv);
    x25519_priv_import(peer_priv); x25519_base_mbedtls(peer_pub);
    x25519_priv_import(priv);
    bool a = x25519_base_mbedtls(m_pub) && x25519_base_crypto(c_pub) && eq(m_pub, c_pub, 32);
    bool b = x25519_var_mbedtls(m_z, peer_pub) && x25519_var_crypto(c_z, peer_pub) && eq(m_z, c_z, 32);
    all &= a && b;
  }
  g_x25519_impl = save;
  Serial.printf("#KAT,cross.mbedtls_equals_crypto_8_random_keys,%s\n", all ? "ok" : "FAIL");
  return all;
}

bool proto_selftest() {
  int save = g_x25519_impl;
  bool ok = selftest_impl(X25519_MBEDTLS);
  ok &= selftest_impl(X25519_CRYPTO);
  ok &= selftest_cross();
  g_x25519_impl = save;
  return ok;
}

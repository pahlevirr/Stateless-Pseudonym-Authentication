#pragma once

#include <Arduino.h>
#include <mbedtls/bignum.h>

struct Ops { uint32_t hmac = 0, x25519 = 0, rand = 0; };
extern Ops g_ops;

struct Phases { uint32_t keygen = 0, tag3 = 0, ecdh = 0, hkdf = 0, tag4 = 0; };

static inline uint32_t cyc() { return ESP.getCycleCount(); }

enum { X25519_MBEDTLS = 0, X25519_CRYPTO = 1 };
extern int g_x25519_impl;
const char* x25519_impl_name(int impl);

bool proto_init();
void H(uint8_t out[32], const uint8_t* key, size_t klen, const uint8_t* msg, size_t mlen);
void rand_bytes(uint8_t* p, size_t n);
bool x25519_gen(uint8_t pub[32]);
bool x25519_set_priv(const uint8_t priv_le[32], uint8_t pub[32]);
bool x25519_shared(uint8_t z[32], const uint8_t peer[32]);

void x25519_priv_import(const uint8_t priv_clamped[32]);
void x25519_priv_export(uint8_t priv_clamped[32]);
bool x25519_base_mbedtls(uint8_t pub[32]);
bool x25519_var_mbedtls(uint8_t z[32], const uint8_t peer[32]);
bool x25519_base_crypto(uint8_t pub[32]);
bool x25519_var_crypto(uint8_t z[32], const uint8_t peer[32]);
void hkdf_wrap_sk(uint8_t kwrap[32], uint8_t sk[32], const uint8_t ns[16], const uint8_t nd[16], const uint8_t z[32]);

extern uint8_t g_kd[32];
extern uint8_t g_ticket[32];
void dev_build_msg3(uint8_t msg3[96], const uint8_t ns[16], const uint8_t nd[16], const uint8_t x_pub[32], Phases* ph);
bool dev_on_msg4(const uint8_t m4[80], uint8_t sk[32], Phases* ph);
void dev_new_session(uint8_t msg3[96], const uint8_t ns[16], Phases* ph);
bool proto_selftest();

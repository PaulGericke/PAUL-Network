#pragma once
#include <openssl/evp.h>
struct Curve25519 {
  static bool eval(uint8_t r[32], const uint8_t s[32], const uint8_t x[32]) {
    EVP_PKEY *a = EVP_PKEY_new_raw_private_key(EVP_PKEY_X25519, nullptr, s, 32);
    EVP_PKEY *b = EVP_PKEY_new_raw_public_key(EVP_PKEY_X25519, nullptr, x, 32);
    EVP_PKEY_CTX *c = EVP_PKEY_CTX_new(a, nullptr); size_t l = 32;
    bool ok = EVP_PKEY_derive_init(c) == 1 && EVP_PKEY_derive_set_peer(c, b) == 1 && EVP_PKEY_derive(c, r, &l) == 1;
    EVP_PKEY_CTX_free(c); EVP_PKEY_free(a); EVP_PKEY_free(b); return ok; }
};

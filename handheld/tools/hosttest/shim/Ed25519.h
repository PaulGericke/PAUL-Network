#pragma once
#include <openssl/evp.h>
struct Ed25519 {
  static void derivePublicKey(uint8_t pub[32], const uint8_t priv[32]) {
    EVP_PKEY *k = EVP_PKEY_new_raw_private_key(EVP_PKEY_ED25519, nullptr, priv, 32); size_t l = 32;
    EVP_PKEY_get_raw_public_key(k, pub, &l); EVP_PKEY_free(k); }
  static void sign(uint8_t sig[64], const uint8_t priv[32], const uint8_t *, const void *m, size_t n) {
    EVP_PKEY *k = EVP_PKEY_new_raw_private_key(EVP_PKEY_ED25519, nullptr, priv, 32);
    EVP_MD_CTX *c = EVP_MD_CTX_new(); size_t l = 64;
    EVP_DigestSignInit(c, nullptr, nullptr, nullptr, k); EVP_DigestSign(c, sig, &l, (const uint8_t *)m, n);
    EVP_MD_CTX_free(c); EVP_PKEY_free(k); }
  static bool verify(const uint8_t sig[64], const uint8_t pub[32], const void *m, size_t n) {
    EVP_PKEY *k = EVP_PKEY_new_raw_public_key(EVP_PKEY_ED25519, nullptr, pub, 32);
    EVP_MD_CTX *c = EVP_MD_CTX_new();
    EVP_DigestVerifyInit(c, nullptr, nullptr, nullptr, k);
    bool ok = EVP_DigestVerify(c, sig, 64, (const uint8_t *)m, n) == 1;
    EVP_MD_CTX_free(c); EVP_PKEY_free(k); return ok; }
};

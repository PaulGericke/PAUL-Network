#pragma once
#include <openssl/evp.h>
#include <vector>
class ChaChaPoly {
  uint8_t k[32], iv[12]; std::vector<uint8_t> aad; EVP_CIPHER_CTX *c = nullptr; int enc = -1;
  void start(int e) { if (c) return; enc = e; c = EVP_CIPHER_CTX_new(); int l;
    EVP_CipherInit_ex(c, EVP_chacha20_poly1305(), nullptr, k, iv, e);
    if (!aad.empty()) EVP_CipherUpdate(c, nullptr, &l, aad.data(), aad.size()); }
 public:
  ~ChaChaPoly() { clear(); }
  bool setKey(const uint8_t *key, size_t) { memcpy(k, key, 32); return true; }
  bool setIV(const uint8_t *v, size_t) { memcpy(iv, v, 12); return true; }
  void addAuthData(const void *d, size_t n) { aad.insert(aad.end(), (const uint8_t *)d, (const uint8_t *)d + n); }
  void encrypt(uint8_t *o, const uint8_t *i, size_t n) { start(1); int l; EVP_CipherUpdate(c, o, &l, i, n); }
  void decrypt(uint8_t *o, const uint8_t *i, size_t n) { start(0); int l; EVP_CipherUpdate(c, o, &l, i, n); }
  void computeTag(void *t, size_t n) { start(1); int l; uint8_t f[16]; EVP_CipherFinal_ex(c, f, &l);
    EVP_CIPHER_CTX_ctrl(c, EVP_CTRL_AEAD_GET_TAG, n, t); }
  bool checkTag(const void *t, size_t n) { start(0); int l; uint8_t f[16];
    EVP_CIPHER_CTX_ctrl(c, EVP_CTRL_AEAD_SET_TAG, n, (void *)t); return EVP_CipherFinal_ex(c, f, &l) == 1; }
  void clear() { if (c) EVP_CIPHER_CTX_free(c); c = nullptr; aad.clear(); }
};

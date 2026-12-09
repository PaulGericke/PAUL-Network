#pragma once
#include <openssl/evp.h>
template <int N> class ShaT {
  EVP_MD_CTX *c = EVP_MD_CTX_new();
 public:
  ~ShaT() { EVP_MD_CTX_free(c); }
  void reset() { EVP_DigestInit_ex(c, N == 32 ? EVP_sha256() : EVP_sha512(), nullptr); }
  void update(const void *d, size_t n) { EVP_DigestUpdate(c, d, n); }
  void finalize(void *o, size_t n) { unsigned char t[64]; unsigned l; EVP_DigestFinal_ex(c, t, &l); memcpy(o, t, n); }
};
typedef ShaT<32> SHA256;

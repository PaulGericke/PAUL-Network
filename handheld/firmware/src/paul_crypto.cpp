#include "paul_crypto.h"
#include <string.h>
#include <Crypto.h>
#include <SHA256.h>
#include <SHA512.h>
#include <Ed25519.h>
#include <Curve25519.h>
#include <ChaChaPoly.h>
#include "mbedtls/bignum.h"

namespace pc {

void sha256(const uint8_t *data, size_t len, uint8_t out[32]) {
  SHA256 h; h.reset(); h.update(data, len); h.finalize(out, 32);
}

void sha512(const uint8_t *data, size_t len, uint8_t out[64]) {
  SHA512 h; h.reset(); h.update(data, len); h.finalize(out, 64);
}

void nodeId(const uint8_t pub[32], uint8_t out[8]) {
  uint8_t h[32]; sha256(pub, 32, h); memcpy(out, h, 8);
}

void toHex(const uint8_t *b, size_t n, char *out) {
  static const char *d = "0123456789abcdef";
  for (size_t i = 0; i < n; i++) { out[2 * i] = d[b[i] >> 4]; out[2 * i + 1] = d[b[i] & 15]; }
  out[2 * n] = 0;
}

static int hv(char c) {
  if (c >= '0' && c <= '9') return c - '0';
  if (c >= 'a' && c <= 'f') return c - 'a' + 10;
  if (c >= 'A' && c <= 'F') return c - 'A' + 10;
  return -1;
}

bool fromHex(const char *s, uint8_t *out, size_t n) {
  for (size_t i = 0; i < n; i++) {
    int a = hv(s[2 * i]), b = (a < 0) ? -1 : hv(s[2 * i + 1]);
    if (a < 0 || b < 0) return false;
    out[i] = (a << 4) | b;
  }
  return true;
}

void identityFromSeed(const uint8_t seed[32], Identity &id) {
  memcpy(id.seed, seed, 32);
  Ed25519::derivePublicKey(id.pub, id.seed);
  nodeId(id.pub, id.id);
  toHex(id.id, 8, id.idHex);
}

void sign(const Identity &id, const uint8_t *msg, size_t len, uint8_t sig[64]) {
  Ed25519::sign(sig, id.seed, id.pub, msg, len);
}

bool verify(const uint8_t pub[32], const uint8_t *msg, size_t len, const uint8_t sig[64]) {
  return Ed25519::verify(sig, pub, msg, len);
}

// Ed25519-Public (Edwards y) -> X25519 u = (1+y)/(1-y) mod p  (wie messenger.x25519_public)
bool edPubToX25519(const uint8_t ed[32], uint8_t x[32]) {
  uint8_t yb[32]; memcpy(yb, ed, 32); yb[31] &= 0x7F;
  mbedtls_mpi p, y, num, den, inv, u;
  mbedtls_mpi_init(&p); mbedtls_mpi_init(&y); mbedtls_mpi_init(&num);
  mbedtls_mpi_init(&den); mbedtls_mpi_init(&inv); mbedtls_mpi_init(&u);
  bool ok = false;
  do {
    if (mbedtls_mpi_lset(&p, 1)) break;
    if (mbedtls_mpi_shift_l(&p, 255)) break;
    if (mbedtls_mpi_sub_int(&p, &p, 19)) break;
    if (mbedtls_mpi_read_binary_le(&y, yb, 32)) break;
    if (mbedtls_mpi_cmp_mpi(&y, &p) >= 0 || mbedtls_mpi_cmp_int(&y, 1) == 0) break;
    if (mbedtls_mpi_add_int(&num, &y, 1)) break;
    if (mbedtls_mpi_mod_mpi(&num, &num, &p)) break;
    if (mbedtls_mpi_lset(&den, 1)) break;
    if (mbedtls_mpi_sub_mpi(&den, &den, &y)) break;
    if (mbedtls_mpi_mod_mpi(&den, &den, &p)) break;
    if (mbedtls_mpi_inv_mod(&inv, &den, &p)) break;
    if (mbedtls_mpi_mul_mpi(&u, &num, &inv)) break;
    if (mbedtls_mpi_mod_mpi(&u, &u, &p)) break;
    if (mbedtls_mpi_write_binary_le(&u, x, 32)) break;
    ok = true;
  } while (0);
  mbedtls_mpi_free(&p); mbedtls_mpi_free(&y); mbedtls_mpi_free(&num);
  mbedtls_mpi_free(&den); mbedtls_mpi_free(&inv); mbedtls_mpi_free(&u);
  return ok;
}

static void hmacSha256(const uint8_t *key, size_t keyLen, const uint8_t *a, size_t aLen,
                       const uint8_t *b, size_t bLen, uint8_t out[32]) {
  uint8_t k0[64] = {0};
  if (keyLen > 64) sha256(key, keyLen, k0); else memcpy(k0, key, keyLen);
  uint8_t pad[64], inner[32];
  SHA256 h;
  for (int i = 0; i < 64; i++) pad[i] = k0[i] ^ 0x36;
  h.reset(); h.update(pad, 64); h.update(a, aLen); if (bLen) h.update(b, bLen); h.finalize(inner, 32);
  for (int i = 0; i < 64; i++) pad[i] = k0[i] ^ 0x5c;
  h.reset(); h.update(pad, 64); h.update(inner, 32); h.finalize(out, 32);
}

void hkdfSha256(const uint8_t *salt, size_t saltLen, const uint8_t *ikm, size_t ikmLen,
                const uint8_t *info, size_t infoLen, uint8_t out[32]) {
  uint8_t prk[32];
  hmacSha256(salt, saltLen, ikm, ikmLen, nullptr, 0, prk);
  uint8_t one = 0x01;
  hmacSha256(prk, 32, info, infoLen, &one, 1, out);  // T(1), 32 Byte reichen
}

bool pairKey(const Identity &me, const uint8_t peerPub[32], uint8_t key[32]) {
  // eigener X25519-Schlüssel = SHA-512(seed)[:32] (geclampt, wie libsodium)
  uint8_t h[64]; sha512(me.seed, 32, h);
  uint8_t s[32]; memcpy(s, h, 32);
  s[0] &= 248; s[31] &= 127; s[31] |= 64;
  uint8_t xpeer[32], shared[32];
  if (!edPubToX25519(peerPub, xpeer)) return false;
  if (!Curve25519::eval(shared, s, xpeer)) return false;
  uint8_t peerId[8]; nodeId(peerPub, peerId);
  uint8_t info[14 + 16];
  memcpy(info, "paul-messenger", 14);
  const uint8_t *lo = me.id, *hi = peerId;
  if (memcmp(me.id, peerId, 8) > 0) { lo = peerId; hi = me.id; }
  memcpy(info + 14, lo, 8); memcpy(info + 22, hi, 8);
  hkdfSha256((const uint8_t *)"PAUL-PM3-v1", 11, shared, 32, info, sizeof(info), key);
  memset(s, 0, 32); memset(h, 0, 64); memset(shared, 0, 32);
  return true;
}

void aeadEncrypt(const uint8_t key[32], const uint8_t nonce[12], const uint8_t *aad, size_t aadLen,
                 const uint8_t *pt, size_t len, uint8_t *out) {
  ChaChaPoly c;
  c.setKey(key, 32); c.setIV(nonce, 12); c.addAuthData(aad, aadLen);
  if (len) c.encrypt(out, pt, len);
  c.computeTag(out + len, 16);
  c.clear();
}

bool aeadDecrypt(const uint8_t key[32], const uint8_t nonce[12], const uint8_t *aad, size_t aadLen,
                 const uint8_t *in, size_t inLen, uint8_t *pt) {
  if (inLen < 16) return false;
  size_t len = inLen - 16;
  ChaChaPoly c;
  c.setKey(key, 32); c.setIV(nonce, 12); c.addAuthData(aad, aadLen);
  if (len) c.decrypt(pt, in, len);
  bool ok = c.checkTag(in + len, 16);
  c.clear();
  if (!ok && len) memset(pt, 0, len);
  return ok;
}

static const char B64[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

size_t b64encode(const uint8_t *in, size_t n, char *out) {
  size_t o = 0;
  for (size_t i = 0; i < n; i += 3) {
    uint32_t v = in[i] << 16 | (i + 1 < n ? in[i + 1] << 8 : 0) | (i + 2 < n ? in[i + 2] : 0);
    out[o++] = B64[(v >> 18) & 63]; out[o++] = B64[(v >> 12) & 63];
    out[o++] = i + 1 < n ? B64[(v >> 6) & 63] : '=';
    out[o++] = i + 2 < n ? B64[v & 63] : '=';
  }
  out[o] = 0;
  return o;
}

int b64decode(const char *in, uint8_t *out, size_t max) {
  uint32_t v = 0; int bits = 0; size_t o = 0;
  for (; *in && *in != '='; in++) {
    const char *p = strchr(B64, *in);
    if (!p || !*in) { if (*in == '\n' || *in == '\r' || *in == ' ') continue; return -1; }
    v = (v << 6) | (p - B64); bits += 6;
    if (bits >= 8) { bits -= 8; if (o >= max) return -1; out[o++] = (v >> bits) & 0xFF; }
  }
  return (int)o;
}

}  // namespace pc

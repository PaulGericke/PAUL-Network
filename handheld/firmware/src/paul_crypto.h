#pragma once
#include <stdint.h>
#include <stddef.h>

// Krypto exakt wie node/messenger.py + node/protocol.py:
//   Node-ID   = SHA-256(Ed25519-Public)[:8]
//   Paarschl. = HKDF-SHA256(X25519(ed->x(priv), ed->x(peerPub)), salt "PAUL-PM3-v1",
//               info "paul-messenger" + sort(idA, idB))
//   PM3       = ChaCha20-Poly1305, Nonce = SHA-256(Header)[:12], AAD = Header

struct Identity {
  uint8_t seed[32];   // Ed25519-Privatschlüssel (Seed), verlässt das Gerät nie
  uint8_t pub[32];
  uint8_t id[8];
  char idHex[17];
};

namespace pc {
void sha256(const uint8_t *data, size_t len, uint8_t out[32]);
void sha512(const uint8_t *data, size_t len, uint8_t out[64]);
void nodeId(const uint8_t pub[32], uint8_t out[8]);
void identityFromSeed(const uint8_t seed[32], Identity &id);
void sign(const Identity &id, const uint8_t *msg, size_t len, uint8_t sig[64]);
bool verify(const uint8_t pub[32], const uint8_t *msg, size_t len, const uint8_t sig[64]);
bool edPubToX25519(const uint8_t ed[32], uint8_t x[32]);
bool pairKey(const Identity &me, const uint8_t peerPub[32], uint8_t key[32]);
void hkdfSha256(const uint8_t *salt, size_t saltLen, const uint8_t *ikm, size_t ikmLen,
                const uint8_t *info, size_t infoLen, uint8_t out[32]);
// out = ciphertext || tag(16)
void aeadEncrypt(const uint8_t key[32], const uint8_t nonce[12], const uint8_t *aad, size_t aadLen,
                 const uint8_t *pt, size_t len, uint8_t *out);
bool aeadDecrypt(const uint8_t key[32], const uint8_t nonce[12], const uint8_t *aad, size_t aadLen,
                 const uint8_t *in, size_t inLen /* incl. tag */, uint8_t *pt);
void toHex(const uint8_t *b, size_t n, char *out);
bool fromHex(const char *s, uint8_t *out, size_t n);
size_t b64encode(const uint8_t *in, size_t n, char *out);
int b64decode(const char *in, uint8_t *out, size_t max);
}  // namespace pc

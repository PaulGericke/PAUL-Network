#pragma once
// mbedtls_mpi-Teilmenge auf OpenSSL BIGNUM abgebildet (nur Host-Test)
#include <openssl/bn.h>
#include <algorithm>
typedef struct { BIGNUM *b; } mbedtls_mpi;
typedef long mbedtls_mpi_sint;
static BN_CTX *bnctx() { static BN_CTX *c = BN_CTX_new(); return c; }
static inline void mbedtls_mpi_init(mbedtls_mpi *x) { x->b = BN_new(); }
static inline void mbedtls_mpi_free(mbedtls_mpi *x) { BN_free(x->b); }
static inline int mbedtls_mpi_lset(mbedtls_mpi *x, mbedtls_mpi_sint v) { BN_set_word(x->b, v); return 0; }
static inline int mbedtls_mpi_shift_l(mbedtls_mpi *x, size_t n) { return !BN_lshift(x->b, x->b, n); }
static inline int mbedtls_mpi_sub_int(mbedtls_mpi *x, const mbedtls_mpi *a, mbedtls_mpi_sint v) { BN_copy(x->b, a->b); return !BN_sub_word(x->b, v); }
static inline int mbedtls_mpi_add_int(mbedtls_mpi *x, const mbedtls_mpi *a, mbedtls_mpi_sint v) { BN_copy(x->b, a->b); return !BN_add_word(x->b, v); }
static inline int mbedtls_mpi_read_binary_le(mbedtls_mpi *x, const unsigned char *b, size_t n) { return !BN_lebin2bn(b, n, x->b); }
static inline int mbedtls_mpi_write_binary_le(const mbedtls_mpi *x, unsigned char *b, size_t n) { return BN_bn2lebinpad(x->b, b, n) < 0; }
static inline int mbedtls_mpi_cmp_mpi(const mbedtls_mpi *a, const mbedtls_mpi *b) { return BN_cmp(a->b, b->b); }
static inline int mbedtls_mpi_cmp_int(const mbedtls_mpi *a, mbedtls_mpi_sint v) { BIGNUM *t = BN_new(); BN_set_word(t, v); int r = BN_cmp(a->b, t); BN_free(t); return r; }
static inline int mbedtls_mpi_sub_mpi(mbedtls_mpi *x, const mbedtls_mpi *a, const mbedtls_mpi *b) { return !BN_sub(x->b, a->b, b->b); }
static inline int mbedtls_mpi_mul_mpi(mbedtls_mpi *x, const mbedtls_mpi *a, const mbedtls_mpi *b) { return !BN_mul(x->b, a->b, b->b, bnctx()); }
static inline int mbedtls_mpi_mod_mpi(mbedtls_mpi *x, const mbedtls_mpi *a, const mbedtls_mpi *m) { return !BN_nnmod(x->b, a->b, m->b, bnctx()); }
static inline int mbedtls_mpi_inv_mod(mbedtls_mpi *x, const mbedtls_mpi *a, const mbedtls_mpi *m) { return BN_mod_inverse(x->b, a->b, m->b, bnctx()) == nullptr; }

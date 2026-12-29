/* SPDX-License-Identifier: Apache-2.0
 * rec_crypto.h - Pure C11 Cryptographic Primitives for PaeoniaOS Recovery:
 *   - SHA-256, HMAC-SHA256, PBKDF2-HMAC-SHA256 (RFC 2898 / 6070)
 *   - IEEE 802.3 CRC32 & Constant-Time Memory Comparison
 *   - Zero-Heap RSA-4096 PKCS#1 v1.5 & PSS (SHA-256 / MGF1) Verifier
 */
#ifndef PAEONIAOS_REC_CRYPTO_H
#define PAEONIAOS_REC_CRYPTO_H

#include <stddef.h>
#include <stdint.h>

#define REC_SHA256_LEN    32U
#define REC_RSA4096_BYTES 512U
#define REC_RSA4096_LIMBS 128U

typedef struct {
    uint32_t state[8];
    uint64_t bitlen;
    uint8_t buf[64];
    size_t buflen;
} rec_sha256_ctx_t;

typedef struct {
    uint32_t n[REC_RSA4096_LIMBS];
    uint32_t rr[REC_RSA4096_LIMBS];
    uint32_t n0_inv;
    uint32_t e;
} rec_rsa4096_pub_t;

void rec_sha256_init(rec_sha256_ctx_t *ctx);
void rec_sha256_update(rec_sha256_ctx_t *ctx, const uint8_t *data, size_t len);
void rec_sha256_final(rec_sha256_ctx_t *ctx, uint8_t out[REC_SHA256_LEN]);
void rec_sha256_oneshot(const uint8_t *data, size_t len, uint8_t out[REC_SHA256_LEN]);

void rec_hmac_sha256(const uint8_t *key, size_t key_len,
                     const uint8_t *msg, size_t msg_len,
                     uint8_t out[REC_SHA256_LEN]);

int rec_pbkdf2_hmac_sha256(const uint8_t *pw, size_t pw_len,
                           const uint8_t *salt, size_t salt_len,
                           uint32_t iterations,
                           uint8_t *dk_out, size_t dk_len);

uint32_t rec_crc32_update(uint32_t crc_prev, const uint8_t *data, size_t len);
uint32_t rec_crc32_ieee(const uint8_t *data, size_t len);
int rec_ct_memeq(const uint8_t *a, const uint8_t *b, size_t len);
void rec_hex_encode(const uint8_t *in, size_t len, char *out_hex);
int rec_hex_decode(const char *hex, uint8_t *out, size_t out_len);

int rec_rsa4096_parse_pub_der(const uint8_t *der, size_t der_len,
                              rec_rsa4096_pub_t *out);
int rec_rsa4096_verify_pkcs1v15_sha256(const rec_rsa4096_pub_t *pub,
                                       const uint8_t digest[32],
                                       const uint8_t sig[REC_RSA4096_BYTES]);
int rec_rsa4096_verify_pss_sha256(const rec_rsa4096_pub_t *pub,
                                  const uint8_t digest[32],
                                  const uint8_t sig[REC_RSA4096_BYTES]);

#endif

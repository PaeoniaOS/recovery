/* SPDX-License-Identifier: Apache-2.0
 * rec_crypto.c - Pure C11 SHA-256, HMAC-SHA256, PBKDF2-HMAC-SHA256, CRC32 & RSA-4096.
 */
#include "rec_crypto.h"

#include <string.h>

static const uint32_t K256[64] = {
    0x428a2f98U, 0x71374491U, 0xb5c0fbcfU, 0xe9b5dba5U,
    0x3956c25bU, 0x59f111f1U, 0x923f82a4U, 0xab1c5ed5U,
    0xd807aa98U, 0x12835b01U, 0x243185beU, 0x550c7dc3U,
    0x72be5d74U, 0x80deb1feU, 0x9bdc06a7U, 0xc19bf174U,
    0xe49b69c1U, 0xefbe4786U, 0x0fc19dc6U, 0x240ca1ccU,
    0x2de92c6fU, 0x4a7484aaU, 0x5cb0a9dcU, 0x76f988daU,
    0x983e5152U, 0xa831c66dU, 0xb00327c8U, 0xbf597fc7U,
    0xc6e00bf3U, 0xd5a79147U, 0x06ca6351U, 0x14292967U,
    0x27b70a85U, 0x2e1b2138U, 0x4d2c6dfcU, 0x53380d13U,
    0x650a7354U, 0x766a0abbU, 0x81c2c92eU, 0x92722c85U,
    0xa2bfe8a1U, 0xa81a664bU, 0xc24b8b70U, 0xc76c51a3U,
    0xd192e819U, 0xd6990624U, 0xf40e3585U, 0x106aa070U,
    0x19a4c116U, 0x1e376c08U, 0x2748774cU, 0x34b0bcb5U,
    0x391c0cb3U, 0x4ed8aa4aU, 0x5b9cca4fU, 0x682e6ff3U,
    0x748f82eeU, 0x78a5636fU, 0x84c87814U, 0x8cc70208U,
    0x90befffaU, 0xa4506cebU, 0xbef9a3f7U, 0xc67178f2U
};

static inline uint32_t rotr32(uint32_t x, unsigned int n) {
    return (x >> n) | (x << (32U - n));
}

static void secure_wipe(void *ptr, size_t len) {
    volatile uint8_t *vp = (volatile uint8_t *)ptr;
    for (size_t i = 0; i < len; ++i) vp[i] = 0;
}

static void sha256_transform(rec_sha256_ctx_t *ctx, const uint8_t block[64]) {
    uint32_t w[64];
    for (int i = 0; i < 16; ++i) {
        w[i] = ((uint32_t)block[i * 4] << 24) |
               ((uint32_t)block[i * 4 + 1] << 16) |
               ((uint32_t)block[i * 4 + 2] << 8) |
               ((uint32_t)block[i * 4 + 3]);
    }
    for (int i = 16; i < 64; ++i) {
        uint32_t s0 = rotr32(w[i - 15], 7) ^ rotr32(w[i - 15], 18) ^ (w[i - 15] >> 3);
        uint32_t s1 = rotr32(w[i - 2], 17) ^ rotr32(w[i - 2], 19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }

    uint32_t a = ctx->state[0];
    uint32_t b = ctx->state[1];
    uint32_t c = ctx->state[2];
    uint32_t d = ctx->state[3];
    uint32_t e = ctx->state[4];
    uint32_t f = ctx->state[5];
    uint32_t g = ctx->state[6];
    uint32_t h = ctx->state[7];

    for (int i = 0; i < 64; ++i) {
        uint32_t S1 = rotr32(e, 6) ^ rotr32(e, 11) ^ rotr32(e, 25);
        uint32_t ch = (e & f) ^ ((~e) & g);
        uint32_t temp1 = h + S1 + ch + K256[i] + w[i];
        uint32_t S0 = rotr32(a, 2) ^ rotr32(a, 13) ^ rotr32(a, 22);
        uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
        uint32_t temp2 = S0 + maj;

        h = g;
        g = f;
        f = e;
        e = d + temp1;
        d = c;
        c = b;
        b = a;
        a = temp1 + temp2;
    }

    ctx->state[0] += a;
    ctx->state[1] += b;
    ctx->state[2] += c;
    ctx->state[3] += d;
    ctx->state[4] += e;
    ctx->state[5] += f;
    ctx->state[6] += g;
    ctx->state[7] += h;
}

void rec_sha256_init(rec_sha256_ctx_t *ctx) {
    ctx->state[0] = 0x6a09e667U;
    ctx->state[1] = 0xbb67ae85U;
    ctx->state[2] = 0x3c6ef372U;
    ctx->state[3] = 0xa54ff53aU;
    ctx->state[4] = 0x510e527fU;
    ctx->state[5] = 0x9b05688cU;
    ctx->state[6] = 0x1f83d9abU;
    ctx->state[7] = 0x5be0cd19U;
    ctx->bitlen = 0;
    ctx->buflen = 0;
}

void rec_sha256_update(rec_sha256_ctx_t *ctx, const uint8_t *data, size_t len) {
    if (!data || len == 0) return;
    ctx->bitlen += (uint64_t)len * 8U;
    size_t idx = 0;
    if (ctx->buflen > 0) {
        size_t need = 64U - ctx->buflen;
        size_t take = len < need ? len : need;
        memcpy(ctx->buf + ctx->buflen, data, take);
        ctx->buflen += take;
        idx += take;
        if (ctx->buflen == 64U) {
            sha256_transform(ctx, ctx->buf);
            ctx->buflen = 0;
        }
    }
    while (idx + 64U <= len) {
        sha256_transform(ctx, data + idx);
        idx += 64U;
    }
    if (idx < len) {
        ctx->buflen = len - idx;
        memcpy(ctx->buf, data + idx, ctx->buflen);
    }
}

void rec_sha256_final(rec_sha256_ctx_t *ctx, uint8_t out[REC_SHA256_LEN]) {
    ctx->buf[ctx->buflen++] = 0x80U;
    if (ctx->buflen > 56U) {
        memset(ctx->buf + ctx->buflen, 0, 64U - ctx->buflen);
        sha256_transform(ctx, ctx->buf);
        ctx->buflen = 0;
    }
    memset(ctx->buf + ctx->buflen, 0, 56U - ctx->buflen);
    for (int i = 0; i < 8; ++i) {
        ctx->buf[56 + i] = (uint8_t)(ctx->bitlen >> (56 - i * 8));
    }
    sha256_transform(ctx, ctx->buf);
    for (int i = 0; i < 8; ++i) {
        out[i * 4]     = (uint8_t)(ctx->state[i] >> 24);
        out[i * 4 + 1] = (uint8_t)(ctx->state[i] >> 16);
        out[i * 4 + 2] = (uint8_t)(ctx->state[i] >> 8);
        out[i * 4 + 3] = (uint8_t)(ctx->state[i]);
    }
}

void rec_sha256_oneshot(const uint8_t *data, size_t len, uint8_t out[REC_SHA256_LEN]) {
    rec_sha256_ctx_t ctx;
    rec_sha256_init(&ctx);
    rec_sha256_update(&ctx, data, len);
    rec_sha256_final(&ctx, out);
}

void rec_hmac_sha256(const uint8_t *key, size_t key_len,
                     const uint8_t *msg, size_t msg_len,
                     uint8_t out[REC_SHA256_LEN]) {
    uint8_t k_block[64];
    uint8_t ipad[64];
    uint8_t opad[64];
    uint8_t inner[REC_SHA256_LEN];

    memset(k_block, 0, sizeof(k_block));
    if (key_len > 64U) {
        rec_sha256_oneshot(key, key_len, k_block);
    } else if (key && key_len > 0) {
        memcpy(k_block, key, key_len);
    }

    for (int i = 0; i < 64; ++i) {
        ipad[i] = k_block[i] ^ 0x36U;
        opad[i] = k_block[i] ^ 0x5cU;
    }

    rec_sha256_ctx_t ctx;
    rec_sha256_init(&ctx);
    rec_sha256_update(&ctx, ipad, sizeof(ipad));
    if (msg && msg_len > 0) {
        rec_sha256_update(&ctx, msg, msg_len);
    }
    rec_sha256_final(&ctx, inner);

    rec_sha256_init(&ctx);
    rec_sha256_update(&ctx, opad, sizeof(opad));
    rec_sha256_update(&ctx, inner, sizeof(inner));
    rec_sha256_final(&ctx, out);

    secure_wipe(k_block, sizeof(k_block));
    secure_wipe(ipad, sizeof(ipad));
    secure_wipe(opad, sizeof(opad));
    secure_wipe(inner, sizeof(inner));
}

int rec_pbkdf2_hmac_sha256(const uint8_t *pw, size_t pw_len,
                           const uint8_t *salt, size_t salt_len,
                           uint32_t iterations,
                           uint8_t *dk_out, size_t dk_len) {
    if ((!pw && pw_len > 0) || (!salt && salt_len > 0) || !dk_out ||
        dk_len == 0 || iterations == 0) {
        return -1;
    }

    /* Precompute inner and outer padded SHA-256 key contexts once */
    uint8_t k_block[64];
    uint8_t ipad[64];
    uint8_t opad[64];
    memset(k_block, 0, sizeof(k_block));
    if (pw_len > 64U) {
        rec_sha256_oneshot(pw, pw_len, k_block);
    } else if (pw && pw_len > 0) {
        memcpy(k_block, pw, pw_len);
    }
    for (int i = 0; i < 64; ++i) {
        ipad[i] = k_block[i] ^ 0x36U;
        opad[i] = k_block[i] ^ 0x5cU;
    }

    rec_sha256_ctx_t base_inner, base_outer;
    rec_sha256_init(&base_inner);
    rec_sha256_update(&base_inner, ipad, 64U);
    rec_sha256_init(&base_outer);
    rec_sha256_update(&base_outer, opad, 64U);

    size_t generated = 0;
    uint32_t block_idx = 1U;
    uint8_t u[32], t[32], inner_hash[32], be_idx[4];

    while (generated < dk_len) {
        be_idx[0] = (uint8_t)(block_idx >> 24);
        be_idx[1] = (uint8_t)(block_idx >> 16);
        be_idx[2] = (uint8_t)(block_idx >> 8);
        be_idx[3] = (uint8_t)(block_idx);

        rec_sha256_ctx_t ic = base_inner;
        if (salt && salt_len > 0) rec_sha256_update(&ic, salt, salt_len);
        rec_sha256_update(&ic, be_idx, 4U);
        rec_sha256_final(&ic, inner_hash);

        rec_sha256_ctx_t oc = base_outer;
        rec_sha256_update(&oc, inner_hash, 32U);
        rec_sha256_final(&oc, u);
        memcpy(t, u, 32U);

        for (uint32_t iter = 1U; iter < iterations; ++iter) {
            ic = base_inner;
            rec_sha256_update(&ic, u, 32U);
            rec_sha256_final(&ic, inner_hash);

            oc = base_outer;
            rec_sha256_update(&oc, inner_hash, 32U);
            rec_sha256_final(&oc, u);

            for (int k = 0; k < 32; ++k) t[k] ^= u[k];
        }

        size_t take = (dk_len - generated < 32U) ? (dk_len - generated) : 32U;
        memcpy(dk_out + generated, t, take);
        generated += take;
        block_idx++;
    }

    secure_wipe(k_block, sizeof(k_block));
    secure_wipe(ipad, sizeof(ipad));
    secure_wipe(opad, sizeof(opad));
    secure_wipe(&base_inner, sizeof(base_inner));
    secure_wipe(&base_outer, sizeof(base_outer));
    secure_wipe(u, sizeof(u));
    secure_wipe(t, sizeof(t));
    secure_wipe(inner_hash, sizeof(inner_hash));
    return 0;
}

uint32_t rec_crc32_update(uint32_t crc_prev, const uint8_t *data, size_t len) {
    uint32_t crc = ~crc_prev;
    for (size_t i = 0; i < len; ++i) {
        crc ^= (uint32_t)data[i];
        for (int b = 0; b < 8; ++b) {
            uint32_t mask = 0U - (crc & 1U);
            crc = (crc >> 1) ^ (0xEDB88320U & mask);
        }
    }
    return ~crc;
}

uint32_t rec_crc32_ieee(const uint8_t *data, size_t len) {
    return rec_crc32_update(0U, data, len);
}

int rec_ct_memeq(const uint8_t *a, const uint8_t *b, size_t len) {
    uint8_t diff = 0;
    for (size_t i = 0; i < len; ++i) {
        diff |= (uint8_t)(a[i] ^ b[i]);
    }
    return diff == 0;
}

void rec_hex_encode(const uint8_t *in, size_t len, char *out_hex) {
    static const char HEX[] = "0123456789abcdef";
    for (size_t i = 0; i < len; ++i) {
        out_hex[i * 2]     = HEX[(in[i] >> 4) & 0x0fU];
        out_hex[i * 2 + 1] = HEX[in[i] & 0x0fU];
    }
    out_hex[len * 2] = '\0';
}

static int hex_nibble(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

int rec_hex_decode(const char *hex, uint8_t *out, size_t out_len) {
    if (!hex || !out) return -1;
    for (size_t i = 0; i < out_len; ++i) {
        int hi = hex_nibble(hex[i * 2]);
        int lo = hex_nibble(hex[i * 2 + 1]);
        if (hi < 0 || lo < 0) return -1;
        out[i] = (uint8_t)((hi << 4) | lo);
    }
    return (hex[out_len * 2] == '\0' || hex[out_len * 2] == '\n' ||
            hex[out_len * 2] == '\r') ? 0 : -1;
}

/* ---------------- RSA-4096 Verifier ---------------- */
#define NLIMBS REC_RSA4096_LIMBS

static uint32_t mont_n0_inv(uint32_t a) {
    uint32_t x = 1;
    for (int i = 0; i < 5; ++i) {
        x = x * (2U - a * x);
    }
    return 0U - x;
}

static int bn_gte(const uint32_t a[NLIMBS], const uint32_t b[NLIMBS]) {
    for (int i = (int)NLIMBS - 1; i >= 0; --i) {
        if (a[i] > b[i]) return 1;
        if (a[i] < b[i]) return 0;
    }
    return 1;
}

static void bn_sub(uint32_t a[NLIMBS], const uint32_t b[NLIMBS]) {
    uint64_t borrow = 0;
    for (size_t i = 0; i < NLIMBS; ++i) {
        uint64_t diff = (uint64_t)a[i] - (uint64_t)b[i] - borrow;
        a[i] = (uint32_t)diff;
        borrow = (diff >> 63) & 1U;
    }
}

static void compute_rr(const uint32_t n[NLIMBS], uint32_t rr[NLIMBS]) {
    uint64_t borrow = 0;
    for (size_t i = 0; i < NLIMBS; ++i) {
        uint64_t diff = 0ULL - (uint64_t)n[i] - borrow;
        rr[i] = (uint32_t)diff;
        borrow = (diff >> 63) & 1U;
    }
    for (int bit = 0; bit < 4096; ++bit) {
        uint32_t carry = 0;
        for (size_t i = 0; i < NLIMBS; ++i) {
            uint32_t next_carry = rr[i] >> 31;
            rr[i] = (rr[i] << 1) | carry;
            carry = next_carry;
        }
        if (carry || bn_gte(rr, n)) {
            bn_sub(rr, n);
        }
    }
}

static void mont_mul(uint32_t out[NLIMBS],
                     const uint32_t a[NLIMBS],
                     const uint32_t b[NLIMBS],
                     const uint32_t n[NLIMBS],
                     uint32_t n0_inv) {
    uint32_t t[NLIMBS + 2];
    memset(t, 0, sizeof(t));

    for (size_t i = 0; i < NLIMBS; ++i) {
        uint64_t carry = 0;
        uint64_t ai = a[i];
        for (size_t j = 0; j < NLIMBS; ++j) {
            uint64_t prod = (uint64_t)t[j] + ai * (uint64_t)b[j] + carry;
            t[j] = (uint32_t)prod;
            carry = prod >> 32;
        }
        uint64_t sum = (uint64_t)t[NLIMBS] + carry;
        t[NLIMBS] = (uint32_t)sum;
        t[NLIMBS + 1] = (uint32_t)(sum >> 32);

        uint32_t m = t[0] * n0_inv;
        carry = ((uint64_t)t[0] + (uint64_t)m * (uint64_t)n[0]) >> 32;
        for (size_t j = 1; j < NLIMBS; ++j) {
            uint64_t prod = (uint64_t)t[j] + (uint64_t)m * (uint64_t)n[j] + carry;
            t[j - 1] = (uint32_t)prod;
            carry = prod >> 32;
        }
        sum = (uint64_t)t[NLIMBS] + carry;
        t[NLIMBS - 1] = (uint32_t)sum;
        t[NLIMBS] = t[NLIMBS + 1] + (uint32_t)(sum >> 32);
        t[NLIMBS + 1] = 0;
    }

    if (t[NLIMBS] != 0 || bn_gte(t, n)) {
        bn_sub(t, n);
    }
    memcpy(out, t, NLIMBS * sizeof(uint32_t));
}

static void be_bytes_to_limbs(const uint8_t in[REC_RSA4096_BYTES], uint32_t out[NLIMBS]) {
    for (size_t i = 0; i < NLIMBS; ++i) {
        size_t off = (NLIMBS - 1U - i) * 4U;
        out[i] = ((uint32_t)in[off] << 24) |
                 ((uint32_t)in[off + 1] << 16) |
                 ((uint32_t)in[off + 2] << 8) |
                 ((uint32_t)in[off + 3]);
    }
}

static void limbs_to_be_bytes(const uint32_t in[NLIMBS], uint8_t out[REC_RSA4096_BYTES]) {
    for (size_t i = 0; i < NLIMBS; ++i) {
        size_t off = (NLIMBS - 1U - i) * 4U;
        out[off]     = (uint8_t)(in[i] >> 24);
        out[off + 1] = (uint8_t)(in[i] >> 16);
        out[off + 2] = (uint8_t)(in[i] >> 8);
        out[off + 3] = (uint8_t)(in[i]);
    }
}

static int rsa4096_public_op(const rec_rsa4096_pub_t *pub,
                             const uint8_t sig[REC_RSA4096_BYTES],
                             uint8_t em[REC_RSA4096_BYTES]) {
    uint32_t s[NLIMBS];
    be_bytes_to_limbs(sig, s);
    if (bn_gte(s, pub->n)) return -1;

    uint32_t base[NLIMBS], acc[NLIMBS], one[NLIMBS], tmp[NLIMBS];
    memset(one, 0, sizeof(one));
    one[0] = 1U;

    mont_mul(base, s, pub->rr, pub->n, pub->n0_inv);
    mont_mul(acc, one, pub->rr, pub->n, pub->n0_inv);

    uint32_t exp = pub->e;
    int top_bit = 31;
    while (top_bit > 0 && ((exp >> top_bit) & 1U) == 0) --top_bit;

    for (int bit = top_bit; bit >= 0; --bit) {
        mont_mul(tmp, acc, acc, pub->n, pub->n0_inv);
        memcpy(acc, tmp, sizeof(acc));
        if ((exp >> bit) & 1U) {
            mont_mul(tmp, acc, base, pub->n, pub->n0_inv);
            memcpy(acc, tmp, sizeof(acc));
        }
    }

    mont_mul(tmp, acc, one, pub->n, pub->n0_inv);
    limbs_to_be_bytes(tmp, em);
    return 0;
}

static int der_read_tlv(const uint8_t *buf, size_t len, size_t *pos,
                        uint8_t want_tag, const uint8_t **val, size_t *vlen) {
    if (*pos + 2 > len) return -1;
    uint8_t tag = buf[(*pos)++];
    if (tag != want_tag) return -1;
    uint8_t lb = buf[(*pos)++];
    size_t out_len = 0;
    if ((lb & 0x80U) == 0) {
        out_len = lb;
    } else {
        size_t nbytes = (size_t)(lb & 0x7FU);
        if (nbytes == 0 || nbytes > 4 || *pos + nbytes > len) return -1;
        for (size_t i = 0; i < nbytes; ++i) {
            out_len = (out_len << 8) | buf[(*pos)++];
        }
    }
    if (out_len > len - *pos) return -1;
    *val = buf + *pos;
    *vlen = out_len;
    *pos += out_len;
    return 0;
}

static int parse_pkcs1_pubkey(const uint8_t *seq, size_t seq_len, rec_rsa4096_pub_t *out) {
    size_t pos = 0;
    const uint8_t *n_bytes = NULL, *e_bytes = NULL;
    size_t n_len = 0, e_len = 0;
    if (der_read_tlv(seq, seq_len, &pos, 0x02, &n_bytes, &n_len) != 0) return -1;
    if (der_read_tlv(seq, seq_len, &pos, 0x02, &e_bytes, &e_len) != 0) return -1;
    if (pos != seq_len) return -1;

    if (n_len == REC_RSA4096_BYTES + 1U && n_bytes[0] == 0x00) {
        n_bytes++;
        n_len--;
    }
    if (n_len != REC_RSA4096_BYTES) return -2;
    if ((n_bytes[0] & 0x80U) == 0) return -3;
    if ((n_bytes[n_len - 1U] & 1U) == 0) return -4;

    while (e_len > 1U && e_bytes[0] == 0x00) {
        e_bytes++;
        e_len--;
    }
    if (e_len == 0 || e_len > 4U) return -5;
    uint32_t e = 0;
    for (size_t i = 0; i < e_len; ++i) e = (e << 8) | e_bytes[i];
    if (e < 3U || (e & 1U) == 0) return -6;

    memset(out, 0, sizeof(*out));
    be_bytes_to_limbs(n_bytes, out->n);
    out->e = e;
    out->n0_inv = mont_n0_inv(out->n[0]);
    compute_rr(out->n, out->rr);
    return 0;
}

int rec_rsa4096_parse_pub_der(const uint8_t *der, size_t der_len,
                              rec_rsa4096_pub_t *out) {
    if (!der || der_len < 64U || !out) return -1;
    size_t pos = 0;
    const uint8_t *outer = NULL;
    size_t outer_len = 0;
    if (der_read_tlv(der, der_len, &pos, 0x30, &outer, &outer_len) != 0) return -1;
    if (pos != der_len || outer_len < 16U) return -1;

    if (outer[0] == 0x02) {
        return parse_pkcs1_pubkey(outer, outer_len, out);
    }

    static const uint8_t kRsaOid[] = {
        0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01
    };
    size_t spos = 0;
    const uint8_t *alg = NULL, *bitstr = NULL;
    size_t alg_len = 0, bitstr_len = 0;
    if (der_read_tlv(outer, outer_len, &spos, 0x30, &alg, &alg_len) != 0) return -2;
    if (der_read_tlv(outer, outer_len, &spos, 0x03, &bitstr, &bitstr_len) != 0) return -3;
    if (spos != outer_len) return -4;
    if (alg_len < sizeof(kRsaOid) || memcmp(alg, kRsaOid, sizeof(kRsaOid)) != 0) return -5;
    if (bitstr_len < 32U || bitstr[0] != 0x00) return -6;

    size_t kpos = 0;
    const uint8_t *inner = NULL;
    size_t inner_len = 0;
    if (der_read_tlv(bitstr + 1, bitstr_len - 1U, &kpos, 0x30, &inner, &inner_len) != 0) return -7;
    if (kpos != bitstr_len - 1U) return -8;
    return parse_pkcs1_pubkey(inner, inner_len, out);
}

int rec_rsa4096_verify_pkcs1v15_sha256(const rec_rsa4096_pub_t *pub,
                                       const uint8_t digest[32],
                                       const uint8_t sig[REC_RSA4096_BYTES]) {
    if (!pub || !digest || !sig) return -1;
    uint8_t em[REC_RSA4096_BYTES];
    if (rsa4096_public_op(pub, sig, em) != 0) return -2;

    static const uint8_t kDigestInfoSha256[19] = {
        0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01,
        0x65, 0x03, 0x04, 0x02, 0x01, 0x05, 0x00, 0x04, 0x20
    };
    uint8_t expected[REC_RSA4096_BYTES];
    size_t ps_len = REC_RSA4096_BYTES - 3U - sizeof(kDigestInfoSha256) - 32U;
    expected[0] = 0x00;
    expected[1] = 0x01;
    memset(expected + 2, 0xFF, ps_len);
    expected[2 + ps_len] = 0x00;
    memcpy(expected + 3 + ps_len, kDigestInfoSha256, sizeof(kDigestInfoSha256));
    memcpy(expected + 3 + ps_len + sizeof(kDigestInfoSha256), digest, 32U);

    return rec_ct_memeq(em, expected, REC_RSA4096_BYTES) ? 0 : -3;
}

static void mgf1_sha256(const uint8_t *seed, size_t seed_len, uint8_t *mask, size_t mask_len) {
    uint8_t ctr[4];
    uint8_t hash[32];
    size_t out_off = 0;
    uint32_t counter = 0;
    while (out_off < mask_len) {
        ctr[0] = (uint8_t)(counter >> 24);
        ctr[1] = (uint8_t)(counter >> 16);
        ctr[2] = (uint8_t)(counter >> 8);
        ctr[3] = (uint8_t)(counter);
        rec_sha256_ctx_t ctx;
        rec_sha256_init(&ctx);
        rec_sha256_update(&ctx, seed, seed_len);
        rec_sha256_update(&ctx, ctr, 4U);
        rec_sha256_final(&ctx, hash);
        size_t take = (mask_len - out_off < 32U) ? (mask_len - out_off) : 32U;
        memcpy(mask + out_off, hash, take);
        out_off += take;
        counter++;
    }
}

int rec_rsa4096_verify_pss_sha256(const rec_rsa4096_pub_t *pub,
                                  const uint8_t digest[32],
                                  const uint8_t sig[REC_RSA4096_BYTES]) {
    if (!pub || !digest || !sig) return -1;
    uint8_t em[REC_RSA4096_BYTES];
    if (rsa4096_public_op(pub, sig, em) != 0) return -2;

    const size_t hlen = 32U;
    const size_t slen = 32U;
    const size_t em_len = REC_RSA4096_BYTES;
    const size_t db_len = em_len - hlen - 1U;

    if (em[em_len - 1U] != 0xBCU) return -3;
    if ((em[0] & 0x80U) != 0) return -4;

    const uint8_t *h = em + db_len;
    uint8_t db_mask[REC_RSA4096_BYTES];
    mgf1_sha256(h, hlen, db_mask, db_len);

    uint8_t db[REC_RSA4096_BYTES];
    for (size_t i = 0; i < db_len; ++i) {
        db[i] = (uint8_t)(em[i] ^ db_mask[i]);
    }
    db[0] &= 0x7FU;

    size_t ps_len = db_len - slen - 1U;
    uint8_t bad = 0;
    for (size_t i = 0; i < ps_len; ++i) bad |= db[i];
    bad |= (uint8_t)(db[ps_len] ^ 0x01U);
    if (bad != 0) return -5;

    const uint8_t *salt = db + ps_len + 1U;
    uint8_t m_prime[8 + 32 + 32];
    memset(m_prime, 0, 8U);
    memcpy(m_prime + 8U, digest, 32U);
    memcpy(m_prime + 40U, salt, 32U);

    uint8_t h_prime[32];
    rec_sha256_oneshot(m_prime, sizeof(m_prime), h_prime);
    return rec_ct_memeq(h, h_prime, hlen) ? 0 : -6;
}

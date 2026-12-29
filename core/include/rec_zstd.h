/* SPDX-License-Identifier: Apache-2.0 OR BSD-3-Clause
 * rec_zstd.h - Static Self-Contained Independent RFC 8878 Zstandard Decompressor
 *
 * Implements full standard Zstandard frame decompression in pure C11:
 *   - Frame header parsing (Single_Segment, Window_Descriptor, FCS 1/2/4/8B, skippable frames)
 *   - Raw, RLE, and Compressed blocks (up to 128 KiB block max, multi-block frames)
 *   - Raw, RLE, 1-stream & 4-stream Huffman-compressed & Treeless literals
 *   - FSE distribution decoding (Predefined, RLE, FSE-compressed, Repeat modes)
 *   - Repeat offset history (1, 4, 8) and full sequence execution
 *   - Built-in XXH64 verification for Content_Checksum frames
 *
 * Hard constraints satisfied:
 *   - Zero dlopen, zero abort()/assert(), zero fchmod(), zero emutls/TLS
 *   - Zero external library dependencies; safe under host GCC/Clang and ARM64 OHOS musl
 *   - Thread-safe (all mutable decoder workspace allocated per call on heap)
 *
 * Specification & License Attribution:
 *   Independent implementation of RFC 8878 ("Zstandard Compression and the
 *   'application/zstd' Media Type", Y. Collet & M. Kucherawy, 2021) and the
 *   XXH64 checksum specification (BSD-2-Clause / BSD-3-Clause / MIT compatible).
 *
 * Define REC_ZSTD_IMPLEMENTATION in exactly one translation unit before
 * including this header to emit the implementation symbols.
 */
#ifndef PAEONIAOS_REC_ZSTD_H
#define PAEONIAOS_REC_ZSTD_H

#include <stddef.h>
#include <stdint.h>

#define REC_ZSTD_MAGIC             0xFD2FB528U
#define REC_ZSTD_SKIPPABLE_MASK    0xFFFFFFF0U
#define REC_ZSTD_SKIPPABLE_MAGIC   0x184D2A50U

/* Pure C11 XXH64 checksum (used for RFC 8878 Content_Checksum verification) */
uint64_t rec_xxh64(const uint8_t *data, size_t len, uint64_t seed);

/* Decompress standard RFC 8878 Zstandard frame(s) from src[0..src_len) into
 * dst[0..dst_cap). Writes exact decompressed byte count to *out_written (if non-NULL).
 * Returns 0 on success, negative error code on malformed/corrupt/truncated input.
 */
int rec_zstd_decompress_stream(const uint8_t *src, size_t src_len,
                               uint8_t *dst, size_t dst_cap,
                               size_t *out_written);

/* Exact-size wrapper matching sota_zstd_decompress_cb_t:
 * Succeeds (returns 0) iff src decompresses cleanly to EXACTLY dst_len bytes.
 */
int rec_zstd_decompress_frame(const uint8_t *src, size_t src_len,
                              uint8_t *dst, size_t dst_len);

#ifdef REC_ZSTD_IMPLEMENTATION

#include <stdlib.h>
#include <string.h>

#define RZ_BLOCK_MAX_SIZE   131072U
#define RZ_HUF_MAX_BITS     11U
#define RZ_HUF_TABLE_SIZE   (1U << RZ_HUF_MAX_BITS)
#define RZ_FSE_MAX_LOG_LL   9U
#define RZ_FSE_MAX_LOG_ML   9U
#define RZ_FSE_MAX_LOG_OF   8U
#define RZ_FSE_MAX_LOG_HUF  6U
#define RZ_MAX_WINDOW_BYTES (1ULL << 31)

typedef struct {
    uint8_t symbol;
    uint8_t nb_bits;
} rz_huf_entry_t;

typedef struct {
    uint16_t new_state;
    uint8_t symbol;
    uint8_t nb_bits;
} rz_fse_entry_t;

typedef struct {
    rz_huf_entry_t huf[RZ_HUF_TABLE_SIZE];
    uint8_t huf_max_bits;
    uint8_t huf_ready;

    rz_fse_entry_t fse_ll[1U << RZ_FSE_MAX_LOG_LL];
    uint8_t fse_ll_log;
    uint8_t fse_ll_ready;

    rz_fse_entry_t fse_ml[1U << RZ_FSE_MAX_LOG_ML];
    uint8_t fse_ml_log;
    uint8_t fse_ml_ready;

    rz_fse_entry_t fse_of[1U << RZ_FSE_MAX_LOG_OF];
    uint8_t fse_of_log;
    uint8_t fse_of_ready;

    uint64_t rep[3];
    uint8_t lit_buf[RZ_BLOCK_MAX_SIZE];
} rz_frame_state_t;

static uint16_t rz_rd_le16(const uint8_t *p) {
    return (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8));
}

static uint32_t rz_rd_le32(const uint8_t *p) {
    return (uint32_t)p[0] |
           ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) |
           ((uint32_t)p[3] << 24);
}

static uint64_t rz_rd_le64(const uint8_t *p) {
    return (uint64_t)p[0] |
           ((uint64_t)p[1] << 8) |
           ((uint64_t)p[2] << 16) |
           ((uint64_t)p[3] << 24) |
           ((uint64_t)p[4] << 32) |
           ((uint64_t)p[5] << 40) |
           ((uint64_t)p[6] << 48) |
           ((uint64_t)p[7] << 56);
}

static uint64_t rz_rotl64(uint64_t x, unsigned int r) {
    return (x << r) | (x >> (64U - r));
}

uint64_t rec_xxh64(const uint8_t *data, size_t len, uint64_t seed) {
    static const uint64_t P1 = 0x9E3779B185EBCA87ULL;
    static const uint64_t P2 = 0xC2B2AE3D27D4EB4FULL;
    static const uint64_t P3 = 0x165667B19E3779F9ULL;
    static const uint64_t P4 = 0x85EBCA77C2B2AE63ULL;
    static const uint64_t P5 = 0x27D4EB2F165667C5ULL;

    uint64_t h64;
    size_t pos = 0U;

    if (len >= 32U && data != NULL) {
        uint64_t v1 = seed + P1 + P2;
        uint64_t v2 = seed + P2;
        uint64_t v3 = seed;
        uint64_t v4 = seed - P1;

        while (pos + 32U <= len) {
            v1 = rz_rotl64(v1 + rz_rd_le64(data + pos) * P2, 31U) * P1;
            v2 = rz_rotl64(v2 + rz_rd_le64(data + pos + 8U) * P2, 31U) * P1;
            v3 = rz_rotl64(v3 + rz_rd_le64(data + pos + 16U) * P2, 31U) * P1;
            v4 = rz_rotl64(v4 + rz_rd_le64(data + pos + 24U) * P2, 31U) * P1;
            pos += 32U;
        }

        h64 = rz_rotl64(v1, 1U) + rz_rotl64(v2, 7U) +
              rz_rotl64(v3, 12U) + rz_rotl64(v4, 18U);

        v1 = rz_rotl64(v1 * P2, 31U) * P1;
        h64 = (h64 ^ v1) * P1 + P4;
        v2 = rz_rotl64(v2 * P2, 31U) * P1;
        h64 = (h64 ^ v2) * P1 + P4;
        v3 = rz_rotl64(v3 * P2, 31U) * P1;
        h64 = (h64 ^ v3) * P1 + P4;
        v4 = rz_rotl64(v4 * P2, 31U) * P1;
        h64 = (h64 ^ v4) * P1 + P4;
    } else {
        h64 = seed + P5;
    }

    h64 += (uint64_t)len;

    if (data != NULL) {
        while (pos + 8U <= len) {
            uint64_t k1 = rz_rotl64(rz_rd_le64(data + pos) * P2, 31U) * P1;
            h64 ^= k1;
            h64 = rz_rotl64(h64, 27U) * P1 + P4;
            pos += 8U;
        }
        if (pos + 4U <= len) {
            h64 ^= (uint64_t)rz_rd_le32(data + pos) * P1;
            h64 = rz_rotl64(h64, 23U) * P2 + P3;
            pos += 4U;
        }
        while (pos < len) {
            h64 ^= (uint64_t)data[pos] * P5;
            h64 = rz_rotl64(h64, 11U) * P1;
            pos++;
        }
    }

    h64 ^= h64 >> 33;
    h64 *= P2;
    h64 ^= h64 >> 29;
    h64 *= P3;
    h64 ^= h64 >> 32;
    return h64;
}

static unsigned int rz_high_bit32(uint32_t v) {
    unsigned int b = 0U;
    while (v > 1U) {
        v >>= 1;
        b++;
    }
    return b;
}

typedef struct {
    const uint8_t *buf;
    size_t len;
    size_t bit_pos;
} rz_fbr_t;

static uint32_t rz_fbr_peek(const rz_fbr_t *r, unsigned int nbits) {
    if (nbits == 0U) return 0U;
    size_t byte_idx = r->bit_pos >> 3;
    unsigned int bit_off = (unsigned int)(r->bit_pos & 7U);
    uint64_t acc = 0ULL;
    for (unsigned int i = 0U; i < 5U; ++i) {
        if (byte_idx + i < r->len) {
            acc |= ((uint64_t)r->buf[byte_idx + i]) << (i * 8U);
        }
    }
    uint64_t mask = (nbits >= 32U) ? 0xFFFFFFFFULL : ((1ULL << nbits) - 1ULL);
    return (uint32_t)((acc >> bit_off) & mask);
}

static int rz_fbr_consume(rz_fbr_t *r, unsigned int nbits) {
    if (r->len > (SIZE_MAX >> 3)) return -1;
    size_t total_bits = r->len * 8U;
    if (nbits > total_bits - r->bit_pos) return -1;
    r->bit_pos += nbits;
    return 0;
}

typedef struct {
    const uint8_t *buf;
    size_t len;
    size_t bits_left;
} rz_bbr_t;

static int rz_bbr_init(rz_bbr_t *r, const uint8_t *buf, size_t len) {
    if (!buf || len == 0U) return -1;
    if (len > (SIZE_MAX >> 3)) return -1;
    uint8_t last = buf[len - 1U];
    if (last == 0U) return -2;
    unsigned int hb = rz_high_bit32((uint32_t)last);
    r->buf = buf;
    r->len = len;
    r->bits_left = (len - 1U) * 8U + (size_t)hb;
    return 0;
}

static uint32_t rz_bbr_peek_exact(const rz_bbr_t *r, unsigned int nbits) {
    if (nbits == 0U) return 0U;
    size_t start_bit = r->bits_left - (size_t)nbits;
    size_t byte_idx = start_bit >> 3;
    unsigned int bit_off = (unsigned int)(start_bit & 7U);
    uint64_t acc = 0ULL;
    for (unsigned int i = 0U; i < 5U; ++i) {
        if (byte_idx + i < r->len) {
            acc |= ((uint64_t)r->buf[byte_idx + i]) << (i * 8U);
        }
    }
    uint64_t mask = (nbits >= 32U) ? 0xFFFFFFFFULL : ((1ULL << nbits) - 1ULL);
    return (uint32_t)((acc >> bit_off) & mask);
}

static int rz_bbr_read(rz_bbr_t *r, unsigned int nbits, uint32_t *out) {
    if (nbits == 0U) {
        *out = 0U;
        return 0;
    }
    if (nbits > 32U || (size_t)nbits > r->bits_left) return -1;
    *out = rz_bbr_peek_exact(r, nbits);
    r->bits_left -= (size_t)nbits;
    return 0;
}

static int rz_build_fse_table(const int16_t *norm, uint32_t num_syms,
                              uint8_t table_log, rz_fse_entry_t *tbl) {
    uint32_t table_size = 1U << table_log;
    uint32_t table_mask = table_size - 1U;
    uint32_t step = (table_size >> 1) + (table_size >> 3) + 3U;
    uint32_t high_threshold = table_size - 1U;
    uint16_t sym_next[256];

    if (num_syms == 0U || num_syms > 256U) return -1;
    memset(sym_next, 0, sizeof(sym_next));
    memset(tbl, 0, (size_t)table_size * sizeof(rz_fse_entry_t));

    int64_t sum_check = 0;
    for (uint32_t s = 0U; s < num_syms; ++s) {
        if (norm[s] == -1) {
            if (high_threshold >= table_size) return -2;
            tbl[high_threshold].symbol = (uint8_t)s;
            high_threshold--;
            sym_next[s] = 1U;
            sum_check += 1;
        } else if (norm[s] > 0) {
            sym_next[s] = (uint16_t)norm[s];
            sum_check += norm[s];
        } else if (norm[s] < -1) {
            return -3;
        }
    }
    if (sum_check != (int64_t)table_size) return -4;

    uint32_t pos = 0U;
    for (uint32_t s = 0U; s < num_syms; ++s) {
        if (norm[s] <= 0) continue;
        for (int16_t k = 0; k < norm[s]; ++k) {
            tbl[pos].symbol = (uint8_t)s;
            do {
                pos = (pos + step) & table_mask;
            } while (pos > high_threshold);
        }
    }
    if (pos != 0U) return -5;

    for (uint32_t u = 0U; u < table_size; ++u) {
        uint8_t s = tbl[u].symbol;
        uint32_t next_state = sym_next[s]++;
        if (next_state == 0U) return -6;
        unsigned int hb = rz_high_bit32(next_state);
        if (hb > table_log) return -7;
        uint8_t nb = (uint8_t)(table_log - hb);
        uint32_t base = (next_state << nb) - table_size;
        if (base >= table_size) return -8;
        tbl[u].nb_bits = nb;
        tbl[u].new_state = (uint16_t)base;
    }
    return 0;
}

static int rz_read_fse_table(const uint8_t *src, size_t src_len,
                             uint32_t max_sym, uint8_t max_log,
                             rz_fse_entry_t *tbl, uint8_t *out_log,
                             size_t *out_consumed) {
    if (src_len < 1U || max_sym >= 256U) return -1;

    rz_fbr_t fbr = { src, src_len, 0U };
    uint32_t acc_bits = rz_fbr_peek(&fbr, 4U);
    if (rz_fbr_consume(&fbr, 4U) != 0) return -2;
    uint8_t table_log = (uint8_t)(acc_bits + 5U);
    if (table_log > max_log) return -3;

    int16_t norm[256];
    memset(norm, 0, sizeof(norm));

    int32_t remaining = (int32_t)((1U << table_log) + 1U);
    int32_t threshold = (int32_t)(1U << table_log);
    unsigned int bit_count = (unsigned int)table_log + 1U;
    uint32_t sym = 0U;
    int prev_zero = 0;

    while (remaining > 1 && sym <= max_sym) {
        if (prev_zero) {
            uint32_t rep = 0U;
            do {
                rep = rz_fbr_peek(&fbr, 2U);
                if (rz_fbr_consume(&fbr, 2U) != 0) return -4;
                sym += rep;
                if (sym > max_sym + 1U) return -5;
            } while (rep == 3U);
            prev_zero = 0;
            if (sym > max_sym) break;
        }

        int32_t max_val = 2 * threshold - 1 - remaining;
        uint32_t val = rz_fbr_peek(&fbr, bit_count - 1U);
        if ((int32_t)val < max_val) {
            if (rz_fbr_consume(&fbr, bit_count - 1U) != 0) return -6;
        } else {
            val = rz_fbr_peek(&fbr, bit_count);
            if (rz_fbr_consume(&fbr, bit_count) != 0) return -7;
            if ((int32_t)val >= threshold) {
                val = (uint32_t)((int32_t)val - max_val);
            }
        }

        int32_t prob = (int32_t)val - 1;
        if (prob < -1) return -8;
        int32_t delta = (prob == -1) ? 1 : prob;
        if (delta > remaining - 1) return -9;
        remaining -= delta;
        norm[sym++] = (int16_t)prob;
        prev_zero = (prob == 0);

        while (remaining < threshold && bit_count > 1U) {
            bit_count--;
            threshold >>= 1;
        }
    }

    if (remaining != 1) return -10;
    size_t consumed = (fbr.bit_pos + 7U) >> 3;
    if (consumed > src_len) return -11;

    if (rz_build_fse_table(norm, sym, table_log, tbl) != 0) return -12;
    *out_log = table_log;
    *out_consumed = consumed;
    return 0;
}

static int rz_build_huf_table_from_weights(const uint8_t *weights, uint32_t n_explicit,
                                           rz_frame_state_t *st) {
    if (n_explicit == 0U || n_explicit > 255U) return -1;
    uint32_t weight_sum = 0U;
    uint8_t full_w[256];
    memset(full_w, 0, sizeof(full_w));
    for (uint32_t i = 0U; i < n_explicit; ++i) {
        if (weights[i] > RZ_HUF_MAX_BITS) return -2;
        full_w[i] = weights[i];
        if (weights[i] > 0U) {
            weight_sum += 1U << (weights[i] - 1U);
        }
    }
    if (weight_sum == 0U) return -3;
    unsigned int max_bits = rz_high_bit32(weight_sum) + 1U;
    if (max_bits == 0U || max_bits > RZ_HUF_MAX_BITS) return -4;

    uint32_t total = 1U << max_bits;
    if (weight_sum >= total) return -5;
    uint32_t left_over = total - weight_sum;
    if ((left_over & (left_over - 1U)) != 0U) return -6;
    uint8_t last_w = (uint8_t)(rz_high_bit32(left_over) + 1U);
    if (last_w > max_bits) return -7;
    full_w[n_explicit] = last_w;
    uint32_t num_syms = n_explicit + 1U;

    uint32_t rank_count[RZ_HUF_MAX_BITS + 2U];
    uint32_t rank_start[RZ_HUF_MAX_BITS + 2U];
    memset(rank_count, 0, sizeof(rank_count));
    memset(rank_start, 0, sizeof(rank_start));

    for (uint32_t s = 0U; s < num_syms; ++s) {
        if (full_w[s] > max_bits) return -8;
        rank_count[full_w[s]]++;
    }
    uint32_t cur = 0U;
    for (uint32_t w = 1U; w <= max_bits; ++w) {
        rank_start[w] = cur;
        cur += rank_count[w] * (1U << (w - 1U));
    }
    if (cur != total) return -9;

    for (uint32_t s = 0U; s < num_syms; ++s) {
        uint8_t w = full_w[s];
        if (w == 0U) continue;
        uint32_t span = 1U << (w - 1U);
        uint8_t nb = (uint8_t)(max_bits + 1U - w);
        uint32_t start = rank_start[w];
        rank_start[w] += span;
        for (uint32_t j = 0U; j < span; ++j) {
            st->huf[start + j].symbol = (uint8_t)s;
            st->huf[start + j].nb_bits = nb;
        }
    }

    st->huf_max_bits = (uint8_t)max_bits;
    st->huf_ready = 1U;
    return 0;
}

static int rz_read_huf_tree(const uint8_t *src, size_t src_len,
                            rz_frame_state_t *st, size_t *out_consumed) {
    if (src_len < 1U) return -1;
    uint8_t hbyte = src[0];
    uint8_t weights[256];
    uint32_t n_weights = 0U;

    if (hbyte >= 128U) {
        n_weights = (uint32_t)hbyte - 127U;
        size_t need = 1U + (size_t)((n_weights + 1U) / 2U);
        if (need > src_len) return -2;
        for (uint32_t i = 0U; i < n_weights; ++i) {
            uint8_t b = src[1U + (i >> 1)];
            weights[i] = ((i & 1U) == 0U) ? (uint8_t)(b >> 4) : (uint8_t)(b & 0x0FU);
        }
        *out_consumed = need;
    } else {
        size_t comp_sz = (size_t)hbyte;
        if (comp_sz == 0U || 1U + comp_sz > src_len) return -3;

        rz_fse_entry_t fse_w[1U << RZ_FSE_MAX_LOG_HUF];
        uint8_t w_log = 0U;
        size_t tbl_bytes = 0U;
        if (rz_read_fse_table(src + 1U, comp_sz, 12U, RZ_FSE_MAX_LOG_HUF,
                              fse_w, &w_log, &tbl_bytes) != 0) {
            return -4;
        }
        if (tbl_bytes >= comp_sz) return -5;

        rz_bbr_t br;
        if (rz_bbr_init(&br, src + 1U + tbl_bytes, comp_sz - tbl_bytes) != 0) {
            return -6;
        }
        uint32_t s1 = 0U, s2 = 0U;
        if (rz_bbr_read(&br, w_log, &s1) != 0 || rz_bbr_read(&br, w_log, &s2) != 0) {
            return -7;
        }
        uint32_t tsz = 1U << w_log;
        for (;;) {
            if (n_weights >= 255U || s1 >= tsz || s2 >= tsz) return -8;
            weights[n_weights++] = fse_w[s1].symbol;
            uint8_t nb1 = fse_w[s1].nb_bits;
            if ((size_t)nb1 > br.bits_left) {
                if (n_weights >= 255U) return -8;
                weights[n_weights++] = fse_w[s2].symbol;
                break;
            }
            uint32_t add1 = 0U;
            (void)rz_bbr_read(&br, nb1, &add1);
            s1 = (uint32_t)fse_w[s1].new_state + add1;

            if (n_weights >= 255U || s1 >= tsz || s2 >= tsz) return -8;
            weights[n_weights++] = fse_w[s2].symbol;
            uint8_t nb2 = fse_w[s2].nb_bits;
            if ((size_t)nb2 > br.bits_left) {
                if (n_weights >= 255U) return -8;
                weights[n_weights++] = fse_w[s1].symbol;
                break;
            }
            uint32_t add2 = 0U;
            (void)rz_bbr_read(&br, nb2, &add2);
            s2 = (uint32_t)fse_w[s2].new_state + add2;
        }
        *out_consumed = 1U + comp_sz;
    }

    return rz_build_huf_table_from_weights(weights, n_weights, st);
}

static int rz_decode_huf_stream(const uint8_t *src, size_t src_len,
                                const rz_frame_state_t *st,
                                uint8_t *dst, size_t regen_len) {
    if (!st->huf_ready || st->huf_max_bits == 0U) return -1;
    rz_bbr_t br;
    if (rz_bbr_init(&br, src, src_len) != 0) return -2;

    unsigned int mb = st->huf_max_bits;
    for (size_t i = 0U; i < regen_len; ++i) {
        if (br.bits_left == 0U) return -3;
        uint32_t idx;
        if (br.bits_left >= (size_t)mb) {
            idx = rz_bbr_peek_exact(&br, mb);
        } else {
            unsigned int rem = (unsigned int)br.bits_left;
            idx = rz_bbr_peek_exact(&br, rem) << (mb - rem);
        }
        rz_huf_entry_t ent = st->huf[idx];
        if (ent.nb_bits == 0U || (size_t)ent.nb_bits > br.bits_left) return -4;
        dst[i] = ent.symbol;
        br.bits_left -= (size_t)ent.nb_bits;
    }
    return (br.bits_left == 0U) ? 0 : -5;
}

static int rz_decode_literals(const uint8_t *src, size_t src_len,
                              rz_frame_state_t *st,
                              size_t *out_lit_len, size_t *out_consumed) {
    if (src_len < 1U) return -1;
    uint8_t b0 = src[0];
    uint32_t ltype = (uint32_t)(b0 & 3U);
    uint32_t sf = (uint32_t)((b0 >> 2) & 3U);

    if (ltype == 0U || ltype == 1U) {
        size_t hdr_len = 0U;
        size_t regen = 0U;
        if (sf == 0U || sf == 2U) {
            hdr_len = 1U;
            regen = (size_t)(b0 >> 3);
        } else if (sf == 1U) {
            if (src_len < 2U) return -2;
            hdr_len = 2U;
            regen = (size_t)((uint32_t)(b0 >> 4) | ((uint32_t)src[1] << 4));
        } else {
            if (src_len < 3U) return -3;
            hdr_len = 3U;
            regen = (size_t)((uint32_t)(b0 >> 4) |
                             ((uint32_t)src[1] << 4) |
                             ((uint32_t)src[2] << 12));
        }
        if (regen > RZ_BLOCK_MAX_SIZE) return -4;
        if (ltype == 0U) {
            if (regen > src_len - hdr_len) return -5;
            if (regen > 0U) memcpy(st->lit_buf, src + hdr_len, regen);
            *out_lit_len = regen;
            *out_consumed = hdr_len + regen;
        } else {
            if (hdr_len + 1U > src_len) return -6;
            if (regen > 0U) memset(st->lit_buf, src[hdr_len], regen);
            *out_lit_len = regen;
            *out_consumed = hdr_len + 1U;
        }
        return 0;
    }

    size_t hdr_len = 0U;
    size_t regen = 0U;
    size_t comp = 0U;
    int four_streams = 1;

    if (sf == 0U || sf == 1U) {
        if (src_len < 3U) return -7;
        hdr_len = 3U;
        uint32_t v = ((uint32_t)src[0] | ((uint32_t)src[1] << 8) |
                      ((uint32_t)src[2] << 16)) >> 4;
        regen = (size_t)(v & 0x3FFU);
        comp = (size_t)((v >> 10) & 0x3FFU);
        four_streams = (sf == 1U) ? 1 : 0;
    } else if (sf == 2U) {
        if (src_len < 4U) return -8;
        hdr_len = 4U;
        uint32_t v = rz_rd_le32(src) >> 4;
        regen = (size_t)(v & 0x3FFFU);
        comp = (size_t)((v >> 14) & 0x3FFFU);
    } else {
        if (src_len < 5U) return -9;
        hdr_len = 5U;
        uint64_t v = ((uint64_t)rz_rd_le32(src) | ((uint64_t)src[4] << 32)) >> 4;
        regen = (size_t)(v & 0x3FFFFULL);
        comp = (size_t)((v >> 18) & 0x3FFFFULL);
    }

    if (regen > RZ_BLOCK_MAX_SIZE || comp > src_len - hdr_len) return -10;

    const uint8_t *stream_ptr = src + hdr_len;
    size_t stream_rem = comp;

    if (ltype == 2U) {
        size_t tree_sz = 0U;
        if (rz_read_huf_tree(stream_ptr, stream_rem, st, &tree_sz) != 0) return -11;
        if (tree_sz > stream_rem) return -12;
        stream_ptr += tree_sz;
        stream_rem -= tree_sz;
    } else {
        if (!st->huf_ready) return -13;
    }

    if (!four_streams) {
        if (rz_decode_huf_stream(stream_ptr, stream_rem, st, st->lit_buf, regen) != 0) {
            return -14;
        }
    } else {
        if (stream_rem < 6U || regen < 6U) return -15;
        size_t sz1 = (size_t)rz_rd_le16(stream_ptr);
        size_t sz2 = (size_t)rz_rd_le16(stream_ptr + 2U);
        size_t sz3 = (size_t)rz_rd_le16(stream_ptr + 4U);
        size_t data_rem = stream_rem - 6U;
        if (sz1 > data_rem || sz2 > data_rem - sz1 || sz3 > data_rem - sz1 - sz2) {
            return -16;
        }
        size_t sz4 = data_rem - sz1 - sz2 - sz3;
        size_t seg_regen = (regen + 3U) / 4U;
        if (seg_regen * 3U > regen) return -17;
        size_t seg4_regen = regen - seg_regen * 3U;

        const uint8_t *p1 = stream_ptr + 6U;
        const uint8_t *p2 = p1 + sz1;
        const uint8_t *p3 = p2 + sz2;
        const uint8_t *p4 = p3 + sz3;

        if (rz_decode_huf_stream(p1, sz1, st, st->lit_buf, seg_regen) != 0 ||
            rz_decode_huf_stream(p2, sz2, st, st->lit_buf + seg_regen, seg_regen) != 0 ||
            rz_decode_huf_stream(p3, sz3, st, st->lit_buf + seg_regen * 2U, seg_regen) != 0 ||
            rz_decode_huf_stream(p4, sz4, st, st->lit_buf + seg_regen * 3U, seg4_regen) != 0) {
            return -18;
        }
    }

    *out_lit_len = regen;
    *out_consumed = hdr_len + comp;
    return 0;
}

static int rz_load_seq_fse(uint32_t mode,
                           const uint8_t *src, size_t src_len,
                           const int16_t *predef_norm, uint32_t predef_syms, uint8_t predef_log,
                           uint32_t max_sym, uint8_t max_log,
                           rz_fse_entry_t *tbl, uint8_t *io_log, uint8_t *io_ready,
                           size_t *out_consumed) {
    *out_consumed = 0U;
    if (mode == 0U) {
        if (rz_build_fse_table(predef_norm, predef_syms, predef_log, tbl) != 0) return -1;
        *io_log = predef_log;
        *io_ready = 1U;
        return 0;
    }
    if (mode == 1U) {
        if (src_len < 1U || src[0] > max_sym) return -2;
        tbl[0].symbol = src[0];
        tbl[0].nb_bits = 0U;
        tbl[0].new_state = 0U;
        *io_log = 0U;
        *io_ready = 1U;
        *out_consumed = 1U;
        return 0;
    }
    if (mode == 2U) {
        size_t used = 0U;
        if (rz_read_fse_table(src, src_len, max_sym, max_log, tbl, io_log, &used) != 0) {
            return -3;
        }
        uint32_t tsz = 1U << (*io_log);
        for (uint32_t i = 0U; i < tsz; ++i) {
            if (tbl[i].symbol > max_sym) return -4;
        }
        *io_ready = 1U;
        *out_consumed = used;
        return 0;
    }
    if (!(*io_ready)) return -5;
    return 0;
}

static int rz_decode_compressed_block(const uint8_t *src, size_t src_len,
                                      uint64_t window_size, size_t block_max,
                                      rz_frame_state_t *st,
                                      uint8_t *dst, size_t dst_cap,
                                      size_t *io_out_pos) {
    static const int16_t kPredefLL[36] = {
        4, 3, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 1, 1, 1,
        2, 2, 2, 2, 2, 2, 2, 2, 2, 3, 2, 1, 1, 1, 1, 1,
        -1, -1, -1, -1
    };
    static const int16_t kPredefML[53] = {
        1, 4, 3, 2, 2, 2, 2, 2, 2, 1, 1, 1, 1, 1, 1, 1,
        1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
        1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
        -1, -1, -1, -1, -1, -1, -1
    };
    static const int16_t kPredefOF[29] = {
        1, 1, 1, 1, 1, 1, 2, 2, 2, 1, 1, 1, 1, 1, 1, 1,
        1, 1, 1, 1, 1, 1, 1, 1,
        -1, -1, -1, -1, -1
    };
    static const uint32_t kLLBase[36] = {
        0U, 1U, 2U, 3U, 4U, 5U, 6U, 7U, 8U, 9U, 10U, 11U, 12U, 13U, 14U, 15U,
        16U, 18U, 20U, 22U, 24U, 28U, 32U, 40U, 48U, 64U, 128U, 256U,
        512U, 1024U, 2048U, 4096U, 8192U, 16384U, 32768U, 65536U
    };
    static const uint8_t kLLBits[36] = {
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        1, 1, 1, 1, 2, 2, 3, 3, 4, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16
    };
    static const uint32_t kMLBase[53] = {
        3U, 4U, 5U, 6U, 7U, 8U, 9U, 10U, 11U, 12U, 13U, 14U, 15U, 16U,
        17U, 18U, 19U, 20U, 21U, 22U, 23U, 24U, 25U, 26U, 27U, 28U, 29U, 30U,
        31U, 32U, 33U, 34U, 35U, 37U, 39U, 41U, 43U, 47U, 51U, 59U, 67U, 83U,
        99U, 131U, 259U, 515U, 1027U, 2051U, 4099U, 8195U, 16387U, 32771U, 65539U
    };
    static const uint8_t kMLBits[53] = {
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        1, 1, 1, 1, 2, 2, 3, 3, 4, 4, 5, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16
    };

    size_t lit_len = 0U;
    size_t pos = 0U;
    if (rz_decode_literals(src, src_len, st, &lit_len, &pos) != 0) return -1;
    if (pos >= src_len) return -2;

    uint32_t num_seq = 0U;
    uint8_t s0 = src[pos++];
    if (s0 == 0U) {
        num_seq = 0U;
    } else if (s0 < 128U) {
        num_seq = (uint32_t)s0;
    } else if (s0 < 255U) {
        if (pos >= src_len) return -3;
        num_seq = ((uint32_t)(s0 - 128U) << 8) + (uint32_t)src[pos++];
    } else {
        if (pos + 2U > src_len) return -4;
        num_seq = (uint32_t)src[pos] + ((uint32_t)src[pos + 1U] << 8) + 0x7F00U;
        pos += 2U;
    }

    size_t block_out_start = *io_out_pos;
    if (num_seq == 0U) {
        if (pos != src_len) return -5;
        if (lit_len > block_max || lit_len > dst_cap - *io_out_pos) return -6;
        if (lit_len > 0U) memcpy(dst + *io_out_pos, st->lit_buf, lit_len);
        *io_out_pos += lit_len;
        return 0;
    }

    if (pos >= src_len) return -7;
    uint8_t modes = src[pos++];
    if ((modes & 3U) != 0U) return -8;

    uint32_t ll_mode = (uint32_t)((modes >> 6) & 3U);
    uint32_t of_mode = (uint32_t)((modes >> 4) & 3U);
    uint32_t ml_mode = (uint32_t)((modes >> 2) & 3U);

    size_t used = 0U;
    if (rz_load_seq_fse(ll_mode, src + pos, src_len - pos,
                        kPredefLL, 36U, 6U, 35U, RZ_FSE_MAX_LOG_LL,
                        st->fse_ll, &st->fse_ll_log, &st->fse_ll_ready, &used) != 0) {
        return -9;
    }
    pos += used;

    if (rz_load_seq_fse(of_mode, src + pos, src_len - pos,
                        kPredefOF, 29U, 5U, 31U, RZ_FSE_MAX_LOG_OF,
                        st->fse_of, &st->fse_of_log, &st->fse_of_ready, &used) != 0) {
        return -10;
    }
    pos += used;

    if (rz_load_seq_fse(ml_mode, src + pos, src_len - pos,
                        kPredefML, 53U, 6U, 52U, RZ_FSE_MAX_LOG_ML,
                        st->fse_ml, &st->fse_ml_log, &st->fse_ml_ready, &used) != 0) {
        return -11;
    }
    pos += used;

    if (pos >= src_len) return -12;

    rz_bbr_t br;
    if (rz_bbr_init(&br, src + pos, src_len - pos) != 0) return -13;

    uint32_t ll_st = 0U, of_st = 0U, ml_st = 0U;
    if (rz_bbr_read(&br, st->fse_ll_log, &ll_st) != 0 ||
        rz_bbr_read(&br, st->fse_of_log, &of_st) != 0 ||
        rz_bbr_read(&br, st->fse_ml_log, &ml_st) != 0) {
        return -14;
    }

    uint32_t ll_tsz = 1U << st->fse_ll_log;
    uint32_t of_tsz = 1U << st->fse_of_log;
    uint32_t ml_tsz = 1U << st->fse_ml_log;
    size_t lit_pos = 0U;
    size_t out_pos = *io_out_pos;

    for (uint32_t i = 0U; i < num_seq; ++i) {
        if (ll_st >= ll_tsz || of_st >= of_tsz || ml_st >= ml_tsz) return -15;
        uint8_t of_code = st->fse_of[of_st].symbol;
        uint8_t ml_code = st->fse_ml[ml_st].symbol;
        uint8_t ll_code = st->fse_ll[ll_st].symbol;
        if (of_code > 31U || ml_code > 52U || ll_code > 35U) return -16;

        uint32_t of_extra = 0U, ml_extra = 0U, ll_extra = 0U;
        if (rz_bbr_read(&br, of_code, &of_extra) != 0 ||
            rz_bbr_read(&br, kMLBits[ml_code], &ml_extra) != 0 ||
            rz_bbr_read(&br, kLLBits[ll_code], &ll_extra) != 0) {
            return -17;
        }

        uint64_t offset_val = (1ULL << of_code) + (uint64_t)of_extra;
        uint32_t ml_val = kMLBase[ml_code] + ml_extra;
        uint32_t ll_val = kLLBase[ll_code] + ll_extra;

        if (i + 1U < num_seq) {
            uint32_t add_ll = 0U, add_ml = 0U, add_of = 0U;
            if (rz_bbr_read(&br, st->fse_ll[ll_st].nb_bits, &add_ll) != 0 ||
                rz_bbr_read(&br, st->fse_ml[ml_st].nb_bits, &add_ml) != 0 ||
                rz_bbr_read(&br, st->fse_of[of_st].nb_bits, &add_of) != 0) {
                return -18;
            }
            ll_st = (uint32_t)st->fse_ll[ll_st].new_state + add_ll;
            ml_st = (uint32_t)st->fse_ml[ml_st].new_state + add_ml;
            of_st = (uint32_t)st->fse_of[of_st].new_state + add_of;
        }

        uint64_t actual_off = 0ULL;
        if (of_code > 1U) {
            actual_off = offset_val - 3ULL;
            st->rep[2] = st->rep[1];
            st->rep[1] = st->rep[0];
            st->rep[0] = actual_off;
        } else {
            uint64_t rep_idx = (ll_val == 0U) ? (offset_val + 1ULL) : offset_val;
            if (rep_idx == 1ULL) {
                actual_off = st->rep[0];
            } else if (rep_idx == 2ULL) {
                actual_off = st->rep[1];
                st->rep[1] = st->rep[0];
                st->rep[0] = actual_off;
            } else if (rep_idx == 3ULL) {
                actual_off = st->rep[2];
                st->rep[2] = st->rep[1];
                st->rep[1] = st->rep[0];
                st->rep[0] = actual_off;
            } else {
                if (st->rep[0] <= 1ULL) return -19;
                actual_off = st->rep[0] - 1ULL;
                st->rep[2] = st->rep[1];
                st->rep[1] = st->rep[0];
                st->rep[0] = actual_off;
            }
        }

        if (ll_val > lit_len - lit_pos) return -20;
        if (ll_val > dst_cap - out_pos) return -21;
        if (ll_val > 0U) {
            memcpy(dst + out_pos, st->lit_buf + lit_pos, ll_val);
            lit_pos += ll_val;
            out_pos += ll_val;
        }

        if (actual_off == 0ULL || actual_off > (uint64_t)out_pos ||
            actual_off > window_size) {
            return -22;
        }
        if (ml_val > dst_cap - out_pos) return -23;
        if ((out_pos - block_out_start) + ml_val > block_max) return -24;

        size_t match_src = out_pos - (size_t)actual_off;
        if (actual_off >= (uint64_t)ml_val) {
            memcpy(dst + out_pos, dst + match_src, ml_val);
            out_pos += ml_val;
        } else {
            for (uint32_t k = 0U; k < ml_val; ++k) {
                dst[out_pos + k] = dst[match_src + k];
            }
            out_pos += ml_val;
        }
    }

    if (br.bits_left != 0U) return -25;

    size_t rem_lit = lit_len - lit_pos;
    if (rem_lit > dst_cap - out_pos ||
        (out_pos - block_out_start) + rem_lit > block_max) {
        return -26;
    }
    if (rem_lit > 0U) {
        memcpy(dst + out_pos, st->lit_buf + lit_pos, rem_lit);
        out_pos += rem_lit;
    }

    *io_out_pos = out_pos;
    return 0;
}

int rec_zstd_decompress_stream(const uint8_t *src, size_t src_len,
                               uint8_t *dst, size_t dst_cap,
                               size_t *out_written) {
    if (out_written) *out_written = 0U;
    if (!src || src_len < 4U || (!dst && dst_cap > 0U)) return -1;

    rz_frame_state_t *st = (rz_frame_state_t *)calloc(1U, sizeof(rz_frame_state_t));
    if (!st) return -2;

    size_t pos = 0U;
    size_t out_pos = 0U;
    int saw_zstd_frame = 0;

    while (pos < src_len) {
        if (src_len - pos < 4U) {
            free(st);
            return -3;
        }
        uint32_t magic = rz_rd_le32(src + pos);
        pos += 4U;

        if ((magic & REC_ZSTD_SKIPPABLE_MASK) == REC_ZSTD_SKIPPABLE_MAGIC) {
            if (src_len - pos < 4U) {
                free(st);
                return -4;
            }
            uint32_t skip_sz = rz_rd_le32(src + pos);
            pos += 4U;
            if ((size_t)skip_sz > src_len - pos) {
                free(st);
                return -5;
            }
            pos += (size_t)skip_sz;
            continue;
        }

        if (magic != REC_ZSTD_MAGIC) {
            free(st);
            return -6;
        }
        saw_zstd_frame = 1;

        if (pos >= src_len) {
            free(st);
            return -7;
        }
        uint8_t fhd = src[pos++];
        int fcs_flag = (int)((fhd >> 6) & 3U);
        int single_seg = (int)((fhd >> 5) & 1U);
        int unused_bit = (int)((fhd >> 4) & 1U);
        int reserved_bit = (int)((fhd >> 3) & 1U);
        int checksum_flag = (int)((fhd >> 2) & 1U);
        int dict_id_flag = (int)(fhd & 3U);

        if (unused_bit != 0 || reserved_bit != 0) {
            free(st);
            return -8;
        }

        uint64_t window_size = 0ULL;
        if (!single_seg) {
            if (pos >= src_len) {
                free(st);
                return -9;
            }
            uint8_t wd = src[pos++];
            unsigned int exp = (unsigned int)(wd >> 3);
            unsigned int mant = (unsigned int)(wd & 7U);
            if (exp > 31U) {
                free(st);
                return -10;
            }
            uint64_t wbase = 1ULL << (10U + exp);
            window_size = wbase + (wbase >> 3) * (uint64_t)mant;
            if (window_size > RZ_MAX_WINDOW_BYTES) {
                free(st);
                return -10;
            }
        }

        static const size_t kDictBytes[4] = { 0U, 1U, 2U, 4U };
        size_t dict_len = kDictBytes[dict_id_flag];
        if (dict_len > src_len - pos) {
            free(st);
            return -11;
        }
        uint32_t dict_id = 0U;
        for (size_t i = 0U; i < dict_len; ++i) {
            dict_id |= ((uint32_t)src[pos + i]) << (i * 8U);
        }
        if (dict_id != 0U) {
            free(st);
            return -12;
        }
        pos += dict_len;

        size_t fcs_bytes = 0U;
        if (fcs_flag == 0 && single_seg) fcs_bytes = 1U;
        else if (fcs_flag == 1) fcs_bytes = 2U;
        else if (fcs_flag == 2) fcs_bytes = 4U;
        else if (fcs_flag == 3) fcs_bytes = 8U;

        if (fcs_bytes > src_len - pos) {
            free(st);
            return -13;
        }
        int has_fcs = (fcs_bytes > 0U);
        uint64_t fcs_val = 0ULL;
        for (size_t i = 0U; i < fcs_bytes; ++i) {
            fcs_val |= ((uint64_t)src[pos + i]) << (i * 8U);
        }
        if (fcs_flag == 1) fcs_val += 256ULL;
        pos += fcs_bytes;

        if (single_seg) {
            window_size = fcs_val;
        }
        if (has_fcs && fcs_val > (uint64_t)(dst_cap - out_pos)) {
            free(st);
            return -14;
        }

        size_t block_max = RZ_BLOCK_MAX_SIZE;
        if (window_size < (uint64_t)block_max) {
            block_max = (size_t)window_size;
        }

        st->huf_ready = 0U;
        st->fse_ll_ready = 0U;
        st->fse_ml_ready = 0U;
        st->fse_of_ready = 0U;
        st->rep[0] = 1ULL;
        st->rep[1] = 4ULL;
        st->rep[2] = 8ULL;

        size_t frame_out_start = out_pos;
        int last_block = 0;
        while (!last_block) {
            if (src_len - pos < 3U) {
                free(st);
                return -15;
            }
            uint32_t bh = (uint32_t)src[pos] |
                          ((uint32_t)src[pos + 1U] << 8) |
                          ((uint32_t)src[pos + 2U] << 16);
            pos += 3U;
            last_block = (int)(bh & 1U);
            uint32_t btype = (bh >> 1) & 3U;
            uint32_t bsize = bh >> 3;

            if (btype == 0U) {
                if ((size_t)bsize > block_max ||
                    (size_t)bsize > src_len - pos ||
                    (size_t)bsize > dst_cap - out_pos) {
                    free(st);
                    return -16;
                }
                if (bsize > 0U) memcpy(dst + out_pos, src + pos, (size_t)bsize);
                pos += (size_t)bsize;
                out_pos += (size_t)bsize;
            } else if (btype == 1U) {
                if ((size_t)bsize > block_max ||
                    src_len - pos < 1U ||
                    (size_t)bsize > dst_cap - out_pos) {
                    free(st);
                    return -17;
                }
                uint8_t v = src[pos++];
                if (bsize > 0U) memset(dst + out_pos, v, (size_t)bsize);
                out_pos += (size_t)bsize;
            } else if (btype == 2U) {
                if ((size_t)bsize > block_max || (size_t)bsize > src_len - pos) {
                    free(st);
                    return -18;
                }
                size_t frame_rel_pos = out_pos - frame_out_start;
                int brc = rz_decode_compressed_block(
                    src + pos, (size_t)bsize,
                    window_size, block_max, st,
                    dst + frame_out_start, dst_cap - frame_out_start,
                    &frame_rel_pos);
                if (brc != 0) {
                    free(st);
                    return -19;
                }
                pos += (size_t)bsize;
                out_pos = frame_out_start + frame_rel_pos;
            } else {
                free(st);
                return -20;
            }
        }

        size_t frame_written = out_pos - frame_out_start;
        if (has_fcs && (uint64_t)frame_written != fcs_val) {
            free(st);
            return -21;
        }

        if (checksum_flag) {
            if (src_len - pos < 4U) {
                free(st);
                return -22;
            }
            uint32_t expected_ck = rz_rd_le32(src + pos);
            pos += 4U;
            uint32_t actual_ck = (uint32_t)(rec_xxh64(
                frame_written > 0U ? (dst + frame_out_start) : NULL,
                frame_written, 0ULL) & 0xFFFFFFFFULL);
            if (actual_ck != expected_ck) {
                free(st);
                return -23;
            }
        }
    }

    free(st);
    if (!saw_zstd_frame) return -24;
    if (out_written) *out_written = out_pos;
    return 0;
}

int rec_zstd_decompress_frame(const uint8_t *src, size_t src_len,
                              uint8_t *dst, size_t dst_len) {
    size_t written = 0U;
    int rc = rec_zstd_decompress_stream(src, src_len, dst, dst_len, &written);
    if (rc != 0) return rc;
    if (written != dst_len) return -25;
    return 0;
}

#endif /* REC_ZSTD_IMPLEMENTATION */

#endif /* PAEONIAOS_REC_ZSTD_H */

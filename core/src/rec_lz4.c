/* SPDX-License-Identifier: Apache-2.0
 * rec_lz4.c - Pure C11 memory-safe LZ4 raw block & LZ4-legacy decompressor.
 * Zero abort(), zero unaligned UB, strict bounds checks on every token/offset.
 */
#include "rec_lz4.h"

#include <stdlib.h>
#include <string.h>

static uint32_t rd_le32_lz4(const uint8_t p[4]) {
    return (uint32_t)p[0] |
           ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) |
           ((uint32_t)p[3] << 24);
}

int rec_lz4_decompress_block(const uint8_t *src, size_t src_len,
                             uint8_t *dst, size_t dst_cap) {
    if (!src || (!dst && dst_cap > 0)) return -1;
    if (src_len == 0) return 0;

    size_t ip = 0;
    size_t op = 0;

    for (;;) {
        if (ip >= src_len) return -2;
        unsigned int token = src[ip++];

        size_t lit_len = (size_t)(token >> 4);
        if (lit_len == 15U) {
            for (;;) {
                if (ip >= src_len) return -3;
                unsigned int s = src[ip++];
                if (lit_len > dst_cap - s) return -4;
                lit_len += s;
                if (s != 255U) break;
            }
        }

        if (lit_len > src_len - ip || lit_len > dst_cap - op) return -5;
        if (lit_len > 0) {
            memcpy(dst + op, src + ip, lit_len);
            ip += lit_len;
            op += lit_len;
        }

        if (ip == src_len) break;
        if (ip + 2U > src_len) return -6;

        size_t offset = (size_t)src[ip] | ((size_t)src[ip + 1U] << 8);
        ip += 2U;
        if (offset == 0 || offset > op) return -7;

        size_t match_len = (size_t)(token & 0x0FU);
        if (match_len == 15U) {
            for (;;) {
                if (ip >= src_len) return -8;
                unsigned int s = src[ip++];
                if (match_len > dst_cap - s - 4U) return -9;
                match_len += s;
                if (s != 255U) break;
            }
        }
        match_len += 4U;
        if (match_len > dst_cap - op) return -10;

        size_t match_pos = op - offset;
        if (offset >= match_len) {
            memcpy(dst + op, dst + match_pos, match_len);
            op += match_len;
        } else {
            for (size_t i = 0; i < match_len; ++i) {
                dst[op + i] = dst[match_pos + i];
            }
            op += match_len;
        }
    }

    return (int)op;
}

int rec_lz4_legacy_decompress(const uint8_t *src, size_t src_len,
                              size_t max_out_bytes,
                              uint8_t **out_buf, size_t *out_len) {
    if (!src || src_len < 8U || !out_buf || !out_len || max_out_bytes == 0) return -1;
    if (rd_le32_lz4(src) != REC_LZ4_LEGACY_MAGIC) return -2;

    size_t cap = src_len * 4U;
    if (cap < 65536U) cap = 65536U;
    if (cap > max_out_bytes) cap = max_out_bytes;

    uint8_t *out = (uint8_t *)malloc(cap);
    if (!out) return -3;

    uint8_t *blk_tmp = (uint8_t *)malloc(REC_LZ4_LEGACY_BLKMAX);
    if (!blk_tmp) {
        free(out);
        return -3;
    }

    size_t pos = 4U;
    size_t total = 0;
    while (pos + 4U <= src_len) {
        uint32_t csize = rd_le32_lz4(src + pos);
        pos += 4U;
        if (csize == 0) break;
        if (csize == REC_LZ4_LEGACY_MAGIC) continue;
        if (csize > REC_LZ4_LEGACY_BLKMAX || csize > src_len - pos) {
            free(blk_tmp);
            free(out);
            return -4;
        }

        int dec = rec_lz4_decompress_block(src + pos, csize, blk_tmp, REC_LZ4_LEGACY_BLKMAX);
        if (dec < 0) {
            free(blk_tmp);
            free(out);
            return -5;
        }
        pos += csize;

        if ((size_t)dec > max_out_bytes - total) {
            free(blk_tmp);
            free(out);
            return -6;
        }
        if (total + (size_t)dec > cap) {
            size_t ncap = cap * 2U;
            while (ncap < total + (size_t)dec) ncap *= 2U;
            if (ncap > max_out_bytes) ncap = max_out_bytes;
            uint8_t *nb = (uint8_t *)realloc(out, ncap);
            if (!nb) {
                free(blk_tmp);
                free(out);
                return -3;
            }
            out = nb;
            cap = ncap;
        }
        if (dec > 0) {
            memcpy(out + total, blk_tmp, (size_t)dec);
            total += (size_t)dec;
        }
    }

    free(blk_tmp);
    while (pos < src_len && src[pos] == 0) pos++;
    if (pos != src_len) {
        free(out);
        return -7;
    }

    *out_buf = out;
    *out_len = total;
    return 0;
}

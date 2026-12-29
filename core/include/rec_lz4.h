/* SPDX-License-Identifier: Apache-2.0
 * rec_lz4.h - Pure C11 memory-safe LZ4 raw block & LZ4-legacy (0x184C2102)
 * decompressor for Stage-1 init ramdisk unpacking and DSOT v2.1 chunks.
 */
#ifndef PAEONIAOS_REC_LZ4_H
#define PAEONIAOS_REC_LZ4_H

#include <stddef.h>
#include <stdint.h>

#define REC_LZ4_LEGACY_MAGIC   0x184C2102U
#define REC_LZ4_LEGACY_BLKMAX  (8U * 1024U * 1024U)

int rec_lz4_decompress_block(const uint8_t *src, size_t src_len,
                             uint8_t *dst, size_t dst_cap);

int rec_lz4_legacy_decompress(const uint8_t *src, size_t src_len,
                              size_t max_out_bytes,
                              uint8_t **out_buf, size_t *out_len);

#endif

/* SPDX-License-Identifier: Apache-2.0
 * sota_format.h - Sovereign Self-Signed Lossless OTA v2.1 ("DSOT") Wire Format
 */
#ifndef UNIOHOS_SOTA_FORMAT_H
#define UNIOHOS_SOTA_FORMAT_H

#include <stdint.h>

#define DSOT_MAGIC                "DSOT"
#define DSOT_VERSION_V2           2U
#define DSOT_VERSION_V2_1         21U
#define DSOT_HDR_SIZE             72U
#define DSOT_SIGNED_HDR_PREFIX    40U
#define DSOT_RSA4096_SIG_LEN      512U
#define DSOT_DEFAULT_CHUNK_SIZE   65536U

#define DSOT_SIG_RSA4096_PSS      1U
#define DSOT_SIG_RSA4096_PKCS1    2U

#define DSOT_FLAG_ZERO_DATA_WIPE  (1U << 0)
#define DSOT_FLAG_POWERWASH       (1U << 1)
#define DSOT_FLAG_ATOMIC_MULTI    (1U << 2)
#define DSOT_FLAG_ENFORCE_ARB     (1U << 3)

#define DSOT_KIND_VENDOR_BOOT_B   1U
#define DSOT_KIND_SUPER_B_LOG     2U
#define DSOT_KIND_DIJUN_EXT       3U
#define DSOT_KIND_BOOT_CHAIN_B    4U

#define DSOT_TGT_FLAG_INCREMENTAL (1U << 0)

#define DSOT_COMP_RAW             0U
#define DSOT_COMP_ZSTD            1U
#define DSOT_COMP_ZERO            2U
#define DSOT_COMP_COPY_BASE       3U
#define DSOT_COMP_LZ4_RAW         4U

#define DSOT_TARGET_HDR_SIZE      280U
#define DSOT_CHUNK_ENTRY_SIZE     56U

#define DSOT_MAX_TARGETS          16U
#define DSOT_MAX_CHUNKS_PER_TGT   65536U
#define DSOT_MAX_MANIFEST_BYTES   (4U * 1024U * 1024U)
#define DSOT_MAX_CHUNK_BYTES      (4U * 1024U * 1024U)

#endif

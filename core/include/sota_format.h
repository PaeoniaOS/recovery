/* SPDX-License-Identifier: Apache-2.0
 * sota_format.h - Sovereign Self-Signed Lossless OTA v2.2 ("DSOT") Wire Format
 *
 * Canonical shared protocol header (kept byte-for-byte identical across
 * xiaomi-dijun-bsp and paeoniaos-recovery; backward-compatible with v2.0/v2.1).
 *
 * File Layout (Little-Endian):
 *
 *   [0 .. 72)                     : Base header (DSOT_HDR_SIZE_V21 = 72 bytes)
 *     [0..4)   magic              : "DSOT"
 *     [4..8)   version            : 2 (V2), 21 (V2_1), or 22 (V2_2)
 *     [8..12)  sig_scheme         : 1=RSA4096-PSS-SHA256, 2=RSA4096-PKCS1v15-SHA256
 *     [12..16) flags              : DSOT_FLAG_* (ZERO_DATA_WIPE required, POWERWASH forbidden)
 *     [16..24) target_slot[8]     : "_a", "a", "_b", "b", or v2.2 "auto"/"inactive"
 *     [24..28) manifest_len       : binary manifest length in bytes
 *     [28..32) sig_len            : 512 (DSOT_RSA4096_SIG_LEN)
 *     [32..36) num_targets        : 1..16 (DSOT_MAX_TARGETS)
 *     [36..40) anti_rollback_seq  : monotonically increasing security sequence
 *     [40..72) manifest_sha256    : SHA-256 over binary manifest
 *
 *   [72 .. 256)                   : v2.2 Extended Header (ONLY when version == 22; 184 bytes)
 *     [72..76)   ext_hdr_size     : 184 (DSOT_V22_EXT_SIZE)
 *     [76..80)   version_code     : monotonic official OTA integer version_code
 *     [80..112)  version_tuple[8] : 8 x uint32 LE official compare key
 *                                   (major, minor, patch, build, sp, rev, ch_rank, ch_seq)
 *     [112..144) min_ver_tuple[8] : 8 x uint32 LE optional minimum source version (0=none)
 *     [144..148) min_version_code : uint32 LE optional minimum source version_code (0=none)
 *     [148..152) default_chunk_sz : uint32 LE configured chunk size (64K / 256K / 1M / 4M)
 *     [152..196) signing_key_fp   : 44-byte NUL-padded uppercase hex key fingerprint/serial
 *     [196..240) source_key_fp    : 44-byte NUL-padded uppercase hex base key fingerprint
 *     [240..248) total_raw_bytes  : uint64 LE declared total raw bytes across all targets
 *     [248..252) pkg_mode         : uint32 LE DSOT_PKG_MODE_*
 *     [252..256) reserved         : uint32 LE (must be 0)
 *
 *   [hdr_size .. hdr_size + manifest_len) : Binary manifest
 *     Each target:
 *       v2.0/v2.1 target header   : 280 bytes (DSOT_TARGET_HDR_SIZE_V21)
 *       v2.2 target header        : 304 bytes (DSOT_TARGET_HDR_SIZE_V22)
 *         [0..64)    name[64]
 *         [64..192)  install_path[128]
 *         [192..196) kind         : DSOT_KIND_* (slot-agnostic in v2.2)
 *         [196..200) chunk_size   : configurable up to 4 MiB (64K / 256K / 1M)
 *         [200..208) raw_size     : uint64 LE (> 8 GiB supported)
 *         [208..212) num_chunks   : uint32 LE chunk count
 *         [212..216) target_flags : DSOT_TGT_FLAG_*
 *         [216..248) raw_sha256[32]
 *         [248..280) merkle_root[32]
 *         --- v2.2 extension [280..304) ---
 *         [280..288) target_base_offset : uint64 LE 64-bit write offset in partition
 *         [288..296) num_chunks_64      : uint64 LE 64-bit chunk count
 *         [296..300) logical_role       : uint32 LE DSOT_ROLE_*
 *         [300..304) reserved           : uint32 LE (must be 0)
 *       Followed by num_chunks * 56-byte chunk entries (DSOT_CHUNK_ENTRY_SIZE):
 *         [0..8)   data_offset    : uint64 LE (pkg payload offset or COPY_BASE src offset)
 *         [8..12)  comp_size      : uint32 LE compressed bytes (0 for ZERO / COPY_BASE)
 *         [12..16) raw_size       : uint32 LE uncompressed chunk bytes
 *         [16..20) compression    : uint32 LE DSOT_COMP_*
 *         [20..24) chunk_flags    : uint32 LE DSOT_CHUNK_FLAG_* (0 in v2.1)
 *         [24..56) raw_sha256[32]
 *
 *   [hdr_size + manifest_len .. +512) : RSA-4096 signature over:
 *     v2.0/v2.1 : SHA-256(hdr[0..40) || manifest[0..manifest_len))
 *     v2.2      : SHA-256(hdr[0..40) || hdr[72..256) || manifest[0..manifest_len))
 *
 *   [data_base .. EOF)            : Concatenated chunk blobs (64-bit data_offset)
 */
#ifndef PAEONIAOS_SOTA_FORMAT_H
#define PAEONIAOS_SOTA_FORMAT_H

#ifndef DIJUN_SOTA_FORMAT_H
#define DIJUN_SOTA_FORMAT_H 1
#endif

#include <stddef.h>
#include <stdint.h>

#define DSOT_MAGIC                    "DSOT"
#define DSOT_VERSION_V2               2U
#define DSOT_VERSION_V2_1             21U
#define DSOT_VERSION_V2_2             22U

#define DSOT_HDR_SIZE                 72U
#define DSOT_HDR_SIZE_V21             72U
#define DSOT_V22_EXT_SIZE             184U
#define DSOT_HDR_SIZE_V22             (DSOT_HDR_SIZE_V21 + DSOT_V22_EXT_SIZE)
#define DSOT_SIGNED_HDR_PREFIX        40U
#define DSOT_RSA4096_SIG_LEN          512U

/* DSOT v2.2 extended header byte offsets (within [0..256)) */
#define DSOT_V22_OFF_EXT_SIZE         72U
#define DSOT_V22_OFF_VERSION_CODE     76U
#define DSOT_V22_OFF_VERSION_TUPLE    80U
#define DSOT_V22_OFF_MIN_VER_TUPLE    112U
#define DSOT_V22_OFF_MIN_VER_CODE     144U
#define DSOT_V22_OFF_DEF_CHUNK_SIZE   148U
#define DSOT_V22_OFF_SIGNING_KEY_FP   152U
#define DSOT_V22_OFF_SOURCE_KEY_FP    196U
#define DSOT_V22_OFF_TOTAL_RAW        240U
#define DSOT_V22_OFF_PKG_MODE         248U
#define DSOT_V22_OFF_RESERVED         252U

/* Configurable chunk sizes (breaking 65536 * 64 KiB = 4.0 GiB ceiling) */
#define DSOT_MIN_CHUNK_BYTES          4096U
#define DSOT_DEFAULT_CHUNK_SIZE       65536U
#define DSOT_CHUNK_SIZE_64K           65536U
#define DSOT_CHUNK_SIZE_256K          262144U
#define DSOT_CHUNK_SIZE_1M            1048576U
#define DSOT_CHUNK_SIZE_4M            4194304U
#define DSOT_MAX_CHUNK_BYTES          DSOT_CHUNK_SIZE_4M

/* Signature schemes */
#define DSOT_SIG_RSA4096_PSS          1U
#define DSOT_SIG_RSA4096_PKCS1        2U

/* Package header flags */
#define DSOT_FLAG_ZERO_DATA_WIPE      (1U << 0)
#define DSOT_FLAG_POWERWASH           (1U << 1) /* STRICTLY FORBIDDEN */
#define DSOT_FLAG_ATOMIC_MULTI        (1U << 2) /* Required for cross-key full 5+super */
#define DSOT_FLAG_ENFORCE_ARB         (1U << 3) /* Enforce anti_rollback_seq >= min_seq */
#define DSOT_FLAG_CROSS_KEY           (1U << 4) /* Key rotation: MUST set ATOMIC_MULTI */
#define DSOT_FLAG_DYNAMIC_SLOT        (1U << 5) /* Symmetric _a <-> _b inactive-slot resolve */
#define DSOT_FLAG_SPARSE_64BIT        (1U << 6) /* 64-bit offsets / >4 GiB sparse stream */
#define DSOT_V21_KNOWN_FLAGS_MASK     0x0000000FU
#define DSOT_V22_KNOWN_FLAGS_MASK     0x0000007FU

/* DSOT v2.2 package modes */
#define DSOT_PKG_MODE_UNSPECIFIED     0U
#define DSOT_PKG_MODE_SAMEKEY_DELTA   1U /* Same-key logical volume block delta */
#define DSOT_PKG_MODE_CROSSKEY_FULL5  2U /* Cross-key full 5-small + super atomic package */
#define DSOT_PKG_MODE_FULL_GENERIC    3U /* Same-key full image(s) */

/* DSOT v2.2 slot-agnostic target kinds (symmetric _a <-> _b inactive-slot mapping) */
#define DSOT_KIND_VENDOR_BOOT         1U /* vendor_boot_<inactive> */
#define DSOT_KIND_SUPER_LOGICAL       2U /* logical volume <part>_<inactive> or super */
#define DSOT_KIND_DIJUN_EXT           3U /* /data/dijun-ext/<name>.erofs (unslotted) */
#define DSOT_KIND_BOOT_CHAIN          4U /* boot/init_boot/recovery/dtbo/vbmeta*_<inactive> */
#define DSOT_KIND_DIAG_BOOT           5U /* diag vendor_boot staged under /data/ota_package/diag/ */
#define DSOT_KIND_SUPER_RAW           6U /* unslotted /dev/block/by-name/super (>8 GiB) */

/* Backward-compatible v2.1 target kind aliases (kept for v2.1 callers only) */
#define DSOT_KIND_VENDOR_BOOT_B       DSOT_KIND_VENDOR_BOOT
#define DSOT_KIND_SUPER_B_LOG         DSOT_KIND_SUPER_LOGICAL
#define DSOT_KIND_BOOT_CHAIN_B        DSOT_KIND_BOOT_CHAIN

/* DSOT v2.2 target logical roles & mandatory cross-key full 5-small + super bitmask */
#define DSOT_ROLE_NONE                0U
#define DSOT_ROLE_BOOT                (1U << 0)
#define DSOT_ROLE_INIT_BOOT           (1U << 1)
#define DSOT_ROLE_VENDOR_BOOT         (1U << 2)
#define DSOT_ROLE_RECOVERY            (1U << 3)
#define DSOT_ROLE_DIAG                (1U << 4)
#define DSOT_ROLE_SUPER               (1U << 5)
#define DSOT_ROLE_SUPER_LOGICAL       (1U << 6)
#define DSOT_ROLE_DIJUN_EXT           (1U << 7)

#define DSOT_CROSSKEY_REQUIRED_MASK \
    (DSOT_ROLE_BOOT | DSOT_ROLE_INIT_BOOT | DSOT_ROLE_VENDOR_BOOT | \
     DSOT_ROLE_RECOVERY | DSOT_ROLE_DIAG | DSOT_ROLE_SUPER)

/* Target & chunk flags */
#define DSOT_TGT_FLAG_INCREMENTAL     (1U << 0)
#define DSOT_TGT_FLAG_BASE_ACTIVE_SLOT (1U << 1) /* COPY_BASE reads from active slot */

#define DSOT_CHUNK_FLAG_SRC_OFF_EXPLICIT (1U << 0) /* COPY_BASE data_offset explicit even at 0 */

/* Compression algorithms */
#define DSOT_COMP_RAW                 0U
#define DSOT_COMP_ZSTD                1U
#define DSOT_COMP_ZERO                2U
#define DSOT_COMP_COPY_BASE           3U
#define DSOT_COMP_LZ4_RAW             4U

/* Target header & chunk entry wire sizes */
#define DSOT_TARGET_HDR_SIZE          280U
#define DSOT_TARGET_HDR_SIZE_V21      280U
#define DSOT_TARGET_HDR_SIZE_V22      304U
#define DSOT_TGT_V22_OFF_BASE_OFFSET  280U
#define DSOT_TGT_V22_OFF_NUM_CHUNKS64 288U
#define DSOT_TGT_V22_OFF_LOGICAL_ROLE 296U
#define DSOT_TGT_V22_OFF_RESERVED     300U
#define DSOT_CHUNK_ENTRY_SIZE         56U

/* Bounds & 64-bit capacity limits */
#define DSOT_MAX_TARGETS              16U
#define DSOT_MAX_CHUNKS_PER_TGT_V21   65536U
#define DSOT_MAX_CHUNKS_PER_TGT_V22   1048576U
#define DSOT_MAX_CHUNKS_PER_TGT       DSOT_MAX_CHUNKS_PER_TGT_V22
#define DSOT_MAX_MANIFEST_BYTES_V21   (4U * 1024U * 1024U)
#define DSOT_MAX_MANIFEST_BYTES_V22   (64U * 1024U * 1024U)
#define DSOT_MAX_MANIFEST_BYTES       DSOT_MAX_MANIFEST_BYTES_V22
#define DSOT_MAX_TARGET_RAW_BYTES     (64ULL * 1024ULL * 1024ULL * 1024ULL)

/* Official v1.0 8-tuple version compare key & key fingerprint limits */
#define DSOT_VERSION_TUPLE_LEN        8U
#define DSOT_CHANNEL_ALPHA            0U
#define DSOT_CHANNEL_BETA             1U
#define DSOT_CHANNEL_RC               2U
#define DSOT_CHANNEL_RELEASE          3U

#define DSOT_KEY_FP_MIN_HEX           8U
#define DSOT_KEY_FP_MAX_HEX           40U
#define DSOT_KEY_FP_BUF_LEN           44U

#ifndef DSOT_OTA_SLOT_T_DEFINED
#define DSOT_OTA_SLOT_T_DEFINED 1
typedef enum {
    OTA_SLOT_INVALID = 0,
    OTA_SLOT_A       = 1,
    OTA_SLOT_B       = 2
} ota_slot_t;
#endif

typedef struct {
    uint32_t major;
    uint32_t minor;
    uint32_t patch;
    uint32_t build;
    uint32_t service_pack;
    uint32_t revision;
    uint32_t channel_rank;     /* 0=alpha, 1=beta, 2=rc, 3=release */
    uint32_t channel_sequence; /* >=1 for pre-release, 0 for release */
} dsot_version_tuple_t;

/* Canonical 14 mandatory L2/GPT permanent read-only partitions */
#define DSOT_CORE_READONLY_BLACKLIST_COUNT 14U
#define DSOT_CORE_READONLY_BLACKLIST_INIT \
    "xloader", "xrse", "xhee", "xspm", "xsps", \
    "bl2", "bl31", "uefi", "tee", "gpt", \
    "persist", "frp", "modem_secure", "boot_logo"

/* Unified complete L2/GPT/firmware/calibration/security permanent read-only blacklist
 * shared identically by xiaomi-dijun-bsp and paeoniaos-recovery. */
#define DSOT_FULL_READONLY_BLACKLIST_INIT \
    DSOT_CORE_READONLY_BLACKLIST_INIT, \
    "xsp", "mitee", "xring_tee", "mitee_log", \
    "bl32", "uefisecapp", "tee1", "tee2", "teeos", \
    "abl", "xbl", "xbl_config", "tz", "hyp", "preloader", "lk", "lk2", \
    "rom_ext", "auth_cert", "devcfg", "keymaster", "aop", "scp", "sspm", \
    "mcupm", "spmfw", "gz", "dpm", "ddr", "ddr_fw", "ddr_param", "dram_para", \
    "lpctrl", "xctrl_cpu", "xctrl_ddr", "sec_dtbo", "hdcp", "pvmfw", \
    "adsp", "isp", "npu", "sensorhub", "audio_dsp", "vcp", "ccu", "gpueb", \
    "pi_img", "apu", "apupysys", "mvpu_algo", "cam_vpu1", "cam_vpu2", "cam_vpu3", \
    "connsys_bt", "connsys_gnss", "connsys_wifi", \
    "imagefv", "shrm", "pmu", "cpucp", "qupfw", "featenabler", "apdp", "msadp", \
    "spunvm", "multiimgoem", "spu", "cdt", \
    "logo", "splash", \
    "pgpt", "sgpt", "ptable", "mbr", "ebr", "rpmb", "efuse", \
    "seccfg", "secdata", "otp", "keystore", \
    "userdata", "metadata", "persistbak", \
    "nvdata", "nvcfg", "nvram", "nvmem", "nvme", \
    "conn_calidata", "certification", "secure_storage", \
    "modemnvm_factory", "modemnvm_backup", "modemnvm_img", \
    "proinfo", "protect_f", "protect_s", "protect1", "protect2", \
    "modem", "md1img", "md1dsp", "md3img", "md_udc", "sap", "mcf_ota", "connfem", \
    "misc", "miscdata", "para", "boot_para", "expdb", "bk01", "ffu", "gsort", "countrycode", \
    "devinfo", "logfs", "rescue", \
    "efs", "fsg", "fsc", "modemst1", "modemst2", "oeminfo", \
    "pstore", "ramdump", "minidump", "rawdump", "bootfail_info", "rrecord"

static inline int dsot_version_tuple_is_zero(const dsot_version_tuple_t *v) {
    if (!v) return 1;
    return (v->major == 0U && v->minor == 0U && v->patch == 0U && v->build == 0U &&
            v->service_pack == 0U && v->revision == 0U &&
            v->channel_rank == 0U && v->channel_sequence == 0U) ? 1 : 0;
}

static inline int dsot_version_tuple_is_valid(const dsot_version_tuple_t *v) {
    if (!v) return 0;
    if (v->revision == 0U) return 0;
    if (v->channel_rank > DSOT_CHANNEL_RELEASE) return 0;
    if (v->channel_rank == DSOT_CHANNEL_RELEASE) {
        if (v->channel_sequence != 0U) return 0;
    } else {
        if (v->channel_sequence == 0U) return 0;
    }
    return 1;
}

/* Pure integer 8-tuple compare (strictly forbids lexical sorting).
 * Returns -1 if a < b, 0 if a == b, +1 if a > b.
 */
static inline int dsot_version_tuple_cmp(const dsot_version_tuple_t *a,
                                         const dsot_version_tuple_t *b) {
    const uint32_t av[DSOT_VERSION_TUPLE_LEN] = {
        a->major, a->minor, a->patch, a->build,
        a->service_pack, a->revision, a->channel_rank, a->channel_sequence
    };
    const uint32_t bv[DSOT_VERSION_TUPLE_LEN] = {
        b->major, b->minor, b->patch, b->build,
        b->service_pack, b->revision, b->channel_rank, b->channel_sequence
    };
    for (size_t i = 0U; i < DSOT_VERSION_TUPLE_LEN; ++i) {
        if (av[i] < bv[i]) return -1;
        if (av[i] > bv[i]) return 1;
    }
    return 0;
}

static inline int dsot_is_ascii_hex_char(char c) {
    return ((c >= '0' && c <= '9') ||
            (c >= 'a' && c <= 'f') ||
            (c >= 'A' && c <= 'F')) ? 1 : 0;
}

static inline char dsot_ascii_upper_hex(char c) {
    return (c >= 'a' && c <= 'f') ? (char)(c - ('a' - 'A')) : c;
}

static inline int dsot_key_fp_is_valid(const char *fp) {
    if (!fp) return 0;
    size_t len = 0U;
    while (fp[len] != '\0') {
        if (len >= DSOT_KEY_FP_MAX_HEX) return 0;
        if (!dsot_is_ascii_hex_char(fp[len])) return 0;
        len++;
    }
    return (len >= DSOT_KEY_FP_MIN_HEX && len <= DSOT_KEY_FP_MAX_HEX) ? 1 : 0;
}

/* Compare two validated signing key fingerprints (case-insensitive hex).
 * Supports exact equality (e.g. "525F1DFB" == "525F1DFB") and prefix match when
 * one side is a >=8-hex prefix and the other is a full 40-hex certificate serial.
 */
static inline int dsot_key_fp_equal(const char *a, const char *b) {
    if (!dsot_key_fp_is_valid(a) || !dsot_key_fp_is_valid(b)) return 0;
    size_t la = 0U, lb = 0U;
    while (a[la] != '\0') la++;
    while (b[lb] != '\0') lb++;
    size_t cmp_len = la;
    if (la != lb) {
        size_t shorter = (la < lb) ? la : lb;
        size_t longer  = (la > lb) ? la : lb;
        if (shorter < DSOT_KEY_FP_MIN_HEX || longer != DSOT_KEY_FP_MAX_HEX) {
            return 0;
        }
        cmp_len = shorter;
    }
    for (size_t i = 0U; i < cmp_len; ++i) {
        if (dsot_ascii_upper_hex(a[i]) != dsot_ascii_upper_hex(b[i])) return 0;
    }
    return 1;
}

#endif

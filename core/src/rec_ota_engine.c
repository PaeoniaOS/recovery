/* SPDX-License-Identifier: Apache-2.0
 * rec_ota_engine.c - Independent DSOT v2.1 Sovereign Offline OTA Engine + Scanner
 */
#define _GNU_SOURCE
#include "rec_ota_engine.h"
#include "rec_crypto.h"
#include "rec_i18n.h"
#include "rec_lz4.h"

#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

static sota_zstd_decompress_cb_t g_zstd_cb = NULL;

void sota_register_zstd_decoder(sota_zstd_decompress_cb_t fn) {
    g_zstd_cb = fn;
}

static void set_err(char *buf, size_t cap, const char *msg) {
    if (!buf || cap == 0) return;
    snprintf(buf, cap, "%s", msg ? msg : "");
}

static uint64_t read_le64(const uint8_t p[8]) {
    return ((uint64_t)p[0])       | ((uint64_t)p[1] << 8)  |
           ((uint64_t)p[2] << 16) | ((uint64_t)p[3] << 24) |
           ((uint64_t)p[4] << 32) | ((uint64_t)p[5] << 40) |
           ((uint64_t)p[6] << 48) | ((uint64_t)p[7] << 56);
}

static uint32_t read_le32(const uint8_t p[4]) {
    return ((uint32_t)p[0]) | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static int read_exact(int fd, uint8_t *buf, size_t len) {
    size_t got = 0;
    while (got < len) {
        ssize_t r = read(fd, buf + got, len - got);
        if (r < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        if (r == 0) return -1;
        got += (size_t)r;
    }
    return 0;
}

static int write_exact(int fd, const uint8_t *buf, size_t len) {
    size_t sent = 0;
    while (sent < len) {
        ssize_t w = write(fd, buf + sent, len - sent);
        if (w < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        if (w == 0) return -1;
        sent += (size_t)w;
    }
    return 0;
}

static int decode_zstd_minimal_frame(const uint8_t *src, size_t src_len,
                                     uint8_t *dst, size_t dst_len) {
    if (src_len < 6U) return -1;
    if (read_le32(src) != 0xFD2FB528U) return -2;

    uint8_t fhd = src[4];
    int single_seg = (fhd >> 5) & 1;
    int checksum_flag = (fhd >> 2) & 1;
    int dict_id_flag = fhd & 3;
    int fcs_flag = (fhd >> 6) & 3;

    size_t pos = 5U;
    if (!single_seg) pos += 1U;
    static const size_t kDictBytes[4] = {0U, 1U, 2U, 4U};
    pos += kDictBytes[dict_id_flag];
    size_t fcs_bytes = 0U;
    if (fcs_flag == 0 && single_seg) fcs_bytes = 1U;
    else if (fcs_flag == 1) fcs_bytes = 2U;
    else if (fcs_flag == 2) fcs_bytes = 4U;
    else if (fcs_flag == 3) fcs_bytes = 8U;
    if (pos + fcs_bytes > src_len) return -3;
    if (fcs_bytes > 0U) {
        uint64_t fcs_val = 0ULL;
        for (size_t i = 0; i < fcs_bytes; ++i) {
            fcs_val |= ((uint64_t)src[pos + i]) << (i * 8U);
        }
        if (fcs_flag == 1) fcs_val += 256ULL;
        if (fcs_val != (uint64_t)dst_len) return -3;
    }
    pos += fcs_bytes;

    size_t out_off = 0U;
    int last_block = 0;
    while (!last_block) {
        if (pos + 3U > src_len) return -4;
        uint32_t bh = (uint32_t)src[pos] |
                      ((uint32_t)src[pos + 1U] << 8) |
                      ((uint32_t)src[pos + 2U] << 16);
        pos += 3U;
        last_block = (int)(bh & 1U);
        uint32_t btype = (bh >> 1) & 3U;
        uint32_t bsize = bh >> 3;

        if (btype == 0U) {
            if (bsize > src_len - pos || bsize > dst_len - out_off) return -5;
            memcpy(dst + out_off, src + pos, bsize);
            pos += bsize;
            out_off += bsize;
        } else if (btype == 1U) {
            if (pos + 1U > src_len || bsize > dst_len - out_off) return -6;
            memset(dst + out_off, src[pos], bsize);
            pos += 1U;
            out_off += bsize;
        } else {
            return -7;
        }
    }

    if (checksum_flag) {
        if (pos + 4U > src_len) return -8;
        pos += 4U;
    }
    if (pos != src_len || out_off != dst_len) return -9;
    return 0;
}

void ota_audit_log(const char *audit_path, const char *event, const char *detail) {
    if (!audit_path || audit_path[0] == '\0') return;
    int fd = open(audit_path, O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0600);
    if (fd < 0) return;
    char line[512];
    long long ts = (long long)time(NULL);
    int n = snprintf(line, sizeof(line), "ts=%lld event=%s detail=%s\n",
                     ts, event ? event : "UNKNOWN", detail ? detail : "-");
    if (n > 0 && (size_t)n < sizeof(line)) {
        ssize_t wr = write(fd, line, (size_t)n);
        (void)wr;
    }
    close(fd);
}

static int ota_has_double_slot_suffix(const char *s, size_t len) {
    if (!s || len < 4U) return 0;
    char c1 = (char)tolower((unsigned char)s[len - 3U]);
    char c2 = (char)tolower((unsigned char)s[len - 1U]);
    return (s[len - 4U] == '_' && (c1 == 'a' || c1 == 'b') &&
            s[len - 2U] == '_' && (c2 == 'a' || c2 == 'b')) ? 1 : 0;
}

int ota_is_partition_blacklisted(const char *part_name) {
    if (!part_name || part_name[0] == '\0') return 1;
    size_t len = strlen(part_name);
    char lower[OTA_MAX_NAME_LEN];
    if (len >= sizeof(lower)) return 1;
    for (size_t i = 0; i < len; ++i) {
        lower[i] = (char)tolower((unsigned char)part_name[i]);
    }
    lower[len] = '\0';

    if (strstr(lower, "gpt") != NULL ||
        strncmp(lower, "sd", 2) == 0 ||
        strncmp(lower, "mmcblk", 6) == 0 ||
        strncmp(lower, "bootlu", 6) == 0 ||
        strncmp(lower, "nvme", 4) == 0 ||
        strncmp(lower, "xloader", 7) == 0 ||
        strncmp(lower, "boot_logo", 9) == 0 ||
        strncmp(lower, "xctrl_", 6) == 0) {
        return 1;
    }

    /* Strip trailing `_a` / `_b` / `_bak` / `_backup` suffixes so e.g. `xloader_a`,
     * `uefi_bak_b`, `boot_logo_backup`, or `tee_a_b` resolve to their forbidden base name. */
    size_t blen = len;
    for (;;) {
        if (blen >= 2U && lower[blen - 2U] == '_' &&
            (lower[blen - 1U] == 'a' || lower[blen - 1U] == 'b')) {
            blen -= 2U;
            lower[blen] = '\0';
        } else if (blen >= 4U && strcmp(lower + blen - 4U, "_bak") == 0) {
            blen -= 4U;
            lower[blen] = '\0';
        } else if (blen >= 7U && strcmp(lower + blen - 7U, "_backup") == 0) {
            blen -= 7U;
            lower[blen] = '\0';
        } else {
            break;
        }
    }
    if (blen == 0U) return 1;

    static const char *const kBlacklist[] = {
        /* L2 boot chain, XRING O1 Tier 4-5 XRING_CONT firmware & security enclaves */
        "xloader", "xrse", "xhee", "xspm", "xsps", "xsp", "mitee", "xring_tee", "mitee_log",
        "bl2", "bl31", "bl32", "uefi", "uefisecapp", "tee", "tee1", "tee2",
        "abl", "xbl", "xbl_config", "tz", "hyp", "preloader", "lk", "lk2",
        "rom_ext", "auth_cert", "devcfg", "keymaster", "aop", "scp", "sspm",
        "mcupm", "spmfw", "gz", "dpm", "ddr", "ddr_fw", "ddr_param", "dram_para",
        "lpctrl", "xctrl_cpu", "xctrl_ddr", "sec_dtbo", "hdcp", "pvmfw",
        "adsp", "isp", "npu", "sensorhub", "audio_dsp", "vcp", "ccu", "gpueb",
        "pi_img", "apu", "apupysys", "mvpu_algo", "cam_vpu1", "cam_vpu2", "cam_vpu3",
        "connsys_bt", "connsys_gnss", "connsys_wifi",
        "imagefv", "shrm", "cpucp", "qupfw", "featenabler", "apdp", "msadp",
        "spunvm", "multiimgoem", "spu", "cdt",
        /* Unverified UEFI boot logo / splash (early sync parse before fastboot USB) */
        "boot_logo", "logo", "splash",
        /* GPT / MBR / storage / security fuses */
        "gpt", "pgpt", "sgpt", "mbr", "ebr", "rpmb", "efuse", "seccfg", "secdata", "otp", "keystore",
        /* User data, metadata, 8/8 factory calibration, modem & OEM/FRP/lock */
        "userdata", "metadata", "persist", "persistbak",
        "nvdata", "nvcfg", "nvram", "nvmem",
        "proinfo", "protect_f", "protect_s", "protect1", "protect2",
        "modem", "md1img", "md1dsp", "md3img", "md_udc", "sap", "mcf_ota", "connfem",
        "misc", "miscdata", "para", "boot_para", "expdb", "bk01", "ffu", "gsort", "countrycode",
        "frp", "devinfo", "logfs", "rescue",
        "efs", "fsg", "fsc", "modemst1", "modemst2", "oeminfo",
        "pstore", "ramdump", "minidump", "rawdump", "bootfail_info", "rrecord"
    };
    for (size_t i = 0; i < sizeof(kBlacklist) / sizeof(kBlacklist[0]); ++i) {
        if (strcmp(lower, kBlacklist[i]) == 0) return 1;
    }
    return 0;
}

int ota_is_partition_allowed(const char *part_name) {
    if (!part_name || part_name[0] == '\0') return 0;
    if (ota_is_partition_blacklisted(part_name)) return 0;

    size_t len = strlen(part_name);
    char base[OTA_MAX_NAME_LEN];
    if (len >= sizeof(base)) return 0;
    if (ota_has_double_slot_suffix(part_name, len)) return 0;

    int has_slot = 0;
    memcpy(base, part_name, len + 1U);
    if (len >= 2U && base[len - 2U] == '_' &&
        (base[len - 1U] == 'a' || base[len - 1U] == 'b')) {
        base[len - 2U] = '\0';
        has_slot = 1;
    }

    if (strcmp(base, "super") == 0 || strcmp(base, "dijun_ext") == 0) {
        return has_slot ? 0 : 1;
    }

    static const char *const kWhitelist[] = {
        "system", "vendor", "product", "system_ext", "odm",
        "sys_prod", "chip_prod", "vendor_dlkm", "system_dlkm", "odm_dlkm",
        "anco_hmos", "mi_ext", "cust", "version", "preload", "patch",
        "vendor_boot", "boot", "init_boot", "recovery", "dtbo",
        "vbmeta", "vbmeta_system", "vbmeta_vendor"
    };
    for (size_t i = 0; i < sizeof(kWhitelist) / sizeof(kWhitelist[0]); ++i) {
        if (strcmp(base, kWhitelist[i]) == 0) return 1;
    }
    return 0;
}

int ota_validate_target_slot(const char *target_slot) {
    if (!target_slot) return -1;
    if (strcmp(target_slot, "_a") == 0 || strcmp(target_slot, "a") == 0 ||
        strcmp(target_slot, "_b") == 0 || strcmp(target_slot, "b") == 0) {
        return 0;
    }
    return -1;
}

static int path_has_forbidden_segment(const char *p) {
    if (!p || p[0] != '/') return 1;
    if (strstr(p, "..") != NULL) return 1;
    if (strncmp(p, "/dev/block/sd", 13) == 0 || strncmp(p, "/dev/sd", 7) == 0 ||
        strncmp(p, "/dev/block/mmcblk", 17) == 0 || strncmp(p, "/dev/block/bootlu", 17) == 0) {
        return 1;
    }

    const char *cur = p;
    while (*cur == '/') cur++;
    while (*cur != '\0') {
        const char *slash = strchr(cur, '/');
        size_t slen = slash ? (size_t)(slash - cur) : strlen(cur);
        if (slen >= OTA_MAX_NAME_LEN) {
            return 1;
        }
        if (slen > 0U) {
            char seg[OTA_MAX_NAME_LEN];
            memcpy(seg, cur, slen);
            seg[slen] = '\0';
            if (ota_is_partition_blacklisted(seg)) {
                return 1;
            }
        }
        if (!slash) break;
        cur = slash;
        while (*cur == '/') cur++;
    }
    return 0;
}

static int safe_erofs_filename(const char *fn) {
    if (!fn || fn[0] == '\0') return 0;
    size_t len = strlen(fn);
    if (len <= 6U || strcmp(fn + len - 6U, ".erofs") != 0) return 0;
    for (size_t i = 0; i < len; ++i) {
        unsigned char c = (unsigned char)fn[i];
        if (!(isalnum(c) || c == '_' || c == '-' || c == '.')) return 0;
    }
    if (strstr(fn, "..") != NULL) return 0;
    return 1;
}

int ota_validate_sota_target(const char *name, const char *install_path, uint32_t kind,
                             char *err_buf, size_t err_cap) {
    if (!name || !install_path || name[0] == '\0' || install_path[0] == '\0') {
        set_err(err_buf, err_cap, "empty target name or install_path");
        return -1;
    }
    if (path_has_forbidden_segment(install_path) || ota_is_partition_blacklisted(name)) {
        set_err(err_buf, err_cap, "BLOCKED: forbidden target (L2/GPT/boot_logo/userdata/calibration)");
        return -2;
    }

    if (kind == DSOT_KIND_VENDOR_BOOT_B) {
        if (!((strcmp(name, "vendor_boot_a") == 0 &&
               strcmp(install_path, "/dev/block/by-name/vendor_boot_a") == 0) ||
              (strcmp(name, "vendor_boot_b") == 0 &&
               strcmp(install_path, "/dev/block/by-name/vendor_boot_b") == 0))) {
            set_err(err_buf, err_cap, "BLOCKED: vendor_boot target/path mismatch");
            return -3;
        }
        return 0;
    }

    if (kind == DSOT_KIND_BOOT_CHAIN_B) {
        static const char *const kBootAllowed[] = {
            "boot_a", "boot_b",
            "init_boot_a", "init_boot_b",
            "recovery_a", "recovery_b",
            "dtbo_a", "dtbo_b",
            "vbmeta_a", "vbmeta_b",
            "vbmeta_system_a", "vbmeta_system_b",
            "vbmeta_vendor_a", "vbmeta_vendor_b"
        };
        int ok = 0;
        for (size_t i = 0; i < sizeof(kBootAllowed) / sizeof(kBootAllowed[0]); ++i) {
            if (strcmp(name, kBootAllowed[i]) == 0) { ok = 1; break; }
        }
        if (!ok) {
            set_err(err_buf, err_cap, "BLOCKED: boot chain target not in a/b whitelist");
            return -4;
        }
        char expect[128];
        snprintf(expect, sizeof(expect), "/dev/block/by-name/%s", name);
        if (strcmp(install_path, expect) != 0) {
            set_err(err_buf, err_cap, "BLOCKED: boot chain install_path mismatch");
            return -4;
        }
        return 0;
    }

    if (kind == DSOT_KIND_SUPER_B_LOG) {
        if (strcmp(name, "super") == 0 &&
            strcmp(install_path, "/dev/block/by-name/super") == 0) {
            return 0;
        }
        static const char *const kSuperAllowed[] = {
            "system_a", "system_b",
            "vendor_a", "vendor_b",
            "sys_prod_a", "sys_prod_b",
            "chip_prod_a", "chip_prod_b",
            "product_a", "product_b",
            "system_ext_a", "system_ext_b",
            "odm_a", "odm_b",
            "vendor_dlkm_a", "vendor_dlkm_b",
            "system_dlkm_a", "system_dlkm_b",
            "odm_dlkm_a", "odm_dlkm_b",
            "anco_hmos_a", "anco_hmos_b", "anco_hmos",
            "mi_ext_a", "mi_ext_b",
            "cust_a", "cust_b", "cust",
            "version_a", "version_b", "version",
            "preload_a", "preload_b", "preload",
            "patch_a", "patch_b", "patch"
        };
        int matched = 0;
        for (size_t i = 0; i < sizeof(kSuperAllowed) / sizeof(kSuperAllowed[0]); ++i) {
            if (strcmp(name, kSuperAllowed[i]) == 0) { matched = 1; break; }
        }
        if (!matched) {
            set_err(err_buf, err_cap, "BLOCKED: super target not in a/b logical whitelist");
            return -5;
        }
        char expect_path[128];
        snprintf(expect_path, sizeof(expect_path), "/dev/block/mapper/%s", name);
        if (strcmp(install_path, expect_path) != 0) {
            set_err(err_buf, err_cap, "BLOCKED: super logical install_path mismatch");
            return -6;
        }
        return 0;
    }

    if (kind == DSOT_KIND_DIJUN_EXT) {
        const char *pfx = "/data/dijun-ext/";
        size_t plen = strlen(pfx);
        if (strncmp(install_path, pfx, plen) != 0) {
            set_err(err_buf, err_cap, "BLOCKED: dijun-ext target must reside under /data/dijun-ext/");
            return -7;
        }
        const char *fn = install_path + plen;
        if (strchr(fn, '/') != NULL || !safe_erofs_filename(fn) || !safe_erofs_filename(name) ||
            strcmp(fn, name) != 0) {
            set_err(err_buf, err_cap, "BLOCKED: invalid /data/dijun-ext/*.erofs filename");
            return -8;
        }
        return 0;
    }

    set_err(err_buf, err_cap, "BLOCKED: unknown DSOT target kind");
    return -10;
}

int sota_read_anti_rollback_seq(const char *seq_file_path, uint32_t *out_seq) {
    if (!out_seq) return -1;
    *out_seq = 0U;
    if (!seq_file_path || seq_file_path[0] == '\0') return 0;

    int fd = open(seq_file_path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return (errno == ENOENT) ? 0 : -2;
    char buf[64];
    ssize_t n = read(fd, buf, sizeof(buf) - 1U);
    close(fd);
    if (n <= 0) return -3;
    buf[n] = '\0';

    char *endp = NULL;
    unsigned long val = strtoul(buf, &endp, 10);
    if (endp == buf || val > 0xFFFFFFFFUL) return -4;
    *out_seq = (uint32_t)val;
    return 0;
}

int sota_check_anti_rollback(uint32_t min_seq, uint32_t pkg_seq,
                             char *err_buf, size_t err_cap) {
    if (pkg_seq < min_seq) {
        char msg[128];
        snprintf(msg, sizeof(msg),
                 "BLOCKED: anti-rollback downgrade rejected (pkg_seq=%u < min_seq=%u)",
                 pkg_seq, min_seq);
        set_err(err_buf, err_cap, msg);
        return -1;
    }
    return 0;
}

int sota_commit_anti_rollback_seq(const char *seq_file_path, uint32_t new_seq) {
    if (!seq_file_path || seq_file_path[0] == '\0') return -1;
    uint32_t cur = 0U;
    if (sota_read_anti_rollback_seq(seq_file_path, &cur) == 0 && new_seq < cur) return -2;
    int fd = open(seq_file_path, O_WRONLY | O_CREAT | O_CLOEXEC, 0644);
    if (fd < 0) return -3;
    char out[32];
    int len = snprintf(out, sizeof(out), "%u\n", new_seq);
    int rc = 0;
    if (len <= 0 || write_exact(fd, (const uint8_t *)out, (size_t)len) != 0 ||
        ftruncate(fd, (off_t)len) != 0 || fsync(fd) != 0) {
        rc = -4;
    }
    close(fd);
    return rc;
}

int sota_compute_merkle_root(const uint8_t *leaves, uint32_t count, uint8_t out_root[32]) {
    if (!out_root) return -1;
    if (count == 0) {
        rec_sha256_oneshot((const uint8_t *)"", 0, out_root);
        return 0;
    }
    if (!leaves) return -1;
    uint8_t *cur = (uint8_t *)malloc((size_t)count * 32U);
    if (!cur) return -2;
    memcpy(cur, leaves, (size_t)count * 32U);
    uint32_t n = count;
    while (n > 1U) {
        uint32_t next_n = (n + 1U) / 2U;
        for (uint32_t i = 0; i < next_n; ++i) {
            const uint8_t *left = cur + (size_t)(i * 2U) * 32U;
            const uint8_t *right = (i * 2U + 1U < n) ? (cur + (size_t)(i * 2U + 1U) * 32U) : left;
            uint8_t pair[64];
            memcpy(pair, left, 32U);
            memcpy(pair + 32U, right, 32U);
            rec_sha256_oneshot(pair, 64U, cur + (size_t)i * 32U);
        }
        n = next_n;
    }
    memcpy(out_root, cur, 32U);
    free(cur);
    return 0;
}

static int load_pub_der_file(const char *path, rec_rsa4096_pub_t *out,
                             char *err_buf, size_t err_cap) {
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        set_err(err_buf, err_cap, "cannot open sovereign_ota_pub.der");
        return -1;
    }
    struct stat st;
    if (fstat(fd, &st) != 0 || st.st_size < 64 || st.st_size > 4096) {
        close(fd);
        set_err(err_buf, err_cap, "invalid sovereign_ota_pub.der size");
        return -2;
    }
    uint8_t der[4096];
    if (read_exact(fd, der, (size_t)st.st_size) != 0) {
        close(fd);
        set_err(err_buf, err_cap, "failed reading sovereign_ota_pub.der");
        return -3;
    }
    close(fd);
    if (rec_rsa4096_parse_pub_der(der, (size_t)st.st_size, out) != 0) {
        set_err(err_buf, err_cap, "invalid RSA-4096 public key DER");
        return -4;
    }
    return 0;
}

typedef struct {
    uint64_t data_offset;
    uint32_t comp_size;
    uint32_t raw_size;
    uint32_t compression;
    uint8_t raw_sha256[32];
} sota_chunk_desc_t;

typedef struct {
    sota_target_summary_t info;
    sota_chunk_desc_t *chunks;
} sota_parsed_target_t;

typedef struct {
    uint32_t version;
    uint32_t sig_scheme;
    uint32_t flags;
    uint32_t anti_rollback_seq;
    char target_slot[8];
    uint32_t num_targets;
    uint64_t data_base_off;
    uint64_t file_size;
    sota_parsed_target_t targets[DSOT_MAX_TARGETS];
} sota_parsed_pkg_t;

static void free_parsed_pkg(sota_parsed_pkg_t *pkg) {
    if (!pkg) return;
    for (uint32_t i = 0; i < pkg->num_targets && i < DSOT_MAX_TARGETS; ++i) {
        free(pkg->targets[i].chunks);
        pkg->targets[i].chunks = NULL;
    }
}

static int mkdir_p(const char *path, mode_t mode) {
    char tmp[384];
    size_t len = strlen(path);
    if (len == 0 || len >= sizeof(tmp)) return -1;
    memcpy(tmp, path, len + 1U);
    for (size_t i = 1; i < len; ++i) {
        if (tmp[i] == '/') {
            tmp[i] = '\0';
            if (mkdir(tmp, mode) != 0 && errno != EEXIST) return -1;
            tmp[i] = '/';
        }
    }
    if (mkdir(tmp, mode) != 0 && errno != EEXIST) return -1;
    return 0;
}

static int parse_and_verify_sota_core(int fd, uint64_t file_size,
                                      const rec_rsa4096_pub_t *pub,
                                      uint32_t min_anti_rollback_seq,
                                      const char *audit_log_path,
                                      sota_parsed_pkg_t *pkg,
                                      char *err_buf, size_t err_cap) {
    memset(pkg, 0, sizeof(*pkg));
    pkg->file_size = file_size;
    if (file_size < DSOT_HDR_SIZE) {
        ota_audit_log(audit_log_path, "OTA_REJECT", "package_too_small");
        set_err(err_buf, err_cap, "DSOT package smaller than 72B header");
        return -1;
    }

    uint8_t hdr[DSOT_HDR_SIZE];
    if (lseek(fd, 0, SEEK_SET) != 0 || read_exact(fd, hdr, DSOT_HDR_SIZE) != 0) {
        set_err(err_buf, err_cap, "failed to read DSOT header");
        return -2;
    }
    if (memcmp(hdr, DSOT_MAGIC, 4U) != 0) {
        ota_audit_log(audit_log_path, "OTA_REJECT", "bad_magic");
        set_err(err_buf, err_cap, "invalid DSOT magic");
        return -3;
    }

    pkg->version = read_le32(hdr + 4);
    pkg->sig_scheme = read_le32(hdr + 8);
    pkg->flags = read_le32(hdr + 12);
    memcpy(pkg->target_slot, hdr + 16, 7U);
    pkg->target_slot[7] = '\0';
    uint32_t manifest_len = read_le32(hdr + 24);
    uint32_t sig_len = read_le32(hdr + 28);
    pkg->num_targets = read_le32(hdr + 32);
    pkg->anti_rollback_seq = read_le32(hdr + 36);
    const uint8_t *hdr_manifest_sha = hdr + 40;

    if (pkg->version != DSOT_VERSION_V2 && pkg->version != DSOT_VERSION_V2_1) {
        set_err(err_buf, err_cap, "unsupported DSOT version");
        return -4;
    }
    if (pkg->flags & DSOT_FLAG_POWERWASH) {
        set_err(err_buf, err_cap, "BLOCKED: POWERWASH flag set");
        return -5;
    }
    if ((pkg->flags & DSOT_FLAG_ZERO_DATA_WIPE) == 0) {
        set_err(err_buf, err_cap, "BLOCKED: ZERO_DATA_WIPE flag missing");
        return -6;
    }
    if (ota_validate_target_slot(pkg->target_slot) != 0) {
        set_err(err_buf, err_cap, "BLOCKED: target_slot is not _a or _b");
        return -7;
    }
    if (sig_len != DSOT_RSA4096_SIG_LEN ||
        (pkg->sig_scheme != DSOT_SIG_RSA4096_PSS && pkg->sig_scheme != DSOT_SIG_RSA4096_PKCS1)) {
        set_err(err_buf, err_cap, "BLOCKED: unsigned or invalid RSA-4096 signature header");
        return -8;
    }
    if (manifest_len == 0 || manifest_len > DSOT_MAX_MANIFEST_BYTES ||
        pkg->num_targets == 0 || pkg->num_targets > DSOT_MAX_TARGETS) {
        set_err(err_buf, err_cap, "manifest_len or num_targets out of bounds");
        return -9;
    }
    uint64_t sig_off = (uint64_t)DSOT_HDR_SIZE + (uint64_t)manifest_len;
    pkg->data_base_off = sig_off + (uint64_t)sig_len;
    if (pkg->data_base_off > file_size) {
        set_err(err_buf, err_cap, "truncated DSOT package");
        return -10;
    }

    uint8_t *mbuf = (uint8_t *)malloc(manifest_len);
    if (!mbuf) return -11;
    if (read_exact(fd, mbuf, manifest_len) != 0) {
        free(mbuf);
        return -12;
    }

    uint8_t calc_msha[32];
    rec_sha256_oneshot(mbuf, manifest_len, calc_msha);
    if (!rec_ct_memeq(calc_msha, hdr_manifest_sha, 32U)) {
        free(mbuf);
        set_err(err_buf, err_cap, "BLOCKED: manifest SHA-256 tampered");
        return -13;
    }

    uint8_t sig[DSOT_RSA4096_SIG_LEN];
    if (read_exact(fd, sig, DSOT_RSA4096_SIG_LEN) != 0) {
        free(mbuf);
        return -14;
    }

    rec_sha256_ctx_t sctx;
    rec_sha256_init(&sctx);
    rec_sha256_update(&sctx, hdr, DSOT_SIGNED_HDR_PREFIX);
    rec_sha256_update(&sctx, mbuf, manifest_len);
    uint8_t signed_digest[32];
    rec_sha256_final(&sctx, signed_digest);

    int sig_rc = (pkg->sig_scheme == DSOT_SIG_RSA4096_PSS)
                     ? rec_rsa4096_verify_pss_sha256(pub, signed_digest, sig)
                     : rec_rsa4096_verify_pkcs1v15_sha256(pub, signed_digest, sig);
    if (sig_rc != 0) {
        free(mbuf);
        set_err(err_buf, err_cap, "BLOCKED: RSA-4096 cryptographic signature verification FAILED");
        return -15;
    }

    if (sota_check_anti_rollback(min_anti_rollback_seq, pkg->anti_rollback_seq,
                                 err_buf, err_cap) != 0) {
        free(mbuf);
        return -25;
    }

    size_t pos = 0;
    for (uint32_t t = 0; t < pkg->num_targets; ++t) {
        if (pos + DSOT_TARGET_HDR_SIZE > manifest_len) {
            free(mbuf);
            free_parsed_pkg(pkg);
            return -16;
        }
        sota_parsed_target_t *pt = &pkg->targets[t];
        const uint8_t *th = mbuf + pos;
        pos += DSOT_TARGET_HDR_SIZE;

        memcpy(pt->info.name, th, 63U);
        pt->info.name[63] = '\0';
        memcpy(pt->info.install_path, th + 64, 127U);
        pt->info.install_path[127] = '\0';
        pt->info.kind = read_le32(th + 192);
        pt->info.chunk_size = read_le32(th + 196);
        pt->info.raw_size = read_le64(th + 200);
        pt->info.num_chunks = read_le32(th + 208);
        pt->info.target_flags = read_le32(th + 212);
        memcpy(pt->info.raw_sha256, th + 216, 32U);
        memcpy(pt->info.merkle_root, th + 248, 32U);

        if (ota_validate_sota_target(pt->info.name, pt->info.install_path, pt->info.kind,
                                     err_buf, err_cap) != 0) {
            free(mbuf);
            free_parsed_pkg(pkg);
            return -17;
        }
        /* Enforce slot consistency for slotted partition targets inside a signed DSOT package */
        if (pt->info.kind != DSOT_KIND_DIJUN_EXT) {
            size_t tlen = strlen(pt->info.name);
            if (tlen >= 2U && pt->info.name[tlen - 2U] == '_' &&
                (pt->info.name[tlen - 1U] == 'a' || pt->info.name[tlen - 1U] == 'b')) {
                char pkg_ch = (pkg->target_slot[0] == '_') ? pkg->target_slot[1] : pkg->target_slot[0];
                if (pt->info.name[tlen - 1U] != pkg_ch) {
                    free(mbuf);
                    free_parsed_pkg(pkg);
                    set_err(err_buf, err_cap, "BLOCKED: target slot suffix mismatches package target_slot");
                    return -17;
                }
            }
        }
        if (pt->info.chunk_size == 0 || pt->info.chunk_size > DSOT_MAX_CHUNK_BYTES ||
            pt->info.num_chunks == 0 || pt->info.num_chunks > DSOT_MAX_CHUNKS_PER_TGT) {
            free(mbuf);
            free_parsed_pkg(pkg);
            return -18;
        }
        size_t chunk_table_bytes = (size_t)pt->info.num_chunks * DSOT_CHUNK_ENTRY_SIZE;
        if (pos + chunk_table_bytes > manifest_len) {
            free(mbuf);
            free_parsed_pkg(pkg);
            return -19;
        }
        pt->chunks = (sota_chunk_desc_t *)calloc(pt->info.num_chunks, sizeof(sota_chunk_desc_t));
        if (!pt->chunks) {
            free(mbuf);
            free_parsed_pkg(pkg);
            return -20;
        }
        uint64_t sum_raw = 0;
        for (uint32_t c = 0; c < pt->info.num_chunks; ++c) {
            const uint8_t *ce = mbuf + pos;
            pos += DSOT_CHUNK_ENTRY_SIZE;
            pt->chunks[c].data_offset = read_le64(ce);
            pt->chunks[c].comp_size = read_le32(ce + 8);
            pt->chunks[c].raw_size = read_le32(ce + 12);
            pt->chunks[c].compression = read_le32(ce + 16);
            memcpy(pt->chunks[c].raw_sha256, ce + 24, 32U);

            uint32_t ctype = pt->chunks[c].compression;
            if (pt->chunks[c].raw_size == 0 || pt->chunks[c].raw_size > DSOT_MAX_CHUNK_BYTES) {
                free(mbuf);
                free_parsed_pkg(pkg);
                return -21;
            }
            if (ctype == DSOT_COMP_RAW || ctype == DSOT_COMP_ZSTD || ctype == DSOT_COMP_LZ4_RAW) {
                if (pt->chunks[c].comp_size == 0 || pt->chunks[c].comp_size > DSOT_MAX_CHUNK_BYTES * 2U ||
                    pkg->data_base_off + pt->chunks[c].data_offset + pt->chunks[c].comp_size > file_size) {
                    free(mbuf);
                    free_parsed_pkg(pkg);
                    return -22;
                }
            } else if (pkg->version == DSOT_VERSION_V2_1 &&
                       (ctype == DSOT_COMP_ZERO || ctype == DSOT_COMP_COPY_BASE)) {
                if (pt->chunks[c].comp_size != 0) {
                    free(mbuf);
                    free_parsed_pkg(pkg);
                    return -21;
                }
                if (ctype == DSOT_COMP_ZERO) pt->info.zero_chunks++;
                else pt->info.copy_base_chunks++;
            } else {
                free(mbuf);
                free_parsed_pkg(pkg);
                return -21;
            }
            sum_raw += pt->chunks[c].raw_size;
        }
        if (sum_raw != pt->info.raw_size) {
            free(mbuf);
            free_parsed_pkg(pkg);
            return -23;
        }
    }

    free(mbuf);
    if (pos != manifest_len) {
        free_parsed_pkg(pkg);
        return -24;
    }
    return 0;
}

static uint64_t ota_monotonic_ms(void) {
    struct timespec ts = { 0, 0 };
    (void)clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)(ts.tv_nsec / 1000000L);
}

static int stream_verify_and_write_target(int pkg_fd, uint64_t data_base,
                                          const sota_parsed_target_t *pt,
                                          const char *dest_root, int do_write,
                                          const char *audit_log_path,
                                          uint32_t tgt_idx, uint32_t num_tgts,
                                          sota_progress_cb_t progress_cb, void *user_ctx,
                                          uint64_t *out_comp_bytes,
                                          char *err_buf, size_t err_cap) {
    uint32_t nchunks = pt->info.num_chunks;
    uint8_t *leaves = (uint8_t *)malloc((size_t)nchunks * 32U);
    if (!leaves) return -1;

    int out_fd = -1;
    int base_fd = -1;
    char final_path[384] = "";
    char stage_path[416] = "";
    int atomic_rename = 0;

    if (dest_root && dest_root[0] != '\0' && strcmp(dest_root, "/") != 0) {
        snprintf(final_path, sizeof(final_path), "%s%s", dest_root, pt->info.install_path);
    } else {
        snprintf(final_path, sizeof(final_path), "%s", pt->info.install_path);
    }

    if (pt->info.copy_base_chunks > 0) {
        if (do_write || (dest_root && dest_root[0] != '\0')) {
            base_fd = open(final_path, O_RDONLY | O_CLOEXEC);
            if (base_fd < 0) {
                free(leaves);
                return -2;
            }
        }
    }

    if (do_write) {
        char parent[384];
        snprintf(parent, sizeof(parent), "%s", final_path);
        char *slash = strrchr(parent, '/');
        if (slash && slash != parent) {
            *slash = '\0';
            (void)mkdir_p(parent, 0755);
        }

        if (pt->info.kind == DSOT_KIND_DIJUN_EXT ||
            (dest_root && dest_root[0] != '\0' && strcmp(dest_root, "/") != 0)) {
            atomic_rename = 1;
            snprintf(stage_path, sizeof(stage_path), "%s.new", final_path);
            out_fd = open(stage_path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
        } else {
            out_fd = open(final_path, O_WRONLY | O_CLOEXEC);
        }
        if (out_fd < 0) {
            if (base_fd >= 0) close(base_fd);
            free(leaves);
            set_err(err_buf, err_cap, "cannot open OTA target for writing");
            return -2;
        }
    }

    (void)posix_fadvise(pkg_fd, 0, 0, POSIX_FADV_SEQUENTIAL);
    if (base_fd >= 0) (void)posix_fadvise(base_fd, 0, 0, POSIX_FADV_SEQUENTIAL);

    rec_sha256_ctx_t full_raw_ctx;
    rec_sha256_init(&full_raw_ctx);
    int full_hash_valid = 1;
    uint64_t total_comp = 0;
    uint64_t file_off = 0;
    int rc = 0;

    uint8_t *rbuf = NULL;
    size_t rbuf_cap = 0U;
    uint8_t *cbuf = NULL;
    size_t cbuf_cap = 0U;
    uint64_t last_cb_ms = 0ULL;
    uint32_t last_cb_pct = 0xFFFFFFFFU;

    for (uint32_t c = 0; c < nchunks; ++c) {
        const sota_chunk_desc_t *ch = &pt->chunks[c];
        total_comp += ch->comp_size;

        if (ch->raw_size > rbuf_cap) {
            uint8_t *nb = (uint8_t *)realloc(rbuf, ch->raw_size);
            if (!nb) { rc = -3; break; }
            rbuf = nb;
            rbuf_cap = ch->raw_size;
        }

        if (ch->compression == DSOT_COMP_ZERO) {
            if (ch->raw_size > 0U && rbuf) memset(rbuf, 0, ch->raw_size);
        } else if (ch->compression == DSOT_COMP_COPY_BASE) {
            if (base_fd >= 0) {
                uint64_t src_off = ch->data_offset ? ch->data_offset : file_off;
                if (lseek(base_fd, (off_t)src_off, SEEK_SET) < 0 ||
                    read_exact(base_fd, rbuf, ch->raw_size) != 0) {
                    rc = -4;
                    break;
                }
            } else {
                memcpy(leaves + (size_t)c * 32U, ch->raw_sha256, 32U);
                full_hash_valid = 0;
                file_off += ch->raw_size;
                continue;
            }
        } else {
            if (ch->comp_size > cbuf_cap) {
                uint8_t *nc = (uint8_t *)realloc(cbuf, ch->comp_size);
                if (!nc) { rc = -3; break; }
                cbuf = nc;
                cbuf_cap = ch->comp_size;
            }
            if (lseek(pkg_fd, (off_t)(data_base + ch->data_offset), SEEK_SET) < 0 ||
                read_exact(pkg_fd, cbuf, ch->comp_size) != 0) {
                rc = -4;
                break;
            }
            if (ch->compression == DSOT_COMP_RAW) {
                if (ch->comp_size != ch->raw_size) { rc = -5; break; }
                memcpy(rbuf, cbuf, ch->raw_size);
            } else if (ch->compression == DSOT_COMP_LZ4_RAW) {
                int dec = rec_lz4_decompress_block(cbuf, ch->comp_size, rbuf, ch->raw_size);
                if (dec < 0 || (uint32_t)dec != ch->raw_size) {
                    rc = -6;
                    break;
                }
            } else {
                int zrc = (g_zstd_cb != NULL)
                              ? g_zstd_cb(cbuf, ch->comp_size, rbuf, ch->raw_size)
                              : decode_zstd_minimal_frame(cbuf, ch->comp_size, rbuf, ch->raw_size);
                if (zrc != 0) {
                    rc = -7;
                    break;
                }
            }
        }

        uint8_t leaf_sha[32];
        rec_sha256_oneshot(rbuf, ch->raw_size, leaf_sha);
        if (!rec_ct_memeq(leaf_sha, ch->raw_sha256, 32U)) {
            set_err(err_buf, err_cap, "BLOCKED: 64KB chunk SHA-256 mismatch");
            rc = -8;
            break;
        }
        memcpy(leaves + (size_t)c * 32U, leaf_sha, 32U);
        rec_sha256_update(&full_raw_ctx, rbuf, ch->raw_size);

        if (do_write) {
            if (!atomic_rename && lseek(out_fd, (off_t)file_off, SEEK_SET) < 0) {
                rc = -9;
                break;
            }
            if (write_exact(out_fd, rbuf, ch->raw_size) != 0) {
                rc = -9;
                break;
            }
        }

        file_off += ch->raw_size;

        if (progress_cb && num_tgts > 0) {
            uint32_t base_pct = (tgt_idx * 90U) / num_tgts + 5U;
            uint32_t span_pct = 90U / num_tgts;
            uint32_t cur_pct = base_pct + ((c + 1U) * span_pct) / nchunks;
            uint64_t now_ms = ota_monotonic_ms();
            if (c + 1U == nchunks || cur_pct != last_cb_pct || (now_ms - last_cb_ms >= 100ULL)) {
                progress_cb(cur_pct, pt->info.name, user_ctx);
                last_cb_ms = now_ms;
                last_cb_pct = cur_pct;
            }
        }
    }

    free(cbuf);
    free(rbuf);

    if (base_fd >= 0) close(base_fd);

    if (rc == 0) {
        uint8_t calc_root[32], calc_full[32];
        rec_sha256_final(&full_raw_ctx, calc_full);
        if (sota_compute_merkle_root(leaves, nchunks, calc_root) != 0 ||
            !rec_ct_memeq(calc_root, pt->info.merkle_root, 32U)) {
            set_err(err_buf, err_cap, "BLOCKED: Merkle root mismatch");
            rc = -10;
        } else if (full_hash_valid && !rec_ct_memeq(calc_full, pt->info.raw_sha256, 32U)) {
            set_err(err_buf, err_cap, "BLOCKED: target full SHA-256 mismatch");
            rc = -11;
        }
    }

    if (out_fd >= 0) {
        if (rc == 0 && fsync(out_fd) != 0) rc = -12;
        close(out_fd);
        if (atomic_rename) {
            if (rc == 0) {
                if (rename(stage_path, final_path) != 0) {
                    (void)unlink(stage_path);
                    rc = -13;
                }
            } else {
                (void)unlink(stage_path);
            }
        }
    }

    free(leaves);
    if (out_comp_bytes) *out_comp_bytes = total_comp;
    return rc;
}

static void populate_summary(const sota_parsed_pkg_t *pkg, uint64_t total_comp,
                             sota_verify_summary_t *out) {
    if (!out) return;
    memset(out, 0, sizeof(*out));
    out->version = pkg->version;
    out->sig_scheme = pkg->sig_scheme;
    out->flags = pkg->flags;
    out->anti_rollback_seq = pkg->anti_rollback_seq;
    memcpy(out->target_slot, pkg->target_slot, sizeof(out->target_slot));
    out->num_targets = pkg->num_targets;
    out->total_comp_bytes = total_comp;
    out->signature_verified = 1;
    out->merkle_verified = 1;
    out->anti_rollback_verified = 1;
    for (uint32_t i = 0; i < pkg->num_targets && i < DSOT_MAX_TARGETS; ++i) {
        out->targets[i] = pkg->targets[i].info;
        out->total_raw_bytes += pkg->targets[i].info.raw_size;
        out->total_zero_chunks += pkg->targets[i].info.zero_chunks;
        out->total_copy_base_chunks += pkg->targets[i].info.copy_base_chunks;
    }
}

int sota_verify_package_v21(const char *pkg_path, const char *pub_der_path,
                            uint32_t min_anti_rollback_seq,
                            const char *base_root, const char *audit_log_path,
                            sota_progress_cb_t progress_cb, void *user_ctx,
                            sota_verify_summary_t *out_summary,
                            char *err_buf, size_t err_cap) {
    if (!pkg_path || !pub_der_path) return -1;
    rec_rsa4096_pub_t pub;
    if (load_pub_der_file(pub_der_path, &pub, err_buf, err_cap) != 0) return -2;
    int fd = open(pkg_path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return -3;
    struct stat st;
    if (fstat(fd, &st) != 0 || st.st_size <= 0) { close(fd); return -4; }

    if (progress_cb) progress_cb(2U, rec_tr(rec_i18n_get_active_lang(), REC_STR_OTA_VERIFYING_SIG), user_ctx);

    sota_parsed_pkg_t pkg;
    int prc = parse_and_verify_sota_core(fd, (uint64_t)st.st_size, &pub,
                                         min_anti_rollback_seq, audit_log_path,
                                         &pkg, err_buf, err_cap);
    if (prc != 0) { close(fd); return prc; }

    uint64_t sum_comp = 0;
    for (uint32_t t = 0; t < pkg.num_targets; ++t) {
        uint64_t tc = 0;
        int trc = stream_verify_and_write_target(
            fd, pkg.data_base_off, &pkg.targets[t], base_root, 0,
            audit_log_path, t, pkg.num_targets, progress_cb, user_ctx,
            &tc, err_buf, err_cap);
        if (trc != 0) {
            free_parsed_pkg(&pkg);
            close(fd);
            return trc;
        }
        sum_comp += tc;
    }

    populate_summary(&pkg, sum_comp, out_summary);
    free_parsed_pkg(&pkg);
    close(fd);
    if (progress_cb) progress_cb(100U, rec_tr(rec_i18n_get_active_lang(), REC_STR_OTA_VERIFY_OK), user_ctx);
    return 0;
}

int sota_apply_package_v21(const char *pkg_path, const char *pub_der_path,
                           uint32_t min_anti_rollback_seq,
                           const char *arb_state_path,
                           const char *dest_root, const char *audit_log_path,
                           int dry_run,
                           sota_progress_cb_t progress_cb, void *user_ctx,
                           sota_verify_summary_t *out_summary,
                           char *err_buf, size_t err_cap) {
    sota_verify_summary_t pre;
    int vrc = sota_verify_package_v21(pkg_path, pub_der_path, min_anti_rollback_seq,
                                      dest_root, audit_log_path,
                                      NULL, NULL, &pre, err_buf, err_cap);
    if (vrc != 0) return vrc;
    if (dry_run) {
        if (out_summary) *out_summary = pre;
        if (progress_cb) progress_cb(100U, rec_tr(rec_i18n_get_active_lang(), REC_STR_OTA_DRY_RUN_OK), user_ctx);
        return 0;
    }

    rec_rsa4096_pub_t pub;
    if (load_pub_der_file(pub_der_path, &pub, err_buf, err_cap) != 0) return -2;
    int fd = open(pkg_path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return -3;
    struct stat st;
    if (fstat(fd, &st) != 0) { close(fd); return -4; }

    sota_parsed_pkg_t pkg;
    if (parse_and_verify_sota_core(fd, (uint64_t)st.st_size, &pub,
                                   min_anti_rollback_seq, audit_log_path,
                                   &pkg, err_buf, err_cap) != 0) {
        close(fd);
        return -5;
    }

    uint64_t sum_comp = 0;
    for (uint32_t t = 0; t < pkg.num_targets; ++t) {
        uint64_t tc = 0;
        int trc = stream_verify_and_write_target(
            fd, pkg.data_base_off, &pkg.targets[t], dest_root, 1,
            audit_log_path, t, pkg.num_targets, progress_cb, user_ctx,
            &tc, err_buf, err_cap);
        if (trc != 0) {
            free_parsed_pkg(&pkg);
            close(fd);
            return trc;
        }
        sum_comp += tc;
    }

    if (arb_state_path && arb_state_path[0]) {
        (void)sota_commit_anti_rollback_seq(arb_state_path, pkg.anti_rollback_seq);
    }

    populate_summary(&pkg, sum_comp, out_summary);
    free_parsed_pkg(&pkg);
    close(fd);
    if (progress_cb) progress_cb(100U, rec_tr(rec_i18n_get_active_lang(), REC_STR_OTA_APPLY_DONE), user_ctx);
    return 0;
}

static void scan_one_sota_dir(const char *dir_path, int is_otg,
                              rec_sota_pkg_entry_t out_pkgs[OTA_MAX_SCAN_PKGS],
                              uint32_t *io_count) {
    if (!dir_path || !dir_path[0] || *io_count >= OTA_MAX_SCAN_PKGS) return;
    DIR *d = opendir(dir_path);
    if (!d) return;
    struct dirent *de;
    while ((de = readdir(d)) != NULL && *io_count < OTA_MAX_SCAN_PKGS) {
        if (de->d_name[0] == '.') continue;
        size_t nl = strlen(de->d_name);
        int is_sota = (nl > 5U && strcmp(de->d_name + nl - 5U, ".sota") == 0);
        int is_zip  = (nl > 4U && strcmp(de->d_name + nl - 4U, ".zip") == 0);
        if (!is_sota && !is_zip) continue;
        char full[256];
        int fn = snprintf(full, sizeof(full), "%s/%s", dir_path, de->d_name);
        if (fn <= 0 || (size_t)fn >= sizeof(full)) continue;
        struct stat st;
        if (stat(full, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size < (off_t)DSOT_HDR_SIZE) {
            continue;
        }
        rec_sota_pkg_entry_t *ent = &out_pkgs[(*io_count)++];
        snprintf(ent->full_path, sizeof(ent->full_path), "%s", full);
        snprintf(ent->display_name, sizeof(ent->display_name), "%s%s",
                 is_otg ? "[OTG] " : "", de->d_name);
        ent->size_bytes = (uint64_t)st.st_size;
        ent->from_otg = is_otg ? 1 : 0;
    }
    closedir(d);
}

uint32_t rec_ota_scan_packages(const char *otg_dir,
                               const char *local_ota_dir,
                               const char *download_dir,
                               rec_sota_pkg_entry_t out_pkgs[OTA_MAX_SCAN_PKGS]) {
    if (!out_pkgs) return 0U;
    memset(out_pkgs, 0, sizeof(rec_sota_pkg_entry_t) * OTA_MAX_SCAN_PKGS);
    uint32_t cnt = 0U;
    scan_one_sota_dir(otg_dir, 1, out_pkgs, &cnt);
    scan_one_sota_dir(local_ota_dir, 0, out_pkgs, &cnt);
    scan_one_sota_dir(download_dir, 0, out_pkgs, &cnt);
    return cnt;
}

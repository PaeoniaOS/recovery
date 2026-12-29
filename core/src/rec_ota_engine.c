/* SPDX-License-Identifier: Apache-2.0
 * rec_ota_engine.c - Independent DSOT v2.2 Sovereign Offline OTA Engine + Scanner
 * Backward-compatible with DSOT v2.0/v2.1.
 * Zero dlopen, zero abort(), zero fchmod(), zero emutls.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#ifndef _FILE_OFFSET_BITS
#define _FILE_OFFSET_BITS 64
#endif

#include "rec_ota_engine.h"
#include "rec_boot_ctrl.h"
#include "rec_crypto.h"
#include "rec_i18n.h"
#include "rec_lz4.h"

#define REC_ZSTD_IMPLEMENTATION
#include "rec_zstd.h"

#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <linux/fs.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

_Static_assert(sizeof(off_t) >= 8, "DSOT v2.2 requires 64-bit off_t for >4 GiB partitions");

static sota_zstd_decompress_cb_t g_zstd_cb = NULL;

void sota_register_zstd_decoder(sota_zstd_decompress_cb_t fn) {
    __atomic_store_n(&g_zstd_cb, fn, __ATOMIC_RELEASE);
}

static void set_err(char *buf, size_t cap, const char *msg) {
    if (!buf || cap == 0U) return;
    if (!msg) {
        buf[0] = '\0';
        return;
    }
    size_t n = strlen(msg);
    if (n >= cap) n = cap - 1U;
    memcpy(buf, msg, n);
    buf[n] = '\0';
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

static void read_version_tuple(const uint8_t p[32], dsot_version_tuple_t *out) {
    out->major            = read_le32(p + 0U);
    out->minor            = read_le32(p + 4U);
    out->patch            = read_le32(p + 8U);
    out->build            = read_le32(p + 12U);
    out->service_pack     = read_le32(p + 16U);
    out->revision         = read_le32(p + 20U);
    out->channel_rank     = read_le32(p + 24U);
    out->channel_sequence = read_le32(p + 28U);
}

static int read_exact(int fd, uint8_t *buf, size_t len) {
    size_t got = 0U;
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
    size_t sent = 0U;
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
    if (len >= OTA_MAX_NAME_LEN) return 1;
    if (strchr(part_name, '/') != NULL || strchr(part_name, '\\') != NULL ||
        strstr(part_name, "..") != NULL) {
        return 1;
    }

    char lower[OTA_MAX_NAME_LEN];
    for (size_t i = 0U; i < len; ++i) {
        unsigned char uc = (unsigned char)part_name[i];
        if (uc < 0x21U || uc > 0x7EU) return 1;
        lower[i] = (char)tolower(uc);
    }
    lower[len] = '\0';

    if (ota_has_double_slot_suffix(lower, len)) return 1;

    if (strstr(lower, "gpt") != NULL ||
        strstr(lower, "boot_logo") != NULL ||
        strstr(lower, "modem_secure") != NULL ||
        strncmp(lower, "xloader", 7U) == 0 ||
        strncmp(lower, "xctrl_", 6U) == 0 ||
        strncmp(lower, "sd", 2U) == 0 ||
        strncmp(lower, "mmcblk", 6U) == 0 ||
        strncmp(lower, "bootlu", 6U) == 0 ||
        strncmp(lower, "nvme", 4U) == 0) {
        return 1;
    }

    char base[OTA_MAX_NAME_LEN];
    memcpy(base, lower, len + 1U);
    size_t blen = len;
    for (;;) {
        if (blen >= 7U && strcmp(base + blen - 7U, "_backup") == 0) {
            blen -= 7U;
            base[blen] = '\0';
        } else if (blen >= 4U && strcmp(base + blen - 4U, "_bak") == 0) {
            blen -= 4U;
            base[blen] = '\0';
        } else if (blen >= 2U && base[blen - 2U] == '_' &&
                   (base[blen - 1U] == 'a' || base[blen - 1U] == 'b')) {
            blen -= 2U;
            base[blen] = '\0';
        } else {
            break;
        }
    }
    if (blen == 0U) return 1;

    static const char *const kBlacklist[] = { DSOT_FULL_READONLY_BLACKLIST_INIT };
    for (size_t i = 0U; i < sizeof(kBlacklist) / sizeof(kBlacklist[0]); ++i) {
        if (strcmp(base, kBlacklist[i]) == 0) return 1;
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
        "vendor_boot", "boot", "init_boot", "recovery", "diag", "dtbo",
        "vbmeta", "vbmeta_system", "vbmeta_vendor"
    };
    for (size_t i = 0U; i < sizeof(kWhitelist) / sizeof(kWhitelist[0]); ++i) {
        if (strcmp(base, kWhitelist[i]) == 0) return 1;
    }
    return 0;
}

ota_slot_t ota_normalize_target_slot(const char *target_slot) {
    if (!target_slot) return OTA_SLOT_INVALID;
    if (strcmp(target_slot, "_a") == 0 || strcmp(target_slot, "a") == 0) {
        return OTA_SLOT_A;
    }
    if (strcmp(target_slot, "_b") == 0 || strcmp(target_slot, "b") == 0) {
        return OTA_SLOT_B;
    }
    return OTA_SLOT_INVALID;
}

ota_slot_t ota_opposite_slot(ota_slot_t active_slot) {
    if (active_slot == OTA_SLOT_A) return OTA_SLOT_B;
    if (active_slot == OTA_SLOT_B) return OTA_SLOT_A;
    return OTA_SLOT_INVALID;
}

ota_slot_t ota_resolve_inactive_slot(const char *active_slot_str) {
    return ota_opposite_slot(ota_normalize_target_slot(active_slot_str));
}

const char *ota_slot_to_suffix(ota_slot_t slot) {
    if (slot == OTA_SLOT_A) return "_a";
    if (slot == OTA_SLOT_B) return "_b";
    return NULL;
}

int ota_validate_target_slot(const char *target_slot) {
    return (ota_normalize_target_slot(target_slot) != OTA_SLOT_INVALID) ? 0 : -1;
}

static int is_dynamic_slot_token(const char *s) {
    if (!s) return 0;
    return (strcmp(s, "auto") == 0 || strcmp(s, "inactive") == 0) ? 1 : 0;
}

static ota_slot_t extract_name_slot_suffix(const char *name) {
    if (!name) return OTA_SLOT_INVALID;
    size_t len = strlen(name);
    if (len < 3U || name[len - 2U] != '_') return OTA_SLOT_INVALID;
    if (name[len - 1U] == 'a') return OTA_SLOT_A;
    if (name[len - 1U] == 'b') return OTA_SLOT_B;
    return OTA_SLOT_INVALID;
}

static int path_has_forbidden_segment(const char *p) {
    if (!p || p[0] != '/') return 1;
    if (strstr(p, "..") != NULL || strchr(p, '\\') != NULL) return 1;
    if (strncmp(p, "/dev/block/sd", 13U) == 0 || strncmp(p, "/dev/sd", 7U) == 0 ||
        strncmp(p, "/dev/block/mmcblk", 17U) == 0 || strncmp(p, "/dev/block/bootlu", 17U) == 0) {
        return 1;
    }

    const char *cur = p;
    while (*cur == '/') cur++;
    while (*cur != '\0') {
        const char *slash = strchr(cur, '/');
        size_t slen = slash ? (size_t)(slash - cur) : strlen(cur);
        if (slen >= OTA_MAX_NAME_LEN) return 1;
        if (slen > 0U) {
            char seg[OTA_MAX_NAME_LEN];
            memcpy(seg, cur, slen);
            seg[slen] = '\0';
            if (ota_is_partition_blacklisted(seg)) return 1;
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
    for (size_t i = 0U; i < len; ++i) {
        unsigned char c = (unsigned char)fn[i];
        if (!(isalnum(c) || c == '_' || c == '-' || c == '.')) return 0;
    }
    if (strstr(fn, "..") != NULL) return 0;
    return 1;
}

static uint32_t role_for_boot_base(const char *base) {
    if (strcmp(base, "boot") == 0) return DSOT_ROLE_BOOT;
    if (strcmp(base, "init_boot") == 0) return DSOT_ROLE_INIT_BOOT;
    if (strcmp(base, "recovery") == 0) return DSOT_ROLE_RECOVERY;
    return DSOT_ROLE_NONE;
}

static int path_matches_dynamic_template(const char *raw_path, const char *prefix,
                                         const char *base, const char *suffix_str) {
    char p_base[128], p_braced[128], p_us_braced[128], p_exact[128];
    snprintf(p_base, sizeof(p_base), "%s%s", prefix, base);
    snprintf(p_braced, sizeof(p_braced), "%s%s{slot}", prefix, base);
    snprintf(p_us_braced, sizeof(p_us_braced), "%s%s_{slot}", prefix, base);
    snprintf(p_exact, sizeof(p_exact), "%s%s%s", prefix, base, suffix_str);
    return (strcmp(raw_path, p_base) == 0 ||
            strcmp(raw_path, p_braced) == 0 ||
            strcmp(raw_path, p_us_braced) == 0 ||
            strcmp(raw_path, p_exact) == 0) ? 1 : 0;
}

int ota_resolve_target_for_slot(const char *raw_name, const char *raw_path,
                                uint32_t kind, ota_slot_t target_slot,
                                int allow_dynamic_base,
                                char *out_name, size_t name_cap,
                                char *out_path, size_t path_cap,
                                uint32_t *out_role,
                                char *err_buf, size_t err_cap) {
    if (out_role) *out_role = DSOT_ROLE_NONE;
    if (target_slot != OTA_SLOT_A && target_slot != OTA_SLOT_B) {
        set_err(err_buf, err_cap, "BLOCKED: invalid normalized package target_slot");
        return -11;
    }
    if (!raw_name || !raw_path || raw_name[0] == '\0' || raw_path[0] == '\0') {
        set_err(err_buf, err_cap, "empty target name or install_path");
        return -1;
    }
    if (raw_path[0] != '/' || strstr(raw_path, "..") != NULL || strchr(raw_path, '\\') != NULL ||
        ota_is_partition_blacklisted(raw_name)) {
        set_err(err_buf, err_cap,
                "BLOCKED: forbidden target (L2/GPT/boot_logo/modem_secure/userdata/calibration/traversal)");
        return -2;
    }
    if (strstr(raw_path, "{slot}") == NULL && path_has_forbidden_segment(raw_path)) {
        set_err(err_buf, err_cap,
                "BLOCKED: forbidden install_path segment (L2/GPT/boot_logo/modem_secure/traversal)");
        return -2;
    }

    const char *suf = ota_slot_to_suffix(target_slot);
    char resolved_name[64] = "";
    char resolved_path[128] = "";
    uint32_t role = DSOT_ROLE_NONE;

    if (kind == DSOT_KIND_VENDOR_BOOT) {
        if (allow_dynamic_base && strcmp(raw_name, "vendor_boot") == 0) {
            if (!path_matches_dynamic_template(raw_path, "/dev/block/by-name/", "vendor_boot", suf)) {
                set_err(err_buf, err_cap, "BLOCKED: dynamic vendor_boot install_path mismatch");
                return -3;
            }
            snprintf(resolved_name, sizeof(resolved_name), "vendor_boot%s", suf);
            snprintf(resolved_path, sizeof(resolved_path), "/dev/block/by-name/%s", resolved_name);
        } else {
            if (strcmp(raw_name, "vendor_boot_a") != 0 && strcmp(raw_name, "vendor_boot_b") != 0) {
                set_err(err_buf, err_cap, "BLOCKED: vendor_boot target/path mismatch");
                return -3;
            }
            char expect_vb[128];
            snprintf(expect_vb, sizeof(expect_vb), "/dev/block/by-name/%s", raw_name);
            if (strcmp(raw_path, expect_vb) != 0) {
                set_err(err_buf, err_cap, "BLOCKED: vendor_boot target/path mismatch");
                return -3;
            }
            if (extract_name_slot_suffix(raw_name) != target_slot) {
                set_err(err_buf, err_cap, "BLOCKED: target slot suffix mismatches package header target_slot");
                return -12;
            }
            snprintf(resolved_name, sizeof(resolved_name), "%s", raw_name);
            snprintf(resolved_path, sizeof(resolved_path), "%s", raw_path);
        }
        role = DSOT_ROLE_VENDOR_BOOT;
    } else if (kind == DSOT_KIND_BOOT_CHAIN) {
        static const char *const kBootBases[] = {
            "boot", "init_boot", "recovery", "dtbo",
            "vbmeta", "vbmeta_system", "vbmeta_vendor"
        };
        const char *matched_base = NULL;
        int is_dynamic_name = 0;
        for (size_t i = 0U; i < sizeof(kBootBases) / sizeof(kBootBases[0]); ++i) {
            if (allow_dynamic_base && strcmp(raw_name, kBootBases[i]) == 0) {
                matched_base = kBootBases[i];
                is_dynamic_name = 1;
                break;
            }
            char cand_a[64], cand_b[64];
            snprintf(cand_a, sizeof(cand_a), "%s_a", kBootBases[i]);
            snprintf(cand_b, sizeof(cand_b), "%s_b", kBootBases[i]);
            if (strcmp(raw_name, cand_a) == 0 || strcmp(raw_name, cand_b) == 0) {
                matched_base = kBootBases[i];
                break;
            }
        }
        if (!matched_base) {
            set_err(err_buf, err_cap, "BLOCKED: boot chain target not in _a/_b whitelist");
            return -4;
        }
        if (is_dynamic_name) {
            if (!path_matches_dynamic_template(raw_path, "/dev/block/by-name/", matched_base, suf)) {
                set_err(err_buf, err_cap, "BLOCKED: dynamic boot chain install_path mismatch");
                return -4;
            }
            snprintf(resolved_name, sizeof(resolved_name), "%s%s", matched_base, suf);
            snprintf(resolved_path, sizeof(resolved_path), "/dev/block/by-name/%s", resolved_name);
        } else {
            char expect[128];
            snprintf(expect, sizeof(expect), "/dev/block/by-name/%s", raw_name);
            if (strcmp(raw_path, expect) != 0) {
                set_err(err_buf, err_cap, "BLOCKED: boot chain install_path mismatch");
                return -4;
            }
            if (extract_name_slot_suffix(raw_name) != target_slot) {
                set_err(err_buf, err_cap, "BLOCKED: target slot suffix mismatches package header target_slot");
                return -12;
            }
            snprintf(resolved_name, sizeof(resolved_name), "%s", raw_name);
            snprintf(resolved_path, sizeof(resolved_path), "%s", raw_path);
        }
        role = role_for_boot_base(matched_base);
    } else if (kind == DSOT_KIND_DIAG_BOOT) {
        char expect_path[128];
        snprintf(expect_path, sizeof(expect_path), "/data/ota_package/diag/vendor_boot_diag%s.img", suf);
        if (allow_dynamic_base &&
            (strcmp(raw_name, "diag") == 0 || strcmp(raw_name, "diag_vendor_boot") == 0 ||
             strcmp(raw_name, "vendor_boot_diag") == 0)) {
            if (strcmp(raw_path, "/data/ota_package/diag/vendor_boot_diag.img") != 0 &&
                strcmp(raw_path, "/data/ota_package/diag/vendor_boot_diag{slot}.img") != 0 &&
                strcmp(raw_path, "/data/ota_package/diag/vendor_boot_diag_{slot}.img") != 0 &&
                strcmp(raw_path, expect_path) != 0) {
                set_err(err_buf, err_cap, "BLOCKED: diag target install_path mismatch");
                return -4;
            }
            snprintf(resolved_name, sizeof(resolved_name), "diag%s", suf);
            snprintf(resolved_path, sizeof(resolved_path), "%s", expect_path);
        } else {
            if (strcmp(raw_name, "diag_a") != 0 && strcmp(raw_name, "diag_b") != 0) {
                set_err(err_buf, err_cap, "BLOCKED: diag target must be diag_a/diag_b");
                return -4;
            }
            if (extract_name_slot_suffix(raw_name) != target_slot) {
                set_err(err_buf, err_cap, "BLOCKED: target slot suffix mismatches package header target_slot");
                return -12;
            }
            if (strcmp(raw_path, expect_path) != 0) {
                set_err(err_buf, err_cap, "BLOCKED: diag install_path must reside under /data/ota_package/diag/");
                return -4;
            }
            snprintf(resolved_name, sizeof(resolved_name), "%s", raw_name);
            snprintf(resolved_path, sizeof(resolved_path), "%s", raw_path);
        }
        role = DSOT_ROLE_DIAG;
    } else if (kind == DSOT_KIND_SUPER_RAW) {
        if (strcmp(raw_name, "super") != 0 ||
            strcmp(raw_path, "/dev/block/by-name/super") != 0) {
            set_err(err_buf, err_cap, "BLOCKED: SUPER_RAW target must be unslotted /dev/block/by-name/super");
            return -5;
        }
        snprintf(resolved_name, sizeof(resolved_name), "super");
        snprintf(resolved_path, sizeof(resolved_path), "/dev/block/by-name/super");
        role = DSOT_ROLE_SUPER;
    } else if (kind == DSOT_KIND_SUPER_LOGICAL) {
        if (strcmp(raw_name, "super") == 0 &&
            strcmp(raw_path, "/dev/block/by-name/super") == 0) {
            snprintf(resolved_name, sizeof(resolved_name), "super");
            snprintf(resolved_path, sizeof(resolved_path), "/dev/block/by-name/super");
            role = DSOT_ROLE_SUPER;
        } else {
            static const char *const kLogBases[] = {
                "system", "vendor", "sys_prod", "chip_prod", "product",
                "system_ext", "odm", "vendor_dlkm", "system_dlkm", "odm_dlkm",
                "anco_hmos", "mi_ext", "cust", "version", "preload", "patch"
            };
            static const char *const kUnslottedLog[] = {
                "anco_hmos", "cust", "version", "preload", "patch"
            };
            const char *matched_base = NULL;
            int is_dynamic_name = 0;
            int is_unslotted = 0;
            for (size_t i = 0U; i < sizeof(kLogBases) / sizeof(kLogBases[0]); ++i) {
                if (allow_dynamic_base && strcmp(raw_name, kLogBases[i]) == 0) {
                    matched_base = kLogBases[i];
                    is_dynamic_name = 1;
                    break;
                }
                char cand_a[64], cand_b[64];
                snprintf(cand_a, sizeof(cand_a), "%s_a", kLogBases[i]);
                snprintf(cand_b, sizeof(cand_b), "%s_b", kLogBases[i]);
                if (strcmp(raw_name, cand_a) == 0 || strcmp(raw_name, cand_b) == 0) {
                    matched_base = kLogBases[i];
                    break;
                }
            }
            if (!matched_base && !allow_dynamic_base) {
                for (size_t i = 0U; i < sizeof(kUnslottedLog) / sizeof(kUnslottedLog[0]); ++i) {
                    if (strcmp(raw_name, kUnslottedLog[i]) == 0) {
                        matched_base = kUnslottedLog[i];
                        is_unslotted = 1;
                        break;
                    }
                }
            }
            if (!matched_base) {
                set_err(err_buf, err_cap,
                        "BLOCKED: super target not in _a/_b logical or unslotted super whitelist");
                return -5;
            }
            if (is_dynamic_name) {
                if (!path_matches_dynamic_template(raw_path, "/dev/block/mapper/", matched_base, suf)) {
                    set_err(err_buf, err_cap, "BLOCKED: dynamic super logical install_path mismatch");
                    return -6;
                }
                snprintf(resolved_name, sizeof(resolved_name), "%s%s", matched_base, suf);
                snprintf(resolved_path, sizeof(resolved_path), "/dev/block/mapper/%s", resolved_name);
            } else {
                char expect_path[128];
                snprintf(expect_path, sizeof(expect_path), "/dev/block/mapper/%s", raw_name);
                if (strcmp(raw_path, expect_path) != 0) {
                    set_err(err_buf, err_cap, "BLOCKED: super logical install_path mismatch");
                    return -6;
                }
                if (!is_unslotted && extract_name_slot_suffix(raw_name) != target_slot) {
                    set_err(err_buf, err_cap, "BLOCKED: target slot suffix mismatches package header target_slot");
                    return -12;
                }
                snprintf(resolved_name, sizeof(resolved_name), "%s", raw_name);
                snprintf(resolved_path, sizeof(resolved_path), "%s", raw_path);
            }
            role = DSOT_ROLE_SUPER_LOGICAL;
        }
    } else if (kind == DSOT_KIND_DIJUN_EXT) {
        const char *pfx = "/data/dijun-ext/";
        size_t plen = strlen(pfx);
        if (strncmp(raw_path, pfx, plen) != 0) {
            set_err(err_buf, err_cap, "BLOCKED: dijun-ext target must reside under /data/dijun-ext/");
            return -7;
        }
        const char *fn = raw_path + plen;
        if (strchr(fn, '/') != NULL || !safe_erofs_filename(fn) || !safe_erofs_filename(raw_name) ||
            strcmp(fn, raw_name) != 0) {
            set_err(err_buf, err_cap, "BLOCKED: invalid /data/dijun-ext/*.erofs filename");
            return -8;
        }
        snprintf(resolved_name, sizeof(resolved_name), "%s", raw_name);
        snprintf(resolved_path, sizeof(resolved_path), "%s", raw_path);
        role = DSOT_ROLE_DIJUN_EXT;
    } else {
        set_err(err_buf, err_cap, "BLOCKED: unknown DSOT target kind");
        return -10;
    }

    if (ota_is_partition_blacklisted(resolved_name) || path_has_forbidden_segment(resolved_path)) {
        set_err(err_buf, err_cap, "BLOCKED: resolved target failed permanent blacklist guard");
        return -2;
    }

    if (out_name && name_cap > 0U) snprintf(out_name, name_cap, "%s", resolved_name);
    if (out_path && path_cap > 0U) snprintf(out_path, path_cap, "%s", resolved_path);
    if (out_role) *out_role = role;
    return 0;
}

int ota_validate_sota_target_for_slot(const char *name, const char *install_path,
                                      uint32_t kind, ota_slot_t expected_slot,
                                      char *err_buf, size_t err_cap) {
    return ota_resolve_target_for_slot(name, install_path, kind, expected_slot, 0,
                                       NULL, 0U, NULL, 0U, NULL, err_buf, err_cap);
}

int ota_validate_sota_target(const char *name, const char *install_path, uint32_t kind,
                             char *err_buf, size_t err_cap) {
    ota_slot_t inferred = extract_name_slot_suffix(name);
    if (inferred == OTA_SLOT_INVALID) {
        inferred = OTA_SLOT_B;
    }
    return ota_validate_sota_target_for_slot(name, install_path, kind, inferred,
                                             err_buf, err_cap);
}

static int fsync_parent_dir(const char *file_path) {
    char dir_path[384];
    size_t len = strlen(file_path);
    if (len == 0U || len >= sizeof(dir_path)) return -1;
    memcpy(dir_path, file_path, len + 1U);
    char *slash = strrchr(dir_path, '/');
    if (!slash) {
        snprintf(dir_path, sizeof(dir_path), ".");
    } else if (slash == dir_path) {
        dir_path[1] = '\0';
    } else {
        *slash = '\0';
    }
    int dfd = open(dir_path, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (dfd < 0) return -2;
    int rc = fsync(dfd);
    int saved_err = errno;
    close(dfd);
    errno = saved_err;
    return (rc == 0) ? 0 : -3;
}

int sota_read_anti_rollback_seq_ex(const char *seq_file_path, uint32_t *out_seq,
                                   sota_arb_state_t *out_state) {
    if (out_state) *out_state = SOTA_ARB_STATE_ERROR;
    if (!out_seq || !seq_file_path || seq_file_path[0] == '\0') return -1;
    *out_seq = 0U;

    int fd = open(seq_file_path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) {
        if (errno == ENOENT) {
            if (out_state) *out_state = SOTA_ARB_STATE_ABSENT;
            return SOTA_ARB_STATE_ABSENT;
        }
        return -2;
    }

    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) ||
        st.st_size <= 0 || st.st_size >= 64) {
        close(fd);
        return -3;
    }

    char buf[64];
    size_t got = 0U;
    while (got < sizeof(buf) - 1U) {
        ssize_t n = read(fd, buf + got, sizeof(buf) - 1U - got);
        if (n < 0) {
            if (errno == EINTR) continue;
            close(fd);
            return -3;
        }
        if (n == 0) break;
        got += (size_t)n;
    }
    close(fd);
    if (got == 0U || memchr(buf, '\0', got) != NULL) return -3;
    buf[got] = '\0';

    const char *p = buf;
    while (*p == ' ' || *p == '\t') p++;
    if (!isdigit((unsigned char)*p)) return -4;

    uint64_t val = 0ULL;
    while (isdigit((unsigned char)*p)) {
        val = val * 10ULL + (uint64_t)(*p - '0');
        if (val > 0xFFFFFFFFULL) return -4;
        p++;
    }
    while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') p++;
    if (*p != '\0') return -4;

    *out_seq = (uint32_t)val;
    if (out_state) *out_state = SOTA_ARB_STATE_PRESENT;
    return SOTA_ARB_STATE_PRESENT;
}

int sota_read_anti_rollback_seq(const char *seq_file_path, uint32_t *out_seq) {
    sota_arb_state_t st = SOTA_ARB_STATE_ERROR;
    return sota_read_anti_rollback_seq_ex(seq_file_path, out_seq, &st);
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
    sota_arb_state_t st = SOTA_ARB_STATE_ERROR;
    int rrc = sota_read_anti_rollback_seq_ex(seq_file_path, &cur, &st);
    if (rrc < 0) return -5;
    if (st == SOTA_ARB_STATE_PRESENT && new_seq < cur) return -2;

    char dir_path[384];
    size_t plen = strlen(seq_file_path);
    if (plen >= sizeof(dir_path) - 64U) return -1;
    memcpy(dir_path, seq_file_path, plen + 1U);
    char *slash = strrchr(dir_path, '/');
    if (!slash) {
        snprintf(dir_path, sizeof(dir_path), ".");
    } else if (slash == dir_path) {
        dir_path[1] = '\0';
    } else {
        *slash = '\0';
    }

    static unsigned int s_tmp_seq = 0U;
    unsigned int seq_id = __atomic_add_fetch(&s_tmp_seq, 1U, __ATOMIC_RELAXED);
    char tmp_path[448];
    int tn = snprintf(tmp_path, sizeof(tmp_path), "%s/.dsot_arb_seq.tmp.%ld.%u",
                      dir_path, (long)getpid(), seq_id);
    if (tn <= 0 || (size_t)tn >= sizeof(tmp_path)) return -1;

    int fd = open(tmp_path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0644);
    if (fd < 0) return -3;

    char out[32];
    int len = snprintf(out, sizeof(out), "%u\n", new_seq);
    if (len <= 0 || write_exact(fd, (const uint8_t *)out, (size_t)len) != 0 ||
        fsync(fd) != 0) {
        close(fd);
        (void)unlink(tmp_path);
        return -4;
    }
    if (close(fd) != 0) {
        (void)unlink(tmp_path);
        return -4;
    }
    if (rename(tmp_path, seq_file_path) != 0) {
        (void)unlink(tmp_path);
        return -6;
    }
    if (fsync_parent_dir(seq_file_path) != 0) {
        return -7;
    }
    return 0;
}

int sota_is_write_phase_error(int rc) {
    return (rc <= SOTA_ERR_WRITE_PARTIAL_BASE) ? 1 : 0;
}

int sota_compute_merkle_root(const uint8_t *leaves, uint32_t count, uint8_t out_root[32]) {
    if (!out_root) return -1;
    if (count == 0U) {
        rec_sha256_oneshot((const uint8_t *)"", 0U, out_root);
        return 0;
    }
    if (!leaves) return -1;
    if (count > 0x07FFFFFFU) return -2;
    size_t alloc_bytes = (size_t)count * 32U;
    uint8_t *cur = (uint8_t *)malloc(alloc_bytes);
    if (!cur) return -2;
    memcpy(cur, leaves, alloc_bytes);
    uint64_t n = (uint64_t)count;
    while (n > 1ULL) {
        uint64_t next_n = (n + 1ULL) / 2ULL;
        for (uint64_t i = 0ULL; i < next_n; ++i) {
            size_t l_idx = (size_t)(i * 2ULL);
            size_t r_idx = (i * 2ULL + 1ULL < n) ? (size_t)(i * 2ULL + 1ULL) : l_idx;
            uint8_t pair[64];
            memcpy(pair, cur + l_idx * 32U, 32U);
            memcpy(pair + 32U, cur + r_idx * 32U, 32U);
            rec_sha256_oneshot(pair, 64U, cur + (size_t)i * 32U);
        }
        n = next_n;
    }
    memcpy(out_root, cur, 32U);
    free(cur);
    return 0;
}

static int load_pub_der_file(const char *path, rec_rsa4096_pub_t *out,
                             uint8_t out_der_sha256[32],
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
    if (out_der_sha256) {
        rec_sha256_oneshot(der, (size_t)st.st_size, out_der_sha256);
    }
    return 0;
}

typedef struct {
    uint64_t data_offset;
    uint32_t comp_size;
    uint32_t raw_size;
    uint32_t compression;
    uint32_t chunk_flags;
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
    ota_slot_t normalized_slot;
    ota_slot_t active_slot;
    uint32_t num_targets;
    uint64_t data_base_off;
    uint64_t file_size;
    /* v2.2 metadata */
    uint32_t version_code;
    dsot_version_tuple_t version_tuple;
    uint32_t min_version_code;
    dsot_version_tuple_t min_version_tuple;
    uint32_t default_chunk_size;
    uint32_t pkg_mode;
    uint64_t total_raw_bytes_hdr;
    char signing_key_fp[DSOT_KEY_FP_BUF_LEN];
    char source_key_fp[DSOT_KEY_FP_BUF_LEN];
    uint8_t pub_der_sha256[32];
    int is_cross_key;
    uint32_t target_role_mask;
    sota_parsed_target_t targets[DSOT_MAX_TARGETS];
} sota_parsed_pkg_t;

static void free_parsed_pkg(sota_parsed_pkg_t *pkg) {
    if (!pkg) return;
    for (uint32_t i = 0U; i < pkg->num_targets && i < DSOT_MAX_TARGETS; ++i) {
        free(pkg->targets[i].chunks);
        pkg->targets[i].chunks = NULL;
    }
}

static int mkdir_p(const char *path, mode_t mode) {
    char tmp[384];
    size_t len = strlen(path);
    if (len == 0U || len >= sizeof(tmp)) return -1;
    memcpy(tmp, path, len + 1U);
    for (size_t i = 1U; i < len; ++i) {
        if (tmp[i] == '/') {
            tmp[i] = '\0';
            if (mkdir(tmp, mode) != 0 && errno != EEXIST) return -1;
            tmp[i] = '/';
        }
    }
    if (mkdir(tmp, mode) != 0 && errno != EEXIST) return -1;
    return 0;
}

static int sota_policy_requires_v22(const sota_policy_v22_t *policy) {
    if (!policy) return 0;
    if (policy->require_v22) return 1;
    if (policy->current_version_code > 0U) return 1;
    if (!dsot_version_tuple_is_zero(&policy->current_version)) return 1;
    if (policy->current_key_fp && policy->current_key_fp[0] != '\0') return 1;
    if (policy->expected_signing_key_fp && policy->expected_signing_key_fp[0] != '\0') return 1;
    return 0;
}

int ota_join_target_path(const char *dest_root, const char *abs_path,
                         char *out_path, size_t out_cap) {
    if (!abs_path || !out_path || out_cap == 0U) return -1;
    out_path[0] = '\0';
    if (!dest_root || dest_root[0] == '\0') {
        int n = snprintf(out_path, out_cap, "%s", abs_path);
        return (n > 0 && (size_t)n < out_cap) ? 0 : -1;
    }
    size_t rlen = strlen(dest_root);
    while (rlen > 0U && dest_root[rlen - 1U] == '/') rlen--;
    if (rlen == 0U) {
        int n = snprintf(out_path, out_cap, "%s", abs_path);
        return (n > 0 && (size_t)n < out_cap) ? 0 : -1;
    }
    const char *rel = abs_path;
    while (rel[0] == '/') rel++;
    int n = snprintf(out_path, out_cap, "%.*s/%s", (int)rlen, dest_root, rel);
    return (n > 0 && (size_t)n < out_cap) ? 0 : -1;
}

static void ota_join_root_path(const char *dest_root, const char *abs_path,
                               char *out_path, size_t out_cap) {
    (void)ota_join_target_path(dest_root, abs_path, out_path, out_cap);
}

static int ota_is_whole_disk_devname(const char *name) {
    if (!name || !name[0]) return 0;
    /* SCSI/UFS whole disk: sd[a-z]+ with no trailing partition digits */
    if (strncmp(name, "sd", 2U) == 0 && name[2] >= 'a' && name[2] <= 'z') {
        size_t i = 2U;
        while (name[i] >= 'a' && name[i] <= 'z') i++;
        if (name[i] == '\0') return 1;
        return 0;
    }
    /* mmcblkN without pM */
    if (strncmp(name, "mmcblk", 6U) == 0 && isdigit((unsigned char)name[6])) {
        size_t i = 6U;
        while (isdigit((unsigned char)name[i])) i++;
        if (name[i] == '\0') return 1;
        return 0;
    }
    /* nvmeNcN without pM */
    if (strncmp(name, "nvme", 4U) == 0 && strchr(name, 'p') == NULL) return 1;
    return 0;
}

static int ota_is_numbered_part_devname(const char *name) {
    if (!name || !name[0]) return 0;
    if (strncmp(name, "sd", 2U) == 0 && name[2] >= 'a' && name[2] <= 'z') {
        size_t i = 2U;
        while (name[i] >= 'a' && name[i] <= 'z') i++;
        if (isdigit((unsigned char)name[i])) {
            while (isdigit((unsigned char)name[i])) i++;
            return (name[i] == '\0') ? 1 : 0;
        }
    }
    if (strncmp(name, "mmcblk", 6U) == 0 && isdigit((unsigned char)name[6])) {
        size_t i = 6U;
        while (isdigit((unsigned char)name[i])) i++;
        if (name[i] == 'p' && isdigit((unsigned char)name[i + 1U])) {
            i++;
            while (isdigit((unsigned char)name[i])) i++;
            return (name[i] == '\0') ? 1 : 0;
        }
    }
    if (strncmp(name, "dm-", 3U) == 0 && isdigit((unsigned char)name[3])) {
        size_t i = 3U;
        while (isdigit((unsigned char)name[i])) i++;
        return (name[i] == '\0') ? 1 : 0;
    }
    return 0;
}

static int ota_sysfs_partname_blacklisted(const char *sys_class_block_dir,
                                          const char *dev_base) {
    if (!sys_class_block_dir || !sys_class_block_dir[0] || !dev_base || !dev_base[0]) {
        return 0;
    }
    char uep[512];
    int n = snprintf(uep, sizeof(uep), "%s/%s/uevent", sys_class_block_dir, dev_base);
    if (n <= 0 || (size_t)n >= sizeof(uep)) return 0;
    int fd = open(uep, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0) return 0;
    char buf[1024];
    ssize_t r = read(fd, buf, sizeof(buf) - 1U);
    close(fd);
    if (r <= 0) return 0;
    buf[r] = '\0';
    const char *p = buf;
    while (*p) {
        const char *nl = strchr(p, '\n');
        size_t llen = nl ? (size_t)(nl - p) : strlen(p);
        if (llen > 9U && strncmp(p, "PARTNAME=", 9U) == 0) {
            char pname[128];
            size_t plen = llen - 9U;
            while (plen > 0U && p[9U + plen - 1U] == '\r') plen--;
            if (plen >= sizeof(pname)) return 1;
            memcpy(pname, p + 9U, plen);
            pname[plen] = '\0';
            if (ota_is_partition_blacklisted(pname)) return 1;
        }
        if (!nl) break;
        p = nl + 1;
    }
    return 0;
}

static int ota_byname_alias_blacklisted(const char *by_name_dir, dev_t target_rdev) {
    if (!by_name_dir || !by_name_dir[0] || target_rdev == (dev_t)0) return 0;
    DIR *d = opendir(by_name_dir);
    if (!d) return 0;
    struct dirent *de;
    int bad = 0;
    while ((de = readdir(d)) != NULL) {
        if (de->d_name[0] == '.') continue;
        char ep[512];
        int n = snprintf(ep, sizeof(ep), "%s/%s", by_name_dir, de->d_name);
        if (n <= 0 || (size_t)n >= sizeof(ep)) continue;
        struct stat st;
        if (stat(ep, &st) == 0 && S_ISBLK(st.st_mode) && st.st_rdev == target_rdev) {
            if (ota_is_partition_blacklisted(de->d_name)) {
                bad = 1;
                break;
            }
        }
    }
    closedir(d);
    return bad;
}

int ota_check_inplace_target_path(const char *final_path,
                                  const char *sys_class_block_dir,
                                  const char *by_name_dir,
                                  char *out_open_path, size_t open_cap,
                                  int *out_is_blk,
                                  char *err_buf, size_t err_cap) {
    if (!final_path || !final_path[0] || !out_open_path || open_cap == 0U || !out_is_blk) {
        set_err(err_buf, err_cap, "BLOCKED: invalid OTA target path args");
        return -2;
    }
    out_open_path[0] = '\0';
    *out_is_blk = 0;

    struct stat lst;
    if (lstat(final_path, &lst) != 0) {
        set_err(err_buf, err_cap, "BLOCKED: OTA target missing");
        return -2;
    }

    char resolved[PATH_MAX];
    if (realpath(final_path, resolved) == NULL) {
        set_err(err_buf, err_cap, "BLOCKED: failed resolving OTA target realpath");
        return -2;
    }

    const char *rbase = strrchr(resolved, '/');
    rbase = rbase ? (rbase + 1) : resolved;

    if (S_ISLNK(lst.st_mode)) {
        /* Real /dev/block/by-name/<part> and /dev/block/mapper/<part> are symlinks to /dev/block/<dev>.
         * Strictly forbid symlinks to regular files, dirs, FIFOs, char devs, or paths outside /dev/. */
        struct stat rst;
        if (strncmp(resolved, "/dev/", 5U) != 0 ||
            stat(resolved, &rst) != 0 ||
            !S_ISBLK(rst.st_mode)) {
            set_err(err_buf, err_cap,
                    "BLOCKED: symlink OTA target must resolve to a block device under /dev/");
            return -2;
        }
        if (ota_is_whole_disk_devname(rbase)) {
            set_err(err_buf, err_cap, "BLOCKED: OTA symlink resolves to whole disk device");
            return -2;
        }
        if (!ota_is_numbered_part_devname(rbase) && ota_is_partition_blacklisted(rbase)) {
            set_err(err_buf, err_cap, "BLOCKED: OTA symlink resolves to blacklisted partition");
            return -2;
        }
        if (strncmp(rbase, "nvme", 4U) == 0 || strncmp(rbase, "bootlu", 6U) == 0 ||
            strncmp(rbase, "rpmb", 4U) == 0 || strncmp(rbase, "efuse", 5U) == 0 ||
            strstr(rbase, "gpt") != NULL || strstr(rbase, "persist") != NULL ||
            strstr(rbase, "boot_logo") != NULL || strstr(rbase, "modem_secure") != NULL ||
            strncmp(rbase, "xloader", 7U) == 0) {
            set_err(err_buf, err_cap, "BLOCKED: OTA symlink resolves to protected device");
            return -2;
        }
        if (ota_sysfs_partname_blacklisted(sys_class_block_dir, rbase) ||
            ota_byname_alias_blacklisted(by_name_dir, rst.st_rdev)) {
            set_err(err_buf, err_cap,
                    "BLOCKED: OTA symlink target PARTNAME/alias hits permanent blacklist");
            return -2;
        }
        if (strlen(resolved) >= open_cap) {
            set_err(err_buf, err_cap, "BLOCKED: resolved OTA target path too long");
            return -2;
        }
        memcpy(out_open_path, resolved, strlen(resolved) + 1U);
        *out_is_blk = 1;
        return 0;
    }

    if (!S_ISBLK(lst.st_mode) && !S_ISREG(lst.st_mode)) {
        set_err(err_buf, err_cap, "BLOCKED: OTA target is not a block device or regular file");
        return -2;
    }
    if (S_ISBLK(lst.st_mode)) {
        if (ota_is_whole_disk_devname(rbase) ||
            (!ota_is_numbered_part_devname(rbase) && ota_is_partition_blacklisted(rbase)) ||
            ota_sysfs_partname_blacklisted(sys_class_block_dir, rbase) ||
            ota_byname_alias_blacklisted(by_name_dir, lst.st_rdev)) {
            set_err(err_buf, err_cap, "BLOCKED: block OTA target hits permanent blacklist");
            return -2;
        }
        *out_is_blk = 1;
    } else {
        if (ota_is_partition_blacklisted(rbase) || path_has_forbidden_segment(resolved)) {
            set_err(err_buf, err_cap, "BLOCKED: regular OTA target hits permanent blacklist");
            return -2;
        }
        *out_is_blk = 0;
    }
    if (strlen(resolved) >= open_cap) {
        set_err(err_buf, err_cap, "BLOCKED: resolved OTA target path too long");
        return -2;
    }
    memcpy(out_open_path, resolved, strlen(resolved) + 1U);
    return 0;
}

/* Canonicalize COPY_BASE source path and determine whether cross-slot base is
 * truly distinct (base_path != final_path). Unslotted targets (super raw,
 * unslotted logical volumes, dijun-ext) ALWAYS yield cross_slot_base == 0 so
 * in-place forward-overwrite protection can never be bypassed.
 */
static int ota_resolve_copy_base_path(const sota_target_summary_t *info,
                                      ota_slot_t active_slot,
                                      ota_slot_t target_slot,
                                      const char *dest_root,
                                      char *out_final_path, size_t final_cap,
                                      char *out_base_path, size_t base_cap,
                                      int *out_cross_slot) {
    char final_local[384] = "";
    char base_local[384] = "";
    int is_cross = 0;

    ota_join_root_path(dest_root, info->resolved_path, final_local, sizeof(final_local));
    snprintf(base_local, sizeof(base_local), "%s", final_local);

    int target_has_slot = (extract_name_slot_suffix(info->resolved_name) == target_slot);
    int slotted_kind = (info->kind == DSOT_KIND_VENDOR_BOOT ||
                        info->kind == DSOT_KIND_BOOT_CHAIN ||
                        info->kind == DSOT_KIND_DIAG_BOOT ||
                        (info->kind == DSOT_KIND_SUPER_LOGICAL &&
                         strcmp(info->resolved_name, "super") != 0));

    if ((info->target_flags & DSOT_TGT_FLAG_BASE_ACTIVE_SLOT) != 0U &&
        active_slot != OTA_SLOT_INVALID &&
        active_slot != target_slot &&
        slotted_kind && target_has_slot) {
        char base_raw_name[64] = "";
        snprintf(base_raw_name, sizeof(base_raw_name), "%s", info->resolved_name);
        size_t nl = strlen(base_raw_name);
        if (nl >= 2U && base_raw_name[nl - 2U] == '_' &&
            (base_raw_name[nl - 1U] == 'a' || base_raw_name[nl - 1U] == 'b')) {
            base_raw_name[nl - 2U] = '\0';
        }
        char active_raw_path[128] = "";
        if (info->kind == DSOT_KIND_SUPER_LOGICAL) {
            snprintf(active_raw_path, sizeof(active_raw_path), "/dev/block/mapper/%s", base_raw_name);
        } else if (info->kind == DSOT_KIND_VENDOR_BOOT || info->kind == DSOT_KIND_BOOT_CHAIN) {
            snprintf(active_raw_path, sizeof(active_raw_path), "/dev/block/by-name/%s", base_raw_name);
        } else if (info->kind == DSOT_KIND_DIAG_BOOT) {
            snprintf(active_raw_path, sizeof(active_raw_path),
                     "/data/ota_package/diag/vendor_boot_diag.img");
        }

        char active_inst[128] = "";
        char tmp_err[128] = "";
        if (active_raw_path[0] != '\0' &&
            ota_resolve_target_for_slot(base_raw_name, active_raw_path, info->kind,
                                        active_slot, 1, NULL, 0U,
                                        active_inst, sizeof(active_inst), NULL,
                                        tmp_err, sizeof(tmp_err)) == 0) {
            ota_join_root_path(dest_root, active_inst, base_local, sizeof(base_local));
            if (strcmp(base_local, final_local) != 0) {
                is_cross = 1;
            }
        }
    }

    if (out_final_path && final_cap > 0U) snprintf(out_final_path, final_cap, "%s", final_local);
    if (out_base_path && base_cap > 0U) snprintf(out_base_path, base_cap, "%s", base_local);
    if (out_cross_slot) *out_cross_slot = is_cross;
    return is_cross;
}

static int parse_and_verify_sota_core(int fd, uint64_t file_size,
                                      const rec_rsa4096_pub_t *pub,
                                      const uint8_t pub_der_sha256[32],
                                      const sota_policy_v22_t *policy,
                                      const char *audit_log_path,
                                      sota_parsed_pkg_t *pkg,
                                      char *err_buf, size_t err_cap) {
    memset(pkg, 0, sizeof(*pkg));
    pkg->file_size = file_size;
    if (pub_der_sha256) memcpy(pkg->pub_der_sha256, pub_der_sha256, 32U);
    if (policy) pkg->active_slot = policy->active_slot;

    if (file_size < DSOT_HDR_SIZE_V21) {
        ota_audit_log(audit_log_path, "OTA_REJECT", "package_too_small");
        set_err(err_buf, err_cap, "DSOT package smaller than 72B header");
        return -1;
    }

    uint8_t hdr[DSOT_HDR_SIZE_V22];
    memset(hdr, 0, sizeof(hdr));
    if (lseek(fd, 0, SEEK_SET) != 0 || read_exact(fd, hdr, DSOT_HDR_SIZE_V21) != 0) {
        set_err(err_buf, err_cap, "failed to read DSOT header");
        return -2;
    }
    if (memcmp(hdr, DSOT_MAGIC, 4U) != 0) {
        ota_audit_log(audit_log_path, "OTA_REJECT", "bad_magic");
        set_err(err_buf, err_cap, "invalid DSOT magic");
        return -3;
    }

    pkg->version = read_le32(hdr + 4U);
    pkg->sig_scheme = read_le32(hdr + 8U);
    pkg->flags = read_le32(hdr + 12U);
    memcpy(pkg->target_slot, hdr + 16U, 7U);
    pkg->target_slot[7] = '\0';
    uint32_t manifest_len = read_le32(hdr + 24U);
    uint32_t sig_len = read_le32(hdr + 28U);
    pkg->num_targets = read_le32(hdr + 32U);
    pkg->anti_rollback_seq = read_le32(hdr + 36U);
    const uint8_t *hdr_manifest_sha = hdr + 40U;

    if (pkg->version != DSOT_VERSION_V2 &&
        pkg->version != DSOT_VERSION_V2_1 &&
        pkg->version != DSOT_VERSION_V2_2) {
        ota_audit_log(audit_log_path, "OTA_REJECT", "unsupported_version");
        set_err(err_buf, err_cap, "unsupported DSOT version (want 2, 21, or 22)");
        return -4;
    }
    if (sota_policy_requires_v22(policy) && pkg->version != DSOT_VERSION_V2_2) {
        ota_audit_log(audit_log_path, "OTA_SECURITY_ALERT", "V22_POLICY_DOWNGRADE_REPLAY_BLOCKED");
        set_err(err_buf, err_cap,
                "BLOCKED: v2.2 policy active (version/key guard); pre-v2.2 downgrade replay forbidden");
        return -4;
    }
    if (pkg->flags & DSOT_FLAG_POWERWASH) {
        ota_audit_log(audit_log_path, "OTA_SECURITY_ALERT", "POWERWASH_FLAG_BLOCKED");
        set_err(err_buf, err_cap, "BLOCKED: POWERWASH flag set");
        return -5;
    }
    if ((pkg->flags & DSOT_FLAG_ZERO_DATA_WIPE) == 0U) {
        ota_audit_log(audit_log_path, "OTA_SECURITY_ALERT", "ZERO_DATA_WIPE_FLAG_MISSING");
        set_err(err_buf, err_cap, "BLOCKED: ZERO_DATA_WIPE flag missing");
        return -6;
    }

    int is_v22 = (pkg->version == DSOT_VERSION_V2_2);
    if (is_v22 && (pkg->flags & ~DSOT_V22_KNOWN_FLAGS_MASK) != 0U) {
        ota_audit_log(audit_log_path, "OTA_REJECT", "unknown_v22_flags");
        set_err(err_buf, err_cap, "BLOCKED: unknown reserved DSOT v2.2 header flags");
        return -5;
    }

    int dynamic_slot_pkg = 0;
    if (is_v22 && is_dynamic_slot_token(pkg->target_slot)) {
        dynamic_slot_pkg = 1;
        if (!policy || (policy->active_slot != OTA_SLOT_A && policy->active_slot != OTA_SLOT_B)) {
            ota_audit_log(audit_log_path, "OTA_REJECT", "DYNAMIC_SLOT_MISSING_ACTIVE");
            set_err(err_buf, err_cap, "BLOCKED: dynamic target_slot requires valid active_slot");
            return -7;
        }
        pkg->normalized_slot = ota_opposite_slot(policy->active_slot);
    } else {
        pkg->normalized_slot = ota_normalize_target_slot(pkg->target_slot);
        if (pkg->normalized_slot == OTA_SLOT_INVALID) {
            ota_audit_log(audit_log_path, "OTA_SECURITY_ALERT", "FORBIDDEN_TARGET_SLOT");
            set_err(err_buf, err_cap,
                    "BLOCKED: invalid target_slot in DSOT header (expected _a/a/_b/b or v2.2 auto/inactive)");
            return -7;
        }
        if (policy && policy->enforce_inactive_slot &&
            policy->active_slot != OTA_SLOT_INVALID &&
            pkg->normalized_slot == policy->active_slot) {
            ota_audit_log(audit_log_path, "OTA_SECURITY_ALERT", "ACTIVE_SLOT_OVERWRITE_BLOCKED");
            set_err(err_buf, err_cap, "BLOCKED: package target_slot matches currently active slot");
            return -7;
        }
        if (is_v22 && (pkg->flags & DSOT_FLAG_DYNAMIC_SLOT) != 0U) {
            dynamic_slot_pkg = 1;
        }
    }
    snprintf(pkg->target_slot, sizeof(pkg->target_slot), "%s",
             ota_slot_to_suffix(pkg->normalized_slot));

    if (sig_len != DSOT_RSA4096_SIG_LEN ||
        (pkg->sig_scheme != DSOT_SIG_RSA4096_PSS && pkg->sig_scheme != DSOT_SIG_RSA4096_PKCS1)) {
        ota_audit_log(audit_log_path, "OTA_SECURITY_ALERT", "UNSIGNED_OR_BAD_SIG_SCHEME");
        set_err(err_buf, err_cap, "BLOCKED: unsigned or invalid RSA-4096 signature header");
        return -8;
    }

    uint32_t hdr_size = is_v22 ? DSOT_HDR_SIZE_V22 : DSOT_HDR_SIZE_V21;
    uint32_t max_manifest = is_v22 ? DSOT_MAX_MANIFEST_BYTES_V22 : DSOT_MAX_MANIFEST_BYTES_V21;
    uint32_t max_chunks = is_v22 ? DSOT_MAX_CHUNKS_PER_TGT_V22 : DSOT_MAX_CHUNKS_PER_TGT_V21;
    uint32_t tgt_hdr_size = is_v22 ? DSOT_TARGET_HDR_SIZE_V22 : DSOT_TARGET_HDR_SIZE_V21;

    if (is_v22) {
        if (file_size < DSOT_HDR_SIZE_V22 ||
            read_exact(fd, hdr + DSOT_HDR_SIZE_V21, DSOT_V22_EXT_SIZE) != 0) {
            ota_audit_log(audit_log_path, "OTA_REJECT", "truncated_v22_ext_hdr");
            set_err(err_buf, err_cap, "truncated DSOT v2.2 extended header");
            return -10;
        }
        uint32_t ext_sz = read_le32(hdr + DSOT_V22_OFF_EXT_SIZE);
        uint32_t resv = read_le32(hdr + DSOT_V22_OFF_RESERVED);
        if (ext_sz != DSOT_V22_EXT_SIZE || resv != 0U) {
            ota_audit_log(audit_log_path, "OTA_REJECT", "bad_v22_ext_hdr");
            set_err(err_buf, err_cap, "invalid DSOT v2.2 ext_hdr_size or reserved field");
            return -4;
        }
        pkg->version_code = read_le32(hdr + DSOT_V22_OFF_VERSION_CODE);
        read_version_tuple(hdr + DSOT_V22_OFF_VERSION_TUPLE, &pkg->version_tuple);
        read_version_tuple(hdr + DSOT_V22_OFF_MIN_VER_TUPLE, &pkg->min_version_tuple);
        pkg->min_version_code = read_le32(hdr + DSOT_V22_OFF_MIN_VER_CODE);
        pkg->default_chunk_size = read_le32(hdr + DSOT_V22_OFF_DEF_CHUNK_SIZE);
        memcpy(pkg->signing_key_fp, hdr + DSOT_V22_OFF_SIGNING_KEY_FP, DSOT_KEY_FP_BUF_LEN - 1U);
        pkg->signing_key_fp[DSOT_KEY_FP_BUF_LEN - 1U] = '\0';
        memcpy(pkg->source_key_fp, hdr + DSOT_V22_OFF_SOURCE_KEY_FP, DSOT_KEY_FP_BUF_LEN - 1U);
        pkg->source_key_fp[DSOT_KEY_FP_BUF_LEN - 1U] = '\0';
        pkg->total_raw_bytes_hdr = read_le64(hdr + DSOT_V22_OFF_TOTAL_RAW);
        pkg->pkg_mode = read_le32(hdr + DSOT_V22_OFF_PKG_MODE);
    }

    if (manifest_len == 0U || manifest_len > max_manifest ||
        pkg->num_targets == 0U || pkg->num_targets > DSOT_MAX_TARGETS) {
        ota_audit_log(audit_log_path, "OTA_REJECT", "manifest_or_target_bounds");
        set_err(err_buf, err_cap, "manifest_len or num_targets out of bounds");
        return -9;
    }

    if ((uint64_t)hdr_size > file_size ||
        (uint64_t)manifest_len > file_size - (uint64_t)hdr_size ||
        (uint64_t)sig_len > file_size - (uint64_t)hdr_size - (uint64_t)manifest_len) {
        ota_audit_log(audit_log_path, "OTA_REJECT", "truncated_package");
        set_err(err_buf, err_cap, "truncated DSOT package");
        return -10;
    }
    pkg->data_base_off = (uint64_t)hdr_size + (uint64_t)manifest_len + (uint64_t)sig_len;

    uint8_t *mbuf = (uint8_t *)malloc(manifest_len);
    if (!mbuf) {
        set_err(err_buf, err_cap, "oom allocating manifest");
        return -11;
    }
    if (read_exact(fd, mbuf, manifest_len) != 0) {
        free(mbuf);
        set_err(err_buf, err_cap, "failed reading manifest");
        return -12;
    }

    uint8_t calc_msha[32];
    rec_sha256_oneshot(mbuf, manifest_len, calc_msha);
    if (!rec_ct_memeq(calc_msha, hdr_manifest_sha, 32U)) {
        free(mbuf);
        ota_audit_log(audit_log_path, "OTA_SECURITY_ALERT", "MANIFEST_SHA256_MISMATCH");
        set_err(err_buf, err_cap, "BLOCKED: manifest SHA-256 tampered");
        return -13;
    }

    uint8_t sig[DSOT_RSA4096_SIG_LEN];
    if (read_exact(fd, sig, DSOT_RSA4096_SIG_LEN) != 0) {
        free(mbuf);
        set_err(err_buf, err_cap, "failed reading RSA-4096 signature");
        return -14;
    }

    rec_sha256_ctx_t sctx;
    rec_sha256_init(&sctx);
    rec_sha256_update(&sctx, hdr, DSOT_SIGNED_HDR_PREFIX);
    if (is_v22) {
        rec_sha256_update(&sctx, hdr + DSOT_HDR_SIZE_V21, DSOT_V22_EXT_SIZE);
    }
    rec_sha256_update(&sctx, mbuf, manifest_len);
    uint8_t signed_digest[32];
    rec_sha256_final(&sctx, signed_digest);

    int sig_rc = (pkg->sig_scheme == DSOT_SIG_RSA4096_PSS)
                     ? rec_rsa4096_verify_pss_sha256(pub, signed_digest, sig)
                     : rec_rsa4096_verify_pkcs1v15_sha256(pub, signed_digest, sig);
    if (sig_rc != 0) {
        free(mbuf);
        ota_audit_log(audit_log_path, "OTA_SECURITY_ALERT", "RSA4096_SIGNATURE_INVALID");
        set_err(err_buf, err_cap, "BLOCKED: RSA-4096 cryptographic signature verification FAILED");
        return -15;
    }

    uint32_t min_arb = policy ? policy->min_anti_rollback_seq : 0U;
    if (sota_check_anti_rollback(min_arb, pkg->anti_rollback_seq, err_buf, err_cap) != 0) {
        free(mbuf);
        ota_audit_log(audit_log_path, "OTA_SECURITY_ALERT", "ANTI_ROLLBACK_VIOLATION");
        return -25;
    }

    if (is_v22) {
        if (pkg->version_code == 0U || !dsot_version_tuple_is_valid(&pkg->version_tuple)) {
            free(mbuf);
            ota_audit_log(audit_log_path, "OTA_SECURITY_ALERT", "INVALID_V22_VERSION_TUPLE");
            set_err(err_buf, err_cap, "BLOCKED: invalid DSOT v2.2 version_code or 8-tuple");
            return -28;
        }
        if (!dsot_version_tuple_is_zero(&pkg->min_version_tuple) &&
            !dsot_version_tuple_is_valid(&pkg->min_version_tuple)) {
            free(mbuf);
            set_err(err_buf, err_cap, "BLOCKED: invalid DSOT v2.2 min_version_tuple");
            return -28;
        }
        if (pkg->default_chunk_size < DSOT_MIN_CHUNK_BYTES ||
            pkg->default_chunk_size > DSOT_MAX_CHUNK_BYTES) {
            free(mbuf);
            set_err(err_buf, err_cap, "BLOCKED: invalid DSOT v2.2 default_chunk_size");
            return -18;
        }
        if (pkg->pkg_mode > DSOT_PKG_MODE_FULL_GENERIC) {
            free(mbuf);
            set_err(err_buf, err_cap, "BLOCKED: unknown DSOT v2.2 pkg_mode");
            return -4;
        }
        if (!dsot_key_fp_is_valid(pkg->signing_key_fp)) {
            free(mbuf);
            ota_audit_log(audit_log_path, "OTA_SECURITY_ALERT", "INVALID_SIGNING_KEY_FP");
            set_err(err_buf, err_cap, "BLOCKED: invalid or missing signing_key_fp in DSOT v2.2 header");
            return -30;
        }
        if (pkg->source_key_fp[0] != '\0' && !dsot_key_fp_is_valid(pkg->source_key_fp)) {
            free(mbuf);
            set_err(err_buf, err_cap, "BLOCKED: invalid source_key_fp in DSOT v2.2 header");
            return -30;
        }

        if (policy) {
            if (policy->current_version_code > 0U) {
                if (pkg->version_code < policy->current_version_code ||
                    (!policy->allow_same_version && pkg->version_code == policy->current_version_code)) {
                    free(mbuf);
                    ota_audit_log(audit_log_path, "OTA_SECURITY_ALERT", "VERSION_CODE_DOWNGRADE");
                    set_err(err_buf, err_cap, "BLOCKED: version_code downgrade or non-monotonic update rejected");
                    return -28;
                }
            }
            if (!dsot_version_tuple_is_zero(&policy->current_version)) {
                if (!dsot_version_tuple_is_valid(&policy->current_version)) {
                    free(mbuf);
                    set_err(err_buf, err_cap, "BLOCKED: invalid current_version 8-tuple in policy");
                    return -28;
                }
                int vcmp = dsot_version_tuple_cmp(&pkg->version_tuple, &policy->current_version);
                if (vcmp < 0 ||
                    (policy->current_version_code == 0U && !policy->allow_same_version && vcmp == 0)) {
                    free(mbuf);
                    ota_audit_log(audit_log_path, "OTA_SECURITY_ALERT", "VERSION_TUPLE_DOWNGRADE");
                    set_err(err_buf, err_cap, "BLOCKED: 8-tuple version downgrade rejected");
                    return -28;
                }
            }
            if (pkg->min_version_code > 0U && policy->current_version_code > 0U &&
                policy->current_version_code < pkg->min_version_code) {
                free(mbuf);
                ota_audit_log(audit_log_path, "OTA_REJECT", "BELOW_MIN_VERSION_CODE");
                set_err(err_buf, err_cap, "BLOCKED: installed version_code below package min_version_code");
                return -29;
            }
            if (!dsot_version_tuple_is_zero(&pkg->min_version_tuple) &&
                !dsot_version_tuple_is_zero(&policy->current_version) &&
                dsot_version_tuple_cmp(&policy->current_version, &pkg->min_version_tuple) < 0) {
                free(mbuf);
                ota_audit_log(audit_log_path, "OTA_REJECT", "BELOW_MIN_VERSION_TUPLE");
                set_err(err_buf, err_cap, "BLOCKED: installed 8-tuple below package min_version_tuple");
                return -29;
            }
            if (policy->expected_signing_key_fp && policy->expected_signing_key_fp[0] != '\0' &&
                !dsot_key_fp_equal(pkg->signing_key_fp, policy->expected_signing_key_fp)) {
                free(mbuf);
                ota_audit_log(audit_log_path, "OTA_SECURITY_ALERT", "KEY_FP_PIN_MISMATCH");
                set_err(err_buf, err_cap, "BLOCKED: package signing_key_fp does not match pinned key");
                return -30;
            }
        }

        int cross_key = 0;
        if ((pkg->flags & DSOT_FLAG_CROSS_KEY) != 0U ||
            pkg->pkg_mode == DSOT_PKG_MODE_CROSSKEY_FULL5) {
            cross_key = 1;
        }
        if (pkg->source_key_fp[0] != '\0' &&
            !dsot_key_fp_equal(pkg->source_key_fp, pkg->signing_key_fp)) {
            cross_key = 1;
        }
        if (policy && policy->current_key_fp && policy->current_key_fp[0] != '\0' &&
            !dsot_key_fp_equal(policy->current_key_fp, pkg->signing_key_fp)) {
            cross_key = 1;
        }
        pkg->is_cross_key = cross_key;

        if (cross_key) {
            if (pkg->pkg_mode == DSOT_PKG_MODE_SAMEKEY_DELTA) {
                free(mbuf);
                ota_audit_log(audit_log_path, "OTA_SECURITY_ALERT", "CROSSKEY_DELTA_FORBIDDEN");
                set_err(err_buf, err_cap, "BLOCKED: cross-key package cannot use SAMEKEY_DELTA mode");
                return -31;
            }
            if ((pkg->flags & DSOT_FLAG_ATOMIC_MULTI) == 0U) {
                free(mbuf);
                ota_audit_log(audit_log_path, "OTA_SECURITY_ALERT", "CROSSKEY_MISSING_ATOMIC_MULTI");
                set_err(err_buf, err_cap,
                        "BLOCKED: cross-key package MUST set DSOT_FLAG_ATOMIC_MULTI");
                return -31;
            }
        }
    }

    size_t pos = 0U;
    uint64_t pkg_total_raw = 0ULL;
    for (uint32_t t = 0U; t < pkg->num_targets; ++t) {
        if (tgt_hdr_size > manifest_len - pos) {
            free(mbuf);
            free_parsed_pkg(pkg);
            set_err(err_buf, err_cap, "truncated target header in manifest");
            return -16;
        }
        sota_parsed_target_t *pt = &pkg->targets[t];
        const uint8_t *th = mbuf + pos;
        pos += tgt_hdr_size;

        memcpy(pt->info.name, th, 63U);
        pt->info.name[63] = '\0';
        memcpy(pt->info.install_path, th + 64U, 127U);
        pt->info.install_path[127] = '\0';
        pt->info.kind = read_le32(th + 192U);
        pt->info.chunk_size = read_le32(th + 196U);
        pt->info.raw_size = read_le64(th + 200U);
        pt->info.num_chunks = read_le32(th + 208U);
        pt->info.target_flags = read_le32(th + 212U);
        memcpy(pt->info.raw_sha256, th + 216U, 32U);
        memcpy(pt->info.merkle_root, th + 248U, 32U);

        uint32_t declared_role = DSOT_ROLE_NONE;
        if (is_v22) {
            pt->info.target_base_offset = read_le64(th + DSOT_TGT_V22_OFF_BASE_OFFSET);
            pt->info.num_chunks_64 = read_le64(th + DSOT_TGT_V22_OFF_NUM_CHUNKS64);
            declared_role = read_le32(th + DSOT_TGT_V22_OFF_LOGICAL_ROLE);
            uint32_t tresv = read_le32(th + DSOT_TGT_V22_OFF_RESERVED);
            if (tresv != 0U) {
                free(mbuf);
                free_parsed_pkg(pkg);
                set_err(err_buf, err_cap, "non-zero reserved field in DSOT v2.2 target header");
                return -16;
            }
            if (pt->info.num_chunks_64 == 0ULL) {
                pt->info.num_chunks_64 = (uint64_t)pt->info.num_chunks;
            } else if (pt->info.num_chunks_64 != (uint64_t)pt->info.num_chunks) {
                free(mbuf);
                free_parsed_pkg(pkg);
                set_err(err_buf, err_cap, "DSOT v2.2 num_chunks_64 mismatches num_chunks");
                return -18;
            }
        } else {
            pt->info.target_base_offset = 0ULL;
            pt->info.num_chunks_64 = (uint64_t)pt->info.num_chunks;
        }

        uint32_t derived_role = DSOT_ROLE_NONE;
        if (ota_resolve_target_for_slot(pt->info.name, pt->info.install_path,
                                        pt->info.kind, pkg->normalized_slot,
                                        dynamic_slot_pkg,
                                        pt->info.resolved_name, sizeof(pt->info.resolved_name),
                                        pt->info.resolved_path, sizeof(pt->info.resolved_path),
                                        &derived_role, err_buf, err_cap) != 0) {
            ota_audit_log(audit_log_path, "OTA_SECURITY_ALERT", pt->info.name);
            free(mbuf);
            free_parsed_pkg(pkg);
            return -17;
        }
        if (is_v22 && declared_role != DSOT_ROLE_NONE && declared_role != derived_role) {
            ota_audit_log(audit_log_path, "OTA_SECURITY_ALERT", "SPOOFED_LOGICAL_ROLE");
            free(mbuf);
            free_parsed_pkg(pkg);
            set_err(err_buf, err_cap, "BLOCKED: target logical_role mismatches validated target identity");
            return -17;
        }
        pt->info.logical_role = derived_role;
        pkg->target_role_mask |= derived_role;

        for (uint32_t prev = 0U; prev < t; ++prev) {
            if (strcmp(pkg->targets[prev].info.resolved_path, pt->info.resolved_path) == 0 ||
                strcmp(pkg->targets[prev].info.resolved_name, pt->info.resolved_name) == 0) {
                ota_audit_log(audit_log_path, "OTA_SECURITY_ALERT", "DUPLICATE_TARGET");
                free(mbuf);
                free_parsed_pkg(pkg);
                set_err(err_buf, err_cap, "BLOCKED: duplicate target name or install_path in manifest");
                return -17;
            }
        }
        if (pt->info.chunk_size == 0U || pt->info.chunk_size > DSOT_MAX_CHUNK_BYTES ||
            pt->info.num_chunks == 0U || pt->info.num_chunks > max_chunks) {
            free(mbuf);
            free_parsed_pkg(pkg);
            set_err(err_buf, err_cap, "invalid chunk_size or num_chunks");
            return -18;
        }
        if (pt->info.raw_size == 0ULL || pt->info.raw_size > DSOT_MAX_TARGET_RAW_BYTES ||
            pt->info.target_base_offset > (uint64_t)INT64_MAX - pt->info.raw_size) {
            free(mbuf);
            free_parsed_pkg(pkg);
            set_err(err_buf, err_cap, "target raw_size or 64-bit base offset overflow");
            return -23;
        }
        if (pkg_total_raw > UINT64_MAX - pt->info.raw_size) {
            free(mbuf);
            free_parsed_pkg(pkg);
            set_err(err_buf, err_cap, "package total raw_size overflow");
            return -23;
        }
        pkg_total_raw += pt->info.raw_size;

        if ((uint64_t)pt->info.num_chunks > (uint64_t)(manifest_len - pos) / DSOT_CHUNK_ENTRY_SIZE) {
            free(mbuf);
            free_parsed_pkg(pkg);
            set_err(err_buf, err_cap, "truncated chunk table in manifest");
            return -19;
        }
        pt->chunks = (sota_chunk_desc_t *)calloc(pt->info.num_chunks, sizeof(sota_chunk_desc_t));
        if (!pt->chunks) {
            free(mbuf);
            free_parsed_pkg(pkg);
            set_err(err_buf, err_cap, "oom allocating chunk table");
            return -20;
        }

        int cross_slot_base = 0;
        (void)ota_resolve_copy_base_path(&pt->info, pkg->active_slot, pkg->normalized_slot,
                                         NULL, NULL, 0U, NULL, 0U, &cross_slot_base);
        uint64_t sum_raw = 0ULL;
        for (uint32_t c = 0U; c < pt->info.num_chunks; ++c) {
            const uint8_t *ce = mbuf + pos;
            pos += DSOT_CHUNK_ENTRY_SIZE;
            pt->chunks[c].data_offset = read_le64(ce);
            pt->chunks[c].comp_size = read_le32(ce + 8U);
            pt->chunks[c].raw_size = read_le32(ce + 12U);
            pt->chunks[c].compression = read_le32(ce + 16U);
            pt->chunks[c].chunk_flags = read_le32(ce + 20U);
            memcpy(pt->chunks[c].raw_sha256, ce + 24U, 32U);

            uint32_t ctype = pt->chunks[c].compression;
            if (pt->chunks[c].raw_size == 0U || pt->chunks[c].raw_size > DSOT_MAX_CHUNK_BYTES) {
                free(mbuf);
                free_parsed_pkg(pkg);
                set_err(err_buf, err_cap, "invalid chunk raw_size");
                return -21;
            }
            if (sum_raw > UINT64_MAX - (uint64_t)pt->chunks[c].raw_size) {
                free(mbuf);
                free_parsed_pkg(pkg);
                set_err(err_buf, err_cap, "chunk raw_size sum overflow");
                return -23;
            }
            if (ctype == DSOT_COMP_RAW || ctype == DSOT_COMP_ZSTD || ctype == DSOT_COMP_LZ4_RAW) {
                if (pt->chunks[c].comp_size == 0U ||
                    pt->chunks[c].comp_size > DSOT_MAX_CHUNK_BYTES * 2U) {
                    free(mbuf);
                    free_parsed_pkg(pkg);
                    set_err(err_buf, err_cap, "invalid chunk comp_size");
                    return -21;
                }
                uint64_t avail = file_size - pkg->data_base_off;
                if (pt->chunks[c].data_offset > avail ||
                    (uint64_t)pt->chunks[c].comp_size > avail - pt->chunks[c].data_offset) {
                    free(mbuf);
                    free_parsed_pkg(pkg);
                    set_err(err_buf, err_cap, "chunk data extends past EOF");
                    return -22;
                }
            } else if ((pkg->version == DSOT_VERSION_V2_1 || pkg->version == DSOT_VERSION_V2_2) &&
                       (ctype == DSOT_COMP_ZERO || ctype == DSOT_COMP_COPY_BASE)) {
                if (pt->chunks[c].comp_size != 0U) {
                    free(mbuf);
                    free_parsed_pkg(pkg);
                    set_err(err_buf, err_cap, "ZERO/COPY_BASE chunk must have comp_size == 0");
                    return -21;
                }
                if (ctype == DSOT_COMP_COPY_BASE) {
                    if (pkg->is_cross_key) {
                        ota_audit_log(audit_log_path, "OTA_SECURITY_ALERT",
                                      "CROSSKEY_COPY_BASE_FORBIDDEN");
                        free(mbuf);
                        free_parsed_pkg(pkg);
                        set_err(err_buf, err_cap,
                                "BLOCKED: cross-key package forbids COPY_BASE incremental chunks");
                        return -33;
                    }
                    uint64_t dst_off_cur = pt->info.target_base_offset + sum_raw;
                    uint64_t src_off = ((pt->chunks[c].chunk_flags & DSOT_CHUNK_FLAG_SRC_OFF_EXPLICIT) != 0U)
                                           ? pt->chunks[c].data_offset
                                           : (pt->chunks[c].data_offset ? pt->chunks[c].data_offset : dst_off_cur);
                    if (src_off > (uint64_t)INT64_MAX - (uint64_t)pt->chunks[c].raw_size) {
                        free(mbuf);
                        free_parsed_pkg(pkg);
                        set_err(err_buf, err_cap, "COPY_BASE source offset overflow");
                        return -26;
                    }
                    if (!cross_slot_base &&
                        pt->info.kind != DSOT_KIND_DIJUN_EXT &&
                        pt->info.kind != DSOT_KIND_DIAG_BOOT &&
                        src_off < dst_off_cur) {
                        ota_audit_log(audit_log_path, "OTA_SECURITY_ALERT",
                                      "INPLACE_COPY_BASE_OVERWRITE_HAZARD");
                        free(mbuf);
                        free_parsed_pkg(pkg);
                        set_err(err_buf, err_cap,
                                "BLOCKED: in-place incremental COPY_BASE has forward-overwrite dependency");
                        return -26;
                    }
                    pt->info.copy_base_chunks++;
                } else {
                    pt->info.zero_chunks++;
                }
            } else {
                free(mbuf);
                free_parsed_pkg(pkg);
                set_err(err_buf, err_cap, "invalid chunk compression mode");
                return -21;
            }
            sum_raw += (uint64_t)pt->chunks[c].raw_size;
        }
        if (sum_raw != pt->info.raw_size) {
            free(mbuf);
            free_parsed_pkg(pkg);
            set_err(err_buf, err_cap, "chunk raw_size sum mismatch");
            return -23;
        }
    }

    free(mbuf);
    if (pos != manifest_len) {
        free_parsed_pkg(pkg);
        set_err(err_buf, err_cap, "trailing garbage in manifest");
        return -24;
    }
    if (is_v22 && pkg->total_raw_bytes_hdr != pkg_total_raw) {
        free_parsed_pkg(pkg);
        set_err(err_buf, err_cap, "DSOT v2.2 header total_raw_bytes mismatches manifest sum");
        return -23;
    }
    if (pkg->is_cross_key &&
        (pkg->target_role_mask & DSOT_CROSSKEY_REQUIRED_MASK) != DSOT_CROSSKEY_REQUIRED_MASK) {
        ota_audit_log(audit_log_path, "OTA_SECURITY_ALERT", "CROSSKEY_INCOMPLETE_5PART_SUPER");
        free_parsed_pkg(pkg);
        set_err(err_buf, err_cap,
                "BLOCKED: cross-key package missing mandatory 5-small (boot/init_boot/vendor_boot/recovery/diag) + super set");
        return -32;
    }
    return 0;
}

static uint64_t ota_monotonic_ms(void) {
    struct timespec ts = { 0, 0 };
    (void)clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)(ts.tv_nsec / 1000000L);
}

static int sys_target_fsync(int fd, void *ctx) {
    (void)ctx;
    return fsync(fd);
}

static int sys_target_close(int fd, void *ctx) {
    (void)ctx;
    return close(fd);
}

static int stream_verify_and_write_target(int pkg_fd, uint64_t data_base,
                                          const sota_parsed_target_t *pt,
                                          ota_slot_t active_slot,
                                          ota_slot_t target_slot,
                                          const char *dest_root, int do_write,
                                          int require_base,
                                          const sota_target_io_ops_t *io_ops,
                                          const char *audit_log_path,
                                          uint32_t tgt_idx, uint32_t num_tgts,
                                          sota_progress_cb_t progress_cb, void *user_ctx,
                                          uint64_t *out_comp_bytes,
                                          char *err_buf, size_t err_cap) {
    int (*fsync_fn)(int, void *) = (io_ops && io_ops->fsync_fn) ? io_ops->fsync_fn : sys_target_fsync;
    int (*close_fn)(int, void *) = (io_ops && io_ops->close_fn) ? io_ops->close_fn : sys_target_close;
    void *io_ctx = io_ops ? io_ops->ctx : NULL;
    uint32_t nchunks = pt->info.num_chunks;
    if (nchunks > 0x07FFFFFFU) {
        set_err(err_buf, err_cap, "merkle leaf allocation overflow");
        return -1;
    }
    uint8_t *leaves = (uint8_t *)malloc((size_t)nchunks * 32U);
    if (!leaves) {
        set_err(err_buf, err_cap, "oom allocating merkle leaves");
        return -1;
    }

    int out_fd = -1;
    int base_fd = -1;
    char final_path[384] = "";
    char base_path[384] = "";
    char stage_path[416] = "";
    int atomic_rename = 0;

    int cross_slot_base = 0;
    (void)ota_resolve_copy_base_path(&pt->info, active_slot, target_slot, dest_root,
                                     final_path, sizeof(final_path),
                                     base_path, sizeof(base_path),
                                     &cross_slot_base);

    if (pt->info.copy_base_chunks > 0U) {
        if (do_write || require_base || (dest_root && dest_root[0] != '\0')) {
            base_fd = open(base_path, O_RDONLY | O_CLOEXEC);
            if (base_fd < 0) {
                free(leaves);
                set_err(err_buf, err_cap, "cannot open base target for incremental COPY_BASE");
                return -2;
            }
        }
    }

    if (do_write) {
        if (pt->info.kind == DSOT_KIND_DIJUN_EXT || pt->info.kind == DSOT_KIND_DIAG_BOOT) {
            atomic_rename = 1;
        } else if (io_ops && io_ops->force_inplace_block_mode) {
            atomic_rename = 0;
        } else if (dest_root && dest_root[0] != '\0' && strcmp(dest_root, "/") != 0) {
            atomic_rename = 1;
        }

        if (atomic_rename) {
            char parent[384];
            snprintf(parent, sizeof(parent), "%s", final_path);
            char *slash = strrchr(parent, '/');
            if (slash && slash != parent) {
                *slash = '\0';
                (void)mkdir_p(parent, 0755);
            }
            snprintf(stage_path, sizeof(stage_path), "%s.new", final_path);
            if (unlink(stage_path) != 0 && errno != ENOENT) {
                if (base_fd >= 0) close(base_fd);
                free(leaves);
                set_err(err_buf, err_cap, "cannot clear existing OTA staging path");
                return -2;
            }
            out_fd = open(stage_path, O_RDWR | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
        } else {
            char open_path[PATH_MAX];
            int is_blk = 0;
            struct stat pre_st;
            if (ota_check_inplace_target_path(final_path,
                                              "/sys/class/block",
                                              "/dev/block/by-name",
                                              open_path, sizeof(open_path),
                                              &is_blk, err_buf, err_cap) != 0 ||
                stat(open_path, &pre_st) != 0) {
                if (base_fd >= 0) close(base_fd);
                free(leaves);
                if (err_buf && err_cap > 0U && err_buf[0] == '\0') {
                    set_err(err_buf, err_cap, "BLOCKED: OTA target validation failed");
                }
                return -2;
            }
            int open_flags = O_RDWR | O_NOFOLLOW | O_CLOEXEC | (is_blk ? O_EXCL : 0);
            out_fd = open(open_path, open_flags);
            if (out_fd >= 0) {
                struct stat fst;
                uint64_t cap_bytes = 0ULL;
                if (fstat(out_fd, &fst) != 0 ||
                    (is_blk ? (!S_ISBLK(fst.st_mode) || fst.st_rdev != pre_st.st_rdev)
                            : (!S_ISREG(fst.st_mode) || fst.st_ino != pre_st.st_ino || fst.st_dev != pre_st.st_dev))) {
                    close(out_fd);
                    out_fd = -1;
                    if (base_fd >= 0) close(base_fd);
                    free(leaves);
                    set_err(err_buf, err_cap, "BLOCKED: OTA target identity changed during open");
                    return -2;
                }
                if (is_blk) {
                    if (ioctl(out_fd, BLKGETSIZE64, &cap_bytes) != 0) cap_bytes = 0ULL;
                } else {
                    if (flock(out_fd, LOCK_EX | LOCK_NB) != 0) {
                        close(out_fd);
                        out_fd = -1;
                        if (base_fd >= 0) close(base_fd);
                        free(leaves);
                        set_err(err_buf, err_cap, "BLOCKED: OTA target busy (flock denied)");
                        return -2;
                    }
                    cap_bytes = (fst.st_size > 0) ? (uint64_t)fst.st_size : 0ULL;
                }
                if (pt->info.target_base_offset > UINT64_MAX - pt->info.raw_size ||
                    cap_bytes < pt->info.target_base_offset + pt->info.raw_size) {
                    close(out_fd);
                    out_fd = -1;
                    if (base_fd >= 0) close(base_fd);
                    free(leaves);
                    set_err(err_buf, err_cap, "BLOCKED: OTA target capacity smaller than image");
                    return -2;
                }
            }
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
    uint64_t total_comp = 0ULL;
    uint64_t file_off = 0ULL;
    int rc = 0;

    uint8_t *rbuf = NULL;
    size_t rbuf_cap = 0U;
    uint8_t *cbuf = NULL;
    size_t cbuf_cap = 0U;
    uint64_t last_cb_ms = 0ULL;
    uint32_t last_cb_pct = 0xFFFFFFFFU;

    for (uint32_t c = 0U; c < nchunks; ++c) {
        const sota_chunk_desc_t *ch = &pt->chunks[c];
        total_comp += (uint64_t)ch->comp_size;

        if (ch->compression == DSOT_COMP_COPY_BASE && base_fd < 0) {
            if (do_write || require_base) {
                set_err(err_buf, err_cap, "BLOCKED: base_fd missing for mandatory COPY_BASE preflight");
                rc = -2;
                break;
            }
            memcpy(leaves + (size_t)c * 32U, ch->raw_sha256, 32U);
            full_hash_valid = 0;
            file_off += (uint64_t)ch->raw_size;
            continue;
        }

        if (ch->raw_size > rbuf_cap) {
            uint8_t *nb = (uint8_t *)realloc(rbuf, ch->raw_size);
            if (!nb) {
                set_err(err_buf, err_cap, "oom allocating raw chunk buffer");
                rc = -3;
                break;
            }
            rbuf = nb;
            rbuf_cap = ch->raw_size;
        }

        uint64_t dst_off = pt->info.target_base_offset + file_off;
        uint64_t src_off = dst_off;

        if (ch->compression == DSOT_COMP_ZERO) {
            if (ch->raw_size > 0U && rbuf) memset(rbuf, 0, ch->raw_size);
        } else if (ch->compression == DSOT_COMP_COPY_BASE) {
            src_off = ((ch->chunk_flags & DSOT_CHUNK_FLAG_SRC_OFF_EXPLICIT) != 0U)
                          ? ch->data_offset
                          : (ch->data_offset ? ch->data_offset : dst_off);
            if (lseek(base_fd, (off_t)src_off, SEEK_SET) < 0 ||
                read_exact(base_fd, rbuf, ch->raw_size) != 0) {
                ota_audit_log(audit_log_path, "OTA_SECURITY_ALERT", "INCREMENTAL_BASE_READ_FAIL");
                set_err(err_buf, err_cap, "BLOCKED: failed reading incremental base chunk");
                rc = -4;
                break;
            }
        } else {
            if (ch->comp_size > cbuf_cap) {
                uint8_t *nc = (uint8_t *)realloc(cbuf, ch->comp_size);
                if (!nc) {
                    set_err(err_buf, err_cap, "oom allocating compressed chunk buffer");
                    rc = -3;
                    break;
                }
                cbuf = nc;
                cbuf_cap = ch->comp_size;
            }
            if (lseek(pkg_fd, (off_t)(data_base + ch->data_offset), SEEK_SET) < 0 ||
                read_exact(pkg_fd, cbuf, ch->comp_size) != 0) {
                set_err(err_buf, err_cap, "failed reading compressed chunk");
                rc = -4;
                break;
            }
            if (ch->compression == DSOT_COMP_RAW) {
                if (ch->comp_size != ch->raw_size) {
                    set_err(err_buf, err_cap, "raw chunk size mismatch");
                    rc = -5;
                    break;
                }
                memcpy(rbuf, cbuf, ch->raw_size);
            } else if (ch->compression == DSOT_COMP_LZ4_RAW) {
                int dec = rec_lz4_decompress_block(cbuf, ch->comp_size, rbuf, ch->raw_size);
                if (dec < 0 || (uint32_t)dec != ch->raw_size) {
                    ota_audit_log(audit_log_path, "OTA_SECURITY_ALERT", "LZ4_CORRUPT_CHUNK");
                    set_err(err_buf, err_cap, "BLOCKED: LZ4 chunk decompression failed");
                    rc = -6;
                    break;
                }
            } else { /* DSOT_COMP_ZSTD */
                sota_zstd_decompress_cb_t zcb = __atomic_load_n(&g_zstd_cb, __ATOMIC_ACQUIRE);
                int zrc = (zcb != NULL)
                              ? zcb(cbuf, ch->comp_size, rbuf, ch->raw_size)
                              : rec_zstd_decompress_frame(cbuf, ch->comp_size, rbuf, ch->raw_size);
                if (zrc != 0) {
                    ota_audit_log(audit_log_path, "OTA_SECURITY_ALERT", "ZSTD_CORRUPT_CHUNK");
                    set_err(err_buf, err_cap, "BLOCKED: zstd decompression failed");
                    rc = -7;
                    break;
                }
            }
        }

        uint8_t leaf_sha[32];
        rec_sha256_oneshot(rbuf, ch->raw_size, leaf_sha);
        if (!rec_ct_memeq(leaf_sha, ch->raw_sha256, 32U)) {
            ota_audit_log(audit_log_path, "OTA_SECURITY_ALERT", "CHUNK_SHA256_MISMATCH");
            set_err(err_buf, err_cap, "BLOCKED: chunk SHA-256 mismatch");
            rc = -8;
            break;
        }
        memcpy(leaves + (size_t)c * 32U, leaf_sha, 32U);
        rec_sha256_update(&full_raw_ctx, rbuf, ch->raw_size);

        if (do_write) {
            int skip_inplace_identity = 0;
            if (!atomic_rename && !cross_slot_base &&
                ch->compression == DSOT_COMP_COPY_BASE && src_off == dst_off) {
                skip_inplace_identity = 1;
            }
            if (!skip_inplace_identity) {
                if ((!atomic_rename || pt->info.target_base_offset > 0ULL) &&
                    lseek(out_fd, (off_t)dst_off, SEEK_SET) < 0) {
                    set_err(err_buf, err_cap, "failed seeking target 64-bit offset");
                    rc = -9;
                    break;
                }
                if (write_exact(out_fd, rbuf, ch->raw_size) != 0) {
                    set_err(err_buf, err_cap, "failed writing target chunk");
                    rc = -9;
                    break;
                }
            }
        }

        file_off += (uint64_t)ch->raw_size;

        if (progress_cb && num_tgts > 0U) {
            uint32_t base_pct = (tgt_idx * 90U) / num_tgts + 5U;
            uint32_t span_pct = 90U / num_tgts;
            uint32_t cur_pct = base_pct +
                               (uint32_t)(((uint64_t)(c + 1U) * (uint64_t)span_pct) /
                                          (uint64_t)nchunks);
            uint64_t now_ms = ota_monotonic_ms();
            if (c + 1U == nchunks || cur_pct != last_cb_pct || (now_ms - last_cb_ms >= 100ULL)) {
                progress_cb(cur_pct, pt->info.resolved_name, user_ctx);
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
            ota_audit_log(audit_log_path, "OTA_SECURITY_ALERT", "MERKLE_ROOT_MISMATCH");
            set_err(err_buf, err_cap, "BLOCKED: Merkle root mismatch");
            rc = -10;
        } else if (full_hash_valid && !rec_ct_memeq(calc_full, pt->info.raw_sha256, 32U)) {
            ota_audit_log(audit_log_path, "OTA_SECURITY_ALERT", "TARGET_RAW_SHA256_MISMATCH");
            set_err(err_buf, err_cap, "BLOCKED: target full SHA-256 mismatch");
            rc = -11;
        }
    }

    if (out_fd >= 0) {
        if (rc == 0 && fsync_fn(out_fd, io_ctx) != 0) {
            set_err(err_buf, err_cap, "fsync target failed");
            rc = -12;
        }
        if (rc == 0) {
            uint64_t rb_off = (atomic_rename && pt->info.target_base_offset == 0ULL)
                                  ? 0ULL
                                  : pt->info.target_base_offset;
            const size_t rb_cap = 65536U;
            uint8_t *rb_buf = (uint8_t *)malloc(rb_cap);
            if (!rb_buf) {
                set_err(err_buf, err_cap, "oom allocating readback verification buffer");
                rc = -16;
            } else if (lseek(out_fd, (off_t)rb_off, SEEK_SET) < 0) {
                free(rb_buf);
                set_err(err_buf, err_cap, "seek failed during target readback verification");
                rc = -16;
            } else {
                rec_sha256_ctx_t rb_ctx;
                rec_sha256_init(&rb_ctx);
                uint64_t rem = pt->info.raw_size;
                while (rem > 0ULL) {
                    size_t want = (rem > (uint64_t)rb_cap) ? rb_cap : (size_t)rem;
                    if (read_exact(out_fd, rb_buf, want) != 0) {
                        set_err(err_buf, err_cap, "read failed during target readback verification");
                        rc = -16;
                        break;
                    }
                    rec_sha256_update(&rb_ctx, rb_buf, want);
                    rem -= (uint64_t)want;
                }
                free(rb_buf);
                if (rc == 0) {
                    uint8_t rb_sha[32];
                    rec_sha256_final(&rb_ctx, rb_sha);
                    if (!rec_ct_memeq(rb_sha, pt->info.raw_sha256, 32U)) {
                        ota_audit_log(audit_log_path, "OTA_SECURITY_ALERT", "READBACK_SHA256_MISMATCH");
                        set_err(err_buf, err_cap, "BLOCKED: target readback SHA-256 mismatch");
                        rc = -16;
                    }
                }
            }
        }
        int close_rc = close_fn(out_fd, io_ctx);
        out_fd = -1;
        if (close_rc != 0 && rc == 0) {
            set_err(err_buf, err_cap, "close target failed (delayed write error)");
            rc = -15;
        }
        if (atomic_rename) {
            if (rc == 0) {
                if (rename(stage_path, final_path) != 0) {
                    (void)unlink(stage_path);
                    set_err(err_buf, err_cap, "atomic rename target failed");
                    rc = -13;
                } else if (fsync_parent_dir(final_path) != 0) {
                    set_err(err_buf, err_cap, "parent directory fsync failed");
                    rc = -14;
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
                             sota_apply_stage_t stage,
                             sota_verify_summary_t *out) {
    if (!out) return;
    memset(out, 0, sizeof(*out));
    out->version = pkg->version;
    out->sig_scheme = pkg->sig_scheme;
    out->flags = pkg->flags;
    out->anti_rollback_seq = pkg->anti_rollback_seq;
    memcpy(out->target_slot, pkg->target_slot, sizeof(out->target_slot));
    out->normalized_slot = pkg->normalized_slot;
    out->apply_stage = stage;
    out->num_targets = pkg->num_targets;
    out->total_comp_bytes = total_comp;
    out->signature_verified = 1;
    out->merkle_verified = 1;
    out->anti_rollback_verified = 1;
    out->version_code = pkg->version_code;
    out->version_tuple = pkg->version_tuple;
    out->min_version_code = pkg->min_version_code;
    out->min_version_tuple = pkg->min_version_tuple;
    out->default_chunk_size = pkg->default_chunk_size;
    out->pkg_mode = pkg->pkg_mode;
    memcpy(out->signing_key_fp, pkg->signing_key_fp, sizeof(out->signing_key_fp));
    memcpy(out->source_key_fp, pkg->source_key_fp, sizeof(out->source_key_fp));
    memcpy(out->pub_der_sha256, pkg->pub_der_sha256, sizeof(out->pub_der_sha256));
    out->is_cross_key = pkg->is_cross_key;
    out->target_role_mask = pkg->target_role_mask;
    for (uint32_t i = 0U; i < pkg->num_targets && i < DSOT_MAX_TARGETS; ++i) {
        out->targets[i] = pkg->targets[i].info;
        out->total_raw_bytes += pkg->targets[i].info.raw_size;
        out->total_zero_chunks += pkg->targets[i].info.zero_chunks;
        out->total_copy_base_chunks += pkg->targets[i].info.copy_base_chunks;
    }
}

int sota_verify_package_v22(const char *pkg_path, const char *pub_der_path,
                            const sota_policy_v22_t *policy,
                            const char *base_root, const char *audit_log_path,
                            sota_progress_cb_t progress_cb, void *user_ctx,
                            sota_verify_summary_t *out_summary,
                            char *err_buf, size_t err_cap) {
    if (out_summary) {
        memset(out_summary, 0, sizeof(*out_summary));
        out_summary->apply_stage = SOTA_STAGE_PREFLIGHT;
    }
    if (!pkg_path || !pub_der_path) {
        set_err(err_buf, err_cap, "null package or public key path");
        return -1;
    }
    rec_rsa4096_pub_t pub;
    uint8_t pub_sha[32];
    if (load_pub_der_file(pub_der_path, &pub, pub_sha, err_buf, err_cap) != 0) return -2;
    int fd = open(pkg_path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        set_err(err_buf, err_cap, "cannot open DSOT package");
        return -3;
    }
    struct stat st;
    if (fstat(fd, &st) != 0 || st.st_size <= 0) {
        close(fd);
        set_err(err_buf, err_cap, "fstat DSOT package failed");
        return -4;
    }

    if (progress_cb) {
        progress_cb(2U, rec_tr(rec_i18n_get_active_lang(), REC_STR_OTA_VERIFYING_SIG), user_ctx);
    }

    sota_parsed_pkg_t pkg;
    int prc = parse_and_verify_sota_core(fd, (uint64_t)st.st_size, &pub, pub_sha,
                                         policy, audit_log_path,
                                         &pkg, err_buf, err_cap);
    if (prc != 0) {
        close(fd);
        return prc;
    }

    int req_base = (base_root && base_root[0] != '\0') ? 1 : 0;
    uint64_t sum_comp = 0ULL;
    for (uint32_t t = 0U; t < pkg.num_targets; ++t) {
        uint64_t tc = 0ULL;
        int trc = stream_verify_and_write_target(
            fd, pkg.data_base_off, &pkg.targets[t],
            pkg.active_slot, pkg.normalized_slot,
            base_root, 0, req_base, NULL, audit_log_path,
            t, pkg.num_targets, progress_cb, user_ctx,
            &tc, err_buf, err_cap);
        if (trc != 0) {
            free_parsed_pkg(&pkg);
            close(fd);
            return trc;
        }
        sum_comp += tc;
    }

    populate_summary(&pkg, sum_comp, SOTA_STAGE_COMPLETED, out_summary);
    free_parsed_pkg(&pkg);
    close(fd);
    if (progress_cb) {
        progress_cb(100U, rec_tr(rec_i18n_get_active_lang(), REC_STR_OTA_VERIFY_OK), user_ctx);
    }
    ota_audit_log(audit_log_path, "OTA_VERIFY_PASS", pkg_path);
    set_err(err_buf, err_cap, "");
    return 0;
}

int sota_apply_package_v22(const char *pkg_path, const char *pub_der_path,
                           const sota_policy_v22_t *policy,
                           const char *arb_state_path,
                           const char *dest_root, const char *audit_log_path,
                           int dry_run,
                           const sota_target_io_ops_t *io_ops,
                           sota_progress_cb_t progress_cb, void *user_ctx,
                           sota_verify_summary_t *out_summary,
                           char *err_buf, size_t err_cap) {
    if (out_summary) {
        memset(out_summary, 0, sizeof(*out_summary));
        out_summary->apply_stage = SOTA_STAGE_PREFLIGHT;
    }
    if (!pkg_path || !pub_der_path) {
        set_err(err_buf, err_cap, "PREFLIGHT_FAIL: null package or public key path");
        return -1;
    }

    sota_policy_v22_t eff_policy;
    if (policy) {
        eff_policy = *policy;
    } else {
        memset(&eff_policy, 0, sizeof(eff_policy));
    }

    if (arb_state_path && arb_state_path[0] != '\0') {
        uint32_t disk_seq = 0U;
        sota_arb_state_t arb_st = SOTA_ARB_STATE_ERROR;
        int arc = sota_read_anti_rollback_seq_ex(arb_state_path, &disk_seq, &arb_st);
        if (arc < 0) {
            ota_audit_log(audit_log_path, "OTA_SECURITY_ALERT", "ARB_STATE_READ_ERROR");
            set_err(err_buf, err_cap, "PREFLIGHT_FAIL: anti-rollback state file unreadable or corrupt");
            return -27;
        }
        if (arb_st == SOTA_ARB_STATE_PRESENT && disk_seq > eff_policy.min_anti_rollback_seq) {
            eff_policy.min_anti_rollback_seq = disk_seq;
        }
    }

    rec_rsa4096_pub_t pub;
    uint8_t pub_sha[32];
    if (load_pub_der_file(pub_der_path, &pub, pub_sha, err_buf, err_cap) != 0) return -2;
    int fd = open(pkg_path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        set_err(err_buf, err_cap, "PREFLIGHT_FAIL: cannot open DSOT package");
        return -3;
    }
    struct stat st;
    if (fstat(fd, &st) != 0 || st.st_size <= 0) {
        close(fd);
        set_err(err_buf, err_cap, "PREFLIGHT_FAIL: fstat DSOT package failed");
        return -4;
    }

    /* Pass 1 (single-fd, zero TOCTOU): Full preflight verification before ANY write */
    sota_parsed_pkg_t pkg;
    int prc = parse_and_verify_sota_core(fd, (uint64_t)st.st_size, &pub, pub_sha,
                                         &eff_policy, audit_log_path,
                                         &pkg, err_buf, err_cap);
    if (prc != 0) {
        close(fd);
        return prc;
    }

    uint64_t pre_comp = 0ULL;
    for (uint32_t t = 0U; t < pkg.num_targets; ++t) {
        uint64_t tc = 0ULL;
        int trc = stream_verify_and_write_target(
            fd, pkg.data_base_off, &pkg.targets[t],
            pkg.active_slot, pkg.normalized_slot,
            dest_root, 0, 1, io_ops, audit_log_path,
            t, pkg.num_targets, NULL, NULL,
            &tc, err_buf, err_cap);
        if (trc != 0) {
            ota_audit_log(audit_log_path, "OTA_PREFLIGHT_FAIL", pkg.targets[t].info.resolved_name);
            free_parsed_pkg(&pkg);
            close(fd);
            return trc;
        }
        pre_comp += tc;
    }

    if (dry_run) {
        populate_summary(&pkg, pre_comp, SOTA_STAGE_COMPLETED, out_summary);
        free_parsed_pkg(&pkg);
        close(fd);
        if (progress_cb) {
            progress_cb(100U, rec_tr(rec_i18n_get_active_lang(), REC_STR_OTA_DRY_RUN_OK), user_ctx);
        }
        set_err(err_buf, err_cap, "");
        return 0;
    }

    /* Pass 2: All targets passed preflight -> execute target writes */
    uint64_t sum_comp = 0ULL;
    for (uint32_t t = 0U; t < pkg.num_targets; ++t) {
        uint64_t tc = 0ULL;
        char werr[256] = "";
        int trc = stream_verify_and_write_target(
            fd, pkg.data_base_off, &pkg.targets[t],
            pkg.active_slot, pkg.normalized_slot,
            dest_root, 1, 1, io_ops, audit_log_path,
            t, pkg.num_targets, progress_cb, user_ctx,
            &tc, werr, sizeof(werr));
        if (trc != 0) {
            populate_summary(&pkg, sum_comp, SOTA_STAGE_WRITE_PARTIAL, out_summary);
            char msg[320];
            snprintf(msg, sizeof(msg), "WRITE_MIDWAY_FAIL(%s): %s",
                     pkg.targets[t].info.resolved_name,
                     werr[0] ? werr : "target write error");
            set_err(err_buf, err_cap, msg);
            ota_audit_log(audit_log_path, "OTA_WRITE_MIDWAY_FAIL", pkg.targets[t].info.resolved_name);
            free_parsed_pkg(&pkg);
            close(fd);
            return SOTA_ERR_WRITE_PARTIAL_BASE + trc;
        }
        sum_comp += tc;
    }

    if (arb_state_path && arb_state_path[0] != '\0') {
        int crc = sota_commit_anti_rollback_seq(arb_state_path, pkg.anti_rollback_seq);
        if (crc != 0) {
            populate_summary(&pkg, sum_comp, SOTA_STAGE_ARB_COMMIT, out_summary);
            set_err(err_buf, err_cap,
                    "ARB_COMMIT_FAIL: targets written but anti-rollback state commit failed");
            ota_audit_log(audit_log_path, "OTA_ARB_COMMIT_FAIL", arb_state_path);
            free_parsed_pkg(&pkg);
            close(fd);
            return SOTA_ERR_ARB_COMMIT;
        }
    }

    populate_summary(&pkg, sum_comp, SOTA_STAGE_COMPLETED, out_summary);
    free_parsed_pkg(&pkg);
    close(fd);
    if (progress_cb) {
        progress_cb(100U, rec_tr(rec_i18n_get_active_lang(), REC_STR_OTA_APPLY_DONE), user_ctx);
    }
    ota_audit_log(audit_log_path, "OTA_APPLY_PASS", pkg_path);
    set_err(err_buf, err_cap, "");
    return 0;
}

int sota_verify_package_v21(const char *pkg_path, const char *pub_der_path,
                            uint32_t min_anti_rollback_seq,
                            const char *base_root, const char *audit_log_path,
                            sota_progress_cb_t progress_cb, void *user_ctx,
                            sota_verify_summary_t *out_summary,
                            char *err_buf, size_t err_cap) {
    sota_policy_v22_t pol;
    memset(&pol, 0, sizeof(pol));
    pol.min_anti_rollback_seq = min_anti_rollback_seq;
    return sota_verify_package_v22(pkg_path, pub_der_path, &pol,
                                   base_root, audit_log_path,
                                   progress_cb, user_ctx, out_summary,
                                   err_buf, err_cap);
}

int sota_apply_package_v21_ex(const char *pkg_path, const char *pub_der_path,
                              uint32_t min_anti_rollback_seq,
                              const char *arb_state_path,
                              const char *dest_root, const char *audit_log_path,
                              int dry_run,
                              const sota_target_io_ops_t *io_ops,
                              sota_progress_cb_t progress_cb, void *user_ctx,
                              sota_verify_summary_t *out_summary,
                              char *err_buf, size_t err_cap) {
    sota_policy_v22_t pol;
    memset(&pol, 0, sizeof(pol));
    pol.min_anti_rollback_seq = min_anti_rollback_seq;
    return sota_apply_package_v22(pkg_path, pub_der_path, &pol,
                                  arb_state_path, dest_root, audit_log_path,
                                  dry_run, io_ops, progress_cb, user_ctx,
                                  out_summary, err_buf, err_cap);
}

int sota_apply_package_v21(const char *pkg_path, const char *pub_der_path,
                           uint32_t min_anti_rollback_seq,
                           const char *arb_state_path,
                           const char *dest_root, const char *audit_log_path,
                           int dry_run,
                           sota_progress_cb_t progress_cb, void *user_ctx,
                           sota_verify_summary_t *out_summary,
                           char *err_buf, size_t err_cap) {
    return sota_apply_package_v21_ex(pkg_path, pub_der_path, min_anti_rollback_seq,
                                     arb_state_path, dest_root, audit_log_path,
                                     dry_run, NULL, progress_cb, user_ctx,
                                     out_summary, err_buf, err_cap);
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

static int auto_ota_path_safe(const char *pkg_path) {
    if (!pkg_path || pkg_path[0] != '/') return 0;
    size_t len = strnlen(pkg_path, REC_AUTO_OTA_MAX_PKG_PATH);
    if (len == 0U || len >= REC_AUTO_OTA_MAX_PKG_PATH) return 0;
    if (strstr(pkg_path, "..") != NULL) return 0;
    for (size_t i = 0U; i < len; ++i) {
        unsigned char c = (unsigned char)pkg_path[i];
        if (c < 0x20U || c == 0x7FU || c == '\\') return 0;
    }
    return 1;
}

static void auto_ota_write_result_file(const char *result_path,
                                       const rec_auto_ota_result_t *res) {
    if (!result_path || !result_path[0] || !res) return;
    if (strstr(result_path, "..") != NULL) return;
    char tmp_path[512];
    int tn = snprintf(tmp_path, sizeof(tmp_path), "%s.tmp.%lu",
                      result_path, (unsigned long)getpid());
    if (tn <= 0 || (size_t)tn >= sizeof(tmp_path)) return;
    (void)unlink(tmp_path);
    int fd = open(tmp_path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (fd < 0) return;

    char clean_diag[320];
    size_t di = 0U;
    for (size_t i = 0U; res->diagnostic[i] != '\0' && di + 1U < sizeof(clean_diag); ++i) {
        unsigned char c = (unsigned char)res->diagnostic[i];
        clean_diag[di++] = (c == '\r' || c == '\n' || c < 0x20U || c == 0x7FU) ? ' ' : (char)c;
    }
    clean_diag[di] = '\0';

    char body[768];
    int bn = snprintf(body, sizeof(body),
                      "status=%s\n"
                      "djbc_detected=%d\n"
                      "djbc_consumed=%d\n"
                      "old_active_slot=%s\n"
                      "target_slot=%s\n"
                      "pkg_path=%s\n"
                      "verified=%d\n"
                      "applied=%d\n"
                      "readback_verified=%d\n"
                      "slot_switched=%d\n"
                      "should_reboot=%d\n"
                      "retry_count=%u\n"
                      "successful_boot=0\n"
                      "error_code=%d\n"
                      "reason=%s\n",
                      (res->error_code == 0) ? "OK" : "FAIL",
                      res->djbc_detected,
                      res->djbc_consumed,
                      res->old_active_slot[0] ? res->old_active_slot : "unknown",
                      res->target_slot[0] ? res->target_slot : "unknown",
                      res->pkg_path,
                      res->verified,
                      res->applied,
                      res->readback_verified,
                      res->slot_switched,
                      res->should_reboot,
                      (unsigned)res->retry_count,
                      res->error_code,
                      clean_diag);
    if (bn > 0 && (size_t)bn < sizeof(body) &&
        write_exact(fd, (const uint8_t *)body, (size_t)bn) == 0 &&
        fsync(fd) == 0) {
        if (close(fd) == 0) {
            if (rename(tmp_path, result_path) == 0) {
                (void)fsync_parent_dir(result_path);
            } else {
                (void)unlink(tmp_path);
            }
            return;
        }
    } else {
        (void)close(fd);
    }
    (void)unlink(tmp_path);
}

static int auto_ota_fail(const rec_auto_ota_cfg_t *cfg,
                         rec_auto_ota_result_t *res,
                         int code, const char *msg) {
    res->error_code = code;
    res->should_reboot = 0;
    set_err(res->diagnostic, sizeof(res->diagnostic), msg);
    ota_audit_log(cfg ? cfg->audit_log_path : NULL, "AUTO_OTA_FAIL", msg);
    if (cfg && cfg->result_log_path) {
        auto_ota_write_result_file(cfg->result_log_path, res);
    }
    return code;
}

int rec_auto_ota_execute_pkg(const char *pkg_path,
                             int djbc_consumed,
                             const rec_auto_ota_cfg_t *cfg,
                             rec_auto_ota_result_t *out_res) {
    rec_auto_ota_result_t local_res;
    rec_auto_ota_result_t *res = out_res ? out_res : &local_res;
    memset(res, 0, sizeof(*res));

    if (!pkg_path || !cfg) {
        return auto_ota_fail(cfg, res, -1, "AUTO_OTA: null package path or config");
    }
    res->djbc_detected = 1;
    res->djbc_consumed = djbc_consumed ? 1 : 0;
    snprintf(res->pkg_path, sizeof(res->pkg_path), "%s", pkg_path);

    if (!auto_ota_path_safe(res->pkg_path)) {
        return auto_ota_fail(cfg, res, -2, "AUTO_OTA: unsafe or invalid package path");
    }
    if (!cfg->pub_der_path || !cfg->pub_der_path[0]) {
        return auto_ota_fail(cfg, res, -2, "AUTO_OTA: missing public key DER path");
    }
    const char *eff_dest_root = (cfg->dest_root && cfg->dest_root[0]) ? cfg->dest_root : "/";

    const char *misc_p = (cfg->misc_path && cfg->misc_path[0])
                             ? cfg->misc_path
                             : REC_MISC_DEFAULT_PATH;

    /* Fail-closed active slot resolution (never default to _b) */
    char active_buf[4] = {0};
    int ssrc = rec_boot_ctrl_resolve_slot_sources(misc_p,
                                                  cfg->active_slot_override,
                                                  cfg->cmdline_text,
                                                  cfg->bootconfig_text,
                                                  active_buf);
    if (ssrc != REC_SLOT_RESOLVE_OK) {
        return auto_ota_fail(cfg, res, -3, "AUTO_OTA: active slot unknown or conflicting");
    }
    memcpy(res->old_active_slot, active_buf, 4U);
    ota_slot_t active_slot = (active_buf[1] == 'a') ? OTA_SLOT_A : OTA_SLOT_B;
    ota_slot_t expected_target = ota_opposite_slot(active_slot);
    snprintf(res->target_slot, sizeof(res->target_slot), "%s", ota_slot_to_suffix(expected_target));

    sota_policy_v22_t pol;
    memset(&pol, 0, sizeof(pol));
    pol.active_slot = active_slot;
    pol.enforce_inactive_slot = 1;
    pol.min_anti_rollback_seq = cfg->min_anti_rollback_seq;
    pol.current_version_code = cfg->current_version_code;
    pol.current_version = cfg->current_version;
    pol.allow_same_version = cfg->allow_same_version;
    pol.current_key_fp = cfg->current_key_fp;
    pol.expected_signing_key_fp = cfg->expected_signing_key_fp;
    pol.require_v22 = cfg->allow_legacy_v21 ? 0 : 1;

    sota_target_io_ops_t io_ops;
    memset(&io_ops, 0, sizeof(io_ops));
    io_ops.force_inplace_block_mode = cfg->force_inplace_block_mode;

    char err[256] = {0};
    int arc = sota_apply_package_v22(res->pkg_path,
                                     cfg->pub_der_path,
                                     &pol,
                                     cfg->arb_state_path,
                                     eff_dest_root,
                                     cfg->audit_log_path,
                                     cfg->dry_run,
                                     &io_ops,
                                     cfg->progress_cb,
                                     cfg->user_ctx,
                                     &res->summary,
                                     err, sizeof(err));
    if (arc != 0) {
        char msg[320];
        snprintf(msg, sizeof(msg), "AUTO_OTA verify/apply failed (rc=%d): %s",
                 arc, err[0] ? err : "rejected");
        return auto_ota_fail(cfg, res, arc, msg);
    }

    res->verified = (res->summary.signature_verified &&
                     res->summary.merkle_verified &&
                     res->summary.anti_rollback_verified) ? 1 : 0;
    if (res->summary.normalized_slot != expected_target) {
        return auto_ota_fail(cfg, res, -7,
                             "AUTO_OTA: resolved target slot does not match inactive peer slot");
    }

    if (cfg->dry_run) {
        res->error_code = 0;
        snprintf(res->diagnostic, sizeof(res->diagnostic),
                 "AUTO_OTA dry-run verified target=%s targets=%u",
                 res->target_slot, res->summary.num_targets);
        if (cfg->result_log_path) {
            auto_ota_write_result_file(cfg->result_log_path, res);
        }
        return 0;
    }

    res->applied = 1;
    res->readback_verified = 1;

    /* Atomically commit BCAB slot switch with retry_count=3, successful_boot=0 */
    char sw_err[192] = {0};
    int swrc = 0;
    if (cfg->slot_bootable_dev && cfg->slot_bootable_dev[0] &&
        cfg->sys_root && cfg->sys_root[0]) {
        swrc = rec_boot_ctrl_switch_slot_hw_tries(misc_p,
                                                  cfg->slot_bootable_dev,
                                                  cfg->sys_root,
                                                  res->target_slot,
                                                  (uint8_t)REC_BCAB_AUTO_OTA_TRIES,
                                                  cfg->nonce,
                                                  sw_err, sizeof(sw_err));
    } else {
        swrc = rec_boot_ctrl_switch_slot_tries(misc_p,
                                               res->target_slot,
                                               (uint8_t)REC_BCAB_AUTO_OTA_TRIES,
                                               cfg->nonce,
                                               sw_err, sizeof(sw_err));
    }
    if (swrc != 0) {
        char msg[320];
        snprintf(msg, sizeof(msg),
                 "AUTO_OTA slot switch failed (old active %s kept): %s",
                 res->old_active_slot, sw_err[0] ? sw_err : "BCAB write error");
        return auto_ota_fail(cfg, res, swrc, msg);
    }

    res->slot_switched = 1;
    res->retry_count = (uint8_t)REC_BCAB_AUTO_OTA_TRIES;
    res->should_reboot = 1;
    res->error_code = 0;
    snprintf(res->diagnostic, sizeof(res->diagnostic),
             "AUTO_OTA OK old=%s target=%s retry_count=3 successful_boot=0 targets=%u",
             res->old_active_slot, res->target_slot, res->summary.num_targets);
    ota_audit_log(cfg->audit_log_path, "AUTO_OTA_PASS", res->target_slot);
    if (cfg->result_log_path) {
        auto_ota_write_result_file(cfg->result_log_path, res);
    }
    return 0;
}

int rec_auto_ota_execute_consumed(const djbc_block_t *consumed_cmd,
                                  const rec_auto_ota_cfg_t *cfg,
                                  rec_auto_ota_result_t *out_res) {
    rec_auto_ota_result_t local_res;
    rec_auto_ota_result_t *res = out_res ? out_res : &local_res;
    if (!consumed_cmd || !cfg) {
        memset(res, 0, sizeof(*res));
        return auto_ota_fail(cfg, res, -1, "AUTO_OTA: null command or config");
    }
    if (consumed_cmd->target_mode != DJBC_MODE_AUTO_OTA) {
        memset(res, 0, sizeof(*res));
        return auto_ota_fail(cfg, res, -1, "AUTO_OTA: DJBC target_mode mismatch");
    }
    char safe_pkg[sizeof(consumed_cmd->ota_pkg_path) + 1U];
    memcpy(safe_pkg, consumed_cmd->ota_pkg_path, sizeof(consumed_cmd->ota_pkg_path));
    safe_pkg[sizeof(safe_pkg) - 1U] = '\0';
    return rec_auto_ota_execute_pkg(safe_pkg, 1, cfg, out_res);
}

int rec_auto_ota_run(const rec_auto_ota_cfg_t *cfg,
                     rec_auto_ota_result_t *out_res) {
    rec_auto_ota_result_t local_res;
    rec_auto_ota_result_t *res = out_res ? out_res : &local_res;
    memset(res, 0, sizeof(*res));
    if (!cfg) {
        return auto_ota_fail(cfg, res, -1, "AUTO_OTA: null config");
    }
    const char *misc_p = (cfg->misc_path && cfg->misc_path[0])
                             ? cfg->misc_path
                             : REC_MISC_DEFAULT_PATH;

    djbc_block_t peek_cmd;
    memset(&peek_cmd, 0, sizeof(peek_cmd));
    int prc = djbc_peek_oneshot(misc_p, &peek_cmd);
    if (prc <= 0 || peek_cmd.target_mode != DJBC_MODE_AUTO_OTA) {
        return 0; /* No AUTO_OTA command pending */
    }
    res->djbc_detected = 1;
    peek_cmd.ota_pkg_path[sizeof(peek_cmd.ota_pkg_path) - 1U] = '\0';
    snprintf(res->pkg_path, sizeof(res->pkg_path), "%s", peek_cmd.ota_pkg_path);

    /* Atomically consume DJBC one-shot flag FIRST to prevent infinite recovery boot loops */
    djbc_block_t consumed_cmd;
    memset(&consumed_cmd, 0, sizeof(consumed_cmd));
    int crc = djbc_consume_oneshot(misc_p, &consumed_cmd);
    if (crc != 1 || consumed_cmd.target_mode != DJBC_MODE_AUTO_OTA) {
        return auto_ota_fail(cfg, res, -8,
                             "AUTO_OTA: failed atomic consumption of DJBC one-shot flag");
    }
    return rec_auto_ota_execute_consumed(&consumed_cmd, cfg, out_res);
}

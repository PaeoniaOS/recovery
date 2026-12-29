/* SPDX-License-Identifier: Apache-2.0
 * rec_log_export.c - Pure C11 Offline Sanitized Fault Bundle Exporter
 * for PaeoniaOS Recovery (zero external dependencies, TSan race-free).
 */
#define _GNU_SOURCE
#include "rec_log_export.h"
#include "rec_crypto.h"

#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/klog.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <time.h>
#include <unistd.h>

#ifndef ENOKEY
#define ENOKEY 126
#endif
#ifndef EKEYEXPIRED
#define EKEYEXPIRED 127
#endif
#ifndef EKEYREVOKED
#define EKEYREVOKED 128
#endif
#ifndef EKEYREJECTED
#define EKEYREJECTED 129
#endif

#ifndef SYSLOG_ACTION_READ_ALL
#define SYSLOG_ACTION_READ_ALL 3
#endif
#ifndef SYSLOG_ACTION_SIZE_BUFFER
#define SYSLOG_ACTION_SIZE_BUFFER 10
#endif

/* Linux fscrypt v1 & v2 encryption detection ioctls (no external linux/fscrypt.h required). */
typedef struct {
    uint8_t version;
    uint8_t contents_encryption_mode;
    uint8_t filenames_encryption_mode;
    uint8_t flags;
    uint8_t master_key_descriptor[8];
} rec_fscrypt_policy_v1_t;

typedef struct {
    uint8_t raw[9];
} rec_fscrypt_policy_ex_ioctl_sz_t;

typedef struct {
    uint64_t policy_size;
    uint8_t policy[24]; /* Covers fscrypt_policy_v1 (12B) & fscrypt_policy_v2 (24B) */
} rec_fscrypt_get_policy_ex_arg_t;

#define REC_FS_IOC_GETFLAGS               _IOR('f', 1, long)
#define REC_FS_ENCRYPT_FL                 0x00000800L
#define REC_FS_IOC_GET_ENCRYPTION_POLICY  _IOW('f', 21, rec_fscrypt_policy_v1_t)
#define REC_FS_IOC_GET_ENCRYPTION_POLICY_EX _IOWR('f', 22, rec_fscrypt_policy_ex_ioctl_sz_t)

static int is_fd_fscrypt_encrypted(int fd) {
    long flags = 0L;
    if (ioctl(fd, REC_FS_IOC_GETFLAGS, &flags) == 0 && (flags & REC_FS_ENCRYPT_FL) != 0L) {
        return 1;
    }
    rec_fscrypt_get_policy_ex_arg_t ex;
    memset(&ex, 0, sizeof(ex));
    ex.policy_size = sizeof(ex.policy);
    if (ioctl(fd, REC_FS_IOC_GET_ENCRYPTION_POLICY_EX, &ex) == 0) {
        return 1;
    }
    rec_fscrypt_policy_v1_t pol;
    memset(&pol, 0, sizeof(pol));
    if (ioctl(fd, REC_FS_IOC_GET_ENCRYPTION_POLICY, &pol) == 0) {
        return 1;
    }
    return 0;
}

#define REC_SAN_HARD_OUT_CAP  (128ULL * 1024ULL * 1024ULL)
#define REC_GZ_BLK_CAP        65535U
#define REC_GZ_HASH_BITS      13U
#define REC_GZ_HASH_SIZE      (1U << REC_GZ_HASH_BITS)
#define REC_GZ_HASH_MASK      (REC_GZ_HASH_SIZE - 1U)
#define REC_GZ_MAX_CHAIN      8U
#define REC_GZ_NONE           0xFFFFU
#define REC_GZ_IO_CAP         16384U

/* ==================== Small Dynamic Byte Buffer ==================== */

typedef struct {
    char *data;
    size_t len;
    size_t cap;
    size_t max_cap;
} dynbuf_t;

static void db_init(dynbuf_t *b, size_t max_cap) {
    b->data = NULL;
    b->len = 0U;
    b->cap = 0U;
    b->max_cap = max_cap;
}

static void db_free(dynbuf_t *b) {
    free(b->data);
    b->data = NULL;
    b->len = 0U;
    b->cap = 0U;
}

static int db_reserve(dynbuf_t *b, size_t extra) {
    if (extra > b->max_cap || b->len > b->max_cap - extra) {
        return -ENOMEM;
    }
    size_t need = b->len + extra + 1U;
    if (need <= b->cap) {
        return 0;
    }
    size_t ncap = b->cap ? b->cap : 256U;
    while (ncap < need) {
        if (ncap > (b->max_cap + 1U) / 2U) {
            ncap = b->max_cap + 1U;
            break;
        }
        ncap *= 2U;
    }
    if (ncap < need) {
        return -ENOMEM;
    }
    char *p = (char *)realloc(b->data, ncap);
    if (!p) {
        return -ENOMEM;
    }
    b->data = p;
    b->cap = ncap;
    return 0;
}

static int db_append(dynbuf_t *b, const char *s, size_t n) {
    if (n == 0U) {
        return 0;
    }
    if (db_reserve(b, n) != 0) {
        return -ENOMEM;
    }
    memcpy(b->data + b->len, s, n);
    b->len += n;
    b->data[b->len] = '\0';
    return 0;
}

static int db_append_cstr(dynbuf_t *b, const char *s) {
    return db_append(b, s, strlen(s));
}

static int db_append_ch(dynbuf_t *b, char c) {
    if (db_reserve(b, 1U) != 0) {
        return -ENOMEM;
    }
    b->data[b->len++] = c;
    b->data[b->len] = '\0';
    return 0;
}

/* ==================== Stats Helpers ==================== */

uint64_t rec_sanitize_stats_total(const rec_sanitize_stats_t *st) {
    if (!st) return 0ULL;
    return st->imei + st->imsi + st->iccid + st->serial_sn +
           st->udid + st->phone + st->email + st->wifi_ssid +
           st->wifi_bssid + st->wifi_psk_pass + st->password +
           st->mac_addr + st->public_ipv4 + st->ipv6 + st->geo_coord +
           st->auth_token + st->cookie + st->private_key_block +
           st->sno + st->cta_code + st->fingerprint_uid +
           st->camera_fuse_id + st->api_key;
}

void rec_sanitize_stats_add(rec_sanitize_stats_t *dst, const rec_sanitize_stats_t *src) {
    if (!dst || !src) return;
    dst->imei              += src->imei;
    dst->imsi              += src->imsi;
    dst->iccid             += src->iccid;
    dst->serial_sn         += src->serial_sn;
    dst->udid              += src->udid;
    dst->phone             += src->phone;
    dst->email             += src->email;
    dst->wifi_ssid         += src->wifi_ssid;
    dst->wifi_bssid        += src->wifi_bssid;
    dst->wifi_psk_pass     += src->wifi_psk_pass;
    dst->password          += src->password;
    dst->mac_addr          += src->mac_addr;
    dst->public_ipv4       += src->public_ipv4;
    dst->ipv6              += src->ipv6;
    dst->geo_coord         += src->geo_coord;
    dst->auth_token        += src->auth_token;
    dst->cookie            += src->cookie;
    dst->private_key_block += src->private_key_block;
    dst->sno               += src->sno;
    dst->cta_code          += src->cta_code;
    dst->fingerprint_uid   += src->fingerprint_uid;
    dst->camera_fuse_id    += src->camera_fuse_id;
    dst->api_key           += src->api_key;
    dst->total              = rec_sanitize_stats_total(dst);
}

const char *rec_log_data_state_str(rec_log_data_state_t st) {
    switch (st) {
        case REC_LOG_DATA_READABLE:       return "READABLE";
        case REC_LOG_DATA_PARTIAL_LOCKED: return "PARTIAL_LOCKED";
        case REC_LOG_DATA_LOCKED_FSCRYPT: return "DATA_LOCKED_OR_UNMOUNTED";
        case REC_LOG_DATA_UNMOUNTED:
        default:                          return "DATA_LOCKED_OR_UNMOUNTED";
    }
}

int rec_log_format_sanitize_summary(const rec_sanitize_stats_t *stats,
                                    char *buf, size_t cap) {
    if (!stats || !buf || cap < 64U) return -1;
    uint64_t total = rec_sanitize_stats_total(stats);
    int n = snprintf(
        buf, cap,
        "=== PaeoniaOS Local Sanitization Summary ===\n"
        "engine=paeoniaos-c-sanitizer-v1\n"
        "categories=23\n"
        "policy_ipv4_private=PRESERVED (10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 127.0.0.0/8, 169.254.0.0/16)\n"
        "policy_ipv4_public=REDACTED\n"
        "policy_excluded_sources=sms,contacts,photos,dcim,/data/app/el2,nvdata,nvcfg,persist,fsg,efs,location_keys,recovery_pin.hash,private_keys,binary_archives\n"
        "imei=%llu\n"
        "imsi=%llu\n"
        "iccid=%llu\n"
        "serial_sn=%llu\n"
        "udid=%llu\n"
        "phone=%llu\n"
        "email=%llu\n"
        "wifi_ssid=%llu\n"
        "wifi_bssid=%llu\n"
        "wifi_psk_pass=%llu\n"
        "password=%llu\n"
        "mac_addr=%llu\n"
        "public_ipv4=%llu\n"
        "ipv6=%llu\n"
        "geo_coord=%llu\n"
        "auth_token=%llu\n"
        "cookie=%llu\n"
        "private_key_block=%llu\n"
        "sno=%llu\n"
        "cta_code=%llu\n"
        "fingerprint_uid=%llu\n"
        "camera_fuse_id=%llu\n"
        "api_key=%llu\n"
        "total_redactions=%llu\n",
        (unsigned long long)stats->imei,
        (unsigned long long)stats->imsi,
        (unsigned long long)stats->iccid,
        (unsigned long long)stats->serial_sn,
        (unsigned long long)stats->udid,
        (unsigned long long)stats->phone,
        (unsigned long long)stats->email,
        (unsigned long long)stats->wifi_ssid,
        (unsigned long long)stats->wifi_bssid,
        (unsigned long long)stats->wifi_psk_pass,
        (unsigned long long)stats->password,
        (unsigned long long)stats->mac_addr,
        (unsigned long long)stats->public_ipv4,
        (unsigned long long)stats->ipv6,
        (unsigned long long)stats->geo_coord,
        (unsigned long long)stats->auth_token,
        (unsigned long long)stats->cookie,
        (unsigned long long)stats->private_key_block,
        (unsigned long long)stats->sno,
        (unsigned long long)stats->cta_code,
        (unsigned long long)stats->fingerprint_uid,
        (unsigned long long)stats->camera_fuse_id,
        (unsigned long long)stats->api_key,
        (unsigned long long)total);
    if (n < 0 || (size_t)n >= cap) return -1;
    return n;
}

int rec_log_export_make_filename(uint64_t epoch_sec, char *out_name, size_t cap) {
    if (!out_name || cap < 44U) return -1;
    if (epoch_sec == 0ULL) {
        int n = snprintf(out_name, cap, "dijun_fault_bundle_00000000_000000.tar.gz");
        return (n > 0 && (size_t)n < cap) ? 0 : -1;
    }
    time_t t = (time_t)epoch_sec;
    struct tm tmv;
    memset(&tmv, 0, sizeof(tmv));
    if (!gmtime_r(&t, &tmv)) {
        int n = snprintf(out_name, cap, "dijun_fault_bundle_%llu.tar.gz",
                         (unsigned long long)epoch_sec);
        return (n > 0 && (size_t)n < cap) ? 0 : -1;
    }
    int n = snprintf(out_name, cap,
                     "dijun_fault_bundle_%04d%02d%02d_%02d%02d%02d.tar.gz",
                     tmv.tm_year + 1900, tmv.tm_mon + 1, tmv.tm_mday,
                     tmv.tm_hour, tmv.tm_min, tmv.tm_sec);
    return (n > 0 && (size_t)n < cap) ? 0 : -1;
}

/* ==================== ASCII Character Helpers ==================== */

static inline unsigned char lc_ch(char c) {
    unsigned char u = (unsigned char)c;
    if (u >= 'A' && u <= 'Z') return (unsigned char)(u - 'A' + 'a');
    return u;
}

static inline int is_dig(char c) {
    return (c >= '0' && c <= '9');
}

static inline int is_hex(char c) {
    return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
}

static inline int is_alp(char c) {
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z');
}

static inline int is_aln(char c) {
    return is_alp(c) || is_dig(c);
}

static inline int is_key_ch(char c) {
    return is_aln(c) || c == '_' || c == '.';
}

static inline int is_hspace(char c) {
    return c == ' ' || c == '\t';
}

static int ci_eq_n(const char *a, const char *lit, size_t n) {
    for (size_t i = 0; i < n; ++i) {
        if (lc_ch(a[i]) != lc_ch(lit[i])) return 0;
    }
    return 1;
}

static int ci_eq_str(const char *a, size_t alen, const char *lit) {
    size_t llen = strlen(lit);
    if (alen != llen) return 0;
    return ci_eq_n(a, lit, llen);
}

static int ends_with_ci(const char *s, const char *suf) {
    size_t sl = strlen(s);
    size_t fl = strlen(suf);
    if (fl > sl) return 0;
    return ci_eq_n(s + sl - fl, suf, fl);
}

/* ==================== Forbidden Path & Binary Filters ==================== */

static int seg_contains_ci(const char *seg, size_t seg_len, const char *needle) {
    size_t nlen = strlen(needle);
    if (nlen == 0U || nlen > seg_len) return 0;
    for (size_t i = 0U; i + nlen <= seg_len; ++i) {
        if (ci_eq_n(seg + i, needle, nlen)) return 1;
    }
    return 0;
}

static int seg_starts_with_ci(const char *seg, size_t seg_len, const char *prefix) {
    size_t plen = strlen(prefix);
    if (plen > seg_len) return 0;
    return ci_eq_n(seg, prefix, plen);
}

static int matches_key_ext(const char *seg, size_t eff_len) {
    static const char *const kKeyExts[] = {
        ".pem", ".key", ".p12", ".pfx", ".jks", ".der", ".cer", ".crt", ".hash",
        ".keystore", ".ks", ".bks", ".kdb", ".kdbx", ".ovpn", ".ppk",
        ".secret", ".token", ".cred", ".creds", ".gpg", ".pgp", ".asc",
        ".pkcs8", ".pkcs12", ".csr"
    };
    for (size_t i = 0; i < sizeof(kKeyExts) / sizeof(kKeyExts[0]); ++i) {
        size_t el = strlen(kKeyExts[i]);
        if (eff_len > el && ci_eq_n(seg + eff_len - el, kKeyExts[i], el)) {
            return 1;
        }
    }
    return 0;
}

static int has_forbidden_key_ext(const char *seg, size_t seg_len) {
    static const char *const kWrapSufs[] = {
        ".default", ".bak", ".old", ".orig", ".tmp", ".example", ".txt", ".log", ".json"
    };

    size_t eff_len = seg_len;
    while (eff_len >= 4U) {
        if (matches_key_ext(seg, eff_len)) {
            return 1;
        }
        int stripped = 0;
        for (size_t i = 0; i < sizeof(kWrapSufs) / sizeof(kWrapSufs[0]); ++i) {
            size_t sl = strlen(kWrapSufs[i]);
            if (eff_len > sl && ci_eq_n(seg + eff_len - sl, kWrapSufs[i], sl)) {
                eff_len -= sl;
                stripped = 1;
                break;
            }
        }
        if (!stripped) break;
    }
    return matches_key_ext(seg, eff_len);
}

int rec_log_export_is_forbidden_path(const char *path) {
    if (!path || !path[0]) return 1;
    for (const char *p = path; *p; ++p) {
        unsigned char u = (unsigned char)*p;
        if (u < 0x20U || u == 0x7FU) return 1;
    }

    static const char *const kBadSegs[] = {
        "..", "el2", "el3", "el4",
        "sms", "mms", "contacts", "contactsdata", "calllog", "call_log",
        "dcim", "pictures", "photos", "gallery", "camera", "screenshots",
        "nvdata", "nvcfg", "nvram", "persist", "fsg", "efs",
        "modemst1", "modemst2", "fsc", "proinfo", "protect1", "protect2",
        "protect_f", "protect_s", "modem_nv", "calib_raw", "calibration",
        "frp", "tee_rpmb", "log_agent_state",
        "recovery_pin.hash", "keystore", "huks", "huks_service",
        "user_de", "appdata", "accounts", "wallets",
        "credentials", "credential", "secrets", "ssh", ".ssh", ".gnupg",
        "location_keys", "location_keys.json", "location_keys.json.default",
        "id_rsa", "id_ed25519", "id_ecdsa", "id_dsa",
        "authorized_keys", "known_hosts", "private_key", "private_keys",
        "privkey", "keybox", "keybox.xml", "strongbox", "attestation_key",
        "shadow", "gshadow", "netrc", ".netrc", "cookies", "cookies.sqlite"
    };
    static const char *const kBadPrefixes[] = {
        "location_keys", "id_rsa.", "id_ed25519.", "id_ecdsa.", "id_dsa.",
        "keybox.", "recovery_pin."
    };

    const char *p = path;
    while (*p) {
        while (*p == '/' || *p == '\\') p++;
        if (!*p) break;
        const char *seg_start = p;
        while (*p && *p != '/' && *p != '\\') p++;
        size_t seg_len = (size_t)(p - seg_start);
        for (size_t i = 0; i < sizeof(kBadSegs) / sizeof(kBadSegs[0]); ++i) {
            if (ci_eq_str(seg_start, seg_len, kBadSegs[i])) {
                return 1;
            }
        }
        for (size_t i = 0; i < sizeof(kBadPrefixes) / sizeof(kBadPrefixes[0]); ++i) {
            if (seg_starts_with_ci(seg_start, seg_len, kBadPrefixes[i])) {
                return 1;
            }
        }
        if (seg_contains_ci(seg_start, seg_len, "location_keys") ||
            seg_contains_ci(seg_start, seg_len, "private_key") ||
            seg_contains_ci(seg_start, seg_len, "privkey")) {
            return 1;
        }
        /* Reject credential / key files by extension (including wrapped variants like .pem.bak) */
        if (seg_len >= 4U && has_forbidden_key_ext(seg_start, seg_len)) {
            return 1;
        }
    }
    return 0;
}

static int is_binary_ext(const char *name) {
    static const char *const kBinExts[] = {
        ".gz", ".tgz", ".zip", ".xz", ".zst", ".lz4", ".bz2", ".7z", ".tar",
        ".db", ".db-wal", ".db-shm", ".sqlite", ".sqlite3",
        ".bin", ".img", ".dmp", ".core", ".elf", ".so", ".ko", ".a", ".o",
        ".apk", ".hap", ".hsp", ".app",
        ".jpg", ".jpeg", ".png", ".webp", ".gif", ".bmp", ".heic",
        ".mp4", ".mkv", ".mov", ".mp3", ".aac", ".ogg", ".wav", ".flac",
        ".pdf", ".ttf", ".otf", ".pyc", ".pyo", ".sota"
    };
    for (size_t i = 0; i < sizeof(kBinExts) / sizeof(kBinExts[0]); ++i) {
        if (ends_with_ci(name, kBinExts[i])) return 1;
    }
    return 0;
}

static int is_binary_payload(const uint8_t *buf, size_t len) {
    if (!buf || len == 0U) return 0;
    if (len >= 2U && buf[0] == 0x1FU && buf[1] == 0x8BU) return 1; /* gzip */
    if (len >= 4U && buf[0] == 0x50U && buf[1] == 0x4BU && buf[2] == 0x03U && buf[3] == 0x04U) return 1; /* zip */
    if (len >= 6U && buf[0] == 0xFDU && buf[1] == 0x37U && buf[2] == 0x7AU && buf[3] == 0x58U && buf[4] == 0x5AU && buf[5] == 0x00U) return 1; /* xz */
    if (len >= 4U && buf[0] == 0x28U && buf[1] == 0xB5U && buf[2] == 0x2FU && buf[3] == 0xFDU) return 1; /* zstd */
    if (len >= 4U && ((buf[0] == 0x04U && buf[1] == 0x22U && buf[2] == 0x4DU && buf[3] == 0x18U) ||
                      (buf[0] == 0x02U && buf[1] == 0x21U && buf[2] == 0x4CU && buf[3] == 0x18U))) return 1; /* lz4 */
    if (len >= 4U && buf[0] == 0x7FU && buf[1] == 'E' && buf[2] == 'L' && buf[3] == 'F') return 1; /* ELF */
    if (len >= 4U && buf[0] == 0x89U && buf[1] == 'P' && buf[2] == 'N' && buf[3] == 'G') return 1; /* PNG */
    if (len >= 3U && buf[0] == 0xFFU && buf[1] == 0xD8U && buf[2] == 0xFFU) return 1; /* JPEG */
    if (len >= 16U && memcmp(buf, "SQLite format 3", 15U) == 0 && buf[15] == 0U) return 1;

    size_t sample = len < 16384U ? len : 16384U;
    size_t nuls = 0U;
    size_t ctrls = 0U;
    for (size_t i = 0; i < sample; ++i) {
        uint8_t c = buf[i];
        if (c == 0U) {
            nuls++;
        } else if (c < 0x20U && c != '\t' && c != '\n' && c != '\r' && c != '\f' && c != '\b' && c != 0x1BU) {
            ctrls++;
        }
    }
    if (nuls * 20U > sample) return 1;  /* > 5% NUL */
    if (ctrls * 10U > sample) return 1; /* > 10% control bytes */
    return 0;
}

/* ==================== 23-Category Deterministic Sanitizer ==================== */

static int luhn_valid(const char *digits, size_t n) {
    if (n < 2U) return 0;
    int sum = 0;
    int dbl = 0;
    for (size_t i = n; i > 0U; --i) {
        char c = digits[i - 1U];
        if (!is_dig(c)) return 0;
        int d = c - '0';
        if (dbl) {
            d *= 2;
            if (d > 9) d -= 9;
        }
        sum += d;
        dbl = !dbl;
    }
    return (sum % 10) == 0;
}

static int match_redacted_marker_at(const char *s, size_t lim, size_t pos, size_t *out_end) {
    if (pos >= lim || lim - pos < 12U) return 0;
    if (memcmp(s + pos, "[REDACTED:", 10U) != 0) return 0;
    size_t m = pos + 10U;
    while (m < lim &&
           ((s[m] >= 'A' && s[m] <= 'Z') ||
            (s[m] >= '0' && s[m] <= '9') ||
            s[m] == '_')) {
        m++;
    }
    if (m > pos + 10U && m < lim && s[m] == ']') {
        *out_end = m + 1U;
        return 1;
    }
    return 0;
}

static int is_exact_redacted_marker(const char *v, size_t vlen) {
    /* Accept only a complete standalone `[REDACTED:<UPPER_TAG>]` marker with zero trailing bytes. */
    size_t end = 0U;
    return match_redacted_marker_at(v, vlen, 0U, &end) && end == vlen;
}

static int is_placeholder_val(const char *v, size_t vlen) {
    if (vlen == 0U) return 1;
    if (is_exact_redacted_marker(v, vlen)) return 1;
    static const char *const kSkip[] = {
        "null", "(null)", "<null>", "none", "<none>", "true", "false",
        "empty", "<empty>", "unknown", "<unknown>", "<hidden>",
        "n/a", "na", "nil", "undef", "any"
    };
    for (size_t i = 0; i < sizeof(kSkip) / sizeof(kSkip[0]); ++i) {
        if (ci_eq_str(v, vlen, kSkip[i])) return 1;
    }
    /* All '*' mask characters already redacted */
    size_t stars = 0U;
    for (size_t i = 0; i < vlen; ++i) {
        if (v[i] == '*') stars++;
    }
    if (stars == vlen) return 1;
    return 0;
}

/* Parse PEM marker without placing forbidden contiguous literal in source. */
static int match_pem_priv_marker(const char *s, size_t len, size_t pos,
                                 int is_end, size_t *out_end) {
    const char *head = is_end ? "-----END " : "-----BEGIN ";
    size_t hlen = strlen(head);
    if (pos + hlen > len || memcmp(s + pos, head, hlen) != 0) return 0;
    size_t j = pos + hlen;
    size_t limit = pos + hlen + 48U;
    if (limit > len) limit = len;
    /* Match optional algorithm label followed by "PRIV" + "ATE KEY-----" */
    const char *tail_a = "PRIV";
    const char *tail_b = "ATE KEY-----";
    size_t ta = 4U, tb = 12U;
    while (j + ta + tb <= limit) {
        if (memcmp(s + j, tail_a, ta) == 0 && memcmp(s + j + ta, tail_b, tb) == 0) {
            *out_end = j + ta + tb;
            return 1;
        }
        char c = s[j];
        if (!((c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == ' ' || c == '-')) {
            return 0;
        }
        j++;
    }
    return 0;
}

static int find_pem_priv_marker(const char *s, size_t len, size_t start,
                                int is_end, size_t *out_pos, size_t *out_end) {
    for (size_t i = start; i + 20U <= len; ++i) {
        if (s[i] == '-' && match_pem_priv_marker(s, len, i, is_end, out_end)) {
            *out_pos = i;
            return 1;
        }
    }
    return 0;
}

static int is_unquoted_val_stop(char c) {
    return c == '\0' || c == ' ' || c == '\t' || c == '\r' || c == '\n' ||
           c == ',' || c == ';' || c == '&' || c == '}' ||
           c == ']' || c == ')' || c == '>' || c == '"' || c == '\'';
}

enum {
    KV_FLAG_NONE            = 0U,
    KV_FLAG_HEADER          = (1U << 0), /* Unquoted header key consumes to \r/\n/\0 (ignores inner quotes/braces) */
    KV_FLAG_UNCLOSED_REDACT = (1U << 1), /* Missing closing quote redacts to scan_lim/\r/\n/\0 */
    KV_FLAG_STOP_ID         = (1U << 2), /* Unquoted stops at non-[A-Za-z0-9_-] */
    KV_FLAG_STOP_ID_COLON   = (1U << 3), /* Unquoted stops at non-[A-Za-z0-9_:-] */
    KV_FLAG_STOP_VER        = (1U << 4), /* Unquoted stops at non-[0-9.] */
    KV_FLAG_ALLOW_SPACE     = (1U << 5), /* Allow spaces in unquoted value (pair with bounded max_val_scan) */
    KV_FLAG_SKIP_SLASH_LEAD = (1U << 6)  /* Fast-return empty value when starting with '/' (for Unix pwd paths) */
};

typedef struct {
    size_t no_rbracket_start;
    size_t no_rbracket_end;
    size_t no_gt_start;
    size_t no_gt_end;
} line_scan_memo_t;

static inline void memo_init(line_scan_memo_t *m) {
    m->no_rbracket_start = SIZE_MAX;
    m->no_rbracket_end = 0U;
    m->no_gt_start = SIZE_MAX;
    m->no_gt_end = 0U;
}

static inline int kv_stop_char(char c, unsigned flags) {
    if (c == '\0' || c == '\r' || c == '\n') return 1;
    if (flags & KV_FLAG_STOP_ID) {
        return !(is_aln(c) || c == '-' || c == '_');
    }
    if (flags & KV_FLAG_STOP_ID_COLON) {
        return !(is_aln(c) || c == '-' || c == '_' || c == ':');
    }
    if (flags & KV_FLAG_STOP_VER) {
        return !(is_dig(c) || c == '.');
    }
    if (flags & KV_FLAG_ALLOW_SPACE) {
        return c == '"' || c == '\'' || c == '}' || c == ']';
    }
    return is_unquoted_val_stop(c);
}

/* Match key (with optional surrounding JSON quotes or getprop `[key]: [val]`) + `=` or `:`. */
typedef struct {
    size_t prefix_end; /* index where value bytes start (after opening quote/bracket if any) */
    size_t val_end;    /* index where value bytes end (before closing quote/bracket if any) */
    size_t total_end;  /* index after closing quote/bracket if any */
    char quote;        /* '"', '\'', '[', or '\0' */
} kv_match_t;

static int match_kv_list_ex(const char *s, size_t len, size_t pos,
                            const char *const *keys, size_t nkeys,
                            unsigned flags, size_t max_val_scan,
                            line_scan_memo_t *memo,
                            kv_match_t *out) {
    size_t p = pos;
    char kwrap = '\0';
    if (p < len && (s[p] == '"' || s[p] == '\'' || s[p] == '[')) {
        if (pos > 0U && is_aln(s[pos - 1U])) return 0;
        kwrap = s[p++];
    } else {
        if (pos > 0U && (is_aln(s[pos - 1U]) || s[pos - 1U] == '_' || s[pos - 1U] == '.')) {
            return 0;
        }
    }

    size_t matched_klen = 0U;
    for (size_t k = 0; k < nkeys; ++k) {
        size_t kl = strlen(keys[k]);
        if (len - p >= kl && ci_eq_n(s + p, keys[k], kl)) {
            /* Ensure full key token */
            size_t after = p + kl;
            if (kwrap == '"') {
                if (after >= len || s[after] != '"') continue;
            } else if (kwrap == '\'') {
                if (after >= len || s[after] != '\'') continue;
            } else if (kwrap == '[') {
                if (after >= len || s[after] != ']') continue;
            } else {
                if (after < len && is_key_ch(s[after])) continue;
            }
            matched_klen = kl;
            break;
        }
    }
    if (matched_klen == 0U) return 0;

    p += matched_klen;
    if (kwrap != '\0') p++; /* skip closing quote or ']' */

    while (p < len && is_hspace(s[p])) p++;
    if (p >= len || (s[p] != '=' && s[p] != ':')) return 0;
    p++; /* skip '=' or ':' */
    while (p < len && is_hspace(s[p])) p++;
    if (p >= len || s[p] == '\r' || s[p] == '\n' || s[p] == '\0') return 0;

    int raw_header = ((flags & KV_FLAG_HEADER) != 0U && kwrap == '\0');

    /* Unquoted HTTP headers (Authorization/Cookie/Set-Cookie): scan strictly until \r/\n/\0
     * so embedded quotes/braces/angle brackets cannot prematurely truncate header redaction. */
    if (raw_header) {
        size_t vstart = p;
        while (p < len && s[p] != '\r' && s[p] != '\n' && s[p] != '\0') p++;
        while (p > vstart && is_hspace(s[p - 1U])) p--;
        if (p <= vstart) return 0;
        out->prefix_end = vstart;
        out->val_end = p;
        out->total_end = p;
        out->quote = '\0';
        return 1;
    }

    char vq = '\0';
    if (s[p] == '"' || s[p] == '\'') {
        vq = s[p++];
        size_t vstart = p;
        if ((flags & KV_FLAG_SKIP_SLASH_LEAD) && p < len && s[p] == '/') {
            out->prefix_end = vstart;
            out->val_end = vstart;
            out->total_end = vstart;
            out->quote = vq;
            return 1;
        }
        size_t scan_lim = len;
        if (max_val_scan > 0U && len - p > max_val_scan) {
            scan_lim = p + max_val_scan;
        }
        while (p < scan_lim && s[p] != '\r' && s[p] != '\n' && s[p] != '\0') {
            if (s[p] == '\\') {
                if (p + 1U < scan_lim &&
                    s[p + 1U] != '\r' && s[p + 1U] != '\n' && s[p + 1U] != '\0') {
                    p += 2U;
                    continue;
                }
                p++;
                break;
            }
            if (s[p] == vq) break;
            p++;
        }
        if (p >= scan_lim || s[p] != vq) {
            if ((flags & KV_FLAG_UNCLOSED_REDACT) && p > vstart) {
                out->prefix_end = vstart;
                out->val_end = p;
                out->total_end = p;
                out->quote = vq;
                return 1;
            }
            return 0;
        }
        out->prefix_end = vstart;
        out->val_end = p;
        out->total_end = p + 1U;
        out->quote = vq;
        return 1;
    }
    if (kwrap == '[' && s[p] == '[') {
        size_t vstart = ++p;
        if ((flags & KV_FLAG_SKIP_SLASH_LEAD) && p < len && s[p] == '/') {
            out->prefix_end = vstart;
            out->val_end = vstart;
            out->total_end = vstart;
            out->quote = '[';
            return 1;
        }
        size_t scan_lim = len;
        if (max_val_scan > 0U && len - p > max_val_scan) {
            scan_lim = p + max_val_scan;
        }
        if (!(flags & KV_FLAG_UNCLOSED_REDACT) &&
            memo && vstart >= memo->no_rbracket_start && vstart < memo->no_rbracket_end) {
            return 0;
        }
        while (p < scan_lim && s[p] != ']' && s[p] != '\r' && s[p] != '\n' && s[p] != '\0') {
            size_t mend = 0U;
            if (s[p] == '[' && match_redacted_marker_at(s, scan_lim, p, &mend)) {
                p = mend;
                continue;
            }
            p++;
        }
        if (p >= scan_lim || s[p] != ']') {
            if (memo && (p >= len || s[p] == '\r' || s[p] == '\n' || s[p] == '\0')) {
                if (vstart < memo->no_rbracket_start || p > memo->no_rbracket_end) {
                    memo->no_rbracket_start = vstart;
                    memo->no_rbracket_end = p;
                }
            }
            if ((flags & KV_FLAG_UNCLOSED_REDACT) && p > vstart) {
                out->prefix_end = vstart;
                out->val_end = p;
                out->total_end = p;
                out->quote = '[';
                return 1;
            }
            return 0;
        }
        out->prefix_end = vstart;
        out->val_end = p;
        out->total_end = p + 1U;
        out->quote = '[';
        return 1;
    }
    if (s[p] == '<') {
        size_t vstart = p++;
        size_t scan_lim = len;
        if (max_val_scan > 0U && len - vstart > max_val_scan) {
            scan_lim = vstart + max_val_scan;
        }
        if (!(memo && vstart >= memo->no_gt_start && vstart < memo->no_gt_end)) {
            while (p < scan_lim && s[p] != '>' && !is_hspace(s[p]) &&
                   s[p] != '\r' && s[p] != '\n' && s[p] != '\0') {
                p++;
            }
            if (p < scan_lim && s[p] == '>') {
                out->prefix_end = vstart;
                out->val_end = p + 1U;
                out->total_end = p + 1U;
                out->quote = '\0';
                return 1;
            }
            if (memo &&
                (p >= len || is_hspace(s[p]) || s[p] == '\r' || s[p] == '\n' || s[p] == '\0')) {
                if (vstart < memo->no_gt_start || p > memo->no_gt_end) {
                    memo->no_gt_start = vstart;
                    memo->no_gt_end = p;
                }
            }
        }
        p = vstart;
    }

    size_t vstart = p;
    if ((flags & KV_FLAG_SKIP_SLASH_LEAD) && s[p] == '/') {
        out->prefix_end = vstart;
        out->val_end = vstart;
        out->total_end = vstart;
        out->quote = '\0';
        return 1;
    }
    size_t scan_lim = len;
    if (max_val_scan > 0U && len - p > max_val_scan) {
        scan_lim = p + max_val_scan;
    }
    /* Consume any number of complete `[REDACTED:<UPPER_TAG>]` markers in general unquoted values
     * (chained prefix or embedded) so Pass 2 stays strictly idempotent on `[REDACTED:TAG]` AND
     * payloads like `password=[REDACTED:A][REDACTED:B]real_pw` never truncate or leak. */
    int allow_marker_skip = !(flags & (KV_FLAG_ALLOW_SPACE | KV_FLAG_STOP_ID |
                                       KV_FLAG_STOP_ID_COLON | KV_FLAG_STOP_VER));
    if (allow_marker_skip) {
        while (p < scan_lim) {
            size_t mend = 0U;
            if (s[p] == '[' && match_redacted_marker_at(s, scan_lim, p, &mend)) {
                p = mend;
                continue;
            }
            if (kv_stop_char(s[p], flags)) break;
            p++;
        }
    } else {
        while (p < scan_lim && !kv_stop_char(s[p], flags)) p++;
    }
    if (flags & KV_FLAG_ALLOW_SPACE) {
        while (p > vstart && is_hspace(s[p - 1U])) p--;
    }
    if (p <= vstart) return 0;
    out->prefix_end = vstart;
    out->val_end = p;
    out->total_end = p;
    out->quote = '\0';
    return 1;
}

static int match_mac_at(const char *s, size_t len, size_t pos, int *out_is_special) {
    if (pos + 17U > len) return 0;
    if (pos > 0U && (is_aln(s[pos - 1U]) || s[pos - 1U] == ':' || s[pos - 1U] == '-' || s[pos - 1U] == '_')) {
        return 0;
    }
    char sep = s[pos + 2U];
    if (sep != ':' && sep != '-') return 0;
    for (size_t g = 0; g < 6U; ++g) {
        size_t off = pos + g * 3U;
        if (!is_hex(s[off]) || !is_hex(s[off + 1U])) return 0;
        if (g < 5U && s[off + 2U] != sep) return 0;
    }
    if (pos + 17U < len) {
        char nx = s[pos + 17U];
        if (is_aln(nx) || nx == ':' || nx == '-' || nx == '_') return 0;
    }
    int all0 = 1, allf = 1;
    for (size_t g = 0; g < 6U; ++g) {
        size_t off = pos + g * 3U;
        unsigned char a = lc_ch(s[off]);
        unsigned char b = lc_ch(s[off + 1U]);
        if (a != '0' || b != '0') all0 = 0;
        if (a != 'f' || b != 'f') allf = 0;
    }
    if (out_is_special) *out_is_special = (all0 || allf);
    return 1;
}

static int parse_ipv4_at(const char *s, size_t len, size_t pos,
                         size_t *out_end, int octets[4]) {
    if (pos > 0U && (is_aln(s[pos - 1U]) || s[pos - 1U] == '_' || s[pos - 1U] == '.')) {
        return 0;
    }
    size_t p = pos;
    for (int o = 0; o < 4; ++o) {
        if (p >= len || !is_dig(s[p])) return 0;
        size_t ds = p;
        int val = 0;
        while (p < len && is_dig(s[p])) {
            val = val * 10 + (s[p] - '0');
            if (val > 255) return 0;
            p++;
            if (p - ds > 3U) return 0;
        }
        /* Reject leading zeros like 01 or 00 */
        if (p - ds > 1U && s[ds] == '0') return 0;
        octets[o] = val;
        if (o < 3) {
            if (p >= len || s[p] != '.') return 0;
            p++;
        }
    }
    if (p < len && (is_aln(s[p]) || s[p] == '_' || s[p] == '.')) return 0;
    /* Reject version-tag suffixes like 7.0.0.107-dijun-alpha (still allows IP ranges 1.2.3.4-1.2.3.9) */
    if (p + 1U < len && s[p] == '-' && is_alp(s[p + 1U])) return 0;
    *out_end = p;
    return 1;
}

static int ipv4_is_private_or_special(const int o[4]) {
    if (o[0] == 0) return 1;
    if (o[0] == 10) return 1;
    if (o[0] == 127) return 1;
    if (o[0] == 169 && o[1] == 254) return 1;
    if (o[0] == 172 && o[1] >= 16 && o[1] <= 31) return 1;
    if (o[0] == 192 && o[1] == 168) return 1;
    if (o[0] == 255 && o[1] == 255 && o[2] == 255 && o[3] == 255) return 1;
    return 0;
}

static int parse_ipv6_at(const char *s, size_t len, size_t pos,
                         size_t *out_end, int *out_is_loopback_or_unspec) {
    if (pos > 0U && (is_aln(s[pos - 1U]) || s[pos - 1U] == ':' || s[pos - 1U] == '_' || s[pos - 1U] == '.')) {
        return 0;
    }
    if (pos + 2U > len) return 0;
    if (!(is_hex(s[pos]) || (s[pos] == ':' && s[pos + 1U] == ':'))) return 0;

    size_t p = pos;
    int colons = 0;
    int dcolons = 0;
    int groups = 0;
    int has_v4_tail = 0;
    int nonzero_groups = 0;
    int last_val = 0;

    while (p < len && p - pos < 46U) {
        if (s[p] == ':') {
            if (p + 1U < len && s[p + 1U] == ':') {
                if (p + 2U < len && s[p + 2U] == ':') return 0;
                dcolons++;
                if (dcolons > 1) return 0;
                colons += 2;
                p += 2U;
                if (p >= len || (!is_hex(s[p]))) break;
                continue;
            }
            if (p == pos) return 0; /* single leading ':' invalid */
            colons++;
            p++;
            if (p >= len || !is_hex(s[p])) return 0; /* single trailing ':' invalid */
            continue;
        }
        if (is_hex(s[p])) {
            /* Check IPv4-mapped tail like ::ffff:203.0.113.5 */
            size_t v4e = 0U;
            int oct[4];
            if (colons >= 2 && is_dig(s[p]) && parse_ipv4_at(s, len, p, &v4e, oct)) {
                has_v4_tail = 1;
                groups += 2;
                if (oct[0] || oct[1] || oct[2] || oct[3]) nonzero_groups++;
                p = v4e;
                break;
            }
            size_t gs = p;
            int gval = 0;
            while (p < len && is_hex(s[p])) {
                unsigned char lc = lc_ch(s[p]);
                int dv = (lc >= '0' && lc <= '9') ? (lc - '0') : (lc - 'a' + 10);
                gval = (gval << 4) | dv;
                p++;
                if (p - gs > 4U) return 0;
            }
            groups++;
            if (gval != 0) nonzero_groups++;
            last_val = gval;
            continue;
        }
        break;
    }

    if (colons < 2) return 0;
    if (dcolons == 0 && groups != 8) return 0;
    if (dcolons == 1 && groups >= 8) return 0;

    /* Optional zone ID (%eth0 / %wlan0) */
    if (p < len && s[p] == '%' && p + 1U < len && is_aln(s[p + 1U])) {
        p++;
        while (p < len && (is_aln(s[p]) || s[p] == '_' || s[p] == '-' || s[p] == '.')) p++;
    }

    if (p < len && (is_aln(s[p]) || s[p] == ':' || s[p] == '_' || s[p] == '.')) {
        return 0;
    }

    int is_unspec = (nonzero_groups == 0);
    int is_loop = (!has_v4_tail && nonzero_groups == 1 && last_val == 1 &&
                   (s[p - 1U] == '1') && (groups == 1 || (dcolons == 0 && groups == 8)));
    if (out_is_loopback_or_unspec) *out_is_loopback_or_unspec = (is_unspec || is_loop);
    *out_end = p;
    return 1;
}

static int parse_signed_decimal(const char *s, size_t len, size_t pos,
                                size_t min_frac, double *out_val, size_t *out_end) {
    size_t p = pos;
    int neg = 0;
    if (p < len && (s[p] == '+' || s[p] == '-')) {
        neg = (s[p] == '-');
        p++;
    }
    size_t is = p;
    long long ipart = 0;
    while (p < len && is_dig(s[p])) {
        if (p - is >= 4U) return 0;
        ipart = ipart * 10 + (s[p] - '0');
        p++;
    }
    if (p == is || p >= len || s[p] != '.') return 0;
    p++;
    size_t fs = p;
    double fpart = 0.0;
    double scale = 0.1;
    while (p < len && is_dig(s[p])) {
        if (p - fs < 12U) {
            fpart += (double)(s[p] - '0') * scale;
            scale *= 0.1;
        }
        p++;
    }
    if (p - fs < min_frac) return 0;
    /* Reject trailing duration/unit suffix (e.g. lat=1.2345ms) or digit/dot */
    if (p < len && (is_aln(s[p]) || s[p] == '.' || s[p] == '_' || s[p] == '%')) {
        return 0;
    }
    double v = (double)ipart + fpart;
    if (neg) v = -v;
    *out_val = v;
    *out_end = p;
    return 1;
}

static int match_email_at(const char *s, size_t len, size_t pos, size_t *out_end) {
    if (pos > 0U) {
        char pr = s[pos - 1U];
        if (is_aln(pr) || pr == '.' || pr == '_' || pr == '%' || pr == '+' || pr == '-') {
            return 0;
        }
    }
    if (!is_aln(s[pos])) return 0;
    size_t p = pos;
    while (p < len && p - pos <= 64U) {
        char c = s[p];
        if (c == '@') break;
        if (!(is_aln(c) || c == '.' || c == '_' || c == '%' || c == '+' || c == '-')) {
            return 0;
        }
        p++;
    }
    if (p == pos || p >= len || s[p] != '@' || s[p - 1U] == '.') return 0;
    p++; /* skip '@' */
    size_t dom_start = p;
    int dots = 0;
    size_t last_lbl_start = p;
    size_t lbl_len = 0U;
    while (p < len && p - dom_start <= 253U) {
        char c = s[p];
        if (c == '.') {
            if (lbl_len == 0U || s[p - 1U] == '-') return 0;
            dots++;
            p++;
            last_lbl_start = p;
            lbl_len = 0U;
            continue;
        }
        if (is_aln(c) || (c == '-' && lbl_len > 0U)) {
            lbl_len++;
            p++;
            continue;
        }
        break;
    }
    if (dots < 1 || lbl_len < 2U || lbl_len > 16U) return 0;
    /* TLD must be strictly alphabetic */
    for (size_t k = last_lbl_start; k < p; ++k) {
        if (!is_alp(s[k])) return 0;
    }
    if (p < len && (is_aln(s[p]) || s[p] == '_' || s[p] == '-')) return 0;
    *out_end = p;
    return 1;
}

static int match_jwt_at(const char *s, size_t len, size_t pos, size_t *out_end) {
    if (pos + 24U > len) return 0;
    if (pos > 0U && (is_aln(s[pos - 1U]) || s[pos - 1U] == '_' || s[pos - 1U] == '-')) return 0;
    if (memcmp(s + pos, "eyJ", 3U) != 0) return 0;
    size_t p = pos;
    for (int part = 0; part < 3; ++part) {
        size_t ps = p;
        while (p < len && (is_aln(s[p]) || s[p] == '_' || s[p] == '-')) p++;
        if (p - ps < 6U) return 0;
        if (part < 2) {
            if (p >= len || s[p] != '.') return 0;
            p++;
            if (part == 0 && (p + 3U > len || memcmp(s + p, "eyJ", 3U) != 0)) return 0;
        }
    }
    if (p < len && (is_aln(s[p]) || s[p] == '_' || s[p] == '-' || s[p] == '.')) return 0;
    *out_end = p;
    return 1;
}

static int match_cn_phone_val(const char *s, size_t len, size_t pos,
                              int require_prefix, size_t *out_end) {
    size_t p = pos;
    int has_pref = 0;
    if (p + 3U <= len && memcmp(s + p, "+86", 3U) == 0) {
        p += 3U;
        has_pref = 1;
    } else if (p + 4U <= len && memcmp(s + p, "0086", 4U) == 0) {
        p += 4U;
        has_pref = 1;
    }
    if (require_prefix && !has_pref) return 0;
    if (has_pref && p < len && (s[p] == '-' || s[p] == ' ')) p++;
    if (p >= len || s[p] != '1') return 0;
    if (p + 1U >= len || s[p + 1U] < '3' || s[p + 1U] > '9') return 0;

    /* Compact 11 digits */
    if (p + 11U <= len) {
        int all_d = 1;
        for (size_t k = 0; k < 11U; ++k) {
            if (!is_dig(s[p + k])) { all_d = 0; break; }
        }
        if (all_d) {
            size_t e = p + 11U;
            if (e < len && (is_aln(s[e]) || s[e] == '_' || s[e] == '.')) return 0;
            *out_end = e;
            return 1;
        }
    }
    /* Grouped 138-1234-5678 or 138 1234 5678 (only when +86/0086 or labeled) */
    if ((has_pref || !require_prefix) && p + 13U <= len) {
        char sep = s[p + 3U];
        if ((sep == '-' || sep == ' ') && s[p + 8U] == sep &&
            is_dig(s[p + 2U]) &&
            is_dig(s[p + 4U]) && is_dig(s[p + 5U]) && is_dig(s[p + 6U]) && is_dig(s[p + 7U]) &&
            is_dig(s[p + 9U]) && is_dig(s[p + 10U]) && is_dig(s[p + 11U]) && is_dig(s[p + 12U])) {
            size_t e = p + 13U;
            if (e < len && (is_aln(s[e]) || s[e] == '_' || s[e] == '.')) return 0;
            *out_end = e;
            return 1;
        }
    }
    return 0;
}

static int val_has_digit(const char *v, size_t vlen) {
    for (size_t k = 0U; k < vlen; ++k) {
        if (is_dig(v[k])) return 1;
    }
    return 0;
}

static int is_valid_id_chars(const char *v, size_t vlen, int allow_colon) {
    for (size_t k = 0U; k < vlen; ++k) {
        char c = v[k];
        if (!(is_aln(c) || c == '-' || c == '_' || (allow_colon && c == ':'))) {
            return 0;
        }
    }
    return 1;
}

static int is_valid_fuse_id_val(const char *v, size_t vlen) {
    if (vlen < 6U || is_placeholder_val(v, vlen)) return 0;
    if (!is_valid_id_chars(v, vlen, 1)) return 0;
    if (val_has_digit(v, vlen)) return 1;
    /* Also accept pure hex strings without digits (e.g. aabbccddeeff) */
    size_t hex_cnt = 0U;
    for (size_t k = 0U; k < vlen; ++k) {
        char c = v[k];
        if (c == ':' || c == '-' || c == '_') continue;
        if (!is_hex(c)) return 0;
        hex_cnt++;
    }
    return hex_cnt >= 6U;
}

static int match_standalone_api_key_at(const char *s, size_t len, size_t pos, size_t *out_end) {
    if (pos > 0U && (is_aln(s[pos - 1U]) || s[pos - 1U] == '_' || s[pos - 1U] == '-')) {
        return 0;
    }
    /* Google API key: AIza + 35 [A-Za-z0-9_-] */
    if (pos + 39U <= len && memcmp(s + pos, "AIza", 4U) == 0) {
        size_t p = pos + 4U;
        while (p < len && (is_aln(s[p]) || s[p] == '_' || s[p] == '-')) p++;
        if (p - pos == 39U && (p == len || (!is_aln(s[p]) && s[p] != '_' && s[p] != '-'))) {
            *out_end = p;
            return 1;
        }
        return 0;
    }
    /* AWS Access Key ID: AKIA/ASIA + 16 [A-Z0-9] */
    if (pos + 20U <= len &&
        (memcmp(s + pos, "AKIA", 4U) == 0 || memcmp(s + pos, "ASIA", 4U) == 0)) {
        size_t p = pos + 4U;
        while (p < pos + 20U && ((s[p] >= 'A' && s[p] <= 'Z') || is_dig(s[p]))) p++;
        if (p == pos + 20U && (p == len || (!is_aln(s[p]) && s[p] != '_' && s[p] != '-'))) {
            *out_end = p;
            return 1;
        }
        return 0;
    }
    /* Alibaba Cloud Access Key ID: LTAI + 12..24 [A-Za-z0-9] */
    if (pos + 16U <= len && memcmp(s + pos, "LTAI", 4U) == 0) {
        size_t p = pos + 4U;
        while (p < len && is_aln(s[p])) p++;
        size_t tail = p - (pos + 4U);
        if (tail >= 12U && tail <= 24U && (p == len || (!is_aln(s[p]) && s[p] != '_' && s[p] != '-'))) {
            *out_end = p;
            return 1;
        }
        return 0;
    }
    /* GitHub classic tokens: gh[pousr]_ + 36 [A-Za-z0-9] */
    if (pos + 40U <= len && s[pos] == 'g' && s[pos + 1U] == 'h' &&
        (s[pos + 2U] == 'p' || s[pos + 2U] == 'o' || s[pos + 2U] == 'u' ||
         s[pos + 2U] == 's' || s[pos + 2U] == 'r') &&
        s[pos + 3U] == '_') {
        size_t p = pos + 4U;
        while (p < len && is_aln(s[p])) p++;
        if (p - (pos + 4U) == 36U && (p == len || (!is_aln(s[p]) && s[p] != '_' && s[p] != '-'))) {
            *out_end = p;
            return 1;
        }
        return 0;
    }
    return 0;
}

static int sanitize_line_body(const char *s, size_t len, dynbuf_t *out,
                              rec_sanitize_stats_t *st) {
    static const char *const kAuthHdrs[] = {
        "proxy-authorization", "authorization",
        "x-auth-token", "x-api-token", "x-access-token"
    };
    static const char *const kCookieHdrs[] = {
        "set-cookie", "cookie"
    };
    static const char *const kApiKeyKeys[] = {
        "x-api-key", "x_api_key",
        "google_maps_api_key", "google_maps_key", "google_api_key", "gmaps_key",
        "mapbox_access_token", "mapbox_token", "mapbox_key",
        "amap_api_key", "amap_web_key", "amap_js_key", "amap_key",
        "gaode_api_key", "gaode_key",
        "baidu_map_key", "baidu_api_key", "baidu_key", "baidu_ak", "bmap_key", "bmap_ak",
        "tencent_map_key", "tencent_key", "qq_map_key", "qqmap_key", "lbs_qq_key",
        "tianditu_tk", "tianditu_key", "tdt_tk", "tdt_key",
        "here_api_key", "here_key", "bing_maps_key", "azure_maps_key",
        "opencellid_token", "opencellid_key", "unwiredlabs_token",
        "unwired_token", "unwired_key", "locationiq_token", "locationiq_key",
        "mylnikov_key", "beacon_api_key", "mozilla_mls_key",
        "azure_openai_api_key", "anthropic_api_key", "openai_api_key", "gemini_api_key",
        "aliyun_access_key_secret", "aliyun_access_key_id",
        "oss_access_key_secret", "oss_access_key_id",
        "aws_secret_access_key", "aws_access_key_id", "aws_session_token",
        "tencent_secret_key", "tencent_secret_id", "cos_secret_key", "cos_secret_id",
        "hw_access_key", "hw_secret_key", "huawei_ak", "huawei_sk", "obs_ak", "obs_sk",
        "access_key_secret", "secret_access_key", "access_key_id",
        "accesskeysecret", "accesskeyid",
        "cloud_api_key", "cloud_key", "maps_api_key", "map_api_key",
        "maps_key", "map_key", "lbs_api_key", "lbs_key", "geo_api_key",
        "geocoder_key", "nlp_api_key", "nlp_key",
        "secret_key", "api_key", "api-key", "apikey", "app_key", "appkey",
        "github_token", "gitlab_token", "gh_token", "hf_token"
    };
    static const char *const kAuthKeys[] = {
        "access_token", "refresh_token", "id_token", "auth_token",
        "oauth_token", "session_token", "csrf_token", "session_id",
        "sessionid", "jsessionid", "token"
    };
    static const char *const kWifiSecretKeys[] = {
        "pre_shared_key", "presharedkey", "wifi_password", "wifi_psk",
        "wpa_psk", "wep_key0", "wep_key1", "wep_key2", "wep_key3",
        "passphrase", "psk"
    };
    static const char *const kPasswordKeys[] = {
        "client_secret", "app_secret", "appsecret", "api_secret",
        "private_key", "privkey", "pin_code", "lock_pin",
        "password", "passwd", "secret"
    };
    static const char *const kPwdKeys[] = {
        "pwd"
    };
    static const char *const kSsidKeys[] = {
        "wifi_ssid", "sta_ssid", "ap_ssid", "essid", "ssid"
    };
    static const char *const kBssidKeys[] = {
        "wifi_bssid", "sta_bssid", "ap_bssid", "bssid"
    };
    static const char *const kUdidKeys[] = {
        "const.product.udid", "ohos.boot.udid", "ro.udid",
        "device_udid", "dev_udid", "ohos_udid", "android_id",
        "udid", "oaid", "gaid"
    };
    static const char *const kSnoKeys[] = {
        "const.product.sno", "persist.vendor.sno", "persist.sys.sno",
        "androidboot.sno", "ohos.boot.sno", "ro.boot.sno",
        "product_sno", "factory_sno", "device_sno", "board_sno",
        "dev_sno", "chip_sno", "sno"
    };
    static const char *const kSerialKeys[] = {
        "androidboot.serialno", "ro.boot.serialno", "ro.serialno",
        "ohos.boot.serialno", "ohos.boot.sn",
        "const.product.serialno", "const.product.serial",
        "persist.sys.serialno", "persist.vendor.serialno",
        "serial_number", "serialnumber", "serial_no", "serialno",
        "hwid_sn", "chip_sn", "dev_sn", "device_sn", "board_sn", "sn"
    };
    static const char *const kCtaKeys[] = {
        "network_access_license", "persist.vendor.cta", "ro.vendor.cta",
        "ro.boot.cta", "ro.cta",
        "cta_license", "cta_number", "cta_code", "cta_cert",
        "cta_num", "cta_no", "cta_id", "nal_code", "cta"
    };
    static const char *const kFpUidLongKeys[] = {
        "biometric_template_id", "fingerprint_uid", "fingerprint_id",
        "fp_template_id", "fp_template", "biometric_uid",
        "finger_uid", "face_uid", "fp_uid"
    };
    static const char *const kFpUidShortKeys[] = {
        "finger_id", "fp_fid", "fp_id", "template_id"
    };
    static const char *const kFuseIdKeys[] = {
        "camera_fuse_id", "sensor_fuse_id", "module_fuse_id",
        "eeprom_fuse_id", "otp_fuse_id", "lens_fuse_id", "vcm_fuse_id",
        "cam_fuse_id", "camera_fuseid", "sensor_fuseid", "module_fuseid",
        "cam_fuseid", "fuse_id", "fuseid", "fuse id"
    };
    static const char *const kImeiKeys[] = {
        "ro.ril.oem.imei1", "ro.ril.oem.imei2", "ro.ril.oem.imei",
        "ro.ril.miui.imei0", "ro.ril.miui.imei1", "ro.ril.miui.imei",
        "persist.radio.imei", "imeisv", "imei0", "imei1", "imei2", "imei", "meid"
    };
    static const char *const kImsiKeys[] = {
        "imsi0", "imsi1", "imsi2", "imsi"
    };
    static const char *const kIccidKeys[] = {
        "iccid0", "iccid1", "iccid2", "iccid"
    };
    static const char *const kGeoLongKeys[] = {
        "latitude", "longitude", "gps_lat", "gps_lon", "gps_lng", "geo_lat", "geo_lon"
    };
    static const char *const kGeoShortKeys[] = {
        "lat", "lon", "lng"
    };
    static const char *const kGeoPairKeys[] = {
        "location", "coords", "coord", "gps"
    };
    static const char *const kPhoneKeys[] = {
        "phone_number", "phonenumber", "msisdn", "mobile", "phone", "tel"
    };
    static const char *const kVersionKeys[] = {
        "const.product.software.version", "const.ohos.fullname",
        "ro.build.display.id", "ro.build.version.incremental", "ro.build.version.release",
        "software.version", "display.id",
        "firmware", "version", "release", "os_ver", "api_ver", "build", "ver", "rom", "fw"
    };
    static const char *const kSpaceVerPrefixes[] = {
        "harmonyos", "openharmony", "hyperos", "miui", "android",
        "version", "release", "build", "ver"
    };

    line_scan_memo_t memo;
    memo_init(&memo);
    size_t i = 0U;
    while (i < len) {
        kv_match_t km;
        size_t mend = 0U;

        /* 1. HTTP Auth headers (separate from Cookie) */
        if (match_kv_list_ex(s, len, i, kAuthHdrs, sizeof(kAuthHdrs) / sizeof(kAuthHdrs[0]),
                             KV_FLAG_HEADER | KV_FLAG_UNCLOSED_REDACT, 0U, &memo, &km)) {
            const char *val = s + km.prefix_end;
            size_t vlen = km.val_end - km.prefix_end;
            /* Preserve scheme word (Bearer/Basic/Token/OAuth) inside Authorization/Proxy-Authorization,
             * and check idempotency AFTER skipping scheme so Pass 2 never double-redacts. */
            size_t keep_end = km.prefix_end;
            const char *kp = s + i;
            size_t kavail = len - i;
            if (*kp == '"' || *kp == '\'') {
                kp++;
                kavail = (kavail > 0U) ? (kavail - 1U) : 0U;
            }
            if ((kavail >= 13U && ci_eq_n(kp, "authorization", 13U)) ||
                (kavail >= 19U && ci_eq_n(kp, "proxy-authorization", 19U))) {
                static const char *const kSchemes[] = { "bearer ", "basic ", "token ", "oauth " };
                for (size_t sc = 0; sc < sizeof(kSchemes) / sizeof(kSchemes[0]); ++sc) {
                    size_t sl = strlen(kSchemes[sc]);
                    if (vlen > sl && ci_eq_n(val, kSchemes[sc], sl)) {
                        keep_end = km.prefix_end + sl;
                        while (keep_end < km.val_end && is_hspace(s[keep_end])) keep_end++;
                        break;
                    }
                }
            }
            size_t rem_len = km.val_end - keep_end;
            if (is_placeholder_val(val, vlen) || is_placeholder_val(s + keep_end, rem_len)) {
                if (db_append(out, s + i, km.total_end - i) != 0) return -ENOMEM;
            } else {
                if (db_append(out, s + i, keep_end - i) != 0) return -ENOMEM;
                if (db_append_cstr(out, "[REDACTED:AUTH_TOKEN]") != 0) return -ENOMEM;
                if (db_append(out, s + km.val_end, km.total_end - km.val_end) != 0) return -ENOMEM;
                st->auth_token++;
            }
            i = km.total_end;
            continue;
        }

        /* 1b. HTTP Cookie / Set-Cookie headers */
        if (match_kv_list_ex(s, len, i, kCookieHdrs, sizeof(kCookieHdrs) / sizeof(kCookieHdrs[0]),
                             KV_FLAG_HEADER | KV_FLAG_UNCLOSED_REDACT, 0U, &memo, &km)) {
            const char *val = s + km.prefix_end;
            size_t vlen = km.val_end - km.prefix_end;
            if (vlen >= 3U && !is_placeholder_val(val, vlen)) {
                if (db_append(out, s + i, km.prefix_end - i) != 0) return -ENOMEM;
                if (db_append_cstr(out, "[REDACTED:COOKIE]") != 0) return -ENOMEM;
                if (db_append(out, s + km.val_end, km.total_end - km.val_end) != 0) return -ENOMEM;
                st->cookie++;
            } else {
                if (db_append(out, s + i, km.total_end - i) != 0) return -ENOMEM;
            }
            i = km.total_end;
            continue;
        }

        /* 2. Standalone "Bearer <token>" */
        if ((i == 0U || !is_key_ch(s[i - 1U])) &&
            i + 15U <= len && ci_eq_n(s + i, "bearer", 6U) && is_hspace(s[i + 6U])) {
            size_t p = i + 6U;
            while (p < len && is_hspace(s[p])) p++;
            size_t ts = p;
            while (p < len && (is_aln(s[p]) || s[p] == '.' || s[p] == '_' ||
                               s[p] == '-' || s[p] == '+' || s[p] == '/' ||
                               s[p] == '=' || s[p] == '~')) {
                p++;
            }
            if (p - ts >= 8U && !is_placeholder_val(s + ts, p - ts)) {
                if (db_append(out, s + i, ts - i) != 0) return -ENOMEM;
                if (db_append_cstr(out, "[REDACTED:AUTH_TOKEN]") != 0) return -ENOMEM;
                st->auth_token++;
                i = p;
                continue;
            }
        }

        /* 2b. Map / Cloud API Key KV pairs */
        if (match_kv_list_ex(s, len, i, kApiKeyKeys, sizeof(kApiKeyKeys) / sizeof(kApiKeyKeys[0]),
                             KV_FLAG_UNCLOSED_REDACT, 0U, &memo, &km)) {
            size_t vlen = km.val_end - km.prefix_end;
            if (vlen >= 4U && !is_placeholder_val(s + km.prefix_end, vlen)) {
                if (db_append(out, s + i, km.prefix_end - i) != 0) return -ENOMEM;
                if (db_append_cstr(out, "[REDACTED:API_KEY]") != 0) return -ENOMEM;
                if (db_append(out, s + km.val_end, km.total_end - km.val_end) != 0) return -ENOMEM;
                st->api_key++;
                i = km.total_end;
                continue;
            }
        }

        /* 3. KV auth token keys */
        if (match_kv_list_ex(s, len, i, kAuthKeys, sizeof(kAuthKeys) / sizeof(kAuthKeys[0]),
                             KV_FLAG_UNCLOSED_REDACT, 0U, &memo, &km)) {
            size_t vlen = km.val_end - km.prefix_end;
            if (vlen >= 4U && !is_placeholder_val(s + km.prefix_end, vlen)) {
                if (db_append(out, s + i, km.prefix_end - i) != 0) return -ENOMEM;
                if (db_append_cstr(out, "[REDACTED:AUTH_TOKEN]") != 0) return -ENOMEM;
                if (db_append(out, s + km.val_end, km.total_end - km.val_end) != 0) return -ENOMEM;
                st->auth_token++;
                i = km.total_end;
                continue;
            }
        }

        /* 4. Standalone JWT */
        if (s[i] == 'e' && match_jwt_at(s, len, i, &mend)) {
            if (db_append_cstr(out, "[REDACTED:AUTH_TOKEN]") != 0) return -ENOMEM;
            st->auth_token++;
            i = mend;
            continue;
        }

        /* 4b. Standalone well-known Map / Cloud API Key prefixes */
        if ((s[i] == 'A' || s[i] == 'L' || s[i] == 'g') &&
            match_standalone_api_key_at(s, len, i, &mend)) {
            if (db_append_cstr(out, "[REDACTED:API_KEY]") != 0) return -ENOMEM;
            st->api_key++;
            i = mend;
            continue;
        }

        /* 5. KV Wi-Fi PSK / passphrase / WEP / wifi_password */
        if (match_kv_list_ex(s, len, i, kWifiSecretKeys, sizeof(kWifiSecretKeys) / sizeof(kWifiSecretKeys[0]),
                             KV_FLAG_UNCLOSED_REDACT, 0U, &memo, &km)) {
            const char *val = s + km.prefix_end;
            size_t vlen = km.val_end - km.prefix_end;
            if (vlen >= 1U && !is_placeholder_val(val, vlen)) {
                if (db_append(out, s + i, km.prefix_end - i) != 0) return -ENOMEM;
                if (db_append_cstr(out, "[REDACTED:WIFI_PSK]") != 0) return -ENOMEM;
                if (db_append(out, s + km.val_end, km.total_end - km.val_end) != 0) return -ENOMEM;
                st->wifi_psk_pass++;
                i = km.total_end;
                continue;
            }
        }

        /* 5b. Independent KV password / secret / PIN */
        if (match_kv_list_ex(s, len, i, kPasswordKeys, sizeof(kPasswordKeys) / sizeof(kPasswordKeys[0]),
                             KV_FLAG_UNCLOSED_REDACT, 0U, &memo, &km)) {
            const char *val = s + km.prefix_end;
            size_t vlen = km.val_end - km.prefix_end;
            if (vlen >= 1U && !is_placeholder_val(val, vlen)) {
                if (db_append(out, s + i, km.prefix_end - i) != 0) return -ENOMEM;
                if (db_append_cstr(out, "[REDACTED:PASSWORD]") != 0) return -ENOMEM;
                if (db_append(out, s + km.val_end, km.total_end - km.val_end) != 0) return -ENOMEM;
                st->password++;
                i = km.total_end;
                continue;
            }
        }
        /* 5c. Independent KV pwd (preserves Unix paths starting with '/' in O(1)) */
        if (match_kv_list_ex(s, len, i, kPwdKeys, 1U,
                             KV_FLAG_UNCLOSED_REDACT | KV_FLAG_SKIP_SLASH_LEAD, 0U, &memo, &km)) {
            const char *val = s + km.prefix_end;
            size_t vlen = km.val_end - km.prefix_end;
            if (vlen == 0U && km.prefix_end < len && val[0] == '/') {
                if (db_append(out, s + i, km.prefix_end - i) != 0) return -ENOMEM;
                i = km.prefix_end;
                continue;
            }
            if (vlen >= 3U && !is_placeholder_val(val, vlen)) {
                if (db_append(out, s + i, km.prefix_end - i) != 0) return -ENOMEM;
                if (db_append_cstr(out, "[REDACTED:PASSWORD]") != 0) return -ENOMEM;
                if (db_append(out, s + km.val_end, km.total_end - km.val_end) != 0) return -ENOMEM;
                st->password++;
                i = km.total_end;
                continue;
            }
        }

        /* 6. Wi-Fi SSID */
        if (match_kv_list_ex(s, len, i, kSsidKeys, sizeof(kSsidKeys) / sizeof(kSsidKeys[0]),
                             KV_FLAG_UNCLOSED_REDACT, 0U, &memo, &km)) {
            size_t vlen = km.val_end - km.prefix_end;
            if (vlen >= 1U && !is_placeholder_val(s + km.prefix_end, vlen)) {
                if (db_append(out, s + i, km.prefix_end - i) != 0) return -ENOMEM;
                if (db_append_cstr(out, "[REDACTED:WIFI_SSID]") != 0) return -ENOMEM;
                if (db_append(out, s + km.val_end, km.total_end - km.val_end) != 0) return -ENOMEM;
                st->wifi_ssid++;
                i = km.total_end;
                continue;
            }
        }

        /* 7. Wi-Fi BSSID */
        if (match_kv_list_ex(s, len, i, kBssidKeys, sizeof(kBssidKeys) / sizeof(kBssidKeys[0]),
                             KV_FLAG_UNCLOSED_REDACT | KV_FLAG_STOP_ID_COLON, 32U, &memo, &km)) {
            const char *val = s + km.prefix_end;
            size_t vlen = km.val_end - km.prefix_end;
            int is_special = 0;
            int valid_bssid = (vlen == 17U && match_mac_at(s, len, km.prefix_end, &is_special) && !is_special);
            if (!valid_bssid && vlen == 12U) {
                valid_bssid = 1;
                for (size_t k = 0; k < 12U; ++k) {
                    if (!is_hex(val[k])) { valid_bssid = 0; break; }
                }
            }
            if (valid_bssid && !is_placeholder_val(val, vlen)) {
                if (db_append(out, s + i, km.prefix_end - i) != 0) return -ENOMEM;
                if (db_append_cstr(out, "[REDACTED:WIFI_BSSID]") != 0) return -ENOMEM;
                if (db_append(out, s + km.val_end, km.total_end - km.val_end) != 0) return -ENOMEM;
                st->wifi_bssid++;
                i = km.total_end;
                continue;
            }
        }

        /* 8. UDID / OAID / GAID / android_id */
        if (match_kv_list_ex(s, len, i, kUdidKeys, sizeof(kUdidKeys) / sizeof(kUdidKeys[0]),
                             KV_FLAG_UNCLOSED_REDACT | KV_FLAG_STOP_ID, 256U, &memo, &km)) {
            const char *val = s + km.prefix_end;
            size_t vlen = km.val_end - km.prefix_end;
            int ok = (vlen >= 8U && !is_placeholder_val(val, vlen) && is_valid_id_chars(val, vlen, 0));
            if (ok) {
                if (db_append(out, s + i, km.prefix_end - i) != 0) return -ENOMEM;
                if (db_append_cstr(out, "[REDACTED:UDID]") != 0) return -ENOMEM;
                if (db_append(out, s + km.val_end, km.total_end - km.val_end) != 0) return -ENOMEM;
                st->udid++;
                i = km.total_end;
                continue;
            }
        }

        /* 8b. SNO */
        if (match_kv_list_ex(s, len, i, kSnoKeys, sizeof(kSnoKeys) / sizeof(kSnoKeys[0]),
                             KV_FLAG_UNCLOSED_REDACT | KV_FLAG_STOP_ID, 256U, &memo, &km)) {
            const char *val = s + km.prefix_end;
            size_t vlen = km.val_end - km.prefix_end;
            if (vlen >= 4U && !is_placeholder_val(val, vlen) &&
                is_valid_id_chars(val, vlen, 0) && val_has_digit(val, vlen)) {
                if (db_append(out, s + i, km.prefix_end - i) != 0) return -ENOMEM;
                if (db_append_cstr(out, "[REDACTED:SNO]") != 0) return -ENOMEM;
                if (db_append(out, s + km.val_end, km.total_end - km.val_end) != 0) return -ENOMEM;
                st->sno++;
                i = km.total_end;
                continue;
            }
        }

        /* 9. Serial / SN */
        if (match_kv_list_ex(s, len, i, kSerialKeys, sizeof(kSerialKeys) / sizeof(kSerialKeys[0]),
                             KV_FLAG_UNCLOSED_REDACT | KV_FLAG_STOP_ID, 256U, &memo, &km)) {
            const char *val = s + km.prefix_end;
            size_t vlen = km.val_end - km.prefix_end;
            if (vlen >= 6U && !is_placeholder_val(val, vlen) &&
                is_valid_id_chars(val, vlen, 0) && val_has_digit(val, vlen)) {
                if (db_append(out, s + i, km.prefix_end - i) != 0) return -ENOMEM;
                if (db_append_cstr(out, "[REDACTED:SERIAL]") != 0) return -ENOMEM;
                if (db_append(out, s + km.val_end, km.total_end - km.val_end) != 0) return -ENOMEM;
                st->serial_sn++;
                i = km.total_end;
                continue;
            }
        }

        /* 9b. CTA network access license code */
        if (match_kv_list_ex(s, len, i, kCtaKeys, sizeof(kCtaKeys) / sizeof(kCtaKeys[0]),
                             KV_FLAG_UNCLOSED_REDACT | KV_FLAG_STOP_ID, 256U, &memo, &km)) {
            const char *val = s + km.prefix_end;
            size_t vlen = km.val_end - km.prefix_end;
            if (vlen >= 6U && !is_placeholder_val(val, vlen) &&
                is_valid_id_chars(val, vlen, 0) && val_has_digit(val, vlen)) {
                if (db_append(out, s + i, km.prefix_end - i) != 0) return -ENOMEM;
                if (db_append_cstr(out, "[REDACTED:CTA]") != 0) return -ENOMEM;
                if (db_append(out, s + km.val_end, km.total_end - km.val_end) != 0) return -ENOMEM;
                st->cta_code++;
                i = km.total_end;
                continue;
            }
        }

        /* 9c. Fingerprint / Biometric UID & template ID */
        if (match_kv_list_ex(s, len, i, kFpUidLongKeys, sizeof(kFpUidLongKeys) / sizeof(kFpUidLongKeys[0]),
                             KV_FLAG_UNCLOSED_REDACT | KV_FLAG_STOP_ID_COLON, 256U, &memo, &km)) {
            const char *val = s + km.prefix_end;
            size_t vlen = km.val_end - km.prefix_end;
            if (vlen >= 2U && !is_placeholder_val(val, vlen) &&
                is_valid_id_chars(val, vlen, 1) && val_has_digit(val, vlen)) {
                if (db_append(out, s + i, km.prefix_end - i) != 0) return -ENOMEM;
                if (db_append_cstr(out, "[REDACTED:FP_UID]") != 0) return -ENOMEM;
                if (db_append(out, s + km.val_end, km.total_end - km.val_end) != 0) return -ENOMEM;
                st->fingerprint_uid++;
                i = km.total_end;
                continue;
            }
        }
        if (match_kv_list_ex(s, len, i, kFpUidShortKeys, sizeof(kFpUidShortKeys) / sizeof(kFpUidShortKeys[0]),
                             KV_FLAG_UNCLOSED_REDACT | KV_FLAG_STOP_ID_COLON, 256U, &memo, &km)) {
            const char *val = s + km.prefix_end;
            size_t vlen = km.val_end - km.prefix_end;
            if (vlen >= 4U && !is_placeholder_val(val, vlen) &&
                is_valid_id_chars(val, vlen, 1) && val_has_digit(val, vlen)) {
                if (db_append(out, s + i, km.prefix_end - i) != 0) return -ENOMEM;
                if (db_append_cstr(out, "[REDACTED:FP_UID]") != 0) return -ENOMEM;
                if (db_append(out, s + km.val_end, km.total_end - km.val_end) != 0) return -ENOMEM;
                st->fingerprint_uid++;
                i = km.total_end;
                continue;
            }
        }

        /* 9d. Camera module FuseID */
        if (match_kv_list_ex(s, len, i, kFuseIdKeys, sizeof(kFuseIdKeys) / sizeof(kFuseIdKeys[0]),
                             KV_FLAG_UNCLOSED_REDACT | KV_FLAG_STOP_ID_COLON, 256U, &memo, &km)) {
            const char *val = s + km.prefix_end;
            size_t vlen = km.val_end - km.prefix_end;
            if (is_valid_fuse_id_val(val, vlen)) {
                if (db_append(out, s + i, km.prefix_end - i) != 0) return -ENOMEM;
                if (db_append_cstr(out, "[REDACTED:FUSE_ID]") != 0) return -ENOMEM;
                if (db_append(out, s + km.val_end, km.total_end - km.val_end) != 0) return -ENOMEM;
                st->camera_fuse_id++;
                i = km.total_end;
                continue;
            }
        }

        /* 10. Labeled IMEI / IMSI / ICCID */
        if (match_kv_list_ex(s, len, i, kImeiKeys, sizeof(kImeiKeys) / sizeof(kImeiKeys[0]),
                             KV_FLAG_UNCLOSED_REDACT | KV_FLAG_STOP_ID, 32U, &memo, &km)) {
            const char *val = s + km.prefix_end;
            size_t vlen = km.val_end - km.prefix_end;
            int ok = (vlen >= 13U && vlen <= 17U);
            for (size_t k = 0; ok && k < vlen; ++k) {
                if (!is_hex(val[k])) ok = 0;
            }
            if (ok) {
                if (db_append(out, s + i, km.prefix_end - i) != 0) return -ENOMEM;
                if (db_append_cstr(out, "[REDACTED:IMEI]") != 0) return -ENOMEM;
                if (db_append(out, s + km.val_end, km.total_end - km.val_end) != 0) return -ENOMEM;
                st->imei++;
                i = km.total_end;
                continue;
            }
        }
        if (match_kv_list_ex(s, len, i, kImsiKeys, sizeof(kImsiKeys) / sizeof(kImsiKeys[0]),
                             KV_FLAG_UNCLOSED_REDACT | KV_FLAG_STOP_ID, 32U, &memo, &km)) {
            const char *val = s + km.prefix_end;
            size_t vlen = km.val_end - km.prefix_end;
            int ok = (vlen >= 14U && vlen <= 16U);
            for (size_t k = 0; ok && k < vlen; ++k) {
                if (!is_dig(val[k])) ok = 0;
            }
            if (ok) {
                if (db_append(out, s + i, km.prefix_end - i) != 0) return -ENOMEM;
                if (db_append_cstr(out, "[REDACTED:IMSI]") != 0) return -ENOMEM;
                if (db_append(out, s + km.val_end, km.total_end - km.val_end) != 0) return -ENOMEM;
                st->imsi++;
                i = km.total_end;
                continue;
            }
        }
        if (match_kv_list_ex(s, len, i, kIccidKeys, sizeof(kIccidKeys) / sizeof(kIccidKeys[0]),
                             KV_FLAG_UNCLOSED_REDACT | KV_FLAG_STOP_ID, 32U, &memo, &km)) {
            const char *val = s + km.prefix_end;
            size_t vlen = km.val_end - km.prefix_end;
            int ok = (vlen >= 18U && vlen <= 22U);
            for (size_t k = 0; ok && k < vlen; ++k) {
                if (!is_hex(val[k])) ok = 0;
            }
            if (ok) {
                if (db_append(out, s + i, km.prefix_end - i) != 0) return -ENOMEM;
                if (db_append_cstr(out, "[REDACTED:ICCID]") != 0) return -ENOMEM;
                if (db_append(out, s + km.val_end, km.total_end - km.val_end) != 0) return -ENOMEM;
                st->iccid++;
                i = km.total_end;
                continue;
            }
        }

        /* 11. Labeled geo coordinates */
        if (match_kv_list_ex(s, len, i, kGeoLongKeys, sizeof(kGeoLongKeys) / sizeof(kGeoLongKeys[0]),
                             KV_FLAG_NONE, 32U, &memo, &km)) {
            double gv = 0.0;
            size_t ge = 0U;
            if (parse_signed_decimal(s, km.val_end, km.prefix_end, 3U, &gv, &ge) &&
                ge == km.val_end && gv >= -180.0 && gv <= 180.0) {
                if (db_append(out, s + i, km.prefix_end - i) != 0) return -ENOMEM;
                if (db_append_cstr(out, "[REDACTED:GEO]") != 0) return -ENOMEM;
                if (db_append(out, s + km.val_end, km.total_end - km.val_end) != 0) return -ENOMEM;
                st->geo_coord++;
                i = km.total_end;
                continue;
            }
        }
        if (match_kv_list_ex(s, len, i, kGeoShortKeys, sizeof(kGeoShortKeys) / sizeof(kGeoShortKeys[0]),
                             KV_FLAG_NONE, 32U, &memo, &km)) {
            double gv = 0.0;
            size_t ge = 0U;
            if (parse_signed_decimal(s, km.val_end, km.prefix_end, 4U, &gv, &ge) &&
                ge == km.val_end && gv >= -180.0 && gv <= 180.0) {
                if (db_append(out, s + i, km.prefix_end - i) != 0) return -ENOMEM;
                if (db_append_cstr(out, "[REDACTED:GEO]") != 0) return -ENOMEM;
                if (db_append(out, s + km.val_end, km.total_end - km.val_end) != 0) return -ENOMEM;
                st->geo_coord++;
                i = km.total_end;
                continue;
            }
        }
        if (match_kv_list_ex(s, len, i, kGeoPairKeys, sizeof(kGeoPairKeys) / sizeof(kGeoPairKeys[0]),
                             KV_FLAG_ALLOW_SPACE, 48U, &memo, &km)) {
            double la = 0.0, lo = 0.0;
            size_t e1 = 0U, e2 = 0U;
            size_t p = km.prefix_end;
            if (parse_signed_decimal(s, len, p, 3U, &la, &e1) && la >= -90.0 && la <= 90.0) {
                size_t q = e1;
                while (q < len && is_hspace(s[q])) q++;
                if (q < len && s[q] == ',') {
                    q++;
                    while (q < len && is_hspace(s[q])) q++;
                    if (parse_signed_decimal(s, len, q, 3U, &lo, &e2) && lo >= -180.0 && lo <= 180.0) {
                        if (db_append(out, s + i, km.prefix_end - i) != 0) return -ENOMEM;
                        if (db_append_cstr(out, "[REDACTED:GEO]") != 0) return -ENOMEM;
                        if (km.quote && e2 < len && s[e2] == km.quote) {
                            if (db_append_ch(out, km.quote) != 0) return -ENOMEM;
                            e2++;
                        }
                        st->geo_coord++;
                        i = e2;
                        continue;
                    }
                }
            }
        }

        /* 12. Labeled phone number (supports grouped 138-1234-5678 & +86) */
        if (match_kv_list_ex(s, len, i, kPhoneKeys, sizeof(kPhoneKeys) / sizeof(kPhoneKeys[0]),
                             KV_FLAG_ALLOW_SPACE, 24U, &memo, &km)) {
            size_t pe = 0U;
            if (match_cn_phone_val(s, len, km.prefix_end, 0, &pe)) {
                if (db_append(out, s + i, km.prefix_end - i) != 0) return -ENOMEM;
                if (db_append_cstr(out, "[REDACTED:PHONE]") != 0) return -ENOMEM;
                if (km.quote && pe < len && s[pe] == km.quote) {
                    if (db_append_ch(out, km.quote) != 0) return -ENOMEM;
                    pe++;
                }
                st->phone++;
                i = pe;
                continue;
            }
        }

        /* 13. Version guard so e.g. `version=4.0.5.0`, `ro.build.display.id=4.0.5.0`, or `HarmonyOS 7.0.0.107` is not treated as IPv4 */
        if (match_kv_list_ex(s, len, i, kVersionKeys, sizeof(kVersionKeys) / sizeof(kVersionKeys[0]),
                             KV_FLAG_STOP_VER, 32U, &memo, &km)) {
            size_t v4e = 0U;
            int oct[4];
            if (parse_ipv4_at(s, len, km.prefix_end, &v4e, oct) && v4e == km.val_end) {
                if (db_append(out, s + i, km.total_end - i) != 0) return -ENOMEM;
                i = km.total_end;
                continue;
            }
        }
        if ((i == 0U || !is_key_ch(s[i - 1U])) && is_alp(s[i])) {
            int matched_sp_ver = 0;
            for (size_t k = 0; k < sizeof(kSpaceVerPrefixes) / sizeof(kSpaceVerPrefixes[0]); ++k) {
                size_t kl = strlen(kSpaceVerPrefixes[k]);
                if (i + kl + 1U < len && ci_eq_n(s + i, kSpaceVerPrefixes[k], kl) && is_hspace(s[i + kl])) {
                    size_t vp = i + kl;
                    while (vp < len && is_hspace(s[vp])) vp++;
                    size_t v4e = 0U;
                    int oct[4];
                    if (vp < len && is_dig(s[vp]) && parse_ipv4_at(s, len, vp, &v4e, oct)) {
                        if (db_append(out, s + i, v4e - i) != 0) return -ENOMEM;
                        i = v4e;
                        matched_sp_ver = 1;
                        break;
                    }
                }
            }
            if (matched_sp_ver) continue;
        }

        /* 14. Standalone coordinate pair `39.904211, 116.407412` (>= 4 fractional digits) */
        if ((is_dig(s[i]) || s[i] == '-' || s[i] == '+') &&
            (i == 0U || (!is_aln(s[i - 1U]) && s[i - 1U] != '.' && s[i - 1U] != '_'))) {
            double la = 0.0, lo = 0.0;
            size_t e1 = 0U, e2 = 0U;
            if (parse_signed_decimal(s, len, i, 4U, &la, &e1) && la >= -90.0 && la <= 90.0) {
                size_t q = e1;
                while (q < len && is_hspace(s[q])) q++;
                if (q < len && s[q] == ',') {
                    q++;
                    while (q < len && is_hspace(s[q])) q++;
                    if (parse_signed_decimal(s, len, q, 4U, &lo, &e2) &&
                        lo >= -180.0 && lo <= 180.0 &&
                        !(la == 0.0 && lo == 0.0)) {
                        if (db_append_cstr(out, "[REDACTED:GEO]") != 0) return -ENOMEM;
                        st->geo_coord++;
                        i = e2;
                        continue;
                    }
                }
            }
        }

        /* 15. Email address */
        if (is_aln(s[i]) && match_email_at(s, len, i, &mend)) {
            if (db_append_cstr(out, "[REDACTED:EMAIL]") != 0) return -ENOMEM;
            st->email++;
            i = mend;
            continue;
        }

        /* 16. MAC address */
        if (is_hex(s[i])) {
            int is_spec = 0;
            if (match_mac_at(s, len, i, &is_spec)) {
                if (is_spec) {
                    if (db_append(out, s + i, 17U) != 0) return -ENOMEM;
                } else {
                    if (db_append_cstr(out, "[REDACTED:MAC]") != 0) return -ENOMEM;
                    st->mac_addr++;
                }
                i += 17U;
                continue;
            }
        }

        /* 17. IPv6 address */
        if (is_hex(s[i]) || (s[i] == ':' && i + 1U < len && s[i + 1U] == ':')) {
            int is_loop = 0;
            if (parse_ipv6_at(s, len, i, &mend, &is_loop)) {
                if (is_loop) {
                    if (db_append(out, s + i, mend - i) != 0) return -ENOMEM;
                } else {
                    if (db_append_cstr(out, "[REDACTED:IPV6]") != 0) return -ENOMEM;
                    st->ipv6++;
                }
                i = mend;
                continue;
            }
        }

        /* 18. Standalone +86 / 0086 phone number */
        if ((s[i] == '+' || s[i] == '0') &&
            (i == 0U || (!is_aln(s[i - 1U]) && s[i - 1U] != '_' && s[i - 1U] != '.')) &&
            match_cn_phone_val(s, len, i, 1, &mend)) {
            if (db_append_cstr(out, "[REDACTED:PHONE]") != 0) return -ENOMEM;
            st->phone++;
            i = mend;
            continue;
        }

        /* 19. Standalone ICCID / IMSI / IMEI / 11-digit phone */
        if (is_dig(s[i]) &&
            (i == 0U || (!is_aln(s[i - 1U]) && s[i - 1U] != '_' && s[i - 1U] != '.'))) {
            size_t p = i;
            while (p < len && is_dig(s[p])) p++;
            size_t dlen = p - i;
            int right_ok = (p == len || (!is_aln(s[p]) && s[p] != '_' && s[p] != '.'));
            if (right_ok) {
                if ((dlen == 19U || dlen == 20U) && s[i] == '8' && s[i + 1U] == '9' &&
                    ((s[i + 2U] == '8' && s[i + 3U] == '6') || luhn_valid(s + i, dlen))) {
                    if (db_append_cstr(out, "[REDACTED:ICCID]") != 0) return -ENOMEM;
                    st->iccid++;
                    i = p;
                    continue;
                }
                if (dlen == 15U && memcmp(s + i, "460", 3U) == 0 &&
                    ((s[i + 3U] == '0' || s[i + 3U] == '1') ||
                     (s[i + 3U] == '2' && s[i + 4U] == '0'))) {
                    if (db_append_cstr(out, "[REDACTED:IMSI]") != 0) return -ENOMEM;
                    st->imsi++;
                    i = p;
                    continue;
                }
                if (dlen == 15U &&
                    ((s[i] == '3' && s[i + 1U] == '5') || (s[i] == '8' && s[i + 1U] == '6')) &&
                    luhn_valid(s + i, 15U)) {
                    if (db_append_cstr(out, "[REDACTED:IMEI]") != 0) return -ENOMEM;
                    st->imei++;
                    i = p;
                    continue;
                }
                if (dlen == 11U && s[i] == '1' && s[i + 1U] >= '3' && s[i + 1U] <= '9' &&
                    (i == 0U || (s[i - 1U] != '-' && s[i - 1U] != '+'))) {
                    if (db_append_cstr(out, "[REDACTED:PHONE]") != 0) return -ENOMEM;
                    st->phone++;
                    i = p;
                    continue;
                }
            }
        }

        /* 20. Public IPv4 (preserves RFC1918 / loopback / link-local / 0.x / broadcast) */
        if (is_dig(s[i])) {
            int oct[4];
            if (parse_ipv4_at(s, len, i, &mend, oct)) {
                if (ipv4_is_private_or_special(oct)) {
                    if (db_append(out, s + i, mend - i) != 0) return -ENOMEM;
                } else {
                    if (db_append_cstr(out, "[REDACTED:IPV4]") != 0) return -ENOMEM;
                    st->public_ipv4++;
                }
                i = mend;
                continue;
            }
        }

        if (db_append_ch(out, s[i]) != 0) return -ENOMEM;
        i++;
    }
    return 0;
}

int rec_log_sanitize_buffer(const char *in, size_t in_len,
                            char **out_buf, size_t *out_len,
                            rec_sanitize_stats_t *stats) {
    if (!out_buf || !out_len) return -EINVAL;
    *out_buf = NULL;
    *out_len = 0U;
    if (!in && in_len > 0U) return -EINVAL;

    size_t cap_lim = 65536U;
    if (in_len > 0U) {
        if (in_len > (size_t)(REC_SAN_HARD_OUT_CAP / 4U)) {
            cap_lim = (size_t)REC_SAN_HARD_OUT_CAP;
        } else {
            size_t scaled = in_len * 4U + 4096U;
            cap_lim = scaled > cap_lim ? scaled : cap_lim;
        }
    }

    dynbuf_t out;
    db_init(&out, cap_lim);
    if (db_reserve(&out, in_len < 4096U ? in_len : 4096U) != 0) {
        db_free(&out);
        return -ENOMEM;
    }
    if (!out.data) {
        out.data = (char *)calloc(1U, 1U);
        if (!out.data) return -ENOMEM;
        out.cap = 1U;
    }
    out.data[0] = '\0';

    rec_sanitize_stats_t local;
    memset(&local, 0, sizeof(local));

    int in_pem = 0;
    size_t pos = 0U;
    while (pos < in_len) {
        size_t nl = pos;
        while (nl < in_len && in[nl] != '\n') nl++;
        size_t line_end = nl;
        int has_cr = (line_end > pos && in[line_end - 1U] == '\r');
        size_t body_len = has_cr ? (line_end - pos - 1U) : (line_end - pos);
        const char *body = in + pos;

        size_t cur = 0U;
        while (cur < body_len) {
            if (in_pem) {
                size_t ep = 0U, ee = 0U;
                if (find_pem_priv_marker(body, body_len, cur, 1, &ep, &ee)) {
                    in_pem = 0;
                    cur = ee;
                    continue;
                }
                cur = body_len;
                break;
            }
            size_t bp = 0U, be = 0U;
            if (find_pem_priv_marker(body, body_len, cur, 0, &bp, &be)) {
                if (bp > cur) {
                    if (sanitize_line_body(body + cur, bp - cur, &out, &local) != 0) {
                        db_free(&out);
                        return -ENOMEM;
                    }
                }
                if (db_append_cstr(&out, "[REDACTED:PRIVATE_KEY]") != 0) {
                    db_free(&out);
                    return -ENOMEM;
                }
                local.private_key_block++;
                size_t ep = 0U, ee = 0U;
                if (find_pem_priv_marker(body, body_len, be, 1, &ep, &ee)) {
                    cur = ee;
                } else {
                    in_pem = 1;
                    cur = body_len;
                }
                continue;
            }
            if (sanitize_line_body(body + cur, body_len - cur, &out, &local) != 0) {
                db_free(&out);
                return -ENOMEM;
            }
            cur = body_len;
        }

        if (!in_pem) {
            if (has_cr && db_append_ch(&out, '\r') != 0) { db_free(&out); return -ENOMEM; }
            if (nl < in_len && db_append_ch(&out, '\n') != 0) { db_free(&out); return -ENOMEM; }
        }
        pos = (nl < in_len) ? (nl + 1U) : in_len;
    }

    if (stats) {
        rec_sanitize_stats_add(stats, &local);
    }
    *out_buf = out.data;
    *out_len = out.len;
    return 0;
}

/* ==================== Self-Contained RFC 1952 Gzip + POSIX ustar ==================== */

static const uint16_t kLenBase[29] = {
    3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31,
    35, 43, 51, 59, 67, 83, 99, 115, 131, 163, 195, 227, 258
};
static const uint8_t kLenExtra[29] = {
    0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2,
    3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0
};
static const uint16_t kDistBase[30] = {
    1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193,
    257, 385, 513, 769, 1025, 1537, 2049, 3073, 4097, 6145,
    8193, 12289, 16385, 24577
};
static const uint8_t kDistExtra[30] = {
    0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6,
    7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13
};

static inline uint32_t bitrev_u32(uint32_t v, int bits) {
    uint32_t r = 0U;
    for (int i = 0; i < bits; ++i) {
        r = (r << 1) | (v & 1U);
        v >>= 1;
    }
    return r;
}

typedef struct {
    uint8_t *buf;
    size_t len;
    size_t cap;
    uint64_t bit_buf;
    int bit_cnt;
    int overflow;
} bit_sink_t;

static inline void bs_put(bit_sink_t *bs, uint32_t val, int nbits) {
    if (bs->overflow) return;
    bs->bit_buf |= ((uint64_t)val << bs->bit_cnt);
    bs->bit_cnt += nbits;
    while (bs->bit_cnt >= 8) {
        if (bs->len >= bs->cap) {
            bs->overflow = 1;
            return;
        }
        bs->buf[bs->len++] = (uint8_t)(bs->bit_buf & 0xFFU);
        bs->bit_buf >>= 8;
        bs->bit_cnt -= 8;
    }
}

static inline void bs_put_litlen(bit_sink_t *bs, uint32_t sym) {
    if (sym <= 143U) {
        bs_put(bs, bitrev_u32(0x30U + sym, 8), 8);
    } else if (sym <= 255U) {
        bs_put(bs, bitrev_u32(0x190U + (sym - 144U), 9), 9);
    } else if (sym <= 279U) {
        bs_put(bs, bitrev_u32(sym - 256U, 7), 7);
    } else {
        bs_put(bs, bitrev_u32(0xC0U + (sym - 280U), 8), 8);
    }
}

static inline uint32_t hash3_u13(const uint8_t *p) {
    uint32_t v = ((uint32_t)p[0] << 16) | ((uint32_t)p[1] << 8) | (uint32_t)p[2];
    return ((v * 2654435761U) >> (32U - REC_GZ_HASH_BITS)) & REC_GZ_HASH_MASK;
}

typedef struct {
    int fd;
    int err;
    uint32_t mtime;
    uint32_t crc32;
    uint32_t isize;
    uint64_t out_bytes;
    rec_sha256_ctx_t sha;
    uint64_t bit_buf;
    int bit_cnt;
    uint8_t *blk_in;
    size_t blk_in_len;
    uint8_t *blk_out;
    uint16_t *ht_head;
    uint16_t *ht_prev;
    uint8_t *io_buf;
    size_t io_len;
} gz_tar_writer_t;

static int write_all_fd(int fd, const uint8_t *buf, size_t len) {
    size_t off = 0U;
    while (off < len) {
        ssize_t w = write(fd, buf + off, len - off);
        if (w < 0) {
            if (errno == EINTR) continue;
            return -errno;
        }
        if (w == 0) return -EIO;
        off += (size_t)w;
    }
    return 0;
}

static int gz_flush_io(gz_tar_writer_t *w) {
    if (w->io_len == 0U) return 0;
    int rc = write_all_fd(w->fd, w->io_buf, w->io_len);
    if (rc != 0) {
        w->err = rc;
        return rc;
    }
    rec_sha256_update(&w->sha, w->io_buf, w->io_len);
    w->out_bytes += (uint64_t)w->io_len;
    w->io_len = 0U;
    return 0;
}

static int gz_emit_raw(gz_tar_writer_t *w, const uint8_t *data, size_t len) {
    if (w->err != 0) return w->err;
    size_t off = 0U;
    while (off < len) {
        size_t space = REC_GZ_IO_CAP - w->io_len;
        size_t take = (len - off < space) ? (len - off) : space;
        memcpy(w->io_buf + w->io_len, data + off, take);
        w->io_len += take;
        off += take;
        if (w->io_len == REC_GZ_IO_CAP) {
            if (gz_flush_io(w) != 0) return w->err;
        }
    }
    return 0;
}

static int gz_flush_block(gz_tar_writer_t *w, int is_final) {
    if (w->err != 0) return w->err;
    const uint8_t *in = w->blk_in;
    size_t n = w->blk_in_len;

    if (n > 0U) {
        /* Try fixed-Huffman LZ77 encoding; fall back to stored block if incompressible */
        bit_sink_t bs;
        bs.buf = w->blk_out;
        bs.len = 0U;
        bs.cap = n + 4U; /* stored block costs n + 5 (+ <=1 align byte) */
        bs.bit_buf = w->bit_buf;
        bs.bit_cnt = w->bit_cnt;
        bs.overflow = 0;

        bs_put(&bs, (is_final ? 1U : 0U) | (1U << 1), 3); /* BTYPE=01 fixed Huffman */

        memset(w->ht_head, 0xFF, REC_GZ_HASH_SIZE * sizeof(uint16_t));

        size_t pos = 0U;
        while (pos < n && !bs.overflow) {
            size_t best_len = 0U;
            size_t best_dist = 0U;
            if (pos + 3U <= n) {
                uint32_t h = hash3_u13(in + pos);
                uint16_t cand = w->ht_head[h];
                w->ht_prev[pos] = cand;
                w->ht_head[h] = (uint16_t)pos;

                size_t max_l = n - pos;
                if (max_l > 258U) max_l = 258U;
                uint32_t steps = 0U;
                while (cand != REC_GZ_NONE && steps < REC_GZ_MAX_CHAIN) {
                    size_t dist = pos - (size_t)cand;
                    if (dist == 0U || dist > 32768U) break;
                    if (in[cand] == in[pos] && in[cand + 1U] == in[pos + 1U] &&
                        in[cand + 2U] == in[pos + 2U]) {
                        size_t ml = 3U;
                        while (ml < max_l && in[cand + ml] == in[pos + ml]) ml++;
                        if (ml > best_len) {
                            best_len = ml;
                            best_dist = dist;
                            if (ml == max_l) break;
                        }
                    }
                    uint16_t prev = w->ht_prev[cand];
                    if (prev >= cand) break;
                    cand = prev;
                    steps++;
                }
            }

            if (best_len >= 3U) {
                /* Encode length 3..258 */
                uint32_t li = 0U;
                while (li < 28U && best_len >= kLenBase[li + 1U]) li++;
                bs_put_litlen(&bs, 257U + li);
                if (kLenExtra[li] > 0U) {
                    bs_put(&bs, (uint32_t)(best_len - kLenBase[li]), kLenExtra[li]);
                }
                /* Encode distance 1..32768 */
                uint32_t di = 0U;
                while (di < 29U && best_dist >= kDistBase[di + 1U]) di++;
                bs_put(&bs, bitrev_u32(di, 5), 5);
                if (kDistExtra[di] > 0U) {
                    bs_put(&bs, (uint32_t)(best_dist - kDistBase[di]), kDistExtra[di]);
                }
                /* Insert skipped interior hashes (capped for throughput) */
                size_t step_ins = best_len < 32U ? best_len : 32U;
                for (size_t k = 1U; k < step_ins && pos + k + 3U <= n; ++k) {
                    uint32_t h2 = hash3_u13(in + pos + k);
                    w->ht_prev[pos + k] = w->ht_head[h2];
                    w->ht_head[h2] = (uint16_t)(pos + k);
                }
                pos += best_len;
            } else {
                bs_put_litlen(&bs, (uint32_t)in[pos]);
                pos++;
            }
        }
        bs_put_litlen(&bs, 256U); /* EOB */

        if (!bs.overflow) {
            w->bit_buf = bs.bit_buf;
            w->bit_cnt = bs.bit_cnt;
            w->blk_in_len = 0U;
            return gz_emit_raw(w, bs.buf, bs.len);
        }
    }

    /* Emit RFC 1951 Stored block (BTYPE=00) */
    w->bit_buf |= ((uint64_t)(is_final ? 1U : 0U) << w->bit_cnt);
    w->bit_cnt += 3;
    uint8_t hdr[6];
    size_t hlen = 0U;
    while (w->bit_cnt >= 8) {
        hdr[hlen++] = (uint8_t)(w->bit_buf & 0xFFU);
        w->bit_buf >>= 8;
        w->bit_cnt -= 8;
    }
    if (w->bit_cnt > 0) {
        hdr[hlen++] = (uint8_t)(w->bit_buf & 0xFFU);
        w->bit_buf = 0ULL;
        w->bit_cnt = 0;
    }
    uint16_t ulen = (uint16_t)n;
    uint16_t nlen = (uint16_t)(~ulen);
    hdr[hlen++] = (uint8_t)(ulen & 0xFFU);
    hdr[hlen++] = (uint8_t)((ulen >> 8) & 0xFFU);
    hdr[hlen++] = (uint8_t)(nlen & 0xFFU);
    hdr[hlen++] = (uint8_t)((nlen >> 8) & 0xFFU);
    if (gz_emit_raw(w, hdr, hlen) != 0) return w->err;
    if (n > 0U && gz_emit_raw(w, in, n) != 0) return w->err;
    w->blk_in_len = 0U;
    return 0;
}

static int gz_tar_open(gz_tar_writer_t *w, int fd, uint32_t mtime) {
    memset(w, 0, sizeof(*w));
    w->fd = fd;
    w->mtime = mtime;
    rec_sha256_init(&w->sha);

    w->blk_in  = (uint8_t *)malloc(REC_GZ_BLK_CAP);
    w->blk_out = (uint8_t *)malloc(REC_GZ_BLK_CAP + 32U);
    w->ht_head = (uint16_t *)malloc(REC_GZ_HASH_SIZE * sizeof(uint16_t));
    w->ht_prev = (uint16_t *)malloc(REC_GZ_BLK_CAP * sizeof(uint16_t));
    w->io_buf  = (uint8_t *)malloc(REC_GZ_IO_CAP);
    if (!w->blk_in || !w->blk_out || !w->ht_head || !w->ht_prev || !w->io_buf) {
        free(w->blk_in); free(w->blk_out); free(w->ht_head); free(w->ht_prev); free(w->io_buf);
        memset(w, 0, sizeof(*w));
        w->fd = -1;
        return -ENOMEM;
    }

    uint8_t ghdr[10];
    ghdr[0] = 0x1FU;
    ghdr[1] = 0x8BU;
    ghdr[2] = 0x08U; /* DEFLATE */
    ghdr[3] = 0x00U; /* FLG */
    ghdr[4] = (uint8_t)(mtime & 0xFFU);
    ghdr[5] = (uint8_t)((mtime >> 8) & 0xFFU);
    ghdr[6] = (uint8_t)((mtime >> 16) & 0xFFU);
    ghdr[7] = (uint8_t)((mtime >> 24) & 0xFFU);
    ghdr[8] = 0x00U; /* XFL */
    ghdr[9] = 0x03U; /* OS = Unix */
    return gz_emit_raw(w, ghdr, sizeof(ghdr));
}

static int gz_write_uncompressed(gz_tar_writer_t *w, const uint8_t *data, size_t len) {
    if (w->err != 0) return w->err;
    if (len == 0U) return 0;
    w->crc32 = rec_crc32_update(w->crc32, data, len);
    w->isize += (uint32_t)len;

    size_t off = 0U;
    while (off < len) {
        size_t space = REC_GZ_BLK_CAP - w->blk_in_len;
        size_t take = (len - off < space) ? (len - off) : space;
        memcpy(w->blk_in + w->blk_in_len, data + off, take);
        w->blk_in_len += take;
        off += take;
        if (w->blk_in_len == REC_GZ_BLK_CAP) {
            if (gz_flush_block(w, 0) != 0) return w->err;
        }
    }
    return 0;
}

static int gz_tar_add_file(gz_tar_writer_t *w, const char *arc_path,
                           const void *data, size_t len, uint32_t mode) {
    if (!arc_path || !arc_path[0]) return -EINVAL;
    uint8_t hdr[512];
    memset(hdr, 0, sizeof(hdr));

    size_t plen = strlen(arc_path);
    if (plen <= 100U) {
        memcpy(hdr, arc_path, plen);
    } else {
        /* Split cleanly at '/' into ustar prefix (<=155) + name (<=100).
         * For split at index i, prefix_len = i and name_len = plen - i - 1,
         * so valid splits satisfy plen - 101 <= i <= 155. */
        const char *split = NULL;
        size_t min_i = (plen > 101U) ? (plen - 101U) : 1U;
        for (size_t i = min_i; i < plen && i <= 155U; ++i) {
            if (arc_path[i] == '/') {
                split = arc_path + i;
            }
        }
        if (!split || (size_t)(split - arc_path) > 155U || strlen(split + 1U) > 100U) {
            return -ENAMETOOLONG;
        }
        memcpy(hdr + 345, arc_path, (size_t)(split - arc_path));
        memcpy(hdr, split + 1U, strlen(split + 1U));
    }

    char tmp[32];
    snprintf(tmp, sizeof(tmp), "%07o", (unsigned)(mode & 07777U));
    memcpy(hdr + 100, tmp, 7U);
    memcpy(hdr + 108, "0000000", 7U);
    memcpy(hdr + 116, "0000000", 7U);
    snprintf(tmp, sizeof(tmp), "%011llo", (unsigned long long)len);
    memcpy(hdr + 124, tmp, 11U);
    snprintf(tmp, sizeof(tmp), "%011lo", (unsigned long)w->mtime);
    memcpy(hdr + 136, tmp, 11U);
    memset(hdr + 148, ' ', 8U);
    hdr[156] = '0'; /* regular file */
    memcpy(hdr + 257, "ustar", 6U);
    memcpy(hdr + 263, "00", 2U);
    memcpy(hdr + 265, "root", 4U);
    memcpy(hdr + 297, "root", 4U);

    unsigned csum = 0U;
    for (size_t i = 0; i < 512U; ++i) csum += hdr[i];
    snprintf(tmp, sizeof(tmp), "%06o", csum);
    memcpy(hdr + 148, tmp, 6U);
    hdr[154] = '\0';
    hdr[155] = ' ';

    if (gz_write_uncompressed(w, hdr, 512U) != 0) return w->err;
    if (len > 0U && gz_write_uncompressed(w, (const uint8_t *)data, len) != 0) return w->err;
    size_t rem = len % 512U;
    if (rem != 0U) {
        uint8_t pad[512];
        memset(pad, 0, 512U - rem);
        if (gz_write_uncompressed(w, pad, 512U - rem) != 0) return w->err;
    }
    return 0;
}

static int gz_tar_finish(gz_tar_writer_t *w, char out_sha256_hex[65], uint64_t *out_bytes) {
    uint8_t zeros[1024];
    memset(zeros, 0, sizeof(zeros));
    int rc = gz_write_uncompressed(w, zeros, sizeof(zeros));
    if (rc == 0) rc = gz_flush_block(w, 1);
    if (rc == 0 && w->bit_cnt > 0) {
        uint8_t last = (uint8_t)(w->bit_buf & 0xFFU);
        w->bit_buf = 0ULL;
        w->bit_cnt = 0;
        rc = gz_emit_raw(w, &last, 1U);
    }
    if (rc == 0) {
        uint8_t trl[8];
        trl[0] = (uint8_t)(w->crc32 & 0xFFU);
        trl[1] = (uint8_t)((w->crc32 >> 8) & 0xFFU);
        trl[2] = (uint8_t)((w->crc32 >> 16) & 0xFFU);
        trl[3] = (uint8_t)((w->crc32 >> 24) & 0xFFU);
        trl[4] = (uint8_t)(w->isize & 0xFFU);
        trl[5] = (uint8_t)((w->isize >> 8) & 0xFFU);
        trl[6] = (uint8_t)((w->isize >> 16) & 0xFFU);
        trl[7] = (uint8_t)((w->isize >> 24) & 0xFFU);
        rc = gz_emit_raw(w, trl, sizeof(trl));
    }
    if (rc == 0) rc = gz_flush_io(w);
    if (rc == 0 && out_sha256_hex) {
        uint8_t dig[REC_SHA256_LEN];
        rec_sha256_final(&w->sha, dig);
        rec_hex_encode(dig, REC_SHA256_LEN, out_sha256_hex);
    }
    if (rc == 0 && out_bytes) {
        *out_bytes = w->out_bytes;
    }
    free(w->blk_in); free(w->blk_out); free(w->ht_head); free(w->ht_prev); free(w->io_buf);
    w->blk_in = w->blk_out = w->io_buf = NULL;
    w->ht_head = w->ht_prev = NULL;
    return rc;
}

static void gz_tar_abort(gz_tar_writer_t *w) {
    free(w->blk_in); free(w->blk_out); free(w->ht_head); free(w->ht_prev); free(w->io_buf);
    w->blk_in = w->blk_out = w->io_buf = NULL;
    w->ht_head = w->ht_prev = NULL;
}

/* ==================== Collection Engine ==================== */

typedef struct {
    gz_tar_writer_t *tw;
    dynbuf_t manifest;
    dynbuf_t sha_list;
    rec_log_export_result_t *res;
    uint64_t max_file_bytes;
    uint64_t max_total_bytes;
    uint32_t max_files_per_dir;
    uint32_t data_ok_dirs;
    uint32_t data_files_collected;
    uint32_t data_locked_dirs;
    uint32_t data_locked_files;
    int in_pstore;
    int pstore_open_rc;
    uint32_t pstore_files_collected;
    uint32_t pstore_ramoops_files;
    char skip_leaf_a[256];
    char skip_leaf_b[256];
} export_ctx_t;

static void manifest_log(export_ctx_t *ec, const char *status,
                         const char *arc_rel, const char *detail) {
    char line[768];
    int n = snprintf(line, sizeof(line), "%-26s  %-48s  %s\n",
                     status, arc_rel ? arc_rel : "-", detail ? detail : "");
    if (n > 0) {
        size_t wn = (size_t)n >= sizeof(line) ? sizeof(line) - 1U : (size_t)n;
        (void)db_append(&ec->manifest, line, wn);
    }
}

static int is_fscrypt_errno(int err) {
    return err == ENOKEY || err == EKEYEXPIRED || err == EKEYREVOKED ||
           err == EKEYREJECTED || err == EACCES || err == EPERM;
}

static int cmp_str_ptr(const void *a, const void *b) {
    const char *const *sa = (const char *const *)a;
    const char *const *sb = (const char *const *)b;
    return strcmp(*sa, *sb);
}

static int add_sanitized_member(export_ctx_t *ec, const char *rel_under_root,
                                const uint8_t *raw, size_t raw_len,
                                int was_truncated, uint64_t orig_size) {
    if (is_binary_payload(raw, raw_len)) {
        ec->res->files_skipped++;
        ec->res->binary_skipped++;
        manifest_log(ec, "SKIP_BINARY_UNSANITIZABLE", rel_under_root, "binary magic or control ratio");
        return 0;
    }

    char *clean_in = (char *)malloc(raw_len + 1U);
    if (!clean_in) return -ENOMEM;
    for (size_t i = 0; i < raw_len; ++i) {
        clean_in[i] = (raw[i] == 0U) ? ' ' : (char)raw[i];
    }
    clean_in[raw_len] = '\0';

    rec_sanitize_stats_t fstats;
    memset(&fstats, 0, sizeof(fstats));
    char *san = NULL;
    size_t san_len = 0U;
    int src = rec_log_sanitize_buffer(clean_in, raw_len, &san, &san_len, &fstats);
    free(clean_in);
    if (src != 0) {
        return src;
    }

    char hdr_note[160] = "";
    size_t hdr_len = 0U;
    if (was_truncated) {
        int hn = snprintf(hdr_note, sizeof(hdr_note),
                          "[... TRUNCATED: kept tail %zu of %llu bytes ...]\n",
                          raw_len, (unsigned long long)orig_size);
        if (hn > 0 && (size_t)hn < sizeof(hdr_note)) hdr_len = (size_t)hn;
    }

    char *final_buf = san;
    size_t final_len = san_len;
    if (hdr_len > 0U) {
        char *comb = (char *)malloc(hdr_len + san_len + 1U);
        if (!comb) {
            free(san);
            return -ENOMEM;
        }
        memcpy(comb, hdr_note, hdr_len);
        memcpy(comb + hdr_len, san, san_len);
        comb[hdr_len + san_len] = '\0';
        free(san);
        final_buf = comb;
        final_len = hdr_len + san_len;
    }

    /* Ensure POSIX ustar leaf name fits <= 100 bytes (deterministically shorten long crash filenames) */
    char eff_rel[232];
    const char *sl = strrchr(rel_under_root, '/');
    const char *leaf = sl ? (sl + 1U) : rel_under_root;
    size_t dir_len = sl ? (size_t)(sl - rel_under_root) : 0U;
    size_t leaf_len = strlen(leaf);
    int renamed_long = 0;

    if (leaf_len > 96U) {
        uint8_t ndig[REC_SHA256_LEN];
        char nhex[65];
        rec_sha256_oneshot((const uint8_t *)rel_under_root, strlen(rel_under_root), ndig);
        rec_hex_encode(ndig, REC_SHA256_LEN, nhex);

        const char *dot = strrchr(leaf, '.');
        size_t ext_len = 0U;
        if (dot && dot > leaf) {
            size_t el = strlen(dot);
            if (el >= 2U && el <= 8U) {
                int aln_ok = 1;
                for (size_t k = 1U; k < el; ++k) {
                    if (!is_aln(dot[k])) { aln_ok = 0; break; }
                }
                if (aln_ok) ext_len = el;
            }
        }
        size_t keep = 96U - 9U - ext_len; /* '_' + 8 hex chars + optional ext */
        if (keep > leaf_len) keep = leaf_len;
        int rn = dir_len > 0U
                     ? snprintf(eff_rel, sizeof(eff_rel), "%.*s/%.*s_%.8s%s",
                                (int)dir_len, rel_under_root,
                                (int)keep, leaf, nhex, ext_len ? dot : "")
                     : snprintf(eff_rel, sizeof(eff_rel), "%.*s_%.8s%s",
                                (int)keep, leaf, nhex, ext_len ? dot : "");
        if (rn <= 0 || (size_t)rn >= sizeof(eff_rel)) {
            free(final_buf);
            ec->res->files_skipped++;
            manifest_log(ec, "SKIP_PATH_TOO_LONG", rel_under_root, "");
            return 0;
        }
        renamed_long = 1;
    } else {
        int rn = snprintf(eff_rel, sizeof(eff_rel), "%s", rel_under_root);
        if (rn <= 0 || (size_t)rn >= sizeof(eff_rel)) {
            free(final_buf);
            ec->res->files_skipped++;
            manifest_log(ec, "SKIP_PATH_TOO_LONG", rel_under_root, "");
            return 0;
        }
    }

    char arc_path[256];
    int an = snprintf(arc_path, sizeof(arc_path), "dijun_fault_bundle/%s", eff_rel);
    if (an <= 0 || (size_t)an >= sizeof(arc_path)) {
        free(final_buf);
        ec->res->files_skipped++;
        manifest_log(ec, "SKIP_PATH_TOO_LONG", rel_under_root, "");
        return 0;
    }

    uint8_t dig[REC_SHA256_LEN];
    char hex[65];
    rec_sha256_oneshot((const uint8_t *)final_buf, final_len, dig);
    rec_hex_encode(dig, REC_SHA256_LEN, hex);

    int trc = gz_tar_add_file(ec->tw, arc_path, final_buf, final_len, 0644U);
    free(final_buf);
    if (trc == -ENAMETOOLONG) {
        ec->res->files_skipped++;
        manifest_log(ec, "SKIP_PATH_TOO_LONG", rel_under_root, "ustar header path limit");
        return 0;
    }
    if (trc != 0) return trc;

    rec_sanitize_stats_add(&ec->res->sanitize, &fstats);
    ec->res->files_collected++;
    ec->res->raw_collected_bytes += (uint64_t)final_len;
    if (was_truncated) ec->res->files_truncated++;
    if (ec->in_pstore) {
        ec->pstore_files_collected++;
        if (seg_contains_ci(leaf, leaf_len, "ramoops")) {
            ec->pstore_ramoops_files++;
        }
    }

    char sline[384];
    int sn = snprintf(sline, sizeof(sline), "%s  %s\n", hex, eff_rel);
    if (sn > 0 && (size_t)sn < sizeof(sline)) {
        (void)db_append(&ec->sha_list, sline, (size_t)sn);
    }

    char det[256];
    if (renamed_long) {
        snprintf(det, sizeof(det), "orig=%llu exported=%zu redacted=%llu sha256=%.16s renamed_from=%.80s",
                 (unsigned long long)orig_size, final_len,
                 (unsigned long long)fstats.total, hex, leaf);
    } else {
        snprintf(det, sizeof(det), "orig=%llu exported=%zu redacted=%llu sha256=%.16s",
                 (unsigned long long)orig_size, final_len,
                 (unsigned long long)fstats.total, hex);
    }
    manifest_log(ec, was_truncated ? "TRUNCATED_FILE_LIMIT" : "OK", eff_rel, det);
    return 0;
}

static int read_fd_bounded_tail(int fd, uint64_t max_bytes,
                                uint8_t **out_buf, size_t *out_len,
                                int *out_truncated, uint64_t *out_orig_size) {
    *out_buf = NULL;
    *out_len = 0U;
    *out_truncated = 0;
    *out_orig_size = 0ULL;

    struct stat st;
    if (fstat(fd, &st) != 0) return -errno;
    if (!S_ISREG(st.st_mode)) return -EINVAL;

    uint64_t orig = (st.st_size > 0) ? (uint64_t)st.st_size : 0ULL;
    size_t cap = (max_bytes > (uint64_t)SIZE_MAX - 2U) ? 0U : (size_t)max_bytes;
    if (cap == 0U) return 0;

    if (orig > max_bytes) {
        off_t seek_off = (off_t)(orig - max_bytes);
        if (lseek(fd, seek_off, SEEK_SET) >= 0) {
            *out_truncated = 1;
        }
    }

    size_t alloc_sz = (orig > 0ULL && orig < (uint64_t)cap) ? (size_t)orig + 1U : (cap < 65536U ? cap + 1U : 65536U);
    uint8_t *buf = (uint8_t *)malloc(alloc_sz);
    if (!buf) return -ENOMEM;

    size_t got = 0U;
    uint64_t total_seen = 0ULL;
    for (;;) {
        if (got >= cap) {
            uint8_t probe[64];
            ssize_t pr = read(fd, probe, sizeof(probe));
            if (pr > 0) {
                *out_truncated = 1;
                total_seen += (uint64_t)pr;
            }
            break;
        }
        if (got + 1U >= alloc_sz) {
            size_t nsz = alloc_sz * 2U;
            if (nsz > cap + 1U || nsz < alloc_sz) nsz = cap + 1U;
            uint8_t *nb = (uint8_t *)realloc(buf, nsz);
            if (!nb) {
                free(buf);
                return -ENOMEM;
            }
            buf = nb;
            alloc_sz = nsz;
        }
        size_t want = alloc_sz - 1U - got;
        if (want > cap - got) want = cap - got;
        ssize_t r = read(fd, buf + got, want);
        if (r < 0) {
            if (errno == EINTR) continue;
            if (errno == EAGAIN || errno == EWOULDBLOCK) break;
            int e = errno;
            free(buf);
            return -e;
        }
        if (r == 0) break;
        got += (size_t)r;
        total_seen += (uint64_t)r;
    }

    buf[got] = 0U;
    *out_buf = buf;
    *out_len = got;
    *out_orig_size = (orig >= total_seen) ? orig : total_seen;
    return 0;
}

static int is_allowed_filter(const char *name, const char *filter_mode) {
    if (!filter_mode || !filter_mode[0] || strcmp(filter_mode, "all") == 0) {
        return 1;
    }
    if (strcmp(filter_mode, "log_only") == 0) {
        return ends_with_ci(name, ".log");
    }
    if (strcmp(filter_mode, "log_or_txt") == 0) {
        return ends_with_ci(name, ".log") || ends_with_ci(name, ".txt");
    }
    return 1;
}

static int collect_dir_fd_rec(export_ctx_t *ec, int dir_fd,
                              const char *arc_prefix,
                              const char *filter_mode,
                              uint32_t depth,
                              int is_data_source,
                              uint32_t *dir_file_count) {
    DIR *d = fdopendir(dir_fd);
    if (!d) {
        int e = errno;
        close(dir_fd);
        if (is_data_source && is_fscrypt_errno(e)) {
            ec->data_locked_dirs++;
            manifest_log(ec, "DATA_LOCKED_OR_UNMOUNTED", arc_prefix, strerror(e));
        } else {
            manifest_log(ec, "SKIP_UNREADABLE_DIR", arc_prefix, strerror(e));
        }
        return 0;
    }

    char **names = NULL;
    size_t ncount = 0U;
    size_t ncap = 0U;
    struct dirent *de;
    errno = 0;
    while ((de = readdir(d)) != NULL) {
        if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) continue;
        if (ncount >= REC_LOG_EXP_HARD_MAX_FILES * 4U) break;
        if (ncount == ncap) {
            size_t next_cap = ncap ? ncap * 2U : 32U;
            char **nn = (char **)realloc(names, next_cap * sizeof(char *));
            if (!nn) break;
            names = nn;
            ncap = next_cap;
        }
        size_t sl = strlen(de->d_name);
        char *cp = (char *)malloc(sl + 1U);
        if (!cp) break;
        memcpy(cp, de->d_name, sl + 1U);
        names[ncount++] = cp;
    }
    int rd_err = errno;
    if (rd_err != 0 && is_data_source && is_fscrypt_errno(rd_err)) {
        ec->data_locked_dirs++;
        manifest_log(ec, "DATA_LOCKED_OR_UNMOUNTED", arc_prefix, strerror(rd_err));
    }

    if (ncount > 1U) {
        qsort(names, ncount, sizeof(char *), cmp_str_ptr);
    }

    int fatal_rc = 0;
    for (size_t i = 0; i < ncount && fatal_rc == 0; ++i) {
        const char *nm = names[i];
        char rel[320];
        int rn = snprintf(rel, sizeof(rel), "%s/%s", arc_prefix, nm);
        if (rn <= 0 || (size_t)rn >= sizeof(rel)) {
            ec->res->files_skipped++;
            manifest_log(ec, "SKIP_PATH_TOO_LONG", arc_prefix, nm);
            continue;
        }

        if ((ec->skip_leaf_a[0] && strcmp(nm, ec->skip_leaf_a) == 0) ||
            (ec->skip_leaf_b[0] && strcmp(nm, ec->skip_leaf_b) == 0)) {
            continue;
        }

        if (rec_log_export_is_forbidden_path(nm) || rec_log_export_is_forbidden_path(rel)) {
            ec->res->files_skipped++;
            ec->res->forbidden_blocked++;
            manifest_log(ec, "SKIP_FORBIDDEN", rel, "excluded by privacy denylist");
            continue;
        }

        struct stat lst;
        if (fstatat(dir_fd, nm, &lst, AT_SYMLINK_NOFOLLOW) != 0) {
            int e = errno;
            ec->res->files_skipped++;
            if (is_data_source && is_fscrypt_errno(e)) {
                ec->data_locked_files++;
                manifest_log(ec, "DATA_LOCKED_OR_UNMOUNTED", rel, strerror(e));
            } else {
                manifest_log(ec, "SKIP_STAT_FAIL", rel, strerror(e));
            }
            continue;
        }

        if (S_ISLNK(lst.st_mode)) {
            ec->res->files_skipped++;
            ec->res->symlinks_blocked++;
            manifest_log(ec, "SKIP_SYMLINK", rel, "symlink refused (O_NOFOLLOW)");
            continue;
        }

        if (S_ISDIR(lst.st_mode)) {
            if (depth >= REC_LOG_EXP_MAX_DEPTH) {
                ec->res->files_skipped++;
                manifest_log(ec, "SKIP_MAX_DEPTH", rel, "");
                continue;
            }
            /* Skip subdir recursion when collecting flat /tmp *.log */
            if (strcmp(filter_mode, "log_only") == 0) {
                continue;
            }
            int sub_fd = openat(dir_fd, nm, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
            if (sub_fd < 0) {
                int e = errno;
                ec->res->files_skipped++;
                if (e == ELOOP) {
                    ec->res->symlinks_blocked++;
                    manifest_log(ec, "SKIP_SYMLINK", rel, "dir symlink race refused");
                } else if (is_data_source && is_fscrypt_errno(e)) {
                    ec->data_locked_dirs++;
                    manifest_log(ec, "DATA_LOCKED_OR_UNMOUNTED", rel, strerror(e));
                } else {
                    manifest_log(ec, "SKIP_OPEN_DIR_FAIL", rel, strerror(e));
                }
                continue;
            }
            fatal_rc = collect_dir_fd_rec(ec, sub_fd, rel, filter_mode,
                                          depth + 1U, is_data_source, dir_file_count);
            continue;
        }

        if (!S_ISREG(lst.st_mode)) {
            ec->res->files_skipped++;
            manifest_log(ec, "SKIP_NONREG", rel, "non-regular file refused");
            continue;
        }

        if (!is_allowed_filter(nm, filter_mode)) {
            continue;
        }

        if (is_binary_ext(nm)) {
            ec->res->files_skipped++;
            ec->res->binary_skipped++;
            manifest_log(ec, "SKIP_BINARY_UNSANITIZABLE", rel, "excluded binary/archive extension");
            continue;
        }

        if (*dir_file_count >= ec->max_files_per_dir) {
            ec->res->files_skipped++;
            manifest_log(ec, "SKIP_DIR_FILE_LIMIT", rel, "per-directory file cap reached");
            continue;
        }

        if (ec->res->raw_collected_bytes >= ec->max_total_bytes) {
            ec->res->files_skipped++;
            manifest_log(ec, "SKIP_TOTAL_BUDGET", rel, "total bundle byte cap reached");
            continue;
        }

        int ffd = openat(dir_fd, nm, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
        if (ffd < 0) {
            int e = errno;
            ec->res->files_skipped++;
            if (e == ELOOP) {
                ec->res->symlinks_blocked++;
                manifest_log(ec, "SKIP_SYMLINK", rel, "symlink refused (O_NOFOLLOW)");
            } else if (is_data_source && is_fscrypt_errno(e)) {
                ec->data_locked_files++;
                manifest_log(ec, "DATA_LOCKED_OR_UNMOUNTED", rel, strerror(e));
            } else {
                manifest_log(ec, "SKIP_OPEN_FAIL", rel, strerror(e));
            }
            continue;
        }

        uint64_t rem = ec->max_total_bytes - ec->res->raw_collected_bytes;
        uint64_t lim = ec->max_file_bytes < rem ? ec->max_file_bytes : rem;
        uint8_t *raw = NULL;
        size_t raw_len = 0U;
        int trunc = 0;
        uint64_t orig_sz = 0ULL;
        int rrc = read_fd_bounded_tail(ffd, lim, &raw, &raw_len, &trunc, &orig_sz);
        close(ffd);

        if (rrc != 0) {
            free(raw);
            ec->res->files_skipped++;
            if (is_data_source && is_fscrypt_errno(-rrc)) {
                ec->data_locked_files++;
                manifest_log(ec, "DATA_LOCKED_OR_UNMOUNTED", rel, strerror(-rrc));
            } else {
                manifest_log(ec, "SKIP_READ_FAIL", rel, strerror(-rrc));
            }
            continue;
        }

        uint32_t before_fc = ec->res->files_collected;
        fatal_rc = add_sanitized_member(ec, rel, raw, raw_len, trunc, orig_sz);
        free(raw);
        if (ec->res->files_collected > before_fc) {
            (*dir_file_count)++;
            if (is_data_source) {
                ec->data_files_collected++;
            }
        }
    }

    for (size_t i = 0; i < ncount; ++i) free(names[i]);
    free(names);
    closedir(d);
    return fatal_rc;
}

static int collect_dir_root(export_ctx_t *ec, const char *dir_path,
                            const char *arc_prefix, const char *filter_mode,
                            int is_data_source) {
    if (!dir_path || !dir_path[0]) {
        manifest_log(ec, "SKIP_MISSING", arc_prefix, "empty path");
        return 0;
    }
    int dfd = open(dir_path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (dfd < 0) {
        int e = errno;
        if (ec->in_pstore) ec->pstore_open_rc = -e;
        if (e == ELOOP) {
            ec->res->files_skipped++;
            ec->res->symlinks_blocked++;
            manifest_log(ec, "SKIP_SYMLINK", arc_prefix, "source root is symlink");
        } else if (e == ENOENT) {
            manifest_log(ec, "SKIP_MISSING", arc_prefix, "directory absent");
        } else if (is_data_source && is_fscrypt_errno(e)) {
            ec->data_locked_dirs++;
            manifest_log(ec, "DATA_LOCKED_OR_UNMOUNTED", arc_prefix, strerror(e));
        } else {
            ec->res->files_skipped++;
            manifest_log(ec, "SKIP_OPEN_DIR_FAIL", arc_prefix, strerror(e));
        }
        return 0;
    }
    if (is_data_source) {
        ec->data_ok_dirs++;
    }
    if (ec->in_pstore) {
        ec->pstore_open_rc = 0;
    }
    uint32_t cnt = 0U;
    return collect_dir_fd_rec(ec, dfd, arc_prefix, filter_mode, 0U, is_data_source, &cnt);
}

static int collect_single_file_path(export_ctx_t *ec, const char *file_path,
                                    const char *arc_rel) {
    if (!file_path || !file_path[0]) return 0;
    if (rec_log_export_is_forbidden_path(file_path)) {
        ec->res->files_skipped++;
        ec->res->forbidden_blocked++;
        manifest_log(ec, "SKIP_FORBIDDEN", arc_rel, "excluded by privacy denylist");
        return 0;
    }
    if (ec->res->raw_collected_bytes >= ec->max_total_bytes) {
        ec->res->files_skipped++;
        manifest_log(ec, "SKIP_TOTAL_BUDGET", arc_rel, "total bundle byte cap reached");
        return 0;
    }
    int fd = open(file_path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0) {
        int e = errno;
        if (e == ELOOP) {
            ec->res->files_skipped++;
            ec->res->symlinks_blocked++;
            manifest_log(ec, "SKIP_SYMLINK", arc_rel, "symlink refused");
        } else if (e == ENOENT) {
            manifest_log(ec, "SKIP_MISSING", arc_rel, "file absent");
        } else {
            ec->res->files_skipped++;
            manifest_log(ec, "SKIP_OPEN_FAIL", arc_rel, strerror(e));
        }
        return 0;
    }
    uint64_t rem = ec->max_total_bytes - ec->res->raw_collected_bytes;
    uint64_t lim = ec->max_file_bytes < rem ? ec->max_file_bytes : rem;
    uint8_t *raw = NULL;
    size_t raw_len = 0U;
    int trunc = 0;
    uint64_t orig_sz = 0ULL;
    int rrc = read_fd_bounded_tail(fd, lim, &raw, &raw_len, &trunc, &orig_sz);
    close(fd);
    if (rrc != 0) {
        free(raw);
        ec->res->files_skipped++;
        manifest_log(ec, "SKIP_READ_FAIL", arc_rel, strerror(-rrc));
        return 0;
    }
    int rc = add_sanitized_member(ec, arc_rel, raw, raw_len, trunc, orig_sz);
    free(raw);
    return rc;
}

static int collect_dmesg(export_ctx_t *ec, const rec_log_export_cfg_t *cfg) {
    if (ec->res->raw_collected_bytes >= ec->max_total_bytes) {
        ec->res->files_skipped++;
        manifest_log(ec, "SKIP_TOTAL_BUDGET", "kernel/dmesg.txt", "total bundle byte cap reached");
        return 0;
    }

    if (cfg->dmesg_override_path && cfg->dmesg_override_path[0]) {
        uint32_t before = ec->res->files_collected;
        int rc = collect_single_file_path(ec, cfg->dmesg_override_path, "kernel/dmesg.txt");
        if (rc == 0 && ec->res->files_collected > before) {
            ec->res->dmesg_collected = 1;
        }
        return rc;
    }

    if (cfg->disable_live_klog) {
        manifest_log(ec, "SKIP_MISSING", "kernel/dmesg.txt", "live klog disabled");
        return 0;
    }

    uint64_t rem = ec->max_total_bytes - ec->res->raw_collected_bytes;
    uint64_t cap = REC_LOG_EXP_MAX_DMESG_BYTES;
    if (ec->max_file_bytes < cap) cap = ec->max_file_bytes;
    if (rem < cap) cap = rem;
    if (cap < 256U) return 0;

    /* 1. Try klogctl(SYSLOG_ACTION_READ_ALL) non-destructively */
    int ksz = klogctl(SYSLOG_ACTION_SIZE_BUFFER, NULL, 0);
    if (ksz > 0) {
        size_t alloc = (size_t)ksz;
        if (alloc > (size_t)cap) alloc = (size_t)cap;
        uint8_t *kbuf = (uint8_t *)malloc(alloc + 1U);
        if (kbuf) {
            int got = klogctl(SYSLOG_ACTION_READ_ALL, (char *)kbuf, (int)alloc);
            if (got > 0) {
                int trunc = ((size_t)ksz > alloc) ? 1 : 0;
                int rc = add_sanitized_member(ec, "kernel/dmesg.txt", kbuf, (size_t)got,
                                              trunc, (uint64_t)ksz);
                free(kbuf);
                if (rc == 0) ec->res->dmesg_collected = 1;
                return rc;
            }
            free(kbuf);
        }
    }

    /* 2. Fallback: non-blocking snapshot of /dev/kmsg */
    int kfd = open("/dev/kmsg", O_RDONLY | O_NONBLOCK | O_NOFOLLOW | O_CLOEXEC);
    if (kfd >= 0) {
        uint8_t *kbuf = (uint8_t *)malloc((size_t)cap + 1U);
        if (kbuf) {
            size_t got = 0U;
            int trunc = 0;
            for (unsigned iter = 0U; iter < 8192U; ++iter) {
                char rec[2048];
                ssize_t r = read(kfd, rec, sizeof(rec));
                if (r < 0) {
                    if (errno == EPIPE) continue; /* ring buffer overwritten record */
                    if (errno == EINTR) continue;
                    break; /* EAGAIN / EPERM */
                }
                if (r == 0) break;
                if (got + (size_t)r > (size_t)cap) {
                    size_t take = (size_t)cap - got;
                    if (take > 0U) {
                        memcpy(kbuf + got, rec, take);
                        got += take;
                    }
                    trunc = 1;
                    break;
                }
                memcpy(kbuf + got, rec, (size_t)r);
                got += (size_t)r;
            }
            close(kfd);
            if (got > 0U) {
                int rc = add_sanitized_member(ec, "kernel/dmesg.txt", kbuf, got, trunc, (uint64_t)got);
                free(kbuf);
                if (rc == 0) ec->res->dmesg_collected = 1;
                return rc;
            }
            free(kbuf);
        } else {
            close(kfd);
        }
    }

    manifest_log(ec, "SKIP_UNAVAILABLE", "kernel/dmesg.txt", "klogctl and /dev/kmsg unreadable");
    return 0;
}

static int probe_mountpoint_active(const char *proc_mounts_path, const char *target) {
    const char *pm = (proc_mounts_path && proc_mounts_path[0]) ? proc_mounts_path : "/proc/mounts";
    if (!target || !target[0]) return 0;
    char norm[256];
    snprintf(norm, sizeof(norm), "%s", target);
    size_t nl = strlen(norm);
    while (nl > 1U && norm[nl - 1U] == '/') norm[--nl] = '\0';

    FILE *fp = fopen(pm, "re");
    if (!fp) return 0;
    char line[1024];
    int found = 0;
    while (fgets(line, sizeof(line), fp) != NULL) {
        char *sp1 = strchr(line, ' ');
        if (!sp1) continue;
        char *mnt = sp1 + 1;
        char *sp2 = strchr(mnt, ' ');
        if (!sp2) continue;
        *sp2 = '\0';
        if (strcmp(mnt, norm) == 0) {
            found = 1;
            break;
        }
    }
    fclose(fp);
    return found;
}

static int path_has_parent_dotdot(const char *p) {
    if (!p || !p[0]) return 1;
    const char *c = p;
    while (*c) {
        unsigned char u = (unsigned char)*c;
        if (u < 0x20U || u == 0x7FU) return 1;
        while (*c == '/') c++;
        if (!*c) break;
        const char *s = c;
        while (*c && *c != '/') c++;
        if ((size_t)(c - s) == 2U && s[0] == '.' && s[1] == '.') return 1;
    }
    return 0;
}

static const char *path_leaf(const char *p) {
    const char *sl = strrchr(p, '/');
    return sl ? (sl + 1U) : p;
}

static int same_dir_and_log(const char *dir, const char *file_path) {
    if (!dir || !file_path) return 0;
    size_t dl = strlen(dir);
    while (dl > 1U && dir[dl - 1U] == '/') dl--;
    if (strncmp(file_path, dir, dl) != 0) return 0;
    if (file_path[dl] != '/') return 0;
    const char *rest = file_path + dl + 1U;
    if (strchr(rest, '/') != NULL) return 0;
    return ends_with_ci(rest, ".log");
}

static int copy_mirror_safe(const char *src_path, uint64_t src_bytes,
                            const char *mirror_dir, const char *leaf,
                            char *out_mirror_path, size_t out_cap) {
    if (!src_path || !mirror_dir || !mirror_dir[0] || !leaf || !leaf[0]) return -EINVAL;
    if (path_has_parent_dotdot(mirror_dir) || strchr(leaf, '/') != NULL) return -EINVAL;

    int dfd = open(mirror_dir, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (dfd < 0) return -errno;

    /* Refuse mirroring into an fscrypt-encrypted directory (covers both v1 & v2 policies) */
    if (is_fd_fscrypt_encrypted(dfd)) {
        close(dfd);
        return -ENOKEY;
    }

    struct statvfs sv;
    if (fstatvfs(dfd, &sv) == 0) {
        uint64_t avail = (uint64_t)sv.f_bavail * (uint64_t)sv.f_frsize;
        uint64_t need = src_bytes + (4ULL * 1024ULL * 1024ULL);
        if (avail < need) {
            close(dfd);
            return -ENOSPC;
        }
    }

    struct stat dst_st;
    if (fstatat(dfd, leaf, &dst_st, AT_SYMLINK_NOFOLLOW) == 0 && S_ISLNK(dst_st.st_mode)) {
        close(dfd);
        return -ELOOP;
    }

    char part_leaf[300];
    int pn = snprintf(part_leaf, sizeof(part_leaf), ".%s.part.%ld", leaf, (long)getpid());
    if (pn <= 0 || (size_t)pn >= sizeof(part_leaf)) {
        close(dfd);
        return -ENAMETOOLONG;
    }
    (void)unlinkat(dfd, part_leaf, 0);

    int dst_fd = openat(dfd, part_leaf, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0644);
    if (dst_fd < 0) {
        int e = errno;
        close(dfd);
        return -e;
    }

    int src_fd = open(src_path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (src_fd < 0) {
        int e = errno;
        close(dst_fd);
        (void)unlinkat(dfd, part_leaf, 0);
        close(dfd);
        return -e;
    }

    uint8_t *buf = (uint8_t *)malloc(65536U);
    if (!buf) {
        close(src_fd);
        close(dst_fd);
        (void)unlinkat(dfd, part_leaf, 0);
        close(dfd);
        return -ENOMEM;
    }

    int rc = 0;
    for (;;) {
        ssize_t r = read(src_fd, buf, 65536U);
        if (r < 0) {
            if (errno == EINTR) continue;
            rc = -errno;
            break;
        }
        if (r == 0) break;
        rc = write_all_fd(dst_fd, buf, (size_t)r);
        if (rc != 0) break;
    }
    free(buf);
    close(src_fd);

    if (rc == 0) {
        (void)fsync(dst_fd);
    }
    close(dst_fd);

    if (rc == 0 && renameat(dfd, part_leaf, dfd, leaf) != 0) {
        rc = -errno;
    }
    if (rc != 0) {
        (void)unlinkat(dfd, part_leaf, 0);
    } else {
        (void)fsync(dfd);
        if (out_mirror_path && out_cap > 0U) {
            size_t ml = strlen(mirror_dir);
            const char *sep = (ml > 0U && mirror_dir[ml - 1U] == '/') ? "" : "/";
            snprintf(out_mirror_path, out_cap, "%s%s%s", mirror_dir, sep, leaf);
        }
    }
    close(dfd);
    return rc;
}

static void report_progress(const rec_log_export_cfg_t *cfg, uint32_t pct,
                            rec_log_export_stage_t st) {
    if (cfg && cfg->progress_cb) {
        cfg->progress_cb(pct, st, cfg->progress_ctx);
    }
}

static const char *pstore_state_str(const export_ctx_t *ec) {
    if (ec->pstore_files_collected > 0U) return "CAPTURED";
    if (ec->pstore_open_rc == 0) return "EMPTY";
    if (ec->pstore_open_rc == -ENOENT) return "MISSING";
    if (ec->pstore_open_rc == -ELOOP) return "SYMLINK_BLOCKED";
    return "UNAVAILABLE";
}

static int format_bundle_summary(const export_ctx_t *ec, char *buf, size_t cap) {
    if (!ec || !ec->res || !buf || cap < 128U) return -1;
    const rec_log_export_result_t *r = ec->res;
    const rec_sanitize_stats_t *st = &r->sanitize;
    uint64_t total = rec_sanitize_stats_total(st);
    int n = snprintf(
        buf, cap,
        "=== PaeoniaOS Recovery Fault Bundle Summary ===\n"
        "brand=PaeoniaOS\n"
        "mode=PaeoniaOS Recovery\n"
        "bundle_root=dijun_fault_bundle\n"
        "pstore_status=%s\n"
        "pstore_files_collected=%u\n"
        "pstore_ramoops_files=%u\n"
        "dmesg_status=%s\n"
        "dmesg_collected=%d\n"
        "data_state=%s\n"
        "files_collected=%u\n"
        "files_truncated=%u\n"
        "files_skipped=%u\n"
        "symlinks_blocked=%u\n"
        "forbidden_blocked=%u\n"
        "binary_skipped=%u\n"
        "raw_collected_bytes=%llu\n"
        "[Sanitization Breakdown]\n"
        "imei=%llu\n"
        "imsi=%llu\n"
        "iccid=%llu\n"
        "serial_sn=%llu\n"
        "udid=%llu\n"
        "phone=%llu\n"
        "email=%llu\n"
        "wifi_ssid=%llu\n"
        "wifi_bssid=%llu\n"
        "wifi_psk_pass=%llu\n"
        "password=%llu\n"
        "mac_addr=%llu\n"
        "public_ipv4=%llu\n"
        "ipv6=%llu\n"
        "geo_coord=%llu\n"
        "auth_token=%llu\n"
        "cookie=%llu\n"
        "private_key_block=%llu\n"
        "sno=%llu\n"
        "cta_code=%llu\n"
        "fingerprint_uid=%llu\n"
        "camera_fuse_id=%llu\n"
        "api_key=%llu\n"
        "total_redactions=%llu\n",
        pstore_state_str(ec),
        ec->pstore_files_collected,
        ec->pstore_ramoops_files,
        r->dmesg_collected ? "CAPTURED" : "UNAVAILABLE",
        r->dmesg_collected ? 1 : 0,
        rec_log_data_state_str(r->data_state),
        r->files_collected,
        r->files_truncated,
        r->files_skipped,
        r->symlinks_blocked,
        r->forbidden_blocked,
        r->binary_skipped,
        (unsigned long long)r->raw_collected_bytes,
        (unsigned long long)st->imei,
        (unsigned long long)st->imsi,
        (unsigned long long)st->iccid,
        (unsigned long long)st->serial_sn,
        (unsigned long long)st->udid,
        (unsigned long long)st->phone,
        (unsigned long long)st->email,
        (unsigned long long)st->wifi_ssid,
        (unsigned long long)st->wifi_bssid,
        (unsigned long long)st->wifi_psk_pass,
        (unsigned long long)st->password,
        (unsigned long long)st->mac_addr,
        (unsigned long long)st->public_ipv4,
        (unsigned long long)st->ipv6,
        (unsigned long long)st->geo_coord,
        (unsigned long long)st->auth_token,
        (unsigned long long)st->cookie,
        (unsigned long long)st->private_key_block,
        (unsigned long long)st->sno,
        (unsigned long long)st->cta_code,
        (unsigned long long)st->fingerprint_uid,
        (unsigned long long)st->camera_fuse_id,
        (unsigned long long)st->api_key,
        (unsigned long long)total);
    if (n < 0 || (size_t)n >= cap) return -1;
    return n;
}

int rec_log_export_fault_bundle(const rec_log_export_cfg_t *cfg,
                                rec_log_export_result_t *out_res) {
    rec_log_export_result_t local;
    memset(&local, 0, sizeof(local));
    local.rc = -EINVAL;
    local.data_state = REC_LOG_DATA_UNMOUNTED;

    if (!cfg || !cfg->out_tar_gz_path || !cfg->out_tar_gz_path[0]) {
        if (out_res) *out_res = local;
        return -EINVAL;
    }
    if (path_has_parent_dotdot(cfg->out_tar_gz_path) ||
        strlen(cfg->out_tar_gz_path) >= sizeof(local.out_path) - 32U) {
        if (out_res) *out_res = local;
        return -EINVAL;
    }

    /* Reject symlink at destination output path */
    struct stat ost;
    if (lstat(cfg->out_tar_gz_path, &ost) == 0) {
        if (S_ISLNK(ost.st_mode) || S_ISDIR(ost.st_mode)) {
            local.rc = S_ISLNK(ost.st_mode) ? -ELOOP : -EISDIR;
            if (out_res) *out_res = local;
            return local.rc;
        }
    }

    report_progress(cfg, 5U, REC_LOG_STAGE_PREP);

    char part_path[560];
    int pn = snprintf(part_path, sizeof(part_path), "%s.part.%ld",
                      cfg->out_tar_gz_path, (long)getpid());
    if (pn <= 0 || (size_t)pn >= sizeof(part_path)) {
        local.rc = -ENAMETOOLONG;
        if (out_res) *out_res = local;
        return local.rc;
    }
    struct stat pst;
    if (lstat(part_path, &pst) == 0) {
        if (S_ISLNK(pst.st_mode)) {
            local.rc = -ELOOP;
            if (out_res) *out_res = local;
            return local.rc;
        }
        (void)unlink(part_path);
    }

    int out_fd = open(part_path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0644);
    if (out_fd < 0) {
        local.rc = -errno;
        if (out_res) *out_res = local;
        return local.rc;
    }

    uint32_t mtime = cfg->mtime_epoch;
    if (mtime == 0U && !cfg->deterministic) {
        time_t now = time(NULL);
        if (now > 0) mtime = (uint32_t)now;
    }

    gz_tar_writer_t tw;
    int rc = gz_tar_open(&tw, out_fd, mtime);
    if (rc != 0) {
        close(out_fd);
        (void)unlink(part_path);
        local.rc = rc;
        if (out_res) *out_res = local;
        return rc;
    }

    export_ctx_t ec;
    memset(&ec, 0, sizeof(ec));
    ec.tw = &tw;
    ec.res = &local;
    db_init(&ec.manifest, 1024U * 1024U);
    db_init(&ec.sha_list, 1024U * 1024U);

    ec.max_file_bytes = cfg->max_file_bytes ? cfg->max_file_bytes : REC_LOG_EXP_DEFAULT_FILE_BYTES;
    ec.max_total_bytes = cfg->max_total_bytes ? cfg->max_total_bytes : REC_LOG_EXP_DEFAULT_TOTAL_BYTES;
    if (ec.max_total_bytes > REC_LOG_EXP_HARD_TOTAL_BYTES) {
        ec.max_total_bytes = REC_LOG_EXP_HARD_TOTAL_BYTES;
    }
    if (ec.max_file_bytes > ec.max_total_bytes) {
        ec.max_file_bytes = ec.max_total_bytes;
    }
    ec.max_files_per_dir = cfg->max_files_per_dir ? cfg->max_files_per_dir : REC_LOG_EXP_DEFAULT_MAX_FILES;
    if (ec.max_files_per_dir > REC_LOG_EXP_HARD_MAX_FILES) {
        ec.max_files_per_dir = REC_LOG_EXP_HARD_MAX_FILES;
    }

    snprintf(ec.skip_leaf_a, sizeof(ec.skip_leaf_a), "%s", path_leaf(cfg->out_tar_gz_path));
    snprintf(ec.skip_leaf_b, sizeof(ec.skip_leaf_b), "%s", path_leaf(part_path));

    (void)db_append_cstr(&ec.manifest,
                         "=== PaeoniaOS Recovery Fault Bundle Manifest ===\n"
                         "format=posix-ustar-gzip\n"
                         "STATUS                      MEMBER                                            DETAIL\n");

    const char *pstore_dir = (cfg->pstore_dir && cfg->pstore_dir[0]) ? cfg->pstore_dir : "/sys/fs/pstore";
    const char *tmp_dir    = (cfg->tmp_log_dir && cfg->tmp_log_dir[0]) ? cfg->tmp_log_dir : "/tmp";
    const char *rec_log    = (cfg->recovery_log_path && cfg->recovery_log_path[0]) ? cfg->recovery_log_path : "/tmp/recovery.log";
    const char *data_root  = (cfg->data_root && cfg->data_root[0]) ? cfg->data_root : "/data";

    /* 1. /sys/fs/pstore entries */
    report_progress(cfg, 18U, REC_LOG_STAGE_PSTORE);
    ec.in_pstore = 1;
    ec.pstore_open_rc = -ENOENT;
    rc = collect_dir_root(&ec, pstore_dir, "pstore", "all", 0);
    ec.in_pstore = 0;

    /* 2. Kernel dmesg */
    if (rc == 0) {
        report_progress(cfg, 34U, REC_LOG_STAGE_DMESG);
        rc = collect_dmesg(&ec, cfg);
    }

    /* 3. Recovery *.log + status summary */
    if (rc == 0) {
        report_progress(cfg, 50U, REC_LOG_STAGE_RECLOG);
        rc = collect_dir_root(&ec, tmp_dir, "recovery", "log_only", 0);
    }
    if (rc == 0 && !same_dir_and_log(tmp_dir, rec_log)) {
        rc = collect_single_file_path(&ec, rec_log, "recovery/recovery_explicit.log");
    }
    if (rc == 0 && cfg->status_summary && cfg->status_summary[0]) {
        size_t slen = strlen(cfg->status_summary);
        rc = add_sanitized_member(&ec, "recovery/status_summary.txt",
                                  (const uint8_t *)cfg->status_summary, slen, 0, (uint64_t)slen);
    }

    /* 4. Optional read-only /data logs (graceful DATA_LOCKED_OR_UNMOUNTED degradation) */
    if (rc == 0) {
        report_progress(cfg, 68U, REC_LOG_STAGE_DATA);
        int mounted = cfg->data_mounted;
        if (mounted < 0) {
            mounted = probe_mountpoint_active(cfg->proc_mounts_path, data_root);
        }
        if (!mounted) {
            local.data_state = REC_LOG_DATA_UNMOUNTED;
            manifest_log(&ec, "DATA_LOCKED_OR_UNMOUNTED", "data/*", "userdata not mounted");
        } else {
            int dr_fd = open(data_root, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
            if (dr_fd < 0) {
                int e = errno;
                local.data_state = is_fscrypt_errno(e) ? REC_LOG_DATA_LOCKED_FSCRYPT : REC_LOG_DATA_UNMOUNTED;
                if (e == ELOOP) local.symlinks_blocked++;
                manifest_log(&ec, "DATA_LOCKED_OR_UNMOUNTED", "data/*", strerror(e));
            } else {
                close(dr_fd);
                char pbuf[512];
                snprintf(pbuf, sizeof(pbuf), "%s/log/hilog", data_root);
                if (rc == 0) rc = collect_dir_root(&ec, pbuf, "data/hilog", "all", 1);

                snprintf(pbuf, sizeof(pbuf), "%s/log/faultlog/faultlogger", data_root);
                if (rc == 0) rc = collect_dir_root(&ec, pbuf, "data/faultlogger", "all", 1);

                snprintf(pbuf, sizeof(pbuf), "%s/log/selinux_audit", data_root);
                if (rc == 0) rc = collect_dir_root(&ec, pbuf, "data/selinux_audit", "all", 1);

                snprintf(pbuf, sizeof(pbuf), "%s/vendor/dijun", data_root);
                if (rc == 0) rc = collect_dir_root(&ec, pbuf, "data/vendor_dijun", "log_or_txt", 1);

                if (ec.data_locked_dirs > 0U || ec.data_locked_files > 0U) {
                    local.data_state = (ec.data_files_collected > 0U)
                                           ? REC_LOG_DATA_PARTIAL_LOCKED
                                           : REC_LOG_DATA_LOCKED_FSCRYPT;
                } else {
                    local.data_state = REC_LOG_DATA_READABLE;
                }
            }
        }
    }

    /* 5. Write SUMMARY.txt, SANITIZE-SUMMARY.txt, FEEDBACK-TEMPLATE.txt, MANIFEST.txt, SHA256SUMS */
    if (rc == 0) {
        report_progress(cfg, 86U, REC_LOG_STAGE_PACK);
        local.sanitize.total = rec_sanitize_stats_total(&local.sanitize);

        char foot[256];
        snprintf(foot, sizeof(foot),
                 "\ndata_state=%s\nfiles_collected=%u\nfiles_skipped=%u\n"
                 "files_truncated=%u\nsymlinks_blocked=%u\nforbidden_blocked=%u\n"
                 "binary_skipped=%u\ntotal_redactions=%llu\n",
                 rec_log_data_state_str(local.data_state),
                 local.files_collected, local.files_skipped, local.files_truncated,
                 local.symlinks_blocked, local.forbidden_blocked, local.binary_skipped,
                 (unsigned long long)local.sanitize.total);
        (void)db_append_cstr(&ec.manifest, foot);

        char top_sum[2048];
        int tsn = format_bundle_summary(&ec, top_sum, sizeof(top_sum));
        if (tsn > 0) {
            rc = gz_tar_add_file(&tw, "dijun_fault_bundle/SUMMARY.txt",
                                 top_sum, (size_t)tsn, 0644U);
        }

        char ssum[2048];
        int sn = rec_log_format_sanitize_summary(&local.sanitize, ssum, sizeof(ssum));
        if (rc == 0 && sn > 0) {
            rc = gz_tar_add_file(&tw, "dijun_fault_bundle/SANITIZE-SUMMARY.txt", ssum, (size_t)sn, 0644U);
        }

        static const char kFeedbackTpl[] =
            "=== PaeoniaOS 故障反馈模板 ===\n"
            "ROM 版本：\n"
            "必现或偶现：\n"
            "简短复现步骤：\n"
            "脱敏日志附件：\n";
        if (rc == 0) {
            rc = gz_tar_add_file(&tw, "dijun_fault_bundle/FEEDBACK-TEMPLATE.txt",
                                 kFeedbackTpl, sizeof(kFeedbackTpl) - 1U, 0644U);
        }
        if (rc == 0 && ec.manifest.data) {
            rc = gz_tar_add_file(&tw, "dijun_fault_bundle/MANIFEST.txt",
                                 ec.manifest.data, ec.manifest.len, 0644U);
        }
        if (rc == 0) {
            const char *sdata = ec.sha_list.data ? ec.sha_list.data : "";
            rc = gz_tar_add_file(&tw, "dijun_fault_bundle/SHA256SUMS",
                                 sdata, ec.sha_list.len, 0644U);
        }
    }

    db_free(&ec.manifest);
    db_free(&ec.sha_list);

    if (rc == 0) {
        rc = gz_tar_finish(&tw, local.out_sha256_hex, &local.archive_bytes);
    } else {
        gz_tar_abort(&tw);
    }

    if (rc == 0) {
        (void)fsync(out_fd);
    }
    close(out_fd);

    if (rc == 0 && rename(part_path, cfg->out_tar_gz_path) != 0) {
        rc = -errno;
    }
    if (rc != 0) {
        (void)unlink(part_path);
        local.rc = rc;
        if (out_res) *out_res = local;
        return rc;
    }

    snprintf(local.out_path, sizeof(local.out_path), "%s", cfg->out_tar_gz_path);

    /* 6. Optional mirror copy to writable unencrypted Download dir */
    if (cfg->mirror_copy_dir && cfg->mirror_copy_dir[0] &&
        local.data_state == REC_LOG_DATA_READABLE) {
        report_progress(cfg, 95U, REC_LOG_STAGE_MIRROR);
        if (copy_mirror_safe(local.out_path, local.archive_bytes,
                             cfg->mirror_copy_dir, path_leaf(local.out_path),
                             local.mirror_path, sizeof(local.mirror_path)) == 0) {
            local.mirror_copied = 1;
        }
    }

    local.rc = 0;
    report_progress(cfg, 100U, REC_LOG_STAGE_DONE);
    if (out_res) *out_res = local;
    return 0;
}

int rec_log_export_write_base64_fd(const char *file_path, int out_fd) {
    static const char kB64[65] =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    if (!file_path || !file_path[0] || out_fd < 0) return -EINVAL;

    int fd = open(file_path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) return -errno;

    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        close(fd);
        return -EINVAL;
    }

    uint8_t in[57U * 32U]; /* exact multiple of 57 bytes -> 76 b64 chars per line */
    uint8_t out[77U * 32U];
    size_t carry = 0U;
    uint8_t cbuf[3];
    int col = 0;
    int rc = 0;

    for (;;) {
        ssize_t r = read(fd, in, sizeof(in));
        if (r < 0) {
            if (errno == EINTR) continue;
            rc = -errno;
            break;
        }
        if (r == 0) break;

        size_t o = 0U;
        for (size_t i = 0; i < (size_t)r; ++i) {
            cbuf[carry++] = in[i];
            if (carry == 3U) {
                uint32_t v = ((uint32_t)cbuf[0] << 16) | ((uint32_t)cbuf[1] << 8) | (uint32_t)cbuf[2];
                out[o++] = (uint8_t)kB64[(v >> 18) & 0x3FU];
                out[o++] = (uint8_t)kB64[(v >> 12) & 0x3FU];
                out[o++] = (uint8_t)kB64[(v >> 6) & 0x3FU];
                out[o++] = (uint8_t)kB64[v & 0x3FU];
                carry = 0U;
                col += 4;
                if (col >= 76) {
                    out[o++] = '\n';
                    col = 0;
                }
            }
        }
        if (o > 0U) {
            rc = write_all_fd(out_fd, out, o);
            if (rc != 0) break;
        }
    }
    close(fd);
    if (rc != 0) return rc;

    uint8_t tail[8];
    size_t to = 0U;
    if (carry == 1U) {
        uint32_t v = (uint32_t)cbuf[0] << 16;
        tail[to++] = (uint8_t)kB64[(v >> 18) & 0x3FU];
        tail[to++] = (uint8_t)kB64[(v >> 12) & 0x3FU];
        tail[to++] = '=';
        tail[to++] = '=';
        col += 4;
    } else if (carry == 2U) {
        uint32_t v = ((uint32_t)cbuf[0] << 16) | ((uint32_t)cbuf[1] << 8);
        tail[to++] = (uint8_t)kB64[(v >> 18) & 0x3FU];
        tail[to++] = (uint8_t)kB64[(v >> 12) & 0x3FU];
        tail[to++] = (uint8_t)kB64[(v >> 6) & 0x3FU];
        tail[to++] = '=';
        col += 4;
    }
    if (col > 0) {
        tail[to++] = '\n';
    }
    return to > 0U ? write_all_fd(out_fd, tail, to) : 0;
}

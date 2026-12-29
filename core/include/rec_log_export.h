/* SPDX-License-Identifier: Apache-2.0
 * rec_log_export.h - Pure C11 Offline Sanitized Fault Bundle Exporter
 * for PaeoniaOS Recovery (chipset-agnostic core module).
 *
 * Guarantees:
 *   - Strict allowlist collection (pstore, dmesg, recovery *.log, read-only /data logs)
 *   - Explicit defense-in-depth denylist (never touches sms, contacts, photos,
 *     /data/app/el2, location_keys*, private keys/credentials, or raw calibration
 *     partitions nvdata/persist/fsg/efs)
 *   - Symlink-safe traversal (`openat(..., O_NOFOLLOW | O_DIRECTORY)` + `fstat` S_ISREG)
 *   - Bounded per-file and total byte budgets to prevent OOM or tmpfs exhaustion
 *   - Graceful `DATA_LOCKED_OR_UNMOUNTED` handling when /data is unmounted or fscrypt-locked
 *   - Deterministic 23-category pure-local redaction engine (zero external dependencies)
 *   - Top-level readable `SUMMARY.txt` plus self-contained POSIX ustar + RFC 1952 gzip `.tar.gz` writer
 */
#ifndef PAEONIAOS_REC_LOG_EXPORT_H
#define PAEONIAOS_REC_LOG_EXPORT_H

#include <stddef.h>
#include <stdint.h>

#define REC_LOG_EXP_DEFAULT_FILE_BYTES   (4ULL * 1024ULL * 1024ULL)
#define REC_LOG_EXP_DEFAULT_TOTAL_BYTES  (24ULL * 1024ULL * 1024ULL)
#define REC_LOG_EXP_HARD_TOTAL_BYTES     (64ULL * 1024ULL * 1024ULL)
#define REC_LOG_EXP_DEFAULT_MAX_FILES    48U
#define REC_LOG_EXP_HARD_MAX_FILES       256U
#define REC_LOG_EXP_MAX_DEPTH            3U
#define REC_LOG_EXP_MAX_DMESG_BYTES      (2ULL * 1024ULL * 1024ULL)

typedef enum {
    REC_LOG_STAGE_PREP    = 0,
    REC_LOG_STAGE_PSTORE  = 1,
    REC_LOG_STAGE_DMESG   = 2,
    REC_LOG_STAGE_RECLOG  = 3,
    REC_LOG_STAGE_DATA    = 4,
    REC_LOG_STAGE_PACK    = 5,
    REC_LOG_STAGE_MIRROR  = 6,
    REC_LOG_STAGE_DONE    = 7
} rec_log_export_stage_t;

typedef enum {
    REC_LOG_DATA_UNMOUNTED      = 0,
    REC_LOG_DATA_LOCKED_FSCRYPT = 1,
    REC_LOG_DATA_PARTIAL_LOCKED = 2,
    REC_LOG_DATA_READABLE       = 3
} rec_log_data_state_t;

typedef struct {
    uint64_t imei;
    uint64_t imsi;
    uint64_t iccid;
    uint64_t serial_sn;
    uint64_t udid;
    uint64_t phone;
    uint64_t email;
    uint64_t wifi_ssid;
    uint64_t wifi_bssid;
    uint64_t wifi_psk_pass;
    uint64_t mac_addr;
    uint64_t public_ipv4;
    uint64_t ipv6;
    uint64_t geo_coord;
    uint64_t auth_token;
    uint64_t private_key_block;
    uint64_t total;
    /* Extended alignment categories appended after `total` for prefix ABI compatibility. */
    uint64_t password;
    uint64_t cookie;
    uint64_t sno;
    uint64_t cta_code;
    uint64_t fingerprint_uid;
    uint64_t camera_fuse_id;
    uint64_t api_key;
} rec_sanitize_stats_t;

typedef void (*rec_log_export_progress_cb_t)(uint32_t pct,
                                             rec_log_export_stage_t stage,
                                             void *user_ctx);

typedef struct {
    const char *pstore_dir;           /* NULL -> "/sys/fs/pstore" */
    const char *tmp_log_dir;          /* NULL -> "/tmp" (collects *.log only) */
    const char *recovery_log_path;    /* NULL -> "/tmp/recovery.log" */
    const char *data_root;            /* NULL -> "/data" */
    int data_mounted;                 /* -1 = probe proc_mounts, 0 = unmounted, 1 = mounted */
    const char *proc_mounts_path;     /* NULL -> "/proc/mounts" */
    const char *dmesg_override_path;  /* Optional offline file override for kernel log */
    int disable_live_klog;            /* Non-zero skips klogctl() / /dev/kmsg in tests */
    const char *status_summary;       /* Optional extra recovery status text */
    const char *out_tar_gz_path;      /* Required output `.tar.gz` path */
    const char *mirror_copy_dir;      /* Optional writable mirror dir (e.g. /data/media/0/Download) */
    uint64_t max_file_bytes;          /* 0 -> REC_LOG_EXP_DEFAULT_FILE_BYTES */
    uint64_t max_total_bytes;         /* 0 -> REC_LOG_EXP_DEFAULT_TOTAL_BYTES */
    uint32_t max_files_per_dir;       /* 0 -> REC_LOG_EXP_DEFAULT_MAX_FILES */
    uint32_t mtime_epoch;             /* 0 -> 0 if deterministic else time(NULL) */
    int deterministic;                /* Non-zero forces deterministic gzip/tar header mtime */
    rec_log_export_progress_cb_t progress_cb;
    void *progress_ctx;
} rec_log_export_cfg_t;

typedef struct {
    int rc;
    char out_path[512];
    char mirror_path[512];
    int mirror_copied;
    char out_sha256_hex[65];
    uint64_t archive_bytes;
    uint64_t raw_collected_bytes;
    uint32_t files_collected;
    uint32_t files_skipped;
    uint32_t files_truncated;
    uint32_t symlinks_blocked;
    uint32_t forbidden_blocked;
    uint32_t binary_skipped;
    rec_log_data_state_t data_state;
    int dmesg_collected;
    rec_sanitize_stats_t sanitize;
} rec_log_export_result_t;

/* Recompute `st->total` from all 23 individual redaction category counters. */
uint64_t rec_sanitize_stats_total(const rec_sanitize_stats_t *st);

/* Accumulate `src` category counts into `dst` and update `dst->total`. */
void rec_sanitize_stats_add(rec_sanitize_stats_t *dst, const rec_sanitize_stats_t *src);

/* Returns 1 if path contains traversal, control bytes, or forbidden PII/calibration/credential segments. */
int rec_log_export_is_forbidden_path(const char *path);

/* Pure local 23-category log sanitizer (always enabled, linear-time, NUL-safe).
 * Caller must `free(*out_buf)` on return 0.
 * If `stats` is non-NULL, counts are ACCUMULATED into `*stats` (zero beforehand for fresh count). */
int rec_log_sanitize_buffer(const char *in, size_t in_len,
                            char **out_buf, size_t *out_len,
                            rec_sanitize_stats_t *stats);

/* Format deterministic `SANITIZE-SUMMARY.txt` body into `buf`. Returns bytes written or -1. */
int rec_log_format_sanitize_summary(const rec_sanitize_stats_t *stats,
                                    char *buf, size_t cap);

/* Format `dijun_fault_bundle_YYYYMMDD_HHMMSS.tar.gz` (UTC via gmtime_r). Returns 0 on success. */
int rec_log_export_make_filename(uint64_t epoch_sec, char *out_name, size_t cap);

/* Stable ASCII string tag for `rec_log_data_state_t`. */
const char *rec_log_data_state_str(rec_log_data_state_t st);

/* Collect, sanitize, and package fault bundle `.tar.gz` atomically. Returns 0 on success. */
int rec_log_export_fault_bundle(const rec_log_export_cfg_t *cfg,
                                rec_log_export_result_t *out_res);

/* Emit base64-encoded contents of `file_path` to `out_fd` (76-char lines). Returns 0 on success. */
int rec_log_export_write_base64_fd(const char *file_path, int out_fd);

#endif

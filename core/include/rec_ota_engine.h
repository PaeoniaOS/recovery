/* SPDX-License-Identifier: Apache-2.0
 * rec_ota_engine.h - Sovereign Self-Signed Lossless OTA v2.2 (DSOT) Verifier,
 * Streaming Installer & Local/OTG `.sota` Package Scanner.
 * Backward-compatible with DSOT v2.0/v2.1.
 */
#ifndef PAEONIAOS_REC_OTA_ENGINE_H
#define PAEONIAOS_REC_OTA_ENGINE_H

#include "rec_boot_ctrl.h"
#include "sota_format.h"

#include <stddef.h>
#include <stdint.h>

#define OTA_MAX_NAME_LEN    64U
#define OTA_MAX_SCAN_PKGS   16U

typedef void (*sota_progress_cb_t)(uint32_t pct, const char *stage_msg, void *user_ctx);
typedef int (*sota_zstd_decompress_cb_t)(const uint8_t *src, size_t src_len,
                                         uint8_t *dst, size_t dst_len);

typedef struct {
    char name[64];
    char install_path[128];
    uint32_t kind;
    uint32_t chunk_size;
    uint64_t raw_size;
    uint32_t num_chunks;
    uint32_t target_flags;
    uint32_t zero_chunks;
    uint32_t copy_base_chunks;
    uint8_t raw_sha256[32];
    uint8_t merkle_root[32];
    /* DSOT v2.2 64-bit & dynamic slot fields */
    uint64_t target_base_offset;
    uint64_t num_chunks_64;
    uint32_t logical_role;
    char resolved_name[64];
    char resolved_path[128];
} sota_target_summary_t;

typedef enum {
    SOTA_ARB_STATE_ERROR   = -1,
    SOTA_ARB_STATE_PRESENT = 0,
    SOTA_ARB_STATE_ABSENT  = 1
} sota_arb_state_t;

typedef enum {
    SOTA_STAGE_NONE          = 0,
    SOTA_STAGE_PREFLIGHT     = 1,
    SOTA_STAGE_WRITE_PARTIAL = 2,
    SOTA_STAGE_ARB_COMMIT    = 3,
    SOTA_STAGE_COMPLETED     = 4
} sota_apply_stage_t;

#define SOTA_ERR_WRITE_PARTIAL_BASE (-100)
#define SOTA_ERR_ARB_COMMIT         (-200)

typedef struct {
    uint32_t version;
    uint32_t sig_scheme;
    uint32_t flags;
    uint32_t anti_rollback_seq;
    char target_slot[8];
    uint32_t num_targets;
    uint64_t total_raw_bytes;
    uint64_t total_comp_bytes;
    uint32_t total_zero_chunks;
    uint32_t total_copy_base_chunks;
    int signature_verified;
    int merkle_verified;
    int anti_rollback_verified;
    sota_target_summary_t targets[DSOT_MAX_TARGETS];
    ota_slot_t normalized_slot;
    sota_apply_stage_t apply_stage;
    /* DSOT v2.2 metadata */
    uint32_t version_code;
    dsot_version_tuple_t version_tuple;
    uint32_t min_version_code;
    dsot_version_tuple_t min_version_tuple;
    uint32_t default_chunk_size;
    uint32_t pkg_mode;
    char signing_key_fp[DSOT_KEY_FP_BUF_LEN];
    char source_key_fp[DSOT_KEY_FP_BUF_LEN];
    uint8_t pub_der_sha256[32];
    int is_cross_key;
    uint32_t target_role_mask;
} sota_verify_summary_t;

typedef struct {
    ota_slot_t active_slot;                 /* Active slot for symmetric inactive resolution */
    int enforce_inactive_slot;              /* If 1 & active_slot valid, reject active-slot writes */
    uint32_t min_anti_rollback_seq;         /* Minimum anti_rollback_seq floor */
    uint32_t current_version_code;          /* Installed version_code (0 = skip) */
    dsot_version_tuple_t current_version;   /* Installed 8-tuple (all-zero = skip) */
    int allow_same_version;                 /* 0 = require strictly newer version_code */
    const char *current_key_fp;             /* Installed signing key fingerprint (e.g. "525F1DFB") */
    const char *expected_signing_key_fp;    /* Optional pinned signing key fingerprint */
    int require_v22;                        /* 1 = reject pre-v2.2 packages */
} sota_policy_v22_t;

typedef struct {
    void *ctx;
    int force_inplace_block_mode;
    int (*fsync_fn)(int fd, void *ctx);
    int (*close_fn)(int fd, void *ctx);
} sota_target_io_ops_t;

typedef struct {
    char full_path[256];
    char display_name[96];
    uint64_t size_bytes;
    int from_otg;
} rec_sota_pkg_entry_t;

/* Optional external zstd hook override (defaults to built-in static RFC 8878 Zstd decoder) */
void sota_register_zstd_decoder(sota_zstd_decompress_cb_t fn);

/* Partition blacklist & whitelist (canonical 14+ L2/GPT permanent read-only guard) */
int ota_is_partition_blacklisted(const char *part_name);
int ota_is_partition_allowed(const char *part_name);

/* Symmetric slot normalization & inactive-slot resolution (_a <-> _b) */
ota_slot_t ota_normalize_target_slot(const char *target_slot);
ota_slot_t ota_opposite_slot(ota_slot_t active_slot);
ota_slot_t ota_resolve_inactive_slot(const char *active_slot_str);
const char *ota_slot_to_suffix(ota_slot_t slot);
int ota_validate_target_slot(const char *target_slot);

/* Dynamic slot-aware target resolution & validation */
int ota_resolve_target_for_slot(const char *raw_name, const char *raw_path,
                                uint32_t kind, ota_slot_t target_slot,
                                int allow_dynamic_base,
                                char *out_name, size_t name_cap,
                                char *out_path, size_t path_cap,
                                uint32_t *out_role,
                                char *err_buf, size_t err_cap);
int ota_validate_sota_target_for_slot(const char *name, const char *install_path,
                                      uint32_t kind, ota_slot_t expected_slot,
                                      char *err_buf, size_t err_cap);
int ota_validate_sota_target(const char *name, const char *install_path, uint32_t kind,
                             char *err_buf, size_t err_cap);

int sota_read_anti_rollback_seq_ex(const char *seq_file_path, uint32_t *out_seq,
                                   sota_arb_state_t *out_state);
int sota_read_anti_rollback_seq(const char *seq_file_path, uint32_t *out_seq);
int sota_check_anti_rollback(uint32_t min_seq, uint32_t pkg_seq,
                             char *err_buf, size_t err_cap);
int sota_commit_anti_rollback_seq(const char *seq_file_path, uint32_t new_seq);
int sota_is_write_phase_error(int rc);

void ota_audit_log(const char *audit_path, const char *event, const char *detail);
int sota_compute_merkle_root(const uint8_t *leaves, uint32_t count, uint8_t out_root[32]);

/* Sovereign DSOT v2.2 verify & apply (backward-compatible with v2.0/v2.1 packages) */
int sota_verify_package_v22(const char *pkg_path, const char *pub_der_path,
                            const sota_policy_v22_t *policy,
                            const char *base_root, const char *audit_log_path,
                            sota_progress_cb_t progress_cb, void *user_ctx,
                            sota_verify_summary_t *out_summary,
                            char *err_buf, size_t err_cap);

int sota_apply_package_v22(const char *pkg_path, const char *pub_der_path,
                           const sota_policy_v22_t *policy,
                           const char *arb_state_path,
                           const char *dest_root, const char *audit_log_path,
                           int dry_run,
                           const sota_target_io_ops_t *io_ops,
                           sota_progress_cb_t progress_cb, void *user_ctx,
                           sota_verify_summary_t *out_summary,
                           char *err_buf, size_t err_cap);

/* Backward-compatible v2.1 entrypoints (also accept v2.2 packages seamlessly) */
int sota_verify_package_v21(const char *pkg_path, const char *pub_der_path,
                            uint32_t min_anti_rollback_seq,
                            const char *base_root, const char *audit_log_path,
                            sota_progress_cb_t progress_cb, void *user_ctx,
                            sota_verify_summary_t *out_summary,
                            char *err_buf, size_t err_cap);

int sota_apply_package_v21_ex(const char *pkg_path, const char *pub_der_path,
                              uint32_t min_anti_rollback_seq,
                              const char *arb_state_path,
                              const char *dest_root, const char *audit_log_path,
                              int dry_run,
                              const sota_target_io_ops_t *io_ops,
                              sota_progress_cb_t progress_cb, void *user_ctx,
                              sota_verify_summary_t *out_summary,
                              char *err_buf, size_t err_cap);

int sota_apply_package_v21(const char *pkg_path, const char *pub_der_path,
                           uint32_t min_anti_rollback_seq,
                           const char *arb_state_path,
                           const char *dest_root, const char *audit_log_path,
                           int dry_run,
                           sota_progress_cb_t progress_cb, void *user_ctx,
                           sota_verify_summary_t *out_summary,
                           char *err_buf, size_t err_cap);

/* Scan OTG mount dir + internal OTA directories for `*.sota` packages */
uint32_t rec_ota_scan_packages(const char *otg_dir,
                               const char *local_ota_dir,
                               const char *download_dir,
                               rec_sota_pkg_entry_t out_pkgs[OTA_MAX_SCAN_PKGS]);

/* Canonical root-prefix path join: "/" and NULL/"" produce abs_path verbatim
 * (never double-slash or duplicate /dev/block/by-name prefixes). */
int ota_join_target_path(const char *dest_root, const char *abs_path,
                         char *out_path, size_t out_cap);

/* In-place target validation hook (used for real /dev/block/by-name/<part> and
 * /dev/block/mapper/<part> symlinks pointing to S_ISBLK under /dev/, with realpath
 * blacklist re-check and strict rejection of regular-file symlinks). */
int ota_check_inplace_target_path(const char *final_path,
                                  const char *sys_class_block_dir,
                                  const char *by_name_dir,
                                  char *out_open_path, size_t open_cap,
                                  int *out_is_blk,
                                  char *err_buf, size_t err_cap);

/* Recovery 2.0 DJBC_MODE_AUTO_OTA + DSOT v2.2 exclusive atomic slot-switch relay */
#define REC_AUTO_OTA_DEFAULT_RESULT_LOG "/tmp/auto_ota_result.txt"
#define REC_AUTO_OTA_MAX_PKG_PATH       128U

typedef struct {
    const char *misc_path;               /* NULL -> REC_MISC_DEFAULT_PATH */
    const char *slot_bootable_dev;       /* Optional hw node (paired with sys_root) */
    const char *sys_root;                /* Optional sysfs root (paired with slot_bootable_dev) */
    const char *pub_der_path;            /* RSA-4096 DER public key */
    const char *dest_root;               /* "/" (or NULL) on real device; test prefix only otherwise */
    const char *arb_state_path;          /* Optional anti-rollback state file */
    const char *audit_log_path;          /* Optional audit log file */
    const char *result_log_path;         /* Optional diagnostic result output file */
    const char *cmdline_text;            /* Optional /proc/cmdline override */
    const char *bootconfig_text;         /* Optional /proc/bootconfig override */
    const char *active_slot_override;    /* Optional "_a" / "_b" override */
    const char *current_key_fp;          /* Optional installed key fingerprint */
    const char *expected_signing_key_fp; /* Optional pinned key fingerprint */
    uint32_t min_anti_rollback_seq;
    uint32_t current_version_code;
    dsot_version_tuple_t current_version;
    int allow_same_version;
    int allow_legacy_v21;                /* 0 = enforce DSOT v2.2 strictly */
    int force_inplace_block_mode;        /* 1 = exclusive in-place write + readback verify */
    int dry_run;
    uint32_t nonce;
    sota_progress_cb_t progress_cb;
    void *user_ctx;
} rec_auto_ota_cfg_t;

typedef struct {
    int djbc_detected;
    int djbc_consumed;
    int verified;
    int applied;
    int readback_verified;
    int slot_switched;
    int should_reboot;
    uint8_t retry_count;
    char old_active_slot[4];
    char target_slot[4];
    char pkg_path[REC_AUTO_OTA_MAX_PKG_PATH];
    int error_code;
    char diagnostic[320];
    sota_verify_summary_t summary;
} rec_auto_ota_result_t;

/* Execute AUTO_OTA for an already-selected package path (e.g. Stage-1 `auto_ota:<pkg>`,
 * BCB `--update_package=<pkg>`, or pre-consumed DJBC). Never re-consumes DJBC. */
int rec_auto_ota_execute_pkg(const char *pkg_path,
                             int djbc_consumed,
                             const rec_auto_ota_cfg_t *cfg,
                             rec_auto_ota_result_t *out_res);

/* Execute AUTO_OTA after caller has already atomically consumed `misc+0x1000` DJBC. */
int rec_auto_ota_execute_consumed(const djbc_block_t *consumed_cmd,
                                  const rec_auto_ota_cfg_t *cfg,
                                  rec_auto_ota_result_t *out_res);

/* Full relay: peek DJBC_MODE_AUTO_OTA -> atomically consume -> verify DSOT v2.2 ->
 * exclusive write + readback verify -> switch BCAB (retry_count=3, successful_boot=0).
 * Returns 0 if no AUTO_OTA pending or AUTO_OTA succeeded, negative on failure. */
int rec_auto_ota_run(const rec_auto_ota_cfg_t *cfg,
                     rec_auto_ota_result_t *out_res);

#endif

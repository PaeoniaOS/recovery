/* SPDX-License-Identifier: Apache-2.0
 * rec_ota_engine.h - Sovereign Self-Signed Lossless OTA v2.1 (DSOT) Verifier,
 * Streaming Installer & Local/OTG `.sota` Package Scanner.
 */
#ifndef UNIOHOS_REC_OTA_ENGINE_H
#define UNIOHOS_REC_OTA_ENGINE_H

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
} sota_target_summary_t;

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
} sota_verify_summary_t;

typedef struct {
    char full_path[256];
    char display_name[96];
    uint64_t size_bytes;
    int from_otg;
} rec_sota_pkg_entry_t;

void sota_register_zstd_decoder(sota_zstd_decompress_cb_t fn);

int ota_is_partition_blacklisted(const char *part_name);
int ota_is_partition_allowed(const char *part_name);
int ota_validate_target_slot(const char *target_slot);
int ota_validate_sota_target(const char *name, const char *install_path, uint32_t kind,
                             char *err_buf, size_t err_cap);

int sota_read_anti_rollback_seq(const char *seq_file_path, uint32_t *out_seq);
int sota_check_anti_rollback(uint32_t min_seq, uint32_t pkg_seq,
                             char *err_buf, size_t err_cap);
int sota_commit_anti_rollback_seq(const char *seq_file_path, uint32_t new_seq);

void ota_audit_log(const char *audit_path, const char *event, const char *detail);
int sota_compute_merkle_root(const uint8_t *leaves, uint32_t count, uint8_t out_root[32]);

int sota_verify_package_v21(const char *pkg_path, const char *pub_der_path,
                            uint32_t min_anti_rollback_seq,
                            const char *base_root, const char *audit_log_path,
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

#endif

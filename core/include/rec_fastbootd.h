/* SPDX-License-Identifier: Apache-2.0
 * rec_fastbootd.h - 512 MiB High-Speed Userspace Fastbootd Engine with `liblp`
 * Dynamic Logical Partition Management & Ironclad Partition Guard.
 *
 * Features:
 *   - 512 MiB (0x20000000) download buffer with automatic 256 MiB fallback
 *   - Full `getvar:all`, `getvar:partition-size:*`, `getvar:partition-type:*`,
 *     `getvar:is-userspace`, `getvar:is-logical:*`, `getvar:has-slot:*`
 *   - Streaming Raw & Android Sparse v1.0 (0xED26FF3A) writer
 *   - `create-logical-partition`, `delete-logical-partition`, `resize-logical-partition`
 *   - `reboot`, `reboot-bootloader`, `reboot-fastboot`, `reboot-recovery`
 *   - Supports legal dual-slot `*_a` & `*_b` targets; blocks physical GPT,
 *     L2 bootchain, bootloader relock, unverified `boot_logo`, and calibration!
 */
#ifndef PAEONIAOS_REC_FASTBOOTD_H
#define PAEONIAOS_REC_FASTBOOTD_H

#include "rec_liblp.h"

#include <stddef.h>
#include <stdint.h>

#define FB_SPARSE_HEADER_MAGIC    0xED26FF3AU
#define FB_CHUNK_TYPE_RAW         0xCAC1U
#define FB_CHUNK_TYPE_FILL        0xCAC2U
#define FB_CHUNK_TYPE_DONT_CARE   0xCAC3U
#define FB_CHUNK_TYPE_CRC32       0xCAC4U

#define FB_DL_PRIMARY_BYTES       (512ULL * 1024ULL * 1024ULL)
#define FB_DL_FALLBACK_BYTES      (256ULL * 1024ULL * 1024ULL)
#define FB_RESP_CAP               128U
#define FB_MAX_INFO_LINES         256U

typedef enum {
    FB_EXIT_NONE              = 0,
    FB_EXIT_REBOOT_SYSTEM     = 1,
    FB_EXIT_REBOOT_RECOVERY   = 2,
    FB_EXIT_REBOOT_FASTBOOTD  = 3,
    FB_EXIT_REBOOT_BOOTLOADER = 4
} rec_fb_exit_mode_t;

typedef int (*rec_fb_battery_refresh_cb_t)(int *out_valid, int *out_pct, void *user_ctx);

typedef struct {
    char dev_by_name_dir[256];
    char mapper_dir[256];
    char super_path[256];
    char dm_ctrl_path[256];
    char dev_dir[256];
    char product_name[32];
    char current_slot[4];      /* "b" */

    uint8_t *dl_buf;
    size_t dl_cap;
    size_t dl_size;
    size_t pending_dl_expect;

    int has_lp_meta;
    int lp_state_uncertain;    /* 1 after unconfirmed super rollback: blocks all write ops until resync */
    uint32_t lp_slot_idx;
    rec_lp_metadata_t lp_meta;
    const rec_lp_io_ops_t *lp_io_ops;
    rec_dm_map_hook_t dm_test_hook;
    rec_dm_teardown_hook_t dm_teardown_hook;
    void *dm_test_ctx;
    uint32_t super_dm_teardowns;

    int battery_valid;
    int battery_pct;           /* < 15% or unknown (!battery_valid) blocks flash & logical partition CRUD */
    rec_fb_battery_refresh_cb_t battery_refresh_cb;
    void *battery_refresh_ctx;

    /* Multi-packet INFO output buffer for `getvar:all` */
    uint32_t info_count;
    char info_lines[FB_MAX_INFO_LINES][FB_RESP_CAP];

    uint64_t total_flashed_bytes;
    uint32_t flash_ok_count;
    uint32_t flash_blocked_count;
    rec_fb_exit_mode_t request_exit_mode;
} rec_fastbootd_ctx_t;

/* Pass `preferred_dl_cap = 0` to auto-allocate 512 MiB (with 256 MiB step-down) */
int rec_fastbootd_init(rec_fastbootd_ctx_t *ctx, size_t preferred_dl_cap,
                       const char *by_name_dir, const char *mapper_dir,
                       const char *super_path);
void rec_fastbootd_free(rec_fastbootd_ctx_t *ctx);

/* Attach/reload `super` liblp metadata (slot 1 for `_b`) */
int rec_fastbootd_attach_super(rec_fastbootd_ctx_t *ctx, const char *super_path,
                               uint32_t slot_idx);

/* Ironclad partition guard: returns 1 if flashable in fastbootd, 0 if blocked */
int rec_fastbootd_is_flash_allowed(const rec_fastbootd_ctx_t *ctx,
                                   const char *part_name, int *out_is_logical);

int rec_fastbootd_write_image_fd(int target_fd, uint64_t base_offset_bytes,
                                 uint64_t max_target_bytes,
                                 const uint8_t *img, size_t img_len,
                                 uint64_t *out_written_bytes,
                                 char *err_buf, size_t err_cap);

/* Streaming Android Sparse v1.0 expander (`2 MiB` heap buffer, zero whole-image malloc,
 * zero 512 MiB cap, BLKZEROOUT fast-path on zero FILL, strict Fail-Closed on bad header/CRC) */
int rec_fastbootd_write_sparse_stream_fd(int src_fd, uint64_t src_size,
                                         int target_fd, uint64_t base_offset_bytes,
                                         uint64_t max_target_bytes,
                                         uint64_t *out_written_bytes,
                                         char *err_buf, size_t err_cap);

int rec_fastbootd_write_sparse_stream_lp_extents(int src_fd, uint64_t src_size,
                                                 int super_fd,
                                                 const rec_lp_metadata_t *meta,
                                                 const rec_lp_partition_t *pt,
                                                 uint64_t *out_written_bytes,
                                                 char *err_buf, size_t err_cap);

int rec_fastbootd_handle_cmd(rec_fastbootd_ctx_t *ctx, const char *cmd,
                             char resp_out[FB_RESP_CAP]);

int rec_fastbootd_feed_download(rec_fastbootd_ctx_t *ctx, const uint8_t *data, size_t len,
                                char resp_out[FB_RESP_CAP]);

size_t rec_fastbootd_build_ffs_descriptors(uint8_t *out_buf, size_t cap);
size_t rec_fastbootd_build_ffs_strings(uint8_t *out_buf, size_t cap);

#endif

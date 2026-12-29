/* SPDX-License-Identifier: Apache-2.0
 * rec_liblp.h - Android / OpenHarmony Dynamic Partition Metadata (`liblp` v10.x)
 * Parser, Serializer, Logical Partition CRUD & Linux `dm-linear` Mapper.
 *
 * Wire constants verified against Xiaomi 15S Pro (`dijun`) OS4 / HarmonyOS `super`:
 *   - LP_METADATA_GEOMETRY_MAGIC = 0x616c4467 (at 0x1000 & backup 0x2000)
 *   - LP_METADATA_HEADER_MAGIC   = 0x414c5030 (at 0x3000 + slot * max_size)
 *   - Dual-Slot Partition Guard: permits legal `*_a` and `*_b` dynamic partitions
 *     while strictly blocking L2 bootchain, GPT, calibration, and `boot_logo`.
 */
#ifndef PAEONIAOS_REC_LIBLP_H
#define PAEONIAOS_REC_LIBLP_H

#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

#define LP_SECTOR_BYTES             512ULL
#define LP_PARTITION_RESERVED_BYTES 4096U
#define LP_METADATA_GEOMETRY_SIZE   4096U
#define LP_METADATA_GEOMETRY_MAGIC  0x616C4467U
#define LP_METADATA_HEADER_MAGIC    0x414C5030U
#define LP_TARGET_TYPE_LINEAR       0U
#define LP_TARGET_TYPE_ZERO         1U

#define LP_ATTR_READONLY            (1U << 0)
#define LP_ATTR_SLOT_SUFFIXED       (1U << 1)
#define LP_ATTR_UPDATED             (1U << 2)

#define REC_LP_MAX_PARTITIONS       64U
#define REC_LP_MAX_EXTENTS          256U
#define REC_LP_MAX_GROUPS           8U
#define REC_LP_MAX_SLOTS            8U

typedef struct {
    uint32_t peer_slot_idx;
    char peer_part_name[37];
    uint64_t overlap_start_sector;
    uint64_t overlap_num_sectors;
} rec_lp_overlap_info_t;

typedef struct {
    uint64_t num_sectors;   /* 512-byte sectors */
    uint32_t target_type;   /* 0 = linear */
    uint64_t target_data;   /* start 512-byte sector in super */
    uint32_t target_source; /* 0 = super block_device[0] */
} rec_lp_extent_t;

typedef struct {
    char name[37];
    uint32_t attributes;
    uint32_t first_extent_index;
    uint32_t num_extents;
    uint32_t group_index;
    uint64_t total_bytes;
} rec_lp_partition_t;

typedef struct {
    char name[37];
    uint32_t flags;
    uint64_t maximum_size;
} rec_lp_group_t;

typedef struct {
    uint32_t metadata_max_size;
    uint32_t metadata_slot_count;
    uint32_t logical_block_size;
    uint16_t major_version;
    uint16_t minor_version;
    uint32_t header_size;
    uint8_t header_extra[128]; /* Preserves v10.2+ header bytes [128..255] incl. flags */
    uint64_t first_logical_sector;
    uint32_t alignment;
    uint32_t alignment_offset;
    uint64_t super_total_bytes;
    char super_part_name[37];
    uint32_t super_flags;

    uint32_t num_partitions;
    rec_lp_partition_t partitions[REC_LP_MAX_PARTITIONS];

    uint32_t num_extents;
    rec_lp_extent_t extents[REC_LP_MAX_EXTENTS];

    uint32_t num_groups;
    rec_lp_group_t groups[REC_LP_MAX_GROUPS];
} rec_lp_metadata_t;

/* Optional mock/test callback when syncing or tearing down dm-linear on unprivileged host */
typedef int (*rec_dm_map_hook_t)(const char *part_name, uint64_t start_byte,
                                 uint64_t size_bytes, void *user_ctx);
typedef void (*rec_dm_teardown_hook_t)(const char *part_name, void *user_ctx);

/* Parse and verify SHA-256 geometry + slot metadata from `super` block/image */
int rec_lp_parse_super(const char *super_path, uint32_t slot_idx,
                       rec_lp_metadata_t *out_meta,
                       char *err_buf, size_t err_cap);

/* Load all other valid metadata slots (`slot != active_slot_idx`) from `super_path`.
 * Corrupt or zero-magic peer slots are skipped and counted in `*out_skipped_invalid_slots`
 * (with warning text written to `err_buf` if provided). Caller must `free(*out_peers)`.
 * Returns 0 on success (geometry valid; `*out_peer_count` may be 0), or <0 on error. */
int rec_lp_load_peer_slots(const char *super_path,
                           uint32_t active_slot_idx,
                           rec_lp_metadata_t **out_peers,
                           uint32_t *out_peer_count,
                           uint32_t out_peer_slot_indices[REC_LP_MAX_SLOTS],
                           uint32_t *out_skipped_invalid_slots,
                           char *err_buf, size_t err_cap);

/* Pure in-memory cross-slot physical sector overlap check.
 * Verifies whether `target_part_name` in `cur_meta` intersects any non-empty
 * LP_TARGET_TYPE_LINEAR extent in `peer_metas[0..peer_count-1]`.
 * Returns:
 *   0  = safe (zero overlap; also returned when `peer_count == 0` or peer slots are empty)
 *   1  = overlap detected (populated in `out_info` / `err_buf`)
 *  <0  = invalid arguments, missing target, or corrupt/overflowing metadata (Fail-Closed) */
int lp_check_cross_slot_overlap(const rec_lp_metadata_t *cur_meta,
                                const char *target_part_name,
                                const rec_lp_metadata_t *peer_metas,
                                uint32_t peer_count,
                                const uint32_t *peer_slot_indices,
                                rec_lp_overlap_info_t *out_info,
                                char *err_buf, size_t err_cap);

int rec_lp_check_cross_slot_overlap(const rec_lp_metadata_t *cur_meta,
                                    const char *target_part_name,
                                    const rec_lp_metadata_t *peer_metas,
                                    uint32_t peer_count,
                                    const uint32_t *peer_slot_indices,
                                    rec_lp_overlap_info_t *out_info,
                                    char *err_buf, size_t err_cap);

/* Convenience helper: loads all valid peer slots from `super_path` and runs
 * `lp_check_cross_slot_overlap()` against `cur_meta` / `target_part_name`. */
int rec_lp_check_super_cross_slot_overlap(const char *super_path,
                                          uint32_t active_slot_idx,
                                          const rec_lp_metadata_t *cur_meta,
                                          const char *target_part_name,
                                          rec_lp_overlap_info_t *out_info,
                                          uint32_t *out_skipped_invalid_slots,
                                          char *err_buf, size_t err_cap);

/* Scan ALL metadata slots in `super_path`. Fails closed (<0) if geometry is invalid,
 * zero valid slots exist, or a SHA-256-verified slot exceeds static table capacity.
 * For every valid slot containing `target_part_name`, checks physical sector overlap
 * against all other valid slots. Returns 0 (safe), 1 (overlap), or <0 (Fail-Closed). */
int rec_lp_check_super_any_slot_overlap(const char *super_path,
                                        const char *target_part_name,
                                        rec_lp_overlap_info_t *out_info,
                                        uint32_t *out_found_slots,
                                        uint32_t *out_skipped_invalid_slots,
                                        char *err_buf, size_t err_cap);

/* Build a valid empty `super` image (geometry + dual-slot metadata) for testing/provisioning */
int rec_lp_init_empty_super_file(const char *super_path, uint64_t total_bytes,
                                 uint32_t metadata_max_size, uint32_t slot_count);

/* Optional low-level I/O ops for deterministic write/fsync/readback/rollback testing */
typedef enum {
    REC_LP_IO_STAGE_PRECHECK         = 0,
    REC_LP_IO_STAGE_REPAIR_BACKUP    = 1,
    REC_LP_IO_STAGE_COMMIT_PRIMARY   = 2,
    REC_LP_IO_STAGE_VERIFY_PRIMARY   = 3,
    REC_LP_IO_STAGE_COMMIT_BACKUP    = 4,
    REC_LP_IO_STAGE_VERIFY_BACKUP    = 5,
    REC_LP_IO_STAGE_ROLLBACK_PRIMARY = 6,
    REC_LP_IO_STAGE_ROLLBACK_BACKUP  = 7
} rec_lp_io_stage_t;

typedef struct {
    int (*pread_fn)(int fd, uint8_t *buf, size_t len, off_t off, void *ctx);
    int (*pwrite_fn)(int fd, const uint8_t *buf, size_t len, off_t off, void *ctx);
    int (*fsync_fn)(int fd, void *ctx);
    void (*stage_fn)(rec_lp_io_stage_t stage, off_t region_off, void *ctx);
    void *ctx;
} rec_lp_io_ops_t;

#define REC_LP_WRITE_ERR_UNCERTAIN_PRI   (-7)
#define REC_LP_WRITE_ERR_UNCERTAIN_BAK   (-8)
#define REC_LP_WRITE_ERR_UNCERTAIN_CLOSE (-9)

static inline int rec_lp_write_rc_is_uncertain(int rc) {
    return (rc == REC_LP_WRITE_ERR_UNCERTAIN_PRI ||
            rc == REC_LP_WRITE_ERR_UNCERTAIN_BAK ||
            rc == REC_LP_WRITE_ERR_UNCERTAIN_CLOSE) ? 1 : 0;
}

/* Optional device-mapper control ops for deterministic teardown/status fault injection */
typedef struct {
    int (*open_ctrl_fn)(const char *dm_ctrl_path, int flags, void *ctx);
    int (*list_fn)(int dm_fd, char names_out[][40], uint32_t max_names, void *ctx);
    int (*remove_fn)(int dm_fd, const char *part_name, void *ctx);
    int (*status_fn)(int dm_fd, const char *part_name, void *ctx);
    int (*close_fn)(int dm_fd, void *ctx);
    void *ctx;
} rec_lp_dm_ops_t;

/* Serialize and write `meta` into primary & backup copies of `slot_idx` in `super_path` */
int rec_lp_write_super_slot(const char *super_path, uint32_t slot_idx,
                            const rec_lp_metadata_t *meta,
                            char *err_buf, size_t err_cap);
int rec_lp_write_super_slot_with_ops(const char *super_path, uint32_t slot_idx,
                                     const rec_lp_metadata_t *meta,
                                     const rec_lp_io_ops_t *io_ops,
                                     char *err_buf, size_t err_cap);

/* Validate metadata bounds, metadata-slot protection, zero extent overlap, and group caps */
int rec_lp_validate_metadata(const rec_lp_metadata_t *meta,
                             char *err_buf, size_t err_cap);

/* Find partition by name (returns index >= 0, or -1 if absent) */
int rec_lp_find_partition(const rec_lp_metadata_t *meta, const char *part_name);

/* Dynamic partition CRUD (supports legal `*_a` & `*_b`, multi-extent allocation & atomic rollback) */
int rec_lp_create_partition(rec_lp_metadata_t *meta, const char *part_name,
                            uint64_t size_bytes, char *err_buf, size_t err_cap);
int rec_lp_create_partition_ex(rec_lp_metadata_t *meta, const char *part_name,
                               uint64_t size_bytes,
                               const rec_lp_metadata_t *peer_metas,
                               uint32_t peer_count,
                               char *err_buf, size_t err_cap);
int rec_lp_delete_partition(rec_lp_metadata_t *meta, const char *part_name,
                            char *err_buf, size_t err_cap);
int rec_lp_resize_partition(rec_lp_metadata_t *meta, const char *part_name,
                            uint64_t new_size_bytes, char *err_buf, size_t err_cap);
int rec_lp_resize_partition_ex(rec_lp_metadata_t *meta, const char *part_name,
                               uint64_t new_size_bytes,
                               const rec_lp_metadata_t *peer_metas,
                               uint32_t peer_count,
                               char *err_buf, size_t err_cap);

/* Flags for rec_lp_sync_dm_linear_ex():
 * REC_LP_SYNC_PRESERVE_ZERO: skip DM_DEV_REMOVE/unlink for 0-extent placeholders so
 * syncing both active and inactive A/B super slot tables preserves peer mappings. */
#define REC_LP_SYNC_PRESERVE_ZERO 1U

/* Map all non-empty safe logical partitions (`*_a` & `*_b`) to `/dev/block/mapper/<name>` via
 * `/dev/mapper/control` (or invoke `test_hook` when `dm_ctrl_path == NULL`). */
int rec_lp_sync_dm_linear_ex(const rec_lp_metadata_t *meta,
                             const char *super_block_path,
                             const char *dm_ctrl_path,
                             const char *dev_dir,
                             const char *mapper_dir,
                             rec_dm_map_hook_t test_hook,
                             void *user_ctx,
                             uint32_t sync_flags,
                             uint32_t *out_mapped_count);
int rec_lp_sync_dm_linear(const rec_lp_metadata_t *meta,
                          const char *super_block_path,
                          const char *dm_ctrl_path,
                          const char *dev_dir,
                          const char *mapper_dir,
                          rec_dm_map_hook_t test_hook,
                          void *user_ctx,
                          uint32_t *out_mapped_count);

/* Bounds-checked, metadata-slot-protected multi-extent write & read into `super_fd` (LINEAR only). */
int rec_lp_pwrite_extents(int super_fd, const rec_lp_metadata_t *meta,
                          const rec_lp_partition_t *pt,
                          uint64_t loff, const uint8_t *buf, size_t len);
int rec_lp_pread_extents(int super_fd, const rec_lp_metadata_t *meta,
                         const rec_lp_partition_t *pt,
                         uint64_t loff, uint8_t *buf, size_t len);

/* Remove a single safe logical dm-linear device (`DM_DEV_REMOVE`) and unlink its mapper symlink. */
int rec_lp_remove_dm_device_with_ops(const char *part_name,
                                     const char *dm_ctrl_path,
                                     const char *mapper_dir,
                                     rec_dm_teardown_hook_t test_hook,
                                     void *user_ctx,
                                     const rec_lp_dm_ops_t *dm_ops);
int rec_lp_remove_dm_device(const char *part_name,
                            const char *dm_ctrl_path,
                            const char *mapper_dir,
                            rec_dm_teardown_hook_t test_hook,
                            void *user_ctx);

/* Tear down active safe logical dm-linear devices (`*_a` & `*_b`) and unlink mapper_dir symlinks
 * before flashing or overwriting physical `super` block device.
 * Fails closed (<0) if dm control cannot be opened, kernel device listing fails, any
 * DM_DEV_REMOVE returns a real error (non-ENOENT/ENXIO), or kernel mapping still exists. */
int rec_lp_teardown_dm_devices_with_ops(const rec_lp_metadata_t *meta,
                                        const char *dm_ctrl_path,
                                        const char *mapper_dir,
                                        rec_dm_teardown_hook_t test_hook,
                                        void *user_ctx,
                                        const rec_lp_dm_ops_t *dm_ops,
                                        uint32_t *out_removed_count);
int rec_lp_teardown_dm_devices(const rec_lp_metadata_t *meta,
                               const char *dm_ctrl_path,
                               const char *mapper_dir,
                               rec_dm_teardown_hook_t test_hook,
                               void *user_ctx,
                               uint32_t *out_removed_count);

#endif

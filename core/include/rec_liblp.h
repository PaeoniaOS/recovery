/* SPDX-License-Identifier: Apache-2.0
 * rec_liblp.h - Android / OpenHarmony Dynamic Partition Metadata (`liblp` v10.x)
 * Parser, Serializer, Logical Partition CRUD & Linux `dm-linear` Mapper.
 *
 * Wire constants verified against Xiaomi 15S Pro (`dijun`) OS4 / HarmonyOS `super`:
 *   - LP_METADATA_GEOMETRY_MAGIC = 0x616c4467 (at 0x1000 & backup 0x2000)
 *   - LP_METADATA_HEADER_MAGIC   = 0x414c5030 (at 0x3000 + slot * max_size)
 *   - Ironclad Slot Guard: strictly blocks mutating any `*_a` logical partition.
 */
#ifndef UNIOHOS_REC_LIBLP_H
#define UNIOHOS_REC_LIBLP_H

#include <stddef.h>
#include <stdint.h>

#define LP_SECTOR_BYTES             512ULL
#define LP_PARTITION_RESERVED_BYTES 4096U
#define LP_METADATA_GEOMETRY_SIZE   4096U
#define LP_METADATA_GEOMETRY_MAGIC  0x616C4467U
#define LP_METADATA_HEADER_MAGIC    0x414C5030U
#define LP_TARGET_TYPE_LINEAR       0U

#define LP_ATTR_READONLY            (1U << 0)
#define LP_ATTR_SLOT_SUFFIXED       (1U << 1)
#define LP_ATTR_UPDATED             (1U << 2)

#define REC_LP_MAX_PARTITIONS       64U
#define REC_LP_MAX_EXTENTS          128U
#define REC_LP_MAX_GROUPS           8U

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

/* Build a valid empty `super` image (geometry + dual-slot metadata) for testing/provisioning */
int rec_lp_init_empty_super_file(const char *super_path, uint64_t total_bytes,
                                 uint32_t metadata_max_size, uint32_t slot_count);

/* Serialize and write `meta` into primary & backup copies of `slot_idx` in `super_path` */
int rec_lp_write_super_slot(const char *super_path, uint32_t slot_idx,
                            const rec_lp_metadata_t *meta,
                            char *err_buf, size_t err_cap);

/* Find partition by name (returns index >= 0, or -1 if absent) */
int rec_lp_find_partition(const rec_lp_metadata_t *meta, const char *part_name);

/* Dynamic partition CRUD (strictly blocks `*_a` slot partitions!) */
int rec_lp_create_partition(rec_lp_metadata_t *meta, const char *part_name,
                            uint64_t size_bytes, char *err_buf, size_t err_cap);
int rec_lp_delete_partition(rec_lp_metadata_t *meta, const char *part_name,
                            char *err_buf, size_t err_cap);
int rec_lp_resize_partition(rec_lp_metadata_t *meta, const char *part_name,
                            uint64_t new_size_bytes, char *err_buf, size_t err_cap);

/* Map all non-empty logical partitions to `/dev/block/mapper/<name>` via `/dev/mapper/control`
 * (or invoke `test_hook` / create file-backed mapper links when `dm_ctrl_path == NULL`). */
int rec_lp_sync_dm_linear(const rec_lp_metadata_t *meta,
                          const char *super_block_path,
                          const char *dm_ctrl_path,
                          const char *dev_dir,
                          const char *mapper_dir,
                          rec_dm_map_hook_t test_hook,
                          void *user_ctx,
                          uint32_t *out_mapped_count);

/* Tear down active non-*_a logical dm-linear devices and unlink mapper_dir symlinks
 * before flashing or overwriting physical `super` block device. */
int rec_lp_teardown_dm_devices(const rec_lp_metadata_t *meta,
                               const char *dm_ctrl_path,
                               const char *mapper_dir,
                               rec_dm_teardown_hook_t test_hook,
                               void *user_ctx,
                               uint32_t *out_removed_count);

#endif

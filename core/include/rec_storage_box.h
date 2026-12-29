/* SPDX-License-Identifier: Apache-2.0
 * rec_storage_box.h - UFS-Aligned Zero-Compress F2FS Maintenance, 11-Partition Default-All Backup/Restore,
 * Whitelisted `.img` + `.zip` (`META-INF/update-binary` & `paeoniaos-module/install.sh`)
 * Installer with Optional Verification, 17-Partition `RO/RW` Mount Manager,
 * 3-State SELinux Mode, Diagnostics Exporter & Pstore Log Tail Reader.
 */
#ifndef PAEONIAOS_REC_STORAGE_BOX_H
#define PAEONIAOS_REC_STORAGE_BOX_H

#include "rec_pin_auth.h"

#include <stddef.h>
#include <stdint.h>

/* 11-Partition Complete Device Backup Set (Default: ALL 11 SELECTED!) */
#define REC_BK_PART_COUNT         11U
#define REC_BK_BIT_BOOT_B         (1U << 0)
#define REC_BK_BIT_INIT_BOOT_B    (1U << 1)
#define REC_BK_BIT_VENDOR_BOOT_B  (1U << 2)
#define REC_BK_BIT_DTBO_B         (1U << 3)
#define REC_BK_BIT_VBMETA_B       (1U << 4)
#define REC_BK_BIT_RECOVERY_B     (1U << 5)
#define REC_BK_BIT_MISC           (1U << 6)
#define REC_BK_BIT_PERSIST        (1U << 7)
#define REC_BK_BIT_MODEM_B        (1U << 8)
#define REC_BK_BIT_SUPER          (1U << 9)
#define REC_BK_BIT_USERDATA       (1U << 10)

#define REC_BK_MASK_BOOT_ONLY     0x03FU /* boot_b .. recovery_b */
#define REC_BK_MASK_DEFAULT       0x7FFU /* ALL 11 partitions selected by default! */
#define REC_BK_MASK_ALL           0x7FFU

#define REC_MAX_SCAN_IMGS         24U
#define REC_MAX_BACKUP_SETS       16U
#define REC_FLASH_TARGET_COUNT    10U
#define REC_MNT_ENTRY_COUNT       17U

typedef void (*rec_task_progress_cb_t)(uint32_t pct, const char *line, void *user_ctx);

typedef enum {
    REC_FLASH_SLOT_B    = 0, /* 槽位 B */
    REC_FLASH_SLOT_A    = 1, /* 槽位 A */
    REC_FLASH_SLOT_BOTH = 2  /* 双槽 A+B */
} rec_flash_slot_mode_t;

typedef enum {
    REC_SELINUX_ENFORCING       = 0, /* 强制模式 (Enforcing) */
    REC_SELINUX_ENFORCING_AUDIT = 1, /* 强制 + 完整日志 (Enforcing 审计) */
    REC_SELINUX_PERMISSIVE      = 2  /* 宽容模式 (Permissive) */
} rec_selinux_mode_t;

typedef enum {
    REC_MNT_ID_SYSTEM      = 0,
    REC_MNT_ID_VENDOR      = 1,
    REC_MNT_ID_SYS_PROD    = 2,
    REC_MNT_ID_CHIP_PROD   = 3,
    REC_MNT_ID_ENG_SYSTEM  = 4,
    REC_MNT_ID_SYSTEM_DLKM = 5,
    REC_MNT_ID_VENDOR_DLKM = 6,
    REC_MNT_ID_ODM         = 7,
    REC_MNT_ID_PRODUCT     = 8,
    REC_MNT_ID_MI_EXT      = 9,
    REC_MNT_ID_DATA        = 10,
    REC_MNT_ID_METADATA    = 11,
    REC_MNT_ID_PERSIST     = 12,
    REC_MNT_ID_CUST        = 13,
    REC_MNT_ID_RESCUE      = 14,
    REC_MNT_ID_MODEM       = 15,
    REC_MNT_ID_USB_OTG     = 16
} rec_mnt_id_t;

typedef struct {
    const char *label;       /* e.g. "System", "Data", "USB OTG" */
    const char *part_dev;    /* e.g. "system_b", "userdata", "otg" */
    const char *mount_point; /* e.g. "/mnt/system", "/data", "/mnt/otg" */
    const char *default_fs;  /* e.g. "erofs", "f2fs", "ext4", "vfat", "exfat" */
    int is_logical;
    int ro_only_erofs;       /* 1 = EROFS strictly read-only, 0 = supports RO / RW */
} rec_mnt_spec_t;

typedef struct {
    char full_path[256];
    char display_name[96];
    uint64_t size_bytes;
    int from_otg;
} rec_img_file_entry_t;

typedef struct {
    char dir_path[256];
    char display_name[96];
    uint32_t avail_part_mask;
    uint32_t part_count;
    uint64_t total_bytes;
    int has_sha256sums;
    int from_otg;
} rec_backup_set_entry_t;

typedef struct {
    int mounted[REC_MNT_ENTRY_COUNT];
    int mounted_rw[REC_MNT_ENTRY_COUNT];
    char fstype[REC_MNT_ENTRY_COUNT][24];
} rec_mount_table_t;

typedef struct {
    uint32_t removed_files;
    uint32_t removed_dirs;
    uint32_t cleared_flags;
    int fsck_exit_code;
} rec_maint_stats_t;

typedef struct {
    uint32_t pstore_files;
    uint32_t system_log_files;
    uint32_t calibration_parts;
    uint32_t total_manifest_entries;
} rec_export_stats_t;

typedef struct {
    uint32_t requested_mask;
    uint32_t succeeded_mask;
    uint32_t failed_mask;
    uint32_t unexecuted_mask;
    uint32_t succeeded_count;
    uint32_t failed_count;
    uint32_t unexecuted_count;
    int prep_failed;
} rec_restore_report_t;

typedef int (*rec_restore_prepare_hook_t)(uint32_t target_mask,
                                          const char *src_backup_dir,
                                          const char *by_name_dir,
                                          void *hook_ctx,
                                          char *err_buf, size_t err_cap);

typedef int (*rec_restore_post_hook_t)(uint32_t succeeded_mask,
                                       uint32_t failed_mask,
                                       const char *by_name_dir,
                                       void *hook_ctx,
                                       char *err_buf, size_t err_cap);

int rec_storage_build_f2fs_spec(const char *userdata_blk,
                                char *mkfs_cmd_out, size_t mkfs_cap,
                                char *mount_opts_out, size_t opts_cap);

int rec_storage_format_userdata_f2fs(const char *userdata_blk,
                                     const char *data_mnt_dir,
                                     const char *mkfs_bin_override,
                                     const rec_wipe_yes_sm_t *yes_sm,
                                     int auto_bcb_wipe,
                                     char *status_out, size_t status_cap);

int rec_storage_lossless_fsck_and_clean(const char *userdata_blk,
                                        const char *fsck_bin_override,
                                        const char *dijun_vendor_dir,
                                        const char *ota_cache_dir,
                                        rec_maint_stats_t *out_stats,
                                        char *status_out, size_t status_cap);

int rec_storage_clean_hotbind_stages(const char *dijun_vendor_dir,
                                     rec_maint_stats_t *io_stats);
int rec_storage_reset_gpu_panvk(const char *dijun_vendor_dir);

/* 3-State SELinux Mode (`Enforcing`, `Enforcing + Audit`, `Permissive`) */
int rec_storage_set_selinux_mode(const char *dijun_vendor_dir, rec_selinux_mode_t mode);
rec_selinux_mode_t rec_storage_get_selinux_mode(const char *dijun_vendor_dir);
int rec_storage_set_selinux_phase(const char *dijun_vendor_dir, int phase);
int rec_storage_get_selinux_phase(const char *dijun_vendor_dir);

/* Backup index verification & fail-closed restore error codes */
#define REC_BK_OK                      0
#define REC_BK_ERR_INVALID_ARG        (-1)
#define REC_BK_ERR_NO_MANIFEST        (-2)
#define REC_BK_ERR_BAD_MANIFEST       (-3)
#define REC_BK_ERR_NO_SHA256SUMS      (-4)
#define REC_BK_ERR_BAD_SHA256SUMS     (-5)
#define REC_BK_ERR_MISSING_OR_SYMLINK (-6)
#define REC_BK_ERR_HASH_MISMATCH      (-7)
#define REC_BK_ERR_BYTES_MISMATCH     (-8)
#define REC_BK_ERR_COMPANION_INVALID  (-9)
#define REC_BK_ERR_READONLY_FORBIDDEN (-16)

typedef struct {
    int linked;
    int persist_readonly;
    char schema[48];
    char container_magic[16];
    uint32_t container_version;
    char archive_file[160];
    uint64_t archive_bytes;
    char archive_sha256[65];
    char recovery_format[64];
    uint32_t recovery_part_count;
    uint32_t recovery_part_mask;
    uint64_t recovery_total_bytes;
    int recovery_sha256sums_present;
} rec_backup_companion_info_t;

typedef struct {
    char format[64];
    uint32_t part_count;
    uint32_t part_mask;
    uint32_t restore_safe_mask; /* persist (bit 7) is ALWAYS 0 (read-only) */
    uint64_t total_bytes;
    uint32_t sha256_entry_count;
    uint64_t part_sizes[REC_BK_PART_COUNT];
    char part_sha256[REC_BK_PART_COUNT][65];
    int verified_flag;
    int has_manifest;
    int has_sha256sums;
    int checksums_matched;
    int has_companion_manifest;
    int companion_verified;
    rec_backup_companion_info_t companion;
} rec_backup_verify_info_t;

/* 11-Partition Multi-Select Backup, Index Consistency Verify, Set Discovery & Selective Restore */
const char *rec_storage_backup_part_name(uint32_t idx);
int rec_storage_backup_part_is_restore_safe(uint32_t idx);
int rec_storage_backup_part_name_is_restore_safe(const char *part_name);
int rec_storage_parse_backup_manifest_txt(const char *txt,
                                          rec_backup_verify_info_t *out_info,
                                          char *err_buf, size_t err_cap);
int rec_storage_verify_companion_manifest(const char *companion_dir,
                                          const char *recovery_dir,
                                          rec_backup_companion_info_t *out_info,
                                          char *err_buf, size_t err_cap);
int rec_storage_verify_backup_dir(const char *backup_dir,
                                  int require_manifest,
                                  rec_backup_verify_info_t *out_info,
                                  char *err_buf, size_t err_cap);
int rec_storage_verify_real_rw_mount(const char *dir_path,
                                     const char *proc_mounts_path,
                                     char *out_fstype, size_t fstype_cap,
                                     char *err_buf, size_t err_cap);
int rec_storage_pick_unique_backup_dir(const char *parent_dir,
                                       const char *base_name,
                                       char *out_dir, size_t out_cap);
int rec_storage_publish_dir_noreplace_ex(const char *stage_dir,
                                         const char *dst_dir,
                                         int force_fallback);
int rec_storage_backup_selected_strict(const char *by_name_dir,
                                       const char *dst_backup_dir,
                                       uint32_t part_mask,
                                       int verify_checksum,
                                       const char *proc_mounts_path,
                                       int require_real_mount,
                                       rec_task_progress_cb_t progress_cb,
                                       void *user_ctx,
                                       uint32_t *out_count,
                                       char *err_buf, size_t err_cap);
int rec_storage_backup_selected_prog(const char *by_name_dir,
                                     const char *dst_backup_dir,
                                     uint32_t part_mask,
                                     int verify_checksum,
                                     rec_task_progress_cb_t progress_cb,
                                     void *user_ctx,
                                     uint32_t *out_count,
                                     char *err_buf, size_t err_cap);
int rec_storage_backup_selected_ex(const char *by_name_dir,
                                   const char *dst_backup_dir,
                                   uint32_t part_mask,
                                   int verify_checksum,
                                   uint32_t *out_count,
                                   char *err_buf, size_t err_cap);
int rec_storage_backup_selected_b(const char *by_name_dir,
                                  const char *dst_backup_dir,
                                  uint32_t part_mask,
                                  uint32_t *out_count,
                                  char *err_buf, size_t err_cap);
int rec_storage_backup_boot_chain_b(const char *by_name_dir,
                                    const char *dst_backup_dir,
                                    uint32_t *out_count,
                                    char *err_buf, size_t err_cap);
uint32_t rec_storage_scan_backup_sets(const char *internal_parent,
                                      const char *otg_parent,
                                      rec_backup_set_entry_t out_sets[REC_MAX_BACKUP_SETS]);
int rec_storage_check_restore_source_conflict(const char *src_backup_dir,
                                              const char *by_name_dir,
                                              uint32_t target_mask,
                                              const char *proc_mounts_path,
                                              char *err_buf, size_t err_cap);
int rec_storage_restore_selected_strict(const char *src_backup_dir,
                                        const char *by_name_dir,
                                        uint32_t selected_part_mask,
                                        int verify_checksum,
                                        const char *proc_mounts_path,
                                        rec_restore_prepare_hook_t prepare_hook,
                                        rec_restore_post_hook_t post_hook,
                                        void *hook_ctx,
                                        rec_task_progress_cb_t progress_cb,
                                        void *user_ctx,
                                        rec_restore_report_t *out_report,
                                        char *err_buf, size_t err_cap);
int rec_storage_restore_selected_ex(const char *src_backup_dir,
                                    const char *by_name_dir,
                                    uint32_t selected_part_mask,
                                    int verify_checksum,
                                    rec_task_progress_cb_t progress_cb,
                                    void *user_ctx,
                                    uint32_t *out_count,
                                    char *err_buf, size_t err_cap);
int rec_storage_restore_backup_ex(const char *src_backup_dir,
                                  const char *by_name_dir,
                                  int verify_checksum,
                                  uint32_t *out_count,
                                  char *err_buf, size_t err_cap);
int rec_storage_restore_boot_chain_b(const char *src_backup_dir,
                                     const char *by_name_dir,
                                     uint32_t *out_count,
                                     char *err_buf, size_t err_cap);

/* `.img` (Slot B / Slot A / Both A+B) + `.zip` Module / Package Installer */
const char *rec_storage_flash_target_name(uint32_t idx);
const char *rec_storage_flash_target_base(uint32_t idx);
int rec_storage_flash_target_is_slotted(uint32_t idx);
const char *rec_storage_flash_target_title(uint32_t idx, int is_en);
int rec_storage_is_img_flash_target_allowed(const char *part_name, int *out_is_logical);
uint32_t rec_storage_scan_img_files(const char *otg_dir,
                                    const char *internal_dir1,
                                    const char *internal_dir2,
                                    rec_img_file_entry_t out_imgs[REC_MAX_SCAN_IMGS]);
int rec_storage_flash_image_slot_ex(const char *img_path,
                                    uint32_t target_idx,
                                    rec_flash_slot_mode_t slot_mode,
                                    int verify_hash,
                                    const char *by_name_dir,
                                    const char *mapper_dir,
                                    const char *super_path,
                                    rec_task_progress_cb_t progress_cb,
                                    void *user_ctx,
                                    char out_sha256_hex[65],
                                    uint64_t *out_written_bytes,
                                    char *err_buf, size_t err_cap);
int rec_storage_flash_image_ex(const char *img_path,
                               const char *target_part,
                               int verify_hash,
                               const char *by_name_dir,
                               const char *mapper_dir,
                               const char *super_path,
                               char out_sha256_hex[65],
                               uint64_t *out_written_bytes,
                               char *err_buf, size_t err_cap);
int rec_storage_flash_image_file(const char *img_path,
                                 const char *target_part,
                                 const char *by_name_dir,
                                 const char *mapper_dir,
                                 const char *super_path,
                                 char out_sha256_hex[65],
                                 uint64_t *out_written_bytes,
                                 char *err_buf, size_t err_cap);

/* Install `.zip` / `.sota` package (supports DSOT v2.1, `paeoniaos-module/install.sh`
 * PaeoniaOS extension modules, and standard `META-INF/.../update-binary`) */
int rec_storage_install_zip_package(const char *pkg_path,
                                    const char *pub_der_path,
                                    int verify_signature,
                                    const char *by_name_dir,
                                    const char *module_stage_root,
                                    char *status_out, size_t status_cap);

/* 17-Partition Natural Per-Partition Mount Manager */
const rec_mnt_spec_t *rec_storage_get_mount_spec(rec_mnt_id_t id);
const char *rec_storage_mount_point(rec_mnt_id_t id);
int rec_storage_default_mount_rw(rec_mnt_id_t id);
int rec_storage_parse_proc_mounts(const char *proc_mounts_path, rec_mount_table_t *out_tbl);

int rec_storage_export_rescue_bundle(const char *pstore_dir,
                                     const char *data_log_dir,
                                     const char *recovery_log_path,
                                     const char *by_name_dir,
                                     const char *dst_bundle_dir,
                                     rec_export_stats_t *out_stats);

int rec_storage_read_log_tail(const char *path, int is_dir,
                              char *out_buf, size_t out_cap);
int rec_storage_read_dmesg_tail(const char *dmesg_override_path,
                                char *out_buf, size_t out_cap);
int rec_storage_export_log_text(const char *dst_dir,
                                const char *filename,
                                const char *content,
                                char *out_saved_path, size_t out_cap);

#endif

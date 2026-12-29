/* SPDX-License-Identifier: Apache-2.0
 * rec_file_mgr.h - Full-Featured Recovery File Manager & Unified Package Picker
 * (`Internal Storage` / `Root` / `Data` / `USB OTG`, Directory Navigation,
 * Copy, Move, Rename, Delete, `chmod`, and `.img`/`.zip`/`.sota` Jump-to-Flash).
 */
#ifndef PAEONIAOS_REC_FILE_MGR_H
#define PAEONIAOS_REC_FILE_MGR_H

#include "rec_storage_box.h"

#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

#define REC_FM_MAX_ENTRIES   64U

typedef enum {
    REC_FM_ROOT_INTERNAL = 0, /* /data/media/0 */
    REC_FM_ROOT_SLASH    = 1, /* / */
    REC_FM_ROOT_DATA     = 2, /* /data */
    REC_FM_ROOT_OTG      = 3  /* /mnt/otg */
} rec_fm_root_t;

typedef enum {
    REC_FM_PICK_NONE       = 0, /* Standalone File Manager */
    REC_FM_PICK_UPDATE_PKG = 1, /* Picking .zip / .sota for Update */
    REC_FM_PICK_FLASH_PKG  = 2  /* Picking .img / .zip for Flash */
} rec_fm_pick_mode_t;

typedef struct {
    char name[96];
    char full_path[256];
    int is_dir;
    uint32_t mode;       /* e.g. 0755, 0644 */
    uint64_t size_bytes;
} rec_fm_entry_t;

typedef struct {
    rec_fm_root_t active_root;
    rec_fm_pick_mode_t pick_mode;
    char current_dir[256];
    char root_override[4][256]; /* Optional custom roots for host unit tests */

    rec_fm_entry_t entries[REC_FM_MAX_ENTRIES];
    uint32_t entry_count;
    int selected_idx;           /* -1 if none */

    /* Clipboard for Copy / Move */
    char clip_path[256];
    char clip_leaf[96];
    int clip_is_move;
} rec_file_mgr_t;

void rec_fm_init(rec_file_mgr_t *fm);
void rec_fm_set_root_override(rec_file_mgr_t *fm, rec_fm_root_t root, const char *path);
const char *rec_fm_root_path(const rec_file_mgr_t *fm, rec_fm_root_t root);

int rec_fm_switch_root(rec_file_mgr_t *fm, rec_fm_root_t root);
int rec_fm_open_dir(rec_file_mgr_t *fm, const char *dir_path);
int rec_fm_refresh(rec_file_mgr_t *fm);
int rec_fm_go_parent(rec_file_mgr_t *fm);

/* File manipulation primitives (zero `fchmod`, pure POSIX unlink/rmdir) */
int rec_fm_copy_file(const char *src_path, const char *dst_path);
int rec_fm_move_entry(const char *src_path, const char *dst_path);
int rec_fm_rename_in_dir(const char *src_path, const char *new_leaf_name,
                         char *out_new_path, size_t out_cap);
int rec_fm_delete_entry(const char *target_path);
int rec_fm_chmod_entry(const char *target_path, mode_t new_mode);

/* Clipboard helpers */
int rec_fm_stage_clipboard(rec_file_mgr_t *fm, int is_move);
int rec_fm_paste_clipboard(rec_file_mgr_t *fm);
void rec_fm_clear_clipboard(rec_file_mgr_t *fm);

/* Mount-state & Read-Only filesystem linkage:
 * Returns 1 if target directory sits on an unmounted partition (`*out_unmounted_mnt_id >= 0`),
 * or 0 if accessible (`*out_is_readonly = 1` on EROFS or RO mount). */
int rec_fm_check_mount_access(const rec_file_mgr_t *fm,
                              const char *dir_path,
                              const rec_mount_table_t *mounts,
                              int *out_unmounted_mnt_id,
                              int *out_is_readonly);

/* Classify file extension: 1 = `.img`, 2 = `.zip`/`.sota`, 0 = other */
int rec_fm_classify_flashable(const char *filename);

#endif

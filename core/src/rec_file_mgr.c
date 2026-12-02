/* SPDX-License-Identifier: Apache-2.0
 * rec_file_mgr.c - Recovery File Manager & Unified Package Picker Implementation.
 */
#define _GNU_SOURCE
#include "rec_file_mgr.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

void rec_fm_init(rec_file_mgr_t *fm) {
    if (!fm) return;
    memset(fm, 0, sizeof(*fm));
    fm->active_root = REC_FM_ROOT_INTERNAL;
    fm->pick_mode = REC_FM_PICK_NONE;
    fm->selected_idx = -1;
    snprintf(fm->current_dir, sizeof(fm->current_dir), "/data/media/0");
}

void rec_fm_set_root_override(rec_file_mgr_t *fm, rec_fm_root_t root, const char *path) {
    if (!fm || (int)root < 0 || root > REC_FM_ROOT_OTG) return;
    snprintf(fm->root_override[root], sizeof(fm->root_override[root]), "%s", path ? path : "");
}

const char *rec_fm_root_path(const rec_file_mgr_t *fm, rec_fm_root_t root) {
    if (fm && (int)root >= 0 && root <= REC_FM_ROOT_OTG && fm->root_override[root][0]) {
        return fm->root_override[root];
    }
    switch (root) {
        case REC_FM_ROOT_INTERNAL: return "/data/media/0";
        case REC_FM_ROOT_SLASH:    return "/";
        case REC_FM_ROOT_DATA:     return "/data";
        case REC_FM_ROOT_OTG:      return "/mnt/otg";
        default:                   return "/";
    }
}

static int cmp_fm_entries(const void *a, const void *b) {
    const rec_fm_entry_t *ea = (const rec_fm_entry_t *)a;
    const rec_fm_entry_t *eb = (const rec_fm_entry_t *)b;
    if (ea->is_dir != eb->is_dir) {
        return eb->is_dir - ea->is_dir; /* Directories first */
    }
    return strcmp(ea->name, eb->name);
}

int rec_fm_refresh(rec_file_mgr_t *fm) {
    if (!fm || !fm->current_dir[0]) return -1;
    fm->entry_count = 0U;
    fm->selected_idx = -1;

    DIR *d = opendir(fm->current_dir);
    if (!d) return -1;

    int is_slash = (strcmp(fm->current_dir, "/") == 0);
    struct dirent *de;
    while ((de = readdir(d)) != NULL && fm->entry_count < REC_FM_MAX_ENTRIES) {
        if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) continue;
        char full[256];
        int n = is_slash
                    ? snprintf(full, sizeof(full), "/%s", de->d_name)
                    : snprintf(full, sizeof(full), "%s/%s", fm->current_dir, de->d_name);
        if (n <= 0 || (size_t)n >= sizeof(full)) continue;

        struct stat st;
        if (lstat(full, &st) != 0) continue;

        rec_fm_entry_t *ent = &fm->entries[fm->entry_count++];
        snprintf(ent->name, sizeof(ent->name), "%s", de->d_name);
        snprintf(ent->full_path, sizeof(ent->full_path), "%s", full);
        ent->is_dir = S_ISDIR(st.st_mode) ? 1 : 0;
        ent->mode = (uint32_t)(st.st_mode & 07777U);
        ent->size_bytes = S_ISREG(st.st_mode) ? (uint64_t)st.st_size : 0ULL;
    }
    closedir(d);

    if (fm->entry_count > 1U) {
        qsort(fm->entries, fm->entry_count, sizeof(rec_fm_entry_t), cmp_fm_entries);
    }
    if (fm->entry_count > 0U) {
        fm->selected_idx = 0;
    }
    return 0;
}

int rec_fm_open_dir(rec_file_mgr_t *fm, const char *dir_path) {
    if (!fm || !dir_path || !dir_path[0]) return -1;
    snprintf(fm->current_dir, sizeof(fm->current_dir), "%s", dir_path);
    size_t len = strlen(fm->current_dir);
    while (len > 1U && fm->current_dir[len - 1U] == '/') {
        fm->current_dir[--len] = '\0';
    }
    return rec_fm_refresh(fm);
}

int rec_fm_switch_root(rec_file_mgr_t *fm, rec_fm_root_t root) {
    if (!fm) return -1;
    fm->active_root = root;
    return rec_fm_open_dir(fm, rec_fm_root_path(fm, root));
}

int rec_fm_go_parent(rec_file_mgr_t *fm) {
    if (!fm || !fm->current_dir[0]) return -1;
    if (strcmp(fm->current_dir, "/") == 0) return rec_fm_refresh(fm);

    char parent[256];
    snprintf(parent, sizeof(parent), "%s", fm->current_dir);
    char *slash = strrchr(parent, '/');
    if (!slash || slash == parent) {
        snprintf(parent, sizeof(parent), "/");
    } else {
        *slash = '\0';
    }
    return rec_fm_open_dir(fm, parent);
}

int rec_fm_copy_file(const char *src_path, const char *dst_path) {
    if (!src_path || !dst_path || strcmp(src_path, dst_path) == 0) return -1;
    struct stat st;
    if (stat(src_path, &st) != 0 || !S_ISREG(st.st_mode)) return -2;

    int sfd = open(src_path, O_RDONLY | O_CLOEXEC);
    if (sfd < 0) return -3;
    mode_t perm = st.st_mode & 0777U;
    int dfd = open(dst_path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, perm);
    if (dfd < 0) {
        close(sfd);
        return -4;
    }

    (void)posix_fadvise(sfd, 0, 0, POSIX_FADV_SEQUENTIAL);
    size_t buf_sz = 2U * 1024U * 1024U;
    uint8_t *heap_buf = (uint8_t *)malloc(buf_sz);
    if (!heap_buf) {
        buf_sz = 256U * 1024U;
        heap_buf = (uint8_t *)malloc(buf_sz);
    }
    uint8_t fallback_buf[65536];
    uint8_t *buf = heap_buf ? heap_buf : fallback_buf;
    if (!heap_buf) buf_sz = sizeof(fallback_buf);

    for (;;) {
        ssize_t r = read(sfd, buf, buf_sz);
        if (r < 0) {
            if (errno == EINTR) continue;
            free(heap_buf);
            close(dfd); close(sfd);
            return -5;
        }
        if (r == 0) break;
        size_t sent = 0U;
        while (sent < (size_t)r) {
            ssize_t w = write(dfd, buf + sent, (size_t)r - sent);
            if (w <= 0) {
                if (w < 0 && errno == EINTR) continue;
                free(heap_buf);
                close(dfd); close(sfd);
                return -6;
            }
            sent += (size_t)w;
        }
    }
    free(heap_buf);
    (void)fsync(dfd);
    close(dfd);
    close(sfd);
    (void)chmod(dst_path, perm);
    return 0;
}

int rec_fm_move_entry(const char *src_path, const char *dst_path) {
    if (!src_path || !dst_path || strcmp(src_path, dst_path) == 0) return -1;
    if (rename(src_path, dst_path) == 0) return 0;
    if (errno == EXDEV) {
        if (rec_fm_copy_file(src_path, dst_path) == 0) {
            return unlink(src_path) == 0 ? 0 : -2;
        }
    }
    return -1;
}

int rec_fm_rename_in_dir(const char *src_path, const char *new_leaf_name,
                         char *out_new_path, size_t out_cap) {
    if (!src_path || !new_leaf_name || !new_leaf_name[0]) return -1;
    if (strchr(new_leaf_name, '/') != NULL ||
        strcmp(new_leaf_name, ".") == 0 ||
        strcmp(new_leaf_name, "..") == 0) {
        return -2;
    }
    char dir_part[256];
    snprintf(dir_part, sizeof(dir_part), "%s", src_path);
    char *slash = strrchr(dir_part, '/');
    if (!slash) return -3;

    char dst[256];
    int n = (slash == dir_part)
                ? snprintf(dst, sizeof(dst), "/%s", new_leaf_name)
                : (*slash = '\0', snprintf(dst, sizeof(dst), "%s/%s", dir_part, new_leaf_name));
    if (n <= 0 || (size_t)n >= sizeof(dst)) return -4;

    if (rename(src_path, dst) != 0) return -5;
    if (out_new_path && out_cap > 0U) {
        snprintf(out_new_path, out_cap, "%s", dst);
    }
    return 0;
}

int rec_fm_delete_entry(const char *target_path) {
    if (!target_path || !target_path[0] || strcmp(target_path, "/") == 0) return -1;
    struct stat st;
    if (lstat(target_path, &st) != 0) return -2;
    if (S_ISDIR(st.st_mode) && !S_ISLNK(st.st_mode)) {
        return rmdir(target_path) == 0 ? 0 : -3;
    }
    return unlink(target_path) == 0 ? 0 : -3;
}

int rec_fm_chmod_entry(const char *target_path, mode_t new_mode) {
    if (!target_path || !target_path[0]) return -1;
    return chmod(target_path, new_mode & 07777U) == 0 ? 0 : -2;
}

int rec_fm_stage_clipboard(rec_file_mgr_t *fm, int is_move) {
    if (!fm || fm->selected_idx < 0 || (uint32_t)fm->selected_idx >= fm->entry_count) {
        return -1;
    }
    const rec_fm_entry_t *e = &fm->entries[fm->selected_idx];
    if (e->is_dir && !is_move) return -2; /* File copy or file/dir move */
    snprintf(fm->clip_path, sizeof(fm->clip_path), "%s", e->full_path);
    snprintf(fm->clip_leaf, sizeof(fm->clip_leaf), "%s", e->name);
    fm->clip_is_move = is_move ? 1 : 0;
    return 0;
}

int rec_fm_paste_clipboard(rec_file_mgr_t *fm) {
    if (!fm || !fm->clip_path[0] || !fm->clip_leaf[0]) return -1;
    char dst[256];
    int is_slash = (strcmp(fm->current_dir, "/") == 0);
    int n = is_slash
                ? snprintf(dst, sizeof(dst), "/%s", fm->clip_leaf)
                : snprintf(dst, sizeof(dst), "%s/%s", fm->current_dir, fm->clip_leaf);
    if (n <= 0 || (size_t)n >= sizeof(dst)) return -2;

    if (strcmp(dst, fm->clip_path) == 0) {
        /* Same directory copy -> append `.copy` */
        if (fm->clip_is_move) return 0;
        n = snprintf(dst, sizeof(dst), "%s/%s.copy",
                     is_slash ? "" : fm->current_dir, fm->clip_leaf);
        if (n <= 0 || (size_t)n >= sizeof(dst)) return -2;
    }

    int rc = fm->clip_is_move
                 ? rec_fm_move_entry(fm->clip_path, dst)
                 : rec_fm_copy_file(fm->clip_path, dst);
    if (rc == 0 && fm->clip_is_move) {
        fm->clip_path[0] = '\0';
        fm->clip_leaf[0] = '\0';
    }
    (void)rec_fm_refresh(fm);
    return rc;
}

void rec_fm_clear_clipboard(rec_file_mgr_t *fm) {
    if (!fm) return;
    fm->clip_path[0] = '\0';
    fm->clip_leaf[0] = '\0';
    fm->clip_is_move = 0;
}

static int path_has_prefix(const char *path, const char *prefix) {
    if (!path || !prefix || !prefix[0]) return 0;
    size_t plen = strlen(prefix);
    while (plen > 1U && prefix[plen - 1U] == '/') plen--;
    if (strncmp(path, prefix, plen) != 0) return 0;
    return (path[plen] == '\0' || path[plen] == '/') ? 1 : 0;
}

int rec_fm_check_mount_access(const rec_file_mgr_t *fm,
                              const char *dir_path,
                              const rec_mount_table_t *mounts,
                              int *out_unmounted_mnt_id,
                              int *out_is_readonly) {
    if (out_unmounted_mnt_id) *out_unmounted_mnt_id = -1;
    if (out_is_readonly) *out_is_readonly = 0;
    if (!dir_path || !dir_path[0] || !mounts) return 0;

    int matched_id = -1;
    size_t best_len = 0U;

    if (fm) {
        if (fm->root_override[REC_FM_ROOT_OTG][0] &&
            path_has_prefix(dir_path, fm->root_override[REC_FM_ROOT_OTG])) {
            matched_id = (int)REC_MNT_ID_USB_OTG;
            best_len = strlen(fm->root_override[REC_FM_ROOT_OTG]);
        } else if ((fm->root_override[REC_FM_ROOT_DATA][0] &&
                    path_has_prefix(dir_path, fm->root_override[REC_FM_ROOT_DATA])) ||
                   (fm->root_override[REC_FM_ROOT_INTERNAL][0] &&
                    path_has_prefix(dir_path, fm->root_override[REC_FM_ROOT_INTERNAL]))) {
            matched_id = (int)REC_MNT_ID_DATA;
            best_len = 1U;
        }
    }

    if (matched_id < 0) {
        for (int id = 0; id < (int)REC_MNT_ENTRY_COUNT; ++id) {
            const char *mp = rec_storage_mount_point((rec_mnt_id_t)id);
            if (!mp || !mp[0]) continue;
            size_t mplen = strlen(mp);
            if (mplen > best_len && path_has_prefix(dir_path, mp)) {
                matched_id = id;
                best_len = mplen;
            }
        }
    }

    if (matched_id < 0) {
        return 0;
    }
    if (!mounts->mounted[matched_id]) {
        if (out_unmounted_mnt_id) *out_unmounted_mnt_id = matched_id;
        if (out_is_readonly) *out_is_readonly = 1;
        return 1;
    }
    const rec_mnt_spec_t *sp = rec_storage_get_mount_spec((rec_mnt_id_t)matched_id);
    if ((sp && sp->ro_only_erofs) || !mounts->mounted_rw[matched_id]) {
        if (out_is_readonly) *out_is_readonly = 1;
    }
    return 0;
}

int rec_fm_classify_flashable(const char *filename) {
    if (!filename) return 0;
    size_t len = strlen(filename);
    if (len > 4U && strcmp(filename + len - 4U, ".img") == 0) return 1;
    if (len > 4U && strcmp(filename + len - 4U, ".zip") == 0) return 2;
    if (len > 5U && strcmp(filename + len - 5U, ".sota") == 0) return 2;
    return 0;
}

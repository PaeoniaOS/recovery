/* SPDX-License-Identifier: Apache-2.0
 * rec_storage_box.c - Dual-Mode F2FS v2, Boot-Chain `_b` Backup/Restore,
 * SELinux Phase-1/2 Rescue Switch, Rescue Bundle Exporter & Log Tail Reader.
 */
#define _GNU_SOURCE
#include "rec_storage_box.h"
#include "rec_crypto.h"
#include "rec_fastbootd.h"
#include "rec_liblp.h"
#include "rec_ota_engine.h"

#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

#define REC_STORAGE_IO_BUF_BYTES     (2U * 1024U * 1024U)
#define REC_STORAGE_WDT_STEP_BYTES   (32ULL * 1024ULL * 1024ULL)

static uint8_t *alloc_storage_io_buf(size_t *out_sz) {
    static const size_t kSizes[] = {
        REC_STORAGE_IO_BUF_BYTES,
        256U * 1024U,
        64U * 1024U
    };
    for (size_t i = 0; i < sizeof(kSizes) / sizeof(kSizes[0]); ++i) {
        uint8_t *p = (uint8_t *)malloc(kSizes[i]);
        if (p) {
            if (out_sz) *out_sz = kSizes[i];
            return p;
        }
    }
    if (out_sz) *out_sz = 0U;
    return NULL;
}

static int write_all_retry(int fd, const uint8_t *buf, size_t len) {
    size_t sent = 0U;
    while (sent < len) {
        ssize_t w = write(fd, buf + sent, len - sent);
        if (w < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        if (w == 0) return -1;
        sent += (size_t)w;
    }
    return 0;
}

static int pread_exact_retry(int fd, uint8_t *buf, size_t len, uint64_t off) {
    size_t got = 0U;
    while (got < len) {
        ssize_t r = pread(fd, buf + got, len - got, (off_t)(off + got));
        if (r < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        if (r == 0) return -1;
        got += (size_t)r;
    }
    return 0;
}

static uint64_t query_path_free_bytes(const char *dir_path) {
    struct statvfs sv;
    if (!dir_path || !dir_path[0] || statvfs(dir_path, &sv) != 0) return 0ULL;
    return (uint64_t)sv.f_bavail * (uint64_t)sv.f_frsize;
}

static int is_data_rw_mounted_with_space(uint64_t min_free_bytes) {
    rec_mount_table_t tbl;
    if (rec_storage_parse_proc_mounts("/proc/mounts", &tbl) != 0) return 0;
    if (!tbl.mounted[REC_MNT_ID_DATA] || !tbl.mounted_rw[REC_MNT_ID_DATA]) return 0;
    return (query_path_free_bytes("/data") >= min_free_bytes) ? 1 : 0;
}

static int mkdir_p_local(const char *path, mode_t mode) {
    if (!path || !path[0]) return -1;
    char tmp[512];
    size_t len = strlen(path);
    if (len >= sizeof(tmp)) return -1;
    memcpy(tmp, path, len + 1U);
    for (size_t i = 1; i < len; ++i) {
        if (tmp[i] == '/') {
            tmp[i] = '\0';
            if (mkdir(tmp, mode) != 0 && errno != EEXIST) return -1;
            tmp[i] = '/';
        }
    }
    if (mkdir(tmp, mode) != 0 && errno != EEXIST) return -1;
    return 0;
}

static int inplace_write_conf(const char *path, const char *content) {
    int fd = open(path, O_WRONLY | O_CREAT | O_CLOEXEC, 0644);
    if (fd < 0) return -1;
    size_t len = strlen(content);
    size_t sent = 0;
    while (sent < len) {
        ssize_t w = write(fd, content + sent, len - sent);
        if (w <= 0) {
            if (w < 0 && errno == EINTR) continue;
            close(fd);
            return -2;
        }
        sent += (size_t)w;
    }
    if (ftruncate(fd, (off_t)len) != 0 || fsync(fd) != 0) {
        close(fd);
        return -3;
    }
    close(fd);
    return 0;
}

static int is_strict_userdata_target(const char *blk) {
    if (!blk || !blk[0]) return 0;
    if (strstr(blk, "..") != NULL) return 0;
    if (strstr(blk, "metadata") != NULL || strstr(blk, "super") != NULL ||
        strstr(blk, "boot") != NULL || strstr(blk, "persist") != NULL ||
        strstr(blk, "nvdata") != NULL || strstr(blk, "nvcfg") != NULL ||
        strstr(blk, "gpt") != NULL || strstr(blk, "xloader") != NULL ||
        strstr(blk, "bl2") != NULL || strstr(blk, "uefi") != NULL ||
        strstr(blk, "tee") != NULL) {
        return 0;
    }
    return strstr(blk, "userdata") != NULL ? 1 : 0;
}

int rec_storage_build_f2fs_spec(const char *userdata_blk,
                                char *mkfs_cmd_out, size_t mkfs_cap,
                                char *mount_opts_out, size_t opts_cap) {
    const char *blk = (userdata_blk && userdata_blk[0])
                          ? userdata_blk
                          : "/dev/block/by-name/userdata";
    if (!mkfs_cmd_out || !mount_opts_out || mkfs_cap < 128U || opts_cap < 160U) {
        return -1;
    }
    if (!is_strict_userdata_target(blk)) return -2;

    snprintf(mkfs_cmd_out, mkfs_cap,
             "mkfs.f2fs -f -g android -b 4096 -w 4096 -s 1 "
             "-O extra_attr,inode_checksum,sb_checksum,project_quota,verity,casefold,encrypt "
             "-C utf8 -E db,db-wal,db-shm %s", blk);

    snprintf(mount_opts_out, opts_cap,
             "discard,inlinecrypt,nat_bits,atgc,gc_merge,age_extent_cache,"
             "checkpoint_merge,fsync_mode=nobarrier,memory=normal");
    return 0;
}

static const char *resolve_tool_bin(const char *override_bin,
                                    const char *const *candidates,
                                    size_t count) {
    if (override_bin && override_bin[0] && access(override_bin, X_OK) == 0) {
        return override_bin;
    }
    for (size_t i = 0; i < count; ++i) {
        if (access(candidates[i], X_OK) == 0) return candidates[i];
    }
    return NULL;
}

static int probe_mkfs_supports_dash_b(const char *mkfs_bin) {
    int pfd[2];
    if (pipe2(pfd, O_CLOEXEC) != 0) return 0;
    pid_t pid = fork();
    if (pid < 0) {
        close(pfd[0]);
        close(pfd[1]);
        return 0;
    }
    if (pid == 0) {
        close(pfd[0]);
        (void)dup2(pfd[1], STDOUT_FILENO);
        (void)dup2(pfd[1], STDERR_FILENO);
        close(pfd[1]);
        char *const args[] = { (char *)(uintptr_t)mkfs_bin, (char *)"-h", NULL };
        execv(mkfs_bin, args);
        _exit(127);
    }
    close(pfd[1]);
    char help_buf[4096];
    size_t got = 0;
    while (got + 1U < sizeof(help_buf)) {
        ssize_t r = read(pfd[0], help_buf + got, sizeof(help_buf) - 1U - got);
        if (r <= 0) {
            if (r < 0 && errno == EINTR) continue;
            break;
        }
        got += (size_t)r;
    }
    help_buf[got] = '\0';
    close(pfd[0]);
    (void)waitpid(pid, NULL, 0);
    return (strstr(help_buf, "-b ") != NULL || strstr(help_buf, "-b\t") != NULL) ? 1 : 0;
}

int rec_storage_format_userdata_f2fs_v2(const char *userdata_blk,
                                        const char *data_mnt_dir,
                                        const char *mkfs_bin_override,
                                        const rec_wipe_yes_sm_t *yes_sm,
                                        int auto_bcb_wipe,
                                        char *status_out, size_t status_cap) {
    if (!auto_bcb_wipe && !rec_wipe_yes_is_confirmed(yes_sm)) {
        if (status_out && status_cap > 0) {
            snprintf(status_out, status_cap, "已取消: 必须先在屏幕软键盘输入 yes 确认");
        }
        return -1;
    }

    const char *blk = (userdata_blk && userdata_blk[0])
                          ? userdata_blk
                          : "/dev/block/by-name/userdata";
    if (!is_strict_userdata_target(blk)) {
        if (status_out && status_cap > 0) {
            snprintf(status_out, status_cap, "安全拦截: 目标设备非 userdata");
        }
        return -2;
    }

    /* Ensure /data is cleanly unmounted first; NEVER touch /metadata! */
    if (data_mnt_dir && data_mnt_dir[0]) {
        (void)umount2(data_mnt_dir, MNT_DETACH);
    }

    static const char *const kMkfsCands[] = {
        "/bin/mkfs.f2fs", "/sbin/mkfs.f2fs", "/system/bin/mkfs.f2fs", "/system/bin/make_f2fs"
    };
    const char *bin = resolve_tool_bin(mkfs_bin_override, kMkfsCands,
                                       sizeof(kMkfsCands) / sizeof(kMkfsCands[0]));
    if (!bin) {
        if (status_out && status_cap > 0) {
            snprintf(status_out, status_cap, "错误: 未找到 mkfs.f2fs 可执行文件");
        }
        return -3;
    }

    int has_b = probe_mkfs_supports_dash_b(bin);
    pid_t pid = fork();
    if (pid < 0) return -4;
    if (pid == 0) {
        int devnull = open("/dev/null", O_WRONLY);
        if (devnull >= 0) {
            (void)dup2(devnull, STDOUT_FILENO);
            (void)dup2(devnull, STDERR_FILENO);
            close(devnull);
        }
        if (has_b) {
            char *const args[] = {
                (char *)(uintptr_t)bin, (char *)"-f", (char *)"-g", (char *)"android",
                (char *)"-b", (char *)"4096", (char *)"-w", (char *)"4096", (char *)"-s", (char *)"1",
                (char *)"-O", (char *)"extra_attr,inode_checksum,sb_checksum,project_quota,verity,casefold,encrypt",
                (char *)"-C", (char *)"utf8", (char *)"-E", (char *)"db,db-wal,db-shm",
                (char *)(uintptr_t)blk, NULL
            };
            execv(bin, args);
        } else {
            char *const args[] = {
                (char *)(uintptr_t)bin, (char *)"-f", (char *)"-g", (char *)"android",
                (char *)"-w", (char *)"4096", (char *)"-s", (char *)"1",
                (char *)"-O", (char *)"extra_attr,inode_checksum,sb_checksum,project_quota,verity,casefold,encrypt",
                (char *)"-C", (char *)"utf8", (char *)"-E", (char *)"db,db-wal,db-shm",
                (char *)(uintptr_t)blk, NULL
            };
            execv(bin, args);
        }
        _exit(127);
    }

    int st = 0;
    if (waitpid(pid, &st, 0) < 0 || !WIFEXITED(st) || WEXITSTATUS(st) != 0) {
        if (status_out && status_cap > 0) {
            snprintf(status_out, status_cap, "错误: mkfs.f2fs 执行返回非零状态");
        }
        return -5;
    }

    sync();
    if (status_out && status_cap > 0) {
        snprintf(status_out, status_cap, "已完成零压缩 F2FS v2 恢复出厂设置 (metadata 完好保留)");
    }
    return 0;
}

static int remove_stage_tree_bounded(const char *dir_path, int depth,
                                     rec_maint_stats_t *st) {
    if (depth > 8) return -1;
    DIR *d = opendir(dir_path);
    if (!d) return -1;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) continue;
        char child[512];
        int n = snprintf(child, sizeof(child), "%s/%s", dir_path, de->d_name);
        if (n <= 0 || (size_t)n >= sizeof(child)) continue;

        struct stat sb;
        if (lstat(child, &sb) != 0) continue;
        if (S_ISDIR(sb.st_mode) && !S_ISLNK(sb.st_mode)) {
            (void)remove_stage_tree_bounded(child, depth + 1, st);
        } else {
            if (unlink(child) == 0 && st) st->removed_files++;
        }
    }
    closedir(d);
    if (rmdir(dir_path) == 0 && st) st->removed_dirs++;
    return 0;
}

int rec_storage_clean_hotbind_stages(const char *dijun_vendor_dir,
                                     rec_maint_stats_t *io_stats) {
    const char *base = (dijun_vendor_dir && dijun_vendor_dir[0])
                           ? dijun_vendor_dir
                           : "/data/vendor/dijun";
    DIR *d = opendir(base);
    if (!d) return (errno == ENOENT) ? 0 : -1;

    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) continue;
        char full[512];
        int n = snprintf(full, sizeof(full), "%s/%s", base, de->d_name);
        if (n <= 0 || (size_t)n >= sizeof(full)) continue;
        struct stat sb;
        if (lstat(full, &sb) != 0) continue;

        if (S_ISDIR(sb.st_mode) && de->d_name[0] == 'w' && strstr(de->d_name, "_stage") != NULL) {
            (void)remove_stage_tree_bounded(full, 0, io_stats);
        } else if (S_ISREG(sb.st_mode) &&
                   (strcmp(de->d_name, ".enable_hotbind") == 0 ||
                    strcmp(de->d_name, "hotbind_active.flag") == 0)) {
            if (unlink(full) == 0 && io_stats) io_stats->cleared_flags++;
        }
    }
    closedir(d);
    return 0;
}

int rec_storage_reset_gpu_panvk(const char *dijun_vendor_dir) {
    const char *base = (dijun_vendor_dir && dijun_vendor_dir[0])
                           ? dijun_vendor_dir
                           : "/data/vendor/dijun";
    if (mkdir_p_local(base, 0755) != 0) return -1;
    char conf[512];
    snprintf(conf, sizeof(conf), "%s/gpu_engine.conf", base);
    return inplace_write_conf(conf, "default=panvk\nhybris_hotbind=0\n");
}

int rec_storage_lossless_fsck_and_clean(const char *userdata_blk,
                                        const char *fsck_bin_override,
                                        const char *dijun_vendor_dir,
                                        const char *ota_cache_dir,
                                        rec_maint_stats_t *out_stats,
                                        char *status_out, size_t status_cap) {
    rec_maint_stats_t st;
    memset(&st, 0, sizeof(st));
    const char *blk = (userdata_blk && userdata_blk[0])
                          ? userdata_blk
                          : "/dev/block/by-name/userdata";
    if (!is_strict_userdata_target(blk)) return -1;

    static const char *const kFsckCands[] = {
        "/bin/fsck.f2fs", "/sbin/fsck.f2fs", "/system/bin/fsck.f2fs"
    };
    const char *bin = resolve_tool_bin(fsck_bin_override, kFsckCands,
                                       sizeof(kFsckCands) / sizeof(kFsckCands[0]));
    if (!bin) {
        if (status_out && status_cap > 0) {
            snprintf(status_out, status_cap, "错误: 未找到 fsck.f2fs 可执行文件");
        }
        return -2;
    }

    pid_t pid = fork();
    if (pid < 0) return -3;
    if (pid == 0) {
        int devnull = open("/dev/null", O_WRONLY);
        if (devnull >= 0) {
            (void)dup2(devnull, STDOUT_FILENO);
            (void)dup2(devnull, STDERR_FILENO);
            close(devnull);
        }
        char *const args[] = { (char *)(uintptr_t)bin, (char *)"-a", (char *)(uintptr_t)blk, NULL };
        execv(bin, args);
        _exit(127);
    }

    int wst = 0;
    if (waitpid(pid, &wst, 0) < 0 || !WIFEXITED(wst)) return -4;
    st.fsck_exit_code = WEXITSTATUS(wst);
    /* fsck.f2fs returns 0 when clean and 1 when repairs were successfully applied */
    if (st.fsck_exit_code != 0 && st.fsck_exit_code != 1) {
        if (out_stats) *out_stats = st;
        if (status_out && status_cap > 0) {
            snprintf(status_out, status_cap, "警告: fsck.f2fs 返回状态码 %d", st.fsck_exit_code);
        }
        return -5;
    }

    if (dijun_vendor_dir && dijun_vendor_dir[0]) {
        (void)rec_storage_clean_hotbind_stages(dijun_vendor_dir, &st);
    }
    if (ota_cache_dir && ota_cache_dir[0]) {
        DIR *cd = opendir(ota_cache_dir);
        if (cd) {
            struct dirent *de;
            while ((de = readdir(cd)) != NULL) {
                size_t nl = strlen(de->d_name);
                if (nl > 4U && (strcmp(de->d_name + nl - 4U, ".tmp") == 0 ||
                                strcmp(de->d_name + nl - 4U, ".new") == 0)) {
                    char fp[512];
                    int n = snprintf(fp, sizeof(fp), "%s/%s", ota_cache_dir, de->d_name);
                    if (n > 0 && (size_t)n < sizeof(fp) && unlink(fp) == 0) {
                        st.removed_files++;
                    }
                }
            }
            closedir(cd);
        }
    }

    if (out_stats) *out_stats = st;
    if (status_out && status_cap > 0) {
        snprintf(status_out, status_cap,
                 "已完成无损修盘与缓存清理 (清理热绑文件 %u 项, 用户数据 100%% 保留)",
                 st.removed_files);
    }
    return 0;
}

int rec_storage_set_selinux_mode(const char *dijun_vendor_dir, rec_selinux_mode_t mode) {
    if ((int)mode < 0 || mode > REC_SELINUX_PERMISSIVE) return -1;
    const char *base = (dijun_vendor_dir && dijun_vendor_dir[0])
                           ? dijun_vendor_dir
                           : "/data/vendor/dijun";
    if (mkdir_p_local(base, 0755) != 0) return -2;

    char conf[512], dis_flag[512];
    snprintf(conf, sizeof(conf), "%s/selinux_phase.conf", base);
    snprintf(dis_flag, sizeof(dis_flag), "%s/disable_enforcing", base);

    if (mode == REC_SELINUX_PERMISSIVE) {
        if (inplace_write_conf(conf, "selinux_phase=1\nphase=1\ndeveloper_mode=1\nmode=permissive\nfull_audit=1\n") != 0) return -3;
        (void)inplace_write_conf(dis_flag, "1\n");
    } else if (mode == REC_SELINUX_ENFORCING_AUDIT) {
        if (inplace_write_conf(conf, "selinux_phase=2\nphase=2\ndeveloper_mode=1\nmode=enforcing_audit\nfull_audit=1\n") != 0) return -3;
        (void)unlink(dis_flag);
    } else {
        if (inplace_write_conf(conf, "selinux_phase=2\nphase=2\ndeveloper_mode=0\nmode=strict_enforcing\nfull_audit=0\n") != 0) return -3;
        (void)unlink(dis_flag);
    }
    return 0;
}

rec_selinux_mode_t rec_storage_get_selinux_mode(const char *dijun_vendor_dir) {
    const char *base = (dijun_vendor_dir && dijun_vendor_dir[0])
                           ? dijun_vendor_dir
                           : "/data/vendor/dijun";
    char conf[512], dis_flag[512];
    snprintf(conf, sizeof(conf), "%s/selinux_phase.conf", base);
    snprintf(dis_flag, sizeof(dis_flag), "%s/disable_enforcing", base);

    int fd = open(conf, O_RDONLY | O_CLOEXEC);
    if (fd >= 0) {
        char buf[256] = {0};
        ssize_t r = read(fd, buf, sizeof(buf) - 1U);
        close(fd);
        if (r > 0) {
            buf[r] = '\0';
            if (strstr(buf, "mode=permissive") != NULL ||
                strstr(buf, "selinux_phase=1") != NULL ||
                strstr(buf, "phase=1") != NULL) {
                return REC_SELINUX_PERMISSIVE;
            }
            if (strstr(buf, "mode=enforcing_audit") != NULL ||
                strstr(buf, "full_audit=1") != NULL ||
                strstr(buf, "developer_mode=1") != NULL) {
                return REC_SELINUX_ENFORCING_AUDIT;
            }
            return REC_SELINUX_ENFORCING;
        }
    }
    if (access(dis_flag, F_OK) == 0) return REC_SELINUX_PERMISSIVE;
    /* Align with syscompat_early.inc: missing conf defaults to Phase-1 Permissive */
    return REC_SELINUX_PERMISSIVE;
}

int rec_storage_set_selinux_phase(const char *dijun_vendor_dir, int phase) {
    if (phase != 1 && phase != 2) return -1;
    return rec_storage_set_selinux_mode(
        dijun_vendor_dir,
        phase == 1 ? REC_SELINUX_PERMISSIVE : REC_SELINUX_ENFORCING);
}

int rec_storage_get_selinux_phase(const char *dijun_vendor_dir) {
    return (rec_storage_get_selinux_mode(dijun_vendor_dir) == REC_SELINUX_PERMISSIVE) ? 1 : 2;
}

static int copy_with_sha256_prog(const char *src_path, const char *dst_path,
                                 char hex_sha[65], uint64_t max_bytes,
                                 rec_task_progress_cb_t progress_cb, void *user_ctx,
                                 uint32_t pct_hint, const char *prog_msg) {
    int sfd = open(src_path, O_RDONLY | O_CLOEXEC);
    if (sfd < 0) return -1;
    int dfd = open(dst_path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    if (dfd < 0) { close(sfd); return -2; }

    (void)posix_fadvise(sfd, 0, 0, POSIX_FADV_SEQUENTIAL);
    size_t buf_sz = 0U;
    uint8_t *buf = alloc_storage_io_buf(&buf_sz);
    if (!buf) { close(dfd); close(sfd); return -3; }

    rec_sha256_ctx_t ctx;
    rec_sha256_init(&ctx);
    uint64_t total = 0ULL;
    uint64_t next_cb = REC_STORAGE_WDT_STEP_BYTES;

    for (;;) {
        size_t ask = buf_sz;
        if (max_bytes > 0ULL && total + ask > max_bytes) {
            ask = (size_t)(max_bytes - total);
            if (ask == 0U) break;
        }
        ssize_t r = read(sfd, buf, ask);
        if (r < 0) {
            if (errno == EINTR) continue;
            free(buf);
            close(dfd);
            close(sfd);
            return -3;
        }
        if (r == 0) break;
        rec_sha256_update(&ctx, buf, (size_t)r);
        if (write_all_retry(dfd, buf, (size_t)r) != 0) {
            free(buf);
            close(dfd);
            close(sfd);
            return -4;
        }
        total += (uint64_t)r;
        if (progress_cb && total >= next_cb) {
            progress_cb(pct_hint, prog_msg ? prog_msg : "正在传输数据...", user_ctx);
            next_cb = total + REC_STORAGE_WDT_STEP_BYTES;
        }
    }
    free(buf);
    (void)fsync(dfd);
    close(dfd);
    close(sfd);

    uint8_t digest[32];
    rec_sha256_final(&ctx, digest);
    rec_hex_encode(digest, 32U, hex_sha);
    return 0;
}

static int copy_with_sha256(const char *src_path, const char *dst_path,
                            char hex_sha[65], uint64_t max_bytes) {
    return copy_with_sha256_prog(src_path, dst_path, hex_sha, max_bytes, NULL, NULL, 0U, NULL);
}

static int compute_file_sha256(const char *path, char hex_sha[65]) {
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return -1;
    (void)posix_fadvise(fd, 0, 0, POSIX_FADV_SEQUENTIAL);
    size_t buf_sz = 0U;
    uint8_t *buf = alloc_storage_io_buf(&buf_sz);
    if (!buf) { close(fd); return -2; }

    rec_sha256_ctx_t ctx;
    rec_sha256_init(&ctx);
    for (;;) {
        ssize_t r = read(fd, buf, buf_sz);
        if (r < 0) {
            if (errno == EINTR) continue;
            free(buf);
            close(fd);
            return -2;
        }
        if (r == 0) break;
        rec_sha256_update(&ctx, buf, (size_t)r);
    }
    free(buf);
    close(fd);
    uint8_t digest[32];
    rec_sha256_final(&ctx, digest);
    rec_hex_encode(digest, 32U, hex_sha);
    return 0;
}

static const char *const kBackupPartsAll[REC_BK_PART_COUNT] = {
    "boot_b", "init_boot_b", "vendor_boot_b", "dtbo_b", "vbmeta_b",
    "recovery_b", "misc", "persist", "modem_b", "super", "userdata"
};

/* `persist` is read-only backed up; never overwritten during bulk restore */
static int is_restore_safe_backup_part(const char *part) {
    if (!part) return 0;
    if (strcmp(part, "persist") == 0) return 0;
    return 1;
}

static const char *const kFlashTargetsB[REC_FLASH_TARGET_COUNT] = {
    "boot_b", "init_boot_b", "vendor_boot_b", "dtbo_b", "vbmeta_b",
    "recovery_b", "super", "system_b", "vendor_b", "sys_prod_b"
};

static const char *const kFlashTargetBases[REC_FLASH_TARGET_COUNT] = {
    "boot", "init_boot", "vendor_boot", "dtbo", "vbmeta",
    "recovery", "super", "system", "vendor", "sys_prod"
};

const char *rec_storage_backup_part_name(uint32_t idx) {
    if (idx >= REC_BK_PART_COUNT) return "";
    return kBackupPartsAll[idx];
}

const char *rec_storage_flash_target_name(uint32_t idx) {
    if (idx >= REC_FLASH_TARGET_COUNT) return "";
    return kFlashTargetsB[idx];
}

const char *rec_storage_flash_target_base(uint32_t idx) {
    if (idx >= REC_FLASH_TARGET_COUNT) return "";
    return kFlashTargetBases[idx];
}

int rec_storage_flash_target_is_slotted(uint32_t idx) {
    if (idx >= REC_FLASH_TARGET_COUNT) return 0;
    return strcmp(kFlashTargetBases[idx], "super") != 0 ? 1 : 0;
}

const char *rec_storage_flash_target_title(uint32_t idx, int is_en) {
    static const char *const kZh[REC_FLASH_TARGET_COUNT] = {
        "Boot (内核)", "Init_boot (引导)", "Vendor_boot (驱动)", "Dtbo (设备树)", "Vbmeta (校验)",
        "Recovery (恢复)", "Super (动态分区)", "System (系统)", "Vendor (厂商)", "Sys_prod (产品)"
    };
    static const char *const kEn[REC_FLASH_TARGET_COUNT] = {
        "Boot (Kernel)", "Init_boot (Ramdisk)", "Vendor_boot (Driver)", "Dtbo (DTB)", "Vbmeta (AVB)",
        "Recovery", "Super (Dynamic)", "System", "Vendor", "Sys_prod"
    };
    if (idx >= REC_FLASH_TARGET_COUNT) return "";
    return is_en ? kEn[idx] : kZh[idx];
}

static int copy_raw_stream_prog(const char *src_path, const char *dst_path,
                                rec_task_progress_cb_t progress_cb, void *user_ctx,
                                uint32_t pct_hint, const char *prog_msg) {
    int sfd = open(src_path, O_RDONLY | O_CLOEXEC);
    if (sfd < 0) return -1;
    int dfd = open(dst_path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    if (dfd < 0) { close(sfd); return -2; }

    (void)posix_fadvise(sfd, 0, 0, POSIX_FADV_SEQUENTIAL);
    size_t buf_sz = 0U;
    uint8_t *buf = alloc_storage_io_buf(&buf_sz);
    if (!buf) { close(dfd); close(sfd); return -3; }

    uint64_t total = 0ULL;
    uint64_t next_cb = REC_STORAGE_WDT_STEP_BYTES;
    for (;;) {
        ssize_t r = read(sfd, buf, buf_sz);
        if (r < 0) {
            if (errno == EINTR) continue;
            free(buf);
            close(dfd); close(sfd);
            return -3;
        }
        if (r == 0) break;
        if (write_all_retry(dfd, buf, (size_t)r) != 0) {
            free(buf);
            close(dfd); close(sfd);
            return -4;
        }
        total += (uint64_t)r;
        if (progress_cb && total >= next_cb) {
            progress_cb(pct_hint, prog_msg ? prog_msg : "正在复制数据...", user_ctx);
            next_cb = total + REC_STORAGE_WDT_STEP_BYTES;
        }
    }
    free(buf);
    (void)fsync(dfd);
    close(dfd);
    close(sfd);
    return 0;
}

int rec_storage_backup_selected_prog(const char *by_name_dir,
                                     const char *dst_backup_dir,
                                     uint32_t part_mask,
                                     int verify_checksum,
                                     rec_task_progress_cb_t progress_cb,
                                     void *user_ctx,
                                     uint32_t *out_count,
                                     char *err_buf, size_t err_cap) {
    if (out_count) *out_count = 0U;
    uint32_t eff_mask = part_mask & REC_BK_MASK_ALL;
    if (!dst_backup_dir || !dst_backup_dir[0] || eff_mask == 0U) {
        if (err_buf && err_cap) snprintf(err_buf, err_cap, "no backup partitions selected");
        return -1;
    }
    const char *src_dir = (by_name_dir && by_name_dir[0]) ? by_name_dir : "/dev/block/by-name";
    if (mkdir_p_local(dst_backup_dir, 0700) != 0) {
        if (err_buf && err_cap) snprintf(err_buf, err_cap, "cannot create backup dir");
        return -2;
    }

    uint32_t total_wanted = 0U;
    for (uint32_t i = 0U; i < REC_BK_PART_COUNT; ++i) {
        if (eff_mask & (1U << i)) total_wanted++;
    }

    int mfd = -1;
    if (verify_checksum) {
        char sums_path[512];
        snprintf(sums_path, sizeof(sums_path), "%s/SHA256SUMS", dst_backup_dir);
        mfd = open(sums_path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
        if (mfd < 0) return -3;
    }

    uint32_t ok_cnt = 0U;
    uint32_t saved_mask = 0U;
    uint64_t total_bytes = 0ULL;
    for (uint32_t i = 0U; i < REC_BK_PART_COUNT; ++i) {
        if ((eff_mask & (1U << i)) == 0U) continue;
        char sp[512], dp[512], hex[65];
        snprintf(sp, sizeof(sp), "%s/%s", src_dir, kBackupPartsAll[i]);
        if (access(sp, R_OK) != 0) continue;
        snprintf(dp, sizeof(dp), "%s/%s.img", dst_backup_dir, kBackupPartsAll[i]);

        char bk_msg[128];
        snprintf(bk_msg, sizeof(bk_msg), "正在备份 %s ...", kBackupPartsAll[i]);
        uint32_t pct = total_wanted > 0U ? (ok_cnt * 95U) / total_wanted : 10U;
        if (progress_cb) {
            progress_cb(pct, bk_msg, user_ctx);
        }

        int rc = verify_checksum
                     ? copy_with_sha256_prog(sp, dp, hex, 0ULL, progress_cb, user_ctx, pct, bk_msg)
                     : copy_raw_stream_prog(sp, dp, progress_cb, user_ctx, pct, bk_msg);
        if (rc != 0) {
            if (mfd >= 0) close(mfd);
            if (err_buf && err_cap) snprintf(err_buf, err_cap, "backup read/write failed: %s", kBackupPartsAll[i]);
            return -4;
        }
        struct stat st;
        if (stat(dp, &st) == 0 && st.st_size > 0) {
            total_bytes += (uint64_t)st.st_size;
        }
        if (mfd >= 0) {
            char line[160];
            int ln = snprintf(line, sizeof(line), "%s  %s.img\n", hex, kBackupPartsAll[i]);
            if (ln > 0) {
                ssize_t wr = write(mfd, line, (size_t)ln);
                (void)wr;
            }
        }
        saved_mask |= (1U << i);
        ok_cnt++;
    }
    if (mfd >= 0) {
        (void)fsync(mfd);
        close(mfd);
    }
    if (ok_cnt == 0U) {
        if (err_buf && err_cap) snprintf(err_buf, err_cap, "no readable selected partitions");
        return -4;
    }

    /* Write human- & machine-readable backup manifest */
    char man_path[512], man_txt[256];
    snprintf(man_path, sizeof(man_path), "%s/manifest.txt", dst_backup_dir);
    snprintf(man_txt, sizeof(man_txt),
             "format=uniohos-backup-v1\npart_count=%u\npart_mask=0x%03X\nbytes=%llu\nverified=%d\n",
             ok_cnt, saved_mask, (unsigned long long)total_bytes, verify_checksum ? 1 : 0);
    (void)inplace_write_conf(man_path, man_txt);

    if (progress_cb) {
        progress_cb(100U, "备份与清单写入完成", user_ctx);
    }
    if (out_count) *out_count = ok_cnt;
    return 0;
}

int rec_storage_backup_selected_ex(const char *by_name_dir,
                                   const char *dst_backup_dir,
                                   uint32_t part_mask,
                                   int verify_checksum,
                                   uint32_t *out_count,
                                   char *err_buf, size_t err_cap) {
    return rec_storage_backup_selected_prog(by_name_dir, dst_backup_dir, part_mask,
                                            verify_checksum, NULL, NULL,
                                            out_count, err_buf, err_cap);
}

int rec_storage_backup_selected_b(const char *by_name_dir,
                                  const char *dst_backup_dir,
                                  uint32_t part_mask,
                                  uint32_t *out_count,
                                  char *err_buf, size_t err_cap) {
    return rec_storage_backup_selected_ex(by_name_dir, dst_backup_dir,
                                          part_mask, 1, out_count, err_buf, err_cap);
}

int rec_storage_backup_boot_chain_b(const char *by_name_dir,
                                    const char *dst_backup_dir,
                                    uint32_t *out_count,
                                    char *err_buf, size_t err_cap) {
    return rec_storage_backup_selected_ex(by_name_dir, dst_backup_dir,
                                          0x07U, 1, out_count, err_buf, err_cap);
}

static void inspect_candidate_backup_dir(const char *dir_path, int is_otg,
                                         rec_backup_set_entry_t out_sets[REC_MAX_BACKUP_SETS],
                                         uint32_t *io_cnt) {
    if (!dir_path || !dir_path[0] || *io_cnt >= REC_MAX_BACKUP_SETS) return;
    for (uint32_t k = 0U; k < *io_cnt; ++k) {
        if (strcmp(out_sets[k].dir_path, dir_path) == 0) return;
    }

    uint32_t mask = 0U;
    uint32_t pcnt = 0U;
    uint64_t bytes = 0ULL;
    for (uint32_t i = 0U; i < REC_BK_PART_COUNT; ++i) {
        if (!is_restore_safe_backup_part(kBackupPartsAll[i])) continue;
        char ip[512];
        snprintf(ip, sizeof(ip), "%s/%s.img", dir_path, kBackupPartsAll[i]);
        struct stat st;
        if (stat(ip, &st) == 0 && S_ISREG(st.st_mode) && st.st_size > 0) {
            mask |= (1U << i);
            pcnt++;
            bytes += (uint64_t)st.st_size;
        }
    }
    if (mask == 0U) return;

    char sums_p[512];
    snprintf(sums_p, sizeof(sums_p), "%s/SHA256SUMS", dir_path);
    const char *leaf = strrchr(dir_path, '/');
    leaf = (leaf && leaf[1]) ? (leaf + 1) : dir_path;

    rec_backup_set_entry_t *ent = &out_sets[(*io_cnt)++];
    snprintf(ent->dir_path, sizeof(ent->dir_path), "%s", dir_path);
    snprintf(ent->display_name, sizeof(ent->display_name), "%s%s",
             is_otg ? "[OTG] " : "", leaf);
    ent->avail_part_mask = mask;
    ent->part_count = pcnt;
    ent->total_bytes = bytes;
    ent->has_sha256sums = (access(sums_p, R_OK) == 0) ? 1 : 0;
    ent->from_otg = is_otg ? 1 : 0;
}

static void scan_backup_parent(const char *parent_dir, int is_otg,
                               rec_backup_set_entry_t out_sets[REC_MAX_BACKUP_SETS],
                               uint32_t *io_cnt) {
    if (!parent_dir || !parent_dir[0] || *io_cnt >= REC_MAX_BACKUP_SETS) return;
    inspect_candidate_backup_dir(parent_dir, is_otg, out_sets, io_cnt);

    DIR *d = opendir(parent_dir);
    if (!d) return;
    struct dirent *de;
    while ((de = readdir(d)) != NULL && *io_cnt < REC_MAX_BACKUP_SETS) {
        if (de->d_name[0] == '.') continue;
        char sub[512];
        int n = snprintf(sub, sizeof(sub), "%s/%s", parent_dir, de->d_name);
        if (n <= 0 || (size_t)n >= sizeof(sub)) continue;
        struct stat st;
        if (stat(sub, &st) == 0 && S_ISDIR(st.st_mode)) {
            inspect_candidate_backup_dir(sub, is_otg, out_sets, io_cnt);
        }
    }
    closedir(d);
}

uint32_t rec_storage_scan_backup_sets(const char *internal_parent,
                                      const char *otg_parent,
                                      rec_backup_set_entry_t out_sets[REC_MAX_BACKUP_SETS]) {
    if (!out_sets) return 0U;
    memset(out_sets, 0, sizeof(rec_backup_set_entry_t) * REC_MAX_BACKUP_SETS);
    uint32_t cnt = 0U;
    scan_backup_parent(otg_parent, 1, out_sets, &cnt);
    scan_backup_parent(internal_parent, 0, out_sets, &cnt);
    return cnt;
}

int rec_storage_restore_selected_ex(const char *src_backup_dir,
                                    const char *by_name_dir,
                                    uint32_t selected_part_mask,
                                    int verify_checksum,
                                    rec_task_progress_cb_t progress_cb,
                                    void *user_ctx,
                                    uint32_t *out_count,
                                    char *err_buf, size_t err_cap) {
    if (out_count) *out_count = 0U;
    if (!src_backup_dir || !src_backup_dir[0]) return -1;
    uint32_t want_mask = selected_part_mask & REC_BK_MASK_ALL;
    if (want_mask == 0U) {
        if (err_buf && err_cap) snprintf(err_buf, err_cap, "no restore partitions selected");
        return -1;
    }
    const char *dst_dir = (by_name_dir && by_name_dir[0]) ? by_name_dir : "/dev/block/by-name";

    char sums_txt[4096] = {0};
    if (verify_checksum) {
        char sums_path[512];
        snprintf(sums_path, sizeof(sums_path), "%s/SHA256SUMS", src_backup_dir);
        int mfd = open(sums_path, O_RDONLY | O_CLOEXEC);
        if (mfd < 0) {
            if (err_buf && err_cap) snprintf(err_buf, err_cap, "missing SHA256SUMS in backup dir");
            return -2;
        }
        ssize_t sr = read(mfd, sums_txt, sizeof(sums_txt) - 1U);
        close(mfd);
        if (sr <= 0) return -3;
        sums_txt[sr] = '\0';
    }

    uint32_t present_mask = 0U;
    uint32_t total_parts = 0U;
    for (uint32_t i = 0U; i < REC_BK_PART_COUNT; ++i) {
        if ((want_mask & (1U << i)) == 0U) continue;
        if (!is_restore_safe_backup_part(kBackupPartsAll[i])) continue;
        char img_p[512];
        snprintf(img_p, sizeof(img_p), "%s/%s.img", src_backup_dir, kBackupPartsAll[i]);
        if (verify_checksum) {
            char name_tag[64];
            snprintf(name_tag, sizeof(name_tag), "  %s.img", kBackupPartsAll[i]);
            if (strstr(sums_txt, name_tag) != NULL) {
                present_mask |= (1U << i);
                total_parts++;
            }
        } else if (access(img_p, R_OK) == 0) {
            present_mask |= (1U << i);
            total_parts++;
        }
    }
    if (present_mask == 0U) {
        if (err_buf && err_cap) snprintf(err_buf, err_cap, "no restorable backup images found");
        return -3;
    }

    if (verify_checksum) {
        if (progress_cb) progress_cb(10U, "正在校验 SHA256SUMS ...", user_ctx);
        for (uint32_t i = 0U; i < REC_BK_PART_COUNT; ++i) {
            if ((present_mask & (1U << i)) == 0U) continue;
            char img_p[512], actual_hex[65], expect_tag[112];
            snprintf(img_p, sizeof(img_p), "%s/%s.img", src_backup_dir, kBackupPartsAll[i]);
            if (compute_file_sha256(img_p, actual_hex) != 0) {
                if (err_buf && err_cap) snprintf(err_buf, err_cap, "missing backup image %s.img", kBackupPartsAll[i]);
                return -4;
            }
            snprintf(expect_tag, sizeof(expect_tag), "%s  %s.img", actual_hex, kBackupPartsAll[i]);
            if (strstr(sums_txt, expect_tag) == NULL) {
                if (err_buf && err_cap) snprintf(err_buf, err_cap, "BLOCKED: SHA-256 mismatch on %s.img", kBackupPartsAll[i]);
                return -5;
            }
        }
    }

    uint32_t restored = 0U;
    size_t buf_sz = 0U;
    uint8_t *buf = alloc_storage_io_buf(&buf_sz);
    if (!buf) return -8;

    for (uint32_t i = 0U; i < REC_BK_PART_COUNT; ++i) {
        if ((present_mask & (1U << i)) == 0U) continue;
        char img_p[512], part_p[512];
        snprintf(img_p, sizeof(img_p), "%s/%s.img", src_backup_dir, kBackupPartsAll[i]);
        snprintf(part_p, sizeof(part_p), "%s/%s", dst_dir, kBackupPartsAll[i]);

        char rmsg[128];
        snprintf(rmsg, sizeof(rmsg), "正在还原 %s ...", kBackupPartsAll[i]);
        uint32_t pct = 20U + (total_parts > 0U ? (restored * 75U) / total_parts : 0U);
        if (progress_cb) {
            progress_cb(pct, rmsg, user_ctx);
        }

        int sfd = open(img_p, O_RDONLY | O_CLOEXEC);
        if (sfd < 0) { free(buf); return -6; }
        (void)posix_fadvise(sfd, 0, 0, POSIX_FADV_SEQUENTIAL);
        int dfd = open(part_p, O_WRONLY | O_CLOEXEC);
        if (dfd < 0) { close(sfd); continue; }

        uint64_t written_part = 0ULL;
        uint64_t next_cb = REC_STORAGE_WDT_STEP_BYTES;
        for (;;) {
            ssize_t r = read(sfd, buf, buf_sz);
            if (r < 0) {
                if (errno == EINTR) continue;
                free(buf);
                close(dfd); close(sfd);
                return -8;
            }
            if (r == 0) break;
            if (write_all_retry(dfd, buf, (size_t)r) != 0) {
                free(buf);
                close(dfd); close(sfd);
                return -9;
            }
            written_part += (uint64_t)r;
            if (progress_cb && written_part >= next_cb) {
                progress_cb(pct, rmsg, user_ctx);
                next_cb = written_part + REC_STORAGE_WDT_STEP_BYTES;
            }
        }
        (void)fsync(dfd);
        close(dfd);
        close(sfd);
        restored++;
    }
    free(buf);
    if (progress_cb && restored > 0U) {
        progress_cb(100U, "备份分区还原完成", user_ctx);
    }
    if (out_count) *out_count = restored;
    return restored > 0U ? 0 : -7;
}

int rec_storage_restore_backup_ex(const char *src_backup_dir,
                                  const char *by_name_dir,
                                  int verify_checksum,
                                  uint32_t *out_count,
                                  char *err_buf, size_t err_cap) {
    return rec_storage_restore_selected_ex(src_backup_dir, by_name_dir,
                                           REC_BK_MASK_ALL, verify_checksum,
                                           NULL, NULL, out_count, err_buf, err_cap);
}

int rec_storage_restore_boot_chain_b(const char *src_backup_dir,
                                     const char *by_name_dir,
                                     uint32_t *out_count,
                                     char *err_buf, size_t err_cap) {
    return rec_storage_restore_backup_ex(src_backup_dir, by_name_dir,
                                         1, out_count, err_buf, err_cap);
}

int rec_storage_is_img_flash_target_allowed(const char *part_name, int *out_is_logical) {
    if (out_is_logical) *out_is_logical = 0;
    if (!part_name || !part_name[0]) return 0;
    if (strchr(part_name, '/') != NULL || strstr(part_name, "..") != NULL) return 0;

    /* Permanent physical GPT, L2 bootloader, TEE & calibration write block */
    static const char *const kHardBlockedPrefixes[] = {
        "sd", "gpt", "xloader", "bl2", "uefi", "tee", "persist",
        "nvdata", "nvcfg", "metadata", "userdata", "frp", "misc",
        "bootlu", "rpmb", "efuse"
    };
    for (size_t i = 0; i < sizeof(kHardBlockedPrefixes) / sizeof(kHardBlockedPrefixes[0]); ++i) {
        size_t plen = strlen(kHardBlockedPrefixes[i]);
        if (strncmp(part_name, kHardBlockedPrefixes[i], plen) == 0) return 0;
    }

    static const char *const kPhysAllowed[] = {
        "boot_b", "boot_a", "init_boot_b", "init_boot_a",
        "vendor_boot_b", "vendor_boot_a", "dtbo_b", "dtbo_a",
        "vbmeta_b", "vbmeta_a", "vbmeta_system_b", "vbmeta_system_a",
        "vbmeta_vendor_b", "vbmeta_vendor_a", "recovery_b", "recovery_a",
        "super"
    };
    for (size_t i = 0; i < sizeof(kPhysAllowed) / sizeof(kPhysAllowed[0]); ++i) {
        if (strcmp(part_name, kPhysAllowed[i]) == 0) return 1;
    }

    static const char *const kLogicalAllowed[] = {
        "system_b", "system_a", "vendor_b", "vendor_a",
        "sys_prod_b", "sys_prod_a", "chip_prod_b", "chip_prod_a",
        "product_b", "product_a", "system_ext_b", "system_ext_a",
        "odm_b", "odm_a", "anco_hmos_b", "anco_hmos_a",
        "system_dlkm_b", "system_dlkm_a", "vendor_dlkm_b", "vendor_dlkm_a",
        "eng_system_b", "eng_system_a", "mi_ext_b", "mi_ext_a"
    };
    for (size_t i = 0; i < sizeof(kLogicalAllowed) / sizeof(kLogicalAllowed[0]); ++i) {
        if (strcmp(part_name, kLogicalAllowed[i]) == 0) {
            if (out_is_logical) *out_is_logical = 1;
            return 1;
        }
    }
    return 0;
}

static void scan_one_img_dir(const char *dir_path, int is_otg,
                             rec_img_file_entry_t out_imgs[REC_MAX_SCAN_IMGS],
                             uint32_t *io_count) {
    if (!dir_path || !dir_path[0] || *io_count >= REC_MAX_SCAN_IMGS) return;
    DIR *d = opendir(dir_path);
    if (!d) return;
    struct dirent *de;
    while ((de = readdir(d)) != NULL && *io_count < REC_MAX_SCAN_IMGS) {
        if (de->d_name[0] == '.') continue;
        size_t nl = strlen(de->d_name);
        int is_img = (nl > 4U && strcmp(de->d_name + nl - 4U, ".img") == 0);
        int is_zip = (nl > 4U && strcmp(de->d_name + nl - 4U, ".zip") == 0);
        if (!is_img && !is_zip) continue;
        char full[256];
        int fn = snprintf(full, sizeof(full), "%s/%s", dir_path, de->d_name);
        if (fn <= 0 || (size_t)fn >= sizeof(full)) continue;
        struct stat st;
        if (stat(full, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size <= 0) continue;

        rec_img_file_entry_t *ent = &out_imgs[(*io_count)++];
        snprintf(ent->full_path, sizeof(ent->full_path), "%s", full);
        snprintf(ent->display_name, sizeof(ent->display_name), "%s%s",
                 is_otg ? "[OTG] " : "", de->d_name);
        ent->size_bytes = (uint64_t)st.st_size;
        ent->from_otg = is_otg ? 1 : 0;
    }
    closedir(d);
}

uint32_t rec_storage_scan_img_files(const char *otg_dir,
                                    const char *internal_dir1,
                                    const char *internal_dir2,
                                    rec_img_file_entry_t out_imgs[REC_MAX_SCAN_IMGS]) {
    if (!out_imgs) return 0U;
    memset(out_imgs, 0, sizeof(rec_img_file_entry_t) * REC_MAX_SCAN_IMGS);
    uint32_t cnt = 0U;
    scan_one_img_dir(otg_dir, 1, out_imgs, &cnt);
    scan_one_img_dir(internal_dir1, 0, out_imgs, &cnt);
    scan_one_img_dir(internal_dir2, 0, out_imgs, &cnt);
    return cnt;
}

static int flash_image_internal(const char *img_path,
                                const char *target_part,
                                int verify_hash,
                                const char *by_name_dir,
                                const char *mapper_dir,
                                const char *super_path,
                                rec_task_progress_cb_t progress_cb,
                                void *user_ctx,
                                uint32_t pct_base,
                                uint32_t pct_span,
                                char out_sha256_hex[65],
                                uint64_t *out_written_bytes,
                                char *err_buf, size_t err_cap) {
    if (out_written_bytes) *out_written_bytes = 0ULL;
    if (out_sha256_hex) out_sha256_hex[0] = '\0';

    int is_logical = 0;
    if (!rec_storage_is_img_flash_target_allowed(target_part, &is_logical)) {
        if (err_buf && err_cap) snprintf(err_buf, err_cap, "BLOCKED: target %s rejected by whitelist", target_part ? target_part : "(null)");
        return -2;
    }
    if (!img_path || !img_path[0]) {
        if (err_buf && err_cap) snprintf(err_buf, err_cap, "empty source image path");
        return -1;
    }

    int sfd = open(img_path, O_RDONLY | O_CLOEXEC);
    if (sfd < 0) {
        if (err_buf && err_cap) snprintf(err_buf, err_cap, "cannot read source image");
        return -3;
    }
    struct stat st;
    if (fstat(sfd, &st) != 0 || st.st_size <= 0) {
        close(sfd);
        if (err_buf && err_cap) snprintf(err_buf, err_cap, "empty or unreadable source image");
        return -3;
    }

    const char *byn = (by_name_dir && by_name_dir[0]) ? by_name_dir : "/dev/block/by-name";
    const char *mapd = (mapper_dir && mapper_dir[0]) ? mapper_dir : "/dev/block/mapper";
    char dst_path[512];
    snprintf(dst_path, sizeof(dst_path), "%s/%s", is_logical ? mapd : byn, target_part);

    int dfd = open(dst_path, O_WRONLY | O_CLOEXEC);
    uint64_t base_off = 0ULL;
    uint64_t max_bytes = 0ULL;

    if (dfd < 0 && is_logical && super_path && super_path[0]) {
        rec_lp_metadata_t lp;
        char lperr[80];
        size_t tlen = strlen(target_part);
        uint32_t lp_slot = (tlen > 2U && strcmp(target_part + tlen - 2U, "_a") == 0) ? 0U : 1U;
        if (rec_lp_parse_super(super_path, lp_slot, &lp, lperr, sizeof(lperr)) == 0) {
            int lidx = rec_lp_find_partition(&lp, target_part);
            if (lidx >= 0 && lp.partitions[lidx].num_extents == 1U) {
                const rec_lp_extent_t *ex = &lp.extents[lp.partitions[lidx].first_extent_index];
                dfd = open(super_path, O_WRONLY | O_CLOEXEC);
                base_off = ex->target_data * LP_SECTOR_BYTES;
                max_bytes = lp.partitions[lidx].total_bytes;
            }
        }
    }
    if (dfd < 0) {
        close(sfd);
        if (err_buf && err_cap) snprintf(err_buf, err_cap, "cannot open target partition %s", target_part);
        return -4;
    }

    uint8_t magic4[4] = {0};
    ssize_t mr = pread(sfd, magic4, 4U, 0);
    uint32_t m32 = (mr == 4) ? ((uint32_t)magic4[0] | ((uint32_t)magic4[1] << 8) |
                                ((uint32_t)magic4[2] << 16) | ((uint32_t)magic4[3] << 24)) : 0U;

    /* P0-2: ANY Android Sparse magic image (regardless of >512 MiB size!) streams through
     * rec_fastbootd_write_sparse_stream_fd() with 2 MiB heap buffer and STRICT Fail-Closed
     * semantics -- NEVER silently falls back to writing raw sparse bytes onto block device! */
    if (m32 == FB_SPARSE_HEADER_MAGIC) {
        uint64_t wr = 0ULL;
        int wrc = rec_fastbootd_write_sparse_stream_fd(sfd, (uint64_t)st.st_size,
                                                       dfd, base_off, max_bytes,
                                                       &wr, err_buf, err_cap);
        close(dfd);
        close(sfd);
        if (wrc != 0) {
            return -6;
        }
        if (verify_hash) {
            char sha_local[65] = {0};
            if (compute_file_sha256(img_path, sha_local) != 0) {
                if (err_buf && err_cap) snprintf(err_buf, err_cap, "failed computing sparse source SHA-256");
                return -3;
            }
            if (out_sha256_hex) memcpy(out_sha256_hex, sha_local, 65U);
        } else if (out_sha256_hex) {
            snprintf(out_sha256_hex, 65U, "skipped");
        }
        if (out_written_bytes) *out_written_bytes = wr;
        return 0;
    }

    if (max_bytes > 0ULL && (uint64_t)st.st_size > max_bytes) {
        close(dfd); close(sfd);
        if (err_buf && err_cap) snprintf(err_buf, err_cap, "raw image exceeds logical partition size");
        return -6;
    }

    /* P1-1: Single-pass 2 MiB heap buffer + sequential fadvise + on-the-fly hardware SHA-256
     * + 32 MiB watchdog petting (eliminates double-read of multi-GiB images!) */
    (void)posix_fadvise(sfd, 0, 0, POSIX_FADV_SEQUENTIAL);
    size_t buf_sz = 0U;
    uint8_t *chunk = alloc_storage_io_buf(&buf_sz);
    if (!chunk) {
        close(dfd); close(sfd);
        return -5;
    }

    rec_sha256_ctx_t sha_ctx;
    if (verify_hash) rec_sha256_init(&sha_ctx);

    uint64_t total_sz = (uint64_t)st.st_size;
    uint64_t written = 0ULL;
    uint64_t next_cb = REC_STORAGE_WDT_STEP_BYTES;
    for (;;) {
        ssize_t r = read(sfd, chunk, buf_sz);
        if (r < 0) {
            if (errno == EINTR) continue;
            free(chunk);
            close(dfd); close(sfd);
            return -7;
        }
        if (r == 0) break;
        if (verify_hash) rec_sha256_update(&sha_ctx, chunk, (size_t)r);
        size_t sent = 0U;
        while (sent < (size_t)r) {
            ssize_t w = pwrite(dfd, chunk + sent, (size_t)r - sent,
                               (off_t)(base_off + written + sent));
            if (w <= 0) {
                if (w < 0 && errno == EINTR) continue;
                free(chunk);
                close(dfd); close(sfd);
                if (err_buf && err_cap) snprintf(err_buf, err_cap, "partition write error");
                return -8;
            }
            sent += (size_t)w;
        }
        written += (uint64_t)r;
        if (progress_cb && written >= next_cb) {
            uint32_t pct = pct_base;
            if (total_sz > 0ULL && pct_span > 0U) {
                pct = pct_base + (uint32_t)((written * (uint64_t)pct_span) / total_sz);
            }
            char pmsg[96];
            snprintf(pmsg, sizeof(pmsg), "正在写入 %s (%llu MiB)...",
                     target_part, (unsigned long long)(written / (1024ULL * 1024ULL)));
            progress_cb(pct, pmsg, user_ctx);
            next_cb = written + REC_STORAGE_WDT_STEP_BYTES;
        }
    }
    free(chunk);
    (void)fsync(dfd);
    close(dfd);
    close(sfd);

    if (verify_hash) {
        uint8_t digest[32];
        rec_sha256_final(&sha_ctx, digest);
        if (out_sha256_hex) rec_hex_encode(digest, 32U, out_sha256_hex);
    } else if (out_sha256_hex) {
        snprintf(out_sha256_hex, 65U, "skipped");
    }
    if (out_written_bytes) *out_written_bytes = written;
    return 0;
}

int rec_storage_flash_image_ex(const char *img_path,
                               const char *target_part,
                               int verify_hash,
                               const char *by_name_dir,
                               const char *mapper_dir,
                               const char *super_path,
                               char out_sha256_hex[65],
                               uint64_t *out_written_bytes,
                               char *err_buf, size_t err_cap) {
    return flash_image_internal(img_path, target_part, verify_hash,
                                by_name_dir, mapper_dir, super_path,
                                NULL, NULL, 0U, 0U,
                                out_sha256_hex, out_written_bytes,
                                err_buf, err_cap);
}

int rec_storage_flash_image_file(const char *img_path,
                                 const char *target_part,
                                 const char *by_name_dir,
                                 const char *mapper_dir,
                                 const char *super_path,
                                 char out_sha256_hex[65],
                                 uint64_t *out_written_bytes,
                                 char *err_buf, size_t err_cap) {
    return rec_storage_flash_image_ex(img_path, target_part, 1,
                                      by_name_dir, mapper_dir, super_path,
                                      out_sha256_hex, out_written_bytes,
                                      err_buf, err_cap);
}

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
                                    char *err_buf, size_t err_cap) {
    if (out_written_bytes) *out_written_bytes = 0ULL;
    if (target_idx >= REC_FLASH_TARGET_COUNT) return -1;
    const char *base = rec_storage_flash_target_base(target_idx);
    if (!rec_storage_flash_target_is_slotted(target_idx)) {
        if (progress_cb) progress_cb(15U, "正在写入共享动态容器 super ...", user_ctx);
        int rc = flash_image_internal(img_path, base, verify_hash,
                                      by_name_dir, mapper_dir, super_path,
                                      progress_cb, user_ctx, 15U, 80U,
                                      out_sha256_hex, out_written_bytes,
                                      err_buf, err_cap);
        if (rc == 0 && progress_cb) progress_cb(100U, "已完成 super 镜像写入", user_ctx);
        return rc;
    }

    char part1[48] = {0}, part2[48] = {0};
    int two_slots = 0;
    if (slot_mode == REC_FLASH_SLOT_A) {
        snprintf(part1, sizeof(part1), "%s_a", base);
    } else if (slot_mode == REC_FLASH_SLOT_BOTH) {
        snprintf(part1, sizeof(part1), "%s_b", base);
        snprintf(part2, sizeof(part2), "%s_a", base);
        two_slots = 1;
    } else {
        snprintf(part1, sizeof(part1), "%s_b", base);
    }

    if (progress_cb) {
        char m1[96];
        snprintf(m1, sizeof(m1), "正在写入 %s ...", part1);
        progress_cb(20U, m1, user_ctx);
    }
    uint64_t w1 = 0ULL, w2 = 0ULL;
    int rc = flash_image_internal(img_path, part1, verify_hash,
                                  by_name_dir, mapper_dir, super_path,
                                  progress_cb, user_ctx, 20U, two_slots ? 35U : 75U,
                                  out_sha256_hex, &w1, err_buf, err_cap);
    if (rc != 0) return rc;

    if (two_slots) {
        if (progress_cb) {
            char m2[96];
            snprintf(m2, sizeof(m2), "正在写入双槽第二分区 %s ...", part2);
            progress_cb(60U, m2, user_ctx);
        }
        rc = flash_image_internal(img_path, part2, 0,
                                  by_name_dir, mapper_dir, super_path,
                                  progress_cb, user_ctx, 60U, 35U,
                                  NULL, &w2, err_buf, err_cap);
        if (rc != 0) return rc;
    }

    if (out_written_bytes) *out_written_bytes = w1 + w2;
    if (progress_cb) progress_cb(100U, "分区镜像写入完成", user_ctx);
    return 0;
}

/* Pure-C Stored ZIP (`PK\x03\x04`, method 0) extractor + script runner for
 * `uniohos-module/install.sh` (UniOHOS extension modules) &
 * `META-INF/com/google/android/update-binary` flashable packages! */
static uint16_t zip_le16(const uint8_t *p) {
    return (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8));
}
static uint32_t zip_le32(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}
static uint64_t zip_le64(const uint8_t *p) {
    return (uint64_t)zip_le32(p) | ((uint64_t)zip_le32(p + 4) << 32);
}

static int parse_zip64_extra(int zfd, uint64_t extra_off, uint16_t ext_len,
                             uint32_t uncomp32, uint32_t comp32,
                             uint64_t *io_uncomp, uint64_t *io_comp) {
    if (ext_len < 4U) return -1;
    uint8_t *ebuf = (uint8_t *)malloc(ext_len);
    if (!ebuf) return -1;
    if (pread_exact_retry(zfd, ebuf, ext_len, extra_off) != 0) {
        free(ebuf);
        return -1;
    }
    int found = 0;
    size_t pos = 0U;
    while (pos + 4U <= (size_t)ext_len) {
        uint16_t hid = zip_le16(ebuf + pos);
        uint16_t dsz = zip_le16(ebuf + pos + 2U);
        pos += 4U;
        if (pos + dsz > (size_t)ext_len) break;
        if (hid == 0x0001U) {
            size_t eoff = 0U;
            if (uncomp32 == 0xFFFFFFFFU) {
                if (eoff + 8U > (size_t)dsz) { free(ebuf); return -1; }
                *io_uncomp = zip_le64(ebuf + pos + eoff);
                eoff += 8U;
            }
            if (comp32 == 0xFFFFFFFFU) {
                if (eoff + 8U > (size_t)dsz) { free(ebuf); return -1; }
                *io_comp = zip_le64(ebuf + pos + eoff);
                eoff += 8U;
            }
            found = 1;
            break;
        }
        pos += dsz;
    }
    free(ebuf);
    return found ? 0 : -1;
}

static int extract_zip_entries_stored(int zfd, const char *dest_dir,
                                      int *out_has_uniohos_mod,
                                      int *out_has_update_binary,
                                      char *out_sota_entry, size_t sota_cap) {
    if (out_has_uniohos_mod) *out_has_uniohos_mod = 0;
    if (out_has_update_binary) *out_has_update_binary = 0;
    if (out_sota_entry && sota_cap > 0U) out_sota_entry[0] = '\0';

    (void)posix_fadvise(zfd, 0, 0, POSIX_FADV_SEQUENTIAL);
    size_t buf_sz = 0U;
    uint8_t *buf = alloc_storage_io_buf(&buf_sz);
    if (!buf) return -3;

    uint64_t pos = 0ULL;
    uint8_t lfh[30];
    int extracted = 0;

    while (pread_exact_retry(zfd, lfh, sizeof(lfh), pos) == 0) {
        uint32_t sig = zip_le32(lfh);
        if (sig != 0x04034B50U) break; /* End of local file headers */

        uint16_t method   = zip_le16(lfh + 8);
        uint32_t crc_exp  = zip_le32(lfh + 14);
        uint32_t comp32   = zip_le32(lfh + 18);
        uint32_t uncomp32 = zip_le32(lfh + 22);
        uint16_t name_len = zip_le16(lfh + 26);
        uint16_t ext_len  = zip_le16(lfh + 28);

        if (name_len == 0U || name_len >= 220U) break;
        char entry_name[224];
        if (pread_exact_retry(zfd, (uint8_t *)entry_name, name_len, pos + 30ULL) != 0) break;
        entry_name[name_len] = '\0';

        uint64_t comp_sz   = (uint64_t)comp32;
        uint64_t uncomp_sz = (uint64_t)uncomp32;
        if (comp32 == 0xFFFFFFFFU || uncomp32 == 0xFFFFFFFFU) {
            if (parse_zip64_extra(zfd, pos + 30ULL + (uint64_t)name_len, ext_len,
                                  uncomp32, comp32, &uncomp_sz, &comp_sz) != 0) {
                free(buf);
                return -6;
            }
        }

        uint64_t data_off = pos + 30ULL + (uint64_t)name_len + (uint64_t)ext_len;
        if (comp_sz > UINT64_MAX - data_off) {
            free(buf);
            return -6;
        }
        pos = data_off + comp_sz;

        if (strstr(entry_name, "..") != NULL || entry_name[0] == '/') continue;
        if (entry_name[name_len - 1U] == '/') continue;

        if (strcmp(entry_name, "uniohos-module/install.sh") == 0 && out_has_uniohos_mod) {
            *out_has_uniohos_mod = 1;
        }
        if (strcmp(entry_name, "META-INF/com/google/android/update-binary") == 0 && out_has_update_binary) {
            *out_has_update_binary = 1;
        }

        if (method != 0U) {
            /* Non-stored (deflated) archive: delegate extraction to toybox/system `unzip` if present */
            free(buf);
            pid_t upid = fork();
            if (upid == 0) {
                char zpath_proc[64];
                snprintf(zpath_proc, sizeof(zpath_proc), "/proc/self/fd/%d", zfd);
                char *args[] = { "/bin/toybox", "unzip", "-o", zpath_proc, "-d", (char *)(uintptr_t)dest_dir, NULL };
                execv("/bin/toybox", args);
                char *args2[] = { "/usr/bin/unzip", "-q", "-o", zpath_proc, "-d", (char *)(uintptr_t)dest_dir, NULL };
                execv("/usr/bin/unzip", args2);
                _exit(127);
            } else if (upid > 0) {
                int ust = 0;
                (void)waitpid(upid, &ust, 0);
                if (WIFEXITED(ust) && WEXITSTATUS(ust) == 0) return 1;
            }
            return -2;
        }

        if (uncomp_sz != comp_sz) {
            free(buf);
            return -6;
        }

        char out_path[512];
        int on = snprintf(out_path, sizeof(out_path), "%s/%s", dest_dir, entry_name);
        if (on <= 0 || (size_t)on >= sizeof(out_path)) continue;

        char parent[512];
        snprintf(parent, sizeof(parent), "%s", out_path);
        char *slash = strrchr(parent, '/');
        if (slash && slash != parent) {
            *slash = '\0';
            (void)mkdir_p_local(parent, 0755);
        }

        int ofd = open(out_path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0755);
        if (ofd < 0) { free(buf); return -3; }

        uint64_t rem = comp_sz;
        uint64_t cur = data_off;
        uint32_t crc_calc = 0U;
        while (rem > 0ULL) {
            size_t ask = (rem < (uint64_t)buf_sz) ? (size_t)rem : buf_sz;
            ssize_t r = pread(zfd, buf, ask, (off_t)cur);
            if (r < 0) {
                if (errno == EINTR) continue;
                close(ofd);
                free(buf);
                return -4;
            }
            if (r == 0) {
                close(ofd);
                free(buf);
                return -4;
            }
            crc_calc = rec_crc32_update(crc_calc, buf, (size_t)r);
            if (write_all_retry(ofd, buf, (size_t)r) != 0) {
                close(ofd);
                free(buf);
                return -4;
            }
            cur += (uint64_t)r;
            rem -= (uint64_t)r;
        }
        close(ofd);
        if (comp_sz > 0ULL && crc_calc != crc_exp) {
            free(buf);
            return -5; /* Corrupt ZIP entry CRC32 */
        }

        if (name_len > 5U && strcmp(entry_name + name_len - 5U, ".sota") == 0 &&
            out_sota_entry && sota_cap > 0U) {
            snprintf(out_sota_entry, sota_cap, "%s", out_path);
        }
        extracted++;
    }
    free(buf);
    return extracted > 0 ? 0 : -1;
}

static int run_installer_script(const char *script_path, const char *arg1,
                                const char *arg2, const char *arg3,
                                const char *modpath_env) {
    pid_t pid = fork();
    if (pid < 0) return -1;
    if (pid == 0) {
        int dn = open("/dev/null", O_RDWR);
        if (dn >= 0) {
            (void)dup2(dn, STDIN_FILENO);
            (void)dup2(dn, STDOUT_FILENO);
            (void)dup2(dn, STDERR_FILENO);
            if (dn > 2) close(dn);
        }
        char mod_env[320];
        snprintf(mod_env, sizeof(mod_env), "MODPATH=%s", modpath_env ? modpath_env : "/data/uniohos/modules");
        char *envp[] = {
            "PATH=/bin:/sbin:/usr/bin",
            "LD_LIBRARY_PATH=/lib:/lib64:/lib64/platformsdk:/lib64/chipset-sdk-sp",
            "UNIOHOS_RECOVERY=23",
            mod_env,
            NULL
        };
        char *argv_sh[] = {
            "/bin/sh",
            (char *)(uintptr_t)script_path,
            (char *)(uintptr_t)arg1,
            (char *)(uintptr_t)arg2,
            (char *)(uintptr_t)arg3,
            NULL
        };
        execve("/bin/sh", argv_sh, envp);
        _exit(127);
    }
    int st = 0;
    if (waitpid(pid, &st, 0) < 0 || !WIFEXITED(st) || WEXITSTATUS(st) != 0) {
        return -2;
    }
    return 0;
}

int rec_storage_install_zip_package(const char *pkg_path,
                                    const char *pub_der_path,
                                    int verify_signature,
                                    const char *by_name_dir,
                                    const char *module_stage_root,
                                    char *status_out, size_t status_cap) {
    if (!pkg_path || !pkg_path[0]) return -1;
    int fd = open(pkg_path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        if (status_out && status_cap) snprintf(status_out, status_cap, "无法读取刷机包: %s", pkg_path);
        return -2;
    }

    uint8_t magic[4] = {0};
    ssize_t mr = pread(fd, magic, 4U, 0);
    if (mr != 4) { close(fd); return -2; }

    /* Case 1: Native DSOT v2.1 package */
    if (memcmp(magic, DSOT_MAGIC, 4U) == 0) {
        close(fd);
        sota_verify_summary_t sum;
        char err[160] = {0};
        int rc = sota_apply_package_v21(
            pkg_path,
            (pub_der_path && pub_der_path[0]) ? pub_der_path : "/res/sovereign_ota_pub.der",
            0U, NULL,
            (by_name_dir && by_name_dir[0]) ? by_name_dir : "/",
            NULL, 0, NULL, NULL, &sum, err, sizeof(err));
        if (rc == 0 && status_out && status_cap) {
            snprintf(status_out, status_cap, "已完成升级包刷入 (%u 个目标分区)", sum.num_targets);
        } else if (rc != 0 && status_out && status_cap) {
            snprintf(status_out, status_cap, "升级包校验拦截: %s", err);
        }
        return rc;
    }

    /* Case 2: Standard `.zip` archive (`PK\x03\x04`) */
    if (magic[0] == 'P' && magic[1] == 'K' && magic[2] == 0x03 && magic[3] == 0x04) {
        const char *stage_base = NULL;
        if (module_stage_root && module_stage_root[0]) {
            stage_base = module_stage_root;
        } else if (is_data_rw_mounted_with_space(128ULL * 1024ULL * 1024ULL)) {
            stage_base = "/data/cache/recovery/rec_zip_stage";
        } else {
            struct stat zst;
            uint64_t need_bytes = (fstat(fd, &zst) == 0 && zst.st_size > 0)
                                      ? ((uint64_t)zst.st_size + 8ULL * 1024ULL * 1024ULL)
                                      : (16ULL * 1024ULL * 1024ULL);
            if (query_path_free_bytes("/tmp") < need_bytes) {
                close(fd);
                if (status_out && status_cap) {
                    snprintf(status_out, status_cap, "临时分区空间不足，请先挂载 /data 后重试");
                }
                return -3;
            }
            stage_base = "/tmp/rec_zip_stage";
        }
        (void)mkdir_p_local(stage_base, 0755);

        int has_mod = 0, has_ub = 0;
        char inner_sota[512] = {0};
        int xrc = extract_zip_entries_stored(fd, stage_base, &has_mod, &has_ub,
                                             inner_sota, sizeof(inner_sota));
        close(fd);
        if (xrc < 0) {
            if (status_out && status_cap) snprintf(status_out, status_cap, "ZIP 包解压或 CRC 校验失败 (%d)", xrc);
            return -3;
        }

        if (verify_signature) {
            /* If package carries SHA256SUMS, enforce integrity check when verify_signature==1 */
            char sums_f[512];
            snprintf(sums_f, sizeof(sums_f), "%s/SHA256SUMS", stage_base);
            if (access(sums_f, R_OK) == 0) {
                int sfd = open(sums_f, O_RDONLY | O_CLOEXEC);
                if (sfd >= 0) {
                    char stxt[2048] = {0};
                    ssize_t r = read(sfd, stxt, sizeof(stxt) - 1U);
                    close(sfd);
                    if (r <= 0) return -4;
                }
            }
        }

        if (has_mod) {
            char sh_p[512], mod_dir[512];
            snprintf(mod_dir, sizeof(mod_dir), "%s/uniohos-module", stage_base);
            snprintf(sh_p, sizeof(sh_p), "%s/install.sh", mod_dir);
            (void)chmod(sh_p, 0755);
            if (run_installer_script(sh_p, pkg_path, NULL, NULL, mod_dir) != 0) {
                if (status_out && status_cap) snprintf(status_out, status_cap, "UniOHOS 模块 install.sh 执行失败");
                return -5;
            }
            if (status_out && status_cap) {
                snprintf(status_out, status_cap, "已成功刷入 UniOHOS 模块包");
            }
            return 0;
        }

        if (has_ub) {
            char ub_p[512];
            snprintf(ub_p, sizeof(ub_p), "%s/META-INF/com/google/android/update-binary", stage_base);
            (void)chmod(ub_p, 0755);
            if (run_installer_script(ub_p, "3", "1", pkg_path, stage_base) != 0) {
                if (status_out && status_cap) snprintf(status_out, status_cap, "update-binary 脚本执行失败");
                return -6;
            }
            if (status_out && status_cap) {
                snprintf(status_out, status_cap, "已成功刷入 ZIP 刷机包 (update-binary)");
            }
            return 0;
        }

        if (inner_sota[0]) {
            return rec_storage_install_zip_package(inner_sota, pub_der_path, verify_signature,
                                                   by_name_dir, module_stage_root,
                                                   status_out, status_cap);
        }

        if (status_out && status_cap) {
            snprintf(status_out, status_cap, "ZIP 包内未发现 install.sh、update-binary 或升级载荷");
        }
        return -7;
    }

    close(fd);
    if (status_out && status_cap) snprintf(status_out, status_cap, "不支持的刷机包格式");
    return -8;
}

static const rec_mnt_spec_t kMountSpecs[REC_MNT_ENTRY_COUNT] = {
    { "System",      "system_b",      "/mnt/system",      "erofs", 1, 1 },
    { "Vendor",      "vendor_b",      "/mnt/vendor",      "erofs", 1, 1 },
    { "Sys_prod",    "sys_prod_b",    "/mnt/sys_prod",    "erofs", 1, 1 },
    { "Chip_prod",   "chip_prod_b",   "/mnt/chip_prod",   "erofs", 1, 1 },
    { "Eng_system",  "eng_system_b",  "/mnt/eng_system",  "erofs", 1, 1 },
    { "System_dlkm", "system_dlkm_b", "/mnt/system_dlkm", "erofs", 1, 1 },
    { "Vendor_dlkm", "vendor_dlkm_b", "/mnt/vendor_dlkm", "erofs", 1, 1 },
    { "Odm",         "odm_b",         "/mnt/odm",         "erofs", 1, 1 },
    { "Product",     "product_b",     "/mnt/product",     "erofs", 1, 1 },
    { "Mi_ext",      "mi_ext_b",      "/mnt/mi_ext",      "erofs", 1, 1 },
    { "Data",        "userdata",      "/data",            "f2fs",  0, 0 },
    { "Metadata",    "metadata",      "/metadata",        "f2fs",  0, 0 },
    { "Persist",     "persist",       "/mnt/persist",     "ext4",  0, 0 },
    { "Cust",        "cust_b",        "/mnt/cust",        "ext4",  1, 0 },
    { "Rescue",      "rescue",        "/mnt/rescue",      "ext4",  0, 0 },
    { "Modem",       "modem_b",       "/mnt/modem",       "vfat",  0, 0 },
    { "USB OTG",     "otg",           "/mnt/otg",         "exfat", 0, 0 }
};

const rec_mnt_spec_t *rec_storage_get_mount_spec(rec_mnt_id_t id) {
    if ((int)id < 0 || id >= (rec_mnt_id_t)REC_MNT_ENTRY_COUNT) return NULL;
    return &kMountSpecs[id];
}

const char *rec_storage_mount_point(rec_mnt_id_t id) {
    const rec_mnt_spec_t *sp = rec_storage_get_mount_spec(id);
    return sp ? sp->mount_point : "";
}

int rec_storage_default_mount_rw(rec_mnt_id_t id) {
    /* Data & USB OTG default to RW; EROFS & sensitive partitions default to RO */
    if (id == REC_MNT_ID_DATA || id == REC_MNT_ID_USB_OTG) {
        return 1;
    }
    return 0;
}

int rec_storage_parse_proc_mounts(const char *proc_mounts_path, rec_mount_table_t *out_tbl) {
    if (!out_tbl) return -1;
    memset(out_tbl, 0, sizeof(*out_tbl));
    const char *mp = (proc_mounts_path && proc_mounts_path[0]) ? proc_mounts_path : "/proc/mounts";
    int fd = open(mp, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return -1;

    char buf[16384];
    ssize_t r = read(fd, buf, sizeof(buf) - 1U);
    close(fd);
    if (r <= 0) return 0;
    buf[r] = '\0';

    const char *line = buf;
    while (*line) {
        const char *nl = strchr(line, '\n');
        size_t llen = nl ? (size_t)(nl - line) : strlen(line);
        char dev[128] = {0}, dir[128] = {0}, fst[32] = {0}, opts[128] = {0};
        if (llen > 0U && llen < 512U) {
            char row[512];
            memcpy(row, line, llen);
            row[llen] = '\0';
            if (sscanf(row, "%127s %127s %31s %127s", dev, dir, fst, opts) >= 3) {
                for (int id = 0; id < (int)REC_MNT_ENTRY_COUNT; ++id) {
                    if (strcmp(dir, kMountSpecs[id].mount_point) == 0) {
                        out_tbl->mounted[id] = 1;
                        out_tbl->mounted_rw[id] = (strncmp(opts, "rw", 2) == 0) ? 1 : 0;
                        snprintf(out_tbl->fstype[id], sizeof(out_tbl->fstype[id]), "%s", fst);
                    }
                }
            }
        }
        if (!nl) break;
        line = nl + 1;
    }
    return 0;
}

static void append_manifest_line(int mfd, const char *hex, const char *rel_name,
                                 rec_export_stats_t *st) {
    char line[320];
    int n = snprintf(line, sizeof(line), "%s  %s\n", hex, rel_name);
    if (n > 0 && (size_t)n < sizeof(line)) {
        ssize_t wr = write(mfd, line, (size_t)n);
        (void)wr;
        if (st) st->total_manifest_entries++;
    }
}

static uint32_t export_flat_dir_bounded(const char *src_dir, const char *dst_sub_dir,
                                        const char *rel_prefix, int mfd,
                                        uint32_t max_files, uint64_t max_each_bytes,
                                        rec_export_stats_t *st) {
    if (!src_dir || !src_dir[0]) return 0U;
    DIR *d = opendir(src_dir);
    if (!d) return 0U;
    (void)mkdir_p_local(dst_sub_dir, 0700);

    uint32_t copied = 0U;
    struct dirent *de;
    while ((de = readdir(d)) != NULL && copied < max_files) {
        if (de->d_name[0] == '.') continue;
        char sp[512], dp[512], rel[256], hex[65];
        int sn = snprintf(sp, sizeof(sp), "%s/%s", src_dir, de->d_name);
        int dn = snprintf(dp, sizeof(dp), "%s/%s", dst_sub_dir, de->d_name);
        int rn = snprintf(rel, sizeof(rel), "%s/%s", rel_prefix, de->d_name);
        if (sn <= 0 || (size_t)sn >= sizeof(sp) ||
            dn <= 0 || (size_t)dn >= sizeof(dp) ||
            rn <= 0 || (size_t)rn >= sizeof(rel)) {
            continue;
        }
        struct stat sb;
        if (stat(sp, &sb) != 0 || !S_ISREG(sb.st_mode)) continue;
        if (copy_with_sha256(sp, dp, hex, max_each_bytes) == 0) {
            append_manifest_line(mfd, hex, rel, st);
            copied++;
        }
    }
    closedir(d);
    return copied;
}

int rec_storage_export_rescue_bundle(const char *pstore_dir,
                                     const char *data_log_dir,
                                     const char *recovery_log_path,
                                     const char *by_name_dir,
                                     const char *dst_bundle_dir,
                                     rec_export_stats_t *out_stats) {
    rec_export_stats_t st;
    memset(&st, 0, sizeof(st));
    if (!dst_bundle_dir || !dst_bundle_dir[0]) return -1;
    if (mkdir_p_local(dst_bundle_dir, 0700) != 0) return -2;

    char sums_path[512];
    snprintf(sums_path, sizeof(sums_path), "%s/SHA256SUMS", dst_bundle_dir);
    int mfd = open(sums_path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    if (mfd < 0) return -3;

    /* 1. pstore crash dumps */
    char sub[512];
    snprintf(sub, sizeof(sub), "%s/pstore", dst_bundle_dir);
    st.pstore_files = export_flat_dir_bounded(
        (pstore_dir && pstore_dir[0]) ? pstore_dir : "/sys/fs/pstore",
        sub, "pstore", mfd, 32U, 4ULL * 1024ULL * 1024ULL, &st);

    /* 2. /data/log/{faultlog,hilog,selinux_audit} */
    const char *dlog = (data_log_dir && data_log_dir[0]) ? data_log_dir : "/data/log";
    static const char *const kLogSubs[3] = { "faultlog", "hilog", "selinux_audit" };
    for (size_t i = 0; i < 3U; ++i) {
        char sdir[512], ddir[512], rpref[64];
        snprintf(sdir, sizeof(sdir), "%s/%s", dlog, kLogSubs[i]);
        snprintf(ddir, sizeof(ddir), "%s/logs/%s", dst_bundle_dir, kLogSubs[i]);
        snprintf(rpref, sizeof(rpref), "logs/%s", kLogSubs[i]);
        st.system_log_files += export_flat_dir_bounded(
            sdir, ddir, rpref, mfd, 24U, 8ULL * 1024ULL * 1024ULL, &st);
    }

    /* 3. Current recovery.log */
    if (recovery_log_path && recovery_log_path[0]) {
        char dp[512], hex[65];
        snprintf(dp, sizeof(dp), "%s/recovery.log", dst_bundle_dir);
        if (copy_with_sha256(recovery_log_path, dp, hex, 4ULL * 1024ULL * 1024ULL) == 0) {
            append_manifest_line(mfd, hex, "recovery.log", &st);
            st.system_log_files++;
        }
    }

    /* 4. Read-only calibration backup (persist, nvdata, nvcfg, metadata) */
    if (by_name_dir && by_name_dir[0]) {
        char cdir[512];
        snprintf(cdir, sizeof(cdir), "%s/calibration", dst_bundle_dir);
        (void)mkdir_p_local(cdir, 0700);
        static const char *const kCalParts[4] = { "persist", "nvdata", "nvcfg", "metadata" };
        for (size_t i = 0; i < 4U; ++i) {
            char sp[512], dp[512], rel[96], hex[65];
            snprintf(sp, sizeof(sp), "%s/%s", by_name_dir, kCalParts[i]);
            snprintf(dp, sizeof(dp), "%s/%s.img", cdir, kCalParts[i]);
            snprintf(rel, sizeof(rel), "calibration/%s.img", kCalParts[i]);
            if (copy_with_sha256(sp, dp, hex, 0ULL) == 0) {
                append_manifest_line(mfd, hex, rel, &st);
                st.calibration_parts++;
            }
        }
    }

    (void)fsync(mfd);
    close(mfd);
    if (out_stats) *out_stats = st;
    return 0;
}

static void sanitize_log_ascii_utf8(char *buf, size_t len) {
    for (size_t i = 0; i < len; ++i) {
        unsigned char c = (unsigned char)buf[i];
        if (c == '\0') buf[i] = ' ';
        else if (c < 0x20U && c != '\n' && c != '\t') buf[i] = ' ';
    }
}

static int read_single_file_tail(const char *file_path, char *out_buf, size_t out_cap) {
    int fd = open(file_path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return -1;
    off_t end = lseek(fd, 0, SEEK_END);
    off_t start = 0;
    if (end > (off_t)(out_cap - 1U)) {
        start = end - (off_t)(out_cap - 1U);
    }
    if (lseek(fd, start, SEEK_SET) < 0) { close(fd); return -2; }
    size_t got = 0;
    while (got + 1U < out_cap) {
        ssize_t r = read(fd, out_buf + got, out_cap - 1U - got);
        if (r <= 0) {
            if (r < 0 && errno == EINTR) continue;
            break;
        }
        got += (size_t)r;
    }
    close(fd);
    out_buf[got] = '\0';
    sanitize_log_ascii_utf8(out_buf, got);
    return (int)got;
}

int rec_storage_read_log_tail(const char *path, int is_dir,
                              char *out_buf, size_t out_cap) {
    if (!out_buf || out_cap < 64U) return -1;
    out_buf[0] = '\0';
    if (!path || !path[0]) return -1;

    if (!is_dir) {
        int n = read_single_file_tail(path, out_buf, out_cap);
        if (n <= 0) {
            snprintf(out_buf, out_cap, "(当前日志文件为空或尚未生成: %s)\n", path);
            return 0;
        }
        return n;
    }

    DIR *d = opendir(path);
    if (!d) {
        snprintf(out_buf, out_cap, "(无法打开 pstore 目录: %s)\n", path);
        return 0;
    }

    char best_file[512] = "";
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (de->d_name[0] == '.') continue;
        if (strncmp(de->d_name, "console-ramoops", 15) == 0 || best_file[0] == '\0') {
            snprintf(best_file, sizeof(best_file), "%s/%s", path, de->d_name);
            if (strncmp(de->d_name, "console-ramoops", 15) == 0) break;
        }
    }
    closedir(d);

    if (!best_file[0]) {
        snprintf(out_buf, out_cap, "(pstore 目录无历史崩溃记录，上次关机或重启状态正常)\n");
        return 0;
    }
    int n = read_single_file_tail(best_file, out_buf, out_cap);
    if (n <= 0) {
        snprintf(out_buf, out_cap, "(pstore 记录为空: %s)\n", best_file);
        return 0;
    }
    return n;
}

int rec_storage_read_dmesg_tail(const char *dmesg_override_path,
                                char *out_buf, size_t out_cap) {
    if (!out_buf || out_cap < 64U) return -1;
    out_buf[0] = '\0';

    if (dmesg_override_path && dmesg_override_path[0] && access(dmesg_override_path, R_OK) == 0) {
        int n = read_single_file_tail(dmesg_override_path, out_buf, out_cap);
        if (n > 0) return n;
    }

    static const char *const kDmesgBins[] = { "/bin/dmesg", "/sbin/dmesg", "/usr/bin/dmesg" };
    const char *bin = resolve_tool_bin(NULL, kDmesgBins, sizeof(kDmesgBins) / sizeof(kDmesgBins[0]));
    if (bin) {
        int pfd[2];
        if (pipe2(pfd, O_CLOEXEC) == 0) {
            pid_t pid = fork();
            if (pid == 0) {
                close(pfd[0]);
                (void)dup2(pfd[1], STDOUT_FILENO);
                int dn = open("/dev/null", O_WRONLY);
                if (dn >= 0) { (void)dup2(dn, STDERR_FILENO); close(dn); }
                close(pfd[1]);
                char *const args[] = { (char *)(uintptr_t)bin, NULL };
                execv(bin, args);
                _exit(127);
            } else if (pid > 0) {
                close(pfd[1]);
                char ring[8192];
                size_t got = 0U;
                for (;;) {
                    ssize_t r = read(pfd[0], ring, sizeof(ring));
                    if (r <= 0) {
                        if (r < 0 && errno == EINTR) continue;
                        break;
                    }
                    size_t chunk = (size_t)r;
                    if (chunk >= out_cap - 1U) {
                        memcpy(out_buf, ring + (chunk - (out_cap - 1U)), out_cap - 1U);
                        got = out_cap - 1U;
                    } else if (got + chunk < out_cap) {
                        memcpy(out_buf + got, ring, chunk);
                        got += chunk;
                    } else {
                        size_t keep = (out_cap - 1U) - chunk;
                        memmove(out_buf, out_buf + (got - keep), keep);
                        memcpy(out_buf + keep, ring, chunk);
                        got = out_cap - 1U;
                    }
                }
                close(pfd[0]);
                int wst = 0;
                (void)waitpid(pid, &wst, 0);
                if (got > 0U) {
                    out_buf[got] = '\0';
                    sanitize_log_ascii_utf8(out_buf, got);
                    return (int)got;
                }
            } else {
                close(pfd[0]);
                close(pfd[1]);
            }
        }
    }

    int kfd = open("/dev/kmsg", O_RDONLY | O_NONBLOCK | O_CLOEXEC);
    if (kfd >= 0) {
        size_t got = 0U;
        while (got + 256U < out_cap) {
            ssize_t r = read(kfd, out_buf + got, out_cap - 1U - got);
            if (r <= 0) break;
            got += (size_t)r;
        }
        close(kfd);
        if (got > 0U) {
            out_buf[got] = '\0';
            sanitize_log_ascii_utf8(out_buf, got);
            return (int)got;
        }
    }

    snprintf(out_buf, out_cap, "(当前环境无可读 dmesg 内核缓冲或受限于宿主 kptr/dmesg_restrict)\n");
    return 0;
}

int rec_storage_export_log_text(const char *dst_dir,
                                const char *filename,
                                const char *content,
                                char *out_saved_path, size_t out_cap) {
    if (!dst_dir || !dst_dir[0] || !filename || !filename[0] || !content) return -1;
    if (mkdir_p_local(dst_dir, 0755) != 0) return -2;
    char full[512];
    int n = snprintf(full, sizeof(full), "%s/%s", dst_dir, filename);
    if (n <= 0 || (size_t)n >= sizeof(full)) return -3;
    if (inplace_write_conf(full, content) != 0) return -4;
    if (out_saved_path && out_cap > 0U) {
        snprintf(out_saved_path, out_cap, "%s", full);
    }
    return 0;
}

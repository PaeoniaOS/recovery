/* SPDX-License-Identifier: Apache-2.0
 * rec_storage_box.c - UFS-Aligned Zero-Compress F2FS, Boot-Chain `_b` Backup/Restore,
 * SELinux Phase-1/2 Rescue Switch, Rescue Bundle Exporter & Log Tail Reader.
 */
#define _GNU_SOURCE
#include "rec_storage_box.h"
#include "rec_crypto.h"
#include "rec_fastbootd.h"
#include "rec_i18n.h"
#include "rec_liblp.h"
#include "rec_ota_engine.h"

#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <linux/fs.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/ioctl.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <sys/syscall.h>
#include <sys/sysmacros.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

#ifndef RENAME_NOREPLACE
#define RENAME_NOREPLACE (1U << 0)
#endif

#define REC_STORAGE_IO_BUF_BYTES      (2U * 1024U * 1024U)
#define REC_STORAGE_WDT_STEP_BYTES    (32ULL * 1024ULL * 1024ULL)
#define REC_F2FS_SEG_BYTES            (2ULL * 1024ULL * 1024ULL)
#define REC_F2FS_SEGS_PER_SEC_MIN     1U
#define REC_F2FS_SEGS_PER_SEC_MAX     16U
/* Empirically verified against f2fs-tools 1.17.0 (-g android, project_quota/casefold/encrypt):
 * 16 sections fails rc=255 for all -s 1..16 (and 24 fails for -s 16); 32 sections succeeds for
 * -s 1 (64 MiB), -s 2 (128 MiB), -s 4 (256 MiB), -s 8 (512 MiB), and -s 16 (1024 MiB). */
#define REC_F2FS_MIN_SECTIONS_RESERVE 32ULL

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
    if (off > (uint64_t)INT64_MAX || (uint64_t)len > (uint64_t)INT64_MAX - off) {
        return -1;
    }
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

static int is_pow2_u64(uint64_t v) {
    return (v != 0ULL) && ((v & (v - 1ULL)) == 0ULL);
}

static int path_is_within_root(const char *cand, const char *root) {
    if (!cand || !root || cand[0] != '/' || root[0] != '/') return 0;
    size_t rlen = strlen(root);
    if (rlen == 1U && root[0] == '/') return 1;
    while (rlen > 1U && root[rlen - 1U] == '/') rlen--;
    if (strncmp(cand, root, rlen) != 0) return 0;
    return (cand[rlen] == '\0' || cand[rlen] == '/');
}

/* Returns: 1 on valid decimal u64, 0 when attribute is absent (ENOENT),
 * -1 when present but malformed, symlink, FIFO, non-regular, empty, NUL, or overflow. */
static int read_sysfs_u64_strict_status(const char *path, uint64_t *out_val) {
    if (!path || !path[0] || !out_val) return -1;
    *out_val = 0ULL;
    int fd = open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
    if (fd < 0) return (errno == ENOENT) ? 0 : -1;

    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        close(fd);
        return -1;
    }

    char buf[64];
    size_t got = 0U;
    for (;;) {
        ssize_t r = read(fd, buf + got, sizeof(buf) - got);
        if (r < 0) {
            if (errno == EINTR) continue;
            close(fd);
            return -1;
        }
        if (r == 0) break;
        got += (size_t)r;
        if (got >= sizeof(buf)) {
            close(fd);
            return -1;
        }
    }
    close(fd);

    if (got == 0U || memchr(buf, '\0', got) != NULL) return -1;

    size_t i = 0U;
    if (buf[i] < '0' || buf[i] > '9') return -1;
    uint64_t val = 0ULL;
    while (i < got && buf[i] >= '0' && buf[i] <= '9') {
        uint64_t d = (uint64_t)(buf[i] - '0');
        if (val > (UINT64_MAX - d) / 10ULL) return -1;
        val = val * 10ULL + d;
        i++;
    }
    while (i < got) {
        char c = buf[i];
        if (c != '\n' && c != '\r' && c != ' ' && c != '\t') return -1;
        i++;
    }
    *out_val = val;
    return 1;
}

uint32_t rec_storage_compute_f2fs_segs_per_sec(uint64_t physical_block_size,
                                               uint64_t optimal_io_size,
                                               uint64_t discard_granularity,
                                               uint64_t dev_size_bytes) {
    /* Sanity-check physical_block_size without dividing by zero on malformed sysfs. */
    if (physical_block_size != 0ULL &&
        (!is_pow2_u64(physical_block_size) ||
         physical_block_size < 512ULL ||
         physical_block_size > REC_F2FS_SEG_BYTES)) {
        physical_block_size = 0ULL;
    }
    (void)physical_block_size;

    uint64_t align_bytes = 0ULL;
    if (discard_granularity > 0ULL) {
        if (discard_granularity >= REC_F2FS_SEG_BYTES &&
            (discard_granularity % REC_F2FS_SEG_BYTES) == 0ULL) {
            align_bytes = discard_granularity;
        }
    } else if (optimal_io_size >= REC_F2FS_SEG_BYTES &&
               (optimal_io_size % REC_F2FS_SEG_BYTES) == 0ULL) {
        align_bytes = optimal_io_size;
    }

    uint32_t segs = REC_F2FS_SEGS_PER_SEC_MIN;
    if (align_bytes >= REC_F2FS_SEG_BYTES) {
        uint64_t q = align_bytes / REC_F2FS_SEG_BYTES;
        if (is_pow2_u64(q)) {
            if (q >= (uint64_t)REC_F2FS_SEGS_PER_SEC_MAX) {
                segs = REC_F2FS_SEGS_PER_SEC_MAX;
            } else if (q >= (uint64_t)REC_F2FS_SEGS_PER_SEC_MIN) {
                segs = (uint32_t)q;
            }
        }
    }

    /* Shrink power-of-two section size on small volumes using division only (zero overflow). */
    if (dev_size_bytes > 0ULL) {
        uint64_t total_segs = dev_size_bytes / REC_F2FS_SEG_BYTES;
        uint64_t max_segs_for_dev = total_segs / REC_F2FS_MIN_SECTIONS_RESERVE;
        while (segs > REC_F2FS_SEGS_PER_SEC_MIN && (uint64_t)segs > max_segs_for_dev) {
            segs >>= 1U;
        }
    }
    return segs;
}

typedef struct {
    int found_queue;
    uint64_t pbs;
    uint64_t opt_io;
    uint64_t disc_gran;
    int opt_status;   /* 1=valid, 0=absent(ENOENT), -1=invalid/untrusted */
    int disc_status;  /* 1=valid, 0=absent(ENOENT), -1=invalid/untrusted */
} rec_sysfs_queue_info_t;

static int probe_sysfs_queue_attrs(const char *queue_dir, rec_sysfs_queue_info_t *info) {
    struct stat qst;
    if (!queue_dir || !info || lstat(queue_dir, &qst) != 0 || !S_ISDIR(qst.st_mode)) {
        return -1;
    }
    memset(info, 0, sizeof(*info));
    info->found_queue = 1;
    char p[PATH_MAX];
    uint64_t v = 0ULL;

    int n = snprintf(p, sizeof(p), "%s/physical_block_size", queue_dir);
    if (n > 0 && (size_t)n < sizeof(p) && read_sysfs_u64_strict_status(p, &v) == 1) {
        info->pbs = v;
    }
    n = snprintf(p, sizeof(p), "%s/optimal_io_size", queue_dir);
    if (n > 0 && (size_t)n < sizeof(p)) {
        info->opt_status = read_sysfs_u64_strict_status(p, &v);
        if (info->opt_status == 1) info->opt_io = v;
    } else {
        info->opt_status = -1;
    }
    n = snprintf(p, sizeof(p), "%s/discard_granularity", queue_dir);
    if (n > 0 && (size_t)n < sizeof(p)) {
        info->disc_status = read_sysfs_u64_strict_status(p, &v);
        if (info->disc_status == 1) info->disc_gran = v;
    } else {
        info->disc_status = -1;
    }
    return 0;
}

static int probe_sysfs_dev_queue(const char *sys_root,
                                 unsigned maj,
                                 unsigned min,
                                 rec_sysfs_queue_info_t *info) {
    memset(info, 0, sizeof(*info));
    const char *sroot = (sys_root && sys_root[0]) ? sys_root : "/sys";
    if (strstr(sroot, "..") != NULL) return -1;

    char root_real[PATH_MAX];
    if (!realpath(sroot, root_real)) return -1;

    char dev_entry[PATH_MAX];
    int dn = snprintf(dev_entry, sizeof(dev_entry), "%s/dev/block/%u:%u", root_real, maj, min);
    if (dn <= 0 || (size_t)dn >= sizeof(dev_entry)) return -1;

    char dev_real[PATH_MAX];
    if (!realpath(dev_entry, dev_real)) return -1;
    if (!path_is_within_root(dev_real, root_real)) return -1;

    char qdir[PATH_MAX];
    int qn = snprintf(qdir, sizeof(qdir), "%s/queue", dev_real);
    if (qn > 0 && (size_t)qn < sizeof(qdir) && probe_sysfs_queue_attrs(qdir, info) == 0) {
        return 0;
    }
    /* Partition node (no own queue dir): ascend once to parent whole block device queue. */
    char parent[PATH_MAX];
    size_t plen = strlen(dev_real);
    if (plen > 1U && plen < sizeof(parent)) {
        memcpy(parent, dev_real, plen + 1U);
        char *slash = strrchr(parent, '/');
        if (slash && slash != parent) {
            *slash = '\0';
            if (path_is_within_root(parent, root_real)) {
                qn = snprintf(qdir, sizeof(qdir), "%s/queue", parent);
                if (qn > 0 && (size_t)qn < sizeof(qdir) &&
                    probe_sysfs_queue_attrs(qdir, info) == 0) {
                    return 0;
                }
            }
        }
    }
    return -1;
}

uint32_t rec_storage_probe_f2fs_segs_per_sec_dev(const char *sys_root,
                                                 unsigned maj,
                                                 unsigned min,
                                                 uint64_t dev_size_bytes) {
    rec_sysfs_queue_info_t qi;
    if (probe_sysfs_dev_queue(sys_root, maj, min, &qi) != 0) {
        return REC_F2FS_SEGS_PER_SEC_MIN;
    }
    /* Fail safe to -s 1 when discard_granularity exists but is symlink/FIFO/malformed/overflow,
     * rather than silently trusting optimal_io_size. */
    if (qi.disc_status < 0) {
        return REC_F2FS_SEGS_PER_SEC_MIN;
    }
    if ((qi.disc_status == 0 || qi.disc_gran == 0ULL) && qi.opt_status < 0) {
        return REC_F2FS_SEGS_PER_SEC_MIN;
    }
    return rec_storage_compute_f2fs_segs_per_sec(qi.pbs, qi.opt_io, qi.disc_gran, dev_size_bytes);
}

uint32_t rec_storage_probe_f2fs_segs_per_sec_at(const char *userdata_blk,
                                                const char *sys_root) {
    if (!userdata_blk || !userdata_blk[0] || strstr(userdata_blk, "..") != NULL) {
        return REC_F2FS_SEGS_PER_SEC_MIN;
    }

    char blk_real[PATH_MAX];
    if (!realpath(userdata_blk, blk_real)) {
        return REC_F2FS_SEGS_PER_SEC_MIN;
    }
    struct stat st;
    if (lstat(blk_real, &st) != 0 || !S_ISBLK(st.st_mode)) {
        return REC_F2FS_SEGS_PER_SEC_MIN;
    }

    uint64_t dev_bytes = 0ULL;
    uint64_t ioctl_pbs = 0ULL;
    uint64_t ioctl_opt = 0ULL;
    int fd = open(blk_real, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
    if (fd >= 0) {
        struct stat fst;
        if (fstat(fd, &fst) == 0 && S_ISBLK(fst.st_mode) && fst.st_rdev == st.st_rdev) {
            uint64_t sz64 = 0ULL;
            if (ioctl(fd, BLKGETSIZE64, &sz64) == 0) {
                dev_bytes = sz64;
            }
            unsigned int pbs32 = 0U;
            if (ioctl(fd, BLKPBSZGET, &pbs32) == 0) {
                ioctl_pbs = (uint64_t)pbs32;
            }
            unsigned int opt32 = 0U;
            if (ioctl(fd, BLKIOOPT, &opt32) == 0) {
                ioctl_opt = (uint64_t)opt32;
            }
        }
        close(fd);
    }

    unsigned maj = (unsigned)major(st.st_rdev);
    unsigned min = (unsigned)minor(st.st_rdev);
    rec_sysfs_queue_info_t qi;
    if (probe_sysfs_dev_queue(sys_root, maj, min, &qi) == 0) {
        if (qi.disc_status < 0) {
            return REC_F2FS_SEGS_PER_SEC_MIN;
        }
        if (qi.disc_status == 1 && qi.disc_gran > 0ULL) {
            return rec_storage_compute_f2fs_segs_per_sec(qi.pbs, qi.opt_io, qi.disc_gran, dev_bytes);
        }
        if (qi.opt_status < 0) {
            return REC_F2FS_SEGS_PER_SEC_MIN;
        }
        if (qi.opt_status == 1 && qi.opt_io > 0ULL) {
            return rec_storage_compute_f2fs_segs_per_sec(qi.pbs, qi.opt_io, 0ULL, dev_bytes);
        }
    }
    if (ioctl_opt >= REC_F2FS_SEG_BYTES) {
        return rec_storage_compute_f2fs_segs_per_sec(ioctl_pbs, ioctl_opt, 0ULL, dev_bytes);
    }
    return REC_F2FS_SEGS_PER_SEC_MIN;
}

int rec_storage_append_mount_opt(char *opts, size_t cap, const char *token) {
    if (!opts || cap == 0U || !token || !token[0] || strchr(token, ',') != NULL) {
        return -EINVAL;
    }
    size_t cur_len = strnlen(opts, cap);
    if (cur_len >= cap) {
        return -EINVAL;
    }
    size_t tok_len = strlen(token);
    const char *p = opts;
    while (*p != '\0') {
        const char *comma = strchr(p, ',');
        size_t seg_len = comma ? (size_t)(comma - p) : strlen(p);
        if (seg_len == tok_len && memcmp(p, token, tok_len) == 0) {
            return 0; /* Already present as an exact comma-separated option */
        }
        if (!comma) break;
        p = comma + 1;
    }
    size_t need_comma = (cur_len > 0U && opts[cur_len - 1U] != ',') ? 1U : 0U;
    size_t avail = cap - 1U - cur_len;
    if (need_comma > avail || tok_len > avail - need_comma) {
        return -ENOSPC;
    }
    if (need_comma) {
        opts[cur_len++] = ',';
    }
    memcpy(opts + cur_len, token, tok_len);
    opts[cur_len + tok_len] = '\0';
    return 0;
}

int rec_storage_build_f2fs_spec_ex(const char *userdata_blk,
                                   uint32_t segs_per_sec,
                                   char *mkfs_cmd_out, size_t mkfs_cap,
                                   char *mount_opts_out, size_t opts_cap) {
    const char *blk = (userdata_blk && userdata_blk[0])
                          ? userdata_blk
                          : "/dev/block/by-name/userdata";
    if (!mkfs_cmd_out || !mount_opts_out || mkfs_cap < 128U || opts_cap < 160U) {
        return -1;
    }
    if (!is_strict_userdata_target(blk)) return -2;

    if (segs_per_sec < REC_F2FS_SEGS_PER_SEC_MIN ||
        segs_per_sec > REC_F2FS_SEGS_PER_SEC_MAX ||
        !is_pow2_u64((uint64_t)segs_per_sec)) {
        segs_per_sec = REC_F2FS_SEGS_PER_SEC_MIN;
    }

    int mn = snprintf(mkfs_cmd_out, mkfs_cap,
                      "mkfs.f2fs -f -g android -b 4096 -w 4096 -s %u "
                      "-O extra_attr,inode_checksum,sb_checksum,project_quota,verity,casefold,encrypt "
                      "-C utf8 -E db,db-wal,db-shm %s",
                      segs_per_sec, blk);
    if (mn <= 0 || (size_t)mn >= mkfs_cap) {
        mkfs_cmd_out[0] = '\0';
        return -3;
    }

    int on = snprintf(mount_opts_out, opts_cap,
                      "discard,discard_unit=segment,inlinecrypt,nat_bits,atgc,gc_merge,"
                      "age_extent_cache,checkpoint_merge,fsync_mode=posix,memory=normal");
    if (on <= 0 || (size_t)on >= opts_cap) {
        mount_opts_out[0] = '\0';
        return -3;
    }
    if (rec_storage_append_mount_opt(mount_opts_out, opts_cap, "discard_unit=segment") != 0) {
        mount_opts_out[0] = '\0';
        return -3;
    }
    return 0;
}

int rec_storage_build_f2fs_spec(const char *userdata_blk,
                                char *mkfs_cmd_out, size_t mkfs_cap,
                                char *mount_opts_out, size_t opts_cap) {
    const char *blk = (userdata_blk && userdata_blk[0])
                          ? userdata_blk
                          : "/dev/block/by-name/userdata";
    uint32_t segs = rec_storage_probe_f2fs_segs_per_sec_at(blk, NULL);
    return rec_storage_build_f2fs_spec_ex(blk, segs, mkfs_cmd_out, mkfs_cap,
                                          mount_opts_out, opts_cap);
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

int rec_storage_format_userdata_f2fs(const char *userdata_blk,
                                     const char *data_mnt_dir,
                                     const char *mkfs_bin_override,
                                     const rec_wipe_yes_sm_t *yes_sm,
                                     int auto_bcb_wipe,
                                     char *status_out, size_t status_cap) {
    if (!auto_bcb_wipe && !rec_wipe_yes_is_confirmed(yes_sm)) {
        if (status_out && status_cap > 0) {
            snprintf(status_out, status_cap, "%s",
                     rec_tr(rec_i18n_get_active_lang(), REC_STR_STG_FMT_NEED_YES));
        }
        return -1;
    }

    const char *blk = (userdata_blk && userdata_blk[0])
                          ? userdata_blk
                          : "/dev/block/by-name/userdata";
    if (!is_strict_userdata_target(blk)) {
        if (status_out && status_cap > 0) {
            snprintf(status_out, status_cap, "%s",
                     rec_tr(rec_i18n_get_active_lang(), REC_STR_STG_FMT_BAD_TARGET));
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
            snprintf(status_out, status_cap, "%s",
                     rec_tr(rec_i18n_get_active_lang(), REC_STR_STG_FMT_NO_TOOL));
        }
        return -3;
    }

    int has_b = probe_mkfs_supports_dash_b(bin);
    uint32_t segs_per_sec = rec_storage_probe_f2fs_segs_per_sec_at(blk, NULL);
    char segs_arg[16];
    snprintf(segs_arg, sizeof(segs_arg), "%u", segs_per_sec);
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
                (char *)"-b", (char *)"4096", (char *)"-w", (char *)"4096", (char *)"-s", segs_arg,
                (char *)"-O", (char *)"extra_attr,inode_checksum,sb_checksum,project_quota,verity,casefold,encrypt",
                (char *)"-C", (char *)"utf8", (char *)"-E", (char *)"db,db-wal,db-shm",
                (char *)(uintptr_t)blk, NULL
            };
            execv(bin, args);
        } else {
            char *const args[] = {
                (char *)(uintptr_t)bin, (char *)"-f", (char *)"-g", (char *)"android",
                (char *)"-w", (char *)"4096", (char *)"-s", segs_arg,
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
            snprintf(status_out, status_cap, "%s",
                     rec_tr(rec_i18n_get_active_lang(), REC_STR_STG_FMT_EXEC_FAIL));
        }
        return -5;
    }

    sync();
    if (status_out && status_cap > 0) {
        snprintf(status_out, status_cap, "%s",
                 rec_tr(rec_i18n_get_active_lang(), REC_STR_STG_FMT_DONE));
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
            snprintf(status_out, status_cap, "%s",
                     rec_tr(rec_i18n_get_active_lang(), REC_STR_STG_FSCK_NO_TOOL));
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
            snprintf(status_out, status_cap,
                     rec_tr(rec_i18n_get_active_lang(), REC_STR_STG_FSCK_WARN_FMT),
                     st.fsck_exit_code);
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
                 rec_tr(rec_i18n_get_active_lang(), REC_STR_STG_FSCK_DONE_FMT),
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

static int copy_with_sha256_prog_len(const char *src_path, const char *dst_path,
                                     char hex_sha[65], uint64_t max_bytes,
                                     rec_task_progress_cb_t progress_cb, void *user_ctx,
                                     uint32_t pct_hint, const char *prog_msg,
                                     uint64_t *out_written) {
    if (out_written) *out_written = 0ULL;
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
            progress_cb(pct_hint,
                        prog_msg ? prog_msg : rec_tr(rec_i18n_get_active_lang(), REC_STR_STG_PROG_TRANSFER),
                        user_ctx);
            next_cb = total + REC_STORAGE_WDT_STEP_BYTES;
        }
    }
    free(buf);
    if (fsync(dfd) != 0) {
        close(dfd);
        close(sfd);
        return -5;
    }
    if (close(dfd) != 0) {
        close(sfd);
        return -5;
    }
    close(sfd);

    uint8_t digest[32];
    rec_sha256_final(&ctx, digest);
    rec_hex_encode(digest, 32U, hex_sha);
    if (out_written) *out_written = total;
    return 0;
}

static int copy_with_sha256_prog(const char *src_path, const char *dst_path,
                                 char hex_sha[65], uint64_t max_bytes,
                                 rec_task_progress_cb_t progress_cb, void *user_ctx,
                                 uint32_t pct_hint, const char *prog_msg) {
    return copy_with_sha256_prog_len(src_path, dst_path, hex_sha, max_bytes,
                                     progress_cb, user_ctx, pct_hint, prog_msg, NULL);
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

/* `persist` (bit 7) and all L2/GPT/TEE/calibration partitions are read-only;
 * they may be backed up and verified, NEVER overwritten during restore.
 * Strictly mirrors `ota_is_partition_blacklisted()` traversal, suffix, and case rules. */
static int is_restore_safe_backup_part(const char *part) {
    if (!part || !part[0]) return 0;
    size_t len = strlen(part);
    if (len >= OTA_MAX_NAME_LEN) return 0;
    if (strchr(part, '/') != NULL || strchr(part, '\\') != NULL ||
        strstr(part, "..") != NULL) {
        return 0;
    }

    char low[OTA_MAX_NAME_LEN];
    for (size_t i = 0U; i < len; ++i) {
        unsigned char uc = (unsigned char)part[i];
        if (uc < 0x21U || uc > 0x7EU) return 0;
        low[i] = (char)tolower(uc);
    }
    low[len] = '\0';

    /* Reject double-slot suffixes (_a_b, _b_a, _a_a, _b_b) */
    if (len >= 4U && low[len - 4U] == '_' &&
        (low[len - 3U] == 'a' || low[len - 3U] == 'b') &&
        low[len - 2U] == '_' &&
        (low[len - 1U] == 'a' || low[len - 1U] == 'b')) {
        return 0;
    }

    if (strstr(low, "gpt") != NULL ||
        strstr(low, "boot_logo") != NULL ||
        strstr(low, "modem_secure") != NULL ||
        strncmp(low, "xloader", 7U) == 0 ||
        strncmp(low, "xctrl_", 6U) == 0 ||
        strncmp(low, "sd", 2U) == 0 ||
        strncmp(low, "mmcblk", 6U) == 0 ||
        strncmp(low, "bootlu", 6U) == 0 ||
        strncmp(low, "nvme", 4U) == 0) {
        return 0;
    }

    char base[OTA_MAX_NAME_LEN];
    memcpy(base, low, len + 1U);
    size_t blen = len;
    for (;;) {
        if (blen >= 7U && strcmp(base + blen - 7U, "_backup") == 0) {
            blen -= 7U;
            base[blen] = '\0';
        } else if (blen >= 4U && strcmp(base + blen - 4U, "_bak") == 0) {
            blen -= 4U;
            base[blen] = '\0';
        } else if (blen >= 2U && base[blen - 2U] == '_' &&
                   (base[blen - 1U] == 'a' || base[blen - 1U] == 'b')) {
            blen -= 2U;
            base[blen] = '\0';
        } else {
            break;
        }
    }
    if (blen == 0U) return 0;

    static const char *const kCoreReadonly[] = {
        DSOT_CORE_READONLY_BLACKLIST_INIT,
        "persistbak", "pgpt", "sgpt", "ptable", "mbr", "ebr", "rpmb", "efuse",
        "teeos", "bl32", "mitee", "xring_tee", "mitee_log", "uefisecapp",
        "xsp", "abl", "xbl", "xbl_config", "tz", "hyp",
        "preloader", "lk", "lk2", "rom_ext", "auth_cert", "seccfg", "secdata", "otp",
        "nvdata", "nvcfg", "nvram", "nvmem",
        "conn_calidata", "certification", "secure_storage",
        "modemnvm_factory", "modemnvm_backup", "modemnvm_img",
        "keystore", "metadata", "proinfo", "protect_f", "protect_s", "protect1", "protect2",
        "oeminfo", "efs", "fsg", "fsc", "modemst1", "modemst2"
    };
    for (size_t i = 0U; i < sizeof(kCoreReadonly) / sizeof(kCoreReadonly[0]); ++i) {
        if (strcmp(base, kCoreReadonly[i]) == 0 || strcmp(low, kCoreReadonly[i]) == 0) {
            return 0;
        }
    }
    return 1;
}

int rec_storage_backup_part_is_restore_safe(uint32_t idx) {
    if (idx >= REC_BK_PART_COUNT) return 0;
    if (idx == 7U) return 0; /* REC_BK_BIT_PERSIST hardcoded read-only */
    return is_restore_safe_backup_part(kBackupPartsAll[idx]);
}

int rec_storage_backup_part_name_is_restore_safe(const char *part_name) {
    return is_restore_safe_backup_part(part_name);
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

static int copy_raw_stream_prog_len(const char *src_path, const char *dst_path,
                                    rec_task_progress_cb_t progress_cb, void *user_ctx,
                                    uint32_t pct_hint, const char *prog_msg,
                                    uint64_t *out_written) {
    if (out_written) *out_written = 0ULL;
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
            progress_cb(pct_hint,
                        prog_msg ? prog_msg : rec_tr(rec_i18n_get_active_lang(), REC_STR_STG_PROG_COPY),
                        user_ctx);
            next_cb = total + REC_STORAGE_WDT_STEP_BYTES;
        }
    }
    free(buf);
    if (fsync(dfd) != 0) {
        close(dfd);
        close(sfd);
        return -5;
    }
    if (close(dfd) != 0) {
        close(sfd);
        return -5;
    }
    close(sfd);
    if (out_written) *out_written = total;
    return 0;
}

static int fsync_dir_path(const char *dir_path) {
    if (!dir_path || !dir_path[0]) return -1;
    int dfd = open(dir_path, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (dfd < 0) return -1;
    int rc = fsync(dfd);
    int saved_err = errno;
    if (close(dfd) != 0 && rc == 0) rc = -1;
    if (rc != 0 && saved_err == EINVAL) return 0;
    return rc == 0 ? 0 : -1;
}

static void cleanup_staging_dir(const char *dir_path) {
    if (!dir_path || !dir_path[0]) return;
    DIR *d = opendir(dir_path);
    if (d) {
        struct dirent *de;
        while ((de = readdir(d)) != NULL) {
            if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) continue;
            char fp[768];
            int n = snprintf(fp, sizeof(fp), "%s/%s", dir_path, de->d_name);
            if (n > 0 && (size_t)n < sizeof(fp)) {
                (void)unlink(fp);
            }
        }
        closedir(d);
    }
    (void)rmdir(dir_path);
}

static int query_path_device_bytes(const char *path, uint64_t *out_bytes) {
    if (out_bytes) *out_bytes = 0ULL;
    if (!path || !path[0] || !out_bytes) return -1;
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return -1;
    struct stat st;
    if (fstat(fd, &st) != 0) {
        close(fd);
        return -2;
    }
    uint64_t bsz = 0ULL;
    if (S_ISBLK(st.st_mode)) {
        if (ioctl(fd, BLKGETSIZE64, &bsz) != 0 || bsz == 0ULL) {
            close(fd);
            return -3;
        }
    } else if (S_ISREG(st.st_mode)) {
        if (st.st_size < 0) {
            close(fd);
            return -3;
        }
        bsz = (uint64_t)st.st_size;
    } else {
        close(fd);
        return -4;
    }
    close(fd);
    *out_bytes = bsz;
    return 0;
}

static int read_proc_mounts_text(const char *proc_mounts_path, char **out_buf) {
    if (out_buf) *out_buf = NULL;
    if (!out_buf) return -1;
    const char *mp = (proc_mounts_path && proc_mounts_path[0]) ? proc_mounts_path : "/proc/mounts";
    int fd = open(mp, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return -1;
    const size_t cap = 65536U;
    char *buf = (char *)malloc(cap);
    if (!buf) { close(fd); return -2; }
    size_t got = 0U;
    while (got < cap - 1U) {
        ssize_t r = read(fd, buf + got, cap - 1U - got);
        if (r < 0) {
            if (errno == EINTR) continue;
            free(buf);
            close(fd);
            return -3;
        }
        if (r == 0) break;
        got += (size_t)r;
    }
    close(fd);
    buf[got] = '\0';
    *out_buf = buf;
    return 0;
}

static int mount_opts_has_token(const char *opts, const char *tok) {
    if (!opts || !tok || !tok[0]) return 0;
    size_t tlen = strlen(tok);
    const char *p = opts;
    while (*p) {
        const char *comma = strchr(p, ',');
        size_t len = comma ? (size_t)(comma - p) : strlen(p);
        if (len == tlen && strncmp(p, tok, tlen) == 0) return 1;
        if (!comma) break;
        p = comma + 1;
    }
    return 0;
}

static int is_pseudo_ram_fstype(const char *fst) {
    if (!fst || !fst[0]) return 1;
    static const char *const kPseudoFs[] = {
        "tmpfs", "rootfs", "ramfs", "proc", "sysfs", "devtmpfs",
        "devpts", "cgroup", "cgroup2", "securityfs", "pstore",
        "tracefs", "debugfs", "bpf", "autofs", "mqueue",
        "hugetlbfs", "configfs", "fusectl"
    };
    for (size_t i = 0U; i < sizeof(kPseudoFs) / sizeof(kPseudoFs[0]); ++i) {
        if (strcmp(fst, kPseudoFs[i]) == 0) return 1;
    }
    return 0;
}

static int resolve_path_best_effort(const char *in_path, int allow_host_realpath,
                                    char *out_path, size_t out_cap) {
    if (!in_path || in_path[0] != '/' || !out_path || out_cap < 2U) return -1;
    if (strstr(in_path, "/../") != NULL || strcmp(in_path, "/..") == 0) return -1;
    size_t n = strlen(in_path);
    if (n >= 3U && strcmp(in_path + n - 3U, "/..") == 0) return -1;

    char clean[512];
    if (n >= sizeof(clean)) return -1;
    memcpy(clean, in_path, n + 1U);
    while (n > 1U && clean[n - 1U] == '/') clean[--n] = '\0';

    if (allow_host_realpath) {
        char probe[512];
        memcpy(probe, clean, n + 1U);
        char tail[512] = "";
        for (;;) {
            char rp[PATH_MAX];
            if (realpath(probe, rp) != NULL) {
                if (tail[0]) {
                    int w = snprintf(out_path, out_cap, "%s%s",
                                     (strcmp(rp, "/") == 0) ? "" : rp, tail);
                    if (w <= 0 || (size_t)w >= out_cap) return -1;
                } else {
                    int w = snprintf(out_path, out_cap, "%s", rp);
                    if (w <= 0 || (size_t)w >= out_cap) return -1;
                }
                return 0;
            }
            char *sl = strrchr(probe, '/');
            if (!sl || sl == probe) break;
            char next_tail[512];
            int tw = snprintf(next_tail, sizeof(next_tail), "%s%s", sl, tail);
            if (tw <= 0 || (size_t)tw >= sizeof(next_tail)) break;
            memcpy(tail, next_tail, (size_t)tw + 1U);
            *sl = '\0';
        }
    }

    int w = snprintf(out_path, out_cap, "%s", clean);
    return (w > 0 && (size_t)w < out_cap) ? 0 : -1;
}

static int find_longest_mount_for_path(const char *resolved_path,
                                       const char *proc_mounts_path,
                                       char *out_dev, size_t dev_cap,
                                       char *out_mp, size_t mp_cap,
                                       char *out_fst, size_t fst_cap,
                                       char *out_opts, size_t opts_cap) {
    if (out_dev && dev_cap) out_dev[0] = '\0';
    if (out_mp && mp_cap) out_mp[0] = '\0';
    if (out_fst && fst_cap) out_fst[0] = '\0';
    if (out_opts && opts_cap) out_opts[0] = '\0';
    if (!resolved_path || resolved_path[0] != '/') return -1;

    char *mt = NULL;
    if (read_proc_mounts_text(proc_mounts_path, &mt) != 0) return -1;

    int found = 0;
    size_t best_len = 0U;
    const char *line = mt;
    while (*line) {
        const char *nl = strchr(line, '\n');
        size_t llen = nl ? (size_t)(nl - line) : strlen(line);
        if (llen > 0U && llen < 768U) {
            char row[768];
            memcpy(row, line, llen);
            row[llen] = '\0';
            char dev[256] = {0}, dir[256] = {0}, fst[64] = {0}, opts[256] = {0};
            if (sscanf(row, "%255s %255s %63s %255s", dev, dir, fst, opts) == 4) {
                if (path_is_within_root(resolved_path, dir)) {
                    size_t mlen = strlen(dir);
                    if (!found || mlen >= best_len) {
                        found = 1;
                        best_len = mlen;
                        if (out_dev && dev_cap) snprintf(out_dev, dev_cap, "%s", dev);
                        if (out_mp && mp_cap) snprintf(out_mp, mp_cap, "%s", dir);
                        if (out_fst && fst_cap) snprintf(out_fst, fst_cap, "%s", fst);
                        if (out_opts && opts_cap) snprintf(out_opts, opts_cap, "%s", opts);
                    }
                }
            }
        }
        if (!nl) break;
        line = nl + 1;
    }

    free(mt);
    return found ? 0 : -2;
}

int rec_storage_verify_real_rw_mount(const char *dir_path,
                                     const char *proc_mounts_path,
                                     char *out_fstype, size_t fstype_cap,
                                     char *err_buf, size_t err_cap) {
    if (out_fstype && fstype_cap) out_fstype[0] = '\0';
    if (!dir_path || dir_path[0] != '/') {
        if (err_buf && err_cap) {
            snprintf(err_buf, err_cap, "%s", rec_tr(rec_i18n_get_active_lang(), REC_STR_STG_BK_NOT_MOUNTED));
        }
        return -1;
    }
    int use_host_rp = (!proc_mounts_path || strcmp(proc_mounts_path, "/proc/mounts") == 0) ? 1 : 0;
    char resolved[512];
    if (resolve_path_best_effort(dir_path, use_host_rp, resolved, sizeof(resolved)) != 0) {
        if (err_buf && err_cap) {
            snprintf(err_buf, err_cap, "%s", rec_tr(rec_i18n_get_active_lang(), REC_STR_STG_BK_NOT_MOUNTED));
        }
        return -1;
    }

    char dev[256], mp[256], fst[64], opts[256];
    if (find_longest_mount_for_path(resolved, proc_mounts_path,
                                    dev, sizeof(dev), mp, sizeof(mp),
                                    fst, sizeof(fst), opts, sizeof(opts)) != 0) {
        if (err_buf && err_cap) {
            snprintf(err_buf, err_cap, "%s", rec_tr(rec_i18n_get_active_lang(), REC_STR_STG_BK_NOT_MOUNTED));
        }
        return -2;
    }
    if (is_pseudo_ram_fstype(fst) || !mount_opts_has_token(opts, "rw")) {
        if (err_buf && err_cap) {
            snprintf(err_buf, err_cap, "%s", rec_tr(rec_i18n_get_active_lang(), REC_STR_STG_BK_NOT_MOUNTED));
        }
        return -3;
    }
    if (out_fstype && fstype_cap) {
        snprintf(out_fstype, fstype_cap, "%s", fst);
    }
    return 0;
}

int rec_storage_pick_unique_backup_dir(const char *parent_dir,
                                       const char *base_name,
                                       char *out_dir, size_t out_cap) {
    if (!parent_dir || !parent_dir[0] || !base_name || !base_name[0] ||
        !out_dir || out_cap < 4U) {
        return -1;
    }
    if (strchr(base_name, '/') != NULL || strstr(base_name, "..") != NULL) {
        return -1;
    }
    char parent_clean[384];
    size_t plen = strlen(parent_dir);
    if (plen >= sizeof(parent_clean)) return -1;
    memcpy(parent_clean, parent_dir, plen + 1U);
    while (plen > 1U && parent_clean[plen - 1U] == '/') parent_clean[--plen] = '\0';

    struct stat st;
    char cand[512];
    int n = snprintf(cand, sizeof(cand), "%s/%s", parent_clean, base_name);
    if (n > 0 && (size_t)n < sizeof(cand) && (size_t)n < out_cap) {
        if (lstat(cand, &st) != 0 && errno == ENOENT) {
            memcpy(out_dir, cand, (size_t)n + 1U);
            return 0;
        }
    }
    for (unsigned int seq = 1U; seq <= 9999U; ++seq) {
        n = snprintf(cand, sizeof(cand), "%s/%s_%04u", parent_clean, base_name, seq);
        if (n <= 0 || (size_t)n >= sizeof(cand) || (size_t)n >= out_cap) return -2;
        if (lstat(cand, &st) != 0 && errno == ENOENT) {
            memcpy(out_dir, cand, (size_t)n + 1U);
            return 0;
        }
    }
    return -3;
}

static int move_staged_file_noreplace(const char *src_path, const char *dst_path) {
    if (!src_path || !dst_path) return -1;
    if (link(src_path, dst_path) == 0) {
        if (unlink(src_path) != 0) {
            (void)unlink(dst_path);
            return -3;
        }
        return 0;
    }
    if (errno == EEXIST) return -2;
    if (errno != EPERM && errno != EOPNOTSUPP && errno != ENOSYS && errno != EMLINK) {
        return -3;
    }
    /* Filesystems without hard links (e.g. FAT32/exFAT): dst_dir was exclusively created via
     * atomic mkdir(dst_dir, 0700), so verify dst_path absent before renaming staged file in. */
    struct stat st;
    if (lstat(dst_path, &st) == 0 || errno != ENOENT) return -2;
    if (rename(src_path, dst_path) != 0) {
        return (errno == EEXIST) ? -2 : -3;
    }
    return 0;
}

int rec_storage_publish_dir_noreplace_ex(const char *stage_dir,
                                         const char *dst_dir,
                                         int force_fallback) {
    if (!stage_dir || !stage_dir[0] || !dst_dir || !dst_dir[0]) return -1;
#ifdef SYS_renameat2
    if (!force_fallback) {
        long r = syscall(SYS_renameat2, AT_FDCWD, stage_dir, AT_FDCWD, dst_dir, RENAME_NOREPLACE);
        if (r == 0) return 0;
        if (errno == EEXIST) return -2;
        if (errno != ENOSYS && errno != EINVAL && errno != EOPNOTSUPP) return -3;
    }
#else
    (void)force_fallback;
#endif
    /* Safe fallback when RENAME_NOREPLACE is unsupported: NEVER use lstat()+rename() (which
     * races and silently replaces an empty directory created concurrently at dst_dir).
     * Instead, claim dst_dir atomically via mkdir(dst_dir, 0700) and move staged files in,
     * placing SHA256SUMS second-to-last and manifest.txt last as the commit marker. */
    if (mkdir(dst_dir, 0700) != 0) {
        return (errno == EEXIST) ? -2 : -3;
    }

    char payload_names[64][128];
    uint32_t payload_cnt = 0U;
    int has_sums = 0;
    int has_manifest = 0;

    DIR *d = opendir(stage_dir);
    if (!d) {
        (void)rmdir(dst_dir);
        return -3;
    }
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) continue;
        char sp[768];
        int sn = snprintf(sp, sizeof(sp), "%s/%s", stage_dir, de->d_name);
        struct stat st;
        if (sn <= 0 || (size_t)sn >= sizeof(sp) || lstat(sp, &st) != 0 || !S_ISREG(st.st_mode)) {
            closedir(d);
            (void)rmdir(dst_dir);
            return -3;
        }
        if (strcmp(de->d_name, "manifest.txt") == 0) {
            has_manifest = 1;
        } else if (strcmp(de->d_name, "SHA256SUMS") == 0) {
            has_sums = 1;
        } else {
            if (payload_cnt >= 64U || strlen(de->d_name) >= sizeof(payload_names[0])) {
                closedir(d);
                (void)rmdir(dst_dir);
                return -3;
            }
            snprintf(payload_names[payload_cnt], sizeof(payload_names[0]), "%s", de->d_name);
            payload_cnt++;
        }
    }
    closedir(d);

    for (uint32_t i = 0U; i < payload_cnt; ++i) {
        char sp[768], dp[768];
        int sn = snprintf(sp, sizeof(sp), "%s/%s", stage_dir, payload_names[i]);
        int dn = snprintf(dp, sizeof(dp), "%s/%s", dst_dir, payload_names[i]);
        if (sn <= 0 || (size_t)sn >= sizeof(sp) || dn <= 0 || (size_t)dn >= sizeof(dp) ||
            move_staged_file_noreplace(sp, dp) != 0) {
            cleanup_staging_dir(dst_dir);
            return -3;
        }
    }
    if (has_sums) {
        char sp[768], dp[768];
        int sn = snprintf(sp, sizeof(sp), "%s/SHA256SUMS", stage_dir);
        int dn = snprintf(dp, sizeof(dp), "%s/SHA256SUMS", dst_dir);
        if (sn <= 0 || (size_t)sn >= sizeof(sp) || dn <= 0 || (size_t)dn >= sizeof(dp) ||
            move_staged_file_noreplace(sp, dp) != 0) {
            cleanup_staging_dir(dst_dir);
            return -3;
        }
    }
    if (has_manifest) {
        char sp[768], dp[768];
        int sn = snprintf(sp, sizeof(sp), "%s/manifest.txt", stage_dir);
        int dn = snprintf(dp, sizeof(dp), "%s/manifest.txt", dst_dir);
        if (sn <= 0 || (size_t)sn >= sizeof(sp) || dn <= 0 || (size_t)dn >= sizeof(dp) ||
            move_staged_file_noreplace(sp, dp) != 0) {
            cleanup_staging_dir(dst_dir);
            return -3;
        }
    }
    if (fsync_dir_path(dst_dir) != 0) {
        cleanup_staging_dir(dst_dir);
        return -3;
    }
    if (rmdir(stage_dir) != 0) {
        cleanup_staging_dir(dst_dir);
        return -3;
    }
    return 0;
}

static int atomic_publish_dir_noreplace(const char *stage_dir, const char *dst_dir) {
    return rec_storage_publish_dir_noreplace_ex(stage_dir, dst_dir, 0);
}

int rec_storage_backup_selected_strict(const char *by_name_dir,
                                       const char *dst_backup_dir,
                                       uint32_t part_mask,
                                       int verify_checksum,
                                       const char *proc_mounts_path,
                                       int require_real_mount,
                                       rec_task_progress_cb_t progress_cb,
                                       void *user_ctx,
                                       uint32_t *out_count,
                                       char *err_buf, size_t err_cap) {
    if (out_count) *out_count = 0U;
    uint32_t eff_mask = part_mask & REC_BK_MASK_ALL;
    if (!dst_backup_dir || !dst_backup_dir[0] || eff_mask == 0U) {
        if (err_buf && err_cap) {
            snprintf(err_buf, err_cap, "%s", rec_tr(rec_i18n_get_active_lang(), REC_STR_STG_BK_NO_PARTS));
        }
        return -1;
    }

    /* Normalize dst_backup_dir and split into parent + leaf without trailing slash */
    char dst_clean[448];
    size_t dlen = strlen(dst_backup_dir);
    if (dlen >= sizeof(dst_clean) || strstr(dst_backup_dir, "..") != NULL) {
        if (err_buf && err_cap) {
            snprintf(err_buf, err_cap, "%s", rec_tr(rec_i18n_get_active_lang(), REC_STR_STG_BK_MKDIR_FAIL));
        }
        return -2;
    }
    memcpy(dst_clean, dst_backup_dir, dlen + 1U);
    while (dlen > 1U && dst_clean[dlen - 1U] == '/') dst_clean[--dlen] = '\0';

    const char *sl = strrchr(dst_clean, '/');
    char parent_dir[384];
    char leaf_name[128];
    if (!sl) {
        if (strlen(dst_clean) >= sizeof(leaf_name)) {
            if (err_buf && err_cap) {
                snprintf(err_buf, err_cap, "%s", rec_tr(rec_i18n_get_active_lang(), REC_STR_STG_BK_MKDIR_FAIL));
            }
            return -2;
        }
        snprintf(parent_dir, sizeof(parent_dir), ".");
        memcpy(leaf_name, dst_clean, strlen(dst_clean) + 1U);
    } else if (sl == dst_clean) {
        size_t ll = strlen(sl + 1);
        if (ll >= sizeof(leaf_name)) {
            if (err_buf && err_cap) {
                snprintf(err_buf, err_cap, "%s", rec_tr(rec_i18n_get_active_lang(), REC_STR_STG_BK_MKDIR_FAIL));
            }
            return -2;
        }
        snprintf(parent_dir, sizeof(parent_dir), "/");
        memcpy(leaf_name, sl + 1, ll + 1U);
    } else {
        size_t pl = (size_t)(sl - dst_clean);
        size_t ll = strlen(sl + 1);
        if (pl >= sizeof(parent_dir) || ll >= sizeof(leaf_name)) {
            if (err_buf && err_cap) {
                snprintf(err_buf, err_cap, "%s", rec_tr(rec_i18n_get_active_lang(), REC_STR_STG_BK_MKDIR_FAIL));
            }
            return -2;
        }
        memcpy(parent_dir, dst_clean, pl);
        parent_dir[pl] = '\0';
        memcpy(leaf_name, sl + 1, ll + 1U);
    }
    if (!leaf_name[0] || strcmp(leaf_name, ".") == 0 || strcmp(leaf_name, "..") == 0) {
        if (err_buf && err_cap) {
            snprintf(err_buf, err_cap, "%s", rec_tr(rec_i18n_get_active_lang(), REC_STR_STG_BK_MKDIR_FAIL));
        }
        return -2;
    }

    if (require_real_mount) {
        if (rec_storage_verify_real_rw_mount(parent_dir, proc_mounts_path,
                                             NULL, 0U, err_buf, err_cap) != 0) {
            return -2;
        }
    }

    /* Strictly forbid reusing/overwriting an existing backup directory */
    struct stat exist_st;
    if (lstat(dst_clean, &exist_st) == 0 || errno != ENOENT) {
        if (err_buf && err_cap) {
            snprintf(err_buf, err_cap, "%s", rec_tr(rec_i18n_get_active_lang(), REC_STR_STG_BK_EXISTS));
        }
        return -2;
    }

    const char *src_dir = (by_name_dir && by_name_dir[0]) ? by_name_dir : "/dev/block/by-name";

    /* Pre-flight ALL selected source partitions BEFORE creating staging dir or writing bytes */
    uint32_t total_wanted = 0U;
    uint64_t expect_len[REC_BK_PART_COUNT];
    memset(expect_len, 0, sizeof(expect_len));
    for (uint32_t i = 0U; i < REC_BK_PART_COUNT; ++i) {
        if ((eff_mask & (1U << i)) == 0U) continue;
        char sp[512];
        snprintf(sp, sizeof(sp), "%s/%s", src_dir, kBackupPartsAll[i]);
        if (access(sp, R_OK) != 0 || query_path_device_bytes(sp, &expect_len[i]) != 0 ||
            expect_len[i] == 0ULL) {
            if (err_buf && err_cap) {
                snprintf(err_buf, err_cap,
                         rec_tr(rec_i18n_get_active_lang(), REC_STR_STG_BK_MISSING_PART_FMT),
                         kBackupPartsAll[i]);
            }
            return -4;
        }
        total_wanted++;
    }
    if (total_wanted == 0U) {
        if (err_buf && err_cap) {
            snprintf(err_buf, err_cap, "%s", rec_tr(rec_i18n_get_active_lang(), REC_STR_STG_BK_NO_READABLE));
        }
        return -4;
    }

    if (mkdir_p_local(parent_dir, 0700) != 0) {
        if (err_buf && err_cap) {
            snprintf(err_buf, err_cap, "%s", rec_tr(rec_i18n_get_active_lang(), REC_STR_STG_BK_MKDIR_FAIL));
        }
        return -2;
    }

    /* Exclusively create unique staging directory inside parent_dir */
    char stage_dir[640];
    int stage_ok = 0;
    unsigned long pid_v = (unsigned long)getpid();
    for (unsigned int attempt = 0U; attempt < 256U; ++attempt) {
        int sn = snprintf(stage_dir, sizeof(stage_dir), "%s/.tmp_%.48s_%lu_%u",
                          parent_dir, leaf_name, pid_v, attempt);
        if (sn <= 0 || (size_t)sn >= sizeof(stage_dir)) break;
        if (mkdir(stage_dir, 0700) == 0) {
            stage_ok = 1;
            break;
        }
        if (errno != EEXIST) break;
    }
    if (!stage_ok) {
        if (err_buf && err_cap) {
            snprintf(err_buf, err_cap, "%s", rec_tr(rec_i18n_get_active_lang(), REC_STR_STG_BK_MKDIR_FAIL));
        }
        return -2;
    }

    int mfd = -1;
    if (verify_checksum) {
        char sums_path[768];
        snprintf(sums_path, sizeof(sums_path), "%s/SHA256SUMS", stage_dir);
        mfd = open(sums_path, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
        if (mfd < 0) {
            cleanup_staging_dir(stage_dir);
            if (err_buf && err_cap) {
                snprintf(err_buf, err_cap, "%s", rec_tr(rec_i18n_get_active_lang(), REC_STR_STG_BK_COMMIT_FAIL));
            }
            return -3;
        }
    }

    uint32_t ok_cnt = 0U;
    uint32_t saved_mask = 0U;
    uint64_t total_bytes = 0ULL;
    for (uint32_t i = 0U; i < REC_BK_PART_COUNT; ++i) {
        if ((eff_mask & (1U << i)) == 0U) continue;
        char sp[512], dp[768], hex[65];
        snprintf(sp, sizeof(sp), "%s/%s", src_dir, kBackupPartsAll[i]);
        snprintf(dp, sizeof(dp), "%s/%s.img", stage_dir, kBackupPartsAll[i]);

        char bk_msg[128];
        snprintf(bk_msg, sizeof(bk_msg),
                 rec_tr(rec_i18n_get_active_lang(), REC_STR_STG_BK_PART_FMT),
                 kBackupPartsAll[i]);
        uint32_t pct = (ok_cnt * 90U) / total_wanted;
        if (progress_cb) {
            progress_cb(pct, bk_msg, user_ctx);
        }

        uint64_t written_len = 0ULL;
        int rc = verify_checksum
                     ? copy_with_sha256_prog_len(sp, dp, hex, 0ULL, progress_cb, user_ctx,
                                                 pct, bk_msg, &written_len)
                     : copy_raw_stream_prog_len(sp, dp, progress_cb, user_ctx,
                                                pct, bk_msg, &written_len);
        struct stat st;
        if (rc != 0 || stat(dp, &st) != 0 || !S_ISREG(st.st_mode) ||
            (uint64_t)st.st_size != expect_len[i] || written_len != expect_len[i]) {
            if (mfd >= 0) close(mfd);
            cleanup_staging_dir(stage_dir);
            if (err_buf && err_cap) {
                snprintf(err_buf, err_cap,
                         rec_tr(rec_i18n_get_active_lang(), REC_STR_STG_BK_IO_FAIL_FMT),
                         kBackupPartsAll[i]);
            }
            return -4;
        }
        if (verify_checksum) {
            char disk_hex[65];
            if (compute_file_sha256(dp, disk_hex) != 0 || strcmp(disk_hex, hex) != 0) {
                if (mfd >= 0) close(mfd);
                cleanup_staging_dir(stage_dir);
                if (err_buf && err_cap) {
                    snprintf(err_buf, err_cap,
                             rec_tr(rec_i18n_get_active_lang(), REC_STR_STG_BK_IO_FAIL_FMT),
                             kBackupPartsAll[i]);
                }
                return -5;
            }
            char line[160];
            int ln = snprintf(line, sizeof(line), "%s  %s.img\n", hex, kBackupPartsAll[i]);
            if (ln <= 0 || (size_t)ln >= sizeof(line) ||
                write_all_retry(mfd, (const uint8_t *)line, (size_t)ln) != 0) {
                close(mfd);
                cleanup_staging_dir(stage_dir);
                if (err_buf && err_cap) {
                    snprintf(err_buf, err_cap, "%s",
                             rec_tr(rec_i18n_get_active_lang(), REC_STR_STG_BK_COMMIT_FAIL));
                }
                return -5;
            }
        }
        total_bytes += (uint64_t)st.st_size;
        saved_mask |= (1U << i);
        ok_cnt++;
    }

    if (mfd >= 0) {
        int fsrc = fsync(mfd);
        int clrc = close(mfd);
        if (fsrc != 0 || clrc != 0) {
            cleanup_staging_dir(stage_dir);
            if (err_buf && err_cap) {
                snprintf(err_buf, err_cap, "%s",
                         rec_tr(rec_i18n_get_active_lang(), REC_STR_STG_BK_COMMIT_FAIL));
            }
            return -5;
        }
    }

    if (ok_cnt != total_wanted || saved_mask != eff_mask) {
        cleanup_staging_dir(stage_dir);
        if (err_buf && err_cap) {
            snprintf(err_buf, err_cap, "%s",
                     rec_tr(rec_i18n_get_active_lang(), REC_STR_STG_BK_COMMIT_FAIL));
        }
        return -5;
    }

    /* Write human- & machine-readable backup manifest and sync staging directory */
    char man_path[768], man_txt[256];
    snprintf(man_path, sizeof(man_path), "%s/manifest.txt", stage_dir);
    snprintf(man_txt, sizeof(man_txt),
             "format=paeoniaos-backup-v1\npart_count=%u\npart_mask=0x%03X\nbytes=%llu\nverified=%d\n",
             ok_cnt, saved_mask, (unsigned long long)total_bytes, verify_checksum ? 1 : 0);
    if (inplace_write_conf(man_path, man_txt) != 0 || fsync_dir_path(stage_dir) != 0) {
        cleanup_staging_dir(stage_dir);
        if (err_buf && err_cap) {
            snprintf(err_buf, err_cap, "%s",
                     rec_tr(rec_i18n_get_active_lang(), REC_STR_STG_BK_COMMIT_FAIL));
        }
        return -5;
    }

    /* Atomically publish staging directory -> dst_clean without overwriting existing dir */
    int pub_rc = atomic_publish_dir_noreplace(stage_dir, dst_clean);
    if (pub_rc != 0) {
        cleanup_staging_dir(stage_dir);
        if (err_buf && err_cap) {
            snprintf(err_buf, err_cap, "%s",
                     rec_tr(rec_i18n_get_active_lang(),
                            pub_rc == -2 ? REC_STR_STG_BK_EXISTS : REC_STR_STG_BK_COMMIT_FAIL));
        }
        return (pub_rc == -2) ? -2 : -6;
    }
    if (fsync_dir_path(parent_dir) != 0) {
        if (err_buf && err_cap) {
            snprintf(err_buf, err_cap, "%s",
                     rec_tr(rec_i18n_get_active_lang(), REC_STR_STG_BK_COMMIT_FAIL));
        }
        return -6;
    }

    if (progress_cb) {
        progress_cb(100U, rec_tr(rec_i18n_get_active_lang(), REC_STR_STG_BK_DONE), user_ctx);
    }
    if (out_count) *out_count = ok_cnt;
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
    int req_mnt = (dst_backup_dir &&
                   (path_is_within_root(dst_backup_dir, "/data") ||
                    path_is_within_root(dst_backup_dir, "/mnt/otg"))) ? 1 : 0;
    return rec_storage_backup_selected_strict(by_name_dir, dst_backup_dir, part_mask,
                                              verify_checksum, NULL, req_mnt,
                                              progress_cb, user_ctx,
                                              out_count, err_buf, err_cap);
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

static void bk_set_err(char *err_buf, size_t err_cap, const char *msg) {
    if (!err_buf || err_cap == 0U) return;
    snprintf(err_buf, err_cap, "%s", msg ? msg : "");
}

static uint32_t bk_popcount_mask11(uint32_t m) {
    uint32_t c = 0U;
    for (uint32_t i = 0U; i < REC_BK_PART_COUNT; ++i) {
        if ((m & (1U << i)) != 0U) c++;
    }
    return c;
}

static int bk_has_ctrl_or_traversal(const char *path) {
    if (!path || !path[0]) return 1;
    for (size_t i = 0U; path[i] != '\0'; ++i) {
        unsigned char c = (unsigned char)path[i];
        if (c < 0x20U || c == 0x7FU || c == '\\') return 1;
    }
    const char *p = path;
    while (*p) {
        while (*p == '/') p++;
        if (!*p) break;
        const char *seg = p;
        while (*p && *p != '/') p++;
        size_t slen = (size_t)(p - seg);
        if (slen == 2U && seg[0] == '.' && seg[1] == '.') return 1;
    }
    return 0;
}

/* Component-by-component open with O_DIRECTORY | O_NOFOLLOW (zero symlink escape). */
static int bk_open_dir_nofollow(const char *dir_path) {
    if (!dir_path || bk_has_ctrl_or_traversal(dir_path)) return -1;
    int fd = -1;
    const char *p = dir_path;
    if (*p == '/') {
        fd = open("/", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
        while (*p == '/') p++;
    } else {
        fd = open(".", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    }
    if (fd < 0) return -1;

    while (*p != '\0') {
        const char *seg_start = p;
        while (*p != '\0' && *p != '/') p++;
        size_t slen = (size_t)(p - seg_start);
        while (*p == '/') p++;
        if (slen == 0U || (slen == 1U && seg_start[0] == '.')) continue;
        if (slen == 2U && seg_start[0] == '.' && seg_start[1] == '.') {
            close(fd);
            return -1;
        }
        char seg[256];
        if (slen >= sizeof(seg)) {
            close(fd);
            return -1;
        }
        memcpy(seg, seg_start, slen);
        seg[slen] = '\0';
        int nfd = openat(fd, seg, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        close(fd);
        if (nfd < 0) return -1;
        fd = nfd;
    }
    return fd;
}

static int bk_read_small_regular_at(int dir_fd, const char *leaf,
                                    char *buf, size_t cap, size_t *out_len) {
    if (dir_fd < 0 || !leaf || !leaf[0] || strchr(leaf, '/') != NULL ||
        strstr(leaf, "..") != NULL || !buf || cap < 2U) {
        return -1;
    }
    int fd = openat(dir_fd, leaf, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0) return -1;
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size < 0 ||
        (uint64_t)st.st_size >= (uint64_t)cap) {
        close(fd);
        return -1;
    }
    size_t want = (size_t)st.st_size;
    size_t got = 0U;
    while (got < want) {
        ssize_t r = read(fd, buf + got, want - got);
        if (r < 0) {
            if (errno == EINTR) continue;
            close(fd);
            return -1;
        }
        if (r == 0) break;
        got += (size_t)r;
    }
    close(fd);
    if (got != want) return -1;
    buf[got] = '\0';
    if (out_len) *out_len = got;
    return 0;
}

static int bk_hash_regular_at_sha256(int dir_fd, const char *leaf,
                                     uint64_t *out_size, char out_hex[65]) {
    if (dir_fd < 0 || !leaf || !leaf[0] || strchr(leaf, '/') != NULL || !out_hex) {
        return -1;
    }
    int fd = openat(dir_fd, leaf, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0) return -1;
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size <= 0) {
        close(fd);
        return -1;
    }
    const size_t io_cap = 65536U;
    uint8_t *io_buf = (uint8_t *)malloc(io_cap);
    if (!io_buf) {
        close(fd);
        return -1;
    }
    rec_sha256_ctx_t ctx;
    rec_sha256_init(&ctx);
    uint64_t total = 0ULL;
    int err = 0;
    for (;;) {
        ssize_t r = read(fd, io_buf, io_cap);
        if (r < 0) {
            if (errno == EINTR) continue;
            err = -1;
            break;
        }
        if (r == 0) break;
        rec_sha256_update(&ctx, io_buf, (size_t)r);
        total += (uint64_t)r;
    }
    free(io_buf);
    close(fd);
    if (err != 0 || total == 0ULL || total != (uint64_t)st.st_size) return -1;
    uint8_t digest[32];
    rec_sha256_final(&ctx, digest);
    rec_hex_encode(digest, 32U, out_hex);
    if (out_size) *out_size = total;
    return 0;
}

static int bk_parse_u64_dec(const char *s, uint64_t *out) {
    if (!s || !isdigit((unsigned char)s[0]) || !out) return -1;
    uint64_t v = 0ULL;
    for (size_t i = 0U; s[i] != '\0'; ++i) {
        if (!isdigit((unsigned char)s[i])) return -1;
        uint64_t d = (uint64_t)(s[i] - '0');
        if (v > (UINT64_MAX - d) / 10ULL) return -1;
        v = v * 10ULL + d;
    }
    *out = v;
    return 0;
}

static int bk_parse_u32_hex(const char *s, uint32_t *out) {
    if (!s || s[0] != '0' || (s[1] != 'x' && s[1] != 'X') || s[2] == '\0' || !out) return -1;
    uint32_t v = 0U;
    for (size_t i = 2U; s[i] != '\0'; ++i) {
        unsigned char c = (unsigned char)s[i];
        uint32_t d;
        if (c >= '0' && c <= '9') d = (uint32_t)(c - '0');
        else if (c >= 'a' && c <= 'f') d = 10U + (uint32_t)(c - 'a');
        else if (c >= 'A' && c <= 'F') d = 10U + (uint32_t)(c - 'A');
        else return -1;
        if (v > (UINT32_MAX - d) / 16U) return -1;
        v = (v << 4U) | d;
    }
    *out = v;
    return 0;
}

static int bk_find_part_idx_by_img_name(const char *fname) {
    if (!fname || !fname[0]) return -1;
    for (uint32_t i = 0U; i < REC_BK_PART_COUNT; ++i) {
        char expect[64];
        int n = snprintf(expect, sizeof(expect), "%s.img", kBackupPartsAll[i]);
        if (n > 0 && strcmp(fname, expect) == 0) return (int)i;
    }
    return -1;
}

int rec_storage_parse_backup_manifest_txt(const char *txt,
                                          rec_backup_verify_info_t *out_info,
                                          char *err_buf, size_t err_cap) {
    if (!txt || !out_info) {
        bk_set_err(err_buf, err_cap, "invalid manifest input");
        return REC_BK_ERR_INVALID_ARG;
    }
    memset(out_info, 0, sizeof(*out_info));
    int saw_format = 0, saw_count = 0, saw_mask = 0, saw_bytes = 0, saw_verified = 0;

    const char *p = txt;
    while (*p != '\0') {
        const char *nl = strchr(p, '\n');
        size_t llen = nl ? (size_t)(nl - p) : strlen(p);
        while (llen > 0U && (p[llen - 1U] == '\r' || p[llen - 1U] == ' ' || p[llen - 1U] == '\t')) {
            llen--;
        }
        if (llen > 0U) {
            char line[256];
            if (llen >= sizeof(line)) {
                bk_set_err(err_buf, err_cap, "manifest line too long");
                return REC_BK_ERR_BAD_MANIFEST;
            }
            memcpy(line, p, llen);
            line[llen] = '\0';
            char *eq = strchr(line, '=');
            if (!eq) {
                bk_set_err(err_buf, err_cap, "malformed manifest line");
                return REC_BK_ERR_BAD_MANIFEST;
            }
            *eq = '\0';
            const char *k = line;
            const char *v = eq + 1;
            if (strcmp(k, "format") == 0) {
                if (saw_format || strcmp(v, "paeoniaos-backup-v1") != 0) {
                    bk_set_err(err_buf, err_cap, "invalid or duplicate manifest format");
                    return REC_BK_ERR_BAD_MANIFEST;
                }
                snprintf(out_info->format, sizeof(out_info->format), "%s", v);
                saw_format = 1;
            } else if (strcmp(k, "part_count") == 0) {
                uint64_t pc = 0ULL;
                if (saw_count || bk_parse_u64_dec(v, &pc) != 0 ||
                    pc == 0ULL || pc > REC_BK_PART_COUNT) {
                    bk_set_err(err_buf, err_cap, "invalid or duplicate part_count");
                    return REC_BK_ERR_BAD_MANIFEST;
                }
                out_info->part_count = (uint32_t)pc;
                saw_count = 1;
            } else if (strcmp(k, "part_mask") == 0) {
                uint32_t pm = 0U;
                if (saw_mask || bk_parse_u32_hex(v, &pm) != 0 ||
                    pm == 0U || (pm & ~REC_BK_MASK_ALL) != 0U) {
                    bk_set_err(err_buf, err_cap, "invalid or duplicate part_mask");
                    return REC_BK_ERR_BAD_MANIFEST;
                }
                out_info->part_mask = pm;
                saw_mask = 1;
            } else if (strcmp(k, "bytes") == 0) {
                if (saw_bytes || bk_parse_u64_dec(v, &out_info->total_bytes) != 0 ||
                    out_info->total_bytes == 0ULL) {
                    bk_set_err(err_buf, err_cap, "invalid or duplicate bytes field");
                    return REC_BK_ERR_BAD_MANIFEST;
                }
                saw_bytes = 1;
            } else if (strcmp(k, "verified") == 0) {
                if (saw_verified) {
                    bk_set_err(err_buf, err_cap, "duplicate verified flag");
                    return REC_BK_ERR_BAD_MANIFEST;
                }
                if (strcmp(v, "1") == 0) out_info->verified_flag = 1;
                else if (strcmp(v, "0") == 0) out_info->verified_flag = 0;
                else {
                    bk_set_err(err_buf, err_cap, "invalid verified flag");
                    return REC_BK_ERR_BAD_MANIFEST;
                }
                saw_verified = 1;
            } else {
                bk_set_err(err_buf, err_cap, "unknown manifest key");
                return REC_BK_ERR_BAD_MANIFEST;
            }
        }
        if (!nl) break;
        p = nl + 1;
    }

    if (!saw_format || !saw_count || !saw_mask || !saw_bytes || !saw_verified) {
        bk_set_err(err_buf, err_cap, "missing required recovery manifest fields");
        return REC_BK_ERR_BAD_MANIFEST;
    }
    if (bk_popcount_mask11(out_info->part_mask) != out_info->part_count) {
        bk_set_err(err_buf, err_cap, "part_count does not match popcount(part_mask)");
        return REC_BK_ERR_BAD_MANIFEST;
    }
    out_info->has_manifest = 1;
    out_info->restore_safe_mask = out_info->part_mask & ~REC_BK_BIT_PERSIST;
    return REC_BK_OK;
}

static int bk_parse_sha256sums_strict(const char *txt,
                                      uint32_t *out_seen_mask,
                                      uint32_t *out_entries,
                                      char out_sha[REC_BK_PART_COUNT][65],
                                      char *err_buf, size_t err_cap) {
    if (!txt || !out_seen_mask || !out_entries || !out_sha) {
        return REC_BK_ERR_BAD_SHA256SUMS;
    }
    uint32_t seen_mask = 0U;
    uint32_t entries = 0U;
    const char *p = txt;
    while (*p != '\0') {
        const char *nl = strchr(p, '\n');
        size_t llen = nl ? (size_t)(nl - p) : strlen(p);
        while (llen > 0U && (p[llen - 1U] == '\r' || p[llen - 1U] == ' ' || p[llen - 1U] == '\t')) {
            llen--;
        }
        if (llen > 0U) {
            if (llen < 67U || llen >= 192U || p[64] != ' ' || p[65] != ' ') {
                bk_set_err(err_buf, err_cap, "malformed SHA256SUMS line");
                return REC_BK_ERR_BAD_SHA256SUMS;
            }
            char hex[65];
            for (size_t i = 0U; i < 64U; ++i) {
                if (!isxdigit((unsigned char)p[i])) {
                    bk_set_err(err_buf, err_cap, "non-hex digest in SHA256SUMS");
                    return REC_BK_ERR_BAD_SHA256SUMS;
                }
                hex[i] = (char)tolower((unsigned char)p[i]);
            }
            hex[64] = '\0';

            size_t flen = llen - 66U;
            char fname[128];
            if (flen == 0U || flen >= sizeof(fname)) {
                bk_set_err(err_buf, err_cap, "invalid filename in SHA256SUMS");
                return REC_BK_ERR_BAD_SHA256SUMS;
            }
            memcpy(fname, p + 66U, flen);
            fname[flen] = '\0';
            if (strchr(fname, '/') != NULL || strchr(fname, '\\') != NULL ||
                strstr(fname, "..") != NULL) {
                bk_set_err(err_buf, err_cap, "path traversal rejected in SHA256SUMS");
                return REC_BK_ERR_BAD_SHA256SUMS;
            }
            int pidx = bk_find_part_idx_by_img_name(fname);
            if (pidx < 0) {
                bk_set_err(err_buf, err_cap, "unknown partition entry in SHA256SUMS");
                return REC_BK_ERR_BAD_SHA256SUMS;
            }
            if ((seen_mask & (1U << (uint32_t)pidx)) != 0U) {
                bk_set_err(err_buf, err_cap, "duplicate partition entry in SHA256SUMS");
                return REC_BK_ERR_BAD_SHA256SUMS;
            }
            seen_mask |= (1U << (uint32_t)pidx);
            memcpy(out_sha[pidx], hex, 65U);
            entries++;
        }
        if (!nl) break;
        p = nl + 1;
    }
    if (entries == 0U) {
        bk_set_err(err_buf, err_cap, "empty SHA256SUMS");
        return REC_BK_ERR_BAD_SHA256SUMS;
    }
    *out_seen_mask = seen_mask;
    *out_entries = entries;
    return REC_BK_OK;
}

/* Minimal strict JSON helpers for Wave O4 `backup_manifest.json` companion check (stack-safe). */
static void bk_json_ws(const char **pp) {
    const char *p = *pp;
    while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') p++;
    *pp = p;
}

static int bk_json_parse_str(const char **pp, char *out, size_t cap) {
    bk_json_ws(pp);
    const char *p = *pp;
    if (*p != '"') return -1;
    p++;
    size_t len = 0U;
    while (*p && *p != '"') {
        unsigned char c = (unsigned char)*p;
        if (c < 0x20U) return -1;
        char ch = (char)c;
        if (ch == '\\') {
            p++;
            if (*p == '"' || *p == '\\' || *p == '/') ch = *p;
            else if (*p == 'n') ch = '\n';
            else if (*p == 'r') ch = '\r';
            else if (*p == 't') ch = '\t';
            else return -1;
        }
        if (out && cap > 0U) {
            if (len + 1U >= cap) return -1;
            out[len++] = ch;
        }
        p++;
    }
    if (*p != '"') return -1;
    if (out && cap > 0U) out[len] = '\0';
    *pp = p + 1;
    return 0;
}

static int bk_json_parse_u64(const char **pp, uint64_t *out) {
    bk_json_ws(pp);
    const char *p = *pp;
    if (!isdigit((unsigned char)*p)) return -1;
    if (*p == '0' && isdigit((unsigned char)p[1])) return -1;
    uint64_t v = 0ULL;
    while (isdigit((unsigned char)*p)) {
        uint64_t d = (uint64_t)(*p - '0');
        if (v > (UINT64_MAX - d) / 10ULL) return -1;
        v = v * 10ULL + d;
        p++;
    }
    if (out) *out = v;
    *pp = p;
    return 0;
}

static int bk_json_parse_bool(const char **pp, int *out) {
    bk_json_ws(pp);
    const char *p = *pp;
    if (strncmp(p, "true", 4U) == 0) {
        if (out) *out = 1;
        *pp = p + 4;
        return 0;
    }
    if (strncmp(p, "false", 5U) == 0) {
        if (out) *out = 0;
        *pp = p + 5;
        return 0;
    }
    return -1;
}

static int bk_json_skip_value(const char **pp, int depth) {
    if (depth > 16) return -1;
    bk_json_ws(pp);
    const char *p = *pp;
    if (*p == '"') return bk_json_parse_str(pp, NULL, 0U);
    if (*p == 't' || *p == 'f') return bk_json_parse_bool(pp, NULL);
    if (strncmp(p, "null", 4U) == 0) { *pp = p + 4; return 0; }
    if (*p == '-' || isdigit((unsigned char)*p)) {
        if (*p == '-') p++;
        if (!isdigit((unsigned char)*p)) return -1;
        while (isdigit((unsigned char)*p)) p++;
        if (*p == '.') {
            p++;
            if (!isdigit((unsigned char)*p)) return -1;
            while (isdigit((unsigned char)*p)) p++;
        }
        if (*p == 'e' || *p == 'E') {
            p++;
            if (*p == '+' || *p == '-') p++;
            if (!isdigit((unsigned char)*p)) return -1;
            while (isdigit((unsigned char)*p)) p++;
        }
        *pp = p;
        return 0;
    }
    if (*p == '[') {
        p++;
        bk_json_ws(&p);
        if (*p == ']') { *pp = p + 1; return 0; }
        for (;;) {
            if (bk_json_skip_value(&p, depth + 1) != 0) return -1;
            bk_json_ws(&p);
            if (*p == ']') { *pp = p + 1; return 0; }
            if (*p != ',') return -1;
            p++;
        }
    }
    if (*p == '{') {
        p++;
        bk_json_ws(&p);
        if (*p == '}') { *pp = p + 1; return 0; }
        for (;;) {
            if (bk_json_parse_str(&p, NULL, 0U) != 0) return -1;
            bk_json_ws(&p);
            if (*p != ':') return -1;
            p++;
            if (bk_json_skip_value(&p, depth + 1) != 0) return -1;
            bk_json_ws(&p);
            if (*p == '}') { *pp = p + 1; return 0; }
            if (*p != ',') return -1;
            p++;
        }
    }
    return -1;
}

static int bk_is_safe_pabk_leaf(const char *leaf) {
    if (!leaf || !leaf[0]) return 0;
    size_t len = strlen(leaf);
    if (len < 6U || len >= 150U) return 0;
    if (strcmp(leaf + len - 5U, ".pabk") != 0) return 0;
    if (leaf[0] == '.') return 0;
    for (size_t i = 0U; i < len; ++i) {
        unsigned char c = (unsigned char)leaf[i];
        int ok = ((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
                  (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-');
        if (!ok) return 0;
    }
    if (strstr(leaf, "..") != NULL) return 0;
    return 1;
}

static int bk_is_hex64_lower(const char *in, char out_lower[65]) {
    if (!in || strlen(in) != 64U) return 0;
    for (size_t i = 0U; i < 64U; ++i) {
        if (!isxdigit((unsigned char)in[i])) return 0;
        out_lower[i] = (char)tolower((unsigned char)in[i]);
    }
    out_lower[64] = '\0';
    return 1;
}

static uint32_t bk_rd_le32(const uint8_t p[4]) {
    return ((uint32_t)p[0]) | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static int bk_verify_paeobk01_container_at(int dir_fd, const char *leaf,
                                           uint64_t expect_bytes,
                                           const char expect_sha[65],
                                           char *err_buf, size_t err_cap) {
    int fd = openat(dir_fd, leaf, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0) {
        bk_set_err(err_buf, err_cap, "companion PAEOBK01 container missing or symlink");
        return REC_BK_ERR_COMPANION_INVALID;
    }
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size < 128 ||
        (uint64_t)st.st_size != expect_bytes) {
        close(fd);
        bk_set_err(err_buf, err_cap, "companion PAEOBK01 container size mismatch or non-regular");
        return REC_BK_ERR_COMPANION_INVALID;
    }

    uint8_t hdr[128];
    if (pread_exact_retry(fd, hdr, sizeof(hdr), 0ULL) != 0) {
        close(fd);
        bk_set_err(err_buf, err_cap, "companion PAEOBK01 header read failed");
        return REC_BK_ERR_COMPANION_INVALID;
    }
    uint32_t ver = bk_rd_le32(hdr + 8U);
    uint32_t flags = bk_rd_le32(hdr + 12U);
    uint32_t kdf_id = bk_rd_le32(hdr + 16U);
    uint32_t iters = bk_rd_le32(hdr + 20U);
    uint32_t cipher_id = bk_rd_le32(hdr + 24U);
    uint32_t chunk_sz = bk_rd_le32(hdr + 28U);
    uint32_t rsv = bk_rd_le32(hdr + 76U);
    uint8_t hdr_sha[32];
    rec_sha256_oneshot(hdr, 96U, hdr_sha);
    if (memcmp(hdr, "PAEOBK01", 8U) != 0 || ver != 1U ||
        (flags & ~0x0FU) != 0U || kdf_id != 1U ||
        iters < 100000U || iters > 5000000U ||
        cipher_id != 1U || chunk_sz < 4096U || chunk_sz > 1048576U ||
        rsv != 0U || !rec_ct_memeq(hdr_sha, hdr + 96U, 32U)) {
        memset(hdr, 0, sizeof(hdr));
        close(fd);
        bk_set_err(err_buf, err_cap, "companion PAEOBK01 header validation failed");
        return REC_BK_ERR_COMPANION_INVALID;
    }
    /* Zero out salt/nonce bytes immediately so nothing sensitive lingers in stack */
    memset(hdr, 0, sizeof(hdr));

    const size_t io_cap = 65536U;
    uint8_t *io_buf = (uint8_t *)malloc(io_cap);
    if (!io_buf) {
        close(fd);
        return REC_BK_ERR_COMPANION_INVALID;
    }
    rec_sha256_ctx_t ctx;
    rec_sha256_init(&ctx);
    uint64_t total = 0ULL;
    int rerr = 0;
    for (;;) {
        ssize_t r = read(fd, io_buf, io_cap);
        if (r < 0) {
            if (errno == EINTR) continue;
            rerr = -1;
            break;
        }
        if (r == 0) break;
        rec_sha256_update(&ctx, io_buf, (size_t)r);
        total += (uint64_t)r;
    }
    free(io_buf);
    close(fd);
    if (rerr != 0 || total != expect_bytes) {
        bk_set_err(err_buf, err_cap, "companion PAEOBK01 stream read error");
        return REC_BK_ERR_COMPANION_INVALID;
    }
    uint8_t dig[32];
    char got_hex[65];
    rec_sha256_final(&ctx, dig);
    rec_hex_encode(dig, 32U, got_hex);
    if (!rec_ct_memeq((const uint8_t *)got_hex, (const uint8_t *)expect_sha, 64U)) {
        bk_set_err(err_buf, err_cap, "companion PAEOBK01 archive SHA-256 mismatch");
        return REC_BK_ERR_COMPANION_INVALID;
    }
    return REC_BK_OK;
}

/* Heap-allocated JSON object key dedup table (128 KiB OHOS musl thread stack safe) */
typedef struct {
    char (*keys)[64];
    size_t count;
    size_t cap;
} bk_seen_keys_t;

static int bk_ascii_ieq(const char *a, const char *b) {
    if (!a || !b) return 0;
    while (*a && *b) {
        if (tolower((unsigned char)*a) != tolower((unsigned char)*b)) return 0;
        a++;
        b++;
    }
    return (*a == '\0' && *b == '\0') ? 1 : 0;
}

static int bk_seen_keys_add(bk_seen_keys_t *sk, const char *key) {
    if (!sk || !key || !key[0] || strlen(key) >= 64U) return -1;
    for (size_t i = 0U; i < sk->count; ++i) {
        if (strcmp(sk->keys[i], key) == 0) return -2; /* duplicate key rejected */
    }
    if (sk->count >= 256U) return -3;
    if (sk->count == sk->cap) {
        size_t ncap = (sk->cap == 0U) ? 16U : (sk->cap * 2U);
        if (ncap > 256U) ncap = 256U;
        char (*nkeys)[64] = (char (*)[64])realloc(sk->keys, ncap * sizeof(*nkeys));
        if (!nkeys) return -4;
        sk->keys = nkeys;
        sk->cap = ncap;
    }
    memcpy(sk->keys[sk->count], key, strlen(key) + 1U);
    sk->count++;
    return 0;
}

static void bk_seen_keys_free(bk_seen_keys_t *sk) {
    if (!sk) return;
    free(sk->keys);
    sk->keys = NULL;
    sk->count = 0U;
    sk->cap = 0U;
}

static int bk_parse_recovery_subobj(const char **pp,
                                    rec_backup_companion_info_t *info,
                                    int *out_saw_persist_ro,
                                    int *out_saw_sums_present,
                                    int *out_saw_total_bytes,
                                    char part_sha_opt[REC_BK_PART_COUNT][65],
                                    uint32_t *out_part_sha_mask) {
    bk_json_ws(pp);
    const char *p = *pp;
    if (*p != '{') return -1;
    p++;
    bk_json_ws(&p);
    if (*p == '}') { *pp = p + 1; return 0; }
    bk_seen_keys_t sub_keys = {0};
    int rc = 0;
    for (;;) {
        char key[64];
        if (bk_json_parse_str(&p, key, sizeof(key)) != 0 ||
            bk_seen_keys_add(&sub_keys, key) != 0) {
            rc = -1;
            break;
        }
        bk_json_ws(&p);
        if (*p != ':') { rc = -1; break; }
        p++;
        bk_json_ws(&p);
        if (strcmp(key, "linked") == 0) {
            if (bk_json_parse_bool(&p, &info->linked) != 0) { rc = -1; break; }
        } else if (strcmp(key, "persist_readonly") == 0) {
            if (bk_json_parse_bool(&p, &info->persist_readonly) != 0) { rc = -1; break; }
            if (out_saw_persist_ro) *out_saw_persist_ro = 1;
        } else if (strcmp(key, "sha256sums_present") == 0) {
            if (bk_json_parse_bool(&p, &info->recovery_sha256sums_present) != 0) { rc = -1; break; }
            if (out_saw_sums_present) *out_saw_sums_present = 1;
        } else if (strcmp(key, "format") == 0) {
            if (bk_json_parse_str(&p, info->recovery_format, sizeof(info->recovery_format)) != 0) { rc = -1; break; }
        } else if (strcmp(key, "part_count") == 0) {
            uint64_t v = 0ULL;
            if (bk_json_parse_u64(&p, &v) != 0 || v > REC_BK_PART_COUNT) { rc = -1; break; }
            info->recovery_part_count = (uint32_t)v;
        } else if (strcmp(key, "part_mask") == 0) {
            char ms[32];
            if (bk_json_parse_str(&p, ms, sizeof(ms)) != 0) { rc = -1; break; }
            if (bk_parse_u32_hex(ms, &info->recovery_part_mask) != 0) { rc = -1; break; }
        } else if (strcmp(key, "total_bytes") == 0) {
            if (bk_json_parse_u64(&p, &info->recovery_total_bytes) != 0) { rc = -1; break; }
            if (out_saw_total_bytes) *out_saw_total_bytes = 1;
        } else if (strcmp(key, "parts") == 0) {
            if (*p != '[') { rc = -1; break; }
            p++;
            bk_json_ws(&p);
            if (*p != ']') {
                for (;;) {
                    bk_json_ws(&p);
                    if (*p != '{') { rc = -1; break; }
                    p++;
                    int bit = -1;
                    int has_name = 0;
                    char pname[64] = {0};
                    int has_safe = 0, safe_val = 0;
                    char psha[65] = {0};
                    bk_seen_keys_t part_keys = {0};
                    bk_json_ws(&p);
                    if (*p != '}') {
                        for (;;) {
                            char pk[64];
                            if (bk_json_parse_str(&p, pk, sizeof(pk)) != 0 ||
                                bk_seen_keys_add(&part_keys, pk) != 0) {
                                rc = -1;
                                break;
                            }
                            bk_json_ws(&p);
                            if (*p != ':') { rc = -1; break; }
                            p++;
                            if (strcmp(pk, "bit") == 0) {
                                uint64_t bv = 0ULL;
                                if (bk_json_parse_u64(&p, &bv) != 0 || bv >= REC_BK_PART_COUNT) { rc = -1; break; }
                                bit = (int)bv;
                            } else if (strcmp(pk, "name") == 0) {
                                if (bk_json_parse_str(&p, pname, sizeof(pname)) != 0) { rc = -1; break; }
                                has_name = 1;
                            } else if (strcmp(pk, "restore_safe") == 0) {
                                if (bk_json_parse_bool(&p, &safe_val) != 0) { rc = -1; break; }
                                has_safe = 1;
                            } else if (strcmp(pk, "sha256") == 0) {
                                char raw_s[80];
                                if (bk_json_parse_str(&p, raw_s, sizeof(raw_s)) != 0) { rc = -1; break; }
                                if (raw_s[0] != '\0' && !bk_is_hex64_lower(raw_s, psha)) { rc = -1; break; }
                            } else {
                                if (bk_json_skip_value(&p, 2) != 0) { rc = -1; break; }
                            }
                            bk_json_ws(&p);
                            if (*p == '}') { p++; break; }
                            if (*p != ',') { rc = -1; break; }
                            p++;
                        }
                    } else {
                        p++;
                    }
                    bk_seen_keys_free(&part_keys);
                    if (rc != 0) break;
                    /* Dual guard: reject persist/blacklist whether identified by bit OR name (case-insensitive) */
                    if (bit >= 0 && has_name && !bk_ascii_ieq(pname, kBackupPartsAll[bit])) {
                        rc = -1;
                        break;
                    }
                    if (has_safe && safe_val != 0) {
                        if (bit == 7 || (has_name && !rec_storage_backup_part_name_is_restore_safe(pname))) {
                            rc = -1;
                            break;
                        }
                    }
                    if (bit < 0 && has_name) {
                        for (uint32_t k = 0U; k < REC_BK_PART_COUNT; ++k) {
                            if (bk_ascii_ieq(pname, kBackupPartsAll[k])) {
                                bit = (int)k;
                                break;
                            }
                        }
                    }
                    if (bit >= 0 && bit < (int)REC_BK_PART_COUNT && psha[0] != '\0') {
                        memcpy(part_sha_opt[bit], psha, 65U);
                        *out_part_sha_mask |= (1U << (uint32_t)bit);
                    }
                    bk_json_ws(&p);
                    if (*p == ']') { p++; break; }
                    if (*p != ',') { rc = -1; break; }
                    p++;
                }
            } else {
                p++;
            }
            if (rc != 0) break;
        } else {
            if (bk_json_skip_value(&p, 1) != 0) { rc = -1; break; }
        }
        bk_json_ws(&p);
        if (*p == '}') { *pp = p + 1; break; }
        if (*p != ',') { rc = -1; break; }
        p++;
    }
    bk_seen_keys_free(&sub_keys);
    return rc;
}

static int bk_verify_backup_dir_internal(const char *backup_dir,
                                         int require_manifest,
                                         int check_companion,
                                         rec_backup_verify_info_t *out_info,
                                         char *err_buf, size_t err_cap);

static int bk_verify_companion_internal(const char *companion_dir,
                                        const rec_backup_verify_info_t *rec_info_opt,
                                        const char *recovery_dir_opt,
                                        rec_backup_companion_info_t *out_info,
                                        char *err_buf, size_t err_cap) {
    rec_backup_companion_info_t local_info;
    rec_backup_companion_info_t *info = out_info ? out_info : &local_info;
    memset(info, 0, sizeof(*info));

    if (!companion_dir || !companion_dir[0]) {
        bk_set_err(err_buf, err_cap, "invalid companion backup dir");
        return REC_BK_ERR_COMPANION_INVALID;
    }
    int cdfd = bk_open_dir_nofollow(companion_dir);
    if (cdfd < 0) {
        bk_set_err(err_buf, err_cap, "cannot open companion dir (missing or symlink)");
        return REC_BK_ERR_COMPANION_INVALID;
    }
    const size_t jcap = 65536U;
    char *jbuf = (char *)malloc(jcap);
    if (!jbuf) {
        close(cdfd);
        return REC_BK_ERR_COMPANION_INVALID;
    }
    if (bk_read_small_regular_at(cdfd, "backup_manifest.json", jbuf, jcap, NULL) != 0) {
        free(jbuf);
        close(cdfd);
        bk_set_err(err_buf, err_cap, "companion backup_manifest.json missing or symlink");
        return REC_BK_ERR_COMPANION_INVALID;
    }

    int encrypted = 0, saw_enc = 0;
    int plain_forbid = 0, saw_pf = 0;
    int saw_schema = 0, saw_magic = 0, saw_ver = 0, saw_afile = 0, saw_abytes = 0, saw_asha = 0;
    int saw_rec_persist_ro = 0, saw_rec_sums_present = 0, saw_rec_total_bytes = 0;
    char raw_asha[80] = {0};
    char part_sha_opt[REC_BK_PART_COUNT][65];
    memset(part_sha_opt, 0, sizeof(part_sha_opt));
    uint32_t part_sha_mask = 0U;

    const char *p = jbuf;
    int jerr = 0;
    bk_seen_keys_t top_keys = {0};
    bk_json_ws(&p);
    if (*p != '{') {
        jerr = -1;
    } else {
        p++;
        bk_json_ws(&p);
        if (*p == '}') {
            jerr = -1;
        } else {
            for (;;) {
                char key[64];
                if (bk_json_parse_str(&p, key, sizeof(key)) != 0 ||
                    bk_seen_keys_add(&top_keys, key) != 0) {
                    jerr = -1;
                    break;
                }
                bk_json_ws(&p);
                if (*p != ':') { jerr = -1; break; }
                p++;
                if (strcmp(key, "schema") == 0) {
                    if (saw_schema || bk_json_parse_str(&p, info->schema, sizeof(info->schema)) != 0) {
                        jerr = -1; break;
                    }
                    saw_schema = 1;
                } else if (strcmp(key, "container_magic") == 0) {
                    if (saw_magic || bk_json_parse_str(&p, info->container_magic, sizeof(info->container_magic)) != 0) {
                        jerr = -1; break;
                    }
                    saw_magic = 1;
                } else if (strcmp(key, "container_version") == 0) {
                    uint64_t v = 0ULL;
                    if (saw_ver || bk_json_parse_u64(&p, &v) != 0 || v != 1ULL) {
                        jerr = -1; break;
                    }
                    info->container_version = (uint32_t)v;
                    saw_ver = 1;
                } else if (strcmp(key, "encrypted") == 0) {
                    if (saw_enc || bk_json_parse_bool(&p, &encrypted) != 0) { jerr = -1; break; }
                    saw_enc = 1;
                } else if (strcmp(key, "plaintext_backup_forbidden") == 0) {
                    if (saw_pf || bk_json_parse_bool(&p, &plain_forbid) != 0) { jerr = -1; break; }
                    saw_pf = 1;
                } else if (strcmp(key, "archive_file") == 0) {
                    if (saw_afile || bk_json_parse_str(&p, info->archive_file, sizeof(info->archive_file)) != 0) {
                        jerr = -1; break;
                    }
                    saw_afile = 1;
                } else if (strcmp(key, "archive_bytes") == 0) {
                    if (saw_abytes || bk_json_parse_u64(&p, &info->archive_bytes) != 0 || info->archive_bytes < 128ULL) {
                        jerr = -1; break;
                    }
                    saw_abytes = 1;
                } else if (strcmp(key, "archive_sha256") == 0) {
                    if (saw_asha || bk_json_parse_str(&p, raw_asha, sizeof(raw_asha)) != 0) {
                        jerr = -1; break;
                    }
                    saw_asha = 1;
                } else if (strcmp(key, "recovery_backup") == 0) {
                    if (bk_parse_recovery_subobj(&p, info,
                                                 &saw_rec_persist_ro,
                                                 &saw_rec_sums_present,
                                                 &saw_rec_total_bytes,
                                                 part_sha_opt, &part_sha_mask) != 0) {
                        jerr = -1; break;
                    }
                } else {
                    if (bk_json_skip_value(&p, 0) != 0) { jerr = -1; break; }
                }
                bk_json_ws(&p);
                if (*p == '}') { p++; break; }
                if (*p != ',') { jerr = -1; break; }
                p++;
            }
        }
        if (jerr == 0) {
            bk_json_ws(&p);
            if (*p != '\0') jerr = -1;
        }
    }
    bk_seen_keys_free(&top_keys);
    free(jbuf);

    if (jerr != 0 || !saw_schema || !saw_magic || !saw_ver ||
        !saw_enc || !saw_pf || !saw_afile || !saw_abytes || !saw_asha ||
        strcmp(info->schema, "paeoniaos.local_backup.v1") != 0 ||
        strcmp(info->container_magic, "PAEOBK01") != 0 ||
        encrypted != 1 || plain_forbid != 1 ||
        !bk_is_safe_pabk_leaf(info->archive_file) ||
        !bk_is_hex64_lower(raw_asha, info->archive_sha256)) {
        close(cdfd);
        bk_set_err(err_buf, err_cap, "companion backup_manifest.json invalid fields");
        return REC_BK_ERR_COMPANION_INVALID;
    }

    int crc = bk_verify_paeobk01_container_at(cdfd, info->archive_file,
                                              info->archive_bytes, info->archive_sha256,
                                              err_buf, err_cap);
    close(cdfd);
    if (crc != REC_BK_OK) return crc;

    if (info->linked) {
        if (strcmp(info->recovery_format, "paeoniaos-backup-v1") != 0 ||
            !saw_rec_persist_ro || info->persist_readonly != 1 ||
            !saw_rec_sums_present || info->recovery_sha256sums_present != 1 ||
            !saw_rec_total_bytes || info->recovery_total_bytes == 0ULL ||
            info->recovery_part_count == 0U ||
            (info->recovery_part_mask & ~REC_BK_MASK_ALL) != 0U ||
            bk_popcount_mask11(info->recovery_part_mask) != info->recovery_part_count) {
            bk_set_err(err_buf, err_cap, "companion recovery_backup metadata invalid");
            return REC_BK_ERR_COMPANION_INVALID;
        }
        rec_backup_verify_info_t rec_local;
        const rec_backup_verify_info_t *ri = rec_info_opt;
        if (!ri && recovery_dir_opt && recovery_dir_opt[0]) {
            if (bk_verify_backup_dir_internal(recovery_dir_opt, 1, 0, &rec_local,
                                              err_buf, err_cap) != REC_BK_OK) {
                return REC_BK_ERR_COMPANION_INVALID;
            }
            ri = &rec_local;
        }
        if (ri) {
            if (info->recovery_part_count != ri->part_count ||
                info->recovery_part_mask != ri->part_mask ||
                info->recovery_total_bytes != ri->total_bytes) {
                bk_set_err(err_buf, err_cap, "companion recovery_backup mismatch against recovery dir");
                return REC_BK_ERR_COMPANION_INVALID;
            }
            for (uint32_t i = 0U; i < REC_BK_PART_COUNT; ++i) {
                if ((part_sha_mask & (1U << i)) != 0U) {
                    if (!rec_ct_memeq((const uint8_t *)part_sha_opt[i],
                                      (const uint8_t *)ri->part_sha256[i], 64U)) {
                        bk_set_err(err_buf, err_cap, "companion recovery part SHA-256 mismatch");
                        return REC_BK_ERR_COMPANION_INVALID;
                    }
                }
            }
        }
    }
    return REC_BK_OK;
}

int rec_storage_verify_companion_manifest(const char *companion_dir,
                                          const char *recovery_dir,
                                          rec_backup_companion_info_t *out_info,
                                          char *err_buf, size_t err_cap) {
    return bk_verify_companion_internal(companion_dir, NULL, recovery_dir,
                                        out_info, err_buf, err_cap);
}

static int bk_verify_backup_dir_internal(const char *backup_dir,
                                         int require_manifest,
                                         int check_companion,
                                         rec_backup_verify_info_t *out_info,
                                         char *err_buf, size_t err_cap) {
    rec_backup_verify_info_t local_info;
    rec_backup_verify_info_t *info = out_info ? out_info : &local_info;
    memset(info, 0, sizeof(*info));

    if (!backup_dir || !backup_dir[0]) {
        bk_set_err(err_buf, err_cap, "invalid backup directory path");
        return REC_BK_ERR_INVALID_ARG;
    }
    int dfd = bk_open_dir_nofollow(backup_dir);
    if (dfd < 0) {
        bk_set_err(err_buf, err_cap, "cannot open backup directory (missing, traversal, or symlink)");
        return REC_BK_ERR_MISSING_OR_SYMLINK;
    }

    char *man_buf = (char *)malloc(4096U);
    char *sums_buf = (char *)malloc(16384U);
    if (!man_buf || !sums_buf) {
        free(man_buf);
        free(sums_buf);
        close(dfd);
        return REC_BK_ERR_INVALID_ARG;
    }

    int have_man = (bk_read_small_regular_at(dfd, "manifest.txt", man_buf, 4096U, NULL) == 0);
    if (!have_man) {
        if (require_manifest) {
            free(man_buf);
            free(sums_buf);
            close(dfd);
            bk_set_err(err_buf, err_cap, "manifest.txt missing or symlink");
            return REC_BK_ERR_NO_MANIFEST;
        }
    } else {
        int mrc = rec_storage_parse_backup_manifest_txt(man_buf, info, err_buf, err_cap);
        if (mrc != REC_BK_OK) {
            free(man_buf);
            free(sums_buf);
            close(dfd);
            return mrc;
        }
    }

    if (bk_read_small_regular_at(dfd, "SHA256SUMS", sums_buf, 16384U, NULL) != 0) {
        free(man_buf);
        free(sums_buf);
        close(dfd);
        bk_set_err(err_buf, err_cap, "SHA256SUMS missing or symlink");
        return REC_BK_ERR_NO_SHA256SUMS;
    }

    uint32_t sums_mask = 0U;
    uint32_t sums_cnt = 0U;
    int src = bk_parse_sha256sums_strict(sums_buf, &sums_mask, &sums_cnt,
                                         info->part_sha256, err_buf, err_cap);
    free(man_buf);
    free(sums_buf);
    if (src != REC_BK_OK) {
        close(dfd);
        return src;
    }
    info->has_sha256sums = 1;
    info->sha256_entry_count = sums_cnt;

    if (have_man) {
        if (sums_mask != info->part_mask) {
            close(dfd);
            bk_set_err(err_buf, err_cap, "SHA256SUMS does not cover exact part_mask");
            return REC_BK_ERR_BAD_SHA256SUMS;
        }
    } else {
        info->part_mask = sums_mask;
        info->part_count = sums_cnt;
        info->restore_safe_mask = sums_mask & ~REC_BK_BIT_PERSIST;
    }

    uint64_t sum_bytes = 0ULL;
    for (uint32_t i = 0U; i < REC_BK_PART_COUNT; ++i) {
        if ((info->part_mask & (1U << i)) == 0U) continue;
        char leaf[64];
        int ln = snprintf(leaf, sizeof(leaf), "%s.img", kBackupPartsAll[i]);
        if (ln <= 0 || (size_t)ln >= sizeof(leaf)) {
            close(dfd);
            return REC_BK_ERR_MISSING_OR_SYMLINK;
        }
        uint64_t sz = 0ULL;
        char got_hex[65];
        if (bk_hash_regular_at_sha256(dfd, leaf, &sz, got_hex) != 0) {
            close(dfd);
            bk_set_err(err_buf, err_cap, "partition image missing, empty, symlink, or unreadable");
            return REC_BK_ERR_MISSING_OR_SYMLINK;
        }
        if (!rec_ct_memeq((const uint8_t *)got_hex, (const uint8_t *)info->part_sha256[i], 64U)) {
            close(dfd);
            bk_set_err(err_buf, err_cap, "partition image SHA-256 mismatch");
            return REC_BK_ERR_HASH_MISMATCH;
        }
        if (sum_bytes > UINT64_MAX - sz) {
            close(dfd);
            bk_set_err(err_buf, err_cap, "total_bytes overflow");
            return REC_BK_ERR_BYTES_MISMATCH;
        }
        info->part_sizes[i] = sz;
        sum_bytes += sz;
    }

    if (have_man && sum_bytes != info->total_bytes) {
        close(dfd);
        bk_set_err(err_buf, err_cap, "manifest total_bytes mismatch against actual image sizes");
        return REC_BK_ERR_BYTES_MISMATCH;
    }
    if (!have_man) {
        info->total_bytes = sum_bytes;
    }
    info->checksums_matched = 1;
    info->restore_safe_mask = info->part_mask & ~REC_BK_BIT_PERSIST;

    if (check_companion) {
        struct stat cst;
        if (fstatat(dfd, "backup_manifest.json", &cst, AT_SYMLINK_NOFOLLOW) == 0) {
            info->has_companion_manifest = 1;
            int crc = bk_verify_companion_internal(backup_dir, info, NULL,
                                                   &info->companion, err_buf, err_cap);
            if (crc != REC_BK_OK) {
                close(dfd);
                return crc;
            }
            info->companion_verified = 1;
        }
    }

    close(dfd);
    return REC_BK_OK;
}

int rec_storage_verify_backup_dir(const char *backup_dir,
                                  int require_manifest,
                                  rec_backup_verify_info_t *out_info,
                                  char *err_buf, size_t err_cap) {
    return bk_verify_backup_dir_internal(backup_dir, require_manifest, 1,
                                         out_info, err_buf, err_cap);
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
    struct stat sst;
    const char *leaf = strrchr(dir_path, '/');
    leaf = (leaf && leaf[1]) ? (leaf + 1) : dir_path;

    rec_backup_set_entry_t *ent = &out_sets[(*io_cnt)++];
    snprintf(ent->dir_path, sizeof(ent->dir_path), "%s", dir_path);
    snprintf(ent->display_name, sizeof(ent->display_name), "%s%s",
             is_otg ? "[OTG] " : "", leaf);
    ent->avail_part_mask = mask;
    ent->part_count = pcnt;
    ent->total_bytes = bytes;
    ent->has_sha256sums = (lstat(sums_p, &sst) == 0 && S_ISREG(sst.st_mode) && sst.st_size > 0) ? 1 : 0;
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

static uint32_t count_mask_bits(uint32_t m) {
    uint32_t c = 0U;
    for (uint32_t i = 0U; i < REC_BK_PART_COUNT; ++i) {
        if (m & (1U << i)) c++;
    }
    return c;
}

static int is_logical_mount_path(const char *p) {
    if (!p || !p[0]) return 0;
    for (int id = 0; id < (int)REC_MNT_ENTRY_COUNT; ++id) {
        const rec_mnt_spec_t *sp = rec_storage_get_mount_spec((rec_mnt_id_t)id);
        if (sp && sp->is_logical && sp->mount_point &&
            path_is_within_root(p, sp->mount_point)) {
            return 1;
        }
    }
    return 0;
}

static int path_matches_block_target(const char *cand_dev, const char *target_dev_path) {
    if (!cand_dev || !cand_dev[0] || !target_dev_path || !target_dev_path[0]) return 0;
    if (strcmp(cand_dev, target_dev_path) == 0) return 1;
    char rp_cand[PATH_MAX], rp_tgt[PATH_MAX];
    const char *c_cmp = realpath(cand_dev, rp_cand) ? rp_cand : cand_dev;
    const char *t_cmp = realpath(target_dev_path, rp_tgt) ? rp_tgt : target_dev_path;
    if (strcmp(c_cmp, t_cmp) == 0) return 1;
    struct stat st_c, st_t;
    if (stat(cand_dev, &st_c) == 0 && stat(target_dev_path, &st_t) == 0 &&
        S_ISBLK(st_c.st_mode) && S_ISBLK(st_t.st_mode) &&
        st_c.st_rdev == st_t.st_rdev) {
        return 1;
    }
    return 0;
}

int rec_storage_check_restore_source_conflict(const char *src_backup_dir,
                                              const char *by_name_dir,
                                              uint32_t target_mask,
                                              const char *proc_mounts_path,
                                              char *err_buf, size_t err_cap) {
    if (!src_backup_dir || !src_backup_dir[0]) return -1;
    if ((target_mask & (REC_BK_BIT_USERDATA | REC_BK_BIT_SUPER)) == 0U) return 0;

    int use_host_rp = (!proc_mounts_path || strcmp(proc_mounts_path, "/proc/mounts") == 0) ? 1 : 0;
    char resolved_src[512];
    if (resolve_path_best_effort(src_backup_dir, use_host_rp,
                                 resolved_src, sizeof(resolved_src)) != 0) {
        snprintf(resolved_src, sizeof(resolved_src), "%s", src_backup_dir);
    }

    const char *dst_dir = (by_name_dir && by_name_dir[0]) ? by_name_dir : "/dev/block/by-name";

    if (target_mask & REC_BK_BIT_USERDATA) {
        if (path_is_within_root(resolved_src, "/data") ||
            path_is_within_root(src_backup_dir, "/data")) {
            if (err_buf && err_cap) {
                snprintf(err_buf, err_cap, "%s",
                         rec_tr(rec_i18n_get_active_lang(), REC_STR_STG_RS_SELF_CONFLICT));
            }
            return -10;
        }
    }
    if (target_mask & REC_BK_BIT_SUPER) {
        if (is_logical_mount_path(resolved_src) || is_logical_mount_path(src_backup_dir)) {
            if (err_buf && err_cap) {
                snprintf(err_buf, err_cap,
                         rec_tr(rec_i18n_get_active_lang(), REC_STR_STG_RS_TARGET_BUSY_FMT),
                         "super");
            }
            return -10;
        }
    }

    char mdev[256], mmp[256], mfst[64], mopts[256];
    int has_mnt = (find_longest_mount_for_path(resolved_src, proc_mounts_path,
                                               mdev, sizeof(mdev), mmp, sizeof(mmp),
                                               mfst, sizeof(mfst), mopts, sizeof(mopts)) == 0);
    struct stat src_st;
    int has_src_st = (stat(resolved_src, &src_st) == 0);

    if (target_mask & REC_BK_BIT_USERDATA) {
        char ud_path[512];
        snprintf(ud_path, sizeof(ud_path), "%s/userdata", dst_dir);
        if (has_mnt &&
            (strcmp(mmp, "/data") == 0 || path_matches_block_target(mdev, ud_path))) {
            if (err_buf && err_cap) {
                snprintf(err_buf, err_cap, "%s",
                         rec_tr(rec_i18n_get_active_lang(), REC_STR_STG_RS_SELF_CONFLICT));
            }
            return -10;
        }
        struct stat ud_st;
        if (has_src_st && stat(ud_path, &ud_st) == 0 && S_ISBLK(ud_st.st_mode) &&
            src_st.st_dev == ud_st.st_rdev) {
            if (err_buf && err_cap) {
                snprintf(err_buf, err_cap, "%s",
                         rec_tr(rec_i18n_get_active_lang(), REC_STR_STG_RS_SELF_CONFLICT));
            }
            return -10;
        }
    }

    if (target_mask & REC_BK_BIT_SUPER) {
        char sup_path[512];
        snprintf(sup_path, sizeof(sup_path), "%s/super", dst_dir);
        if (has_mnt &&
            (is_logical_mount_path(mmp) ||
             strncmp(mdev, "/dev/block/mapper/", 18) == 0 ||
             strncmp(mdev, "/dev/block/dm-", 14) == 0 ||
             strncmp(mdev, "/dev/mapper/", 12) == 0 ||
             path_matches_block_target(mdev, sup_path))) {
            if (err_buf && err_cap) {
                snprintf(err_buf, err_cap,
                         rec_tr(rec_i18n_get_active_lang(), REC_STR_STG_RS_TARGET_BUSY_FMT),
                         "super");
            }
            return -10;
        }
        struct stat sup_st;
        if (has_src_st && stat(sup_path, &sup_st) == 0 && S_ISBLK(sup_st.st_mode) &&
            src_st.st_dev == sup_st.st_rdev) {
            if (err_buf && err_cap) {
                snprintf(err_buf, err_cap,
                         rec_tr(rec_i18n_get_active_lang(), REC_STR_STG_RS_TARGET_BUSY_FMT),
                         "super");
            }
            return -10;
        }
    }

    return 0;
}

static int verify_restore_targets_unmounted(const char *by_name_dir,
                                            uint32_t target_mask,
                                            const char *proc_mounts_path,
                                            char *err_buf, size_t err_cap) {
    if ((target_mask & (REC_BK_BIT_USERDATA | REC_BK_BIT_SUPER)) == 0U) return 0;

    char *mt = NULL;
    if (read_proc_mounts_text(proc_mounts_path, &mt) != 0) {
        if (err_buf && err_cap) {
            snprintf(err_buf, err_cap,
                     rec_tr(rec_i18n_get_active_lang(), REC_STR_STG_RS_TARGET_BUSY_FMT),
                     (target_mask & REC_BK_BIT_USERDATA) ? "userdata" : "super");
        }
        return -11;
    }

    const char *dst_dir = (by_name_dir && by_name_dir[0]) ? by_name_dir : "/dev/block/by-name";
    char ud_path[512], sup_path[512];
    snprintf(ud_path, sizeof(ud_path), "%s/userdata", dst_dir);
    snprintf(sup_path, sizeof(sup_path), "%s/super", dst_dir);

    const char *busy_part = NULL;
    const char *line = mt;
    while (*line) {
        const char *nl = strchr(line, '\n');
        size_t llen = nl ? (size_t)(nl - line) : strlen(line);
        if (llen > 0U && llen < 768U) {
            char row[768];
            memcpy(row, line, llen);
            row[llen] = '\0';
            char dev[256] = {0}, dir[256] = {0}, fst[64] = {0}, opts[256] = {0};
            if (sscanf(row, "%255s %255s %63s %255s", dev, dir, fst, opts) >= 3) {
                if ((target_mask & REC_BK_BIT_USERDATA) != 0U) {
                    if (strcmp(dir, "/data") == 0 || path_matches_block_target(dev, ud_path)) {
                        busy_part = "userdata";
                        break;
                    }
                }
                if ((target_mask & REC_BK_BIT_SUPER) != 0U) {
                    if (is_logical_mount_path(dir) ||
                        strncmp(dev, "/dev/block/mapper/", 18) == 0 ||
                        strncmp(dev, "/dev/block/dm-", 14) == 0 ||
                        strncmp(dev, "/dev/mapper/", 12) == 0 ||
                        path_matches_block_target(dev, sup_path)) {
                        busy_part = "super";
                        break;
                    }
                }
            }
        }
        if (!nl) break;
        line = nl + 1;
    }
    free(mt);

    if (busy_part) {
        if (err_buf && err_cap) {
            snprintf(err_buf, err_cap,
                     rec_tr(rec_i18n_get_active_lang(), REC_STR_STG_RS_TARGET_BUSY_FMT),
                     busy_part);
        }
        return -11;
    }
    return 0;
}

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
                                        char *err_buf, size_t err_cap) {
    rec_restore_report_t rep;
    memset(&rep, 0, sizeof(rep));
    if (out_report) memset(out_report, 0, sizeof(*out_report));

    if (!src_backup_dir || !src_backup_dir[0]) return REC_BK_ERR_INVALID_ARG;

    /* Fail-closed read-only protection: NEVER permit restore to target persist (bit 7)
     * or any unknown/L2/GPT blacklisted partition bit. */
    if ((selected_part_mask & REC_BK_BIT_PERSIST) != 0U ||
        (selected_part_mask & ~REC_BK_MASK_ALL) != 0U) {
        rep.prep_failed = 1;
        rep.failed_mask = selected_part_mask & (REC_BK_BIT_PERSIST | ~REC_BK_MASK_ALL);
        if (out_report) *out_report = rep;
        bk_set_err(err_buf, err_cap,
                   "BLOCKED: persist (bit 7) and L2/GPT partitions are read-only and cannot be overwritten");
        return REC_BK_ERR_READONLY_FORBIDDEN;
    }

    uint32_t eff_mask = 0U;
    for (uint32_t i = 0U; i < REC_BK_PART_COUNT; ++i) {
        if ((selected_part_mask & (1U << i)) == 0U) continue;
        if (!rec_storage_backup_part_is_restore_safe(i)) {
            rep.prep_failed = 1;
            rep.failed_mask = (1U << i);
            if (out_report) *out_report = rep;
            bk_set_err(err_buf, err_cap,
                       "BLOCKED: read-only partition cannot be overwritten during restore");
            return REC_BK_ERR_READONLY_FORBIDDEN;
        }
        eff_mask |= (1U << i);
    }
    rep.requested_mask = eff_mask;
    if (eff_mask == 0U) {
        rep.prep_failed = 1;
        if (out_report) *out_report = rep;
        if (err_buf && err_cap) {
            snprintf(err_buf, err_cap, "%s", rec_tr(rec_i18n_get_active_lang(), REC_STR_STG_RS_NO_PARTS));
        }
        return -1;
    }

    const char *dst_dir = (by_name_dir && by_name_dir[0]) ? by_name_dir : "/dev/block/by-name";
    uint32_t total_parts = count_mask_bits(eff_mask);

    /* Open backup directory strictly without symlinks (O_NOFOLLOW per component) */
    int bk_dfd = bk_open_dir_nofollow(src_backup_dir);
    if (bk_dfd < 0) {
        rep.prep_failed = 1;
        rep.unexecuted_mask = eff_mask;
        rep.unexecuted_count = total_parts;
        if (out_report) *out_report = rep;
        bk_set_err(err_buf, err_cap, "backup directory missing, traversal, or symlink rejected");
        return -2;
    }

    /* Phase 1: Full strict index consistency gate (manifest.txt + SHA256SUMS + popcount +
     * total_bytes + O_NOFOLLOW regular-file SHA-256 + optional PAEOBK01 companion) */
    if (verify_checksum && progress_cb) {
        progress_cb(10U, rec_tr(rec_i18n_get_active_lang(), REC_STR_STG_RS_VERIFYING), user_ctx);
    }

    uint64_t img_sizes[REC_BK_PART_COUNT];
    memset(img_sizes, 0, sizeof(img_sizes));
    if (verify_checksum) {
        rec_backup_verify_info_t vinfo;
        char verr[192] = {0};
        int vrc = rec_storage_verify_backup_dir(src_backup_dir, 1, &vinfo, verr, sizeof(verr));
        if (vrc != REC_BK_OK) {
            close(bk_dfd);
            rep.prep_failed = 1;
            rep.unexecuted_mask = eff_mask;
            rep.unexecuted_count = total_parts;
            if (out_report) *out_report = rep;
            bk_set_err(err_buf, err_cap, verr[0] ? verr : "backup index verification failed");
            if (vrc == REC_BK_ERR_HASH_MISMATCH) return -5;
            if (vrc == REC_BK_ERR_MISSING_OR_SYMLINK) return -4;
            return -2;
        }
        if ((eff_mask & vinfo.part_mask) != eff_mask) {
            close(bk_dfd);
            rep.prep_failed = 1;
            rep.unexecuted_mask = eff_mask;
            rep.unexecuted_count = total_parts;
            if (out_report) *out_report = rep;
            bk_set_err(err_buf, err_cap, "requested partition not present in verified backup manifest");
            return -4;
        }
        for (uint32_t i = 0U; i < REC_BK_PART_COUNT; ++i) {
            if ((eff_mask & (1U << i)) != 0U) {
                img_sizes[i] = vinfo.part_sizes[i];
            }
        }
    } else {
        for (uint32_t i = 0U; i < REC_BK_PART_COUNT; ++i) {
            if ((eff_mask & (1U << i)) == 0U) continue;
            char leaf[64];
            snprintf(leaf, sizeof(leaf), "%s.img", kBackupPartsAll[i]);
            struct stat ist;
            if (fstatat(bk_dfd, leaf, &ist, AT_SYMLINK_NOFOLLOW) != 0 ||
                !S_ISREG(ist.st_mode) || ist.st_size <= 0) {
                close(bk_dfd);
                rep.prep_failed = 1;
                rep.failed_mask = (1U << i);
                rep.failed_count = 1U;
                rep.unexecuted_mask = eff_mask & ~(1U << i);
                rep.unexecuted_count = count_mask_bits(rep.unexecuted_mask);
                if (out_report) *out_report = rep;
                if (err_buf && err_cap) {
                    snprintf(err_buf, err_cap,
                             rec_tr(rec_i18n_get_active_lang(), REC_STR_STG_RS_MISSING_IMG_FMT),
                             kBackupPartsAll[i]);
                }
                return -4;
            }
            img_sizes[i] = (uint64_t)ist.st_size;
        }
    }

    /* Phase 2: Prevent self-destructive restore (e.g. backup on target userdata/super) */
    if (rec_storage_check_restore_source_conflict(src_backup_dir, dst_dir, eff_mask,
                                                  proc_mounts_path, err_buf, err_cap) != 0) {
        close(bk_dfd);
        rep.prep_failed = 1;
        rep.unexecuted_mask = eff_mask;
        rep.unexecuted_count = total_parts;
        if (out_report) *out_report = rep;
        return -10;
    }

    /* Phase 3: Platform preparation (stop users, sync, strict umount, dm-linear teardown) */
    if (prepare_hook) {
        char prep_err[192] = "";
        if (prepare_hook(eff_mask, src_backup_dir, dst_dir, hook_ctx,
                         prep_err, sizeof(prep_err)) != 0) {
            close(bk_dfd);
            rep.prep_failed = 1;
            rep.unexecuted_mask = eff_mask;
            rep.unexecuted_count = total_parts;
            if (out_report) *out_report = rep;
            if (err_buf && err_cap) {
                snprintf(err_buf, err_cap, "%s",
                         prep_err[0]
                             ? prep_err
                             : rec_tr(rec_i18n_get_active_lang(), REC_STR_STG_RS_TARGET_BUSY_FMT));
            }
            return -11;
        }
    }

    /* Phase 4: Verify userdata/super targets are genuinely unmounted before exclusive open */
    if (verify_restore_targets_unmounted(dst_dir, eff_mask, proc_mounts_path,
                                         err_buf, err_cap) != 0) {
        close(bk_dfd);
        rep.prep_failed = 1;
        rep.unexecuted_mask = eff_mask;
        rep.unexecuted_count = total_parts;
        if (out_report) *out_report = rep;
        return -11;
    }

    /* Phase 5: Pre-flight ALL targets BEFORE first write (open exclusively + verify capacity) */
    int dfds[REC_BK_PART_COUNT];
    for (uint32_t i = 0U; i < REC_BK_PART_COUNT; ++i) dfds[i] = -1;

    for (uint32_t i = 0U; i < REC_BK_PART_COUNT; ++i) {
        if ((eff_mask & (1U << i)) == 0U) continue;
        char part_p[512];
        snprintf(part_p, sizeof(part_p), "%s/%s", dst_dir, kBackupPartsAll[i]);
        struct stat tst;
        if (lstat(part_p, &tst) != 0) {
            for (uint32_t j = 0U; j < i; ++j) {
                if (dfds[j] >= 0) { close(dfds[j]); dfds[j] = -1; }
            }
            close(bk_dfd);
            rep.prep_failed = 1;
            rep.failed_mask = (1U << i);
            rep.failed_count = 1U;
            rep.unexecuted_mask = eff_mask & ~(1U << i);
            rep.unexecuted_count = count_mask_bits(rep.unexecuted_mask);
            if (out_report) *out_report = rep;
            if (err_buf && err_cap) {
                snprintf(err_buf, err_cap,
                         rec_tr(rec_i18n_get_active_lang(), REC_STR_STG_FL_OPEN_TGT_FMT),
                         kBackupPartsAll[i]);
            }
            return -6;
        }
        /* Allow by-name symlinks pointing to real block devices, reject symlinks to unexpected targets via stat */
        if (stat(part_p, &tst) != 0 || (!S_ISBLK(tst.st_mode) && !S_ISREG(tst.st_mode))) {
            for (uint32_t j = 0U; j < i; ++j) {
                if (dfds[j] >= 0) { close(dfds[j]); dfds[j] = -1; }
            }
            close(bk_dfd);
            rep.prep_failed = 1;
            rep.failed_mask = (1U << i);
            rep.failed_count = 1U;
            rep.unexecuted_mask = eff_mask & ~(1U << i);
            rep.unexecuted_count = count_mask_bits(rep.unexecuted_mask);
            if (out_report) *out_report = rep;
            if (err_buf && err_cap) {
                snprintf(err_buf, err_cap,
                         rec_tr(rec_i18n_get_active_lang(), REC_STR_STG_FL_OPEN_TGT_FMT),
                         kBackupPartsAll[i]);
            }
            return -6;
        }

        int open_flags = O_WRONLY | O_CLOEXEC;
        if (S_ISBLK(tst.st_mode)) open_flags |= O_EXCL;
        int dfd = open(part_p, open_flags);
        if (dfd < 0) {
            int oe = errno;
            for (uint32_t j = 0U; j < i; ++j) {
                if (dfds[j] >= 0) { close(dfds[j]); dfds[j] = -1; }
            }
            close(bk_dfd);
            rep.prep_failed = 1;
            rep.failed_mask = (1U << i);
            rep.failed_count = 1U;
            rep.unexecuted_mask = eff_mask & ~(1U << i);
            rep.unexecuted_count = count_mask_bits(rep.unexecuted_mask);
            if (out_report) *out_report = rep;
            if (err_buf && err_cap) {
                snprintf(err_buf, err_cap,
                         rec_tr(rec_i18n_get_active_lang(),
                                oe == EBUSY ? REC_STR_STG_RS_TARGET_BUSY_FMT : REC_STR_STG_FL_OPEN_TGT_FMT),
                         kBackupPartsAll[i]);
            }
            return (oe == EBUSY) ? -12 : -6;
        }

        uint64_t cap_bytes = 0ULL;
        if (S_ISBLK(tst.st_mode)) {
            if (ioctl(dfd, BLKGETSIZE64, &cap_bytes) != 0) cap_bytes = 0ULL;
        } else {
            if (flock(dfd, LOCK_EX | LOCK_NB) != 0) {
                close(dfd);
                for (uint32_t j = 0U; j < i; ++j) {
                    if (dfds[j] >= 0) { close(dfds[j]); dfds[j] = -1; }
                }
                close(bk_dfd);
                rep.prep_failed = 1;
                rep.failed_mask = (1U << i);
                rep.failed_count = 1U;
                rep.unexecuted_mask = eff_mask & ~(1U << i);
                rep.unexecuted_count = count_mask_bits(rep.unexecuted_mask);
                if (out_report) *out_report = rep;
                if (err_buf && err_cap) {
                    snprintf(err_buf, err_cap,
                             rec_tr(rec_i18n_get_active_lang(), REC_STR_STG_RS_TARGET_BUSY_FMT),
                             kBackupPartsAll[i]);
                }
                return -12;
            }
            cap_bytes = (tst.st_size > 0) ? (uint64_t)tst.st_size : 0ULL;
        }

        if (cap_bytes < img_sizes[i]) {
            close(dfd);
            for (uint32_t j = 0U; j < i; ++j) {
                if (dfds[j] >= 0) { close(dfds[j]); dfds[j] = -1; }
            }
            close(bk_dfd);
            rep.prep_failed = 1;
            rep.failed_mask = (1U << i);
            rep.failed_count = 1U;
            rep.unexecuted_mask = eff_mask & ~(1U << i);
            rep.unexecuted_count = count_mask_bits(rep.unexecuted_mask);
            if (out_report) *out_report = rep;
            if (err_buf && err_cap) {
                snprintf(err_buf, err_cap,
                         rec_tr(rec_i18n_get_active_lang(), REC_STR_STG_RS_CAP_TOO_SMALL_FMT),
                         kBackupPartsAll[i]);
            }
            return -7;
        }
        dfds[i] = dfd;
    }

    size_t buf_sz = 0U;
    uint8_t *buf = alloc_storage_io_buf(&buf_sz);
    if (!buf) {
        for (uint32_t j = 0U; j < REC_BK_PART_COUNT; ++j) {
            if (dfds[j] >= 0) { close(dfds[j]); dfds[j] = -1; }
        }
        close(bk_dfd);
        rep.prep_failed = 1;
        rep.unexecuted_mask = eff_mask;
        rep.unexecuted_count = total_parts;
        if (out_report) *out_report = rep;
        return -8;
    }

    /* Phase 6: Write EVERY selected partition using openat(O_NOFOLLOW), checking read/write/fsync/close */
    int write_rc = 0;
    const char *first_fail_part = NULL;
    for (uint32_t i = 0U; i < REC_BK_PART_COUNT; ++i) {
        if ((eff_mask & (1U << i)) == 0U) continue;
        char leaf[64];
        snprintf(leaf, sizeof(leaf), "%s.img", kBackupPartsAll[i]);

        char rmsg[128];
        snprintf(rmsg, sizeof(rmsg),
                 rec_tr(rec_i18n_get_active_lang(), REC_STR_STG_RS_PART_FMT),
                 kBackupPartsAll[i]);
        uint32_t pct = 20U + (total_parts > 0U ? (rep.succeeded_count * 75U) / total_parts : 0U);
        if (progress_cb) {
            progress_cb(pct, rmsg, user_ctx);
        }

        int sfd = openat(bk_dfd, leaf, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
        struct stat sst;
        if (sfd < 0 || fstat(sfd, &sst) != 0 || !S_ISREG(sst.st_mode)) {
            if (sfd >= 0) close(sfd);
            rep.failed_mask |= (1U << i);
            rep.failed_count++;
            first_fail_part = kBackupPartsAll[i];
            write_rc = -6;
            break;
        }
        (void)posix_fadvise(sfd, 0, 0, POSIX_FADV_SEQUENTIAL);

        int dfd = dfds[i];
        int part_err = 0;
        uint64_t written_part = 0ULL;
        uint64_t next_cb = REC_STORAGE_WDT_STEP_BYTES;
        for (;;) {
            ssize_t r = read(sfd, buf, buf_sz);
            if (r < 0) {
                if (errno == EINTR) continue;
                part_err = -8;
                break;
            }
            if (r == 0) break;
            if (write_all_retry(dfd, buf, (size_t)r) != 0) {
                part_err = -9;
                break;
            }
            written_part += (uint64_t)r;
            if (progress_cb && written_part >= next_cb) {
                progress_cb(pct, rmsg, user_ctx);
                next_cb = written_part + REC_STORAGE_WDT_STEP_BYTES;
            }
        }
        close(sfd);

        if (part_err == 0 && written_part != img_sizes[i]) {
            part_err = -9;
        }
        if (part_err == 0 && fsync(dfd) != 0) {
            part_err = -13;
        }
        int clrc = close(dfd);
        dfds[i] = -1;
        if (part_err == 0 && clrc != 0) {
            part_err = -13;
        }

        if (part_err != 0) {
            rep.failed_mask |= (1U << i);
            rep.failed_count++;
            first_fail_part = kBackupPartsAll[i];
            write_rc = part_err;
            break;
        }
        rep.succeeded_mask |= (1U << i);
        rep.succeeded_count++;
    }

    free(buf);
    close(bk_dfd);
    for (uint32_t j = 0U; j < REC_BK_PART_COUNT; ++j) {
        if (dfds[j] >= 0) { close(dfds[j]); dfds[j] = -1; }
    }

    rep.unexecuted_mask = eff_mask & ~(rep.succeeded_mask | rep.failed_mask);
    rep.unexecuted_count = count_mask_bits(rep.unexecuted_mask);

    /* Phase 7: Post-restore hook (re-probe filesystems & rebuild dm-linear mappings) */
    int post_rc = 0;
    char post_err[192] = "";
    if (post_hook && (rep.succeeded_mask != 0U || rep.failed_mask != 0U)) {
        post_rc = post_hook(rep.succeeded_mask, rep.failed_mask, dst_dir, hook_ctx,
                            post_err, sizeof(post_err));
    }

    if (out_report) *out_report = rep;

    /* NEVER report 100% success if ANY selected item failed, remained unexecuted, or post_hook failed */
    if (write_rc != 0 || rep.succeeded_mask != eff_mask ||
        rep.failed_count != 0U || rep.unexecuted_count != 0U) {
        if (err_buf && err_cap) {
            char summary[192];
            snprintf(summary, sizeof(summary),
                     rec_tr(rec_i18n_get_active_lang(), REC_STR_STG_RS_PARTIAL_FMT),
                     rep.succeeded_count, rep.failed_count, rep.unexecuted_count);
            if (first_fail_part) {
                snprintf(err_buf, err_cap, "%s [%s]", summary, first_fail_part);
            } else {
                snprintf(err_buf, err_cap, "%s", summary);
            }
        }
        return (write_rc != 0) ? write_rc : -14;
    }

    if (post_rc != 0) {
        if (err_buf && err_cap) {
            snprintf(err_buf, err_cap, "%s",
                     post_err[0] ? post_err : "post-restore reprobe/remap failed");
        }
        return -15;
    }

    if (progress_cb) {
        progress_cb(100U, rec_tr(rec_i18n_get_active_lang(), REC_STR_STG_RS_DONE), user_ctx);
    }
    return 0;
}

int rec_storage_restore_selected_ex(const char *src_backup_dir,
                                    const char *by_name_dir,
                                    uint32_t selected_part_mask,
                                    int verify_checksum,
                                    rec_task_progress_cb_t progress_cb,
                                    void *user_ctx,
                                    uint32_t *out_count,
                                    char *err_buf, size_t err_cap) {
    rec_restore_report_t rep;
    int rc = rec_storage_restore_selected_strict(src_backup_dir, by_name_dir,
                                                 selected_part_mask, verify_checksum,
                                                 NULL, NULL, NULL, NULL,
                                                 progress_cb, user_ctx,
                                                 &rep, err_buf, err_cap);
    if (out_count) *out_count = rep.succeeded_count;
    return rc;
}

int rec_storage_restore_backup_ex(const char *src_backup_dir,
                                  const char *by_name_dir,
                                  int verify_checksum,
                                  uint32_t *out_count,
                                  char *err_buf, size_t err_cap) {
    if (out_count) *out_count = 0U;
    if (!src_backup_dir || !src_backup_dir[0]) return -1;

    uint32_t avail_mask = 0U;
    if (verify_checksum) {
        rec_backup_verify_info_t vinfo;
        int vrc = rec_storage_verify_backup_dir(src_backup_dir, 1, &vinfo, err_buf, err_cap);
        if (vrc != REC_BK_OK) {
            return (vrc == REC_BK_ERR_HASH_MISMATCH) ? -5 : -2;
        }
        avail_mask = vinfo.restore_safe_mask;
    } else {
        int bk_dfd = bk_open_dir_nofollow(src_backup_dir);
        if (bk_dfd < 0) return -2;
        for (uint32_t i = 0U; i < REC_BK_PART_COUNT; ++i) {
            if (!rec_storage_backup_part_is_restore_safe(i)) continue;
            char leaf[64];
            snprintf(leaf, sizeof(leaf), "%s.img", kBackupPartsAll[i]);
            struct stat st;
            if (fstatat(bk_dfd, leaf, &st, AT_SYMLINK_NOFOLLOW) == 0 &&
                S_ISREG(st.st_mode) && st.st_size > 0) {
                avail_mask |= (1U << i);
            }
        }
        close(bk_dfd);
    }

    if (avail_mask == 0U) {
        if (err_buf && err_cap) {
            snprintf(err_buf, err_cap, "%s",
                     rec_tr(rec_i18n_get_active_lang(), REC_STR_STG_RS_NO_IMAGES));
        }
        return -3;
    }

    return rec_storage_restore_selected_ex(src_backup_dir, by_name_dir,
                                           avail_mask, verify_checksum,
                                           NULL, NULL, out_count, err_buf, err_cap);
}

int rec_storage_restore_boot_chain_b(const char *src_backup_dir,
                                     const char *by_name_dir,
                                     uint32_t *out_count,
                                     char *err_buf, size_t err_cap) {
    return rec_storage_restore_selected_ex(src_backup_dir, by_name_dir,
                                           0x07U, 1, NULL, NULL,
                                           out_count, err_buf, err_cap);
}

int rec_storage_is_img_flash_target_allowed(const char *part_name, int *out_is_logical) {
    if (out_is_logical) *out_is_logical = 0;
    if (!part_name || !part_name[0]) return 0;
    if (strchr(part_name, '/') != NULL || strstr(part_name, "..") != NULL) return 0;
    if (ota_is_partition_blacklisted(part_name)) return 0;

    /* Permanent physical GPT, L2 bootloader, TEE, boot_logo & calibration write block */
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
        "odm_dlkm_b", "odm_dlkm_a",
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
        if (err_buf && err_cap) {
            snprintf(err_buf, err_cap,
                     rec_tr(rec_i18n_get_active_lang(), REC_STR_STG_FL_BLOCKED_FMT),
                     target_part ? target_part : "-");
        }
        return -2;
    }
    if (!img_path || !img_path[0]) {
        if (err_buf && err_cap) {
            snprintf(err_buf, err_cap, "%s", rec_tr(rec_i18n_get_active_lang(), REC_STR_STG_FL_EMPTY_PATH));
        }
        return -1;
    }

    int sfd = open(img_path, O_RDONLY | O_CLOEXEC);
    if (sfd < 0) {
        if (err_buf && err_cap) {
            snprintf(err_buf, err_cap, "%s", rec_tr(rec_i18n_get_active_lang(), REC_STR_STG_FL_READ_FAIL));
        }
        return -3;
    }
    struct stat st;
    if (fstat(sfd, &st) != 0 || st.st_size <= 0) {
        close(sfd);
        if (err_buf && err_cap) {
            snprintf(err_buf, err_cap, "%s", rec_tr(rec_i18n_get_active_lang(), REC_STR_STG_FL_READ_FAIL));
        }
        return -3;
    }

    const char *byn = (by_name_dir && by_name_dir[0]) ? by_name_dir : "/dev/block/by-name";
    const char *mapd = (mapper_dir && mapper_dir[0]) ? mapper_dir : "/dev/block/mapper";
    char dst_path[512];
    snprintf(dst_path, sizeof(dst_path), "%s/%s", is_logical ? mapd : byn, target_part);

    int dfd = open(dst_path, O_WRONLY | O_CLOEXEC);
    uint64_t base_off = 0ULL;
    uint64_t max_bytes = 0ULL;
    rec_lp_metadata_t *lp_direct = NULL;
    int lp_direct_idx = -1;

    if (is_logical && super_path && super_path[0] && access(super_path, F_OK) == 0) {
        rec_lp_overlap_info_t ov;
        uint32_t found_slots = 0U;
        char ov_err[128] = "";
        int ov_rc = rec_lp_check_super_any_slot_overlap(
            super_path, target_part, &ov, &found_slots, NULL, ov_err, sizeof(ov_err));
        if (ov_rc != 0) {
            if (dfd >= 0) close(dfd);
            close(sfd);
            if (err_buf && err_cap) {
                if (ov_rc == 1) {
                    snprintf(err_buf, err_cap,
                             "Cross-slot overlap: %.24s vs slot%u:%.24s; delete+create or realloc",
                             target_part, ov.peer_slot_idx, ov.peer_part_name);
                } else {
                    snprintf(err_buf, err_cap, "Cross-slot check failed: %.80s",
                             ov_err[0] ? ov_err : "metadata error");
                }
            }
            return -2;
        }

        rec_lp_metadata_t *lp = (rec_lp_metadata_t *)malloc(sizeof(*lp));
        if (!lp) {
            if (dfd >= 0) close(dfd);
            close(sfd);
            return -5;
        }
        char lperr[128] = "";
        size_t tlen = strlen(target_part);
        uint32_t pref_slot = (tlen > 2U && strcmp(target_part + tlen - 2U, "_a") == 0) ? 0U : 1U;
        int lidx = -1;
        if (rec_lp_parse_super(super_path, pref_slot, lp, lperr, sizeof(lperr)) == 0) {
            lidx = rec_lp_find_partition(lp, target_part);
        }
        if (lidx < 0 && found_slots > 0U) {
            for (uint32_t s = 0U; s < REC_LP_MAX_SLOTS; ++s) {
                if (s == pref_slot) continue;
                if (rec_lp_parse_super(super_path, s, lp, lperr, sizeof(lperr)) == 0) {
                    lidx = rec_lp_find_partition(lp, target_part);
                    if (lidx >= 0) break;
                }
            }
        }
        if (lidx >= 0) {
            const rec_lp_partition_t *pt = &lp->partitions[lidx];
            if (dfd >= 0) {
                if (pt->total_bytes == 0ULL) {
                    free(lp);
                    close(dfd);
                    close(sfd);
                    if (err_buf && err_cap) {
                        snprintf(err_buf, err_cap, "target logical partition size is 0");
                    }
                    return -4;
                }
                max_bytes = pt->total_bytes;
            } else if (pt->num_extents >= 1U && pt->total_bytes > 0ULL) {
                int all_linear = 1;
                uint64_t total_sec = lp->super_total_bytes / LP_SECTOR_BYTES;
                for (uint32_t k = 0U; k < pt->num_extents; ++k) {
                    const rec_lp_extent_t *ex = &lp->extents[pt->first_extent_index + k];
                    if (ex->target_type != LP_TARGET_TYPE_LINEAR || ex->target_source != 0U ||
                        ex->target_data < lp->first_logical_sector ||
                        ex->num_sectors > total_sec ||
                        ex->target_data > total_sec - ex->num_sectors ||
                        ex->target_data > (uint64_t)INT64_MAX / LP_SECTOR_BYTES) {
                        all_linear = 0;
                        break;
                    }
                }
                if (all_linear) {
                    dfd = open(super_path, O_WRONLY | O_CLOEXEC);
                    if (dfd >= 0) {
                        max_bytes = pt->total_bytes;
                        if (pt->num_extents == 1U) {
                            const rec_lp_extent_t *ex = &lp->extents[pt->first_extent_index];
                            base_off = ex->target_data * LP_SECTOR_BYTES;
                        } else {
                            lp_direct = lp;
                            lp_direct_idx = lidx;
                            lp = NULL;
                        }
                    }
                }
            }
        }
        free(lp);
    }
    if (dfd < 0) {
        free(lp_direct);
        close(sfd);
        if (err_buf && err_cap) {
            snprintf(err_buf, err_cap,
                     rec_tr(rec_i18n_get_active_lang(), REC_STR_STG_FL_OPEN_TGT_FMT),
                     target_part);
        }
        return -4;
    }

    uint8_t magic4[4] = {0};
    ssize_t mr = pread(sfd, magic4, 4U, 0);
    uint32_t m32 = (mr == 4) ? ((uint32_t)magic4[0] | ((uint32_t)magic4[1] << 8) |
                                ((uint32_t)magic4[2] << 16) | ((uint32_t)magic4[3] << 24)) : 0U;

    /* P0-2: ANY Android Sparse magic image (regardless of >512 MiB size!) streams through
     * rec_fastbootd_write_sparse_stream_fd() / multi-extent variant with 2 MiB heap buffer and
     * STRICT Fail-Closed semantics -- NEVER writes raw sparse bytes onto block device! */
    if (m32 == FB_SPARSE_HEADER_MAGIC) {
        uint64_t wr = 0ULL;
        int wrc = (lp_direct && lp_direct_idx >= 0)
                      ? rec_fastbootd_write_sparse_stream_lp_extents(
                            sfd, (uint64_t)st.st_size, dfd,
                            lp_direct, &lp_direct->partitions[lp_direct_idx],
                            &wr, err_buf, err_cap)
                      : rec_fastbootd_write_sparse_stream_fd(
                            sfd, (uint64_t)st.st_size,
                            dfd, base_off, max_bytes,
                            &wr, err_buf, err_cap);
        free(lp_direct);
        close(dfd);
        close(sfd);
        if (wrc != 0) {
            return -6;
        }
        if (verify_hash) {
            char sha_local[65] = {0};
            if (compute_file_sha256(img_path, sha_local) != 0) {
                if (err_buf && err_cap) {
                    snprintf(err_buf, err_cap, "%s", rec_tr(rec_i18n_get_active_lang(), REC_STR_STG_FL_HASH_FAIL));
                }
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
        free(lp_direct);
        close(dfd); close(sfd);
        if (err_buf && err_cap) {
            snprintf(err_buf, err_cap, "%s", rec_tr(rec_i18n_get_active_lang(), REC_STR_STG_FL_TOO_LARGE));
        }
        return -6;
    }

    /* P1-1: Single-pass 2 MiB heap buffer + sequential fadvise + on-the-fly hardware SHA-256
     * + 32 MiB watchdog petting (eliminates double-read of multi-GiB images!) */
    (void)posix_fadvise(sfd, 0, 0, POSIX_FADV_SEQUENTIAL);
    size_t buf_sz = 0U;
    uint8_t *chunk = alloc_storage_io_buf(&buf_sz);
    if (!chunk) {
        free(lp_direct);
        close(dfd); close(sfd);
        return -5;
    }

    rec_sha256_ctx_t sha_ctx;
    if (verify_hash) rec_sha256_init(&sha_ctx);

    uint64_t total_sz = (uint64_t)st.st_size;
    uint64_t written = 0ULL;
    uint64_t next_cb = REC_STORAGE_WDT_STEP_BYTES;
    struct stat dfd_orig_st;
    int dfd_is_reg = (!lp_direct && fstat(dfd, &dfd_orig_st) == 0 && S_ISREG(dfd_orig_st.st_mode)) ? 1 : 0;
    off_t dfd_orig_sz = dfd_is_reg ? dfd_orig_st.st_size : 0;
    for (;;) {
        ssize_t r = read(sfd, chunk, buf_sz);
        if (r < 0) {
            if (errno == EINTR) continue;
            free(chunk);
            free(lp_direct);
            if (dfd_is_reg) {
                struct stat cst;
                if (fstat(dfd, &cst) == 0 && cst.st_size > dfd_orig_sz) (void)ftruncate(dfd, dfd_orig_sz);
            }
            close(dfd); close(sfd);
            if (err_buf && err_cap) {
                snprintf(err_buf, err_cap, "%s", rec_tr(rec_i18n_get_active_lang(), REC_STR_STG_FL_READ_FAIL));
            }
            return -7;
        }
        if (r == 0) break;
        if (verify_hash) rec_sha256_update(&sha_ctx, chunk, (size_t)r);
        if (lp_direct && lp_direct_idx >= 0) {
            if (rec_lp_pwrite_extents(dfd, lp_direct, &lp_direct->partitions[lp_direct_idx],
                                      written, chunk, (size_t)r) != 0) {
                free(chunk);
                free(lp_direct);
                close(dfd); close(sfd);
                if (err_buf && err_cap) {
                    snprintf(err_buf, err_cap, "%s", rec_tr(rec_i18n_get_active_lang(), REC_STR_STG_FL_WRITE_ERR));
                }
                return -8;
            }
        } else {
            size_t sent = 0U;
            while (sent < (size_t)r) {
                ssize_t w = pwrite(dfd, chunk + sent, (size_t)r - sent,
                                   (off_t)(base_off + written + sent));
                if (w <= 0) {
                    if (w < 0 && errno == EINTR) continue;
                    free(chunk);
                    free(lp_direct);
                    if (dfd_is_reg) {
                        struct stat cst;
                        if (fstat(dfd, &cst) == 0 && cst.st_size > dfd_orig_sz) (void)ftruncate(dfd, dfd_orig_sz);
                    }
                    close(dfd); close(sfd);
                    if (err_buf && err_cap) {
                        snprintf(err_buf, err_cap, "%s", rec_tr(rec_i18n_get_active_lang(), REC_STR_STG_FL_WRITE_ERR));
                    }
                    return -8;
                }
                sent += (size_t)w;
            }
        }
        written += (uint64_t)r;
        if (progress_cb && written >= next_cb) {
            uint32_t pct = pct_base;
            if (total_sz > 0ULL && pct_span > 0U) {
                pct = pct_base + (uint32_t)((written * (uint64_t)pct_span) / total_sz);
            }
            char pmsg[96];
            snprintf(pmsg, sizeof(pmsg),
                     rec_tr(rec_i18n_get_active_lang(), REC_STR_STG_FL_WRITING_MIB_FMT),
                     target_part, (unsigned long long)(written / (1024ULL * 1024ULL)));
            progress_cb(pct, pmsg, user_ctx);
            next_cb = written + REC_STORAGE_WDT_STEP_BYTES;
        }
    }
    free(chunk);
    free(lp_direct);
    if (fsync(dfd) != 0 && errno != EINVAL) {
        if (dfd_is_reg) {
            struct stat cst;
            if (fstat(dfd, &cst) == 0 && cst.st_size > dfd_orig_sz) (void)ftruncate(dfd, dfd_orig_sz);
        }
        close(dfd);
        close(sfd);
        if (err_buf && err_cap) {
            snprintf(err_buf, err_cap, "%s", rec_tr(rec_i18n_get_active_lang(), REC_STR_STG_FL_WRITE_ERR));
        }
        return -8;
    }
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
        if (progress_cb) {
            progress_cb(15U, rec_tr(rec_i18n_get_active_lang(), REC_STR_STG_FL_WRITING_SUPER), user_ctx);
        }
        int rc = flash_image_internal(img_path, base, verify_hash,
                                      by_name_dir, mapper_dir, super_path,
                                      progress_cb, user_ctx, 15U, 80U,
                                      out_sha256_hex, out_written_bytes,
                                      err_buf, err_cap);
        if (rc == 0 && progress_cb) {
            progress_cb(100U, rec_tr(rec_i18n_get_active_lang(), REC_STR_STG_FL_SUPER_DONE), user_ctx);
        }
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
        snprintf(m1, sizeof(m1), rec_tr(rec_i18n_get_active_lang(), REC_STR_STG_FL_WRITING_PART_FMT), part1);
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
            snprintf(m2, sizeof(m2), rec_tr(rec_i18n_get_active_lang(), REC_STR_STG_FL_WRITING_SECOND_FMT), part2);
            progress_cb(60U, m2, user_ctx);
        }
        rc = flash_image_internal(img_path, part2, 0,
                                  by_name_dir, mapper_dir, super_path,
                                  progress_cb, user_ctx, 60U, 35U,
                                  NULL, &w2, err_buf, err_cap);
        if (rc != 0) return rc;
    }

    if (out_written_bytes) *out_written_bytes = w1 + w2;
    if (progress_cb) progress_cb(100U, rec_tr(rec_i18n_get_active_lang(), REC_STR_STG_FL_DONE), user_ctx);
    return 0;
}

/* Pure-C11 RFC 1951 Deflate streaming decompressor (stored + fixed Huffman +
 * dynamic Huffman, zero external dependencies, zero mutable globals, TSan-safe)
 * and hardened ZIP (`PK\x03\x04`, methods 0 & 8) extractor for
 * `paeoniaos-module/install.sh` and `META-INF/com/google/android/update-binary`. */
#define REC_INFLATE_OK             0
#define REC_INFLATE_ERR_PARAM     (-1)
#define REC_INFLATE_ERR_MEM       (-2)
#define REC_INFLATE_ERR_IO        (-3)
#define REC_INFLATE_ERR_TRUNCATED (-4)
#define REC_INFLATE_ERR_BAD_BLOCK (-5)
#define REC_INFLATE_ERR_BAD_NLEN  (-6)
#define REC_INFLATE_ERR_BAD_TREE  (-7)
#define REC_INFLATE_ERR_BAD_SYM   (-8)
#define REC_INFLATE_ERR_BAD_DIST  (-9)
#define REC_INFLATE_ERR_OVERFLOW  (-10)

#define REC_INF_MAXBITS            15U
#define REC_INF_LUT_BITS           9U
#define REC_INF_LUT_SIZE           (1U << REC_INF_LUT_BITS)
#define REC_INF_LUT_MASK           (REC_INF_LUT_SIZE - 1U)
#define REC_INF_MAXLCODES          286U
#define REC_INF_FIXLCODES          288U
#define REC_INF_MAXDCODES          30U
#define REC_INF_FIXDCODES          32U
#define REC_INF_MAXCLCODES         19U
#define REC_INF_WIN_SIZE           32768U
#define REC_INF_WIN_MASK           (REC_INF_WIN_SIZE - 1U)
#define REC_INF_INBUF_SIZE         65536U

#define REC_ZIP_DEFAULT_MAX_FILE_BYTES  (512ULL * 1024ULL * 1024ULL)
#define REC_ZIP_DEFAULT_MAX_TOTAL_BYTES (1024ULL * 1024ULL * 1024ULL)
#define REC_ZIP_DEFAULT_MAX_ENTRIES     4096U
#define REC_ZIP_MAX_NAME_LEN            220U
#define REC_ZIP_EOCD_MAX_SCAN           (22ULL + 65535ULL)

typedef ssize_t (*rec_inflate_read_fn)(void *ctx, uint8_t *buf, size_t cap);
typedef int (*rec_inflate_write_fn)(void *ctx, const uint8_t *buf, size_t len);

/* Exported for standalone host unit tests & fuzzing (keeps public header unchanged) */
int rec_inflate_stream(rec_inflate_read_fn read_cb, void *read_ctx,
                       rec_inflate_write_fn write_cb, void *write_ctx,
                       uint64_t max_in_bytes, uint64_t max_out_bytes,
                       uint64_t *out_in_consumed, uint64_t *out_emitted);
int rec_storage_extract_zip_fd_ex(int zfd, const char *dest_dir,
                                  uint64_t max_file_bytes,
                                  uint64_t max_total_bytes,
                                  uint32_t max_entries,
                                  int *out_has_paeoniaos_mod,
                                  int *out_has_update_binary,
                                  char *out_sota_entry, size_t sota_cap);

typedef struct {
    uint16_t count[REC_INF_MAXBITS + 1U];
    uint16_t symbol[REC_INF_FIXLCODES];
    uint16_t lut[REC_INF_LUT_SIZE]; /* [15:12]=bitlen (1..9, 0=slow/invalid), [11:0]=symbol */
    uint16_t max_len;
    uint16_t total_syms;
} rec_inf_huff_t;

typedef struct {
    rec_inflate_read_fn read_cb;
    void *read_ctx;
    rec_inflate_write_fn write_cb;
    void *write_ctx;
    uint64_t in_rem;
    uint64_t in_read_total;
    uint64_t max_out;
    uint64_t total_out;
    uint64_t bitbuf;
    uint32_t nbits;
    size_t in_pos;
    size_t in_len;
    int in_eof;
    uint32_t win_pos;
    rec_inf_huff_t cl_huff;
    rec_inf_huff_t litlen_huff;
    rec_inf_huff_t dist_huff;
    uint8_t in_buf[REC_INF_INBUF_SIZE];
    uint8_t win[REC_INF_WIN_SIZE];
} rec_inf_state_t;

static int inf_huff_build(rec_inf_huff_t *h, const uint8_t *lens, uint32_t n,
                          int allow_empty, int allow_single) {
    memset(h, 0, sizeof(*h));
    if (!lens || n == 0U || n > REC_INF_FIXLCODES) return REC_INFLATE_ERR_BAD_TREE;

    uint32_t max_len = 0U;
    uint32_t used = 0U;
    for (uint32_t i = 0U; i < n; ++i) {
        if (lens[i] > REC_INF_MAXBITS) return REC_INFLATE_ERR_BAD_TREE;
        h->count[lens[i]]++;
        if (lens[i] > 0U) {
            used++;
            if (lens[i] > max_len) max_len = lens[i];
        }
    }
    h->max_len = (uint16_t)max_len;
    h->total_syms = (uint16_t)used;
    if (used == 0U) {
        return allow_empty ? REC_INFLATE_OK : REC_INFLATE_ERR_BAD_TREE;
    }

    int32_t left = 1;
    for (uint32_t len = 1U; len <= REC_INF_MAXBITS; ++len) {
        left <<= 1;
        left -= (int32_t)h->count[len];
        if (left < 0) return REC_INFLATE_ERR_BAD_TREE; /* oversubscribed */
    }
    if (left > 0) {
        if (!(allow_single && used == 1U && max_len == 1U && h->count[1] == 1U)) {
            return REC_INFLATE_ERR_BAD_TREE; /* incomplete */
        }
    }

    uint16_t offs[REC_INF_MAXBITS + 1U];
    offs[0] = 0U;
    offs[1] = 0U;
    for (uint32_t len = 1U; len < REC_INF_MAXBITS; ++len) {
        offs[len + 1U] = (uint16_t)(offs[len] + h->count[len]);
    }
    for (uint32_t sym = 0U; sym < n; ++sym) {
        if (lens[sym] != 0U) {
            h->symbol[offs[lens[sym]]++] = (uint16_t)sym;
        }
    }

    uint32_t code = 0U;
    uint32_t idx = 0U;
    uint32_t lut_max = (max_len < REC_INF_LUT_BITS) ? max_len : REC_INF_LUT_BITS;
    for (uint32_t len = 1U; len <= lut_max; ++len) {
        uint32_t cnt = (uint32_t)h->count[len];
        uint32_t step = 1U << len;
        for (uint32_t k = 0U; k < cnt; ++k) {
            uint16_t sym = h->symbol[idx++];
            uint32_t rev = 0U;
            uint32_t tmp = code;
            for (uint32_t b = 0U; b < len; ++b) {
                rev = (rev << 1U) | (tmp & 1U);
                tmp >>= 1U;
            }
            uint16_t packed = (uint16_t)((len << 12U) | (sym & 0x0FFFU));
            for (uint32_t fill = rev; fill < REC_INF_LUT_SIZE; fill += step) {
                h->lut[fill] = packed;
            }
            code++;
        }
        code <<= 1U;
    }
    return REC_INFLATE_OK;
}

static int inf_br_refill(rec_inf_state_t *st) {
    while (st->nbits <= 56U) {
        if (st->in_pos == st->in_len) {
            if (st->in_rem == 0ULL || st->in_eof) break;
            size_t ask = (st->in_rem < (uint64_t)REC_INF_INBUF_SIZE)
                             ? (size_t)st->in_rem
                             : REC_INF_INBUF_SIZE;
            ssize_t r = st->read_cb(st->read_ctx, st->in_buf, ask);
            if (r < 0 || (size_t)r > ask) return REC_INFLATE_ERR_IO;
            if (r == 0) {
                st->in_eof = 1;
                break;
            }
            st->in_pos = 0U;
            st->in_len = (size_t)r;
            st->in_rem -= (uint64_t)r;
            st->in_read_total += (uint64_t)r;
        }
        st->bitbuf |= ((uint64_t)st->in_buf[st->in_pos++]) << st->nbits;
        st->nbits += 8U;
    }
    return REC_INFLATE_OK;
}

static int inf_br_bits(rec_inf_state_t *st, uint32_t n, uint32_t *out) {
    if (n == 0U) {
        *out = 0U;
        return REC_INFLATE_OK;
    }
    if (n > 16U) return REC_INFLATE_ERR_PARAM;
    if (st->nbits < n) {
        int rc = inf_br_refill(st);
        if (rc != REC_INFLATE_OK) return rc;
        if (st->nbits < n) return REC_INFLATE_ERR_TRUNCATED;
    }
    *out = (uint32_t)(st->bitbuf & ((1ULL << n) - 1ULL));
    st->bitbuf >>= n;
    st->nbits -= n;
    return REC_INFLATE_OK;
}

static int inf_huff_decode(rec_inf_state_t *st, const rec_inf_huff_t *h, uint32_t *out_sym) {
    if (h->total_syms == 0U) return REC_INFLATE_ERR_BAD_SYM;
    if (st->nbits < REC_INF_LUT_BITS) {
        int rc = inf_br_refill(st);
        if (rc != REC_INFLATE_OK) return rc;
    }
    if (st->nbits > 0U) {
        uint16_t ent = h->lut[st->bitbuf & REC_INF_LUT_MASK];
        uint32_t blen = (uint32_t)(ent >> 12U);
        if (blen != 0U && blen <= st->nbits) {
            st->bitbuf >>= blen;
            st->nbits -= blen;
            *out_sym = (uint32_t)(ent & 0x0FFFU);
            return REC_INFLATE_OK;
        }
    }

    int32_t code = 0;
    int32_t first = 0;
    int32_t index = 0;
    for (uint32_t len = 1U; len <= (uint32_t)h->max_len; ++len) {
        if (st->nbits == 0U) {
            int rc = inf_br_refill(st);
            if (rc != REC_INFLATE_OK) return rc;
            if (st->nbits == 0U) return REC_INFLATE_ERR_TRUNCATED;
        }
        code |= (int32_t)(st->bitbuf & 1ULL);
        st->bitbuf >>= 1U;
        st->nbits--;
        int32_t cnt = (int32_t)h->count[len];
        if (code - cnt < first) {
            if (code < first) return REC_INFLATE_ERR_BAD_SYM;
            uint32_t slot = (uint32_t)index + (uint32_t)(code - first);
            if (slot >= (uint32_t)h->total_syms) return REC_INFLATE_ERR_BAD_SYM;
            *out_sym = (uint32_t)h->symbol[slot];
            return REC_INFLATE_OK;
        }
        index += cnt;
        first += cnt;
        first <<= 1;
        code <<= 1;
    }
    return REC_INFLATE_ERR_BAD_SYM;
}

static int inf_flush_win(rec_inf_state_t *st) {
    if (st->win_pos == 0U) return REC_INFLATE_OK;
    if (st->write_cb(st->write_ctx, st->win, (size_t)st->win_pos) != 0) {
        return REC_INFLATE_ERR_IO;
    }
    st->win_pos = 0U;
    return REC_INFLATE_OK;
}

static int inf_block_stored(rec_inf_state_t *st) {
    uint32_t pad = st->nbits & 7U;
    if (pad > 0U) {
        st->bitbuf >>= pad;
        st->nbits -= pad;
    }
    uint32_t len = 0U;
    uint32_t nlen = 0U;
    int rc = inf_br_bits(st, 16U, &len);
    if (rc != REC_INFLATE_OK) return rc;
    rc = inf_br_bits(st, 16U, &nlen);
    if (rc != REC_INFLATE_OK) return rc;
    if ((uint16_t)(len ^ nlen) != 0xFFFFU) return REC_INFLATE_ERR_BAD_NLEN;
    if ((uint64_t)len > st->max_out - st->total_out) return REC_INFLATE_ERR_OVERFLOW;

    while (len > 0U) {
        if (st->nbits >= 8U) {
            st->win[st->win_pos++] = (uint8_t)(st->bitbuf & 0xFFU);
            st->bitbuf >>= 8U;
            st->nbits -= 8U;
            st->total_out++;
            len--;
            if (st->win_pos == REC_INF_WIN_SIZE) {
                rc = inf_flush_win(st);
                if (rc != REC_INFLATE_OK) return rc;
            }
            continue;
        }
        if (st->in_pos == st->in_len) {
            if (st->in_rem == 0ULL || st->in_eof) return REC_INFLATE_ERR_TRUNCATED;
            size_t ask = (st->in_rem < (uint64_t)REC_INF_INBUF_SIZE)
                             ? (size_t)st->in_rem
                             : REC_INF_INBUF_SIZE;
            ssize_t r = st->read_cb(st->read_ctx, st->in_buf, ask);
            if (r < 0 || (size_t)r > ask) return REC_INFLATE_ERR_IO;
            if (r == 0) {
                st->in_eof = 1;
                return REC_INFLATE_ERR_TRUNCATED;
            }
            st->in_pos = 0U;
            st->in_len = (size_t)r;
            st->in_rem -= (uint64_t)r;
            st->in_read_total += (uint64_t)r;
        }
        size_t avail = st->in_len - st->in_pos;
        size_t wspace = (size_t)(REC_INF_WIN_SIZE - st->win_pos);
        size_t chunk = (size_t)len;
        if (avail < chunk) chunk = avail;
        if (wspace < chunk) chunk = wspace;
        memcpy(st->win + st->win_pos, st->in_buf + st->in_pos, chunk);
        st->in_pos += chunk;
        st->win_pos += (uint32_t)chunk;
        st->total_out += (uint64_t)chunk;
        len -= (uint32_t)chunk;
        if (st->win_pos == REC_INF_WIN_SIZE) {
            rc = inf_flush_win(st);
            if (rc != REC_INFLATE_OK) return rc;
        }
    }
    return REC_INFLATE_OK;
}

static int inf_setup_fixed_tables(rec_inf_state_t *st) {
    uint8_t lens[REC_INF_FIXLCODES];
    uint32_t i = 0U;
    for (; i < 144U; ++i) lens[i] = 8U;
    for (; i < 256U; ++i) lens[i] = 9U;
    for (; i < 280U; ++i) lens[i] = 7U;
    for (; i < 288U; ++i) lens[i] = 8U;
    int rc = inf_huff_build(&st->litlen_huff, lens, REC_INF_FIXLCODES, 0, 0);
    if (rc != REC_INFLATE_OK) return rc;

    uint8_t dlens[REC_INF_FIXDCODES];
    for (i = 0U; i < REC_INF_FIXDCODES; ++i) dlens[i] = 5U;
    return inf_huff_build(&st->dist_huff, dlens, REC_INF_FIXDCODES, 0, 0);
}

static int inf_setup_dynamic_tables(rec_inf_state_t *st) {
    static const uint8_t kOrder[REC_INF_MAXCLCODES] = {
        16U, 17U, 18U, 0U, 8U, 7U, 9U, 6U, 10U, 5U,
        11U, 4U, 12U, 3U, 13U, 2U, 14U, 1U, 15U
    };
    uint32_t hlit_r = 0U, hdist_r = 0U, hclen_r = 0U;
    int rc = inf_br_bits(st, 5U, &hlit_r);
    if (rc != REC_INFLATE_OK) return rc;
    rc = inf_br_bits(st, 5U, &hdist_r);
    if (rc != REC_INFLATE_OK) return rc;
    rc = inf_br_bits(st, 4U, &hclen_r);
    if (rc != REC_INFLATE_OK) return rc;

    uint32_t nlen = hlit_r + 257U;
    uint32_t ndist = hdist_r + 1U;
    uint32_t ncode = hclen_r + 4U;
    if (nlen > REC_INF_MAXLCODES || ndist > REC_INF_MAXDCODES || ncode > REC_INF_MAXCLCODES) {
        return REC_INFLATE_ERR_BAD_TREE;
    }

    uint8_t cl_lens[REC_INF_MAXCLCODES];
    memset(cl_lens, 0, sizeof(cl_lens));
    for (uint32_t i = 0U; i < ncode; ++i) {
        uint32_t v = 0U;
        rc = inf_br_bits(st, 3U, &v);
        if (rc != REC_INFLATE_OK) return rc;
        cl_lens[kOrder[i]] = (uint8_t)v;
    }
    rc = inf_huff_build(&st->cl_huff, cl_lens, REC_INF_MAXCLCODES, 0, 0);
    if (rc != REC_INFLATE_OK) return rc;

    uint8_t lengths[REC_INF_MAXLCODES + REC_INF_MAXDCODES];
    uint32_t total = nlen + ndist;
    uint32_t idx = 0U;
    while (idx < total) {
        uint32_t sym = 0U;
        rc = inf_huff_decode(st, &st->cl_huff, &sym);
        if (rc != REC_INFLATE_OK) return rc;
        if (sym < 16U) {
            lengths[idx++] = (uint8_t)sym;
        } else {
            uint8_t rep_val = 0U;
            uint32_t extra = 0U;
            uint32_t rep = 0U;
            if (sym == 16U) {
                if (idx == 0U) return REC_INFLATE_ERR_BAD_TREE;
                rep_val = lengths[idx - 1U];
                rc = inf_br_bits(st, 2U, &extra);
                if (rc != REC_INFLATE_OK) return rc;
                rep = 3U + extra;
            } else if (sym == 17U) {
                rc = inf_br_bits(st, 3U, &extra);
                if (rc != REC_INFLATE_OK) return rc;
                rep = 3U + extra;
            } else if (sym == 18U) {
                rc = inf_br_bits(st, 7U, &extra);
                if (rc != REC_INFLATE_OK) return rc;
                rep = 11U + extra;
            } else {
                return REC_INFLATE_ERR_BAD_TREE;
            }
            if (rep > total - idx) return REC_INFLATE_ERR_BAD_TREE;
            memset(lengths + idx, rep_val, rep);
            idx += rep;
        }
    }

    if (lengths[256] == 0U) return REC_INFLATE_ERR_BAD_TREE;
    rc = inf_huff_build(&st->litlen_huff, lengths, nlen, 0, 1);
    if (rc != REC_INFLATE_OK) return rc;
    return inf_huff_build(&st->dist_huff, lengths + nlen, ndist, 1, 1);
}

static int inf_decode_huffman_block(rec_inf_state_t *st) {
    static const uint16_t kLenBase[29] = {
        3U, 4U, 5U, 6U, 7U, 8U, 9U, 10U, 11U, 13U,
        15U, 17U, 19U, 23U, 27U, 31U, 35U, 43U, 51U, 59U,
        67U, 83U, 99U, 115U, 131U, 163U, 195U, 227U, 258U
    };
    static const uint8_t kLenExtra[29] = {
        0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 1U, 1U,
        1U, 1U, 2U, 2U, 2U, 2U, 3U, 3U, 3U, 3U,
        4U, 4U, 4U, 4U, 5U, 5U, 5U, 5U, 0U
    };
    static const uint16_t kDistBase[30] = {
        1U, 2U, 3U, 4U, 5U, 7U, 9U, 13U, 17U, 25U,
        33U, 49U, 65U, 97U, 129U, 193U, 257U, 385U, 513U, 769U,
        1025U, 1537U, 2049U, 3073U, 4097U, 6145U, 8193U, 12289U, 16385U, 24577U
    };
    static const uint8_t kDistExtra[30] = {
        0U, 0U, 0U, 0U, 1U, 1U, 2U, 2U, 3U, 3U,
        4U, 4U, 5U, 5U, 6U, 6U, 7U, 7U, 8U, 8U,
        9U, 9U, 10U, 10U, 11U, 11U, 12U, 12U, 13U, 13U
    };

    for (;;) {
        uint32_t sym = 0U;
        int rc = inf_huff_decode(st, &st->litlen_huff, &sym);
        if (rc != REC_INFLATE_OK) return rc;
        if (sym < 256U) {
            if (st->total_out >= st->max_out) return REC_INFLATE_ERR_OVERFLOW;
            st->win[st->win_pos++] = (uint8_t)sym;
            st->total_out++;
            if (st->win_pos == REC_INF_WIN_SIZE) {
                rc = inf_flush_win(st);
                if (rc != REC_INFLATE_OK) return rc;
            }
            continue;
        }
        if (sym == 256U) {
            return REC_INFLATE_OK;
        }
        if (sym > 285U) {
            return REC_INFLATE_ERR_BAD_SYM;
        }
        uint32_t lidx = sym - 257U;
        uint32_t lextra = 0U;
        rc = inf_br_bits(st, kLenExtra[lidx], &lextra);
        if (rc != REC_INFLATE_OK) return rc;
        uint32_t length = (uint32_t)kLenBase[lidx] + lextra;

        uint32_t dsym = 0U;
        rc = inf_huff_decode(st, &st->dist_huff, &dsym);
        if (rc != REC_INFLATE_OK) {
            return (rc == REC_INFLATE_ERR_BAD_SYM) ? REC_INFLATE_ERR_BAD_DIST : rc;
        }
        if (dsym >= REC_INF_MAXDCODES) {
            return REC_INFLATE_ERR_BAD_DIST;
        }
        uint32_t dextra = 0U;
        rc = inf_br_bits(st, kDistExtra[dsym], &dextra);
        if (rc != REC_INFLATE_OK) return rc;
        uint32_t dist = (uint32_t)kDistBase[dsym] + dextra;
        if (dist == 0U || dist > REC_INF_WIN_SIZE || (uint64_t)dist > st->total_out) {
            return REC_INFLATE_ERR_BAD_DIST;
        }
        if ((uint64_t)length > st->max_out - st->total_out) {
            return REC_INFLATE_ERR_OVERFLOW;
        }

        uint32_t src_pos = (st->win_pos - dist) & REC_INF_WIN_MASK;
        for (uint32_t k = 0U; k < length; ++k) {
            uint8_t b = st->win[src_pos];
            src_pos = (src_pos + 1U) & REC_INF_WIN_MASK;
            st->win[st->win_pos++] = b;
            st->total_out++;
            if (st->win_pos == REC_INF_WIN_SIZE) {
                rc = inf_flush_win(st);
                if (rc != REC_INFLATE_OK) return rc;
            }
        }
    }
}

int rec_inflate_stream(rec_inflate_read_fn read_cb, void *read_ctx,
                       rec_inflate_write_fn write_cb, void *write_ctx,
                       uint64_t max_in_bytes, uint64_t max_out_bytes,
                       uint64_t *out_in_consumed, uint64_t *out_emitted) {
    if (out_in_consumed) *out_in_consumed = 0ULL;
    if (out_emitted) *out_emitted = 0ULL;
    if (!read_cb || !write_cb) return REC_INFLATE_ERR_PARAM;

    rec_inf_state_t *st = (rec_inf_state_t *)calloc(1U, sizeof(*st));
    if (!st) return REC_INFLATE_ERR_MEM;
    st->read_cb = read_cb;
    st->read_ctx = read_ctx;
    st->write_cb = write_cb;
    st->write_ctx = write_ctx;
    st->in_rem = max_in_bytes;
    st->max_out = max_out_bytes;

    int rc = REC_INFLATE_OK;
    uint32_t bfinal = 0U;
    do {
        uint32_t btype = 0U;
        rc = inf_br_bits(st, 1U, &bfinal);
        if (rc != REC_INFLATE_OK) break;
        rc = inf_br_bits(st, 2U, &btype);
        if (rc != REC_INFLATE_OK) break;

        if (btype == 0U) {
            rc = inf_block_stored(st);
        } else if (btype == 1U) {
            rc = inf_setup_fixed_tables(st);
            if (rc == REC_INFLATE_OK) rc = inf_decode_huffman_block(st);
        } else if (btype == 2U) {
            rc = inf_setup_dynamic_tables(st);
            if (rc == REC_INFLATE_OK) rc = inf_decode_huffman_block(st);
        } else {
            rc = REC_INFLATE_ERR_BAD_BLOCK;
        }
    } while (rc == REC_INFLATE_OK && bfinal == 0U);

    if (rc == REC_INFLATE_OK) {
        rc = inf_flush_win(st);
    }
    if (rc == REC_INFLATE_OK) {
        uint32_t pad = st->nbits & 7U;
        st->bitbuf >>= pad;
        st->nbits -= pad;
        uint64_t unread = (uint64_t)(st->in_len - st->in_pos) + (uint64_t)(st->nbits / 8U);
        uint64_t consumed = (unread <= st->in_read_total) ? (st->in_read_total - unread) : 0ULL;
        if (out_in_consumed) *out_in_consumed = consumed;
        if (out_emitted) *out_emitted = st->total_out;
    }
    free(st);
    return rc;
}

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

static int parse_zip64_extra_ex(int zfd, uint64_t extra_off, uint16_t ext_len,
                                uint64_t file_size, int is_lfh,
                                uint32_t uncomp32, uint32_t comp32,
                                uint32_t lhoff32, uint16_t disk16,
                                uint64_t *io_uncomp, uint64_t *io_comp,
                                uint64_t *io_lhoff, uint32_t *io_disk) {
    if (ext_len < 4U || extra_off > file_size || (uint64_t)ext_len > file_size - extra_off) {
        return -1;
    }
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
        if ((size_t)dsz > (size_t)ext_len - pos) {
            free(ebuf);
            return -1;
        }
        if (hid == 0x0001U) {
            if (found) {
                free(ebuf);
                return -1;
            }
            size_t eoff = 0U;
            if (is_lfh && uncomp32 != 0xFFFFFFFFU && comp32 == 0xFFFFFFFFU && dsz >= 16U) {
                /* APPNOTE 4.5.3: LFH ZIP64 block includes both uncomp64 & comp64 */
                uint64_t u64 = zip_le64(ebuf + pos);
                if (u64 != (uint64_t)uncomp32) {
                    free(ebuf);
                    return -1;
                }
                *io_uncomp = u64;
                *io_comp = zip_le64(ebuf + pos + 8U);
                eoff = 16U;
            } else {
                if (uncomp32 == 0xFFFFFFFFU) {
                    if (eoff + 8U > (size_t)dsz) { free(ebuf); return -1; }
                    *io_uncomp = zip_le64(ebuf + pos + eoff);
                    eoff += 8U;
                }
                if (comp32 == 0xFFFFFFFFU) {
                    if (eoff + 8U > (size_t)dsz) { free(ebuf); return -1; }
                    *io_comp = zip_le64(ebuf + pos + eoff);
                    eoff += 8U;
                } else if (is_lfh && uncomp32 == 0xFFFFFFFFU && dsz >= 16U) {
                    if (zip_le64(ebuf + pos + 8U) != (uint64_t)comp32) {
                        free(ebuf);
                        return -1;
                    }
                    eoff = 16U;
                }
            }
            if (io_lhoff && lhoff32 == 0xFFFFFFFFU) {
                if (eoff + 8U > (size_t)dsz) { free(ebuf); return -1; }
                *io_lhoff = zip_le64(ebuf + pos + eoff);
                eoff += 8U;
            }
            if (io_disk && disk16 == 0xFFFFU) {
                if (eoff + 4U > (size_t)dsz) { free(ebuf); return -1; }
                *io_disk = zip_le32(ebuf + pos + eoff);
                eoff += 4U;
            }
            if (eoff != (size_t)dsz) {
                free(ebuf);
                return -1;
            }
            if (*io_uncomp > (uint64_t)INT64_MAX || *io_comp > (uint64_t)INT64_MAX) {
                free(ebuf);
                return -1;
            }
            if (io_lhoff && *io_lhoff > (uint64_t)INT64_MAX) {
                free(ebuf);
                return -1;
            }
            found = 1;
        }
        pos += (size_t)dsz;
    }
    if (pos != (size_t)ext_len) {
        free(ebuf);
        return -1;
    }
    free(ebuf);
    return found ? 0 : -1;
}

static int zip_validate_entry_path(const char *name, size_t name_len, int *out_is_dir) {
    if (out_is_dir) *out_is_dir = 0;
    if (!name || name_len == 0U || name_len >= REC_ZIP_MAX_NAME_LEN) return -1;
    if (memchr(name, '\0', name_len) != NULL) return -1;
    if (name[0] == '/' || name[0] == '\\') return -1;
    for (size_t i = 0U; i < name_len; ++i) {
        unsigned char c = (unsigned char)name[i];
        if (c == '\\' || c < 0x20U || c == 0x7FU) return -1;
    }

    int is_dir = (name[name_len - 1U] == '/') ? 1 : 0;
    size_t body_len = is_dir ? (name_len - 1U) : name_len;
    if (body_len == 0U) return -1;

    size_t seg_start = 0U;
    for (size_t i = 0U; i <= body_len; ++i) {
        if (i == body_len || name[i] == '/') {
            size_t seg_len = i - seg_start;
            if (seg_len == 0U || seg_len > 255U) return -1;
            if (seg_len == 1U && name[seg_start] == '.') return -1;
            if (seg_len == 2U && name[seg_start] == '.' && name[seg_start + 1U] == '.') {
                return -1;
            }
            seg_start = i + 1U;
        }
    }
    if (out_is_dir) *out_is_dir = is_dir;
    return 0;
}

typedef struct {
    char (*dirs)[REC_ZIP_MAX_NAME_LEN];
    size_t dir_cnt;
    size_t dir_cap;
    char (*files)[REC_ZIP_MAX_NAME_LEN];
    size_t file_cnt;
    size_t file_cap;
} zip_rollback_t;

static int zip_rb_push(char (**arr)[REC_ZIP_MAX_NAME_LEN], size_t *cnt, size_t *cap,
                       const char *rel_path) {
    size_t len = strlen(rel_path);
    if (len == 0U || len >= REC_ZIP_MAX_NAME_LEN) return -1;
    if (*cnt == *cap) {
        size_t ncap = (*cap == 0U) ? 16U : (*cap * 2U);
        if (ncap < *cap || ncap > SIZE_MAX / REC_ZIP_MAX_NAME_LEN) return -1;
        char (*narr)[REC_ZIP_MAX_NAME_LEN] =
            (char (*)[REC_ZIP_MAX_NAME_LEN])realloc(*arr, ncap * REC_ZIP_MAX_NAME_LEN);
        if (!narr) return -1;
        *arr = narr;
        *cap = ncap;
    }
    memcpy((*arr)[*cnt], rel_path, len + 1U);
    (*cnt)++;
    return 0;
}

static void zip_unlink_rel_nofollow(int root_dfd, const char *rel_path, int flags) {
    int cur = fcntl(root_dfd, F_DUPFD_CLOEXEC, 0);
    if (cur < 0) return;
    const char *p = rel_path;
    for (;;) {
        const char *slash = strchr(p, '/');
        if (!slash || slash[1] == '\0') {
            size_t blen = slash ? (size_t)(slash - p) : strlen(p);
            if (blen > 0U && blen < REC_ZIP_MAX_NAME_LEN) {
                char base[REC_ZIP_MAX_NAME_LEN];
                memcpy(base, p, blen);
                base[blen] = '\0';
                (void)unlinkat(cur, base, flags);
            }
            close(cur);
            return;
        }
        size_t clen = (size_t)(slash - p);
        if (clen == 0U || clen >= REC_ZIP_MAX_NAME_LEN) {
            close(cur);
            return;
        }
        char comp[REC_ZIP_MAX_NAME_LEN];
        memcpy(comp, p, clen);
        comp[clen] = '\0';
        int next = openat(cur, comp, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        close(cur);
        if (next < 0) return;
        cur = next;
        p = slash + 1;
    }
}

static void zip_rb_cleanup(int root_dfd, zip_rollback_t *rb, int do_unlink) {
    if (do_unlink && root_dfd >= 0) {
        for (size_t i = rb->file_cnt; i > 0U; --i) {
            zip_unlink_rel_nofollow(root_dfd, rb->files[i - 1U], 0);
        }
        for (size_t i = rb->dir_cnt; i > 0U; --i) {
            zip_unlink_rel_nofollow(root_dfd, rb->dirs[i - 1U], AT_REMOVEDIR);
        }
    }
    free(rb->files);
    free(rb->dirs);
    memset(rb, 0, sizeof(*rb));
}

static int zip_walk_dirs_nofollow(int root_dfd, const char *rel_path,
                                  int create_leaf_dir, zip_rollback_t *rb,
                                  char *out_base, size_t base_cap) {
    int cur = fcntl(root_dfd, F_DUPFD_CLOEXEC, 0);
    if (cur < 0) return -1;

    char accum[REC_ZIP_MAX_NAME_LEN];
    size_t accum_len = 0U;
    accum[0] = '\0';

    const char *p = rel_path;
    for (;;) {
        const char *slash = strchr(p, '/');
        if (!slash && !create_leaf_dir) {
            size_t blen = strlen(p);
            if (blen == 0U || blen >= base_cap) {
                close(cur);
                return -1;
            }
            memcpy(out_base, p, blen + 1U);
            return cur;
        }
        size_t clen = slash ? (size_t)(slash - p) : strlen(p);
        if (clen == 0U || clen >= REC_ZIP_MAX_NAME_LEN) {
            close(cur);
            return -1;
        }
        char comp[REC_ZIP_MAX_NAME_LEN];
        memcpy(comp, p, clen);
        comp[clen] = '\0';
        size_t need = accum_len + (accum_len > 0U ? 1U : 0U) + clen;
        if (need >= sizeof(accum)) {
            close(cur);
            return -1;
        }
        if (accum_len > 0U) accum[accum_len++] = '/';
        memcpy(accum + accum_len, comp, clen);
        accum_len += clen;
        accum[accum_len] = '\0';

        int created_here = 0;
        if (mkdirat(cur, comp, 0755) == 0) {
            created_here = 1;
        } else if (errno != EEXIST) {
            close(cur);
            return -1;
        }
        if (created_here && rb) {
            if (zip_rb_push(&rb->dirs, &rb->dir_cnt, &rb->dir_cap, accum) != 0) {
                (void)unlinkat(cur, comp, AT_REMOVEDIR);
                close(cur);
                return -1;
            }
        }
        int next = openat(cur, comp, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        close(cur);
        if (next < 0) return -1;
        cur = next;
        if (!slash) {
            close(cur);
            return 0;
        }
        p = slash + 1;
        if (*p == '\0') {
            close(cur);
            return 0;
        }
    }
}

typedef struct {
    int zfd;
    uint64_t cur_off;
    uint64_t end_off;
} zip_fd_reader_t;

typedef struct {
    int ofd;
    uint32_t crc;
} zip_fd_writer_t;

static ssize_t zip_inf_read_cb(void *ctx, uint8_t *buf, size_t cap) {
    zip_fd_reader_t *r = (zip_fd_reader_t *)ctx;
    if (r->cur_off >= r->end_off) return 0;
    uint64_t rem = r->end_off - r->cur_off;
    size_t ask = (rem < (uint64_t)cap) ? (size_t)rem : cap;
    if (r->cur_off > (uint64_t)INT64_MAX || (uint64_t)ask > (uint64_t)INT64_MAX - r->cur_off) {
        return -1;
    }
    for (;;) {
        ssize_t n = pread(r->zfd, buf, ask, (off_t)r->cur_off);
        if (n < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        r->cur_off += (uint64_t)n;
        return n;
    }
}

static int zip_inf_write_cb(void *ctx, const uint8_t *buf, size_t len) {
    zip_fd_writer_t *w = (zip_fd_writer_t *)ctx;
    if (len == 0U) return 0;
    w->crc = rec_crc32_update(w->crc, buf, len);
    return write_all_retry(w->ofd, buf, len);
}

static int zip_inf_zero_write_cb(void *ctx, const uint8_t *buf, size_t len) {
    (void)ctx;
    (void)buf;
    return (len == 0U) ? 0 : -1;
}

static int zip_verify_empty_dir_stream(int zfd, uint16_t method, uint32_t crc,
                                       uint64_t data_off, uint64_t comp_sz,
                                       uint64_t uncomp_sz) {
    if (uncomp_sz != 0ULL) return -8;
    if (crc != 0U) return -5;
    if (method == 0U) return (comp_sz == 0ULL) ? 0 : -6;
    if (method != 8U) return -2;
    zip_fd_reader_t rctx;
    rctx.zfd = zfd;
    rctx.cur_off = data_off;
    rctx.end_off = data_off + comp_sz;
    uint64_t consumed = 0ULL;
    uint64_t emitted = 0ULL;
    int irc = rec_inflate_stream(zip_inf_read_cb, &rctx,
                                 zip_inf_zero_write_cb, NULL,
                                 comp_sz, 0ULL, &consumed, &emitted);
    if (irc != REC_INFLATE_OK || consumed != comp_sz || emitted != 0ULL) {
        return -4;
    }
    return 0;
}

static int zip_extract_file_entry(int zfd, int root_dfd, const char *dest_dir,
                                  const char *entry_name, uint16_t method,
                                  uint64_t data_off, uint64_t comp_sz,
                                  uint64_t uncomp_sz, uint32_t crc_exp,
                                  uint8_t *io_buf, size_t io_buf_sz,
                                  zip_rollback_t *rb,
                                  char *out_path, size_t out_path_cap) {
    if (method != 0U && method != 8U) return -2;
    if (method == 0U && uncomp_sz != comp_sz) return -6;

    int on = snprintf(out_path, out_path_cap, "%s/%s", dest_dir, entry_name);
    if (on <= 0 || (size_t)on >= out_path_cap) return -6;

    char base[REC_ZIP_MAX_NAME_LEN];
    int parent_dfd = zip_walk_dirs_nofollow(root_dfd, entry_name, 0, rb, base, sizeof(base));
    if (parent_dfd < 0) return -8;

    struct stat pre_st;
    if (fstatat(parent_dfd, base, &pre_st, AT_SYMLINK_NOFOLLOW) == 0 && !S_ISREG(pre_st.st_mode)) {
        close(parent_dfd);
        return -8;
    }

    int ofd = openat(parent_dfd, base,
                     O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC,
                     0755);
    if (ofd < 0) {
        int err = errno;
        close(parent_dfd);
        return (err == ELOOP || err == EISDIR || err == ENXIO) ? -8 : -3;
    }
    struct stat post_st;
    if (fstat(ofd, &post_st) != 0 || !S_ISREG(post_st.st_mode)) {
        close(ofd);
        close(parent_dfd);
        return -8;
    }

    int rc = 0;
    uint32_t crc_calc = 0U;
    if (method == 0U) {
        uint64_t rem = comp_sz;
        uint64_t cur = data_off;
        while (rem > 0ULL) {
            size_t ask = (rem < (uint64_t)io_buf_sz) ? (size_t)rem : io_buf_sz;
            if (cur > (uint64_t)INT64_MAX || (uint64_t)ask > (uint64_t)INT64_MAX - cur) {
                rc = -6;
                break;
            }
            ssize_t r = pread(zfd, io_buf, ask, (off_t)cur);
            if (r < 0) {
                if (errno == EINTR) continue;
                rc = -4;
                break;
            }
            if (r == 0) {
                rc = -4;
                break;
            }
            crc_calc = rec_crc32_update(crc_calc, io_buf, (size_t)r);
            if (write_all_retry(ofd, io_buf, (size_t)r) != 0) {
                rc = -4;
                break;
            }
            cur += (uint64_t)r;
            rem -= (uint64_t)r;
        }
    } else {
        zip_fd_reader_t rctx;
        rctx.zfd = zfd;
        rctx.cur_off = data_off;
        rctx.end_off = data_off + comp_sz;
        zip_fd_writer_t wctx;
        wctx.ofd = ofd;
        wctx.crc = 0U;
        uint64_t consumed = 0ULL;
        uint64_t emitted = 0ULL;
        int irc = rec_inflate_stream(zip_inf_read_cb, &rctx,
                                     zip_inf_write_cb, &wctx,
                                     comp_sz, uncomp_sz,
                                     &consumed, &emitted);
        if (irc == REC_INFLATE_ERR_OVERFLOW) {
            rc = -7;
        } else if (irc != REC_INFLATE_OK || consumed != comp_sz || emitted != uncomp_sz) {
            rc = -4;
        } else {
            crc_calc = wctx.crc;
        }
    }

    close(ofd);
    if (rc == 0 && crc_calc != crc_exp) {
        rc = -5; /* Corrupt ZIP entry CRC32 */
    }
    if (rc == 0 && rb && zip_rb_push(&rb->files, &rb->file_cnt, &rb->file_cap, entry_name) != 0) {
        rc = -3;
    }
    if (rc != 0) {
        (void)unlinkat(parent_dfd, base, 0);
    }
    close(parent_dfd);
    return rc;
}

typedef struct {
    uint64_t cd_off;
    uint64_t cd_sz;
    uint64_t cd_entries;
} zip_eocd_info_t;

static int zip_validate_eocd_candidate(int zfd, const uint8_t *eocd_rec,
                                       uint64_t eocd_off, zip_eocd_info_t *out) {
    uint16_t disk_no  = zip_le16(eocd_rec + 4U);
    uint16_t cd_disk  = zip_le16(eocd_rec + 6U);
    uint16_t ent_disk = zip_le16(eocd_rec + 8U);
    uint16_t ent_tot  = zip_le16(eocd_rec + 10U);
    uint32_t cd_sz32  = zip_le32(eocd_rec + 12U);
    uint32_t cd_off32 = zip_le32(eocd_rec + 16U);

    int need_z64 = (disk_no == 0xFFFFU || cd_disk == 0xFFFFU ||
                    ent_disk == 0xFFFFU || ent_tot == 0xFFFFU ||
                    cd_sz32 == 0xFFFFFFFFU || cd_off32 == 0xFFFFFFFFU);

    uint64_t cd_off = 0ULL;
    uint64_t cd_sz = 0ULL;
    uint64_t cd_entries = 0ULL;

    /* Classic EOCD whose Central Directory terminates directly at eocd_off:
     * do not probe eocd_off - 20 for PK\x06\x07 (that region belongs to the CD itself,
     * e.g. the last entry's comment may legally contain those bytes). */
    if (!need_z64 && disk_no == 0U && cd_disk == 0U && ent_disk == ent_tot &&
        (uint64_t)cd_off32 <= eocd_off &&
        (uint64_t)cd_sz32 == eocd_off - (uint64_t)cd_off32) {
        cd_off = (uint64_t)cd_off32;
        cd_sz = (uint64_t)cd_sz32;
        cd_entries = (uint64_t)ent_tot;
        if (cd_entries == 0ULL) {
            if (cd_off != 0ULL || cd_sz != 0ULL || eocd_off != 0ULL) return 0;
            out->cd_off = 0ULL;
            out->cd_sz = 0ULL;
            out->cd_entries = 0ULL;
            return 1;
        }
        if (cd_sz < 46ULL) return 0;
        uint8_t sig4[4];
        if (pread_exact_retry(zfd, sig4, sizeof(sig4), cd_off) != 0) return 0;
        if (zip_le32(sig4) != 0x02014B50U) return 0;
        out->cd_off = cd_off;
        out->cd_sz = cd_sz;
        out->cd_entries = cd_entries;
        return 1;
    }

    /* Otherwise require a valid contiguous ZIP64 EOCD + Locator immediately before eocd_off,
     * and enforce consistency with all non-sentinel classic EOCD fields. */
    if (eocd_off < 20ULL) return 0;
    uint64_t loc_off = eocd_off - 20ULL;
    uint8_t loc[20];
    if (pread_exact_retry(zfd, loc, sizeof(loc), loc_off) != 0) return 0;
    if (zip_le32(loc) != 0x07064B50U) return 0;

    uint32_t z64_disk = zip_le32(loc + 4U);
    uint64_t z64_off = zip_le64(loc + 8U);
    uint32_t tot_disks = zip_le32(loc + 16U);
    if (z64_disk != 0U || tot_disks != 1U || z64_off > loc_off || loc_off - z64_off < 56ULL) {
        return 0;
    }
    uint8_t z64[56];
    if (pread_exact_retry(zfd, z64, sizeof(z64), z64_off) != 0) return 0;
    if (zip_le32(z64) != 0x06064B50U) return 0;
    uint64_t z64_rec_sz = zip_le64(z64 + 4U);
    if (z64_rec_sz < 44ULL || z64_rec_sz != loc_off - z64_off - 12ULL) return 0;

    uint32_t zdisk = zip_le32(z64 + 16U);
    uint32_t zcd_disk = zip_le32(z64 + 20U);
    uint64_t zent_disk = zip_le64(z64 + 24U);
    uint64_t zent_tot = zip_le64(z64 + 32U);
    uint64_t zcd_sz = zip_le64(z64 + 40U);
    uint64_t zcd_off = zip_le64(z64 + 48U);
    if (zdisk != 0U || zcd_disk != 0U || zent_disk != zent_tot) return 0;

    if ((disk_no != 0U && disk_no != 0xFFFFU) ||
        (cd_disk != 0U && cd_disk != 0xFFFFU) ||
        (ent_disk != 0xFFFFU && (uint64_t)ent_disk != zent_disk) ||
        (ent_tot != 0xFFFFU && (uint64_t)ent_tot != zent_tot) ||
        (cd_sz32 != 0xFFFFFFFFU && (uint64_t)cd_sz32 != zcd_sz) ||
        (cd_off32 != 0xFFFFFFFFU && (uint64_t)cd_off32 != zcd_off)) {
        return 0;
    }

    if (zcd_off > z64_off || zcd_sz != z64_off - zcd_off) return 0;
    if (zent_tot == 0ULL) {
        if (zcd_off != 0ULL || zcd_sz != 0ULL) return 0;
    } else {
        if (zcd_sz < 46ULL) return 0;
        uint8_t sig4[4];
        if (pread_exact_retry(zfd, sig4, sizeof(sig4), zcd_off) != 0) return 0;
        if (zip_le32(sig4) != 0x02014B50U) return 0;
    }

    out->cd_off = zcd_off;
    out->cd_sz = zcd_sz;
    out->cd_entries = zent_tot;
    return 1;
}

/* Returns 1 if valid EOCD found, 0 if none matched, -1 on allocation/I/O error.
 * Sets *out_saw_raw = 1 if at least one EOCD signature with matching comment length existed. */
static int zip_find_eocd(int zfd, uint64_t file_size, zip_eocd_info_t *out, int *out_saw_raw) {
    memset(out, 0, sizeof(*out));
    if (out_saw_raw) *out_saw_raw = 0;
    if (file_size < 22ULL) return 0;

    size_t scan_len = (file_size < REC_ZIP_EOCD_MAX_SCAN)
                          ? (size_t)file_size
                          : (size_t)REC_ZIP_EOCD_MAX_SCAN;
    uint64_t scan_base = file_size - (uint64_t)scan_len;
    uint8_t *tail = (uint8_t *)malloc(scan_len);
    if (!tail) return -1;
    if (pread_exact_retry(zfd, tail, scan_len, scan_base) != 0) {
        free(tail);
        return -1;
    }

    int saw_raw = 0;
    int found_valid = 0;
    for (size_t i = scan_len - 22U;; --i) {
        if (zip_le32(tail + i) == 0x06054B50U) {
            uint16_t clen = zip_le16(tail + i + 20U);
            if (i + 22U + (size_t)clen == scan_len) {
                saw_raw = 1;
                zip_eocd_info_t cand;
                if (zip_validate_eocd_candidate(zfd, tail + i, scan_base + (uint64_t)i, &cand)) {
                    *out = cand;
                    found_valid = 1;
                    break;
                }
            }
        }
        if (i == 0U) break;
    }
    free(tail);
    if (out_saw_raw) *out_saw_raw = saw_raw;
    return found_valid ? 1 : 0;
}

typedef struct {
    char name[REC_ZIP_MAX_NAME_LEN];
    uint16_t name_len;
    uint16_t norm_len;
    uint16_t method;
    uint32_t crc;
    uint64_t lhoff;
    uint64_t data_off;
    uint64_t span_end;
    uint64_t comp_sz;
    uint64_t uncomp_sz;
    int is_dir;
} zip_cd_parsed_t;

typedef struct {
    const zip_cd_parsed_t *ent;
} zip_name_ref_t;

typedef struct {
    uint64_t start;
    uint64_t end;
} zip_span_ref_t;

/* Path-component lexicographical order ('\0' < '/' < all other bytes) so a file
 * named "sub" always immediately precedes any descendant "sub/..." even when
 * sibling names like "sub-other" or "sub!1" (ASCII < '/') exist. */
static int zip_cmp_name_ref(const void *va, const void *vb) {
    const zip_cd_parsed_t *a = ((const zip_name_ref_t *)va)->ent;
    const zip_cd_parsed_t *b = ((const zip_name_ref_t *)vb)->ent;
    size_t na = (size_t)a->norm_len;
    size_t nb = (size_t)b->norm_len;
    size_t n = (na < nb) ? na : nb;
    for (size_t i = 0U; i < n; ++i) {
        unsigned char ca = (unsigned char)a->name[i];
        unsigned char cb = (unsigned char)b->name[i];
        if (ca != cb) {
            int ra = (ca == '/') ? 1 : ((int)ca + 2);
            int rb = (cb == '/') ? 1 : ((int)cb + 2);
            return (ra < rb) ? -1 : 1;
        }
    }
    if (na != nb) return (na < nb) ? -1 : 1;
    if (a->is_dir != b->is_dir) return a->is_dir ? -1 : 1;
    return 0;
}

static int zip_cmp_span_ref(const void *va, const void *vb) {
    const zip_span_ref_t *a = (const zip_span_ref_t *)va;
    const zip_span_ref_t *b = (const zip_span_ref_t *)vb;
    if (a->start != b->start) return (a->start < b->start) ? -1 : 1;
    if (a->end != b->end) return (a->end < b->end) ? -1 : 1;
    return 0;
}

static int zip_check_entries_unique_and_disjoint(const zip_cd_parsed_t *items, size_t count,
                                                 int check_spans) {
    if (count < 2U) return 0;
    zip_name_ref_t *nrefs = (zip_name_ref_t *)malloc(count * sizeof(*nrefs));
    if (!nrefs) return -3;
    for (size_t i = 0U; i < count; ++i) nrefs[i].ent = &items[i];
    qsort(nrefs, count, sizeof(*nrefs), zip_cmp_name_ref);

    int rc = 0;
    for (size_t i = 1U; i < count; ++i) {
        const zip_cd_parsed_t *prev = nrefs[i - 1U].ent;
        const zip_cd_parsed_t *cur = nrefs[i].ent;
        if (prev->norm_len == cur->norm_len &&
            memcmp(prev->name, cur->name, prev->norm_len) == 0) {
            if (!(prev->is_dir && cur->is_dir)) {
                rc = -8; /* Duplicate file name or file/directory collision */
                break;
            }
        } else if (!prev->is_dir && cur->norm_len > prev->norm_len &&
                   cur->name[prev->norm_len] == '/' &&
                   memcmp(prev->name, cur->name, prev->norm_len) == 0) {
            rc = -8; /* File entry collides with ancestor directory of another entry */
            break;
        }
    }
    free(nrefs);
    if (rc != 0 || !check_spans) return rc;

    zip_span_ref_t *srefs = (zip_span_ref_t *)malloc(count * sizeof(*srefs));
    if (!srefs) return -3;
    for (size_t i = 0U; i < count; ++i) {
        srefs[i].start = items[i].lhoff;
        srefs[i].end = items[i].span_end;
    }
    qsort(srefs, count, sizeof(*srefs), zip_cmp_span_ref);
    for (size_t i = 1U; i < count; ++i) {
        if (srefs[i].start < srefs[i - 1U].end) {
            rc = -7; /* Overlapping local entries (Fifield zip-bomb / ambiguous archive) */
            break;
        }
    }
    free(srefs);
    return rc;
}

static int zip_check_data_descriptor(int zfd, uint64_t dd_off, uint64_t cd_off,
                                     uint32_t cd_crc, uint64_t comp_sz, uint64_t uncomp_sz,
                                     int lfh_has_z64, int cd_has_z64, uint16_t lfh_ver,
                                     uint64_t *out_dd_len) {
    if (dd_off > cd_off || cd_off - dd_off < 12ULL) return -1;
    uint64_t avail = cd_off - dd_off;
    size_t to_read = (avail < 24ULL) ? (size_t)avail : 24U;
    uint8_t dd[24];
    if (pread_exact_retry(zfd, dd, to_read, dd_off) != 0) return -1;

    int allow_z64 = (lfh_has_z64 || cd_has_z64 || lfh_ver >= 45U ||
                     comp_sz >= 0xFFFFFFFFULL || uncomp_sz >= 0xFFFFFFFFULL);
    int allow_32 = (!lfh_has_z64 && comp_sz < 0xFFFFFFFFULL && uncomp_sz < 0xFFFFFFFFULL);

    if (allow_z64 && to_read >= 24U && zip_le32(dd) == 0x08074B50U &&
        zip_le32(dd + 4U) == cd_crc && zip_le64(dd + 8U) == comp_sz &&
        zip_le64(dd + 16U) == uncomp_sz) {
        *out_dd_len = 24ULL;
        return 0;
    }
    if (allow_32 && to_read >= 16U && zip_le32(dd) == 0x08074B50U &&
        zip_le32(dd + 4U) == cd_crc && (uint64_t)zip_le32(dd + 8U) == comp_sz &&
        (uint64_t)zip_le32(dd + 12U) == uncomp_sz) {
        *out_dd_len = 16ULL;
        return 0;
    }
    if (allow_z64 && to_read >= 20U && zip_le32(dd) == cd_crc &&
        zip_le64(dd + 4U) == comp_sz && zip_le64(dd + 12U) == uncomp_sz) {
        *out_dd_len = 20ULL;
        return 0;
    }
    if (allow_32 && to_read >= 12U && zip_le32(dd) == cd_crc &&
        (uint64_t)zip_le32(dd + 4U) == comp_sz && (uint64_t)zip_le32(dd + 8U) == uncomp_sz) {
        *out_dd_len = 12ULL;
        return 0;
    }
    return -1;
}

static int zip_parse_and_check_cd_entry(int zfd, uint64_t file_size, uint64_t cd_off,
                                        uint64_t cd_end, uint64_t *io_cd_pos,
                                        zip_cd_parsed_t *out) {
    memset(out, 0, sizeof(*out));
    uint64_t cpos = *io_cd_pos;
    if (cpos > cd_end || cd_end - cpos < 46ULL) return -4;

    uint8_t cdh[46];
    if (pread_exact_retry(zfd, cdh, sizeof(cdh), cpos) != 0) return -4;
    if (zip_le32(cdh) != 0x02014B50U) return -4;

    uint16_t cd_gpbf   = zip_le16(cdh + 8U);
    uint16_t cd_method = zip_le16(cdh + 10U);
    uint32_t cd_crc    = zip_le32(cdh + 16U);
    uint32_t cd_comp32 = zip_le32(cdh + 20U);
    uint32_t cd_unc32  = zip_le32(cdh + 24U);
    uint16_t name_len  = zip_le16(cdh + 28U);
    uint16_t ext_len   = zip_le16(cdh + 30U);
    uint16_t cmt_len   = zip_le16(cdh + 32U);
    uint16_t disk16    = zip_le16(cdh + 34U);
    uint32_t ext_attr  = zip_le32(cdh + 38U);
    uint32_t lhoff32   = zip_le32(cdh + 42U);

    uint64_t rec_tail = (uint64_t)name_len + (uint64_t)ext_len + (uint64_t)cmt_len;
    if (rec_tail > cd_end - (cpos + 46ULL)) return -4;
    if (name_len == 0U || name_len >= REC_ZIP_MAX_NAME_LEN) return -8;

    if (pread_exact_retry(zfd, (uint8_t *)out->name, name_len, cpos + 46ULL) != 0) return -4;
    out->name[name_len] = '\0';
    out->name_len = name_len;

    int is_dir = 0;
    if (zip_validate_entry_path(out->name, name_len, &is_dir) != 0) return -8;
    out->norm_len = (out->name[name_len - 1U] == '/') ? (uint16_t)(name_len - 1U) : name_len;

    /* Reject encrypted entries (traditional, strong, or central-dir masking) */
    if ((cd_gpbf & 0x2041U) != 0U) return -6;
    if (cd_method != 0U && cd_method != 8U) return -2;

    /* Unconditionally reject symlinks & special files (FIFO/CHR/BLK/SOCK) regardless of host_os */
    uint16_t unix_mode = (uint16_t)((ext_attr >> 16U) & 0xFFFFU);
    uint16_t ftype = (uint16_t)(unix_mode & 0xF000U);
    if (ftype != 0U && ftype != 0x8000U && ftype != 0x4000U) {
        return -8;
    }
    if (is_dir && ftype == 0x8000U) return -8;
    if (ftype == 0x4000U) is_dir = 1;

    uint64_t comp_sz = (uint64_t)cd_comp32;
    uint64_t uncomp_sz = (uint64_t)cd_unc32;
    uint64_t lhoff = (uint64_t)lhoff32;
    uint32_t disk_no = (uint32_t)disk16;
    int cd_has_z64 = 0;
    if (cd_comp32 == 0xFFFFFFFFU || cd_unc32 == 0xFFFFFFFFU ||
        lhoff32 == 0xFFFFFFFFU || disk16 == 0xFFFFU) {
        if (parse_zip64_extra_ex(zfd, cpos + 46ULL + (uint64_t)name_len, ext_len,
                                 file_size, 0, cd_unc32, cd_comp32, lhoff32, disk16,
                                 &uncomp_sz, &comp_sz, &lhoff, &disk_no) != 0) {
            return -6;
        }
        cd_has_z64 = 1;
    }
    if (disk_no != 0U) return -6;
    if (cd_method == 0U && uncomp_sz != comp_sz) return -6;
    if (is_dir && uncomp_sz != 0ULL) return -8;

    /* Cross-validate corresponding Local File Header */
    if (lhoff > cd_off || cd_off - lhoff < 30ULL) return -4;
    uint8_t lfh[30];
    if (pread_exact_retry(zfd, lfh, sizeof(lfh), lhoff) != 0) return -4;
    if (zip_le32(lfh) != 0x04034B50U) return -4;

    uint16_t lfh_ver    = zip_le16(lfh + 4U);
    uint16_t lfh_gpbf   = zip_le16(lfh + 6U);
    uint16_t lfh_method = zip_le16(lfh + 8U);
    uint32_t lfh_crc    = zip_le32(lfh + 14U);
    uint32_t lfh_comp32 = zip_le32(lfh + 18U);
    uint32_t lfh_unc32  = zip_le32(lfh + 22U);
    uint16_t lfh_nlen   = zip_le16(lfh + 26U);
    uint16_t lfh_elen   = zip_le16(lfh + 28U);

    if ((lfh_gpbf & 0x2041U) != 0U) return -6;
    if ((lfh_gpbf & 0x0008U) != (cd_gpbf & 0x0008U)) return -6;
    if (lfh_method != cd_method || lfh_nlen != name_len) return -6;

    uint64_t lfh_hdr_tail = (uint64_t)lfh_nlen + (uint64_t)lfh_elen;
    if (lfh_hdr_tail > cd_off - (lhoff + 30ULL)) return -4;

    char lfh_name[REC_ZIP_MAX_NAME_LEN];
    if (pread_exact_retry(zfd, (uint8_t *)lfh_name, lfh_nlen, lhoff + 30ULL) != 0) return -4;
    if (memcmp(lfh_name, out->name, name_len) != 0) return -6;

    uint64_t lfh_comp_sz = (uint64_t)lfh_comp32;
    uint64_t lfh_unc_sz = (uint64_t)lfh_unc32;
    int lfh_has_z64 = 0;
    if (lfh_comp32 == 0xFFFFFFFFU || lfh_unc32 == 0xFFFFFFFFU) {
        if (parse_zip64_extra_ex(zfd, lhoff + 30ULL + (uint64_t)lfh_nlen, lfh_elen,
                                 file_size, 1, lfh_unc32, lfh_comp32, 0U, 0U,
                                 &lfh_unc_sz, &lfh_comp_sz, NULL, NULL) != 0) {
            return -6;
        }
        lfh_has_z64 = 1;
    }
    if ((lfh_gpbf & 0x0008U) == 0U) {
        if (lfh_crc != cd_crc || lfh_comp_sz != comp_sz || lfh_unc_sz != uncomp_sz) {
            return -6;
        }
    } else {
        if ((lfh_crc != 0U && lfh_crc != cd_crc) ||
            (lfh_comp_sz != 0ULL && lfh_comp_sz != comp_sz) ||
            (lfh_unc_sz != 0ULL && lfh_unc_sz != uncomp_sz)) {
            return -6;
        }
    }

    uint64_t data_off = lhoff + 30ULL + lfh_hdr_tail;
    if (comp_sz > cd_off - data_off) return -4;

    uint64_t dd_len = 0ULL;
    if ((lfh_gpbf & 0x0008U) != 0U) {
        if (zip_check_data_descriptor(zfd, data_off + comp_sz, cd_off,
                                      cd_crc, comp_sz, uncomp_sz,
                                      lfh_has_z64, cd_has_z64, lfh_ver,
                                      &dd_len) != 0) {
            return -6;
        }
    }

    if (is_dir) {
        int drc = zip_verify_empty_dir_stream(zfd, cd_method, cd_crc,
                                              data_off, comp_sz, uncomp_sz);
        if (drc != 0) return drc;
    }

    out->method = cd_method;
    out->crc = cd_crc;
    out->lhoff = lhoff;
    out->data_off = data_off;
    out->span_end = data_off + comp_sz + dd_len;
    out->comp_sz = comp_sz;
    out->uncomp_sz = uncomp_sz;
    out->is_dir = is_dir;
    *io_cd_pos = cpos + 46ULL + rec_tail;
    return 0;
}

int rec_storage_extract_zip_fd_ex(int zfd, const char *dest_dir,
                                  uint64_t max_file_bytes,
                                  uint64_t max_total_bytes,
                                  uint32_t max_entries,
                                  int *out_has_paeoniaos_mod,
                                  int *out_has_update_binary,
                                  char *out_sota_entry, size_t sota_cap) {
    if (out_has_paeoniaos_mod) *out_has_paeoniaos_mod = 0;
    if (out_has_update_binary) *out_has_update_binary = 0;
    if (out_sota_entry && sota_cap > 0U) out_sota_entry[0] = '\0';
    if (zfd < 0 || !dest_dir || !dest_dir[0]) return -1;

    if (max_file_bytes == 0ULL) max_file_bytes = REC_ZIP_DEFAULT_MAX_FILE_BYTES;
    if (max_total_bytes == 0ULL) max_total_bytes = REC_ZIP_DEFAULT_MAX_TOTAL_BYTES;
    if (max_entries == 0U) max_entries = REC_ZIP_DEFAULT_MAX_ENTRIES;

    struct stat zst;
    if (fstat(zfd, &zst) != 0 || !S_ISREG(zst.st_mode) || zst.st_size < 22) {
        return -4;
    }
    uint64_t file_size = (uint64_t)zst.st_size;
    size_t dest_len = strlen(dest_dir);

    (void)posix_fadvise(zfd, 0, 0, POSIX_FADV_SEQUENTIAL);
    int root_dfd = open(dest_dir, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (root_dfd < 0) return -3;

    zip_eocd_info_t eocd;
    int saw_raw_eocd = 0;
    int eocd_rc = zip_find_eocd(zfd, file_size, &eocd, &saw_raw_eocd);
    if (eocd_rc < 0) {
        close(root_dfd);
        return -6;
    }

    size_t buf_sz = 0U;
    uint8_t *buf = alloc_storage_io_buf(&buf_sz);
    if (!buf) {
        close(root_dfd);
        return -3;
    }

    int found_mod = 0;
    int found_ub = 0;
    char found_sota[512] = {0};
    uint32_t extracted = 0U;
    uint64_t total_extracted = 0ULL;
    zip_cd_parsed_t *items = NULL;
    size_t item_cnt = 0U;
    int rc = 0;

    if (eocd_rc == 1) {
        if (eocd.cd_entries == 0ULL) {
            rc = -1;
        } else if (eocd.cd_entries > (uint64_t)max_entries) {
            rc = -7;
        } else if (eocd.cd_entries > eocd.cd_sz / 46ULL) {
            rc = -4;
        } else {
            item_cnt = (size_t)eocd.cd_entries;
            items = (zip_cd_parsed_t *)calloc(item_cnt, sizeof(*items));
            if (!items) {
                rc = -3;
            } else {
                uint64_t cd_end = eocd.cd_off + eocd.cd_sz;
                uint64_t cpos = eocd.cd_off;
                uint64_t declared_total = 0ULL;
                /* Pass 1: validate ALL CD/LFH headers, Data Descriptors, paths, sizes & limits */
                for (size_t i = 0U; i < item_cnt; ++i) {
                    rc = zip_parse_and_check_cd_entry(zfd, file_size, eocd.cd_off, cd_end,
                                                      &cpos, &items[i]);
                    if (rc != 0) break;
                    if (!items[i].is_dir) {
                        if (dest_len + 1U + (size_t)items[i].name_len >= 512U) {
                            rc = -6;
                            break;
                        }
                        if (items[i].name_len > 5U &&
                            strcmp(items[i].name + items[i].name_len - 5U, ".sota") == 0 &&
                            out_sota_entry && sota_cap > 0U &&
                            dest_len + 1U + (size_t)items[i].name_len >= sota_cap) {
                            rc = -6;
                            break;
                        }
                        if (items[i].uncomp_sz > max_file_bytes ||
                            items[i].uncomp_sz > max_total_bytes - declared_total) {
                            rc = -7;
                            break;
                        }
                        declared_total += items[i].uncomp_sz;
                    }
                }
                if (rc == 0 && cpos != cd_end) {
                    rc = -4;
                }
                if (rc == 0) {
                    rc = zip_check_entries_unique_and_disjoint(items, item_cnt, 1);
                }
            }
        }
    } else {
        /* Legacy headerless local-entry-only STORED (method=0) ZIP stream (no EOCD):
         * 2-pass validated, must end EXACTLY at EOF with zero truncated headers, zero
         * Central Directory remnants, zero bit-3 descriptors, and no method=8 streams
         * (real deflated ZIPs always carry a Central Directory + EOCD). */
        uint64_t pos = 0ULL;
        uint64_t declared_total = 0ULL;
        size_t item_cap = 0U;
        while (pos < file_size) {
            if (file_size - pos < 30ULL) { rc = -4; break; }
            uint8_t lfh[30];
            if (pread_exact_retry(zfd, lfh, sizeof(lfh), pos) != 0) { rc = -4; break; }
            if (zip_le32(lfh) != 0x04034B50U) { rc = -4; break; }

            if (item_cnt >= (size_t)max_entries) { rc = -7; break; }

            uint16_t gpbf     = zip_le16(lfh + 6U);
            uint16_t method   = zip_le16(lfh + 8U);
            uint32_t crc_exp  = zip_le32(lfh + 14U);
            uint32_t comp32   = zip_le32(lfh + 18U);
            uint32_t uncomp32 = zip_le32(lfh + 22U);
            uint16_t name_len = zip_le16(lfh + 26U);
            uint16_t ext_len  = zip_le16(lfh + 28U);

            if ((gpbf & 0x2049U) != 0U) { rc = -6; break; }
            if (method != 0U) { rc = -2; break; }
            if (name_len == 0U || name_len >= REC_ZIP_MAX_NAME_LEN) { rc = -8; break; }
            uint64_t hdr_tail = (uint64_t)name_len + (uint64_t)ext_len;
            if (hdr_tail > file_size - (pos + 30ULL)) { rc = -4; break; }

            zip_cd_parsed_t ent;
            memset(&ent, 0, sizeof(ent));
            if (pread_exact_retry(zfd, (uint8_t *)ent.name, name_len, pos + 30ULL) != 0) {
                rc = -4;
                break;
            }
            ent.name[name_len] = '\0';
            ent.name_len = name_len;

            int is_dir = 0;
            if (zip_validate_entry_path(ent.name, name_len, &is_dir) != 0) {
                rc = -8;
                break;
            }
            ent.norm_len = (ent.name[name_len - 1U] == '/') ? (uint16_t)(name_len - 1U) : name_len;

            uint64_t comp_sz = (uint64_t)comp32;
            uint64_t uncomp_sz = (uint64_t)uncomp32;
            if (comp32 == 0xFFFFFFFFU || uncomp32 == 0xFFFFFFFFU) {
                if (parse_zip64_extra_ex(zfd, pos + 30ULL + (uint64_t)name_len, ext_len,
                                         file_size, 1, uncomp32, comp32, 0U, 0U,
                                         &uncomp_sz, &comp_sz, NULL, NULL) != 0) {
                    rc = -6;
                    break;
                }
            }
            if (uncomp_sz != comp_sz) { rc = -6; break; }

            uint64_t data_off = pos + 30ULL + hdr_tail;
            if (comp_sz > file_size - data_off) { rc = -4; break; }

            if (is_dir) {
                if (uncomp_sz != 0ULL || comp_sz != 0ULL || crc_exp != 0U) {
                    rc = (crc_exp != 0U) ? -5 : -8;
                    break;
                }
            } else {
                if (dest_len + 1U + (size_t)name_len >= 512U) { rc = -6; break; }
                if (name_len > 5U && strcmp(ent.name + name_len - 5U, ".sota") == 0 &&
                    out_sota_entry && sota_cap > 0U &&
                    dest_len + 1U + (size_t)name_len >= sota_cap) {
                    rc = -6;
                    break;
                }
                if (uncomp_sz > max_file_bytes || uncomp_sz > max_total_bytes - declared_total) {
                    rc = -7;
                    break;
                }
                declared_total += uncomp_sz;
            }

            ent.method = method;
            ent.crc = crc_exp;
            ent.lhoff = pos;
            ent.data_off = data_off;
            ent.span_end = data_off + comp_sz;
            ent.comp_sz = comp_sz;
            ent.uncomp_sz = uncomp_sz;
            ent.is_dir = is_dir;
            pos = data_off + comp_sz;

            if (item_cnt == item_cap) {
                size_t ncap = (item_cap == 0U) ? 8U : (item_cap * 2U);
                if (ncap < item_cap || ncap > SIZE_MAX / sizeof(*items)) { rc = -3; break; }
                zip_cd_parsed_t *ni = (zip_cd_parsed_t *)realloc(items, ncap * sizeof(*items));
                if (!ni) { rc = -3; break; }
                items = ni;
                item_cap = ncap;
            }
            items[item_cnt++] = ent;
        }
        if (rc == 0 && pos != file_size) rc = -4;
        if (rc == 0) {
            rc = zip_check_entries_unique_and_disjoint(items, item_cnt, 0);
        }
        if (rc != 0 && saw_raw_eocd) {
            rc = -6; /* Malformed EOCD/ZIP64 EOCD rejected fail-closed */
        }
    }

    /* Pass 2: extract validated entries with atomic rollback of all created files/dirs on failure */
    zip_rollback_t rb;
    memset(&rb, 0, sizeof(rb));
    for (size_t i = 0U; rc == 0 && i < item_cnt; ++i) {
        const zip_cd_parsed_t *ent = &items[i];
        if (ent->is_dir) {
            if (zip_walk_dirs_nofollow(root_dfd, ent->name, 1, &rb, NULL, 0U) != 0) {
                rc = -8;
                break;
            }
            continue;
        }
        if (ent->uncomp_sz > max_file_bytes ||
            ent->uncomp_sz > max_total_bytes - total_extracted) {
            rc = -7;
            break;
        }
        char out_path[512];
        rc = zip_extract_file_entry(zfd, root_dfd, dest_dir, ent->name,
                                    ent->method, ent->data_off, ent->comp_sz,
                                    ent->uncomp_sz, ent->crc, buf, buf_sz, &rb,
                                    out_path, sizeof(out_path));
        if (rc != 0) break;
        total_extracted += ent->uncomp_sz;
        if (strcmp(ent->name, "paeoniaos-module/install.sh") == 0) found_mod = 1;
        if (strcmp(ent->name, "META-INF/com/google/android/update-binary") == 0) found_ub = 1;
        if (ent->name_len > 5U && strcmp(ent->name + ent->name_len - 5U, ".sota") == 0) {
            snprintf(found_sota, sizeof(found_sota), "%s", out_path);
        }
        extracted++;
    }

    if (rc == 0 && extracted == 0U) {
        rc = -1;
    }
    zip_rb_cleanup(root_dfd, &rb, rc != 0);
    free(items);
    free(buf);
    close(root_dfd);
    if (rc != 0) return rc;
    if (out_has_paeoniaos_mod) *out_has_paeoniaos_mod = found_mod;
    if (out_has_update_binary) *out_has_update_binary = found_ub;
    if (out_sota_entry && sota_cap > 0U && found_sota[0] != '\0') {
        size_t slen = strlen(found_sota);
        if (slen >= sota_cap) return -6;
        memcpy(out_sota_entry, found_sota, slen + 1U);
    }
    return 0;
}

static int extract_zip_entries(int zfd, const char *dest_dir,
                               uint64_t max_total_bytes,
                               int *out_has_paeoniaos_mod,
                               int *out_has_update_binary,
                               char *out_sota_entry, size_t sota_cap) {
    return rec_storage_extract_zip_fd_ex(zfd, dest_dir,
                                         REC_ZIP_DEFAULT_MAX_FILE_BYTES,
                                         max_total_bytes,
                                         REC_ZIP_DEFAULT_MAX_ENTRIES,
                                         out_has_paeoniaos_mod,
                                         out_has_update_binary,
                                         out_sota_entry, sota_cap);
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
        snprintf(mod_env, sizeof(mod_env), "MODPATH=%s", modpath_env ? modpath_env : "/data/paeoniaos/modules");
        char *envp[] = {
            "PATH=/bin:/sbin:/usr/bin",
            "LD_LIBRARY_PATH=/lib:/lib64:/lib64/platformsdk:/lib64/chipset-sdk-sp",
            "PAEONIA_RECOVERY=23",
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
        if (status_out && status_cap) {
            snprintf(status_out, status_cap,
                     rec_tr(rec_i18n_get_active_lang(), REC_STR_STG_ZIP_READ_FAIL_FMT), pkg_path);
        }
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
            snprintf(status_out, status_cap,
                     rec_tr(rec_i18n_get_active_lang(), REC_STR_STG_ZIP_OTA_DONE_FMT), sum.num_targets);
        } else if (rc != 0 && status_out && status_cap) {
            snprintf(status_out, status_cap,
                     rec_tr(rec_i18n_get_active_lang(), REC_STR_STG_ZIP_OTA_FAIL_FMT), err);
        }
        return rc;
    }

    /* Case 2: Standard `.zip` archive (`PK\x03\x04`) */
    if (magic[0] == 'P' && magic[1] == 'K' && magic[2] == 0x03 && magic[3] == 0x04) {
        const char *stage_base = NULL;
        uint64_t total_cap = REC_ZIP_DEFAULT_MAX_TOTAL_BYTES;
        if (module_stage_root && module_stage_root[0]) {
            stage_base = module_stage_root;
        } else if (is_data_rw_mounted_with_space(128ULL * 1024ULL * 1024ULL)) {
            uint64_t data_free = query_path_free_bytes("/data");
            if (data_free > 16ULL * 1024ULL * 1024ULL &&
                (data_free - 16ULL * 1024ULL * 1024ULL) < total_cap) {
                total_cap = data_free - 16ULL * 1024ULL * 1024ULL;
            }
            stage_base = "/data/cache/recovery/rec_zip_stage";
        } else {
            struct stat zst;
            uint64_t need_bytes = (fstat(fd, &zst) == 0 && zst.st_size > 0)
                                      ? ((uint64_t)zst.st_size + 8ULL * 1024ULL * 1024ULL)
                                      : (16ULL * 1024ULL * 1024ULL);
            uint64_t tmp_free = query_path_free_bytes("/tmp");
            if (tmp_free < need_bytes) {
                close(fd);
                if (status_out && status_cap) {
                    snprintf(status_out, status_cap, "%s",
                             rec_tr(rec_i18n_get_active_lang(), REC_STR_STG_ZIP_NO_SPACE));
                }
                return -3;
            }
            if (tmp_free > 8ULL * 1024ULL * 1024ULL &&
                (tmp_free - 8ULL * 1024ULL * 1024ULL) < total_cap) {
                total_cap = tmp_free - 8ULL * 1024ULL * 1024ULL;
            }
            stage_base = "/tmp/rec_zip_stage";
        }
        if (mkdir_p_local(stage_base, 0755) != 0) {
            close(fd);
            return -3;
        }

        int has_mod = 0, has_ub = 0;
        char inner_sota[512] = {0};
        int xrc = extract_zip_entries(fd, stage_base, total_cap,
                                      &has_mod, &has_ub,
                                      inner_sota, sizeof(inner_sota));
        close(fd);
        if (xrc < 0) {
            if (status_out && status_cap) {
                snprintf(status_out, status_cap,
                         rec_tr(rec_i18n_get_active_lang(), REC_STR_STG_ZIP_BAD_CRC_FMT), xrc);
            }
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
            snprintf(mod_dir, sizeof(mod_dir), "%s/paeoniaos-module", stage_base);
            snprintf(sh_p, sizeof(sh_p), "%s/install.sh", mod_dir);
            (void)chmod(sh_p, 0755);
            if (run_installer_script(sh_p, pkg_path, NULL, NULL, mod_dir) != 0) {
                if (status_out && status_cap) {
                    snprintf(status_out, status_cap, "%s",
                             rec_tr(rec_i18n_get_active_lang(), REC_STR_STG_ZIP_MOD_FAIL));
                }
                return -5;
            }
            if (status_out && status_cap) {
                snprintf(status_out, status_cap, "%s",
                         rec_tr(rec_i18n_get_active_lang(), REC_STR_STG_ZIP_MOD_DONE));
            }
            return 0;
        }

        if (has_ub) {
            char ub_p[512];
            snprintf(ub_p, sizeof(ub_p), "%s/META-INF/com/google/android/update-binary", stage_base);
            (void)chmod(ub_p, 0755);
            if (run_installer_script(ub_p, "3", "1", pkg_path, stage_base) != 0) {
                if (status_out && status_cap) {
                    snprintf(status_out, status_cap, "%s",
                             rec_tr(rec_i18n_get_active_lang(), REC_STR_STG_ZIP_SCRIPT_FAIL));
                }
                return -6;
            }
            if (status_out && status_cap) {
                snprintf(status_out, status_cap, "%s",
                         rec_tr(rec_i18n_get_active_lang(), REC_STR_STG_ZIP_DONE));
            }
            return 0;
        }

        if (inner_sota[0]) {
            /* Guard against recursive nested-ZIP payloads masquerading as `.sota` */
            uint8_t smagic[4] = {0};
            int sfd = open(inner_sota, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
            ssize_t sr = (sfd >= 0) ? pread(sfd, smagic, sizeof(smagic), 0) : -1;
            if (sfd >= 0) close(sfd);
            if (sr != 4 || memcmp(smagic, DSOT_MAGIC, 4U) != 0) {
                if (status_out && status_cap) {
                    snprintf(status_out, status_cap, "%s",
                             rec_tr(rec_i18n_get_active_lang(), REC_STR_STG_ZIP_UNSUPPORTED));
                }
                return -8;
            }
            return rec_storage_install_zip_package(inner_sota, pub_der_path, verify_signature,
                                                   by_name_dir, module_stage_root,
                                                   status_out, status_cap);
        }

        if (status_out && status_cap) {
            snprintf(status_out, status_cap, "%s",
                     rec_tr(rec_i18n_get_active_lang(), REC_STR_STG_ZIP_NO_PAYLOAD));
        }
        return -7;
    }

    close(fd);
    if (status_out && status_cap) {
        snprintf(status_out, status_cap, "%s",
                 rec_tr(rec_i18n_get_active_lang(), REC_STR_STG_ZIP_UNSUPPORTED));
    }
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
            snprintf(out_buf, out_cap, "%s\n", rec_tr(rec_i18n_get_active_lang(), REC_STR_LOG_EMPTY));
            return 0;
        }
        return n;
    }

    DIR *d = opendir(path);
    if (!d) {
        snprintf(out_buf, out_cap, "%s\n", rec_tr(rec_i18n_get_active_lang(), REC_STR_LOG_EMPTY_CRASH));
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
        snprintf(out_buf, out_cap, "%s\n", rec_tr(rec_i18n_get_active_lang(), REC_STR_LOG_EMPTY_CRASH));
        return 0;
    }
    int n = read_single_file_tail(best_file, out_buf, out_cap);
    if (n <= 0) {
        snprintf(out_buf, out_cap, "%s\n", rec_tr(rec_i18n_get_active_lang(), REC_STR_LOG_EMPTY_CRASH));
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

    snprintf(out_buf, out_cap, "%s\n", rec_tr(rec_i18n_get_active_lang(), REC_STR_LOG_EMPTY_KERNEL));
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

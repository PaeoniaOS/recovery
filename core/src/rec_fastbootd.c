/* SPDX-License-Identifier: Apache-2.0
 * rec_fastbootd.c - 512 MiB High-Speed Userspace Fastbootd + `liblp` Engine
 */
#define _GNU_SOURCE
#include "rec_fastbootd.h"
#include "rec_crypto.h"
#include "rec_ota_engine.h"

#include <errno.h>
#include <fcntl.h>
#include <linux/fs.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

#ifndef BLKZEROOUT
#define BLKZEROOUT _IO(0x12, 127)
#endif

static uint16_t rd_le16(const uint8_t p[2]) {
    return (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8));
}

static uint32_t rd_le32(const uint8_t p[4]) {
    return (uint32_t)p[0] |
           ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) |
           ((uint32_t)p[3] << 24);
}

static void wr_le16(uint8_t p[2], uint16_t v) {
    p[0] = (uint8_t)(v & 0xFFU);
    p[1] = (uint8_t)((v >> 8) & 0xFFU);
}

static void wr_le32(uint8_t p[4], uint32_t v) {
    p[0] = (uint8_t)(v & 0xFFU);
    p[1] = (uint8_t)((v >> 8) & 0xFFU);
    p[2] = (uint8_t)((v >> 16) & 0xFFU);
    p[3] = (uint8_t)((v >> 24) & 0xFFU);
}

static int pwrite_all(int fd, const uint8_t *buf, size_t len, off_t off) {
    size_t sent = 0;
    while (sent < len) {
        ssize_t w = pwrite(fd, buf + sent, len - sent, off + (off_t)sent);
        if (w < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        if (w == 0) return -1;
        sent += (size_t)w;
    }
    return 0;
}

static int pread_all_off(int fd, uint8_t *buf, size_t len, uint64_t off) {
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

static uint8_t *alloc_sparse_io_buf(uint32_t blk_sz, size_t *out_cap) {
    size_t want = 2U * 1024U * 1024U;
    if (blk_sz > want) want = blk_sz;
    want = (want / 4U) * 4U;
    uint8_t *buf = (uint8_t *)malloc(want);
    if (!buf && want > 256U * 1024U) {
        want = (blk_sz > 256U * 1024U) ? blk_sz : (256U * 1024U);
        want = (want / 4U) * 4U;
        buf = (uint8_t *)malloc(want);
    }
    if (!buf) {
        want = blk_sz >= 4U ? blk_sz : 4096U;
        buf = (uint8_t *)malloc(want);
    }
    if (out_cap) *out_cap = buf ? want : 0U;
    return buf;
}

static int write_sparse_fill_range(int target_fd, int is_blk,
                                   uint64_t out_off, uint64_t span_bytes,
                                   const uint8_t pat[4],
                                   uint8_t *io_buf, size_t io_cap,
                                   int need_crc, uint32_t *io_crc) {
    if (span_bytes == 0ULL) return 0;
    int is_zero = (pat[0] == 0U && pat[1] == 0U && pat[2] == 0U && pat[3] == 0U);
    size_t prep = (span_bytes < (uint64_t)io_cap) ? (size_t)span_bytes : io_cap;
    prep = (prep / 4U) * 4U;
    if (prep == 0U) return -1;

    if (is_zero) {
        memset(io_buf, 0, prep);
    } else {
        memcpy(io_buf, pat, 4U);
        size_t filled = 4U;
        while (filled < prep) {
            size_t copy = (prep - filled < filled) ? (prep - filled) : filled;
            memcpy(io_buf + filled, io_buf, copy);
            filled += copy;
        }
    }

    int zeroed_by_ioctl = 0;
    if (is_zero && is_blk && span_bytes >= 4096ULL &&
        (out_off % 4096ULL) == 0ULL && (span_bytes % 4096ULL) == 0ULL) {
        uint64_t range[2] = { out_off, span_bytes };
        if (ioctl(target_fd, BLKZEROOUT, range) == 0) {
            zeroed_by_ioctl = 1;
        }
    }

    uint64_t rem = span_bytes;
    uint64_t cur = out_off;
    while (rem > 0ULL) {
        size_t step = (rem < (uint64_t)prep) ? (size_t)rem : prep;
        if (!zeroed_by_ioctl) {
            if (pwrite_all(target_fd, io_buf, step, (off_t)cur) != 0) {
                return -1;
            }
        }
        if (need_crc && io_crc) {
            *io_crc = rec_crc32_update(*io_crc, io_buf, step);
        }
        cur += (uint64_t)step;
        rem -= (uint64_t)step;
    }
    return 0;
}

static void update_crc_zeros(uint64_t span_bytes, uint8_t *io_buf, size_t io_cap, uint32_t *io_crc) {
    if (span_bytes == 0ULL || !io_buf || io_cap == 0U || !io_crc) return;
    size_t prep = (span_bytes < (uint64_t)io_cap) ? (size_t)span_bytes : io_cap;
    memset(io_buf, 0, prep);
    uint64_t rem = span_bytes;
    while (rem > 0ULL) {
        size_t step = (rem < (uint64_t)prep) ? (size_t)rem : prep;
        *io_crc = rec_crc32_update(*io_crc, io_buf, step);
        rem -= (uint64_t)step;
    }
}

static void push_info(rec_fastbootd_ctx_t *ctx, const char *fmt, ...)
    __attribute__((format(printf, 2, 3)));
static void push_info(rec_fastbootd_ctx_t *ctx, const char *fmt, ...) {
    if (!ctx || ctx->info_count >= FB_MAX_INFO_LINES) return;
    char body[FB_RESP_CAP - 6U];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(body, sizeof(body), fmt, ap);
    va_end(ap);
    snprintf(ctx->info_lines[ctx->info_count++], FB_RESP_CAP, "INFO%s", body);
}

int rec_fastbootd_init(rec_fastbootd_ctx_t *ctx, size_t preferred_dl_cap,
                       const char *by_name_dir, const char *mapper_dir,
                       const char *super_path) {
    if (!ctx) return -1;
    memset(ctx, 0, sizeof(*ctx));

    if (preferred_dl_cap > 0) {
        ctx->dl_buf = (uint8_t *)malloc(preferred_dl_cap);
        if (ctx->dl_buf) ctx->dl_cap = preferred_dl_cap;
    } else {
        /* Try 512 MiB first; automatically step down to 256 MiB -> 128 MiB if RAM is tight */
        static const size_t kLadder[] = {
            (size_t)FB_DL_PRIMARY_BYTES,
            (size_t)FB_DL_FALLBACK_BYTES,
            128U * 1024U * 1024U
        };
        for (size_t i = 0; i < sizeof(kLadder) / sizeof(kLadder[0]); ++i) {
            ctx->dl_buf = (uint8_t *)malloc(kLadder[i]);
            if (ctx->dl_buf) {
                ctx->dl_cap = kLadder[i];
                break;
            }
        }
    }
    if (!ctx->dl_buf) return -2;

    snprintf(ctx->dev_by_name_dir, sizeof(ctx->dev_by_name_dir), "%s",
             (by_name_dir && by_name_dir[0]) ? by_name_dir : "/dev/block/by-name");
    snprintf(ctx->mapper_dir, sizeof(ctx->mapper_dir), "%s",
             (mapper_dir && mapper_dir[0]) ? mapper_dir : "/dev/block/mapper");
    snprintf(ctx->dev_dir, sizeof(ctx->dev_dir), "/dev");
    snprintf(ctx->dm_ctrl_path, sizeof(ctx->dm_ctrl_path), "/dev/mapper/control");
    snprintf(ctx->product_name, sizeof(ctx->product_name), "dijun");
    snprintf(ctx->current_slot, sizeof(ctx->current_slot), "b");
    ctx->lp_slot_idx = 1U;

    if (super_path && super_path[0]) {
        (void)rec_fastbootd_attach_super(ctx, super_path, 1U);
    } else {
        char def_super[320];
        snprintf(def_super, sizeof(def_super), "%s/super", ctx->dev_by_name_dir);
        if (access(def_super, R_OK) == 0) {
            (void)rec_fastbootd_attach_super(ctx, def_super, 1U);
        }
    }
    return 0;
}

void rec_fastbootd_free(rec_fastbootd_ctx_t *ctx) {
    if (!ctx) return;
    free(ctx->dl_buf);
    ctx->dl_buf = NULL;
    ctx->dl_cap = 0;
    ctx->dl_size = 0;
}

int rec_fastbootd_attach_super(rec_fastbootd_ctx_t *ctx, const char *super_path,
                               uint32_t slot_idx) {
    if (!ctx || !super_path || !super_path[0]) return -1;
    snprintf(ctx->super_path, sizeof(ctx->super_path), "%s", super_path);
    ctx->lp_slot_idx = slot_idx;
    char err[128] = "";
    if (rec_lp_parse_super(super_path, slot_idx, &ctx->lp_meta, err, sizeof(err)) != 0) {
        ctx->has_lp_meta = 0;
        return -2;
    }
    ctx->has_lp_meta = 1;
    (void)rec_lp_sync_dm_linear(&ctx->lp_meta, ctx->super_path,
                                ctx->dm_ctrl_path[0] ? ctx->dm_ctrl_path : NULL,
                                ctx->dev_dir, ctx->mapper_dir,
                                ctx->dm_test_hook, ctx->dm_test_ctx, NULL);
    return 0;
}

int rec_fastbootd_is_flash_allowed(const rec_fastbootd_ctx_t *ctx,
                                   const char *part_name, int *out_is_logical) {
    if (out_is_logical) *out_is_logical = 0;
    if (!part_name || part_name[0] == '\0') return 0;
    if (strchr(part_name, '/') != NULL || strstr(part_name, "..") != NULL) return 0;

    /* Ironclad blocklist: GPT, sda..sdg, L2 bootchain, calibration, userdata, and ALL *_a */
    if (ota_is_partition_blacklisted(part_name)) return 0;

    if (strcmp(part_name, "super") == 0) return 1;

    static const char *const kPhysB[] = {
        "boot_b", "init_boot_b", "vendor_boot_b", "recovery_b",
        "dtbo_b", "vbmeta_b", "vbmeta_system_b", "vbmeta_vendor_b"
    };
    for (size_t i = 0; i < sizeof(kPhysB) / sizeof(kPhysB[0]); ++i) {
        if (strcmp(part_name, kPhysB[i]) == 0) return 1;
    }

    static const char *const kLogicalB[] = {
        "system_b", "vendor_b", "sys_prod_b", "chip_prod_b",
        "product_b", "system_ext_b", "odm_b", "anco_hmos_b", "anco_hmos",
        "vendor_dlkm_b", "system_dlkm_b", "odm_dlkm_b",
        "cust_b", "cust", "version_b", "version", "preload_b", "preload", "patch_b", "patch"
    };
    for (size_t i = 0; i < sizeof(kLogicalB) / sizeof(kLogicalB[0]); ++i) {
        if (strcmp(part_name, kLogicalB[i]) == 0) {
            if (out_is_logical) *out_is_logical = 1;
            return 1;
        }
    }

    /* Also permit newly created `_b` dynamic partitions present in `super` metadata */
    if (ctx && ctx->has_lp_meta && rec_lp_find_partition(&ctx->lp_meta, part_name) >= 0) {
        if (out_is_logical) *out_is_logical = 1;
        return 1;
    }
    return 0;
}

static int has_slot_suffix(const char *name) {
    if (!name) return 0;
    size_t n = strlen(name);
    return (n >= 2U && name[n - 2U] == '_' &&
            (name[n - 1U] == 'a' || name[n - 1U] == 'b')) ? 1 : 0;
}

static int is_unslotted_physical(const char *name) {
    if (!name || !name[0]) return 1;
    static const char *const kNoSlot[] = {
        "super", "userdata", "metadata", "misc",
        "persist", "nvdata", "logfs", "frp", "fsc", "fsg"
    };
    for (size_t i = 0; i < sizeof(kNoSlot) / sizeof(kNoSlot[0]); ++i) {
        if (strcmp(name, kNoSlot[i]) == 0) return 1;
    }
    return 0;
}

static int build_slotted_name(const rec_fastbootd_ctx_t *ctx, const char *base,
                              char *out, size_t out_cap) {
    if (!ctx || !base || !base[0] || !out || out_cap < 4U) return -1;
    if (has_slot_suffix(base) || is_unslotted_physical(base)) return -1;
    const char *slot = ctx->current_slot[0] ? ctx->current_slot : "b";
    int n = snprintf(out, out_cap, "%s_%s", base, slot);
    return (n > 0 && (size_t)n < out_cap) ? 0 : -1;
}

static int query_block_or_file_size(const char *path, uint64_t *out_bytes) {
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return -1;
    struct stat st;
    int rc = -1;
    if (fstat(fd, &st) == 0) {
        if (S_ISREG(st.st_mode)) {
            *out_bytes = (uint64_t)st.st_size;
            rc = 0;
        } else if (S_ISBLK(st.st_mode)) {
            uint64_t bsz = 0;
            if (ioctl(fd, BLKGETSIZE64, &bsz) == 0) {
                *out_bytes = bsz;
                rc = 0;
            }
        }
    }
    close(fd);
    return rc;
}

static int get_partition_size_exact(const rec_fastbootd_ctx_t *ctx,
                                    const char *part_name, uint64_t *out_sz) {
    if (!ctx || !part_name || !out_sz) return -1;
    if (ctx->has_lp_meta) {
        int lidx = rec_lp_find_partition(&ctx->lp_meta, part_name);
        if (lidx >= 0) {
            *out_sz = ctx->lp_meta.partitions[lidx].total_bytes;
            return 0;
        }
    }
    char p[512];
    snprintf(p, sizeof(p), "%s/%s", ctx->mapper_dir, part_name);
    if (query_block_or_file_size(p, out_sz) == 0) return 0;
    snprintf(p, sizeof(p), "%s/%s", ctx->dev_by_name_dir, part_name);
    if (query_block_or_file_size(p, out_sz) == 0) return 0;
    return -1;
}

static int get_partition_size_bytes(const rec_fastbootd_ctx_t *ctx,
                                    const char *part_name, uint64_t *out_sz) {
    if (get_partition_size_exact(ctx, part_name, out_sz) == 0) return 0;
    char slotted[96];
    if (build_slotted_name(ctx, part_name, slotted, sizeof(slotted)) == 0) {
        return get_partition_size_exact(ctx, slotted, out_sz);
    }
    return -1;
}

static const char *get_partition_fs_type(const char *part_name) {
    if (!part_name) return "raw";
    if (strcmp(part_name, "userdata") == 0 || strcmp(part_name, "metadata") == 0) {
        return "f2fs";
    }
    if (strncmp(part_name, "system", 6) == 0 || strcmp(part_name, "vendor") == 0 ||
        strncmp(part_name, "vendor_", 7) == 0 ||
        strncmp(part_name, "sys_prod", 8) == 0 || strncmp(part_name, "chip_prod", 9) == 0 ||
        strncmp(part_name, "odm", 3) == 0 || strncmp(part_name, "product", 7) == 0) {
        if (strstr(part_name, "boot") == NULL && strstr(part_name, "vbmeta") == NULL) {
            return "erofs";
        }
    }
    return "raw";
}

int rec_fastbootd_write_image_fd(int target_fd, uint64_t base_offset_bytes,
                                 uint64_t max_target_bytes,
                                 const uint8_t *img, size_t img_len,
                                 uint64_t *out_written_bytes,
                                 char *err_buf, size_t err_cap) {
    if (target_fd < 0 || (!img && img_len > 0)) return -1;
    if (img_len < 28U || rd_le32(img) != FB_SPARSE_HEADER_MAGIC) {
        if (max_target_bytes > 0ULL && (uint64_t)img_len > max_target_bytes) {
            if (err_buf && err_cap > 0) snprintf(err_buf, err_cap, "raw image exceeds partition size");
            return -2;
        }
        if (img_len > 0 && pwrite_all(target_fd, img, img_len, (off_t)base_offset_bytes) != 0) {
            if (err_buf && err_cap > 0) snprintf(err_buf, err_cap, "raw pwrite failed");
            return -2;
        }
        (void)fsync(target_fd);
        if (out_written_bytes) *out_written_bytes = img_len;
        return 0;
    }

    uint16_t major_ver = rd_le16(img + 4);
    uint16_t file_hdr_sz = rd_le16(img + 8);
    uint16_t chunk_hdr_sz = rd_le16(img + 10);
    uint32_t blk_sz = rd_le32(img + 12);
    uint32_t total_blks = rd_le32(img + 16);
    uint32_t total_chunks = rd_le32(img + 20);
    uint32_t hdr_crc = rd_le32(img + 24);

    if (major_ver != 1U || file_hdr_sz < 28U || chunk_hdr_sz < 12U ||
        blk_sz == 0 || (blk_sz % 4096U) != 0 || file_hdr_sz > img_len) {
        if (err_buf && err_cap > 0) snprintf(err_buf, err_cap, "invalid sparse header");
        return -3;
    }

    uint64_t total_span = (uint64_t)total_blks * (uint64_t)blk_sz;
    if (max_target_bytes > 0ULL && total_span > max_target_bytes) {
        if (err_buf && err_cap > 0) snprintf(err_buf, err_cap, "sparse span exceeds partition size");
        return -3;
    }

    int need_crc = (hdr_crc != 0U);
    if (!need_crc) {
        size_t scan = file_hdr_sz;
        for (uint32_t c = 0; c < total_chunks && scan + chunk_hdr_sz <= img_len; ++c) {
            uint16_t ct = rd_le16(img + scan);
            uint32_t tsz = rd_le32(img + scan + 8);
            if (ct == FB_CHUNK_TYPE_CRC32) { need_crc = 1; break; }
            if (tsz < chunk_hdr_sz || tsz > img_len - scan) break;
            scan += tsz;
        }
    }

    size_t pos = file_hdr_sz;
    uint64_t out_off = base_offset_bytes;
    uint64_t written = 0;
    uint32_t seen_blks = 0;
    uint32_t running_crc = 0U;

    struct stat dst_st;
    int is_blk = (fstat(target_fd, &dst_st) == 0 && S_ISBLK(dst_st.st_mode)) ? 1 : 0;

    size_t io_cap = 0U;
    uint8_t *io_buf = alloc_sparse_io_buf(blk_sz, &io_cap);
    if (!io_buf) return -4;

    for (uint32_t c = 0; c < total_chunks; ++c) {
        if (pos + chunk_hdr_sz > img_len) {
            free(io_buf);
            if (err_buf && err_cap > 0) snprintf(err_buf, err_cap, "truncated sparse chunk header");
            return -5;
        }
        const uint8_t *ch = img + pos;
        uint16_t ctype = rd_le16(ch + 0);
        uint32_t cblks = rd_le32(ch + 4);
        uint32_t total_sz = rd_le32(ch + 8);

        if (total_sz < chunk_hdr_sz || total_sz > img_len - pos) {
            free(io_buf);
            if (err_buf && err_cap > 0) snprintf(err_buf, err_cap, "sparse chunk size out of bounds");
            return -6;
        }
        size_t payload_sz = (size_t)total_sz - (size_t)chunk_hdr_sz;
        const uint8_t *payload = ch + chunk_hdr_sz;
        uint64_t span_bytes = (uint64_t)cblks * (uint64_t)blk_sz;

        if (ctype == FB_CHUNK_TYPE_RAW) {
            if (payload_sz != span_bytes) {
                free(io_buf);
                if (err_buf && err_cap > 0) snprintf(err_buf, err_cap, "RAW chunk payload mismatch");
                return -7;
            }
            if (span_bytes > 0 && pwrite_all(target_fd, payload, (size_t)span_bytes, (off_t)out_off) != 0) {
                free(io_buf);
                if (err_buf && err_cap > 0) snprintf(err_buf, err_cap, "RAW chunk write failed");
                return -8;
            }
            if (need_crc && span_bytes > 0) {
                running_crc = rec_crc32_update(running_crc, payload, (size_t)span_bytes);
            }
            out_off += span_bytes;
            written += span_bytes;
            seen_blks += cblks;
        } else if (ctype == FB_CHUNK_TYPE_FILL) {
            if (payload_sz != 4U) {
                free(io_buf);
                if (err_buf && err_cap > 0) snprintf(err_buf, err_cap, "FILL chunk payload != 4");
                return -9;
            }
            if (write_sparse_fill_range(target_fd, is_blk, out_off, span_bytes,
                                        payload, io_buf, io_cap, need_crc, &running_crc) != 0) {
                free(io_buf);
                if (err_buf && err_cap > 0) snprintf(err_buf, err_cap, "FILL chunk write failed");
                return -10;
            }
            out_off += span_bytes;
            written += span_bytes;
            seen_blks += cblks;
        } else if (ctype == FB_CHUNK_TYPE_DONT_CARE) {
            if (need_crc && span_bytes > 0ULL) {
                update_crc_zeros(span_bytes, io_buf, io_cap, &running_crc);
            }
            out_off += span_bytes;
            seen_blks += cblks;
        } else if (ctype == FB_CHUNK_TYPE_CRC32) {
            if (payload_sz != 4U) {
                free(io_buf);
                return -11;
            }
            uint32_t expected_crc = rd_le32(payload);
            if (expected_crc != running_crc) {
                free(io_buf);
                if (err_buf && err_cap > 0) snprintf(err_buf, err_cap, "sparse CRC32 mismatch");
                return -11;
            }
        } else {
            free(io_buf);
            if (err_buf && err_cap > 0) snprintf(err_buf, err_cap, "unknown sparse chunk type");
            return -12;
        }
        pos += total_sz;
    }

    free(io_buf);
    if (seen_blks != total_blks) {
        if (err_buf && err_cap > 0) snprintf(err_buf, err_cap, "sparse total_blks mismatch");
        return -13;
    }
    struct stat target_st;
    if (fstat(target_fd, &target_st) == 0 && S_ISREG(target_st.st_mode) &&
        (uint64_t)target_st.st_size < base_offset_bytes + total_span) {
        (void)ftruncate(target_fd, (off_t)(base_offset_bytes + total_span));
    }
    (void)fsync(target_fd);
    if (out_written_bytes) *out_written_bytes = written;
    return 0;
}

int rec_fastbootd_write_sparse_stream_fd(int src_fd, uint64_t src_size,
                                         int target_fd, uint64_t base_offset_bytes,
                                         uint64_t max_target_bytes,
                                         uint64_t *out_written_bytes,
                                         char *err_buf, size_t err_cap) {
    if (out_written_bytes) *out_written_bytes = 0ULL;
    if (src_fd < 0 || target_fd < 0 || src_size < 28ULL) {
        if (err_buf && err_cap > 0) snprintf(err_buf, err_cap, "invalid sparse stream arguments");
        return -1;
    }

    uint8_t hdr[28];
    if (pread_all_off(src_fd, hdr, sizeof(hdr), 0ULL) != 0 ||
        rd_le32(hdr) != FB_SPARSE_HEADER_MAGIC) {
        if (err_buf && err_cap > 0) snprintf(err_buf, err_cap, "invalid sparse magic");
        return -3;
    }

    uint16_t major_ver    = rd_le16(hdr + 4);
    uint16_t file_hdr_sz  = rd_le16(hdr + 8);
    uint16_t chunk_hdr_sz = rd_le16(hdr + 10);
    uint32_t blk_sz       = rd_le32(hdr + 12);
    uint32_t total_blks   = rd_le32(hdr + 16);
    uint32_t total_chunks = rd_le32(hdr + 20);
    uint32_t hdr_crc      = rd_le32(hdr + 24);

    if (major_ver != 1U || file_hdr_sz < 28U || chunk_hdr_sz < 12U ||
        blk_sz == 0U || (blk_sz % 4096U) != 0U || (uint64_t)file_hdr_sz > src_size) {
        if (err_buf && err_cap > 0) snprintf(err_buf, err_cap, "invalid sparse header");
        return -3;
    }

    uint64_t total_span = (uint64_t)total_blks * (uint64_t)blk_sz;
    if (max_target_bytes > 0ULL && total_span > max_target_bytes) {
        if (err_buf && err_cap > 0) snprintf(err_buf, err_cap, "sparse span exceeds partition size");
        return -3;
    }

    /* Fast header-only pre-scan (12B per chunk) to detect trailing CRC32 chunk without reading payloads */
    int need_crc = (hdr_crc != 0U);
    if (!need_crc) {
        uint64_t scan = (uint64_t)file_hdr_sz;
        for (uint32_t c = 0U; c < total_chunks && scan + (uint64_t)chunk_hdr_sz <= src_size; ++c) {
            uint8_t ch[12];
            if (pread_all_off(src_fd, ch, sizeof(ch), scan) != 0) break;
            uint16_t ct = rd_le16(ch + 0);
            uint32_t tsz = rd_le32(ch + 8);
            if (ct == FB_CHUNK_TYPE_CRC32) { need_crc = 1; break; }
            if (tsz < chunk_hdr_sz || (uint64_t)tsz > src_size - scan) break;
            scan += (uint64_t)tsz;
        }
    }

    (void)posix_fadvise(src_fd, 0, 0, POSIX_FADV_SEQUENTIAL);
    struct stat dst_st;
    int is_blk = (fstat(target_fd, &dst_st) == 0 && S_ISBLK(dst_st.st_mode)) ? 1 : 0;

    size_t io_cap = 0U;
    uint8_t *io_buf = alloc_sparse_io_buf(blk_sz, &io_cap);
    if (!io_buf) return -4;

    uint64_t pos = (uint64_t)file_hdr_sz;
    uint64_t out_off = base_offset_bytes;
    uint64_t written = 0ULL;
    uint32_t seen_blks = 0U;
    uint32_t running_crc = 0U;

    for (uint32_t c = 0U; c < total_chunks; ++c) {
        if (pos + (uint64_t)chunk_hdr_sz > src_size) {
            free(io_buf);
            if (err_buf && err_cap > 0) snprintf(err_buf, err_cap, "truncated sparse chunk header");
            return -5;
        }
        uint8_t ch[12];
        if (pread_all_off(src_fd, ch, sizeof(ch), pos) != 0) {
            free(io_buf);
            if (err_buf && err_cap > 0) snprintf(err_buf, err_cap, "sparse chunk header read failed");
            return -5;
        }
        uint16_t ctype    = rd_le16(ch + 0);
        uint32_t cblks    = rd_le32(ch + 4);
        uint32_t total_sz = rd_le32(ch + 8);

        if (total_sz < chunk_hdr_sz || (uint64_t)total_sz > src_size - pos) {
            free(io_buf);
            if (err_buf && err_cap > 0) snprintf(err_buf, err_cap, "sparse chunk size out of bounds");
            return -6;
        }
        uint64_t payload_off = pos + (uint64_t)chunk_hdr_sz;
        uint64_t payload_sz  = (uint64_t)total_sz - (uint64_t)chunk_hdr_sz;
        uint64_t span_bytes  = (uint64_t)cblks * (uint64_t)blk_sz;

        if (ctype == FB_CHUNK_TYPE_RAW) {
            if (payload_sz != span_bytes) {
                free(io_buf);
                if (err_buf && err_cap > 0) snprintf(err_buf, err_cap, "RAW chunk payload mismatch");
                return -7;
            }
            uint64_t rem = span_bytes;
            uint64_t s_cur = payload_off;
            while (rem > 0ULL) {
                size_t step = (rem < (uint64_t)io_cap) ? (size_t)rem : io_cap;
                if (pread_all_off(src_fd, io_buf, step, s_cur) != 0) {
                    free(io_buf);
                    if (err_buf && err_cap > 0) snprintf(err_buf, err_cap, "RAW chunk read failed");
                    return -8;
                }
                if (pwrite_all(target_fd, io_buf, step, (off_t)out_off) != 0) {
                    free(io_buf);
                    if (err_buf && err_cap > 0) snprintf(err_buf, err_cap, "RAW chunk write failed");
                    return -8;
                }
                if (need_crc) {
                    running_crc = rec_crc32_update(running_crc, io_buf, step);
                }
                s_cur += (uint64_t)step;
                out_off += (uint64_t)step;
                written += (uint64_t)step;
                rem -= (uint64_t)step;
            }
            seen_blks += cblks;
        } else if (ctype == FB_CHUNK_TYPE_FILL) {
            if (payload_sz != 4ULL) {
                free(io_buf);
                if (err_buf && err_cap > 0) snprintf(err_buf, err_cap, "FILL chunk payload != 4");
                return -9;
            }
            uint8_t pat[4];
            if (pread_all_off(src_fd, pat, 4U, payload_off) != 0 ||
                write_sparse_fill_range(target_fd, is_blk, out_off, span_bytes,
                                        pat, io_buf, io_cap, need_crc, &running_crc) != 0) {
                free(io_buf);
                if (err_buf && err_cap > 0) snprintf(err_buf, err_cap, "FILL chunk write failed");
                return -10;
            }
            out_off += span_bytes;
            written += span_bytes;
            seen_blks += cblks;
        } else if (ctype == FB_CHUNK_TYPE_DONT_CARE) {
            if (need_crc && span_bytes > 0ULL) {
                update_crc_zeros(span_bytes, io_buf, io_cap, &running_crc);
            }
            out_off += span_bytes;
            seen_blks += cblks;
        } else if (ctype == FB_CHUNK_TYPE_CRC32) {
            if (payload_sz != 4ULL) {
                free(io_buf);
                return -11;
            }
            uint8_t crc_raw[4];
            if (pread_all_off(src_fd, crc_raw, 4U, payload_off) != 0 ||
                rd_le32(crc_raw) != running_crc) {
                free(io_buf);
                if (err_buf && err_cap > 0) snprintf(err_buf, err_cap, "sparse CRC32 mismatch");
                return -11;
            }
        } else {
            free(io_buf);
            if (err_buf && err_cap > 0) snprintf(err_buf, err_cap, "unknown sparse chunk type");
            return -12;
        }
        pos += (uint64_t)total_sz;
    }

    free(io_buf);
    if (seen_blks != total_blks) {
        if (err_buf && err_cap > 0) snprintf(err_buf, err_cap, "sparse total_blks mismatch");
        return -13;
    }
    struct stat target_st;
    if (fstat(target_fd, &target_st) == 0 && S_ISREG(target_st.st_mode) &&
        (uint64_t)target_st.st_size < base_offset_bytes + total_span) {
        (void)ftruncate(target_fd, (off_t)(base_offset_bytes + total_span));
    }
    (void)fsync(target_fd);
    if (out_written_bytes) *out_written_bytes = written;
    return 0;
}

int rec_fastbootd_handle_cmd(rec_fastbootd_ctx_t *ctx, const char *cmd,
                             char resp_out[FB_RESP_CAP]) {
    if (!ctx || !cmd || !resp_out) return -1;
    resp_out[0] = '\0';
    ctx->info_count = 0U;

    if (strncmp(cmd, "getvar:", 7) == 0) {
        const char *var = cmd + 7;
        if (strcmp(var, "all") == 0) {
            push_info(ctx, "version:0.4");
            push_info(ctx, "is-userspace:yes");
            push_info(ctx, "product:%s", ctx->product_name);
            push_info(ctx, "current-slot:%s", ctx->current_slot);
            push_info(ctx, "slot-count:2");
            push_info(ctx, "super-partition-name:super");
            push_info(ctx, "max-download-size:0x%08zx", ctx->dl_cap);
            static const char *const kReportParts[] = {
                "super", "boot_b", "init_boot_b", "vendor_boot_b",
                "recovery_b", "dtbo_b", "vbmeta_b", "userdata"
            };
            for (size_t i = 0; i < sizeof(kReportParts) / sizeof(kReportParts[0]); ++i) {
                uint64_t psz = 0;
                if (get_partition_size_bytes(ctx, kReportParts[i], &psz) == 0) {
                    push_info(ctx, "partition-size:%s:0x%llx",
                              kReportParts[i], (unsigned long long)psz);
                }
                push_info(ctx, "partition-type:%s:%s",
                          kReportParts[i], get_partition_fs_type(kReportParts[i]));
                push_info(ctx, "is-logical:%s:no", kReportParts[i]);
            }
            if (ctx->has_lp_meta) {
                for (uint32_t p = 0; p < ctx->lp_meta.num_partitions; ++p) {
                    const rec_lp_partition_t *lp = &ctx->lp_meta.partitions[p];
                    push_info(ctx, "partition-size:%s:0x%llx",
                              lp->name, (unsigned long long)lp->total_bytes);
                    push_info(ctx, "partition-type:%s:%s",
                              lp->name, get_partition_fs_type(lp->name));
                    push_info(ctx, "is-logical:%s:yes", lp->name);
                }
            }
            snprintf(resp_out, FB_RESP_CAP, "OKAY");
            return 0;
        }
        if (strcmp(var, "product") == 0) {
            snprintf(resp_out, FB_RESP_CAP, "OKAY%s", ctx->product_name);
        } else if (strcmp(var, "is-userspace") == 0) {
            snprintf(resp_out, FB_RESP_CAP, "OKAYyes");
        } else if (strcmp(var, "current-slot") == 0) {
            snprintf(resp_out, FB_RESP_CAP, "OKAY%s", ctx->current_slot);
        } else if (strcmp(var, "slot-count") == 0) {
            snprintf(resp_out, FB_RESP_CAP, "OKAY2");
        } else if (strcmp(var, "version") == 0) {
            snprintf(resp_out, FB_RESP_CAP, "OKAY0.4");
        } else if (strcmp(var, "super-partition-name") == 0) {
            snprintf(resp_out, FB_RESP_CAP, "OKAYsuper");
        } else if (strcmp(var, "max-download-size") == 0) {
            snprintf(resp_out, FB_RESP_CAP, "OKAY0x%08zx", ctx->dl_cap);
        } else if (strcmp(var, "battery-soc-ok") == 0) {
            int ok = (!ctx->battery_valid || ctx->battery_pct >= 15) ? 1 : 0;
            snprintf(resp_out, FB_RESP_CAP, "OKAY%s", ok ? "yes" : "no");
        } else if (strcmp(var, "unlocked") == 0) {
            snprintf(resp_out, FB_RESP_CAP, "OKAYyes");
        } else if (strncmp(var, "partition-size:", 15) == 0) {
            uint64_t psz = 0;
            if (get_partition_size_bytes(ctx, var + 15, &psz) != 0) {
                snprintf(resp_out, FB_RESP_CAP, "FAILPartition not found");
                return -1;
            }
            snprintf(resp_out, FB_RESP_CAP, "OKAY0x%llx", (unsigned long long)psz);
        } else if (strncmp(var, "partition-type:", 15) == 0) {
            snprintf(resp_out, FB_RESP_CAP, "OKAY%s", get_partition_fs_type(var + 15));
        } else if (strncmp(var, "is-logical:", 11) == 0) {
            const char *pname = var + 11;
            int is_log = 0;
            if (ctx->has_lp_meta && rec_lp_find_partition(&ctx->lp_meta, pname) >= 0) {
                is_log = 1;
            } else {
                (void)rec_fastbootd_is_flash_allowed(ctx, pname, &is_log);
            }
            if (!is_log) {
                char slotted[96];
                if (build_slotted_name(ctx, pname, slotted, sizeof(slotted)) == 0) {
                    if (ctx->has_lp_meta && rec_lp_find_partition(&ctx->lp_meta, slotted) >= 0) {
                        is_log = 1;
                    } else {
                        (void)rec_fastbootd_is_flash_allowed(ctx, slotted, &is_log);
                    }
                }
            }
            snprintf(resp_out, FB_RESP_CAP, "OKAY%s", is_log ? "yes" : "no");
        } else if (strncmp(var, "has-slot:", 9) == 0) {
            const char *base = var + 9;
            int has_sl = 0;
            if (has_slot_suffix(base) || is_unslotted_physical(base)) {
                /* Already carries _a/_b or is unslotted physical: NEVER let host double-append! */
                has_sl = 0;
            } else {
                char cand_a[96], cand_b[96];
                snprintf(cand_a, sizeof(cand_a), "%s_a", base);
                snprintf(cand_b, sizeof(cand_b), "%s_b", base);
                if (ctx->has_lp_meta &&
                    (rec_lp_find_partition(&ctx->lp_meta, cand_b) >= 0 ||
                     rec_lp_find_partition(&ctx->lp_meta, cand_a) >= 0)) {
                    has_sl = 1;
                } else if (ctx->has_lp_meta && rec_lp_find_partition(&ctx->lp_meta, base) >= 0) {
                    has_sl = 0;
                } else {
                    static const char *const kUnslottedLogical[] = {
                        "anco_hmos", "cust", "version", "preload", "patch"
                    };
                    int unslotted = 0;
                    for (size_t i = 0; i < sizeof(kUnslottedLogical) / sizeof(kUnslottedLogical[0]); ++i) {
                        if (strcmp(base, kUnslottedLogical[i]) == 0) {
                            unslotted = 1;
                            break;
                        }
                    }
                    has_sl = unslotted ? 0 : 1;
                }
            }
            snprintf(resp_out, FB_RESP_CAP, "OKAY%s", has_sl ? "yes" : "no");
        } else {
            snprintf(resp_out, FB_RESP_CAP, "FAILUnknown variable");
            return -1;
        }
        return 0;
    }

    if (strncmp(cmd, "download:", 9) == 0) {
        const char *hex = cmd + 9;
        if (strlen(hex) != 8U) {
            snprintf(resp_out, FB_RESP_CAP, "FAILMalformed download size");
            return -1;
        }
        char *endp = NULL;
        unsigned long sz = strtoul(hex, &endp, 16);
        if (!endp || *endp != '\0' || sz == 0 || sz > ctx->dl_cap) {
            snprintf(resp_out, FB_RESP_CAP, "FAILDownload size exceeds buffer");
            return -1;
        }
        ctx->dl_size = 0;
        ctx->pending_dl_expect = (size_t)sz;
        snprintf(resp_out, FB_RESP_CAP, "DATA%08lx", sz);
        return 0;
    }

    if (strncmp(cmd, "flash:", 6) == 0) {
        const char *part_req = cmd + 6;
        char resolved_part[96];
        const char *part = part_req;
        int is_logical = 0;
        if (!rec_fastbootd_is_flash_allowed(ctx, part, &is_logical)) {
            if (!ota_is_partition_blacklisted(part_req) &&
                build_slotted_name(ctx, part_req, resolved_part, sizeof(resolved_part)) == 0 &&
                rec_fastbootd_is_flash_allowed(ctx, resolved_part, &is_logical)) {
                part = resolved_part;
            } else {
                ctx->flash_blocked_count++;
                snprintf(resp_out, FB_RESP_CAP, "FAILBlocked by Sovereign Partition Guard");
                return -2;
            }
        }
        if (ctx->dl_size == 0 || ctx->pending_dl_expect != 0) {
            snprintf(resp_out, FB_RESP_CAP, "FAILNo downloaded image ready");
            return -3;
        }
        if (ctx->battery_valid && ctx->battery_pct < 15 &&
            (strcmp(part, "super") == 0 || ctx->dl_size > 32U * 1024U * 1024U)) {
            ctx->flash_blocked_count++;
            snprintf(resp_out, FB_RESP_CAP, "FAILLow battery (<15%%), charge before large flash");
            return -6;
        }

        char target_path[512];
        snprintf(target_path, sizeof(target_path), "%s/%s",
                 is_logical ? ctx->mapper_dir : ctx->dev_by_name_dir, part);

        /* Tear down active dm-linear mappings BEFORE overwriting super block device */
        if (strcmp(part, "super") == 0) {
            uint32_t removed = 0U;
            (void)rec_lp_teardown_dm_devices(ctx->has_lp_meta ? &ctx->lp_meta : NULL,
                                             ctx->dm_ctrl_path[0] ? ctx->dm_ctrl_path : NULL,
                                             ctx->mapper_dir,
                                             ctx->dm_teardown_hook, ctx->dm_test_ctx,
                                             &removed);
            ctx->has_lp_meta = 0;
            ctx->super_dm_teardowns++;
        }

        int fd = open(target_path, O_WRONLY | O_CLOEXEC);
        uint64_t base_off = 0ULL;
        uint64_t max_bytes = 0ULL;

        /* If mapper node is absent in host test / non-dm mode, write directly to super extent! */
        if (fd < 0 && is_logical && ctx->has_lp_meta && ctx->super_path[0]) {
            int lidx = rec_lp_find_partition(&ctx->lp_meta, part);
            if (lidx >= 0 && ctx->lp_meta.partitions[lidx].num_extents == 1U) {
                const rec_lp_extent_t *ex =
                    &ctx->lp_meta.extents[ctx->lp_meta.partitions[lidx].first_extent_index];
                fd = open(ctx->super_path, O_WRONLY | O_CLOEXEC);
                base_off = ex->target_data * LP_SECTOR_BYTES;
                max_bytes = ctx->lp_meta.partitions[lidx].total_bytes;
            }
        }
        if (fd < 0) {
            snprintf(resp_out, FB_RESP_CAP, "FAILCannot open target block device");
            return -4;
        }

        char err[64] = "";
        uint64_t wr = 0;
        int wrc = rec_fastbootd_write_image_fd(fd, base_off, max_bytes,
                                               ctx->dl_buf, ctx->dl_size,
                                               &wr, err, sizeof(err));
        close(fd);
        if (wrc != 0) {
            snprintf(resp_out, FB_RESP_CAP, "FAILFlash error: %s", err[0] ? err : "io");
            return -5;
        }

        /* Refresh super metadata & dm-linear mappings automatically after flashing super */
        if (strcmp(part, "super") == 0) {
            (void)rec_fastbootd_attach_super(ctx, target_path, ctx->lp_slot_idx);
        }

        ctx->total_flashed_bytes += wr;
        ctx->flash_ok_count++;
        snprintf(resp_out, FB_RESP_CAP, "OKAY");
        return 0;
    }

    if (strncmp(cmd, "create-logical-partition:", 25) == 0) {
        if (!ctx->has_lp_meta || !ctx->super_path[0]) {
            snprintf(resp_out, FB_RESP_CAP, "FAILSuper metadata unavailable");
            return -1;
        }
        char buf[128];
        snprintf(buf, sizeof(buf), "%s", cmd + 25);
        char *colon = strchr(buf, ':');
        if (!colon) {
            snprintf(resp_out, FB_RESP_CAP, "FAILMalformed create-logical-partition");
            return -1;
        }
        *colon = '\0';
        char *endp = NULL;
        unsigned long long sz = strtoull(colon + 1, &endp, 0);
        if (!endp || *endp != '\0') {
            snprintf(resp_out, FB_RESP_CAP, "FAILInvalid size");
            return -1;
        }
        char err[80] = "";
        if (rec_lp_create_partition(&ctx->lp_meta, buf, (uint64_t)sz, err, sizeof(err)) != 0 ||
            rec_lp_write_super_slot(ctx->super_path, ctx->lp_slot_idx, &ctx->lp_meta,
                                    err, sizeof(err)) != 0) {
            snprintf(resp_out, FB_RESP_CAP, "FAIL%s", err[0] ? err : "create failed");
            return -2;
        }
        (void)rec_lp_sync_dm_linear(&ctx->lp_meta, ctx->super_path,
                                    ctx->dm_ctrl_path[0] ? ctx->dm_ctrl_path : NULL,
                                    ctx->dev_dir, ctx->mapper_dir,
                                    ctx->dm_test_hook, ctx->dm_test_ctx, NULL);
        snprintf(resp_out, FB_RESP_CAP, "OKAY");
        return 0;
    }

    if (strncmp(cmd, "delete-logical-partition:", 25) == 0) {
        if (!ctx->has_lp_meta || !ctx->super_path[0]) {
            snprintf(resp_out, FB_RESP_CAP, "FAILSuper metadata unavailable");
            return -1;
        }
        const char *pname = cmd + 25;
        char resolved_del[96];
        if (rec_lp_find_partition(&ctx->lp_meta, pname) < 0 &&
            build_slotted_name(ctx, pname, resolved_del, sizeof(resolved_del)) == 0 &&
            rec_lp_find_partition(&ctx->lp_meta, resolved_del) >= 0) {
            pname = resolved_del;
        }
        char err[80] = "";
        if (rec_lp_delete_partition(&ctx->lp_meta, pname, err, sizeof(err)) != 0 ||
            rec_lp_write_super_slot(ctx->super_path, ctx->lp_slot_idx, &ctx->lp_meta,
                                    err, sizeof(err)) != 0) {
            snprintf(resp_out, FB_RESP_CAP, "FAIL%s", err[0] ? err : "delete failed");
            return -2;
        }
        char mlink[512];
        snprintf(mlink, sizeof(mlink), "%s/%s", ctx->mapper_dir, pname);
        (void)unlink(mlink);
        snprintf(resp_out, FB_RESP_CAP, "OKAY");
        return 0;
    }

    if (strncmp(cmd, "resize-logical-partition:", 25) == 0) {
        if (!ctx->has_lp_meta || !ctx->super_path[0]) {
            snprintf(resp_out, FB_RESP_CAP, "FAILSuper metadata unavailable");
            return -1;
        }
        char buf[128];
        snprintf(buf, sizeof(buf), "%s", cmd + 25);
        char *colon = strchr(buf, ':');
        if (!colon) {
            snprintf(resp_out, FB_RESP_CAP, "FAILMalformed resize-logical-partition");
            return -1;
        }
        *colon = '\0';
        char *endp = NULL;
        unsigned long long sz = strtoull(colon + 1, &endp, 0);
        if (!endp || *endp != '\0') {
            snprintf(resp_out, FB_RESP_CAP, "FAILInvalid size");
            return -1;
        }
        const char *target_lp = buf;
        char resolved_rsz[96];
        if (rec_lp_find_partition(&ctx->lp_meta, target_lp) < 0 &&
            build_slotted_name(ctx, target_lp, resolved_rsz, sizeof(resolved_rsz)) == 0 &&
            rec_lp_find_partition(&ctx->lp_meta, resolved_rsz) >= 0) {
            target_lp = resolved_rsz;
        }
        char err[80] = "";
        if (rec_lp_resize_partition(&ctx->lp_meta, target_lp, (uint64_t)sz, err, sizeof(err)) != 0 ||
            rec_lp_write_super_slot(ctx->super_path, ctx->lp_slot_idx, &ctx->lp_meta,
                                    err, sizeof(err)) != 0) {
            snprintf(resp_out, FB_RESP_CAP, "FAIL%s", err[0] ? err : "resize failed");
            return -2;
        }
        (void)rec_lp_sync_dm_linear(&ctx->lp_meta, ctx->super_path,
                                    ctx->dm_ctrl_path[0] ? ctx->dm_ctrl_path : NULL,
                                    ctx->dev_dir, ctx->mapper_dir,
                                    ctx->dm_test_hook, ctx->dm_test_ctx, NULL);
        snprintf(resp_out, FB_RESP_CAP, "OKAY");
        return 0;
    }

    if (strcmp(cmd, "reboot") == 0) {
        ctx->request_exit_mode = FB_EXIT_REBOOT_SYSTEM;
        snprintf(resp_out, FB_RESP_CAP, "OKAY");
        return 0;
    }
    if (strcmp(cmd, "reboot-bootloader") == 0) {
        ctx->request_exit_mode = FB_EXIT_REBOOT_BOOTLOADER;
        snprintf(resp_out, FB_RESP_CAP, "OKAY");
        return 0;
    }
    if (strcmp(cmd, "reboot-fastboot") == 0) {
        ctx->request_exit_mode = FB_EXIT_REBOOT_FASTBOOTD;
        snprintf(resp_out, FB_RESP_CAP, "OKAY");
        return 0;
    }
    if (strcmp(cmd, "reboot-recovery") == 0) {
        ctx->request_exit_mode = FB_EXIT_REBOOT_RECOVERY;
        snprintf(resp_out, FB_RESP_CAP, "OKAY");
        return 0;
    }

    snprintf(resp_out, FB_RESP_CAP, "FAILUnsupported command");
    return -1;
}

int rec_fastbootd_feed_download(rec_fastbootd_ctx_t *ctx, const uint8_t *data, size_t len,
                                char resp_out[FB_RESP_CAP]) {
    if (!ctx || (!data && len > 0) || !resp_out) return -1;
    if (ctx->pending_dl_expect == 0 || len > ctx->pending_dl_expect) {
        snprintf(resp_out, FB_RESP_CAP, "FAILUnexpected download chunk");
        return -1;
    }
    memcpy(ctx->dl_buf + ctx->dl_size, data, len);
    ctx->dl_size += len;
    ctx->pending_dl_expect -= len;
    if (ctx->pending_dl_expect == 0) {
        snprintf(resp_out, FB_RESP_CAP, "OKAY");
        return 1;
    }
    resp_out[0] = '\0';
    return 0;
}

size_t rec_fastbootd_build_ffs_descriptors(uint8_t *out_buf, size_t cap) {
    const size_t exact_total = 24U + 23U + 23U + 35U;
    if (!out_buf || cap < exact_total) return 0;
    memset(out_buf, 0, exact_total);

    static const uint8_t kFsBlock[23] = {
        9, 0x04, 0, 0, 2, 0xFF, 0x42, 0x03, 1,
        7, 0x05, 0x81, 0x02, 0x40, 0x00, 0,
        7, 0x05, 0x02, 0x02, 0x40, 0x00, 0
    };
    uint8_t hs_block[23];
    memcpy(hs_block, kFsBlock, sizeof(hs_block));
    hs_block[13] = 0x00; hs_block[14] = 0x02;
    hs_block[20] = 0x00; hs_block[21] = 0x02;

    static const uint8_t kSsBlock[35] = {
        9, 0x04, 0, 0, 2, 0xFF, 0x42, 0x03, 1,
        7, 0x05, 0x81, 0x02, 0x00, 0x04, 0,
        6, 0x30, 0x0F, 0x00, 0x00, 0x00,
        7, 0x05, 0x02, 0x02, 0x00, 0x04, 0,
        6, 0x30, 0x0F, 0x00, 0x00, 0x00
    };

    wr_le32(out_buf + 0, 3U);
    wr_le32(out_buf + 4, (uint32_t)exact_total);
    wr_le32(out_buf + 8, 0x07U);
    wr_le32(out_buf + 12, 3U);
    wr_le32(out_buf + 16, 3U);
    wr_le32(out_buf + 20, 5U);
    memcpy(out_buf + 24U, kFsBlock, 23U);
    memcpy(out_buf + 47U, hs_block, 23U);
    memcpy(out_buf + 70U, kSsBlock, 35U);
    return exact_total;
}

size_t rec_fastbootd_build_ffs_strings(uint8_t *out_buf, size_t cap) {
    static const char kIfaceStr[] = "fastbootd";
    const size_t str_bytes = sizeof(kIfaceStr);
    const size_t total = 16U + 2U + str_bytes;
    if (!out_buf || cap < total) return 0;
    wr_le32(out_buf + 0, 2U);
    wr_le32(out_buf + 4, (uint32_t)total);
    wr_le32(out_buf + 8, 1U);
    wr_le32(out_buf + 12, 1U);
    wr_le16(out_buf + 16, 0x0409U);
    memcpy(out_buf + 18, kIfaceStr, str_bytes);
    return total;
}

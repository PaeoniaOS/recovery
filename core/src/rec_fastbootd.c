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

static int get_partition_size_bytes(const rec_fastbootd_ctx_t *ctx,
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

static const char *get_partition_fs_type(const char *part_name) {
    if (!part_name) return "raw";
    if (strcmp(part_name, "userdata") == 0 || strcmp(part_name, "metadata") == 0) {
        return "f2fs";
    }
    if (strncmp(part_name, "system", 6) == 0 || strncmp(part_name, "vendor_", 7) == 0 ||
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

    uint8_t *fill_buf = (uint8_t *)malloc(blk_sz);
    if (!fill_buf) return -4;

    for (uint32_t c = 0; c < total_chunks; ++c) {
        if (pos + chunk_hdr_sz > img_len) {
            free(fill_buf);
            if (err_buf && err_cap > 0) snprintf(err_buf, err_cap, "truncated sparse chunk header");
            return -5;
        }
        const uint8_t *ch = img + pos;
        uint16_t ctype = rd_le16(ch + 0);
        uint32_t cblks = rd_le32(ch + 4);
        uint32_t total_sz = rd_le32(ch + 8);

        if (total_sz < chunk_hdr_sz || total_sz > img_len - pos) {
            free(fill_buf);
            if (err_buf && err_cap > 0) snprintf(err_buf, err_cap, "sparse chunk size out of bounds");
            return -6;
        }
        size_t payload_sz = (size_t)total_sz - (size_t)chunk_hdr_sz;
        const uint8_t *payload = ch + chunk_hdr_sz;
        uint64_t span_bytes = (uint64_t)cblks * (uint64_t)blk_sz;

        if (ctype == FB_CHUNK_TYPE_RAW) {
            if (payload_sz != span_bytes) {
                free(fill_buf);
                if (err_buf && err_cap > 0) snprintf(err_buf, err_cap, "RAW chunk payload mismatch");
                return -7;
            }
            if (span_bytes > 0 && pwrite_all(target_fd, payload, (size_t)span_bytes, (off_t)out_off) != 0) {
                free(fill_buf);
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
                free(fill_buf);
                if (err_buf && err_cap > 0) snprintf(err_buf, err_cap, "FILL chunk payload != 4");
                return -9;
            }
            for (uint32_t off = 0; off < blk_sz; off += 4U) {
                memcpy(fill_buf + off, payload, 4U);
            }
            for (uint32_t b = 0; b < cblks; ++b) {
                if (pwrite_all(target_fd, fill_buf, blk_sz, (off_t)out_off) != 0) {
                    free(fill_buf);
                    if (err_buf && err_cap > 0) snprintf(err_buf, err_cap, "FILL chunk write failed");
                    return -10;
                }
                if (need_crc) {
                    running_crc = rec_crc32_update(running_crc, fill_buf, blk_sz);
                }
                out_off += blk_sz;
                written += blk_sz;
            }
            seen_blks += cblks;
        } else if (ctype == FB_CHUNK_TYPE_DONT_CARE) {
            if (need_crc && cblks > 0) {
                memset(fill_buf, 0, blk_sz);
                for (uint32_t b = 0; b < cblks; ++b) {
                    running_crc = rec_crc32_update(running_crc, fill_buf, blk_sz);
                }
            }
            out_off += span_bytes;
            seen_blks += cblks;
        } else if (ctype == FB_CHUNK_TYPE_CRC32) {
            if (payload_sz != 4U) {
                free(fill_buf);
                return -11;
            }
            uint32_t expected_crc = rd_le32(payload);
            if (expected_crc != running_crc) {
                free(fill_buf);
                if (err_buf && err_cap > 0) snprintf(err_buf, err_cap, "sparse CRC32 mismatch");
                return -11;
            }
        } else {
            free(fill_buf);
            if (err_buf && err_cap > 0) snprintf(err_buf, err_cap, "unknown sparse chunk type");
            return -12;
        }
        pos += total_sz;
    }

    free(fill_buf);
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
            int is_log = 0;
            if (ctx->has_lp_meta && rec_lp_find_partition(&ctx->lp_meta, var + 11) >= 0) {
                is_log = 1;
            } else {
                (void)rec_fastbootd_is_flash_allowed(ctx, var + 11, &is_log);
            }
            snprintf(resp_out, FB_RESP_CAP, "OKAY%s", is_log ? "yes" : "no");
        } else if (strncmp(var, "has-slot:", 9) == 0) {
            const char *base = var + 9;
            int no_slot = (strcmp(base, "super") == 0 || strcmp(base, "userdata") == 0 ||
                           strcmp(base, "metadata") == 0 || strcmp(base, "misc") == 0);
            snprintf(resp_out, FB_RESP_CAP, "OKAY%s", no_slot ? "no" : "yes");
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
        const char *part = cmd + 6;
        int is_logical = 0;
        if (!rec_fastbootd_is_flash_allowed(ctx, part, &is_logical)) {
            ctx->flash_blocked_count++;
            snprintf(resp_out, FB_RESP_CAP, "FAILBlocked by Sovereign Partition Guard");
            return -2;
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
        char err[80] = "";
        if (rec_lp_resize_partition(&ctx->lp_meta, buf, (uint64_t)sz, err, sizeof(err)) != 0 ||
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

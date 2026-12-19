/* SPDX-License-Identifier: Apache-2.0
 * rec_fastbootd.c - 512 MiB High-Speed Userspace Fastbootd + `liblp` Engine
 */
#define _GNU_SOURCE
#include "rec_fastbootd.h"
#include "rec_crypto.h"
#include "rec_ota_engine.h"

#include <ctype.h>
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

#define FB_SPARSE_MAX_BLK_SIZE (64U * 1024U * 1024U)

static int pwrite_all(int fd, const uint8_t *buf, size_t len, off_t off) {
    if (off < 0 || (uint64_t)len > (uint64_t)INT64_MAX - (uint64_t)off) {
        return -1;
    }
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

static uint8_t *alloc_sparse_io_buf(uint32_t blk_sz, size_t *out_cap) {
    (void)blk_sz;
    static const size_t kLadder[] = {
        2U * 1024U * 1024U,
        256U * 1024U,
        4096U
    };
    for (size_t i = 0U; i < sizeof(kLadder) / sizeof(kLadder[0]); ++i) {
        uint8_t *buf = (uint8_t *)malloc(kLadder[i]);
        if (buf) {
            if (out_cap) *out_cap = kLadder[i];
            return buf;
        }
    }
    if (out_cap) *out_cap = 0U;
    return NULL;
}

static int write_sparse_fill_range(int target_fd, int is_blk,
                                   uint64_t out_off, uint64_t span_bytes,
                                   const uint8_t pat[4],
                                   uint8_t *io_buf, size_t io_cap,
                                   int need_crc, uint32_t *io_crc) {
    if (span_bytes == 0ULL) return 0;
    if (out_off > (uint64_t)INT64_MAX || span_bytes > (uint64_t)INT64_MAX - out_off) {
        return -1;
    }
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
    ctx->lp_state_uncertain = 0;
    (void)rec_lp_sync_dm_linear(&ctx->lp_meta, ctx->super_path,
                                ctx->dm_ctrl_path[0] ? ctx->dm_ctrl_path : NULL,
                                ctx->dev_dir, ctx->mapper_dir,
                                ctx->dm_test_hook, ctx->dm_test_ctx, NULL);
    return 0;
}

static int fb_check_lp_not_uncertain(rec_fastbootd_ctx_t *ctx,
                                     char resp_out[FB_RESP_CAP],
                                     const char *op_desc) {
    if (!ctx || !ctx->lp_state_uncertain) return 1;
    ctx->flash_blocked_count++;
    snprintf(resp_out, FB_RESP_CAP,
             "FAILSuper metadata uncertain after unconfirmed rollback; resync before %.32s",
             op_desc ? op_desc : "write");
    return 0;
}

static int fb_write_super_checked(rec_fastbootd_ctx_t *ctx,
                                  const rec_lp_metadata_t *staged,
                                  char *err, size_t err_cap) {
    int wrc = rec_lp_write_super_slot_with_ops(ctx->super_path, ctx->lp_slot_idx,
                                               staged, ctx->lp_io_ops,
                                               err, err_cap);
    if (rec_lp_write_rc_is_uncertain(wrc)) {
        ctx->lp_state_uncertain = 1;
        ctx->has_lp_meta = 0;
        memset(&ctx->lp_meta, 0, sizeof(ctx->lp_meta));
        ctx->flash_blocked_count++;
    }
    return wrc;
}

static int fb_has_double_slot_suffix(const char *name) {
    if (!name) return 0;
    size_t n = strlen(name);
    if (n < 4U) return 0;
    char c1 = (char)tolower((unsigned char)name[n - 3U]);
    char c2 = (char)tolower((unsigned char)name[n - 1U]);
    return (name[n - 4U] == '_' && (c1 == 'a' || c1 == 'b') &&
            name[n - 2U] == '_' && (c2 == 'a' || c2 == 'b')) ? 1 : 0;
}

static int fb_is_relock_command(const char *cmd) {
    if (!cmd) return 0;
    const char *p = cmd;
    while (*p == ' ' || *p == '\t') p++;
    char tok1[24], tok2[24];
    size_t n1 = 0U, n2 = 0U;
    while (*p && *p != ' ' && *p != '\t' && *p != ':' && n1 + 1U < sizeof(tok1)) {
        tok1[n1++] = (char)tolower((unsigned char)*p++);
    }
    tok1[n1] = '\0';
    if (*p != ' ' && *p != '\t' && *p != ':') return 0;
    while (*p == ' ' || *p == '\t' || *p == ':') p++;
    while (*p && *p != ' ' && *p != '\t' && n2 + 1U < sizeof(tok2)) {
        tok2[n2++] = (char)tolower((unsigned char)*p++);
    }
    tok2[n2] = '\0';
    if (strcmp(tok1, "flashing") == 0 && strncmp(tok2, "lock", 4U) == 0) return 1;
    if (strcmp(tok1, "oem") == 0 &&
        (strncmp(tok2, "lock", 4U) == 0 || strncmp(tok2, "relock", 6U) == 0)) {
        return 1;
    }
    return 0;
}

static int fb_is_reserved_non_logical_name(const char *name) {
    if (!name || !name[0]) return 1;
    size_t n = strlen(name);
    if (n > 63U) return 1;
    char low[64];
    for (size_t i = 0; i < n; ++i) low[i] = (char)tolower((unsigned char)name[i]);
    low[n] = '\0';
    if (strcmp(low, "control") == 0) return 1;
    if (n >= 2U && low[n - 2U] == '_' && (low[n - 1U] == 'a' || low[n - 1U] == 'b')) {
        low[n - 2U] = '\0';
    }
    return (strcmp(low, "super") == 0 || strcmp(low, "dijun_ext") == 0) ? 1 : 0;
}

static int parse_u64_strict(const char *s, uint64_t *out) {
    if (!s || !s[0] || !out) return -1;
    int base = 10;
    const char *p = s;
    if (p[0] == '0' && (p[1] == 'x' || p[1] == 'X')) {
        base = 16;
        p += 2;
        if (!p[0]) return -1;
        for (const char *q = p; *q; ++q) {
            if (!isxdigit((unsigned char)*q)) return -1;
        }
    } else {
        for (const char *q = p; *q; ++q) {
            if (!isdigit((unsigned char)*q)) return -1;
        }
    }
    errno = 0;
    char *endp = NULL;
    unsigned long long v = strtoull(s, &endp, base);
    if (errno == ERANGE || !endp || *endp != '\0') return -1;
    *out = (uint64_t)v;
    return 0;
}

static void fb_refresh_battery(rec_fastbootd_ctx_t *ctx) {
    if (!ctx || !ctx->battery_refresh_cb) return;
    int valid = 0;
    int pct = 0;
    if (ctx->battery_refresh_cb(&valid, &pct, ctx->battery_refresh_ctx) == 0 && valid) {
        ctx->battery_valid = 1;
        ctx->battery_pct = pct;
    } else {
        ctx->battery_valid = 0;
        ctx->battery_pct = 0;
    }
}

static int fb_check_battery_ok(rec_fastbootd_ctx_t *ctx, char resp_out[FB_RESP_CAP],
                               const char *action_desc) {
    fb_refresh_battery(ctx);
    if (!ctx->battery_valid) {
        ctx->flash_blocked_count++;
        snprintf(resp_out, FB_RESP_CAP,
                 "FAILBattery telemetry unknown; connect charger and retry %s",
                 action_desc ? action_desc : "flash");
        return 0;
    }
    if (ctx->battery_pct < 15) {
        ctx->flash_blocked_count++;
        snprintf(resp_out, FB_RESP_CAP, "FAILLow battery (<15%%), charge before %s",
                 action_desc ? action_desc : "flash");
        return 0;
    }
    return 1;
}

static void set_err_msg(char *err_buf, size_t err_cap, const char *msg) {
    if (!err_buf || err_cap == 0U) return;
    snprintf(err_buf, err_cap, "%s", msg ? msg : "");
}

static void append_partial_write_note(char *err_buf, size_t err_cap) {
    if (!err_buf || err_cap == 0U) return;
    if (strstr(err_buf, "partial write") != NULL) return;
    size_t cur = strnlen(err_buf, err_cap);
    if (cur + 1U >= err_cap) return;
    snprintf(err_buf + cur, err_cap - cur, "%s",
             (cur > 0U) ? " (partial write; reflash required)"
                        : "partial write; reflash required");
}

static int query_fd_blk_size(int fd, uint64_t *out_bytes) {
    if (fd < 0 || !out_bytes) return -1;
    uint64_t bsz = 0ULL;
    if (ioctl(fd, BLKGETSIZE64, &bsz) != 0) return -1;
    *out_bytes = bsz;
    return 0;
}

static void rollback_reg_file_growth(int fd, int is_reg, off_t orig_size) {
    if (fd < 0 || !is_reg || orig_size < 0) return;
    struct stat cur_st;
    if (fstat(fd, &cur_st) == 0 && S_ISREG(cur_st.st_mode) && cur_st.st_size > orig_size) {
        (void)ftruncate(fd, orig_size);
    }
}

static int preflight_sparse_mem(const uint8_t *img, size_t img_len,
                                int has_target_limit, uint64_t max_target_bytes,
                                int *out_need_crc, uint64_t *out_total_span,
                                char *err_buf, size_t err_cap) {
    if (out_need_crc) *out_need_crc = 0;
    if (out_total_span) *out_total_span = 0ULL;
    if (!img || img_len < 28U || rd_le32(img) != FB_SPARSE_HEADER_MAGIC) {
        set_err_msg(err_buf, err_cap, "invalid sparse magic");
        return -3;
    }

    uint16_t major_ver    = rd_le16(img + 4);
    uint16_t file_hdr_sz  = rd_le16(img + 8);
    uint16_t chunk_hdr_sz = rd_le16(img + 10);
    uint32_t blk_sz       = rd_le32(img + 12);
    uint32_t total_blks   = rd_le32(img + 16);
    uint32_t total_chunks = rd_le32(img + 20);
    uint32_t hdr_crc      = rd_le32(img + 24);

    if (major_ver != 1U || file_hdr_sz < 28U || chunk_hdr_sz < 12U ||
        blk_sz == 0U || (blk_sz % 4096U) != 0U || blk_sz > FB_SPARSE_MAX_BLK_SIZE ||
        file_hdr_sz > img_len) {
        set_err_msg(err_buf, err_cap, "invalid sparse header");
        return -3;
    }
    uint64_t total_span = (uint64_t)total_blks * (uint64_t)blk_sz;
    if (has_target_limit && total_span > max_target_bytes) {
        set_err_msg(err_buf, err_cap, "sparse span exceeds partition size");
        return -3;
    }

    int need_crc = (hdr_crc != 0U);
    size_t scan = file_hdr_sz;
    uint32_t seen_blks = 0U;
    for (uint32_t c = 0U; c < total_chunks; ++c) {
        if (scan + chunk_hdr_sz > img_len) {
            set_err_msg(err_buf, err_cap, "truncated sparse chunk header");
            return -5;
        }
        const uint8_t *ch = img + scan;
        uint16_t ctype    = rd_le16(ch + 0);
        uint32_t cblks    = rd_le32(ch + 4);
        uint32_t total_sz = rd_le32(ch + 8);
        if (total_sz < chunk_hdr_sz || total_sz > img_len - scan) {
            set_err_msg(err_buf, err_cap, "sparse chunk size out of bounds");
            return -6;
        }
        size_t payload_sz = (size_t)total_sz - (size_t)chunk_hdr_sz;
        uint64_t span_bytes = (uint64_t)cblks * (uint64_t)blk_sz;

        if (ctype == FB_CHUNK_TYPE_RAW) {
            if (cblks > total_blks - seen_blks || payload_sz != span_bytes) {
                set_err_msg(err_buf, err_cap, "RAW chunk payload mismatch");
                return -7;
            }
            seen_blks += cblks;
        } else if (ctype == FB_CHUNK_TYPE_FILL) {
            if (cblks > total_blks - seen_blks || payload_sz != 4U) {
                set_err_msg(err_buf, err_cap, "FILL chunk payload != 4");
                return -9;
            }
            seen_blks += cblks;
        } else if (ctype == FB_CHUNK_TYPE_DONT_CARE) {
            if (cblks > total_blks - seen_blks || payload_sz != 0U) {
                set_err_msg(err_buf, err_cap, "DONT_CARE exceeds total_blks or invalid payload");
                return -13;
            }
            seen_blks += cblks;
        } else if (ctype == FB_CHUNK_TYPE_CRC32) {
            if (cblks != 0U || payload_sz != 4U) {
                set_err_msg(err_buf, err_cap, "invalid sparse CRC32 chunk");
                return -11;
            }
            need_crc = 1;
        } else {
            set_err_msg(err_buf, err_cap, "unknown sparse chunk type");
            return -12;
        }
        scan += total_sz;
    }
    if (seen_blks != total_blks) {
        set_err_msg(err_buf, err_cap, "sparse total_blks mismatch");
        return -13;
    }

    /* For in-memory sparse buffers, verify CRC32 BEFORE modifying a single target byte! */
    if (need_crc) {
        uint8_t scratch[4096];
        uint32_t running_crc = 0U;
        size_t pos = file_hdr_sz;
        for (uint32_t c = 0U; c < total_chunks; ++c) {
            const uint8_t *ch = img + pos;
            uint16_t ctype    = rd_le16(ch + 0);
            uint32_t cblks    = rd_le32(ch + 4);
            uint32_t total_sz = rd_le32(ch + 8);
            const uint8_t *payload = ch + chunk_hdr_sz;
            uint64_t span_bytes = (uint64_t)cblks * (uint64_t)blk_sz;

            if (ctype == FB_CHUNK_TYPE_RAW) {
                if (span_bytes > 0ULL) {
                    running_crc = rec_crc32_update(running_crc, payload, (size_t)span_bytes);
                }
            } else if (ctype == FB_CHUNK_TYPE_FILL) {
                if (span_bytes > 0ULL) {
                    memcpy(scratch, payload, 4U);
                    size_t filled = 4U;
                    while (filled < sizeof(scratch)) {
                        size_t copy = (sizeof(scratch) - filled < filled) ? (sizeof(scratch) - filled) : filled;
                        memcpy(scratch + filled, scratch, copy);
                        filled += copy;
                    }
                    uint64_t rem = span_bytes;
                    while (rem > 0ULL) {
                        size_t step = (rem < sizeof(scratch)) ? (size_t)rem : sizeof(scratch);
                        running_crc = rec_crc32_update(running_crc, scratch, step);
                        rem -= (uint64_t)step;
                    }
                }
            } else if (ctype == FB_CHUNK_TYPE_DONT_CARE) {
                if (span_bytes > 0ULL) {
                    update_crc_zeros(span_bytes, scratch, sizeof(scratch), &running_crc);
                }
            } else if (ctype == FB_CHUNK_TYPE_CRC32) {
                if (rd_le32(payload) != running_crc) {
                    set_err_msg(err_buf, err_cap, "sparse CRC32 mismatch");
                    return -11;
                }
            }
            pos += total_sz;
        }
        if (hdr_crc != 0U && running_crc != hdr_crc) {
            set_err_msg(err_buf, err_cap, "sparse header CRC32 mismatch");
            return -11;
        }
    }

    if (out_need_crc) *out_need_crc = need_crc;
    if (out_total_span) *out_total_span = total_span;
    return 0;
}

static int preflight_sparse_stream(int src_fd, uint64_t src_size,
                                   int has_target_limit, uint64_t max_target_bytes,
                                   uint16_t *out_file_hdr_sz,
                                   uint16_t *out_chunk_hdr_sz,
                                   uint32_t *out_blk_sz,
                                   uint32_t *out_total_blks,
                                   uint32_t *out_total_chunks,
                                   uint32_t *out_hdr_crc,
                                   int *out_need_crc,
                                   uint64_t *out_total_span,
                                   char *err_buf, size_t err_cap) {
    uint8_t hdr[28];
    if (pread_all_off(src_fd, hdr, sizeof(hdr), 0ULL) != 0 ||
        rd_le32(hdr) != FB_SPARSE_HEADER_MAGIC) {
        set_err_msg(err_buf, err_cap, "invalid sparse magic");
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
        blk_sz == 0U || (blk_sz % 4096U) != 0U || blk_sz > FB_SPARSE_MAX_BLK_SIZE ||
        (uint64_t)file_hdr_sz > src_size) {
        set_err_msg(err_buf, err_cap, "invalid sparse header");
        return -3;
    }

    uint64_t total_span = (uint64_t)total_blks * (uint64_t)blk_sz;
    if (has_target_limit && total_span > max_target_bytes) {
        set_err_msg(err_buf, err_cap, "sparse span exceeds partition size");
        return -3;
    }

    /* Full header-only structural pre-flight (12B per chunk, zero payload reads):
     * rejects truncated streams, OOB chunks, unknown chunk types, or block count
     * mismatch BEFORE writing a single byte to target_fd. */
    int need_crc = (hdr_crc != 0U);
    uint64_t scan = (uint64_t)file_hdr_sz;
    uint32_t seen_blks = 0U;
    for (uint32_t c = 0U; c < total_chunks; ++c) {
        if (scan + (uint64_t)chunk_hdr_sz > src_size) {
            set_err_msg(err_buf, err_cap, "truncated sparse chunk header");
            return -5;
        }
        uint8_t ch[12];
        if (pread_all_off(src_fd, ch, sizeof(ch), scan) != 0) {
            set_err_msg(err_buf, err_cap, "sparse chunk header read failed");
            return -5;
        }
        uint16_t ctype    = rd_le16(ch + 0);
        uint32_t cblks    = rd_le32(ch + 4);
        uint32_t total_sz = rd_le32(ch + 8);
        if (total_sz < chunk_hdr_sz || (uint64_t)total_sz > src_size - scan) {
            set_err_msg(err_buf, err_cap, "sparse chunk size out of bounds");
            return -6;
        }
        uint64_t payload_sz = (uint64_t)total_sz - (uint64_t)chunk_hdr_sz;
        uint64_t span_bytes = (uint64_t)cblks * (uint64_t)blk_sz;

        if (ctype == FB_CHUNK_TYPE_RAW) {
            if (cblks > total_blks - seen_blks || payload_sz != span_bytes) {
                set_err_msg(err_buf, err_cap, "RAW chunk payload mismatch");
                return -7;
            }
            seen_blks += cblks;
        } else if (ctype == FB_CHUNK_TYPE_FILL) {
            if (cblks > total_blks - seen_blks || payload_sz != 4ULL) {
                set_err_msg(err_buf, err_cap, "FILL chunk payload != 4");
                return -9;
            }
            seen_blks += cblks;
        } else if (ctype == FB_CHUNK_TYPE_DONT_CARE) {
            if (cblks > total_blks - seen_blks || payload_sz != 0ULL) {
                set_err_msg(err_buf, err_cap, "DONT_CARE exceeds total_blks or invalid payload");
                return -13;
            }
            seen_blks += cblks;
        } else if (ctype == FB_CHUNK_TYPE_CRC32) {
            if (cblks != 0U || payload_sz != 4ULL) {
                set_err_msg(err_buf, err_cap, "invalid sparse CRC32 chunk");
                return -11;
            }
            need_crc = 1;
        } else {
            set_err_msg(err_buf, err_cap, "unknown sparse chunk type");
            return -12;
        }
        scan += (uint64_t)total_sz;
    }
    if (seen_blks != total_blks) {
        set_err_msg(err_buf, err_cap, "sparse total_blks mismatch");
        return -13;
    }

    struct stat src_st;
    if (fstat(src_fd, &src_st) == 0 && S_ISREG(src_st.st_mode)) {
        if (src_st.st_size < 0 || (uint64_t)src_st.st_size < scan) {
            set_err_msg(err_buf, err_cap, "truncated sparse stream file");
            return -5;
        }
    }

    if (out_file_hdr_sz)  *out_file_hdr_sz  = file_hdr_sz;
    if (out_chunk_hdr_sz) *out_chunk_hdr_sz = chunk_hdr_sz;
    if (out_blk_sz)       *out_blk_sz       = blk_sz;
    if (out_total_blks)   *out_total_blks   = total_blks;
    if (out_total_chunks) *out_total_chunks = total_chunks;
    if (out_hdr_crc)      *out_hdr_crc      = hdr_crc;
    if (out_need_crc)     *out_need_crc     = need_crc;
    if (out_total_span)   *out_total_span   = total_span;
    return 0;
}

static int write_image_to_lp_extents(int super_fd, const rec_lp_metadata_t *meta,
                                     const rec_lp_partition_t *pt,
                                     const uint8_t *img, size_t img_len,
                                     uint64_t *out_written_bytes,
                                     char *err_buf, size_t err_cap) {
    if (out_written_bytes) *out_written_bytes = 0ULL;
    if (super_fd < 0 || !meta || !pt || (!img && img_len > 0U)) {
        set_err_msg(err_buf, err_cap, "invalid logical extent write arguments");
        return -1;
    }
    if (img_len >= 4U && rd_le32(img) == FB_SPARSE_HEADER_MAGIC && img_len < 28U) {
        set_err_msg(err_buf, err_cap, "truncated sparse header");
        return -3;
    }
    if (img_len < 28U || rd_le32(img) != FB_SPARSE_HEADER_MAGIC) {
        if ((uint64_t)img_len > pt->total_bytes) {
            set_err_msg(err_buf, err_cap, "raw image exceeds partition size");
            return -2;
        }
        if (img_len > 0U && rec_lp_pwrite_extents(super_fd, meta, pt, 0ULL, img, img_len) != 0) {
            set_err_msg(err_buf, err_cap, "raw multi-extent pwrite failed (partial write; reflash required)");
            return -2;
        }
        if (fsync(super_fd) != 0 && errno != EINVAL) {
            set_err_msg(err_buf, err_cap,
                        img_len > 0U
                            ? "raw multi-extent fsync failed (partial write; reflash required)"
                            : "raw multi-extent fsync failed");
            return -15;
        }
        set_err_msg(err_buf, err_cap, "");
        if (out_written_bytes) *out_written_bytes = img_len;
        return 0;
    }

    int need_crc = 0;
    uint64_t total_span = 0ULL;
    int prc = preflight_sparse_mem(img, img_len, 1, pt->total_bytes, &need_crc, &total_span,
                                   err_buf, err_cap);
    if (prc != 0) return prc;
    (void)total_span;

    uint16_t file_hdr_sz  = rd_le16(img + 8);
    uint16_t chunk_hdr_sz = rd_le16(img + 10);
    uint32_t blk_sz       = rd_le32(img + 12);
    uint32_t total_blks   = rd_le32(img + 16);
    uint32_t total_chunks = rd_le32(img + 20);
    uint32_t hdr_crc      = rd_le32(img + 24);

    size_t io_cap = 0U;
    uint8_t *io_buf = alloc_sparse_io_buf(blk_sz, &io_cap);
    if (!io_buf) {
        set_err_msg(err_buf, err_cap, "out of memory allocating sparse I/O buffer");
        return -4;
    }

    size_t pos = file_hdr_sz;
    uint64_t loff = 0ULL;
    uint64_t written = 0ULL;
    uint32_t seen_blks = 0U;
    uint32_t running_crc = 0U;
    int wrote_any = 0;
    int rc = 0;

    for (uint32_t c = 0U; c < total_chunks; ++c) {
        const uint8_t *ch = img + pos;
        uint16_t ctype    = rd_le16(ch + 0);
        uint32_t cblks    = rd_le32(ch + 4);
        uint32_t total_sz = rd_le32(ch + 8);
        const uint8_t *payload = ch + chunk_hdr_sz;
        uint64_t span_bytes = (uint64_t)cblks * (uint64_t)blk_sz;

        if (ctype == FB_CHUNK_TYPE_RAW) {
            if (span_bytes > 0ULL) {
                wrote_any = 1;
                if (rec_lp_pwrite_extents(super_fd, meta, pt, loff, payload, (size_t)span_bytes) != 0) {
                    set_err_msg(err_buf, err_cap, "RAW multi-extent write failed");
                    rc = -8;
                    goto fail;
                }
                if (need_crc) {
                    running_crc = rec_crc32_update(running_crc, payload, (size_t)span_bytes);
                }
            }
            loff += span_bytes;
            written += span_bytes;
            seen_blks += cblks;
        } else if (ctype == FB_CHUNK_TYPE_FILL) {
            size_t prep = (span_bytes < (uint64_t)io_cap) ? (size_t)span_bytes : io_cap;
            prep = (prep / 4U) * 4U;
            if (span_bytes > 0ULL && prep == 0U) {
                set_err_msg(err_buf, err_cap, "invalid FILL buffer capacity");
                rc = -10;
                goto fail;
            }
            if (prep > 0U) {
                memcpy(io_buf, payload, 4U);
                size_t filled = 4U;
                while (filled < prep) {
                    size_t copy = (prep - filled < filled) ? (prep - filled) : filled;
                    memcpy(io_buf + filled, io_buf, copy);
                    filled += copy;
                }
            }
            uint64_t rem = span_bytes;
            uint64_t cur = loff;
            while (rem > 0ULL) {
                size_t step = (rem < (uint64_t)prep) ? (size_t)rem : prep;
                wrote_any = 1;
                if (rec_lp_pwrite_extents(super_fd, meta, pt, cur, io_buf, step) != 0) {
                    set_err_msg(err_buf, err_cap, "FILL multi-extent write failed");
                    rc = -10;
                    goto fail;
                }
                if (need_crc) {
                    running_crc = rec_crc32_update(running_crc, io_buf, step);
                }
                cur += (uint64_t)step;
                rem -= (uint64_t)step;
            }
            loff += span_bytes;
            written += span_bytes;
            seen_blks += cblks;
        } else if (ctype == FB_CHUNK_TYPE_DONT_CARE) {
            if (need_crc && span_bytes > 0ULL) {
                update_crc_zeros(span_bytes, io_buf, io_cap, &running_crc);
            }
            loff += span_bytes;
            seen_blks += cblks;
        } else if (ctype == FB_CHUNK_TYPE_CRC32) {
            if (rd_le32(payload) != running_crc) {
                set_err_msg(err_buf, err_cap, "sparse CRC32 mismatch");
                rc = -11;
                goto fail;
            }
        }
        pos += total_sz;
    }

    if (seen_blks != total_blks) {
        set_err_msg(err_buf, err_cap, "sparse total_blks mismatch");
        rc = -13;
        goto fail;
    }
    if (hdr_crc != 0U && running_crc != hdr_crc) {
        set_err_msg(err_buf, err_cap, "sparse header CRC32 mismatch");
        rc = -11;
        goto fail;
    }
    free(io_buf);
    io_buf = NULL;
    if (fsync(super_fd) != 0 && errno != EINVAL) {
        set_err_msg(err_buf, err_cap, "sparse multi-extent fsync failed");
        rc = -15;
        goto fail;
    }
    set_err_msg(err_buf, err_cap, "");
    if (out_written_bytes) *out_written_bytes = written;
    return 0;

fail:
    free(io_buf);
    if (wrote_any) append_partial_write_note(err_buf, err_cap);
    return rc;
}

int rec_fastbootd_is_flash_allowed(const rec_fastbootd_ctx_t *ctx,
                                   const char *part_name, int *out_is_logical) {
    if (out_is_logical) *out_is_logical = 0;
    if (!part_name || part_name[0] == '\0') return 0;
    if (strchr(part_name, '/') != NULL || strstr(part_name, "..") != NULL) return 0;
    if (fb_has_double_slot_suffix(part_name)) return 0;

    /* Ironclad blocklist: GPT, sd*, L2 bootchain, unverified boot_logo, calibration, userdata */
    if (ota_is_partition_blacklisted(part_name)) return 0;

    if (strcmp(part_name, "super") == 0) return 1;

    static const char *const kPhysAllowed[] = {
        "boot_a", "boot_b",
        "init_boot_a", "init_boot_b",
        "vendor_boot_a", "vendor_boot_b",
        "recovery_a", "recovery_b",
        "dtbo_a", "dtbo_b",
        "vbmeta_a", "vbmeta_b",
        "vbmeta_system_a", "vbmeta_system_b",
        "vbmeta_vendor_a", "vbmeta_vendor_b"
    };
    for (size_t i = 0; i < sizeof(kPhysAllowed) / sizeof(kPhysAllowed[0]); ++i) {
        if (strcmp(part_name, kPhysAllowed[i]) == 0) return 1;
    }

    static const char *const kLogicalAllowed[] = {
        "system_a", "system_b",
        "vendor_a", "vendor_b",
        "sys_prod_a", "sys_prod_b",
        "chip_prod_a", "chip_prod_b",
        "product_a", "product_b",
        "system_ext_a", "system_ext_b",
        "odm_a", "odm_b",
        "vendor_dlkm_a", "vendor_dlkm_b",
        "system_dlkm_a", "system_dlkm_b",
        "odm_dlkm_a", "odm_dlkm_b",
        "anco_hmos_a", "anco_hmos_b", "anco_hmos",
        "mi_ext_a", "mi_ext_b",
        "cust_a", "cust_b", "cust",
        "version_a", "version_b", "version",
        "preload_a", "preload_b", "preload",
        "patch_a", "patch_b", "patch"
    };
    for (size_t i = 0; i < sizeof(kLogicalAllowed) / sizeof(kLogicalAllowed[0]); ++i) {
        if (strcmp(part_name, kLogicalAllowed[i]) == 0) {
            if (out_is_logical) *out_is_logical = 1;
            return 1;
        }
    }

    /* Also permit newly created safe dynamic partitions (`*_a` / `*_b` / unslotted) in `super` */
    if (!fb_is_reserved_non_logical_name(part_name) &&
        ctx && ctx->has_lp_meta && rec_lp_find_partition(&ctx->lp_meta, part_name) >= 0) {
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
    if (!ctx || !part_name || !part_name[0] || !out_sz) return -1;
    if (strchr(part_name, '/') != NULL || strstr(part_name, "..") != NULL) return -1;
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
    if (out_written_bytes) *out_written_bytes = 0ULL;
    if (target_fd < 0 || (!img && img_len > 0U) || base_offset_bytes > (uint64_t)INT64_MAX) {
        set_err_msg(err_buf, err_cap, "invalid write_image_fd arguments");
        return -1;
    }

    struct stat dst_st;
    if (fstat(target_fd, &dst_st) != 0) {
        set_err_msg(err_buf, err_cap, "target fstat failed");
        return -1;
    }
    int is_blk = S_ISBLK(dst_st.st_mode) ? 1 : 0;
    int is_reg = S_ISREG(dst_st.st_mode) ? 1 : 0;
    off_t orig_reg_size = is_reg ? dst_st.st_size : 0;
    int has_target_limit = (max_target_bytes > 0ULL) ? 1 : 0;

    if (is_blk) {
        uint64_t dev_bytes = 0ULL;
        if (query_fd_blk_size(target_fd, &dev_bytes) != 0) {
            set_err_msg(err_buf, err_cap, "failed to query block device size");
            return -3;
        }
        if (base_offset_bytes > dev_bytes) {
            set_err_msg(err_buf, err_cap, "base offset exceeds block device size");
            return -3;
        }
        uint64_t blk_avail = dev_bytes - base_offset_bytes;
        if (!has_target_limit || blk_avail < max_target_bytes) {
            max_target_bytes = blk_avail;
            has_target_limit = 1;
        }
    }

    if (img_len >= 4U && rd_le32(img) == FB_SPARSE_HEADER_MAGIC && img_len < 28U) {
        set_err_msg(err_buf, err_cap, "truncated sparse header");
        return -3;
    }
    if (img_len < 28U || rd_le32(img) != FB_SPARSE_HEADER_MAGIC) {
        if ((uint64_t)img_len > (uint64_t)INT64_MAX - base_offset_bytes) {
            set_err_msg(err_buf, err_cap, "raw target offset overflow");
            return -2;
        }
        if (has_target_limit && (uint64_t)img_len > max_target_bytes) {
            set_err_msg(err_buf, err_cap, "raw image exceeds partition size");
            return -2;
        }
        if (img_len > 0U && pwrite_all(target_fd, img, img_len, (off_t)base_offset_bytes) != 0) {
            rollback_reg_file_growth(target_fd, is_reg, orig_reg_size);
            set_err_msg(err_buf, err_cap, "raw pwrite failed (partial write; reflash required)");
            return -2;
        }
        if (fsync(target_fd) != 0 && errno != EINVAL) {
            rollback_reg_file_growth(target_fd, is_reg, orig_reg_size);
            set_err_msg(err_buf, err_cap,
                        img_len > 0U
                            ? "raw fsync failed (partial write; reflash required)"
                            : "raw fsync failed");
            return -15;
        }
        set_err_msg(err_buf, err_cap, "");
        if (out_written_bytes) *out_written_bytes = img_len;
        return 0;
    }

    int need_crc = 0;
    uint64_t total_span = 0ULL;
    int prc = preflight_sparse_mem(img, img_len, has_target_limit, max_target_bytes,
                                   &need_crc, &total_span, err_buf, err_cap);
    if (prc != 0) return prc;
    if (total_span > (uint64_t)INT64_MAX - base_offset_bytes) {
        set_err_msg(err_buf, err_cap, "sparse target offset overflow");
        return -3;
    }

    uint16_t file_hdr_sz  = rd_le16(img + 8);
    uint16_t chunk_hdr_sz = rd_le16(img + 10);
    uint32_t blk_sz       = rd_le32(img + 12);
    uint32_t total_blks   = rd_le32(img + 16);
    uint32_t total_chunks = rd_le32(img + 20);
    uint32_t hdr_crc      = rd_le32(img + 24);

    size_t pos = file_hdr_sz;
    uint64_t out_off = base_offset_bytes;
    uint64_t written = 0ULL;
    uint32_t seen_blks = 0U;
    uint32_t running_crc = 0U;
    int wrote_any = 0;
    int rc = 0;

    size_t io_cap = 0U;
    uint8_t *io_buf = alloc_sparse_io_buf(blk_sz, &io_cap);
    if (!io_buf) {
        set_err_msg(err_buf, err_cap, "out of memory allocating sparse I/O buffer");
        return -4;
    }

    for (uint32_t c = 0U; c < total_chunks; ++c) {
        const uint8_t *ch = img + pos;
        uint16_t ctype    = rd_le16(ch + 0);
        uint32_t cblks    = rd_le32(ch + 4);
        uint32_t total_sz = rd_le32(ch + 8);
        const uint8_t *payload = ch + chunk_hdr_sz;
        uint64_t span_bytes = (uint64_t)cblks * (uint64_t)blk_sz;

        if (ctype == FB_CHUNK_TYPE_RAW) {
            if (span_bytes > 0ULL) {
                wrote_any = 1;
                if (pwrite_all(target_fd, payload, (size_t)span_bytes, (off_t)out_off) != 0) {
                    set_err_msg(err_buf, err_cap, "RAW chunk write failed");
                    rc = -8;
                    goto fail;
                }
                if (need_crc) {
                    running_crc = rec_crc32_update(running_crc, payload, (size_t)span_bytes);
                }
            }
            out_off += span_bytes;
            written += span_bytes;
            seen_blks += cblks;
        } else if (ctype == FB_CHUNK_TYPE_FILL) {
            if (span_bytes > 0ULL) {
                wrote_any = 1;
                if (write_sparse_fill_range(target_fd, is_blk, out_off, span_bytes,
                                            payload, io_buf, io_cap, need_crc, &running_crc) != 0) {
                    set_err_msg(err_buf, err_cap, "FILL chunk write failed");
                    rc = -10;
                    goto fail;
                }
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
            if (rd_le32(payload) != running_crc) {
                set_err_msg(err_buf, err_cap, "sparse CRC32 mismatch");
                rc = -11;
                goto fail;
            }
        }
        pos += total_sz;
    }

    if (seen_blks != total_blks) {
        set_err_msg(err_buf, err_cap, "sparse total_blks mismatch");
        rc = -13;
        goto fail;
    }
    if (hdr_crc != 0U && running_crc != hdr_crc) {
        set_err_msg(err_buf, err_cap, "sparse header CRC32 mismatch");
        rc = -11;
        goto fail;
    }
    free(io_buf);
    io_buf = NULL;

    if (is_reg) {
        struct stat target_st;
        if (fstat(target_fd, &target_st) != 0 || target_st.st_size < 0) {
            set_err_msg(err_buf, err_cap, "target fstat failed after sparse write");
            rc = -14;
            goto fail;
        }
        if ((uint64_t)target_st.st_size < base_offset_bytes + total_span) {
            if (ftruncate(target_fd, (off_t)(base_offset_bytes + total_span)) != 0) {
                set_err_msg(err_buf, err_cap, "target ftruncate failed after sparse write");
                rc = -14;
                goto fail;
            }
        }
    }
    if (fsync(target_fd) != 0 && errno != EINVAL) {
        set_err_msg(err_buf, err_cap, "target fsync failed after sparse write");
        rc = -15;
        goto fail;
    }
    set_err_msg(err_buf, err_cap, "");
    if (out_written_bytes) *out_written_bytes = written;
    return 0;

fail:
    free(io_buf);
    rollback_reg_file_growth(target_fd, is_reg, orig_reg_size);
    if (wrote_any) append_partial_write_note(err_buf, err_cap);
    return rc;
}

static int write_sparse_stream_common(int src_fd, uint64_t src_size,
                                      int target_fd, uint64_t base_offset_bytes,
                                      uint64_t max_target_bytes,
                                      const rec_lp_metadata_t *lp_meta,
                                      const rec_lp_partition_t *lp_pt,
                                      uint64_t *out_written_bytes,
                                      char *err_buf, size_t err_cap) {
    if (out_written_bytes) *out_written_bytes = 0ULL;
    if (src_fd < 0 || target_fd < 0 || src_size < 28ULL || src_size > (uint64_t)INT64_MAX) {
        set_err_msg(err_buf, err_cap, "invalid sparse stream arguments");
        return -1;
    }
    if ((lp_meta != NULL) != (lp_pt != NULL)) {
        set_err_msg(err_buf, err_cap, "inconsistent logical partition stream arguments");
        return -1;
    }
    int use_lp = (lp_meta != NULL && lp_pt != NULL) ? 1 : 0;

    struct stat dst_st;
    if (fstat(target_fd, &dst_st) != 0) {
        set_err_msg(err_buf, err_cap, "target fstat failed");
        return -1;
    }
    int is_blk = S_ISBLK(dst_st.st_mode) ? 1 : 0;
    int is_reg = S_ISREG(dst_st.st_mode) ? 1 : 0;
    off_t orig_reg_size = is_reg ? dst_st.st_size : 0;
    int has_target_limit = (max_target_bytes > 0ULL) ? 1 : 0;

    if (use_lp) {
        if (lp_meta->num_extents > REC_LP_MAX_EXTENTS ||
            lp_pt->first_extent_index > lp_meta->num_extents ||
            lp_pt->num_extents > lp_meta->num_extents - lp_pt->first_extent_index ||
            lp_pt->total_bytes == 0ULL) {
            set_err_msg(err_buf, err_cap, "invalid logical partition extent bounds");
            return -1;
        }
        base_offset_bytes = 0ULL;
        max_target_bytes = lp_pt->total_bytes;
        has_target_limit = 1;
    } else {
        if (base_offset_bytes > (uint64_t)INT64_MAX) {
            set_err_msg(err_buf, err_cap, "sparse base offset overflow");
            return -1;
        }
        if (is_blk) {
            uint64_t dev_bytes = 0ULL;
            if (query_fd_blk_size(target_fd, &dev_bytes) != 0) {
                set_err_msg(err_buf, err_cap, "failed to query block device size");
                return -3;
            }
            if (base_offset_bytes > dev_bytes) {
                set_err_msg(err_buf, err_cap, "base offset exceeds block device size");
                return -3;
            }
            uint64_t blk_avail = dev_bytes - base_offset_bytes;
            if (!has_target_limit || blk_avail < max_target_bytes) {
                max_target_bytes = blk_avail;
                has_target_limit = 1;
            }
        }
    }

    uint16_t file_hdr_sz = 0U, chunk_hdr_sz = 0U;
    uint32_t blk_sz = 0U, total_blks = 0U, total_chunks = 0U, hdr_crc = 0U;
    int need_crc = 0;
    uint64_t total_span = 0ULL;
    int prc = preflight_sparse_stream(src_fd, src_size, has_target_limit, max_target_bytes,
                                      &file_hdr_sz, &chunk_hdr_sz, &blk_sz,
                                      &total_blks, &total_chunks, &hdr_crc,
                                      &need_crc, &total_span, err_buf, err_cap);
    if (prc != 0) return prc;

    if (!use_lp && total_span > (uint64_t)INT64_MAX - base_offset_bytes) {
        set_err_msg(err_buf, err_cap, "sparse target offset overflow");
        return -3;
    }

    (void)posix_fadvise(src_fd, 0, 0, POSIX_FADV_SEQUENTIAL);

    size_t io_cap = 0U;
    uint8_t *io_buf = alloc_sparse_io_buf(blk_sz, &io_cap);
    if (!io_buf) {
        set_err_msg(err_buf, err_cap, "out of memory allocating sparse I/O buffer");
        return -4;
    }

    uint64_t pos = (uint64_t)file_hdr_sz;
    uint64_t out_off = base_offset_bytes;
    uint64_t written = 0ULL;
    uint32_t seen_blks = 0U;
    uint32_t running_crc = 0U;
    int wrote_any = 0;
    int rc = 0;

    for (uint32_t c = 0U; c < total_chunks; ++c) {
        if (pos + (uint64_t)chunk_hdr_sz > src_size) {
            set_err_msg(err_buf, err_cap, "truncated sparse chunk header");
            rc = -5;
            goto fail;
        }
        uint8_t ch[12];
        if (pread_all_off(src_fd, ch, sizeof(ch), pos) != 0) {
            set_err_msg(err_buf, err_cap, "sparse chunk header read failed");
            rc = -5;
            goto fail;
        }
        uint16_t ctype    = rd_le16(ch + 0);
        uint32_t cblks    = rd_le32(ch + 4);
        uint32_t total_sz = rd_le32(ch + 8);

        if (total_sz < chunk_hdr_sz || (uint64_t)total_sz > src_size - pos) {
            set_err_msg(err_buf, err_cap, "sparse chunk size out of bounds");
            rc = -6;
            goto fail;
        }
        uint64_t payload_off = pos + (uint64_t)chunk_hdr_sz;
        uint64_t payload_sz  = (uint64_t)total_sz - (uint64_t)chunk_hdr_sz;
        uint64_t span_bytes  = (uint64_t)cblks * (uint64_t)blk_sz;

        if (ctype == FB_CHUNK_TYPE_RAW) {
            if (cblks > total_blks - seen_blks || payload_sz != span_bytes) {
                set_err_msg(err_buf, err_cap, "RAW chunk payload mismatch");
                rc = -7;
                goto fail;
            }
            uint64_t rem = span_bytes;
            uint64_t s_cur = payload_off;
            while (rem > 0ULL) {
                size_t step = (rem < (uint64_t)io_cap) ? (size_t)rem : io_cap;
                if (pread_all_off(src_fd, io_buf, step, s_cur) != 0) {
                    set_err_msg(err_buf, err_cap, "RAW chunk read failed");
                    rc = -8;
                    goto fail;
                }
                wrote_any = 1;
                int wrc = use_lp
                              ? rec_lp_pwrite_extents(target_fd, lp_meta, lp_pt, out_off, io_buf, step)
                              : pwrite_all(target_fd, io_buf, step, (off_t)out_off);
                if (wrc != 0) {
                    set_err_msg(err_buf, err_cap, "RAW chunk write failed");
                    rc = -8;
                    goto fail;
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
            if (cblks > total_blks - seen_blks || payload_sz != 4ULL) {
                set_err_msg(err_buf, err_cap, "FILL chunk payload != 4");
                rc = -9;
                goto fail;
            }
            uint8_t pat[4];
            if (pread_all_off(src_fd, pat, 4U, payload_off) != 0) {
                set_err_msg(err_buf, err_cap, "FILL chunk read failed");
                rc = -10;
                goto fail;
            }
            if (use_lp) {
                size_t prep = (span_bytes < (uint64_t)io_cap) ? (size_t)span_bytes : io_cap;
                prep = (prep / 4U) * 4U;
                if (span_bytes > 0ULL && prep == 0U) {
                    set_err_msg(err_buf, err_cap, "invalid FILL buffer capacity");
                    rc = -10;
                    goto fail;
                }
                if (prep > 0U) {
                    memcpy(io_buf, pat, 4U);
                    size_t filled = 4U;
                    while (filled < prep) {
                        size_t copy = (prep - filled < filled) ? (prep - filled) : filled;
                        memcpy(io_buf + filled, io_buf, copy);
                        filled += copy;
                    }
                }
                uint64_t rem = span_bytes;
                uint64_t cur = out_off;
                while (rem > 0ULL) {
                    size_t step = (rem < (uint64_t)prep) ? (size_t)rem : prep;
                    wrote_any = 1;
                    if (rec_lp_pwrite_extents(target_fd, lp_meta, lp_pt, cur, io_buf, step) != 0) {
                        set_err_msg(err_buf, err_cap, "FILL chunk write failed");
                        rc = -10;
                        goto fail;
                    }
                    if (need_crc) {
                        running_crc = rec_crc32_update(running_crc, io_buf, step);
                    }
                    cur += (uint64_t)step;
                    rem -= (uint64_t)step;
                }
            } else if (span_bytes > 0ULL) {
                wrote_any = 1;
                if (write_sparse_fill_range(target_fd, is_blk, out_off, span_bytes,
                                            pat, io_buf, io_cap, need_crc, &running_crc) != 0) {
                    set_err_msg(err_buf, err_cap, "FILL chunk write failed");
                    rc = -10;
                    goto fail;
                }
            }
            out_off += span_bytes;
            written += span_bytes;
            seen_blks += cblks;
        } else if (ctype == FB_CHUNK_TYPE_DONT_CARE) {
            if (cblks > total_blks - seen_blks || payload_sz != 0ULL) {
                set_err_msg(err_buf, err_cap, "DONT_CARE exceeds total_blks or invalid payload");
                rc = -13;
                goto fail;
            }
            if (need_crc && span_bytes > 0ULL) {
                update_crc_zeros(span_bytes, io_buf, io_cap, &running_crc);
            }
            out_off += span_bytes;
            seen_blks += cblks;
        } else if (ctype == FB_CHUNK_TYPE_CRC32) {
            if (cblks != 0U || payload_sz != 4ULL) {
                set_err_msg(err_buf, err_cap, "invalid sparse CRC32 chunk");
                rc = -11;
                goto fail;
            }
            uint8_t crc_raw[4];
            if (pread_all_off(src_fd, crc_raw, 4U, payload_off) != 0) {
                set_err_msg(err_buf, err_cap, "CRC32 chunk read failed");
                rc = -11;
                goto fail;
            }
            if (rd_le32(crc_raw) != running_crc) {
                set_err_msg(err_buf, err_cap, "sparse CRC32 mismatch");
                rc = -11;
                goto fail;
            }
        } else {
            set_err_msg(err_buf, err_cap, "unknown sparse chunk type");
            rc = -12;
            goto fail;
        }
        pos += (uint64_t)total_sz;
    }

    if (seen_blks != total_blks) {
        set_err_msg(err_buf, err_cap, "sparse total_blks mismatch");
        rc = -13;
        goto fail;
    }
    if (hdr_crc != 0U && running_crc != hdr_crc) {
        set_err_msg(err_buf, err_cap, "sparse header CRC32 mismatch");
        rc = -11;
        goto fail;
    }
    free(io_buf);
    io_buf = NULL;

    if (!use_lp && is_reg) {
        struct stat target_st;
        if (fstat(target_fd, &target_st) != 0 || target_st.st_size < 0) {
            set_err_msg(err_buf, err_cap, "target fstat failed after sparse write");
            rc = -14;
            goto fail;
        }
        if ((uint64_t)target_st.st_size < base_offset_bytes + total_span) {
            if (ftruncate(target_fd, (off_t)(base_offset_bytes + total_span)) != 0) {
                set_err_msg(err_buf, err_cap, "target ftruncate failed after sparse write");
                rc = -14;
                goto fail;
            }
        }
    }
    if (fsync(target_fd) != 0 && errno != EINVAL) {
        set_err_msg(err_buf, err_cap, "target fsync failed after sparse write");
        rc = -15;
        goto fail;
    }
    set_err_msg(err_buf, err_cap, "");
    if (out_written_bytes) *out_written_bytes = written;
    return 0;

fail:
    free(io_buf);
    if (!use_lp) rollback_reg_file_growth(target_fd, is_reg, orig_reg_size);
    if (wrote_any) append_partial_write_note(err_buf, err_cap);
    return rc;
}

int rec_fastbootd_write_sparse_stream_fd(int src_fd, uint64_t src_size,
                                         int target_fd, uint64_t base_offset_bytes,
                                         uint64_t max_target_bytes,
                                         uint64_t *out_written_bytes,
                                         char *err_buf, size_t err_cap) {
    return write_sparse_stream_common(src_fd, src_size, target_fd, base_offset_bytes,
                                      max_target_bytes, NULL, NULL,
                                      out_written_bytes, err_buf, err_cap);
}

int rec_fastbootd_write_sparse_stream_lp_extents(int src_fd, uint64_t src_size,
                                                 int super_fd,
                                                 const rec_lp_metadata_t *meta,
                                                 const rec_lp_partition_t *pt,
                                                 uint64_t *out_written_bytes,
                                                 char *err_buf, size_t err_cap) {
    if (!meta || !pt) return -1;
    return write_sparse_stream_common(src_fd, src_size, super_fd, 0ULL,
                                      pt->total_bytes, meta, pt,
                                      out_written_bytes, err_buf, err_cap);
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
                "super",
                "boot_a", "boot_b",
                "init_boot_a", "init_boot_b",
                "vendor_boot_a", "vendor_boot_b",
                "recovery_a", "recovery_b",
                "dtbo_a", "dtbo_b",
                "vbmeta_a", "vbmeta_b",
                "vbmeta_system_a", "vbmeta_system_b",
                "vbmeta_vendor_a", "vbmeta_vendor_b",
                "userdata"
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
            fb_refresh_battery(ctx);
            int ok = (ctx->battery_valid && ctx->battery_pct >= 15) ? 1 : 0;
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

    if (fb_is_relock_command(cmd)) {
        ctx->flash_blocked_count++;
        snprintf(resp_out, FB_RESP_CAP, "FAILBlocked: bootloader relock forbidden");
        return -2;
    }

    if (strncmp(cmd, "download:", 9) == 0) {
        const char *hex = cmd + 9;
        if (strlen(hex) != 8U) {
            snprintf(resp_out, FB_RESP_CAP, "FAILMalformed download size");
            return -1;
        }
        for (size_t i = 0U; i < 8U; ++i) {
            if (!isxdigit((unsigned char)hex[i])) {
                snprintf(resp_out, FB_RESP_CAP, "FAILMalformed download size");
                return -1;
            }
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
        if (!fb_check_lp_not_uncertain(ctx, resp_out, "flash")) {
            return -8;
        }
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
        if (!fb_check_battery_ok(ctx, resp_out, "flash")) {
            return -6;
        }

        /* Cross-Slot Overlap Guard: strictly Fail-Closed before writing ANY logical
         * partition whose physical extents intersect any non-empty peer slot partition
         * (including cross-slot targets not in active lp_meta and corrupt-super fallback). */
        if (is_logical) {
            const char *super_cand = ctx->super_path;
            char fallback_super[320] = "";
            if (!super_cand[0]) {
                snprintf(fallback_super, sizeof(fallback_super), "%s/super", ctx->dev_by_name_dir);
                super_cand = fallback_super;
            }
            if (ctx->has_lp_meta && ctx->super_path[0] &&
                rec_lp_find_partition(&ctx->lp_meta, part) >= 0) {
                rec_lp_overlap_info_t ov;
                uint32_t skipped_peers = 0U;
                char ov_err[128] = "";
                int ov_rc = rec_lp_check_super_cross_slot_overlap(
                    ctx->super_path, ctx->lp_slot_idx, &ctx->lp_meta, part,
                    &ov, &skipped_peers, ov_err, sizeof(ov_err));
                if (ov_rc == 1) {
                    ctx->flash_blocked_count++;
                    snprintf(resp_out, FB_RESP_CAP,
                             "FAILCross-slot overlap: %.24s vs slot%u:%.24s; delete+create or realloc",
                             part, ov.peer_slot_idx, ov.peer_part_name);
                    return -7;
                }
                if (ov_rc < 0) {
                    ctx->flash_blocked_count++;
                    snprintf(resp_out, FB_RESP_CAP, "FAILCross-slot check failed: %.80s",
                             ov_err[0] ? ov_err : "metadata error");
                    return -5;
                }
                if (skipped_peers > 0U) {
                    push_info(ctx, "warning: skipped %u invalid/empty peer slot(s)", skipped_peers);
                }
            } else if (super_cand[0] && access(super_cand, F_OK) == 0) {
                rec_lp_overlap_info_t ov;
                uint32_t found_slots = 0U;
                uint32_t skipped_peers = 0U;
                char ov_err[128] = "";
                int ov_rc = rec_lp_check_super_any_slot_overlap(
                    super_cand, part, &ov, &found_slots, &skipped_peers, ov_err, sizeof(ov_err));
                if (ov_rc == 1) {
                    ctx->flash_blocked_count++;
                    snprintf(resp_out, FB_RESP_CAP,
                             "FAILCross-slot overlap: %.24s vs slot%u:%.24s; delete+create or realloc",
                             part, ov.peer_slot_idx, ov.peer_part_name);
                    return -7;
                }
                if (ov_rc < 0) {
                    ctx->flash_blocked_count++;
                    snprintf(resp_out, FB_RESP_CAP, "FAILCross-slot check failed: %.80s",
                             ov_err[0] ? ov_err : "metadata error");
                    return -5;
                }
                if (skipped_peers > 0U) {
                    push_info(ctx, "warning: skipped %u invalid/empty peer slot(s)", skipped_peers);
                }
            }
        }

        char target_path[512];
        snprintf(target_path, sizeof(target_path), "%s/%s",
                 is_logical ? ctx->mapper_dir : ctx->dev_by_name_dir, part);

        /* Tear down active dm-linear mappings BEFORE overwriting super block device */
        if (strcmp(part, "super") == 0) {
            uint32_t removed = 0U;
            if (rec_lp_teardown_dm_devices(ctx->has_lp_meta ? &ctx->lp_meta : NULL,
                                           ctx->dm_ctrl_path[0] ? ctx->dm_ctrl_path : NULL,
                                           ctx->mapper_dir,
                                           ctx->dm_teardown_hook, ctx->dm_test_ctx,
                                           &removed) != 0) {
                ctx->flash_blocked_count++;
                snprintf(resp_out, FB_RESP_CAP,
                         "FAILFailed tearing down active dm-linear mappings before flash:super");
                return -5;
            }
            ctx->has_lp_meta = 0;
            ctx->super_dm_teardowns++;
        }

        int fd = open(target_path, O_WRONLY | O_CLOEXEC);
        uint64_t base_off = 0ULL;
        uint64_t max_bytes = 0ULL;
        int multi_ext_idx = -1;

        if (fd >= 0 && is_logical && ctx->has_lp_meta) {
            int lidx = rec_lp_find_partition(&ctx->lp_meta, part);
            if (lidx >= 0) {
                if (ctx->lp_meta.partitions[lidx].total_bytes == 0ULL) {
                    close(fd);
                    snprintf(resp_out, FB_RESP_CAP, "FAILPartition size is 0 (resize before flash)");
                    return -4;
                }
                max_bytes = ctx->lp_meta.partitions[lidx].total_bytes;
            }
        }

        /* If mapper node is absent in host test / non-dm mode, write directly to super extents! */
        if (fd < 0 && is_logical && ctx->has_lp_meta && ctx->super_path[0]) {
            int lidx = rec_lp_find_partition(&ctx->lp_meta, part);
            if (lidx >= 0) {
                const rec_lp_partition_t *pt = &ctx->lp_meta.partitions[lidx];
                if (pt->num_extents == 0U || pt->total_bytes == 0ULL) {
                    snprintf(resp_out, FB_RESP_CAP, "FAILPartition size is 0 (resize before flash)");
                    return -4;
                }
                if (pt->num_extents == 1U) {
                    if (pt->first_extent_index >= ctx->lp_meta.num_extents ||
                        ctx->lp_meta.extents[pt->first_extent_index].target_type != LP_TARGET_TYPE_LINEAR ||
                        ctx->lp_meta.extents[pt->first_extent_index].target_source != 0U) {
                        snprintf(resp_out, FB_RESP_CAP, "FAILPartition extent is non-linear (cannot direct-write)");
                        return -5;
                    }
                    const rec_lp_extent_t *ex = &ctx->lp_meta.extents[pt->first_extent_index];
                    uint64_t total_sec = ctx->lp_meta.super_total_bytes / LP_SECTOR_BYTES;
                    if (ex->target_data < ctx->lp_meta.first_logical_sector ||
                        ex->num_sectors > total_sec ||
                        ex->target_data > total_sec - ex->num_sectors ||
                        ex->target_data > (uint64_t)INT64_MAX / LP_SECTOR_BYTES) {
                        snprintf(resp_out, FB_RESP_CAP, "FAILPartition extent overlaps super metadata");
                        return -5;
                    }
                    fd = open(ctx->super_path, O_WRONLY | O_CLOEXEC);
                    if (fd >= 0) {
                        base_off = ex->target_data * LP_SECTOR_BYTES;
                        max_bytes = pt->total_bytes;
                    }
                } else {
                    fd = open(ctx->super_path, O_WRONLY | O_CLOEXEC);
                    if (fd >= 0) {
                        multi_ext_idx = lidx;
                    }
                }
            }
        }
        if (fd < 0) {
            snprintf(resp_out, FB_RESP_CAP, "FAILCannot open target block device");
            return -4;
        }

        char err[112] = "";
        uint64_t wr = 0;
        int wrc = (multi_ext_idx >= 0)
                      ? write_image_to_lp_extents(fd, &ctx->lp_meta,
                                                  &ctx->lp_meta.partitions[multi_ext_idx],
                                                  ctx->dl_buf, ctx->dl_size,
                                                  &wr, err, sizeof(err))
                      : rec_fastbootd_write_image_fd(fd, base_off, max_bytes,
                                                     ctx->dl_buf, ctx->dl_size,
                                                     &wr, err, sizeof(err));
        close(fd);
        if (wrc != 0) {
            snprintf(resp_out, FB_RESP_CAP, "FAILFlash error: %.108s", err[0] ? err : "io");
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
        if (!fb_check_lp_not_uncertain(ctx, resp_out, "partition create")) {
            return -8;
        }
        if (!ctx->has_lp_meta || !ctx->super_path[0]) {
            snprintf(resp_out, FB_RESP_CAP, "FAILSuper metadata unavailable");
            return -1;
        }
        char buf[128];
        if (strlen(cmd + 25) >= sizeof(buf)) {
            snprintf(resp_out, FB_RESP_CAP, "FAILMalformed create-logical-partition");
            return -1;
        }
        snprintf(buf, sizeof(buf), "%s", cmd + 25);
        char *colon = strchr(buf, ':');
        if (!colon) {
            snprintf(resp_out, FB_RESP_CAP, "FAILMalformed create-logical-partition");
            return -1;
        }
        *colon = '\0';
        uint64_t sz = 0ULL;
        if (parse_u64_strict(colon + 1, &sz) != 0) {
            snprintf(resp_out, FB_RESP_CAP, "FAILInvalid size");
            return -1;
        }
        if (!fb_check_battery_ok(ctx, resp_out, "partition create")) {
            return -6;
        }
        rec_lp_metadata_t *staged = (rec_lp_metadata_t *)malloc(sizeof(*staged));
        if (!staged) {
            snprintf(resp_out, FB_RESP_CAP, "FAILOut of memory");
            return -2;
        }
        *staged = ctx->lp_meta;
        char err[96] = "";
        rec_lp_metadata_t *peers = NULL;
        uint32_t peer_cnt = 0U;
        uint32_t peer_slots[REC_LP_MAX_SLOTS];
        uint32_t skipped_peers = 0U;
        memset(peer_slots, 0, sizeof(peer_slots));
        if (rec_lp_load_peer_slots(ctx->super_path, ctx->lp_slot_idx,
                                   &peers, &peer_cnt, peer_slots, &skipped_peers,
                                   err, sizeof(err)) != 0) {
            free(staged);
            snprintf(resp_out, FB_RESP_CAP, "FAIL%.110s", err[0] ? err : "peer slot load failed");
            return -2;
        }
        if (skipped_peers > 0U) {
            push_info(ctx, "warning: skipped %u invalid/empty peer slot(s)", skipped_peers);
        }
        int crc = rec_lp_create_partition_ex(staged, buf, sz, peers, peer_cnt, err, sizeof(err));
        free(peers);
        int wrc = 0;
        if (crc != 0 || (wrc = fb_write_super_checked(ctx, staged, err, sizeof(err))) != 0) {
            if (crc == -1 || crc == -8) ctx->flash_blocked_count++;
            free(staged);
            snprintf(resp_out, FB_RESP_CAP, "FAIL%.110s", err[0] ? err : "create failed");
            return rec_lp_write_rc_is_uncertain(wrc) ? -8 : -2;
        }
        ctx->lp_meta = *staged;
        free(staged);
        (void)rec_lp_sync_dm_linear(&ctx->lp_meta, ctx->super_path,
                                    ctx->dm_ctrl_path[0] ? ctx->dm_ctrl_path : NULL,
                                    ctx->dev_dir, ctx->mapper_dir,
                                    ctx->dm_test_hook, ctx->dm_test_ctx, NULL);
        snprintf(resp_out, FB_RESP_CAP, "OKAY");
        return 0;
    }

    if (strncmp(cmd, "delete-logical-partition:", 25) == 0) {
        if (!fb_check_lp_not_uncertain(ctx, resp_out, "partition delete")) {
            return -8;
        }
        if (!ctx->has_lp_meta || !ctx->super_path[0]) {
            snprintf(resp_out, FB_RESP_CAP, "FAILSuper metadata unavailable");
            return -1;
        }
        if (!fb_check_battery_ok(ctx, resp_out, "partition delete")) {
            return -6;
        }
        const char *pname = cmd + 25;
        char resolved_del[96];
        if (rec_lp_find_partition(&ctx->lp_meta, pname) < 0 &&
            build_slotted_name(ctx, pname, resolved_del, sizeof(resolved_del)) == 0 &&
            rec_lp_find_partition(&ctx->lp_meta, resolved_del) >= 0) {
            pname = resolved_del;
        }
        rec_lp_metadata_t *staged = (rec_lp_metadata_t *)malloc(sizeof(*staged));
        if (!staged) {
            snprintf(resp_out, FB_RESP_CAP, "FAILOut of memory");
            return -2;
        }
        *staged = ctx->lp_meta;
        char err[80] = "";
        int drc = rec_lp_delete_partition(staged, pname, err, sizeof(err));
        int wrc = 0;
        if (drc != 0 || (wrc = fb_write_super_checked(ctx, staged, err, sizeof(err))) != 0) {
            if (drc == -1) ctx->flash_blocked_count++;
            free(staged);
            snprintf(resp_out, FB_RESP_CAP, "FAIL%.110s", err[0] ? err : "delete failed");
            return rec_lp_write_rc_is_uncertain(wrc) ? -8 : -2;
        }
        ctx->lp_meta = *staged;
        free(staged);
        (void)rec_lp_remove_dm_device(pname,
                                      ctx->dm_ctrl_path[0] ? ctx->dm_ctrl_path : NULL,
                                      ctx->mapper_dir,
                                      ctx->dm_teardown_hook, ctx->dm_test_ctx);
        snprintf(resp_out, FB_RESP_CAP, "OKAY");
        return 0;
    }

    if (strncmp(cmd, "resize-logical-partition:", 25) == 0) {
        if (!fb_check_lp_not_uncertain(ctx, resp_out, "partition resize")) {
            return -8;
        }
        if (!ctx->has_lp_meta || !ctx->super_path[0]) {
            snprintf(resp_out, FB_RESP_CAP, "FAILSuper metadata unavailable");
            return -1;
        }
        char buf[128];
        if (strlen(cmd + 25) >= sizeof(buf)) {
            snprintf(resp_out, FB_RESP_CAP, "FAILMalformed resize-logical-partition");
            return -1;
        }
        snprintf(buf, sizeof(buf), "%s", cmd + 25);
        char *colon = strchr(buf, ':');
        if (!colon) {
            snprintf(resp_out, FB_RESP_CAP, "FAILMalformed resize-logical-partition");
            return -1;
        }
        *colon = '\0';
        uint64_t sz = 0ULL;
        if (parse_u64_strict(colon + 1, &sz) != 0) {
            snprintf(resp_out, FB_RESP_CAP, "FAILInvalid size");
            return -1;
        }
        if (!fb_check_battery_ok(ctx, resp_out, "partition resize")) {
            return -6;
        }
        const char *target_lp = buf;
        char resolved_rsz[96];
        if (rec_lp_find_partition(&ctx->lp_meta, target_lp) < 0 &&
            build_slotted_name(ctx, target_lp, resolved_rsz, sizeof(resolved_rsz)) == 0 &&
            rec_lp_find_partition(&ctx->lp_meta, resolved_rsz) >= 0) {
            target_lp = resolved_rsz;
        }
        rec_lp_metadata_t *staged = (rec_lp_metadata_t *)malloc(sizeof(*staged));
        if (!staged) {
            snprintf(resp_out, FB_RESP_CAP, "FAILOut of memory");
            return -2;
        }
        *staged = ctx->lp_meta;
        char err[96] = "";
        rec_lp_metadata_t *peers = NULL;
        uint32_t peer_cnt = 0U;
        uint32_t peer_slots[REC_LP_MAX_SLOTS];
        uint32_t skipped_peers = 0U;
        memset(peer_slots, 0, sizeof(peer_slots));
        if (rec_lp_load_peer_slots(ctx->super_path, ctx->lp_slot_idx,
                                   &peers, &peer_cnt, peer_slots, &skipped_peers,
                                   err, sizeof(err)) != 0) {
            free(staged);
            snprintf(resp_out, FB_RESP_CAP, "FAIL%.110s", err[0] ? err : "peer slot load failed");
            return -2;
        }
        if (skipped_peers > 0U) {
            push_info(ctx, "warning: skipped %u invalid/empty peer slot(s)", skipped_peers);
        }
        if (sz > 0ULL && rec_lp_find_partition(staged, target_lp) >= 0) {
            rec_lp_overlap_info_t ov;
            int ov_rc = lp_check_cross_slot_overlap(staged, target_lp, peers, peer_cnt,
                                                    peer_slots, &ov, err, sizeof(err));
            if (ov_rc == 1) {
                ctx->flash_blocked_count++;
                free(peers);
                free(staged);
                snprintf(resp_out, FB_RESP_CAP,
                         "FAILCross-slot overlap: %.24s vs slot%u:%.24s; delete+create or realloc",
                         target_lp, ov.peer_slot_idx, ov.peer_part_name);
                return -7;
            }
            if (ov_rc < 0) {
                ctx->flash_blocked_count++;
                free(peers);
                free(staged);
                snprintf(resp_out, FB_RESP_CAP, "FAIL%.110s", err[0] ? err : "cross-slot check failed");
                return -2;
            }
        }
        int rrc = rec_lp_resize_partition_ex(staged, target_lp, sz, peers, peer_cnt,
                                             err, sizeof(err));
        free(peers);
        if (rrc != 0) {
            if (rrc == -1 || rrc == -7) ctx->flash_blocked_count++;
            free(staged);
            snprintf(resp_out, FB_RESP_CAP, "FAIL%.110s", err[0] ? err : "resize failed");
            return -2;
        }
        if (memcmp(staged, &ctx->lp_meta, sizeof(*staged)) == 0) {
            /* Same aligned size no-op: keep exact metadata & dm-linear mapping untouched */
            free(staged);
            snprintf(resp_out, FB_RESP_CAP, "OKAY");
            return 0;
        }
        int wrc = fb_write_super_checked(ctx, staged, err, sizeof(err));
        if (wrc != 0) {
            free(staged);
            snprintf(resp_out, FB_RESP_CAP, "FAIL%.110s", err[0] ? err : "resize write failed");
            return rec_lp_write_rc_is_uncertain(wrc) ? -8 : -2;
        }
        ctx->lp_meta = *staged;
        free(staged);
        if (sz == 0ULL) {
            (void)rec_lp_remove_dm_device(target_lp,
                                          ctx->dm_ctrl_path[0] ? ctx->dm_ctrl_path : NULL,
                                          ctx->mapper_dir,
                                          ctx->dm_teardown_hook, ctx->dm_test_ctx);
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
    if (ctx->pending_dl_expect == 0 || len > ctx->pending_dl_expect ||
        !ctx->dl_buf || ctx->dl_size > ctx->dl_cap || len > ctx->dl_cap - ctx->dl_size) {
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

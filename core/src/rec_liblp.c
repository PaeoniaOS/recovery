/* SPDX-License-Identifier: Apache-2.0
 * rec_liblp.c - Clean-Room Android `liblp` v10.x Parser, Writer & `dm-linear` Mapper
 */
#define _GNU_SOURCE
#include "rec_liblp.h"
#include "rec_crypto.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/dm-ioctl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <sys/types.h>
#include <unistd.h>

static void lp_err(char *buf, size_t cap, const char *msg) {
    if (!buf || cap == 0) return;
    snprintf(buf, cap, "%s", msg ? msg : "");
}

static uint16_t rd16(const uint8_t *p) {
    return (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8));
}

static uint32_t rd32(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static uint64_t rd64(const uint8_t *p) {
    return (uint64_t)rd32(p) | ((uint64_t)rd32(p + 4) << 32);
}

static void wr16(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)(v & 0xFFU);
    p[1] = (uint8_t)((v >> 8) & 0xFFU);
}

static void wr32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v & 0xFFU);
    p[1] = (uint8_t)((v >> 8) & 0xFFU);
    p[2] = (uint8_t)((v >> 16) & 0xFFU);
    p[3] = (uint8_t)((v >> 24) & 0xFFU);
}

static void wr64(uint8_t *p, uint64_t v) {
    wr32(p, (uint32_t)(v & 0xFFFFFFFFULL));
    wr32(p + 4, (uint32_t)(v >> 32));
}

static int pread_full(int fd, uint8_t *buf, size_t len, off_t off) {
    size_t got = 0;
    while (got < len) {
        ssize_t r = pread(fd, buf + got, len - got, off + (off_t)got);
        if (r < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        if (r == 0) return -1;
        got += (size_t)r;
    }
    return 0;
}

static int pwrite_full(int fd, const uint8_t *buf, size_t len, off_t off) {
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

static int verify_zeroed_sha256(const uint8_t *blob, size_t len, size_t sha_off) {
    if (sha_off + 32U > len || len > 4096U) return 0;
    uint8_t copy[4096];
    memcpy(copy, blob, len);
    memset(copy + sha_off, 0, 32U);
    uint8_t calc[32];
    rec_sha256_oneshot(copy, len, calc);
    return rec_ct_memeq(calc, blob + sha_off, 32U);
}

static int is_slot_a_name(const char *name) {
    if (!name) return 1;
    size_t n = strlen(name);
    return (n >= 2U && name[n - 2U] == '_' && name[n - 1U] == 'a') ? 1 : 0;
}

static int is_safe_lp_name(const char *name) {
    if (!name || name[0] == '\0') return 0;
    size_t n = strlen(name);
    if (n > 36U) return 0;
    if (is_slot_a_name(name)) return 0;
    for (size_t i = 0; i < n; ++i) {
        char c = name[i];
        if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
              (c >= '0' && c <= '9') || c == '_' || c == '-')) {
            return 0;
        }
    }
    return 1;
}

int rec_lp_parse_super(const char *super_path, uint32_t slot_idx,
                       rec_lp_metadata_t *out_meta,
                       char *err_buf, size_t err_cap) {
    if (!super_path || !out_meta) return -1;
    memset(out_meta, 0, sizeof(*out_meta));

    int fd = open(super_path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        lp_err(err_buf, err_cap, "cannot open super device/image");
        return -2;
    }

    uint8_t geom[LP_METADATA_GEOMETRY_SIZE];
    int geom_ok = 0;
    for (int copy = 0; copy < 2; ++copy) {
        off_t goff = (off_t)LP_PARTITION_RESERVED_BYTES +
                     (off_t)copy * (off_t)LP_METADATA_GEOMETRY_SIZE;
        if (pread_full(fd, geom, sizeof(geom), goff) != 0) continue;
        uint32_t gmagic = rd32(geom + 0);
        uint32_t gsize = rd32(geom + 4);
        if (gmagic == LP_METADATA_GEOMETRY_MAGIC && gsize >= 52U && gsize <= 4096U &&
            verify_zeroed_sha256(geom, gsize, 8U)) {
            geom_ok = 1;
            break;
        }
    }
    if (!geom_ok) {
        close(fd);
        lp_err(err_buf, err_cap, "invalid LpMetadataGeometry magic or SHA-256");
        return -3;
    }

    uint32_t max_sz = rd32(geom + 40);
    uint32_t slot_cnt = rd32(geom + 44);
    uint32_t blk_sz = rd32(geom + 48);
    if (max_sz < 128U || max_sz > 1048576U || slot_cnt < 1U || slot_cnt > 8U ||
        slot_idx >= slot_cnt) {
        close(fd);
        lp_err(err_buf, err_cap, "geometry max_size or slot_idx out of bounds");
        return -4;
    }

    uint8_t *mbuf = (uint8_t *)malloc(max_sz);
    if (!mbuf) {
        close(fd);
        return -5;
    }

    int meta_ok = 0;
    uint32_t hs = 0, ts = 0;
    for (int backup = 0; backup < 2; ++backup) {
        off_t moff = (off_t)LP_PARTITION_RESERVED_BYTES +
                     2 * (off_t)LP_METADATA_GEOMETRY_SIZE +
                     (off_t)max_sz * (off_t)(slot_idx + (backup ? slot_cnt : 0U));
        if (pread_full(fd, mbuf, max_sz, moff) != 0) continue;
        if (rd32(mbuf + 0) != LP_METADATA_HEADER_MAGIC) continue;
        uint16_t maj = rd16(mbuf + 4);
        hs = rd32(mbuf + 8);
        ts = rd32(mbuf + 44);
        if (maj != 10U || hs < 128U || hs > 4096U || hs > max_sz || ts > max_sz - hs) {
            continue;
        }
        uint8_t tsha[32];
        rec_sha256_oneshot(mbuf + hs, ts, tsha);
        if (verify_zeroed_sha256(mbuf, hs, 12U) && rec_ct_memeq(tsha, mbuf + 48U, 32U)) {
            meta_ok = 1;
            break;
        }
    }
    close(fd);
    if (!meta_ok) {
        free(mbuf);
        lp_err(err_buf, err_cap, "invalid LpMetadataHeader magic or checksum");
        return -6;
    }

    uint32_t p_off = rd32(mbuf + 80),  p_num = rd32(mbuf + 84),  p_es = rd32(mbuf + 88);
    uint32_t e_off = rd32(mbuf + 92),  e_num = rd32(mbuf + 96),  e_es = rd32(mbuf + 100);
    uint32_t g_off = rd32(mbuf + 104), g_num = rd32(mbuf + 108), g_es = rd32(mbuf + 112);
    uint32_t b_off = rd32(mbuf + 116), b_num = rd32(mbuf + 120), b_es = rd32(mbuf + 124);

    if ((p_num > 0 && p_es < 52U) || (e_num > 0 && e_es < 24U) ||
        (g_num > 0 && g_es < 48U) || b_num < 1U || b_es < 64U ||
        p_num > REC_LP_MAX_PARTITIONS || e_num > REC_LP_MAX_EXTENTS ||
        g_num > REC_LP_MAX_GROUPS ||
        (uint64_t)p_off + (uint64_t)p_num * p_es > ts ||
        (uint64_t)e_off + (uint64_t)e_num * e_es > ts ||
        (uint64_t)g_off + (uint64_t)g_num * g_es > ts ||
        (uint64_t)b_off + (uint64_t)b_num * b_es > ts) {
        free(mbuf);
        lp_err(err_buf, err_cap, "LpMetadata table descriptor bounds invalid");
        return -7;
    }

    const uint8_t *tbl = mbuf + hs;
    out_meta->metadata_max_size = max_sz;
    out_meta->metadata_slot_count = slot_cnt;
    out_meta->logical_block_size = blk_sz ? blk_sz : 4096U;
    out_meta->major_version = rd16(mbuf + 4);
    out_meta->minor_version = rd16(mbuf + 6);
    out_meta->header_size = hs;

    const uint8_t *bd = tbl + b_off;
    out_meta->first_logical_sector = rd64(bd + 0);
    out_meta->alignment = rd32(bd + 8);
    out_meta->alignment_offset = rd32(bd + 12);
    out_meta->super_total_bytes = rd64(bd + 16);
    memcpy(out_meta->super_part_name, bd + 24, 36U);
    out_meta->super_part_name[36] = '\0';
    out_meta->super_flags = rd32(bd + 60);

    out_meta->num_extents = e_num;
    for (uint32_t i = 0; i < e_num; ++i) {
        const uint8_t *ep = tbl + e_off + (size_t)i * e_es;
        out_meta->extents[i].num_sectors = rd64(ep + 0);
        out_meta->extents[i].target_type = rd32(ep + 8);
        out_meta->extents[i].target_data = rd64(ep + 12);
        out_meta->extents[i].target_source = rd32(ep + 20);
    }

    out_meta->num_groups = g_num;
    for (uint32_t i = 0; i < g_num; ++i) {
        const uint8_t *gp = tbl + g_off + (size_t)i * g_es;
        memcpy(out_meta->groups[i].name, gp + 0, 36U);
        out_meta->groups[i].name[36] = '\0';
        out_meta->groups[i].flags = rd32(gp + 36);
        out_meta->groups[i].maximum_size = rd64(gp + 40);
    }

    out_meta->num_partitions = p_num;
    for (uint32_t i = 0; i < p_num; ++i) {
        const uint8_t *pp = tbl + p_off + (size_t)i * p_es;
        rec_lp_partition_t *dst = &out_meta->partitions[i];
        memcpy(dst->name, pp + 0, 36U);
        dst->name[36] = '\0';
        dst->attributes = rd32(pp + 36);
        dst->first_extent_index = rd32(pp + 40);
        dst->num_extents = rd32(pp + 44);
        dst->group_index = rd32(pp + 48);

        if (dst->first_extent_index > e_num ||
            dst->num_extents > e_num - dst->first_extent_index) {
            free(mbuf);
            lp_err(err_buf, err_cap, "partition extent range out of bounds");
            return -8;
        }
        uint64_t pbytes = 0;
        for (uint32_t k = 0; k < dst->num_extents; ++k) {
            const rec_lp_extent_t *ex = &out_meta->extents[dst->first_extent_index + k];
            pbytes += ex->num_sectors * LP_SECTOR_BYTES;
        }
        dst->total_bytes = pbytes;
    }

    free(mbuf);
    lp_err(err_buf, err_cap, "");
    return 0;
}

static size_t serialize_slot_metadata(const rec_lp_metadata_t *meta,
                                      uint8_t *out_buf, size_t cap) {
    uint32_t hs = (meta->header_size >= 128U && meta->header_size <= 256U)
                      ? meta->header_size
                      : 128U;
    uint32_t p_bytes = meta->num_partitions * 52U;
    uint32_t e_bytes = meta->num_extents * 24U;
    uint32_t g_bytes = meta->num_groups * 48U;
    uint32_t b_bytes = 64U;
    uint32_t ts = p_bytes + e_bytes + g_bytes + b_bytes;
    if ((size_t)hs + (size_t)ts > cap) return 0;

    memset(out_buf, 0, cap);
    uint8_t *tbl = out_buf + hs;
    uint32_t cur = 0;

    uint32_t p_off = cur;
    for (uint32_t i = 0; i < meta->num_partitions; ++i) {
        uint8_t *pp = tbl + cur;
        size_t nlen = strnlen(meta->partitions[i].name, 36U);
        memcpy(pp + 0, meta->partitions[i].name, nlen);
        wr32(pp + 36, meta->partitions[i].attributes);
        wr32(pp + 40, meta->partitions[i].first_extent_index);
        wr32(pp + 44, meta->partitions[i].num_extents);
        wr32(pp + 48, meta->partitions[i].group_index);
        cur += 52U;
    }

    uint32_t e_off = cur;
    for (uint32_t i = 0; i < meta->num_extents; ++i) {
        uint8_t *ep = tbl + cur;
        wr64(ep + 0, meta->extents[i].num_sectors);
        wr32(ep + 8, meta->extents[i].target_type);
        wr64(ep + 12, meta->extents[i].target_data);
        wr32(ep + 20, meta->extents[i].target_source);
        cur += 24U;
    }

    uint32_t g_off = cur;
    for (uint32_t i = 0; i < meta->num_groups; ++i) {
        uint8_t *gp = tbl + cur;
        size_t nlen = strnlen(meta->groups[i].name, 36U);
        memcpy(gp + 0, meta->groups[i].name, nlen);
        wr32(gp + 36, meta->groups[i].flags);
        wr64(gp + 40, meta->groups[i].maximum_size);
        cur += 48U;
    }

    uint32_t b_off = cur;
    {
        uint8_t *bd = tbl + cur;
        wr64(bd + 0, meta->first_logical_sector);
        wr32(bd + 8, meta->alignment ? meta->alignment : 1048576U);
        wr32(bd + 12, meta->alignment_offset);
        wr64(bd + 16, meta->super_total_bytes);
        const char *sn = meta->super_part_name[0] ? meta->super_part_name : "super";
        memcpy(bd + 24, sn, strnlen(sn, 36U));
        wr32(bd + 60, meta->super_flags);
        cur += 64U;
    }

    wr32(out_buf + 0, LP_METADATA_HEADER_MAGIC);
    wr16(out_buf + 4, 10U);
    wr16(out_buf + 6, meta->minor_version);
    wr32(out_buf + 8, hs);
    wr32(out_buf + 44, ts);
    rec_sha256_oneshot(tbl, ts, out_buf + 48);

    wr32(out_buf + 80, p_off); wr32(out_buf + 84, meta->num_partitions); wr32(out_buf + 88, 52U);
    wr32(out_buf + 92, e_off); wr32(out_buf + 96, meta->num_extents);    wr32(out_buf + 100, 24U);
    wr32(out_buf + 104, g_off); wr32(out_buf + 108, meta->num_groups);   wr32(out_buf + 112, 48U);
    wr32(out_buf + 116, b_off); wr32(out_buf + 120, 1U);                 wr32(out_buf + 124, 64U);

    uint8_t hsha[32];
    rec_sha256_oneshot(out_buf, hs, hsha);
    memcpy(out_buf + 12, hsha, 32U);
    return (size_t)hs + (size_t)ts;
}

int rec_lp_init_empty_super_file(const char *super_path, uint64_t total_bytes,
                                 uint32_t metadata_max_size, uint32_t slot_count) {
    if (!super_path || metadata_max_size < 4096U || slot_count < 1U || slot_count > 4U) {
        return -1;
    }
    uint64_t meta_end = (uint64_t)LP_PARTITION_RESERVED_BYTES +
                        2ULL * LP_METADATA_GEOMETRY_SIZE +
                        (uint64_t)metadata_max_size * (uint64_t)(slot_count * 2U);
    uint64_t first_sec = ((meta_end + 65535ULL) & ~65535ULL) / LP_SECTOR_BYTES;
    if (total_bytes <= first_sec * LP_SECTOR_BYTES + 65536ULL) return -2;

    int fd = open(super_path, O_RDWR | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    if (fd < 0) return -3;
    if (ftruncate(fd, (off_t)total_bytes) != 0) {
        close(fd);
        return -4;
    }

    uint8_t geom[LP_METADATA_GEOMETRY_SIZE];
    memset(geom, 0, sizeof(geom));
    wr32(geom + 0, LP_METADATA_GEOMETRY_MAGIC);
    wr32(geom + 4, 52U);
    wr32(geom + 40, metadata_max_size);
    wr32(geom + 44, slot_count);
    wr32(geom + 48, 4096U);
    uint8_t gsha[32];
    rec_sha256_oneshot(geom, 52U, gsha);
    memcpy(geom + 8, gsha, 32U);

    if (pwrite_full(fd, geom, sizeof(geom), 4096) != 0 ||
        pwrite_full(fd, geom, sizeof(geom), 8192) != 0) {
        close(fd);
        return -5;
    }
    close(fd);

    rec_lp_metadata_t meta;
    memset(&meta, 0, sizeof(meta));
    meta.metadata_max_size = metadata_max_size;
    meta.metadata_slot_count = slot_count;
    meta.logical_block_size = 4096U;
    meta.major_version = 10U;
    meta.minor_version = 2U;
    meta.header_size = 128U;
    meta.first_logical_sector = first_sec;
    meta.alignment = 65536U;
    meta.super_total_bytes = total_bytes;
    snprintf(meta.super_part_name, sizeof(meta.super_part_name), "super");
    meta.num_groups = 2U;
    snprintf(meta.groups[0].name, sizeof(meta.groups[0].name), "default");
    snprintf(meta.groups[1].name, sizeof(meta.groups[1].name), "xring_dynamic_partitions_b");
    meta.groups[1].maximum_size = total_bytes - first_sec * LP_SECTOR_BYTES;

    char err[64];
    for (uint32_t s = 0; s < slot_count; ++s) {
        if (rec_lp_write_super_slot(super_path, s, &meta, err, sizeof(err)) != 0) {
            return -6;
        }
    }
    return 0;
}

int rec_lp_write_super_slot(const char *super_path, uint32_t slot_idx,
                            const rec_lp_metadata_t *meta,
                            char *err_buf, size_t err_cap) {
    if (!super_path || !meta || slot_idx >= meta->metadata_slot_count) return -1;
    uint8_t *mbuf = (uint8_t *)malloc(meta->metadata_max_size);
    if (!mbuf) return -2;

    if (serialize_slot_metadata(meta, mbuf, meta->metadata_max_size) == 0) {
        free(mbuf);
        lp_err(err_buf, err_cap, "serialized metadata exceeds metadata_max_size");
        return -3;
    }

    int fd = open(super_path, O_RDWR | O_CLOEXEC);
    if (fd < 0) {
        free(mbuf);
        lp_err(err_buf, err_cap, "cannot open super for slot metadata write");
        return -4;
    }

    int rc = 0;
    for (int backup = 0; backup < 2; ++backup) {
        off_t moff = (off_t)LP_PARTITION_RESERVED_BYTES +
                     2 * (off_t)LP_METADATA_GEOMETRY_SIZE +
                     (off_t)meta->metadata_max_size *
                         (off_t)(slot_idx + (backup ? meta->metadata_slot_count : 0U));
        if (pwrite_full(fd, mbuf, meta->metadata_max_size, moff) != 0) {
            rc = -5;
            break;
        }
    }
    if (rc == 0 && fsync(fd) != 0) rc = -6;
    close(fd);
    free(mbuf);
    if (rc != 0) lp_err(err_buf, err_cap, "failed writing super metadata slot");
    return rc;
}

int rec_lp_find_partition(const rec_lp_metadata_t *meta, const char *part_name) {
    if (!meta || !part_name) return -1;
    for (uint32_t i = 0; i < meta->num_partitions; ++i) {
        if (strcmp(meta->partitions[i].name, part_name) == 0) return (int)i;
    }
    return -1;
}

static uint64_t find_free_contiguous_sector(const rec_lp_metadata_t *meta,
                                            uint64_t need_sectors,
                                            int ignore_part_idx) {
    const uint64_t align_sec = 8ULL; /* 4096B = 8 * 512B sectors */
    uint64_t total_sec = meta->super_total_bytes / LP_SECTOR_BYTES;
    uint64_t cand = (meta->first_logical_sector + align_sec - 1ULL) & ~(align_sec - 1ULL);
    if (cand < 64ULL) cand = 64ULL;

    for (uint32_t guard = 0; guard <= meta->num_extents + 4U; ++guard) {
        if (need_sectors > total_sec || cand > total_sec - need_sectors) return 0ULL;
        uint64_t cand_end = cand + need_sectors;
        int bumped = 0;

        for (uint32_t p = 0; p < meta->num_partitions; ++p) {
            if ((int)p == ignore_part_idx) continue;
            const rec_lp_partition_t *pt = &meta->partitions[p];
            for (uint32_t k = 0; k < pt->num_extents; ++k) {
                const rec_lp_extent_t *ex = &meta->extents[pt->first_extent_index + k];
                if (ex->num_sectors == 0 || ex->target_type != LP_TARGET_TYPE_LINEAR) continue;
                uint64_t ex_start = ex->target_data;
                uint64_t ex_end = ex_start + ex->num_sectors;
                if (cand < ex_end && cand_end > ex_start) {
                    cand = (ex_end + align_sec - 1ULL) & ~(align_sec - 1ULL);
                    bumped = 1;
                    break;
                }
            }
            if (bumped) break;
        }
        if (!bumped) return cand;
    }
    return 0ULL;
}

int rec_lp_create_partition(rec_lp_metadata_t *meta, const char *part_name,
                            uint64_t size_bytes, char *err_buf, size_t err_cap) {
    if (!meta || !is_safe_lp_name(part_name)) {
        lp_err(err_buf, err_cap, "BLOCKED: invalid or protected _a partition name");
        return -1;
    }
    if (rec_lp_find_partition(meta, part_name) >= 0) {
        lp_err(err_buf, err_cap, "logical partition already exists");
        return -2;
    }
    if (meta->num_partitions >= REC_LP_MAX_PARTITIONS) {
        lp_err(err_buf, err_cap, "partition table full");
        return -3;
    }

    uint64_t aligned_bytes = (size_bytes + 4095ULL) & ~4095ULL;
    uint64_t need_sec = aligned_bytes / LP_SECTOR_BYTES;
    uint32_t first_ext = meta->num_extents;
    uint32_t num_ext = 0U;

    if (need_sec > 0ULL) {
        if (meta->num_extents >= REC_LP_MAX_EXTENTS) {
            lp_err(err_buf, err_cap, "extent table full");
            return -4;
        }
        uint64_t start_sec = find_free_contiguous_sector(meta, need_sec, -1);
        if (start_sec == 0ULL) {
            lp_err(err_buf, err_cap, "insufficient contiguous space in super");
            return -5;
        }
        meta->extents[first_ext].num_sectors = need_sec;
        meta->extents[first_ext].target_type = LP_TARGET_TYPE_LINEAR;
        meta->extents[first_ext].target_data = start_sec;
        meta->extents[first_ext].target_source = 0U;
        meta->num_extents++;
        num_ext = 1U;
    }

    rec_lp_partition_t *pt = &meta->partitions[meta->num_partitions++];
    memset(pt, 0, sizeof(*pt));
    snprintf(pt->name, sizeof(pt->name), "%s", part_name);
    pt->attributes = LP_ATTR_READONLY | LP_ATTR_UPDATED;
    pt->first_extent_index = first_ext;
    pt->num_extents = num_ext;
    pt->group_index = (meta->num_groups > 1U) ? 1U : 0U;
    pt->total_bytes = need_sec * LP_SECTOR_BYTES;
    lp_err(err_buf, err_cap, "");
    return 0;
}

static void remove_partition_extents(rec_lp_metadata_t *meta, uint32_t pidx) {
    rec_lp_partition_t *pt = &meta->partitions[pidx];
    uint32_t first = pt->first_extent_index;
    uint32_t cnt = pt->num_extents;
    if (cnt == 0U) return;

    uint32_t tail = meta->num_extents - (first + cnt);
    if (tail > 0U) {
        memmove(&meta->extents[first], &meta->extents[first + cnt],
                (size_t)tail * sizeof(rec_lp_extent_t));
    }
    meta->num_extents -= cnt;
    pt->num_extents = 0U;
    pt->first_extent_index = 0U;
    pt->total_bytes = 0ULL;

    for (uint32_t i = 0; i < meta->num_partitions; ++i) {
        if (i == pidx) continue;
        if (meta->partitions[i].num_extents > 0U &&
            meta->partitions[i].first_extent_index > first) {
            meta->partitions[i].first_extent_index -= cnt;
        }
    }
}

int rec_lp_delete_partition(rec_lp_metadata_t *meta, const char *part_name,
                            char *err_buf, size_t err_cap) {
    if (!meta || !is_safe_lp_name(part_name)) {
        lp_err(err_buf, err_cap, "BLOCKED: invalid or protected _a partition name");
        return -1;
    }
    int idx = rec_lp_find_partition(meta, part_name);
    if (idx < 0) {
        lp_err(err_buf, err_cap, "logical partition not found");
        return -2;
    }

    remove_partition_extents(meta, (uint32_t)idx);
    uint32_t tail = meta->num_partitions - 1U - (uint32_t)idx;
    if (tail > 0U) {
        memmove(&meta->partitions[idx], &meta->partitions[idx + 1],
                (size_t)tail * sizeof(rec_lp_partition_t));
    }
    meta->num_partitions--;
    lp_err(err_buf, err_cap, "");
    return 0;
}

int rec_lp_resize_partition(rec_lp_metadata_t *meta, const char *part_name,
                            uint64_t new_size_bytes, char *err_buf, size_t err_cap) {
    if (!meta || !is_safe_lp_name(part_name)) {
        lp_err(err_buf, err_cap, "BLOCKED: invalid or protected _a partition name");
        return -1;
    }
    int idx = rec_lp_find_partition(meta, part_name);
    if (idx < 0) {
        lp_err(err_buf, err_cap, "logical partition not found");
        return -2;
    }

    uint64_t aligned_bytes = (new_size_bytes + 4095ULL) & ~4095ULL;
    uint64_t need_sec = aligned_bytes / LP_SECTOR_BYTES;
    if (need_sec == 0ULL) {
        remove_partition_extents(meta, (uint32_t)idx);
        lp_err(err_buf, err_cap, "");
        return 0;
    }

    uint64_t start_sec = find_free_contiguous_sector(meta, need_sec, idx);
    if (start_sec == 0ULL) {
        lp_err(err_buf, err_cap, "insufficient contiguous space in super for resize");
        return -3;
    }

    remove_partition_extents(meta, (uint32_t)idx);
    if (meta->num_extents >= REC_LP_MAX_EXTENTS) {
        lp_err(err_buf, err_cap, "extent table full");
        return -4;
    }
    uint32_t eidx = meta->num_extents++;
    meta->extents[eidx].num_sectors = need_sec;
    meta->extents[eidx].target_type = LP_TARGET_TYPE_LINEAR;
    meta->extents[eidx].target_data = start_sec;
    meta->extents[eidx].target_source = 0U;

    meta->partitions[idx].first_extent_index = eidx;
    meta->partitions[idx].num_extents = 1U;
    meta->partitions[idx].total_bytes = need_sec * LP_SECTOR_BYTES;
    meta->partitions[idx].attributes |= LP_ATTR_UPDATED;
    lp_err(err_buf, err_cap, "");
    return 0;
}

static void dm_init_hdr(struct dm_ioctl *d, size_t buf_sz, const char *name) {
    memset(d, 0, buf_sz);
    d->version[0] = 4;
    d->version[1] = 0;
    d->version[2] = 0;
    d->data_size = (uint32_t)buf_sz;
    d->data_start = (uint32_t)sizeof(struct dm_ioctl);
    if (name) snprintf(d->name, sizeof(d->name), "%s", name);
}

int rec_lp_sync_dm_linear(const rec_lp_metadata_t *meta,
                          const char *super_block_path,
                          const char *dm_ctrl_path,
                          const char *dev_dir,
                          const char *mapper_dir,
                          rec_dm_map_hook_t test_hook,
                          void *user_ctx,
                          uint32_t *out_mapped_count) {
    if (out_mapped_count) *out_mapped_count = 0U;
    if (!meta || !super_block_path || !mapper_dir) return -1;

    (void)mkdir(mapper_dir, 0755);
    (void)chmod(mapper_dir, 0755);

    int dm_fd = -1;
    struct stat super_st;
    memset(&super_st, 0, sizeof(super_st));
    if (!test_hook && dm_ctrl_path && dm_ctrl_path[0]) {
        dm_fd = open(dm_ctrl_path, O_RDWR | O_CLOEXEC);
        if (dm_fd < 0) return -2;
        if (stat(super_block_path, &super_st) != 0) {
            close(dm_fd);
            return -3;
        }
    }

    uint32_t mapped = 0U;
    uint8_t *io_buf = dm_fd >= 0 ? (uint8_t *)malloc(16384U) : NULL;

    for (uint32_t i = 0; i < meta->num_partitions; ++i) {
        const rec_lp_partition_t *pt = &meta->partitions[i];
        if (pt->num_extents == 0U || pt->total_bytes == 0ULL) continue;
        /* Never expose or remap stock _a logical volumes as writable targets */
        if (is_slot_a_name(pt->name)) continue;

        if (test_hook) {
            const rec_lp_extent_t *ex0 = &meta->extents[pt->first_extent_index];
            if (test_hook(pt->name, ex0->target_data * LP_SECTOR_BYTES,
                          pt->total_bytes, user_ctx) == 0) {
                mapped++;
            }
            continue;
        }

        if (dm_fd < 0 || !io_buf) continue;

        struct dm_ioctl *d = (struct dm_ioctl *)io_buf;
        /* Remove stale same-name mapping if present before recreating */
        dm_init_hdr(d, 16384U, pt->name);
        (void)ioctl(dm_fd, DM_DEV_REMOVE, d);

        dm_init_hdr(d, 16384U, pt->name);
        if (ioctl(dm_fd, DM_DEV_CREATE, d) != 0) continue;
        dev_t dm_dev = (dev_t)d->dev;
        unsigned int dm_minor = minor(dm_dev);

        dm_init_hdr(d, 16384U, pt->name);
        d->target_count = pt->num_extents;
        size_t off = sizeof(struct dm_ioctl);
        uint64_t logical_sec = 0ULL;
        int ok = 1;

        for (uint32_t k = 0; k < pt->num_extents; ++k) {
            const rec_lp_extent_t *ex = &meta->extents[pt->first_extent_index + k];
            if (off + sizeof(struct dm_target_spec) + 64U > 16384U) {
                ok = 0;
                break;
            }
            struct dm_target_spec *sp = (struct dm_target_spec *)(io_buf + off);
            memset(sp, 0, sizeof(*sp));
            sp->sector_start = logical_sec;
            sp->length = ex->num_sectors;
            snprintf(sp->target_type, sizeof(sp->target_type), "linear");

            char *arg = (char *)(sp + 1);
            int an = 0;
            if (S_ISBLK(super_st.st_mode)) {
                an = snprintf(arg, 64U, "%u:%u %llu",
                              major(super_st.st_rdev), minor(super_st.st_rdev),
                              (unsigned long long)ex->target_data);
            } else {
                an = snprintf(arg, 64U, "%s %llu",
                              super_block_path, (unsigned long long)ex->target_data);
            }
            size_t entry_sz = (sizeof(struct dm_target_spec) + (size_t)an + 1U + 7U) & ~((size_t)7U);
            sp->next = (uint32_t)entry_sz;
            off += entry_sz;
            logical_sec += ex->num_sectors;
        }
        d->data_size = (uint32_t)off;

        if (!ok || ioctl(dm_fd, DM_TABLE_LOAD, d) != 0) {
            dm_init_hdr(d, 16384U, pt->name);
            (void)ioctl(dm_fd, DM_DEV_REMOVE, d);
            continue;
        }

        dm_init_hdr(d, 16384U, pt->name);
        if (ioctl(dm_fd, DM_DEV_SUSPEND, d) != 0) {
            dm_init_hdr(d, 16384U, pt->name);
            (void)ioctl(dm_fd, DM_DEV_REMOVE, d);
            continue;
        }

        char blk_node[384], map_link[384];
        snprintf(blk_node, sizeof(blk_node), "%s/block/dm-%u",
                 (dev_dir && dev_dir[0]) ? dev_dir : "/dev", dm_minor);
        (void)unlink(blk_node);
        (void)mknod(blk_node, S_IFBLK | 0600, dm_dev);

        snprintf(map_link, sizeof(map_link), "%s/%s", mapper_dir, pt->name);
        (void)unlink(map_link);
        if (symlink(blk_node, map_link) == 0) {
            mapped++;
        }
    }

    free(io_buf);
    if (dm_fd >= 0) close(dm_fd);
    if (out_mapped_count) *out_mapped_count = mapped;
    return 0;
}

static int add_unique_teardown_name(char names[128][40], uint32_t *io_count, const char *cand) {
    if (!cand || !is_safe_lp_name(cand) || is_slot_a_name(cand) || strcmp(cand, "control") == 0) {
        return 0;
    }
    for (uint32_t i = 0; i < *io_count; ++i) {
        if (strcmp(names[i], cand) == 0) return 0;
    }
    if (*io_count >= 128U) return 0;
    snprintf(names[*io_count], 40U, "%s", cand);
    (*io_count)++;
    return 1;
}

int rec_lp_teardown_dm_devices(const rec_lp_metadata_t *meta,
                               const char *dm_ctrl_path,
                               const char *mapper_dir,
                               rec_dm_teardown_hook_t test_hook,
                               void *user_ctx,
                               uint32_t *out_removed_count) {
    if (out_removed_count) *out_removed_count = 0U;
    if (!mapper_dir || !mapper_dir[0]) return -1;

    char names[128][40];
    uint32_t count = 0U;
    memset(names, 0, sizeof(names));

    if (meta) {
        for (uint32_t i = 0; i < meta->num_partitions; ++i) {
            const rec_lp_partition_t *pt = &meta->partitions[i];
            if (pt->num_extents == 0U || pt->total_bytes == 0ULL) continue;
            (void)add_unique_teardown_name(names, &count, pt->name);
        }
    }

    DIR *md = opendir(mapper_dir);
    if (md) {
        struct dirent *de;
        while ((de = readdir(md)) != NULL) {
            if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) continue;
            (void)add_unique_teardown_name(names, &count, de->d_name);
        }
        closedir(md);
    }

    int dm_fd = -1;
    if (!test_hook && dm_ctrl_path && dm_ctrl_path[0]) {
        dm_fd = open(dm_ctrl_path, O_RDWR | O_CLOEXEC);
    }

    uint32_t removed = 0U;
    struct dm_ioctl d;
    for (uint32_t i = 0; i < count; ++i) {
        int did_work = 0;
        if (test_hook) {
            test_hook(names[i], user_ctx);
            did_work = 1;
        }
        if (dm_fd >= 0) {
            dm_init_hdr(&d, sizeof(d), names[i]);
            if (ioctl(dm_fd, DM_DEV_REMOVE, &d) == 0) {
                did_work = 1;
            }
        }
        char map_link[384];
        snprintf(map_link, sizeof(map_link), "%s/%s", mapper_dir, names[i]);
        if (unlink(map_link) == 0) {
            did_work = 1;
        }
        if (did_work) {
            removed++;
        }
    }

    if (dm_fd >= 0) close(dm_fd);
    if (out_removed_count) *out_removed_count = removed;
    return 0;
}

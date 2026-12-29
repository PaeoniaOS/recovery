/* SPDX-License-Identifier: Apache-2.0
 * rec_liblp.c - Independent Android `liblp` v10.x Parser, Writer & `dm-linear` Mapper
 */
#define _GNU_SOURCE
#include "rec_liblp.h"
#include "rec_crypto.h"
#include "rec_ota_engine.h"

#include <ctype.h>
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

static char lp_slot_suffix_char(const char *name) {
    if (!name) return '\0';
    size_t n = strlen(name);
    if (n >= 2U && name[n - 2U] == '_' && (name[n - 1U] == 'a' || name[n - 1U] == 'b')) {
        return name[n - 1U];
    }
    return '\0';
}

static int lp_has_double_slot_suffix(const char *name) {
    if (!name) return 0;
    size_t n = strlen(name);
    if (n < 4U) return 0;
    char c1 = (char)tolower((unsigned char)name[n - 3U]);
    char c2 = (char)tolower((unsigned char)name[n - 1U]);
    return (name[n - 4U] == '_' && (c1 == 'a' || c1 == 'b') &&
            name[n - 2U] == '_' && (c2 == 'a' || c2 == 'b')) ? 1 : 0;
}

static int is_safe_lp_name(const char *name) {
    if (!name || name[0] == '\0') return 0;
    size_t n = strlen(name);
    if (n > 36U) return 0;
    if (lp_has_double_slot_suffix(name)) return 0;
    char lower[37];
    for (size_t i = 0; i < n; ++i) {
        char c = name[i];
        if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
              (c >= '0' && c <= '9') || c == '_' || c == '-')) {
            return 0;
        }
        lower[i] = (char)tolower((unsigned char)c);
    }
    lower[n] = '\0';
    if (strcmp(lower, "control") == 0) return 0;
    char base[37];
    memcpy(base, lower, n + 1U);
    if (n >= 2U && base[n - 2U] == '_' && (base[n - 1U] == 'a' || base[n - 1U] == 'b')) {
        base[n - 2U] = '\0';
    }
    if (base[0] == '\0') return 0;
    /* Block unslotted container names & physical boot-chain names from shadowing inside super */
    static const char *const kNonLogicalReserved[] = {
        "super", "dijun_ext",
        "boot", "init_boot", "vendor_boot", "recovery", "dtbo",
        "vbmeta", "vbmeta_system", "vbmeta_vendor"
    };
    for (size_t i = 0; i < sizeof(kNonLogicalReserved) / sizeof(kNonLogicalReserved[0]); ++i) {
        if (strcmp(base, kNonLogicalReserved[i]) == 0) return 0;
    }
    if (ota_is_partition_blacklisted(name)) return 0;
    return 1;
}

static uint64_t lp_align_sectors(const rec_lp_metadata_t *meta) {
    uint32_t lbs = (meta && meta->logical_block_size) ? meta->logical_block_size : 4096U;
    if (lbs < 4096U || (lbs % LP_SECTOR_BYTES) != 0U) return 8ULL;
    return (uint64_t)lbs / LP_SECTOR_BYTES;
}

static uint64_t lp_align_down_u64(uint64_t v, uint64_t a) {
    if (a <= 1ULL) return v;
    return (v / a) * a;
}

static uint64_t lp_align_up_u64(uint64_t v, uint64_t a) {
    if (a <= 1ULL) return v;
    uint64_t rem = v % a;
    if (rem == 0ULL) return v;
    uint64_t add = a - rem;
    if (v > UINT64_MAX - add) return UINT64_MAX;
    return v + add;
}

static uint64_t lp_raw_meta_end_sector(const rec_lp_metadata_t *meta) {
    uint64_t base = (uint64_t)LP_PARTITION_RESERVED_BYTES +
                    2ULL * (uint64_t)LP_METADATA_GEOMETRY_SIZE;
    uint64_t slot_span = (uint64_t)meta->metadata_max_size *
                         (uint64_t)meta->metadata_slot_count * 2ULL;
    uint64_t total = base + slot_span;
    return (total + LP_SECTOR_BYTES - 1ULL) / LP_SECTOR_BYTES;
}

static uint32_t lp_effective_header_size(const rec_lp_metadata_t *meta) {
    if (meta->minor_version >= 2U) {
        return 256U; /* AOSP liblp v10.2 requires sizeof(LpMetadataHeaderV1_2) == 256 */
    }
    return 128U;     /* AOSP liblp v10.0 / v10.1 strictly requires header_size == 128 */
}

static uint64_t lp_serialized_size(const rec_lp_metadata_t *meta) {
    uint32_t hs = lp_effective_header_size(meta);
    return (uint64_t)hs +
           (uint64_t)meta->num_partitions * 52ULL +
           (uint64_t)meta->num_extents * 24ULL +
           (uint64_t)meta->num_groups * 48ULL +
           64ULL;
}

typedef struct {
    uint64_t start;
    uint64_t end;
} lp_interval_t;

static int cmp_interval_asc(const void *a, const void *b) {
    const lp_interval_t *ia = (const lp_interval_t *)a;
    const lp_interval_t *ib = (const lp_interval_t *)b;
    if (ia->start < ib->start) return -1;
    if (ia->start > ib->start) return 1;
    if (ia->end < ib->end) return -1;
    if (ia->end > ib->end) return 1;
    return 0;
}

static void sort_intervals_asc(lp_interval_t *arr, uint32_t n) {
    if (!arr || n < 2U) return;
    qsort(arr, (size_t)n, sizeof(lp_interval_t), cmp_interval_asc);
}

static void sort_extents_by_lba_asc(rec_lp_extent_t *arr, uint32_t n) {
    for (uint32_t i = 1U; i < n; ++i) {
        rec_lp_extent_t key = arr[i];
        uint32_t j = i;
        while (j > 0U && arr[j - 1U].target_data > key.target_data) {
            arr[j] = arr[j - 1U];
            j--;
        }
        arr[j] = key;
    }
}

int rec_lp_validate_metadata(const rec_lp_metadata_t *meta,
                             char *err_buf, size_t err_cap) {
    if (!meta) {
        lp_err(err_buf, err_cap, "null lp metadata");
        return -1;
    }
    if (meta->num_partitions > REC_LP_MAX_PARTITIONS ||
        meta->num_extents > REC_LP_MAX_EXTENTS ||
        meta->num_groups < 1U || meta->num_groups > REC_LP_MAX_GROUPS) {
        lp_err(err_buf, err_cap, "metadata table counts out of bounds");
        return -2;
    }
    if (meta->metadata_max_size < 128U || meta->metadata_max_size > 1048576U ||
        meta->metadata_slot_count < 1U || meta->metadata_slot_count > 8U) {
        lp_err(err_buf, err_cap, "metadata slot geometry invalid");
        return -3;
    }
    if (lp_serialized_size(meta) > (uint64_t)meta->metadata_max_size) {
        lp_err(err_buf, err_cap, "serialized metadata exceeds metadata_max_size");
        return -4;
    }
    uint64_t total_sec = meta->super_total_bytes / LP_SECTOR_BYTES;
    uint64_t meta_end_sec = lp_raw_meta_end_sector(meta);
    if (meta->first_logical_sector < meta_end_sec || meta->first_logical_sector > total_sec) {
        lp_err(err_buf, err_cap, "first_logical_sector overlaps metadata slots or exceeds super");
        return -5;
    }

    uint8_t ext_owner[REC_LP_MAX_EXTENTS];
    memset(ext_owner, 0, sizeof(ext_owner));

    lp_interval_t used[REC_LP_MAX_EXTENTS];
    uint32_t used_cnt = 0U;
    uint64_t group_used[REC_LP_MAX_GROUPS];
    memset(group_used, 0, sizeof(group_used));

    for (uint32_t p = 0U; p < meta->num_partitions; ++p) {
        const rec_lp_partition_t *pt = &meta->partitions[p];
        size_t nlen = strnlen(pt->name, sizeof(pt->name));
        if (nlen == 0U || nlen > 36U) {
            lp_err(err_buf, err_cap, "invalid partition name length");
            return -6;
        }
        for (uint32_t q = 0U; q < p; ++q) {
            if (strcmp(meta->partitions[q].name, pt->name) == 0) {
                lp_err(err_buf, err_cap, "duplicate logical partition name");
                return -7;
            }
        }
        if (pt->group_index >= meta->num_groups) {
            lp_err(err_buf, err_cap, "partition group_index out of bounds");
            return -8;
        }
        if (pt->first_extent_index > meta->num_extents ||
            pt->num_extents > meta->num_extents - pt->first_extent_index) {
            lp_err(err_buf, err_cap, "partition extent slice out of bounds");
            return -9;
        }
        uint64_t pbytes = 0ULL;
        for (uint32_t k = 0U; k < pt->num_extents; ++k) {
            uint32_t eidx = pt->first_extent_index + k;
            if (ext_owner[eidx]) {
                lp_err(err_buf, err_cap, "shared extent index between partitions");
                return -10;
            }
            ext_owner[eidx] = 1U;
            const rec_lp_extent_t *ex = &meta->extents[eidx];
            if (ex->num_sectors > UINT64_MAX / LP_SECTOR_BYTES) {
                lp_err(err_buf, err_cap, "extent byte size overflow");
                return -11;
            }
            uint64_t eb = ex->num_sectors * LP_SECTOR_BYTES;
            if (pbytes > UINT64_MAX - eb) {
                lp_err(err_buf, err_cap, "partition total_bytes overflow");
                return -11;
            }
            pbytes += eb;
            if (ex->target_type == LP_TARGET_TYPE_LINEAR && ex->num_sectors > 0ULL) {
                if (ex->target_source != 0U) {
                    lp_err(err_buf, err_cap, "unsupported extent target_source");
                    return -12;
                }
                if (ex->target_data < meta->first_logical_sector ||
                    ex->target_data < meta_end_sec ||
                    ex->num_sectors > total_sec ||
                    ex->target_data > total_sec - ex->num_sectors) {
                    lp_err(err_buf, err_cap, "extent out of super logical range");
                    return -13;
                }
                used[used_cnt].start = ex->target_data;
                used[used_cnt].end = ex->target_data + ex->num_sectors;
                used_cnt++;
            } else if (ex->target_type != LP_TARGET_TYPE_LINEAR &&
                       ex->target_type != LP_TARGET_TYPE_ZERO) {
                lp_err(err_buf, err_cap, "unsupported extent target_type");
                return -14;
            }
        }
        if (pbytes != pt->total_bytes) {
            lp_err(err_buf, err_cap, "partition total_bytes mismatch with extents");
            return -15;
        }
        if (group_used[pt->group_index] > UINT64_MAX - pbytes) {
            lp_err(err_buf, err_cap, "partition group byte sum overflow");
            return -16;
        }
        group_used[pt->group_index] += pbytes;
    }

    sort_intervals_asc(used, used_cnt);
    for (uint32_t i = 1U; i < used_cnt; ++i) {
        if (used[i].start < used[i - 1U].end) {
            lp_err(err_buf, err_cap, "overlapping linear extents detected in super");
            return -17;
        }
    }

    for (uint32_t g = 0U; g < meta->num_groups; ++g) {
        if (meta->groups[g].maximum_size > 0ULL &&
            group_used[g] > meta->groups[g].maximum_size) {
            lp_err(err_buf, err_cap, "exceeds partition group maximum_size");
            return -18;
        }
    }
    return 0;
}

static int parse_geometry_from_fd(int fd, uint32_t *out_max_sz,
                                  uint32_t *out_slot_cnt, uint32_t *out_blk_sz,
                                  char *err_buf, size_t err_cap) {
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
        lp_err(err_buf, err_cap, "invalid LpMetadataGeometry magic or SHA-256");
        return -3;
    }

    uint32_t max_sz = rd32(geom + 40);
    uint32_t slot_cnt = rd32(geom + 44);
    uint32_t blk_sz = rd32(geom + 48);
    if (max_sz < 128U || max_sz > 1048576U || slot_cnt < 1U || slot_cnt > REC_LP_MAX_SLOTS) {
        lp_err(err_buf, err_cap, "geometry max_size or slot_count out of bounds");
        return -4;
    }
    if (out_max_sz) *out_max_sz = max_sz;
    if (out_slot_cnt) *out_slot_cnt = slot_cnt;
    if (out_blk_sz) *out_blk_sz = blk_sz;
    return 0;
}

static int parse_slot_from_buf(const uint8_t *mbuf, uint32_t max_sz, uint32_t slot_cnt,
                               uint32_t blk_sz, rec_lp_metadata_t *out_meta,
                               char *err_buf, size_t err_cap) {
    if (!mbuf || !out_meta) {
        lp_err(err_buf, err_cap, "invalid slot buffer arguments");
        return -4;
    }
    if (rd32(mbuf + 0) != LP_METADATA_HEADER_MAGIC) {
        lp_err(err_buf, err_cap, "invalid LpMetadataHeader magic or checksum");
        return -6;
    }
    uint16_t maj = rd16(mbuf + 4);
    uint32_t hs = rd32(mbuf + 8);
    uint32_t ts = rd32(mbuf + 44);
    if (maj != 10U || hs < 128U || hs > 4096U || hs > max_sz || ts > max_sz - hs) {
        lp_err(err_buf, err_cap, "invalid LpMetadataHeader magic or checksum");
        return -6;
    }
    uint8_t tsha[32];
    rec_sha256_oneshot(mbuf + hs, ts, tsha);
    if (!verify_zeroed_sha256(mbuf, hs, 12U) || !rec_ct_memeq(tsha, mbuf + 48U, 32U)) {
        lp_err(err_buf, err_cap, "invalid LpMetadataHeader magic or checksum");
        return -6;
    }

    uint32_t p_off = rd32(mbuf + 80),  p_num = rd32(mbuf + 84),  p_es = rd32(mbuf + 88);
    uint32_t e_off = rd32(mbuf + 92),  e_num = rd32(mbuf + 96),  e_es = rd32(mbuf + 100);
    uint32_t g_off = rd32(mbuf + 104), g_num = rd32(mbuf + 108), g_es = rd32(mbuf + 112);
    uint32_t b_off = rd32(mbuf + 116), b_num = rd32(mbuf + 120), b_es = rd32(mbuf + 124);

    if ((p_num > 0 && p_es < 52U) || (e_num > 0 && e_es < 24U) ||
        g_num < 1U || g_es < 48U || b_num < 1U || b_es < 64U ||
        (uint64_t)p_off + (uint64_t)p_num * p_es > ts ||
        (uint64_t)e_off + (uint64_t)e_num * e_es > ts ||
        (uint64_t)g_off + (uint64_t)g_num * g_es > ts ||
        (uint64_t)b_off + (uint64_t)b_num * b_es > ts) {
        lp_err(err_buf, err_cap, "LpMetadata table descriptor bounds invalid");
        return -7;
    }
    if (p_num > REC_LP_MAX_PARTITIONS || e_num > REC_LP_MAX_EXTENTS ||
        g_num > REC_LP_MAX_GROUPS) {
        lp_err(err_buf, err_cap, "verified LpMetadata slot exceeds static table capacity");
        return -10;
    }

    memset(out_meta, 0, sizeof(*out_meta));
    const uint8_t *tbl = mbuf + hs;
    out_meta->metadata_max_size = max_sz;
    out_meta->metadata_slot_count = slot_cnt;
    out_meta->logical_block_size = blk_sz ? blk_sz : 4096U;
    out_meta->major_version = maj;
    out_meta->minor_version = rd16(mbuf + 6);
    out_meta->header_size = hs;
    if (hs > 128U) {
        size_t xlen = (hs - 128U <= sizeof(out_meta->header_extra))
                          ? (size_t)(hs - 128U)
                          : sizeof(out_meta->header_extra);
        memcpy(out_meta->header_extra, mbuf + 128U, xlen);
    }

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
            lp_err(err_buf, err_cap, "partition extent range out of bounds");
            return -8;
        }
        if (dst->group_index >= g_num) {
            lp_err(err_buf, err_cap, "partition group_index out of bounds");
            return -8;
        }
        uint64_t pbytes = 0;
        for (uint32_t k = 0; k < dst->num_extents; ++k) {
            const rec_lp_extent_t *ex = &out_meta->extents[dst->first_extent_index + k];
            if (ex->num_sectors > UINT64_MAX / LP_SECTOR_BYTES) {
                lp_err(err_buf, err_cap, "partition extent size overflow");
                return -8;
            }
            uint64_t eb = ex->num_sectors * LP_SECTOR_BYTES;
            if (pbytes > UINT64_MAX - eb) {
                lp_err(err_buf, err_cap, "partition total_bytes overflow");
                return -8;
            }
            pbytes += eb;
        }
        dst->total_bytes = pbytes;
    }

    if (rec_lp_validate_metadata(out_meta, err_buf, err_cap) != 0) {
        return -9;
    }

    lp_err(err_buf, err_cap, "");
    return 0;
}

static int parse_slot_from_fd(int fd, uint32_t max_sz, uint32_t slot_cnt,
                              uint32_t blk_sz, uint32_t slot_idx,
                              uint8_t *mbuf, rec_lp_metadata_t *out_meta,
                              char *err_buf, size_t err_cap) {
    if (!mbuf || !out_meta || slot_idx >= slot_cnt) {
        lp_err(err_buf, err_cap, "geometry max_size or slot_idx out of bounds");
        return -4;
    }

    int last_rc = -6;
    char last_err[128] = "invalid LpMetadataHeader magic or checksum";

    for (int backup = 0; backup < 2; ++backup) {
        off_t moff = (off_t)LP_PARTITION_RESERVED_BYTES +
                     2 * (off_t)LP_METADATA_GEOMETRY_SIZE +
                     (off_t)max_sz * (off_t)(slot_idx + (backup ? slot_cnt : 0U));
        if (pread_full(fd, mbuf, max_sz, moff) != 0) continue;
        char perr[128] = "";
        int prc = parse_slot_from_buf(mbuf, max_sz, slot_cnt, blk_sz, out_meta,
                                      perr, sizeof(perr));
        if (prc == 0) {
            lp_err(err_buf, err_cap, "");
            return 0;
        }
        if (prc != -6) {
            last_rc = prc;
            snprintf(last_err, sizeof(last_err), "%s", perr);
        }
    }

    memset(out_meta, 0, sizeof(*out_meta));
    lp_err(err_buf, err_cap, last_err);
    return last_rc;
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

    uint32_t max_sz = 0U, slot_cnt = 0U, blk_sz = 0U;
    int grc = parse_geometry_from_fd(fd, &max_sz, &slot_cnt, &blk_sz, err_buf, err_cap);
    if (grc != 0) {
        close(fd);
        return grc;
    }
    if (slot_idx >= slot_cnt) {
        close(fd);
        lp_err(err_buf, err_cap, "geometry max_size or slot_idx out of bounds");
        return -4;
    }

    uint8_t *mbuf = (uint8_t *)malloc(max_sz);
    if (!mbuf) {
        close(fd);
        return -5;
    }

    int rc = parse_slot_from_fd(fd, max_sz, slot_cnt, blk_sz, slot_idx,
                                mbuf, out_meta, err_buf, err_cap);
    close(fd);
    free(mbuf);
    return rc;
}

int rec_lp_load_peer_slots(const char *super_path,
                           uint32_t active_slot_idx,
                           rec_lp_metadata_t **out_peers,
                           uint32_t *out_peer_count,
                           uint32_t out_peer_slot_indices[REC_LP_MAX_SLOTS],
                           uint32_t *out_skipped_invalid_slots,
                           char *err_buf, size_t err_cap) {
    if (out_peers) *out_peers = NULL;
    if (out_peer_count) *out_peer_count = 0U;
    if (out_skipped_invalid_slots) *out_skipped_invalid_slots = 0U;
    if (!super_path || !super_path[0] || !out_peers || !out_peer_count) {
        lp_err(err_buf, err_cap, "invalid peer slot loader arguments");
        return -1;
    }

    int fd = open(super_path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        lp_err(err_buf, err_cap, "cannot open super device/image for cross-slot scan");
        return -2;
    }

    uint32_t max_sz = 0U, slot_cnt = 0U, blk_sz = 0U;
    int grc = parse_geometry_from_fd(fd, &max_sz, &slot_cnt, &blk_sz, err_buf, err_cap);
    if (grc != 0) {
        close(fd);
        return grc;
    }
    if (active_slot_idx >= slot_cnt) {
        close(fd);
        lp_err(err_buf, err_cap, "active_slot_idx exceeds super metadata_slot_count");
        return -4;
    }
    if (slot_cnt <= 1U) {
        close(fd);
        lp_err(err_buf, err_cap, "");
        return 0;
    }

    uint8_t *mbuf = (uint8_t *)malloc(max_sz);
    rec_lp_metadata_t *peers = (rec_lp_metadata_t *)calloc((size_t)(slot_cnt - 1U), sizeof(*peers));
    if (!mbuf || !peers) {
        free(mbuf);
        free(peers);
        close(fd);
        lp_err(err_buf, err_cap, "out of memory loading peer super slots");
        return -5;
    }

    uint32_t loaded = 0U;
    uint32_t skipped = 0U;
    for (uint32_t s = 0U; s < slot_cnt; ++s) {
        if (s == active_slot_idx) continue;
        char slot_err[96] = "";
        int src = parse_slot_from_fd(fd, max_sz, slot_cnt, blk_sz, s,
                                     mbuf, &peers[loaded], slot_err, sizeof(slot_err));
        if (src == 0) {
            if (out_peer_slot_indices) out_peer_slot_indices[loaded] = s;
            loaded++;
        } else if (src == -10) {
            free(mbuf);
            free(peers);
            close(fd);
            lp_err(err_buf, err_cap,
                   "peer slot exceeds static table capacity; refusing cross-slot bypass");
            return -10;
        } else {
            skipped++;
        }
    }

    free(mbuf);
    close(fd);

    if (loaded == 0U) {
        free(peers);
        peers = NULL;
    }
    *out_peers = peers;
    *out_peer_count = loaded;
    if (out_skipped_invalid_slots) *out_skipped_invalid_slots = skipped;
    if (skipped > 0U && err_buf && err_cap > 0U) {
        snprintf(err_buf, err_cap, "warning: skipped %u invalid/empty peer slot(s)", skipped);
    } else {
        lp_err(err_buf, err_cap, "");
    }
    return 0;
}

int lp_check_cross_slot_overlap(const rec_lp_metadata_t *cur_meta,
                                const char *target_part_name,
                                const rec_lp_metadata_t *peer_metas,
                                uint32_t peer_count,
                                const uint32_t *peer_slot_indices,
                                rec_lp_overlap_info_t *out_info,
                                char *err_buf, size_t err_cap) {
    if (out_info) memset(out_info, 0, sizeof(*out_info));
    if (!cur_meta || !target_part_name || !target_part_name[0] ||
        peer_count > REC_LP_MAX_SLOTS || (peer_count > 0U && !peer_metas)) {
        lp_err(err_buf, err_cap, "invalid cross-slot overlap check arguments");
        return -1;
    }
    if (cur_meta->num_partitions > REC_LP_MAX_PARTITIONS ||
        cur_meta->num_extents > REC_LP_MAX_EXTENTS) {
        lp_err(err_buf, err_cap, "current metadata table counts out of bounds");
        return -2;
    }

    int tidx = rec_lp_find_partition(cur_meta, target_part_name);
    if (tidx < 0) {
        lp_err(err_buf, err_cap, "target logical partition not found");
        return -3;
    }
    const rec_lp_partition_t *tpt = &cur_meta->partitions[tidx];
    if (tpt->first_extent_index > cur_meta->num_extents ||
        tpt->num_extents > cur_meta->num_extents - tpt->first_extent_index) {
        lp_err(err_buf, err_cap, "target partition extent slice out of bounds");
        return -2;
    }

    uint32_t t_linear_cnt = 0U;
    for (uint32_t k = 0U; k < tpt->num_extents; ++k) {
        const rec_lp_extent_t *tex = &cur_meta->extents[tpt->first_extent_index + k];
        if (tex->target_type == LP_TARGET_TYPE_LINEAR && tex->num_sectors > 0ULL) {
            if (tex->target_data > UINT64_MAX - tex->num_sectors) {
                lp_err(err_buf, err_cap, "target extent 64-bit sector overflow");
                return -4;
            }
            t_linear_cnt++;
        }
    }
    if (t_linear_cnt == 0U || peer_count == 0U) {
        lp_err(err_buf, err_cap, "");
        return 0;
    }

    for (uint32_t pi = 0U; pi < peer_count; ++pi) {
        const rec_lp_metadata_t *pm = &peer_metas[pi];
        if (pm->num_partitions == 0U && pm->num_extents == 0U) continue;
        if (pm->num_partitions > REC_LP_MAX_PARTITIONS ||
            pm->num_extents > REC_LP_MAX_EXTENTS) {
            lp_err(err_buf, err_cap, "peer metadata table counts out of bounds");
            return -2;
        }
        uint8_t peer_ext_owner[REC_LP_MAX_EXTENTS];
        memset(peer_ext_owner, 0, sizeof(peer_ext_owner));
        for (uint32_t pp = 0U; pp < pm->num_partitions; ++pp) {
            const rec_lp_partition_t *ppt = &pm->partitions[pp];
            if (ppt->num_extents == 0U) continue;
            if (ppt->first_extent_index > pm->num_extents ||
                ppt->num_extents > pm->num_extents - ppt->first_extent_index) {
                lp_err(err_buf, err_cap, "peer partition extent slice out of bounds");
                return -2;
            }
            for (uint32_t pk = 0U; pk < ppt->num_extents; ++pk) {
                uint32_t peidx = ppt->first_extent_index + pk;
                if (peer_ext_owner[peidx]) {
                    lp_err(err_buf, err_cap, "corrupt shared extent index in peer metadata");
                    return -2;
                }
                peer_ext_owner[peidx] = 1U;
                const rec_lp_extent_t *pex = &pm->extents[peidx];
                if (pex->target_type == LP_TARGET_TYPE_LINEAR && pex->num_sectors > 0ULL &&
                    pex->target_data > UINT64_MAX - pex->num_sectors) {
                    lp_err(err_buf, err_cap, "peer extent 64-bit sector overflow");
                    return -4;
                }
            }
        }
        for (uint32_t pp = 0U; pp < pm->num_partitions; ++pp) {
            const rec_lp_partition_t *ppt = &pm->partitions[pp];
            if (ppt->num_extents == 0U) continue;
            for (uint32_t pk = 0U; pk < ppt->num_extents; ++pk) {
                const rec_lp_extent_t *pex = &pm->extents[ppt->first_extent_index + pk];
                if (pex->target_type != LP_TARGET_TYPE_LINEAR || pex->num_sectors == 0ULL) continue;
                uint64_t ps = pex->target_data;
                uint64_t pe = ps + pex->num_sectors;
                for (uint32_t tk = 0U; tk < tpt->num_extents; ++tk) {
                    const rec_lp_extent_t *tex = &cur_meta->extents[tpt->first_extent_index + tk];
                    if (tex->target_type != LP_TARGET_TYPE_LINEAR || tex->num_sectors == 0ULL) continue;
                    uint64_t ts = tex->target_data;
                    uint64_t te = ts + tex->num_sectors;
                    uint64_t ov_s = (ts > ps) ? ts : ps;
                    uint64_t ov_e = (te < pe) ? te : pe;
                    if (ov_s < ov_e) {
                        uint32_t pslot = peer_slot_indices ? peer_slot_indices[pi] : pi;
                        if (out_info) {
                            out_info->peer_slot_idx = pslot;
                            snprintf(out_info->peer_part_name, sizeof(out_info->peer_part_name),
                                     "%s", ppt->name);
                            out_info->overlap_start_sector = ov_s;
                            out_info->overlap_num_sectors = ov_e - ov_s;
                        }
                        if (err_buf && err_cap > 0U) {
                            snprintf(err_buf, err_cap,
                                     "cross-slot overlap: %s shares sectors [%llu..%llu) with slot%u:%s; "
                                     "delete+create or realloc super",
                                     target_part_name,
                                     (unsigned long long)ov_s,
                                     (unsigned long long)ov_e,
                                     pslot, ppt->name);
                        }
                        return 1;
                    }
                }
            }
        }
    }

    lp_err(err_buf, err_cap, "");
    return 0;
}

int rec_lp_check_cross_slot_overlap(const rec_lp_metadata_t *cur_meta,
                                    const char *target_part_name,
                                    const rec_lp_metadata_t *peer_metas,
                                    uint32_t peer_count,
                                    const uint32_t *peer_slot_indices,
                                    rec_lp_overlap_info_t *out_info,
                                    char *err_buf, size_t err_cap) {
    return lp_check_cross_slot_overlap(cur_meta, target_part_name, peer_metas, peer_count,
                                       peer_slot_indices, out_info, err_buf, err_cap);
}

int rec_lp_check_super_cross_slot_overlap(const char *super_path,
                                          uint32_t active_slot_idx,
                                          const rec_lp_metadata_t *cur_meta,
                                          const char *target_part_name,
                                          rec_lp_overlap_info_t *out_info,
                                          uint32_t *out_skipped_invalid_slots,
                                          char *err_buf, size_t err_cap) {
    if (out_info) memset(out_info, 0, sizeof(*out_info));
    if (out_skipped_invalid_slots) *out_skipped_invalid_slots = 0U;
    if (!super_path || !super_path[0] || !cur_meta || !target_part_name || !target_part_name[0]) {
        lp_err(err_buf, err_cap, "invalid super cross-slot check arguments");
        return -1;
    }
    rec_lp_metadata_t *peers = NULL;
    uint32_t peer_cnt = 0U;
    uint32_t peer_slots[REC_LP_MAX_SLOTS];
    memset(peer_slots, 0, sizeof(peer_slots));
    char load_msg[128] = "";
    uint32_t skipped = 0U;
    int lrc = rec_lp_load_peer_slots(super_path, active_slot_idx,
                                     &peers, &peer_cnt, peer_slots, &skipped,
                                     load_msg, sizeof(load_msg));
    if (lrc != 0) {
        lp_err(err_buf, err_cap, load_msg);
        return lrc;
    }
    if (out_skipped_invalid_slots) *out_skipped_invalid_slots = skipped;

    int rc = lp_check_cross_slot_overlap(cur_meta, target_part_name,
                                         peers, peer_cnt, peer_slots,
                                         out_info, err_buf, err_cap);
    free(peers);
    if (rc == 0 && skipped > 0U && err_buf && err_cap > 0U) {
        lp_err(err_buf, err_cap, load_msg);
    }
    return rc;
}

int rec_lp_check_super_any_slot_overlap(const char *super_path,
                                        const char *target_part_name,
                                        rec_lp_overlap_info_t *out_info,
                                        uint32_t *out_found_slots,
                                        uint32_t *out_skipped_invalid_slots,
                                        char *err_buf, size_t err_cap) {
    if (out_info) memset(out_info, 0, sizeof(*out_info));
    if (out_found_slots) *out_found_slots = 0U;
    if (out_skipped_invalid_slots) *out_skipped_invalid_slots = 0U;
    if (!super_path || !super_path[0] || !target_part_name || !target_part_name[0]) {
        lp_err(err_buf, err_cap, "invalid super cross-slot scan arguments");
        return -1;
    }

    int fd = open(super_path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        lp_err(err_buf, err_cap, "cannot open super device/image for cross-slot scan");
        return -2;
    }

    uint32_t max_sz = 0U, slot_cnt = 0U, blk_sz = 0U;
    int grc = parse_geometry_from_fd(fd, &max_sz, &slot_cnt, &blk_sz, err_buf, err_cap);
    if (grc != 0) {
        close(fd);
        return grc;
    }

    uint8_t *mbuf = (uint8_t *)malloc(max_sz);
    rec_lp_metadata_t *slots = (rec_lp_metadata_t *)calloc((size_t)slot_cnt, sizeof(*slots));
    uint32_t slot_ids[REC_LP_MAX_SLOTS];
    memset(slot_ids, 0, sizeof(slot_ids));
    if (!mbuf || !slots) {
        free(mbuf);
        free(slots);
        close(fd);
        lp_err(err_buf, err_cap, "out of memory scanning super metadata slots");
        return -5;
    }

    uint32_t loaded = 0U;
    uint32_t skipped = 0U;
    for (uint32_t s = 0U; s < slot_cnt; ++s) {
        char slot_err[96] = "";
        int src = parse_slot_from_fd(fd, max_sz, slot_cnt, blk_sz, s,
                                     mbuf, &slots[loaded], slot_err, sizeof(slot_err));
        if (src == 0) {
            slot_ids[loaded] = s;
            loaded++;
        } else if (src == -10) {
            free(mbuf);
            free(slots);
            close(fd);
            lp_err(err_buf, err_cap,
                   "peer slot exceeds static table capacity; refusing cross-slot bypass");
            return -10;
        } else {
            skipped++;
        }
    }
    free(mbuf);
    close(fd);

    if (out_skipped_invalid_slots) *out_skipped_invalid_slots = skipped;
    if (loaded == 0U) {
        free(slots);
        lp_err(err_buf, err_cap, "no valid LpMetadata slots found in super");
        return -6;
    }

    uint32_t found = 0U;
    int rc = 0;
    for (uint32_t i = 0U; i < loaded; ++i) {
        if (rec_lp_find_partition(&slots[i], target_part_name) < 0) continue;
        found++;
        for (uint32_t j = 0U; j < loaded; ++j) {
            if (j == i) continue;
            int ov_rc = lp_check_cross_slot_overlap(&slots[i], target_part_name,
                                                    &slots[j], 1U, &slot_ids[j],
                                                    out_info, err_buf, err_cap);
            if (ov_rc != 0) {
                rc = ov_rc;
                break;
            }
        }
        if (rc != 0) break;
    }

    free(slots);
    if (out_found_slots) *out_found_slots = found;
    if (rc == 0) {
        if (skipped > 0U && err_buf && err_cap > 0U) {
            snprintf(err_buf, err_cap, "warning: skipped %u invalid/empty peer slot(s)", skipped);
        } else {
            lp_err(err_buf, err_cap, "");
        }
    }
    return rc;
}

static size_t serialize_slot_metadata(const rec_lp_metadata_t *meta,
                                      uint8_t *out_buf, size_t cap) {
    uint32_t hs = lp_effective_header_size(meta);
    uint32_t p_bytes = meta->num_partitions * 52U;
    uint32_t e_bytes = meta->num_extents * 24U;
    uint32_t g_bytes = meta->num_groups * 48U;
    uint32_t b_bytes = 64U;
    uint32_t ts = p_bytes + e_bytes + g_bytes + b_bytes;
    if ((size_t)hs + (size_t)ts > cap) return 0;

    memset(out_buf, 0, cap);
    if (hs > 128U) {
        memcpy(out_buf + 128U, meta->header_extra, (size_t)(hs - 128U));
    }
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
    meta.header_size = 256U; /* AOSP liblp v10.2 compliant header size */
    meta.first_logical_sector = first_sec;
    meta.alignment = 65536U;
    meta.super_total_bytes = total_bytes;
    snprintf(meta.super_part_name, sizeof(meta.super_part_name), "super");
    meta.num_groups = 3U;
    snprintf(meta.groups[0].name, sizeof(meta.groups[0].name), "default");
    snprintf(meta.groups[1].name, sizeof(meta.groups[1].name), "xring_dynamic_partitions_a");
    meta.groups[1].maximum_size = total_bytes - first_sec * LP_SECTOR_BYTES;
    snprintf(meta.groups[2].name, sizeof(meta.groups[2].name), "xring_dynamic_partitions_b");
    meta.groups[2].maximum_size = total_bytes - first_sec * LP_SECTOR_BYTES;

    char err[64];
    for (uint32_t s = 0; s < slot_count; ++s) {
        if (rec_lp_write_super_slot(super_path, s, &meta, err, sizeof(err)) != 0) {
            return -6;
        }
    }
    return 0;
}

static int lp_io_pread(int fd, uint8_t *buf, size_t len, off_t off,
                       const rec_lp_io_ops_t *ops) {
    if (ops && ops->pread_fn) return ops->pread_fn(fd, buf, len, off, ops->ctx);
    return pread_full(fd, buf, len, off);
}

static int lp_io_pwrite(int fd, const uint8_t *buf, size_t len, off_t off,
                        const rec_lp_io_ops_t *ops) {
    if (ops && ops->pwrite_fn) return ops->pwrite_fn(fd, buf, len, off, ops->ctx);
    return pwrite_full(fd, buf, len, off);
}

static int lp_io_fsync(int fd, const rec_lp_io_ops_t *ops) {
    if (ops && ops->fsync_fn) return ops->fsync_fn(fd, ops->ctx);
    return fsync(fd);
}

static void lp_io_stage(const rec_lp_io_ops_t *ops, rec_lp_io_stage_t stage, off_t region_off) {
    if (ops && ops->stage_fn) ops->stage_fn(stage, region_off, ops->ctx);
}

static int lp_is_all_zero_buf(const uint8_t *buf, size_t len) {
    uint8_t acc = 0U;
    for (size_t i = 0U; i < len; ++i) acc |= buf[i];
    return acc == 0U;
}

static int lp_is_raw_slot_valid(const uint8_t *buf, uint32_t max_sz,
                                uint32_t slot_cnt, uint32_t blk_sz) {
    rec_lp_metadata_t *tmp = (rec_lp_metadata_t *)malloc(sizeof(*tmp));
    if (!tmp) return 0;
    char dummy[64];
    int ok = (parse_slot_from_buf(buf, max_sz, slot_cnt, blk_sz, tmp,
                                  dummy, sizeof(dummy)) == 0) ? 1 : 0;
    free(tmp);
    return ok;
}

static int write_sync_verify_region(int fd, const uint8_t *data, size_t len, off_t off,
                                    uint8_t *verify_buf, const rec_lp_io_ops_t *ops,
                                    rec_lp_io_stage_t commit_stage,
                                    rec_lp_io_stage_t verify_stage) {
    if (!data || !verify_buf || len == 0U) return -1;
    lp_io_stage(ops, commit_stage, off);
    if (lp_io_pwrite(fd, data, len, off, ops) != 0) return -2;
    if (lp_io_fsync(fd, ops) != 0) return -3;
    lp_io_stage(ops, verify_stage, off);
    if (lp_io_pread(fd, verify_buf, len, off, ops) != 0) return -4;
    if (memcmp(verify_buf, data, len) != 0) return -5;
    return 0;
}

static int restore_region_verified(int fd, const uint8_t *orig, size_t len, off_t off,
                                   uint8_t *verify_buf, const rec_lp_io_ops_t *ops,
                                   rec_lp_io_stage_t rb_stage) {
    if (!orig || !verify_buf || len == 0U) return -1;
    lp_io_stage(ops, rb_stage, off);
    if (lp_io_pwrite(fd, orig, len, off, ops) != 0) {
        /* If a full write failed (e.g. RLIMIT_FSIZE / EIO partway through), restore writable prefix
         * in 512-byte sector granularity so any partially overwritten blocks revert cleanly. */
        size_t pos = 0U;
        while (pos < len) {
            size_t step = (len - pos < LP_SECTOR_BYTES) ? (len - pos) : (size_t)LP_SECTOR_BYTES;
            if (lp_io_pwrite(fd, orig + pos, step, off + (off_t)pos, ops) != 0) {
                break;
            }
            pos += step;
        }
    }
    if (lp_io_fsync(fd, ops) != 0) return -2;
    if (lp_io_pread(fd, verify_buf, len, off, ops) != 0) return -3;
    if (memcmp(verify_buf, orig, len) != 0) return -4;
    return 0;
}

int rec_lp_write_super_slot_with_ops(const char *super_path, uint32_t slot_idx,
                                     const rec_lp_metadata_t *meta,
                                     const rec_lp_io_ops_t *io_ops,
                                     char *err_buf, size_t err_cap) {
    if (!super_path || !meta || slot_idx >= meta->metadata_slot_count) {
        lp_err(err_buf, err_cap, "invalid super write arguments or slot_idx");
        return -1;
    }
    if (rec_lp_validate_metadata(meta, err_buf, err_cap) != 0) {
        return -3;
    }

    const uint32_t max_sz = meta->metadata_max_size;
    uint8_t *mbuf = (uint8_t *)malloc(max_sz);
    uint8_t *old_pri = (uint8_t *)malloc(max_sz);
    uint8_t *old_bak = (uint8_t *)malloc(max_sz);
    uint8_t *vbuf = (uint8_t *)malloc(max_sz);
    if (!mbuf || !old_pri || !old_bak || !vbuf) {
        free(vbuf); free(old_bak); free(old_pri); free(mbuf);
        lp_err(err_buf, err_cap, "out of memory preparing super slot write");
        return -2;
    }

    if (serialize_slot_metadata(meta, mbuf, max_sz) == 0) {
        free(vbuf); free(old_bak); free(old_pri); free(mbuf);
        lp_err(err_buf, err_cap, "serialized metadata exceeds metadata_max_size");
        return -3;
    }

    int fd = open(super_path, O_RDWR | O_CLOEXEC);
    if (fd < 0) {
        free(vbuf); free(old_bak); free(old_pri); free(mbuf);
        lp_err(err_buf, err_cap, "cannot open super for slot metadata write");
        return -4;
    }

    off_t pri_off = (off_t)LP_PARTITION_RESERVED_BYTES +
                    2 * (off_t)LP_METADATA_GEOMETRY_SIZE +
                    (off_t)max_sz * (off_t)slot_idx;
    off_t bak_off = (off_t)LP_PARTITION_RESERVED_BYTES +
                    2 * (off_t)LP_METADATA_GEOMETRY_SIZE +
                    (off_t)max_sz * (off_t)(slot_idx + meta->metadata_slot_count);

    int rc = 0;
    lp_io_stage(io_ops, REC_LP_IO_STAGE_PRECHECK, pri_off);
    if (lp_io_pread(fd, old_pri, max_sz, pri_off, io_ops) != 0) {
        lp_err(err_buf, err_cap, "cannot read existing primary super metadata before write");
        rc = -4;
        goto out;
    }
    lp_io_stage(io_ops, REC_LP_IO_STAGE_PRECHECK, bak_off);
    if (lp_io_pread(fd, old_bak, max_sz, bak_off, io_ops) != 0) {
        lp_err(err_buf, err_cap, "cannot read existing backup super metadata before write");
        rc = -4;
        goto out;
    }

    int pri_valid = lp_is_raw_slot_valid(old_pri, max_sz, meta->metadata_slot_count,
                                         meta->logical_block_size);
    int bak_valid = lp_is_raw_slot_valid(old_bak, max_sz, meta->metadata_slot_count,
                                         meta->logical_block_size);
    int pri_zero  = lp_is_all_zero_buf(old_pri, max_sz);
    int bak_zero  = lp_is_all_zero_buf(old_bak, max_sz);

    if (!pri_valid && !bak_valid) {
        if (pri_zero && bak_zero) {
            /* Fresh uninitialized super slot: establish verified backup copy first, then primary. */
            if (write_sync_verify_region(fd, mbuf, max_sz, bak_off, vbuf, io_ops,
                                         REC_LP_IO_STAGE_COMMIT_BACKUP,
                                         REC_LP_IO_STAGE_VERIFY_BACKUP) != 0) {
                int rb_bak = restore_region_verified(fd, old_bak, max_sz, bak_off, vbuf, io_ops,
                                                     REC_LP_IO_STAGE_ROLLBACK_BACKUP);
                if (rb_bak == 0) {
                    lp_err(err_buf, err_cap, "failed initializing backup super metadata slot (rollback verified)");
                    rc = -5;
                } else {
                    lp_err(err_buf, err_cap, "failed initializing backup super metadata slot (state uncertain; rollback unconfirmed)");
                    rc = REC_LP_WRITE_ERR_UNCERTAIN_PRI;
                }
                goto out;
            }
            if (write_sync_verify_region(fd, mbuf, max_sz, pri_off, vbuf, io_ops,
                                         REC_LP_IO_STAGE_COMMIT_PRIMARY,
                                         REC_LP_IO_STAGE_VERIFY_PRIMARY) != 0) {
                int rb_pri = restore_region_verified(fd, old_pri, max_sz, pri_off, vbuf, io_ops,
                                                     REC_LP_IO_STAGE_ROLLBACK_PRIMARY);
                int rb_bak = restore_region_verified(fd, old_bak, max_sz, bak_off, vbuf, io_ops,
                                                     REC_LP_IO_STAGE_ROLLBACK_BACKUP);
                if (rb_pri == 0 && rb_bak == 0) {
                    lp_err(err_buf, err_cap, "failed initializing primary super metadata slot (rollback verified)");
                    rc = -6;
                } else {
                    lp_err(err_buf, err_cap, "failed initializing primary super metadata slot (state uncertain; rollback unconfirmed)");
                    rc = REC_LP_WRITE_ERR_UNCERTAIN_BAK;
                }
                goto out;
            }
            lp_err(err_buf, err_cap, "");
            rc = 0;
            goto out;
        }
        lp_err(err_buf, err_cap,
               "super metadata primary and backup copies both invalid; refusing overwrite without verified backup");
        rc = -4;
        goto out;
    }

    /* Guarantee at least one verified backup copy exists on disk BEFORE modifying primary */
    if (!bak_valid && pri_valid) {
        if (write_sync_verify_region(fd, old_pri, max_sz, bak_off, vbuf, io_ops,
                                     REC_LP_IO_STAGE_REPAIR_BACKUP,
                                     REC_LP_IO_STAGE_VERIFY_BACKUP) != 0) {
            int rb_bak = restore_region_verified(fd, old_bak, max_sz, bak_off, vbuf, io_ops,
                                                 REC_LP_IO_STAGE_ROLLBACK_BACKUP);
            if (rb_bak == 0) {
                lp_err(err_buf, err_cap,
                       "failed establishing verified backup metadata copy before primary write (primary untouched)");
                rc = -5;
            } else {
                lp_err(err_buf, err_cap,
                       "failed establishing verified backup metadata copy (backup state uncertain; primary untouched)");
                rc = REC_LP_WRITE_ERR_UNCERTAIN_PRI;
            }
            goto out;
        }
        memcpy(old_bak, old_pri, max_sz);
    }

    /* Phase 1: Write primary, fsync, and readback-verify byte-for-byte */
    if (write_sync_verify_region(fd, mbuf, max_sz, pri_off, vbuf, io_ops,
                                 REC_LP_IO_STAGE_COMMIT_PRIMARY,
                                 REC_LP_IO_STAGE_VERIFY_PRIMARY) != 0) {
        int rb_pri = restore_region_verified(fd, old_pri, max_sz, pri_off, vbuf, io_ops,
                                             REC_LP_IO_STAGE_ROLLBACK_PRIMARY);
        if (rb_pri == 0) {
            lp_err(err_buf, err_cap, "failed writing primary super metadata slot (rollback verified)");
            rc = -5;
        } else {
            lp_err(err_buf, err_cap,
                   "failed writing primary super metadata slot (state uncertain; rollback unconfirmed)");
            rc = REC_LP_WRITE_ERR_UNCERTAIN_PRI;
        }
        goto out;
    }

    /* Phase 2: Write backup, fsync, and readback-verify byte-for-byte */
    if (write_sync_verify_region(fd, mbuf, max_sz, bak_off, vbuf, io_ops,
                                 REC_LP_IO_STAGE_COMMIT_BACKUP,
                                 REC_LP_IO_STAGE_VERIFY_BACKUP) != 0) {
        int rb_bak = restore_region_verified(fd, old_bak, max_sz, bak_off, vbuf, io_ops,
                                             REC_LP_IO_STAGE_ROLLBACK_BACKUP);
        int rb_pri = restore_region_verified(fd, old_pri, max_sz, pri_off, vbuf, io_ops,
                                             REC_LP_IO_STAGE_ROLLBACK_PRIMARY);
        if (rb_bak == 0 && rb_pri == 0) {
            lp_err(err_buf, err_cap, "failed writing backup super metadata slot (rollback verified)");
            rc = -6;
        } else {
            lp_err(err_buf, err_cap,
                   "failed writing backup super metadata slot (state uncertain; rollback unconfirmed)");
            rc = REC_LP_WRITE_ERR_UNCERTAIN_BAK;
        }
        goto out;
    }

    lp_err(err_buf, err_cap, "");
    rc = 0;

out:
    if (close(fd) != 0 && rc == 0) {
        lp_err(err_buf, err_cap, "close failed after super metadata write (state uncertain)");
        rc = REC_LP_WRITE_ERR_UNCERTAIN_CLOSE;
    }
    free(vbuf);
    free(old_bak);
    free(old_pri);
    free(mbuf);
    return rc;
}

int rec_lp_write_super_slot(const char *super_path, uint32_t slot_idx,
                            const rec_lp_metadata_t *meta,
                            char *err_buf, size_t err_cap) {
    return rec_lp_write_super_slot_with_ops(super_path, slot_idx, meta, NULL, err_buf, err_cap);
}

int rec_lp_find_partition(const rec_lp_metadata_t *meta, const char *part_name) {
    if (!meta || !part_name) return -1;
    for (uint32_t i = 0; i < meta->num_partitions; ++i) {
        if (strcmp(meta->partitions[i].name, part_name) == 0) return (int)i;
    }
    return -1;
}

static uint32_t pick_group_for_partition(const rec_lp_metadata_t *meta, const char *part_name) {
    if (!meta || meta->num_groups <= 1U) return 0U;
    char suf = lp_slot_suffix_char(part_name);
    if (suf == 'a' || suf == 'b') {
        const char *preferred = (suf == 'a') ? "xring_dynamic_partitions_a"
                                             : "xring_dynamic_partitions_b";
        for (uint32_t g = 0U; g < meta->num_groups; ++g) {
            if (strcmp(meta->groups[g].name, preferred) == 0) return g;
        }
        for (uint32_t g = 0U; g < meta->num_groups; ++g) {
            if (lp_slot_suffix_char(meta->groups[g].name) == suf) return g;
        }
        return 0U;
    }
    for (uint32_t g = 0U; g < meta->num_groups; ++g) {
        if (strcmp(meta->groups[g].name, "default") == 0) return g;
    }
    return 0U;
}

static int allocate_extents_for_size_ex(const rec_lp_metadata_t *meta,
                                        uint64_t need_sectors,
                                        int ignore_part_idx,
                                        uint32_t max_extents_allowed,
                                        const rec_lp_metadata_t *peer_metas,
                                        uint32_t peer_count,
                                        rec_lp_extent_t out_exts[REC_LP_MAX_EXTENTS],
                                        uint32_t *out_count,
                                        char *err_buf, size_t err_cap) {
    if (out_count) *out_count = 0U;
    if (!meta || !out_exts || !out_count || need_sectors == 0ULL ||
        peer_count > REC_LP_MAX_SLOTS || (peer_count > 0U && !peer_metas)) {
        lp_err(err_buf, err_cap, "invalid extent allocation arguments");
        return -1;
    }
    if (max_extents_allowed == 0U || max_extents_allowed > REC_LP_MAX_EXTENTS) {
        lp_err(err_buf, err_cap, "extent table full");
        return -4;
    }
    if (meta->num_partitions > REC_LP_MAX_PARTITIONS ||
        meta->num_extents > REC_LP_MAX_EXTENTS) {
        lp_err(err_buf, err_cap, "metadata table counts out of bounds");
        return -6;
    }

    const uint64_t align_sec = lp_align_sectors(meta);
    uint64_t total_sec = lp_align_down_u64(meta->super_total_bytes / LP_SECTOR_BYTES, align_sec);
    uint64_t meta_end_sec = lp_raw_meta_end_sector(meta);
    uint64_t floor_sec = (meta->first_logical_sector > meta_end_sec)
                             ? meta->first_logical_sector
                             : meta_end_sec;
    floor_sec = lp_align_up_u64(floor_sec, align_sec);
    if (floor_sec < 64ULL) floor_sec = lp_align_up_u64(64ULL, align_sec);

    if (floor_sec == UINT64_MAX || floor_sec >= total_sec || need_sectors > total_sec - floor_sec) {
        lp_err(err_buf, err_cap, "insufficient space in super");
        return -5;
    }

    /* Compute dynamic capacity for occupied intervals across current slot + all peer slots */
    size_t occ_cap = (size_t)meta->num_extents;
    for (uint32_t pi = 0U; pi < peer_count; ++pi) {
        const rec_lp_metadata_t *pm = &peer_metas[pi];
        if (pm->num_partitions == 0U && pm->num_extents == 0U) continue;
        if (pm->num_partitions > REC_LP_MAX_PARTITIONS ||
            pm->num_extents > REC_LP_MAX_EXTENTS) {
            lp_err(err_buf, err_cap, "peer metadata table counts out of bounds");
            return -6;
        }
        if (occ_cap > SIZE_MAX - (size_t)pm->num_extents) {
            lp_err(err_buf, err_cap, "occupied extent count overflow");
            return -6;
        }
        occ_cap += (size_t)pm->num_extents;
    }

    lp_interval_t *occ = NULL;
    lp_interval_t *gaps = NULL;
    uint32_t *order = NULL;
    int rc = 0;

    if (occ_cap > 0U) {
        occ = (lp_interval_t *)malloc(occ_cap * sizeof(lp_interval_t));
        if (!occ) {
            lp_err(err_buf, err_cap, "out of memory building occupied extent table");
            return -6;
        }
    }

    /* Phase A: Collect current-slot occupied linear extents and enforce intra-slot disjointness */
    uint8_t cur_ext_owner[REC_LP_MAX_EXTENTS];
    memset(cur_ext_owner, 0, sizeof(cur_ext_owner));
    uint32_t cur_occ_cnt = 0U;
    for (uint32_t p = 0U; p < meta->num_partitions; ++p) {
        if ((int)p == ignore_part_idx) continue;
        const rec_lp_partition_t *pt = &meta->partitions[p];
        if (pt->first_extent_index > meta->num_extents ||
            pt->num_extents > meta->num_extents - pt->first_extent_index) {
            lp_err(err_buf, err_cap, "corrupt extent index in metadata");
            rc = -6;
            goto cleanup;
        }
        for (uint32_t k = 0U; k < pt->num_extents; ++k) {
            uint32_t eidx = pt->first_extent_index + k;
            if (cur_ext_owner[eidx]) {
                lp_err(err_buf, err_cap, "corrupt shared extent index in metadata");
                rc = -6;
                goto cleanup;
            }
            cur_ext_owner[eidx] = 1U;
            const rec_lp_extent_t *ex = &meta->extents[eidx];
            if (ex->num_sectors == 0ULL || ex->target_type != LP_TARGET_TYPE_LINEAR) continue;
            if (ex->target_data > UINT64_MAX - ex->num_sectors) {
                lp_err(err_buf, err_cap, "existing extent sector overflow");
                rc = -6;
                goto cleanup;
            }
            uint64_t es = ex->target_data;
            uint64_t ee = es + ex->num_sectors;
            if (ee <= floor_sec || es >= total_sec) continue;
            if ((size_t)cur_occ_cnt >= occ_cap) {
                lp_err(err_buf, err_cap, "corrupt duplicate/overflowing extents in metadata");
                rc = -6;
                goto cleanup;
            }
            occ[cur_occ_cnt].start = es;
            occ[cur_occ_cnt].end = ee;
            cur_occ_cnt++;
        }
    }

    sort_intervals_asc(occ, cur_occ_cnt);
    for (uint32_t i = 1U; i < cur_occ_cnt; ++i) {
        if (occ[i].start < occ[i - 1U].end) {
            lp_err(err_buf, err_cap, "existing super extents overlap");
            rc = -6;
            goto cleanup;
        }
    }

    /* Phase B: Merge ALL valid peer-slot occupied linear extents to prevent cross-slot clobber */
    uint32_t occ_cnt = cur_occ_cnt;
    for (uint32_t pi = 0U; pi < peer_count; ++pi) {
        const rec_lp_metadata_t *pm = &peer_metas[pi];
        if (pm->num_partitions == 0U && pm->num_extents == 0U) continue;
        uint8_t peer_ext_owner[REC_LP_MAX_EXTENTS];
        memset(peer_ext_owner, 0, sizeof(peer_ext_owner));
        for (uint32_t p = 0U; p < pm->num_partitions; ++p) {
            const rec_lp_partition_t *pt = &pm->partitions[p];
            if (pt->num_extents == 0U) continue;
            if (pt->first_extent_index > pm->num_extents ||
                pt->num_extents > pm->num_extents - pt->first_extent_index) {
                lp_err(err_buf, err_cap, "corrupt extent index in peer metadata");
                rc = -6;
                goto cleanup;
            }
            for (uint32_t k = 0U; k < pt->num_extents; ++k) {
                uint32_t eidx = pt->first_extent_index + k;
                if (peer_ext_owner[eidx]) {
                    lp_err(err_buf, err_cap, "corrupt shared extent index in peer metadata");
                    rc = -6;
                    goto cleanup;
                }
                peer_ext_owner[eidx] = 1U;
                const rec_lp_extent_t *ex = &pm->extents[eidx];
                if (ex->num_sectors == 0ULL || ex->target_type != LP_TARGET_TYPE_LINEAR) continue;
                if (ex->target_data > UINT64_MAX - ex->num_sectors) {
                    lp_err(err_buf, err_cap, "peer extent 64-bit sector overflow");
                    rc = -6;
                    goto cleanup;
                }
                uint64_t es = ex->target_data;
                uint64_t ee = es + ex->num_sectors;
                if (ee <= floor_sec || es >= total_sec) continue;
                if (es < floor_sec) es = floor_sec;
                if (ee > total_sec) ee = total_sec;
                if ((size_t)occ_cnt >= occ_cap) {
                    lp_err(err_buf, err_cap, "corrupt duplicate/overflowing peer extents");
                    rc = -6;
                    goto cleanup;
                }
                occ[occ_cnt].start = es;
                occ[occ_cnt].end = ee;
                occ_cnt++;
            }
        }
    }

    /* Sort and union-merge cross-slot occupied intervals (peer slots may legitimately share
     * read-only physical sectors with untouched current-slot partitions in factory layouts). */
    sort_intervals_asc(occ, occ_cnt);
    uint32_t merged_cnt = 0U;
    for (uint32_t i = 0U; i < occ_cnt; ++i) {
        if (merged_cnt == 0U || occ[i].start > occ[merged_cnt - 1U].end) {
            occ[merged_cnt++] = occ[i];
        } else if (occ[i].end > occ[merged_cnt - 1U].end) {
            occ[merged_cnt - 1U].end = occ[i].end;
        }
    }

    /* Build aligned free gaps across [floor_sec, total_sec) */
    gaps = (lp_interval_t *)malloc(((size_t)merged_cnt + 2U) * sizeof(lp_interval_t));
    if (!gaps) {
        lp_err(err_buf, err_cap, "out of memory building free gap list");
        rc = -6;
        goto cleanup;
    }
    uint32_t gap_cnt = 0U;
    uint64_t cursor = floor_sec;
    uint64_t total_free = 0ULL;

    for (uint32_t i = 0U; i < merged_cnt; ++i) {
        uint64_t os = lp_align_down_u64(occ[i].start, align_sec);
        uint64_t oe = lp_align_up_u64(occ[i].end, align_sec);
        if (oe > total_sec) oe = total_sec;
        if (os > cursor) {
            gaps[gap_cnt].start = cursor;
            gaps[gap_cnt].end = os;
            total_free += (os - cursor);
            gap_cnt++;
        }
        if (oe > cursor) {
            cursor = oe;
        }
    }
    if (total_sec > cursor) {
        gaps[gap_cnt].start = cursor;
        gaps[gap_cnt].end = total_sec;
        total_free += (total_sec - cursor);
        gap_cnt++;
    }

    if (total_free < need_sectors) {
        lp_err(err_buf, err_cap, "insufficient space in super");
        rc = -5;
        goto cleanup;
    }

    /* Pass 1: Prefer a single contiguous extent (first-fit ascending LBA) when available */
    for (uint32_t g = 0U; g < gap_cnt; ++g) {
        uint64_t glen = gaps[g].end - gaps[g].start;
        if (glen >= need_sectors) {
            out_exts[0].num_sectors = need_sectors;
            out_exts[0].target_type = LP_TARGET_TYPE_LINEAR;
            out_exts[0].target_data = gaps[g].start;
            out_exts[0].target_source = 0U;
            *out_count = 1U;
            rc = 0;
            goto cleanup;
        }
    }

    /* Pass 2: Fragmented multi-extent allocation -- pick largest gaps first to minimize
     * extent count (tie-break by lowest LBA for determinism), then sort ascending by LBA. */
    order = (uint32_t *)malloc((size_t)gap_cnt * sizeof(uint32_t));
    if (!order) {
        lp_err(err_buf, err_cap, "out of memory sorting free gaps");
        rc = -6;
        goto cleanup;
    }
    for (uint32_t g = 0U; g < gap_cnt; ++g) order[g] = g;
    for (uint32_t i = 1U; i < gap_cnt; ++i) {
        uint32_t key = order[i];
        uint64_t klen = gaps[key].end - gaps[key].start;
        uint32_t j = i;
        while (j > 0U) {
            uint32_t prev = order[j - 1U];
            uint64_t plen = gaps[prev].end - gaps[prev].start;
            if (plen > klen || (plen == klen && gaps[prev].start <= gaps[key].start)) {
                break;
            }
            order[j] = prev;
            j--;
        }
        order[j] = key;
    }

    uint64_t rem = need_sectors;
    uint32_t chosen = 0U;
    for (uint32_t i = 0U; i < gap_cnt && rem > 0ULL; ++i) {
        if (chosen >= max_extents_allowed) {
            lp_err(err_buf, err_cap, "extent table full for multi-extent allocation");
            rc = -4;
            goto cleanup;
        }
        const lp_interval_t *gp = &gaps[order[i]];
        uint64_t glen = gp->end - gp->start;
        uint64_t take = (glen < rem) ? glen : rem;
        out_exts[chosen].num_sectors = take;
        out_exts[chosen].target_type = LP_TARGET_TYPE_LINEAR;
        out_exts[chosen].target_data = gp->start;
        out_exts[chosen].target_source = 0U;
        chosen++;
        rem -= take;
    }
    if (rem != 0ULL) {
        lp_err(err_buf, err_cap, "insufficient space in super");
        rc = -5;
        goto cleanup;
    }

    sort_extents_by_lba_asc(out_exts, chosen);
    *out_count = chosen;
    rc = 0;

cleanup:
    free(order);
    free(gaps);
    free(occ);
    return rc;
}

static void remove_partition_extents(rec_lp_metadata_t *meta, uint32_t pidx) {
    rec_lp_partition_t *pt = &meta->partitions[pidx];
    uint32_t first = pt->first_extent_index;
    uint32_t cnt = pt->num_extents;
    if (cnt == 0U) {
        pt->first_extent_index = 0U;
        pt->total_bytes = 0ULL;
        return;
    }
    if (first > meta->num_extents || cnt > meta->num_extents - first) {
        return;
    }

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
        if (meta->partitions[i].num_extents == 0U) {
            /* AOSP lpmake sets first_extent_index = num_extents on 0-byte partitions;
             * canonicalize to 0 so shrinking num_extents never leaves it out of bounds. */
            meta->partitions[i].first_extent_index = 0U;
        } else if (meta->partitions[i].first_extent_index > first) {
            meta->partitions[i].first_extent_index -= cnt;
        }
    }
}

int rec_lp_create_partition_ex(rec_lp_metadata_t *meta, const char *part_name,
                               uint64_t size_bytes,
                               const rec_lp_metadata_t *peer_metas,
                               uint32_t peer_count,
                               char *err_buf, size_t err_cap) {
    if (!meta || !is_safe_lp_name(part_name)) {
        lp_err(err_buf, err_cap, "BLOCKED: invalid or protected partition name");
        return -1;
    }
    if (peer_count > REC_LP_MAX_SLOTS || (peer_count > 0U && !peer_metas)) {
        lp_err(err_buf, err_cap, "invalid peer slot arguments");
        return -6;
    }
    if (rec_lp_validate_metadata(meta, err_buf, err_cap) != 0) {
        return -6;
    }
    if (rec_lp_find_partition(meta, part_name) >= 0) {
        lp_err(err_buf, err_cap, "logical partition already exists");
        return -2;
    }
    if (meta->num_partitions >= REC_LP_MAX_PARTITIONS) {
        lp_err(err_buf, err_cap, "partition table full");
        return -3;
    }

    uint64_t align_bytes = lp_align_sectors(meta) * LP_SECTOR_BYTES;
    if (size_bytes > UINT64_MAX - (align_bytes - 1ULL)) {
        lp_err(err_buf, err_cap, "partition size overflow");
        return -5;
    }
    uint64_t aligned_bytes = lp_align_up_u64(size_bytes, align_bytes);
    if (aligned_bytes > meta->super_total_bytes) {
        lp_err(err_buf, err_cap, "partition size exceeds super");
        return -5;
    }
    uint64_t need_sec = aligned_bytes / LP_SECTOR_BYTES;

    rec_lp_metadata_t *staged = (rec_lp_metadata_t *)malloc(sizeof(*staged));
    if (!staged) {
        lp_err(err_buf, err_cap, "out of memory staging lp metadata");
        return -6;
    }
    *staged = *meta;

    uint32_t first_ext = 0U;
    uint32_t num_ext = 0U;
    if (need_sec > 0ULL) {
        rec_lp_extent_t new_exts[REC_LP_MAX_EXTENTS];
        uint32_t avail_ext = REC_LP_MAX_EXTENTS - staged->num_extents;
        int arc = allocate_extents_for_size_ex(staged, need_sec, -1, avail_ext,
                                               peer_metas, peer_count,
                                               new_exts, &num_ext, err_buf, err_cap);
        if (arc != 0) {
            free(staged);
            return arc;
        }
        first_ext = staged->num_extents;
        memcpy(&staged->extents[first_ext], new_exts, (size_t)num_ext * sizeof(rec_lp_extent_t));
        staged->num_extents += num_ext;
    }

    rec_lp_partition_t *pt = &staged->partitions[staged->num_partitions++];
    memset(pt, 0, sizeof(*pt));
    snprintf(pt->name, sizeof(pt->name), "%s", part_name);
    pt->attributes = LP_ATTR_READONLY | ((staged->minor_version >= 1U) ? LP_ATTR_UPDATED : 0U);
    pt->first_extent_index = first_ext;
    pt->num_extents = num_ext;
    pt->group_index = pick_group_for_partition(staged, part_name);
    pt->total_bytes = need_sec * LP_SECTOR_BYTES;

    if (rec_lp_validate_metadata(staged, err_buf, err_cap) != 0) {
        free(staged);
        return -7;
    }
    if (peer_count > 0U && need_sec > 0ULL &&
        lp_check_cross_slot_overlap(staged, part_name, peer_metas, peer_count,
                                    NULL, NULL, err_buf, err_cap) != 0) {
        free(staged);
        return -8;
    }

    *meta = *staged;
    free(staged);
    lp_err(err_buf, err_cap, "");
    return 0;
}

int rec_lp_create_partition(rec_lp_metadata_t *meta, const char *part_name,
                            uint64_t size_bytes, char *err_buf, size_t err_cap) {
    return rec_lp_create_partition_ex(meta, part_name, size_bytes, NULL, 0U, err_buf, err_cap);
}

int rec_lp_delete_partition(rec_lp_metadata_t *meta, const char *part_name,
                            char *err_buf, size_t err_cap) {
    if (!meta || !is_safe_lp_name(part_name)) {
        lp_err(err_buf, err_cap, "BLOCKED: invalid or protected partition name");
        return -1;
    }
    if (rec_lp_validate_metadata(meta, err_buf, err_cap) != 0) {
        return -4;
    }
    int idx = rec_lp_find_partition(meta, part_name);
    if (idx < 0) {
        lp_err(err_buf, err_cap, "logical partition not found");
        return -2;
    }

    rec_lp_metadata_t *staged = (rec_lp_metadata_t *)malloc(sizeof(*staged));
    if (!staged) {
        lp_err(err_buf, err_cap, "out of memory staging lp metadata");
        return -3;
    }
    *staged = *meta;

    remove_partition_extents(staged, (uint32_t)idx);
    uint32_t tail = staged->num_partitions - 1U - (uint32_t)idx;
    if (tail > 0U) {
        memmove(&staged->partitions[idx], &staged->partitions[idx + 1],
                (size_t)tail * sizeof(rec_lp_partition_t));
    }
    staged->num_partitions--;

    if (rec_lp_validate_metadata(staged, err_buf, err_cap) != 0) {
        free(staged);
        return -4;
    }

    *meta = *staged;
    free(staged);
    lp_err(err_buf, err_cap, "");
    return 0;
}

static int allocate_growth_preserving_ex(const rec_lp_metadata_t *meta,
                                         uint32_t pidx,
                                         uint64_t delta_sectors,
                                         const rec_lp_metadata_t *peer_metas,
                                         uint32_t peer_count,
                                         uint64_t *out_tail_extend_sectors,
                                         rec_lp_extent_t out_append_exts[REC_LP_MAX_EXTENTS],
                                         uint32_t *out_append_count,
                                         char *err_buf, size_t err_cap) {
    if (out_tail_extend_sectors) *out_tail_extend_sectors = 0ULL;
    if (out_append_count) *out_append_count = 0U;
    if (!meta || pidx >= meta->num_partitions || delta_sectors == 0ULL ||
        !out_tail_extend_sectors || !out_append_exts || !out_append_count ||
        peer_count > REC_LP_MAX_SLOTS || (peer_count > 0U && !peer_metas)) {
        lp_err(err_buf, err_cap, "invalid in-place growth arguments");
        return -6;
    }

    const uint64_t align_sec = lp_align_sectors(meta);
    uint64_t total_sec = lp_align_down_u64(meta->super_total_bytes / LP_SECTOR_BYTES, align_sec);
    uint64_t meta_end_sec = lp_raw_meta_end_sector(meta);
    uint64_t floor_sec = (meta->first_logical_sector > meta_end_sec)
                             ? meta->first_logical_sector
                             : meta_end_sec;
    floor_sec = lp_align_up_u64(floor_sec, align_sec);
    if (floor_sec < 64ULL) floor_sec = lp_align_up_u64(64ULL, align_sec);
    if (floor_sec == UINT64_MAX || floor_sec >= total_sec || delta_sectors > total_sec - floor_sec) {
        lp_err(err_buf, err_cap, "cannot grow partition in-place: insufficient free space");
        return -3;
    }

    size_t occ_cap = (size_t)meta->num_extents;
    for (uint32_t pi = 0U; pi < peer_count; ++pi) {
        const rec_lp_metadata_t *pm = &peer_metas[pi];
        if (pm->num_partitions == 0U && pm->num_extents == 0U) continue;
        if (pm->num_partitions > REC_LP_MAX_PARTITIONS ||
            pm->num_extents > REC_LP_MAX_EXTENTS ||
            occ_cap > SIZE_MAX - (size_t)pm->num_extents) {
            lp_err(err_buf, err_cap, "peer metadata table counts out of bounds");
            return -6;
        }
        occ_cap += (size_t)pm->num_extents;
    }

    lp_interval_t *occ = NULL;
    lp_interval_t *gaps = NULL;
    uint32_t *order = NULL;
    int rc = 0;

    if (occ_cap > 0U) {
        occ = (lp_interval_t *)malloc(occ_cap * sizeof(lp_interval_t));
        if (!occ) {
            lp_err(err_buf, err_cap, "out of memory building occupied extent table");
            return -6;
        }
    }

    /* Collect ALL current-slot extents INCLUDING pidx's own existing extents! */
    uint8_t cur_ext_owner[REC_LP_MAX_EXTENTS];
    memset(cur_ext_owner, 0, sizeof(cur_ext_owner));
    uint32_t occ_cnt = 0U;
    for (uint32_t p = 0U; p < meta->num_partitions; ++p) {
        const rec_lp_partition_t *pt = &meta->partitions[p];
        if (pt->first_extent_index > meta->num_extents ||
            pt->num_extents > meta->num_extents - pt->first_extent_index) {
            lp_err(err_buf, err_cap, "corrupt extent index in metadata");
            rc = -6;
            goto cleanup;
        }
        for (uint32_t k = 0U; k < pt->num_extents; ++k) {
            uint32_t eidx = pt->first_extent_index + k;
            if (cur_ext_owner[eidx]) {
                lp_err(err_buf, err_cap, "corrupt shared extent index in metadata");
                rc = -6;
                goto cleanup;
            }
            cur_ext_owner[eidx] = 1U;
            const rec_lp_extent_t *ex = &meta->extents[eidx];
            if (ex->num_sectors == 0ULL || ex->target_type != LP_TARGET_TYPE_LINEAR) continue;
            if (ex->target_data > UINT64_MAX - ex->num_sectors) {
                lp_err(err_buf, err_cap, "existing extent sector overflow");
                rc = -6;
                goto cleanup;
            }
            uint64_t es = ex->target_data;
            uint64_t ee = es + ex->num_sectors;
            if (ee <= floor_sec || es >= total_sec) continue;
            occ[occ_cnt].start = es;
            occ[occ_cnt].end = ee;
            occ_cnt++;
        }
    }

    sort_intervals_asc(occ, occ_cnt);
    for (uint32_t i = 1U; i < occ_cnt; ++i) {
        if (occ[i].start < occ[i - 1U].end) {
            lp_err(err_buf, err_cap, "existing super extents overlap");
            rc = -6;
            goto cleanup;
        }
    }

    /* Merge all peer-slot occupied extents (rejecting intra-peer shared extent aliasing) */
    for (uint32_t pi = 0U; pi < peer_count; ++pi) {
        const rec_lp_metadata_t *pm = &peer_metas[pi];
        if (pm->num_partitions == 0U && pm->num_extents == 0U) continue;
        uint8_t peer_ext_owner[REC_LP_MAX_EXTENTS];
        memset(peer_ext_owner, 0, sizeof(peer_ext_owner));
        for (uint32_t p = 0U; p < pm->num_partitions; ++p) {
            const rec_lp_partition_t *pt = &pm->partitions[p];
            if (pt->num_extents == 0U) continue;
            if (pt->first_extent_index > pm->num_extents ||
                pt->num_extents > pm->num_extents - pt->first_extent_index) {
                lp_err(err_buf, err_cap, "corrupt extent index in peer metadata");
                rc = -6;
                goto cleanup;
            }
            for (uint32_t k = 0U; k < pt->num_extents; ++k) {
                uint32_t peidx = pt->first_extent_index + k;
                if (peer_ext_owner[peidx]) {
                    lp_err(err_buf, err_cap, "corrupt shared extent index in peer metadata");
                    rc = -6;
                    goto cleanup;
                }
                peer_ext_owner[peidx] = 1U;
                const rec_lp_extent_t *ex = &pm->extents[peidx];
                if (ex->num_sectors == 0ULL || ex->target_type != LP_TARGET_TYPE_LINEAR) continue;
                if (ex->target_data > UINT64_MAX - ex->num_sectors) {
                    lp_err(err_buf, err_cap, "peer extent 64-bit sector overflow");
                    rc = -6;
                    goto cleanup;
                }
                uint64_t es = ex->target_data;
                uint64_t ee = es + ex->num_sectors;
                if (ee <= floor_sec || es >= total_sec) continue;
                if (es < floor_sec) es = floor_sec;
                if (ee > total_sec) ee = total_sec;
                if ((size_t)occ_cnt >= occ_cap) {
                    lp_err(err_buf, err_cap, "corrupt duplicate/overflowing peer extents");
                    rc = -6;
                    goto cleanup;
                }
                occ[occ_cnt].start = es;
                occ[occ_cnt].end = ee;
                occ_cnt++;
            }
        }
    }

    sort_intervals_asc(occ, occ_cnt);
    uint32_t merged_cnt = 0U;
    for (uint32_t i = 0U; i < occ_cnt; ++i) {
        if (merged_cnt == 0U || occ[i].start > occ[merged_cnt - 1U].end) {
            occ[merged_cnt++] = occ[i];
        } else if (occ[i].end > occ[merged_cnt - 1U].end) {
            occ[merged_cnt - 1U].end = occ[i].end;
        }
    }

    gaps = (lp_interval_t *)malloc(((size_t)merged_cnt + 2U) * sizeof(lp_interval_t));
    if (!gaps) {
        lp_err(err_buf, err_cap, "out of memory building free gap list");
        rc = -6;
        goto cleanup;
    }
    uint32_t gap_cnt = 0U;
    uint64_t cursor = floor_sec;
    uint64_t total_free = 0ULL;
    for (uint32_t i = 0U; i < merged_cnt; ++i) {
        uint64_t os = lp_align_down_u64(occ[i].start, align_sec);
        uint64_t oe = lp_align_up_u64(occ[i].end, align_sec);
        if (oe > total_sec) oe = total_sec;
        if (os > cursor) {
            gaps[gap_cnt].start = cursor;
            gaps[gap_cnt].end = os;
            total_free += (os - cursor);
            gap_cnt++;
        }
        if (oe > cursor) cursor = oe;
    }
    if (total_sec > cursor) {
        gaps[gap_cnt].start = cursor;
        gaps[gap_cnt].end = total_sec;
        total_free += (total_sec - cursor);
        gap_cnt++;
    }

    if (total_free < delta_sectors) {
        lp_err(err_buf, err_cap,
               "cannot grow partition in-place without relocating data: insufficient free space");
        rc = -3;
        goto cleanup;
    }

    /* Step 1: If the partition's last extent is linear and directly followed by a free gap,
     * extend that tail extent contiguously in-place (zero data move, zero extra extent slot). */
    uint64_t rem = delta_sectors;
    const rec_lp_partition_t *cur_pt = &meta->partitions[pidx];
    if (cur_pt->num_extents > 0U) {
        const rec_lp_extent_t *last_ex =
            &meta->extents[cur_pt->first_extent_index + cur_pt->num_extents - 1U];
        if (last_ex->target_type == LP_TARGET_TYPE_LINEAR && last_ex->target_source == 0U &&
            last_ex->target_data <= UINT64_MAX - last_ex->num_sectors) {
            uint64_t tail_end = last_ex->target_data + last_ex->num_sectors;
            for (uint32_t g = 0U; g < gap_cnt; ++g) {
                if (gaps[g].start == tail_end && gaps[g].end > gaps[g].start) {
                    uint64_t glen = gaps[g].end - gaps[g].start;
                    uint64_t take = (glen < rem) ? glen : rem;
                    *out_tail_extend_sectors = take;
                    gaps[g].start += take;
                    rem -= take;
                    if (gaps[g].start == gaps[g].end) {
                        for (uint32_t k = g + 1U; k < gap_cnt; ++k) gaps[k - 1U] = gaps[k];
                        gap_cnt--;
                    }
                    break;
                }
            }
        }
    }

    if (rem == 0ULL) {
        rc = 0;
        goto cleanup;
    }

    /* Step 2: Allocate remaining growth strictly as appended extents AFTER existing extents */
    uint32_t avail_new = REC_LP_MAX_EXTENTS - meta->num_extents;
    if (avail_new == 0U) {
        lp_err(err_buf, err_cap,
               "cannot grow partition in-place without relocating data: extent table full");
        rc = -4;
        goto cleanup;
    }

    /* Prefer a single appended extent when one remaining free gap can hold `rem` */
    for (uint32_t g = 0U; g < gap_cnt; ++g) {
        uint64_t glen = gaps[g].end - gaps[g].start;
        if (glen >= rem) {
            out_append_exts[0].num_sectors = rem;
            out_append_exts[0].target_type = LP_TARGET_TYPE_LINEAR;
            out_append_exts[0].target_data = gaps[g].start;
            out_append_exts[0].target_source = 0U;
            *out_append_count = 1U;
            rc = 0;
            goto cleanup;
        }
    }

    /* Otherwise pick largest remaining gaps first (tie-break lowest LBA) to minimize extent count */
    order = (uint32_t *)malloc((size_t)gap_cnt * sizeof(uint32_t));
    if (!order) {
        lp_err(err_buf, err_cap, "out of memory sorting free gaps");
        rc = -6;
        goto cleanup;
    }
    for (uint32_t g = 0U; g < gap_cnt; ++g) order[g] = g;
    for (uint32_t i = 1U; i < gap_cnt; ++i) {
        uint32_t key = order[i];
        uint64_t klen = gaps[key].end - gaps[key].start;
        uint32_t j = i;
        while (j > 0U) {
            uint32_t prev = order[j - 1U];
            uint64_t plen = gaps[prev].end - gaps[prev].start;
            if (plen > klen || (plen == klen && gaps[prev].start <= gaps[key].start)) break;
            order[j] = prev;
            j--;
        }
        order[j] = key;
    }

    uint32_t chosen = 0U;
    for (uint32_t i = 0U; i < gap_cnt && rem > 0ULL; ++i) {
        if (chosen >= avail_new) {
            lp_err(err_buf, err_cap,
                   "cannot grow partition in-place without relocating data: extent table full");
            rc = -4;
            goto cleanup;
        }
        const lp_interval_t *gp = &gaps[order[i]];
        uint64_t glen = gp->end - gp->start;
        if (glen == 0ULL) continue;
        uint64_t take = (glen < rem) ? glen : rem;
        out_append_exts[chosen].num_sectors = take;
        out_append_exts[chosen].target_type = LP_TARGET_TYPE_LINEAR;
        out_append_exts[chosen].target_data = gp->start;
        out_append_exts[chosen].target_source = 0U;
        chosen++;
        rem -= take;
    }
    if (rem != 0ULL) {
        lp_err(err_buf, err_cap,
               "cannot grow partition in-place without relocating data: insufficient free space");
        rc = -3;
        goto cleanup;
    }

    /* Sort ONLY the newly appended tail extents; NEVER reorder existing prefix extents! */
    sort_extents_by_lba_asc(out_append_exts, chosen);
    *out_append_count = chosen;
    rc = 0;

cleanup:
    free(order);
    free(gaps);
    free(occ);
    return rc;
}

int rec_lp_resize_partition_ex(rec_lp_metadata_t *meta, const char *part_name,
                               uint64_t new_size_bytes,
                               const rec_lp_metadata_t *peer_metas,
                               uint32_t peer_count,
                               char *err_buf, size_t err_cap) {
    if (!meta || !is_safe_lp_name(part_name)) {
        lp_err(err_buf, err_cap, "BLOCKED: invalid or protected partition name");
        return -1;
    }
    if (peer_count > REC_LP_MAX_SLOTS || (peer_count > 0U && !peer_metas)) {
        lp_err(err_buf, err_cap, "invalid peer slot arguments");
        return -6;
    }
    if (rec_lp_validate_metadata(meta, err_buf, err_cap) != 0) {
        return -6;
    }
    int idx = rec_lp_find_partition(meta, part_name);
    if (idx < 0) {
        lp_err(err_buf, err_cap, "logical partition not found");
        return -2;
    }

    uint64_t align_bytes = lp_align_sectors(meta) * LP_SECTOR_BYTES;
    if (new_size_bytes > UINT64_MAX - (align_bytes - 1ULL)) {
        lp_err(err_buf, err_cap, "partition size overflow");
        return -3;
    }
    uint64_t aligned_bytes = lp_align_up_u64(new_size_bytes, align_bytes);
    if (aligned_bytes > meta->super_total_bytes) {
        lp_err(err_buf, err_cap, "insufficient space in super for resize");
        return -3;
    }
    uint64_t need_sec = aligned_bytes / LP_SECTOR_BYTES;

    const rec_lp_partition_t *orig_pt = &meta->partitions[idx];
    uint64_t old_sec = 0ULL;
    for (uint32_t k = 0U; k < orig_pt->num_extents; ++k) {
        uint64_t ns = meta->extents[orig_pt->first_extent_index + k].num_sectors;
        if (old_sec > UINT64_MAX - ns) {
            lp_err(err_buf, err_cap, "existing partition sector count overflow");
            return -6;
        }
        old_sec += ns;
    }

    /* Case 1: Same aligned size -> strict no-op (preserve exact extents & physical map) */
    if (need_sec == old_sec) {
        if (peer_count > 0U && need_sec > 0ULL) {
            int ov_rc = lp_check_cross_slot_overlap(meta, part_name, peer_metas, peer_count,
                                                    NULL, NULL, err_buf, err_cap);
            if (ov_rc != 0) {
                return (ov_rc < 0) ? -6 : -7;
            }
        }
        lp_err(err_buf, err_cap, "");
        return 0;
    }

    rec_lp_metadata_t *staged = (rec_lp_metadata_t *)malloc(sizeof(*staged));
    if (!staged) {
        lp_err(err_buf, err_cap, "out of memory staging lp metadata");
        return -5;
    }
    *staged = *meta;

    if (need_sec == 0ULL) {
        /* Case 2: Shrink to 0 bytes */
        remove_partition_extents(staged, (uint32_t)idx);
        if (staged->minor_version >= 1U) {
            staged->partitions[idx].attributes |= LP_ATTR_UPDATED;
        }
    } else if (need_sec < old_sec) {
        /* Case 3: Shrink in-place -- preserve exact prefix extents and trim only tail */
        rec_lp_partition_t *pt = &staged->partitions[idx];
        uint32_t first = pt->first_extent_index;
        uint32_t old_cnt = pt->num_extents;
        uint64_t acc_sec = 0ULL;
        uint32_t kept_cnt = 0U;
        for (uint32_t k = 0U; k < old_cnt; ++k) {
            rec_lp_extent_t *ex = &staged->extents[first + k];
            if (acc_sec >= need_sec) break;
            uint64_t rem = need_sec - acc_sec;
            if (ex->num_sectors > rem) {
                ex->num_sectors = rem;
                acc_sec += rem;
                kept_cnt++;
                break;
            }
            acc_sec += ex->num_sectors;
            kept_cnt++;
        }
        if (acc_sec != need_sec || kept_cnt == 0U) {
            free(staged);
            lp_err(err_buf, err_cap, "shrink extent truncation consistency error");
            return -6;
        }
        uint32_t drop = old_cnt - kept_cnt;
        if (drop > 0U) {
            uint32_t tail = staged->num_extents - (first + old_cnt);
            if (tail > 0U) {
                memmove(&staged->extents[first + kept_cnt],
                        &staged->extents[first + old_cnt],
                        (size_t)tail * sizeof(rec_lp_extent_t));
            }
            staged->num_extents -= drop;
            for (uint32_t i = 0U; i < staged->num_partitions; ++i) {
                if ((int)i == idx) continue;
                if (staged->partitions[i].num_extents == 0U) {
                    staged->partitions[i].first_extent_index = 0U;
                } else if (staged->partitions[i].first_extent_index > first) {
                    staged->partitions[i].first_extent_index -= drop;
                }
            }
        }
        pt->num_extents = kept_cnt;
        pt->total_bytes = need_sec * LP_SECTOR_BYTES;
        if (staged->minor_version >= 1U) {
            pt->attributes |= LP_ATTR_UPDATED;
        }
    } else {
        /* Case 4: Grow in-place -- strictly preserve ALL old extents order & physical LBAs */
        uint64_t delta_sec = need_sec - old_sec;
        uint32_t old_cnt = staged->partitions[idx].num_extents;
        uint32_t old_first = staged->partitions[idx].first_extent_index;

        if (old_cnt == 0U) {
            rec_lp_extent_t new_exts[REC_LP_MAX_EXTENTS];
            uint32_t num_ext = 0U;
            uint32_t avail_ext = REC_LP_MAX_EXTENTS - staged->num_extents;
            int arc = allocate_extents_for_size_ex(staged, delta_sec, -1, avail_ext,
                                                   peer_metas, peer_count,
                                                   new_exts, &num_ext, err_buf, err_cap);
            if (arc != 0) {
                free(staged);
                if (arc == -4) return -4;
                if (arc == -6) return -6;
                return -3;
            }
            uint32_t first_ext = staged->num_extents;
            memcpy(&staged->extents[first_ext], new_exts, (size_t)num_ext * sizeof(rec_lp_extent_t));
            staged->num_extents += num_ext;
            staged->partitions[idx].first_extent_index = first_ext;
            staged->partitions[idx].num_extents = num_ext;
            staged->partitions[idx].total_bytes = need_sec * LP_SECTOR_BYTES;
            if (staged->minor_version >= 1U) {
                staged->partitions[idx].attributes |= LP_ATTR_UPDATED;
            }
        } else {
            uint64_t tail_ext_sec = 0ULL;
            rec_lp_extent_t append_exts[REC_LP_MAX_EXTENTS];
            uint32_t append_cnt = 0U;
            int grc = allocate_growth_preserving_ex(staged, (uint32_t)idx, delta_sec,
                                                    peer_metas, peer_count,
                                                    &tail_ext_sec, append_exts, &append_cnt,
                                                    err_buf, err_cap);
            if (grc != 0) {
                free(staged);
                return grc;
            }

            if (append_cnt == 0U) {
                /* Contiguous tail extension in-place! */
                staged->extents[old_first + old_cnt - 1U].num_sectors += tail_ext_sec;
                staged->partitions[idx].total_bytes = need_sec * LP_SECTOR_BYTES;
            } else {
                rec_lp_extent_t combined[REC_LP_MAX_EXTENTS];
                if (old_cnt > REC_LP_MAX_EXTENTS - append_cnt) {
                    free(staged);
                    lp_err(err_buf, err_cap,
                           "cannot grow partition in-place without relocating data: extent table full");
                    return -4;
                }
                memcpy(combined, &staged->extents[old_first],
                       (size_t)old_cnt * sizeof(rec_lp_extent_t));
                if (tail_ext_sec > 0ULL) {
                    combined[old_cnt - 1U].num_sectors += tail_ext_sec;
                }
                memcpy(combined + old_cnt, append_exts,
                       (size_t)append_cnt * sizeof(rec_lp_extent_t));
                uint32_t new_cnt = old_cnt + append_cnt;

                remove_partition_extents(staged, (uint32_t)idx);
                uint32_t first_ext = staged->num_extents;
                memcpy(&staged->extents[first_ext], combined,
                       (size_t)new_cnt * sizeof(rec_lp_extent_t));
                staged->num_extents += new_cnt;
                staged->partitions[idx].first_extent_index = first_ext;
                staged->partitions[idx].num_extents = new_cnt;
                staged->partitions[idx].total_bytes = need_sec * LP_SECTOR_BYTES;
            }
            if (staged->minor_version >= 1U) {
                staged->partitions[idx].attributes |= LP_ATTR_UPDATED;
            }
        }
    }

    /* Ensure updated metadata fits within metadata_max_size before committing */
    {
        uint32_t hs = lp_effective_header_size(staged);
        uint32_t ts = staged->num_partitions * 52U + staged->num_extents * 24U +
                      staged->num_groups * 48U + 64U;
        if ((size_t)hs + (size_t)ts > (size_t)staged->metadata_max_size) {
            free(staged);
            lp_err(err_buf, err_cap,
                   "cannot grow partition in-place: serialized metadata exceeds metadata_max_size");
            return -4;
        }
    }

    if (rec_lp_validate_metadata(staged, err_buf, err_cap) != 0) {
        free(staged);
        return -6;
    }
    if (peer_count > 0U && need_sec > 0ULL) {
        int ov_rc = lp_check_cross_slot_overlap(staged, part_name, peer_metas, peer_count,
                                                NULL, NULL, err_buf, err_cap);
        if (ov_rc != 0) {
            free(staged);
            return (ov_rc < 0) ? -6 : -7;
        }
    }

    *meta = *staged;
    free(staged);
    lp_err(err_buf, err_cap, "");
    return 0;
}

int rec_lp_resize_partition(rec_lp_metadata_t *meta, const char *part_name,
                            uint64_t new_size_bytes, char *err_buf, size_t err_cap) {
    return rec_lp_resize_partition_ex(meta, part_name, new_size_bytes, NULL, 0U, err_buf, err_cap);
}

int rec_lp_pwrite_extents(int super_fd, const rec_lp_metadata_t *meta,
                          const rec_lp_partition_t *pt,
                          uint64_t loff, const uint8_t *buf, size_t len) {
    if (super_fd < 0 || !meta || !pt || (!buf && len > 0U)) return -1;
    if (len == 0U) return 0;
    if (meta->num_extents > REC_LP_MAX_EXTENTS ||
        meta->metadata_max_size < 128U || meta->metadata_max_size > 1048576U ||
        meta->metadata_slot_count < 1U || meta->metadata_slot_count > REC_LP_MAX_SLOTS ||
        pt->first_extent_index > meta->num_extents ||
        pt->num_extents > meta->num_extents - pt->first_extent_index) {
        return -1;
    }
    if (loff > pt->total_bytes || (uint64_t)len > pt->total_bytes - loff) return -1;

    uint64_t total_sec = meta->super_total_bytes / LP_SECTOR_BYTES;
    uint64_t meta_end_sec = lp_raw_meta_end_sector(meta);
    uint64_t min_sec = (meta->first_logical_sector > meta_end_sec)
                           ? meta->first_logical_sector
                           : meta_end_sec;

    uint64_t cur_off = loff;
    size_t sent = 0U;
    uint64_t ext_lstart = 0ULL;
    for (uint32_t k = 0U; k < pt->num_extents && sent < len; ++k) {
        const rec_lp_extent_t *ex = &meta->extents[pt->first_extent_index + k];
        if (ex->num_sectors > UINT64_MAX / LP_SECTOR_BYTES) return -1;
        uint64_t ext_len = ex->num_sectors * LP_SECTOR_BYTES;
        if (ext_lstart > UINT64_MAX - ext_len) return -1;
        uint64_t ext_lend = ext_lstart + ext_len;
        if (cur_off >= ext_lstart && cur_off < ext_lend) {
            uint64_t avail = ext_lend - cur_off;
            size_t rem = len - sent;
            size_t take = ((uint64_t)rem < avail) ? rem : (size_t)avail;
            if (ex->target_type != LP_TARGET_TYPE_LINEAR || ex->target_source != 0U) {
                return -1;
            }
            if (ex->target_data < min_sec || ex->num_sectors > total_sec ||
                ex->target_data > total_sec - ex->num_sectors ||
                ex->target_data > (uint64_t)INT64_MAX / LP_SECTOR_BYTES) {
                return -1;
            }
            uint64_t base_b = ex->target_data * LP_SECTOR_BYTES;
            uint64_t rel_b = cur_off - ext_lstart;
            if (rel_b > (uint64_t)INT64_MAX - base_b ||
                (uint64_t)take > (uint64_t)INT64_MAX - (base_b + rel_b)) {
                return -1;
            }
            uint64_t phys_off = base_b + rel_b;
            if (pwrite_full(super_fd, buf + sent, take, (off_t)phys_off) != 0) {
                return -1;
            }
            cur_off += (uint64_t)take;
            sent += take;
        }
        ext_lstart = ext_lend;
    }
    return (sent == len) ? 0 : -1;
}

int rec_lp_pread_extents(int super_fd, const rec_lp_metadata_t *meta,
                         const rec_lp_partition_t *pt,
                         uint64_t loff, uint8_t *buf, size_t len) {
    if (super_fd < 0 || !meta || !pt || (!buf && len > 0U)) return -1;
    if (len == 0U) return 0;
    if (meta->num_extents > REC_LP_MAX_EXTENTS ||
        meta->metadata_max_size < 128U || meta->metadata_max_size > 1048576U ||
        meta->metadata_slot_count < 1U || meta->metadata_slot_count > REC_LP_MAX_SLOTS ||
        pt->first_extent_index > meta->num_extents ||
        pt->num_extents > meta->num_extents - pt->first_extent_index) {
        return -1;
    }
    if (loff > pt->total_bytes || (uint64_t)len > pt->total_bytes - loff) return -1;

    uint64_t total_sec = meta->super_total_bytes / LP_SECTOR_BYTES;
    uint64_t meta_end_sec = lp_raw_meta_end_sector(meta);
    uint64_t min_sec = (meta->first_logical_sector > meta_end_sec)
                           ? meta->first_logical_sector
                           : meta_end_sec;

    uint64_t cur_off = loff;
    size_t got = 0U;
    uint64_t ext_lstart = 0ULL;
    for (uint32_t k = 0U; k < pt->num_extents && got < len; ++k) {
        const rec_lp_extent_t *ex = &meta->extents[pt->first_extent_index + k];
        if (ex->num_sectors > UINT64_MAX / LP_SECTOR_BYTES) return -1;
        uint64_t ext_len = ex->num_sectors * LP_SECTOR_BYTES;
        if (ext_lstart > UINT64_MAX - ext_len) return -1;
        uint64_t ext_lend = ext_lstart + ext_len;
        if (cur_off >= ext_lstart && cur_off < ext_lend) {
            uint64_t avail = ext_lend - cur_off;
            size_t rem = len - got;
            size_t take = ((uint64_t)rem < avail) ? rem : (size_t)avail;
            if (ex->target_type != LP_TARGET_TYPE_LINEAR || ex->target_source != 0U) {
                return -1;
            }
            if (ex->target_data < min_sec || ex->num_sectors > total_sec ||
                ex->target_data > total_sec - ex->num_sectors ||
                ex->target_data > (uint64_t)INT64_MAX / LP_SECTOR_BYTES) {
                return -1;
            }
            uint64_t base_b = ex->target_data * LP_SECTOR_BYTES;
            uint64_t rel_b = cur_off - ext_lstart;
            if (rel_b > (uint64_t)INT64_MAX - base_b ||
                (uint64_t)take > (uint64_t)INT64_MAX - (base_b + rel_b)) {
                return -1;
            }
            uint64_t phys_off = base_b + rel_b;
            if (pread_full(super_fd, buf + got, take, (off_t)phys_off) != 0) {
                return -1;
            }
            cur_off += (uint64_t)take;
            got += take;
        }
        ext_lstart = ext_lend;
    }
    return (got == len) ? 0 : -1;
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

int rec_lp_sync_dm_linear_ex(const rec_lp_metadata_t *meta,
                             const char *super_block_path,
                             const char *dm_ctrl_path,
                             const char *dev_dir,
                             const char *mapper_dir,
                             rec_dm_map_hook_t test_hook,
                             void *user_ctx,
                             uint32_t sync_flags,
                             uint32_t *out_mapped_count) {
    if (out_mapped_count) *out_mapped_count = 0U;
    if (!meta || !super_block_path || !mapper_dir) return -1;

    (void)mkdir(mapper_dir, 0755);
    (void)chmod(mapper_dir, 0755);

    int dm_fd = -1;
    struct stat super_st;
    memset(&super_st, 0, sizeof(super_st));
    if (!test_hook) {
        if (!dm_ctrl_path || !dm_ctrl_path[0]) return -2;
        dm_fd = open(dm_ctrl_path, O_RDWR | O_CLOEXEC);
        if (dm_fd < 0) return -2;
        if (stat(super_block_path, &super_st) != 0) {
            close(dm_fd);
            return -3;
        }
    }

    /* 64 KiB accommodates all REC_LP_MAX_EXTENTS (256) targets even with 96-byte path args */
    const size_t io_buf_sz = 65536U;
    uint32_t mapped = 0U;
    int had_error = 0;
    uint8_t *io_buf = dm_fd >= 0 ? (uint8_t *)malloc(io_buf_sz) : NULL;
    if (dm_fd >= 0 && !io_buf) {
        close(dm_fd);
        return -4;
    }

    for (uint32_t i = 0; i < meta->num_partitions && i < REC_LP_MAX_PARTITIONS; ++i) {
        const rec_lp_partition_t *pt = &meta->partitions[i];
        /* Permit legal *_a & *_b logical volumes while blocking blacklisted/malformed names */
        if (!is_safe_lp_name(pt->name)) continue;
        if (pt->num_extents == 0U || pt->total_bytes == 0ULL) {
            if ((sync_flags & REC_LP_SYNC_PRESERVE_ZERO) != 0U) {
                /* Dual-slot merge mode: keep opposite slot's active dm-linear mapping alive */
                continue;
            }
            /* Tear down any stale mapping left before a resize-to-0 so freed sectors cannot be overwritten */
            int stale_rm_ok = 1;
            if (dm_fd >= 0 && io_buf) {
                struct dm_ioctl *dr = (struct dm_ioctl *)io_buf;
                dm_init_hdr(dr, io_buf_sz, pt->name);
                if (ioctl(dm_fd, DM_DEV_REMOVE, dr) != 0) {
                    if (errno != ENOENT && errno != ENXIO) {
                        stale_rm_ok = 0;
                        had_error = 1;
                    }
                }
#ifdef DM_DEFERRED_REMOVE
                else if ((dr->flags & DM_DEFERRED_REMOVE) != 0U) {
                    stale_rm_ok = 0;
                    had_error = 1;
                }
#endif
            }
            if (stale_rm_ok) {
                char stale_link[384];
                if (snprintf(stale_link, sizeof(stale_link), "%s/%s", mapper_dir, pt->name) < (int)sizeof(stale_link)) {
                    if (unlink(stale_link) != 0 && errno != ENOENT) {
                        had_error = 1;
                    }
                }
            }
            continue;
        }
        if (meta->num_extents > REC_LP_MAX_EXTENTS ||
            pt->first_extent_index > meta->num_extents ||
            pt->num_extents > meta->num_extents - pt->first_extent_index) {
            had_error = 1;
            continue;
        }

        if (test_hook) {
            const rec_lp_extent_t *ex0 = &meta->extents[pt->first_extent_index];
            uint64_t sb = (ex0->target_type == LP_TARGET_TYPE_LINEAR)
                              ? (ex0->target_data * LP_SECTOR_BYTES)
                              : 0ULL;
            if (test_hook(pt->name, sb, pt->total_bytes, user_ctx) == 0) {
                mapped++;
            } else {
                had_error = 1;
            }
            continue;
        }

        if (dm_fd < 0 || !io_buf) {
            had_error = 1;
            continue;
        }

        struct dm_ioctl *d = (struct dm_ioctl *)io_buf;
        /* Remove stale same-name mapping if present before recreating */
        dm_init_hdr(d, io_buf_sz, pt->name);
        if (ioctl(dm_fd, DM_DEV_REMOVE, d) != 0 && errno != ENOENT && errno != ENXIO) {
            had_error = 1;
            continue;
        }

        dm_init_hdr(d, io_buf_sz, pt->name);
        if (ioctl(dm_fd, DM_DEV_CREATE, d) != 0) {
            had_error = 1;
            continue;
        }
        dev_t dm_dev = (dev_t)d->dev;
        unsigned int dm_minor = minor(dm_dev);

        dm_init_hdr(d, io_buf_sz, pt->name);
        uint32_t active_targets = 0U;
        size_t off = sizeof(struct dm_ioctl);
        uint64_t logical_sec = 0ULL;
        int ok = 1;

        for (uint32_t k = 0; k < pt->num_extents; ++k) {
            const rec_lp_extent_t *ex = &meta->extents[pt->first_extent_index + k];
            if (ex->num_sectors == 0ULL) continue;
            if (off + sizeof(struct dm_target_spec) + 96U > io_buf_sz) {
                ok = 0;
                break;
            }
            struct dm_target_spec *sp = (struct dm_target_spec *)(io_buf + off);
            memset(sp, 0, sizeof(*sp));
            sp->sector_start = logical_sec;
            sp->length = ex->num_sectors;
            char *arg = (char *)(sp + 1);
            int an = 0;
            if (ex->target_type == LP_TARGET_TYPE_ZERO) {
                snprintf(sp->target_type, sizeof(sp->target_type), "zero");
                arg[0] = '\0';
                an = 0;
            } else if (ex->target_type == LP_TARGET_TYPE_LINEAR) {
                snprintf(sp->target_type, sizeof(sp->target_type), "linear");
                if (S_ISBLK(super_st.st_mode)) {
                    an = snprintf(arg, 96U, "%u:%u %llu",
                                  major(super_st.st_rdev), minor(super_st.st_rdev),
                                  (unsigned long long)ex->target_data);
                } else {
                    an = snprintf(arg, 96U, "%s %llu",
                                  super_block_path, (unsigned long long)ex->target_data);
                }
                if (an < 0 || (size_t)an >= 96U) {
                    ok = 0;
                    break;
                }
            } else {
                ok = 0;
                break;
            }
            size_t entry_sz = (sizeof(struct dm_target_spec) + (size_t)an + 1U + 7U) & ~((size_t)7U);
            if (off + entry_sz > io_buf_sz) {
                ok = 0;
                break;
            }
            sp->next = (uint32_t)entry_sz;
            off += entry_sz;
            logical_sec += ex->num_sectors;
            active_targets++;
        }
        d->target_count = active_targets;
        d->data_size = (uint32_t)off;

        if (!ok || active_targets == 0U || ioctl(dm_fd, DM_TABLE_LOAD, d) != 0) {
            dm_init_hdr(d, io_buf_sz, pt->name);
            (void)ioctl(dm_fd, DM_DEV_REMOVE, d);
            had_error = 1;
            continue;
        }

        dm_init_hdr(d, io_buf_sz, pt->name);
        if (ioctl(dm_fd, DM_DEV_SUSPEND, d) != 0) {
            dm_init_hdr(d, io_buf_sz, pt->name);
            (void)ioctl(dm_fd, DM_DEV_REMOVE, d);
            had_error = 1;
            continue;
        }

        char blk_node[384], map_link[384];
        snprintf(blk_node, sizeof(blk_node), "%s/block/dm-%u",
                 (dev_dir && dev_dir[0]) ? dev_dir : "/dev", dm_minor);
        (void)unlink(blk_node);
        if (mknod(blk_node, S_IFBLK | 0600, dm_dev) != 0 && errno != EEXIST) {
            dm_init_hdr(d, io_buf_sz, pt->name);
            (void)ioctl(dm_fd, DM_DEV_REMOVE, d);
            had_error = 1;
            continue;
        }

        snprintf(map_link, sizeof(map_link), "%s/%s", mapper_dir, pt->name);
        (void)unlink(map_link);
        if (symlink(blk_node, map_link) == 0) {
            mapped++;
        } else {
            dm_init_hdr(d, io_buf_sz, pt->name);
            (void)ioctl(dm_fd, DM_DEV_REMOVE, d);
            had_error = 1;
        }
    }

    free(io_buf);
    if (dm_fd >= 0) close(dm_fd);
    if (out_mapped_count) *out_mapped_count = mapped;
    return had_error ? -5 : 0;
}

int rec_lp_sync_dm_linear(const rec_lp_metadata_t *meta,
                          const char *super_block_path,
                          const char *dm_ctrl_path,
                          const char *dev_dir,
                          const char *mapper_dir,
                          rec_dm_map_hook_t test_hook,
                          void *user_ctx,
                          uint32_t *out_mapped_count) {
    return rec_lp_sync_dm_linear_ex(meta, super_block_path, dm_ctrl_path,
                                    dev_dir, mapper_dir, test_hook, user_ctx,
                                    0U, out_mapped_count);
}

static int dm_default_open_ctrl(const char *dm_ctrl_path, int flags, void *ctx) {
    (void)ctx;
    if (!dm_ctrl_path || !dm_ctrl_path[0]) {
        errno = ENOENT;
        return -1;
    }
    return open(dm_ctrl_path, flags);
}

static int dm_default_close(int dm_fd, void *ctx) {
    (void)ctx;
    return (dm_fd >= 0) ? close(dm_fd) : 0;
}

static int dm_default_list(int dm_fd, char names_out[][40], uint32_t max_names, void *ctx) {
    (void)ctx;
    if (dm_fd < 0 || (!names_out && max_names > 0U)) return -1;
    const size_t buf_sz = 65536U;
    uint8_t *buf = (uint8_t *)malloc(buf_sz);
    if (!buf) return -1;
    struct dm_ioctl *d = (struct dm_ioctl *)buf;
    dm_init_hdr(d, buf_sz, NULL);
    if (ioctl(dm_fd, DM_LIST_DEVICES, d) != 0) {
        free(buf);
        return -2;
    }
    if ((d->flags & DM_BUFFER_FULL_FLAG) != 0U) {
        free(buf);
        return -3;
    }
    if (d->data_size > buf_sz || d->data_start > d->data_size) {
        free(buf);
        return -3;
    }
    uint32_t cnt = 0U;
    size_t off = (size_t)d->data_start;
    while (off + sizeof(struct dm_name_list) <= (size_t)d->data_size) {
        const struct dm_name_list *nl = (const struct dm_name_list *)(buf + off);
        if (nl->dev == 0ULL && nl->name[0] == '\0') break;
        size_t max_nlen = (size_t)d->data_size - off - offsetof(struct dm_name_list, name);
        size_t nlen = strnlen(nl->name, max_nlen);
        if (nlen > 0U && nlen < 40U) {
            if (cnt >= max_names) {
                free(buf);
                return -4;
            }
            memcpy(names_out[cnt], nl->name, nlen);
            names_out[cnt][nlen] = '\0';
            cnt++;
        }
        if (nl->next == 0U) break;
        if ((size_t)nl->next > (size_t)d->data_size - off) break;
        off += (size_t)nl->next;
    }
    free(buf);
    return (int)cnt;
}

/* Returns: 0 = removed from kernel, 1 = already absent (ENOENT/ENXIO), <0 = real error */
static int dm_default_remove(int dm_fd, const char *part_name, void *ctx) {
    (void)ctx;
    if (dm_fd < 0 || !part_name || !part_name[0]) return -1;
    struct dm_ioctl d;
    dm_init_hdr(&d, sizeof(d), part_name);
    if (ioctl(dm_fd, DM_DEV_REMOVE, &d) != 0) {
        if (errno == ENOENT || errno == ENXIO) {
            return 1;
        }
        return -2;
    }
#ifdef DM_DEFERRED_REMOVE
    if ((d.flags & DM_DEFERRED_REMOVE) != 0U) {
        errno = EBUSY;
        return -3;
    }
#endif
    return 0;
}

/* Returns: 0 = confirmed absent (ENOENT/ENXIO), 1 = mapping still exists in kernel, <0 = error */
static int dm_default_status(int dm_fd, const char *part_name, void *ctx) {
    (void)ctx;
    if (dm_fd < 0 || !part_name || !part_name[0]) return -1;
    struct dm_ioctl d;
    dm_init_hdr(&d, sizeof(d), part_name);
    if (ioctl(dm_fd, DM_DEV_STATUS, &d) == 0) {
        return 1;
    }
    if (errno == ENOENT || errno == ENXIO) {
        return 0;
    }
    return -2;
}

int rec_lp_remove_dm_device_with_ops(const char *part_name,
                                     const char *dm_ctrl_path,
                                     const char *mapper_dir,
                                     rec_dm_teardown_hook_t test_hook,
                                     void *user_ctx,
                                     const rec_lp_dm_ops_t *dm_ops) {
    if (!part_name || !is_safe_lp_name(part_name)) return -1;
    if (test_hook) {
        test_hook(part_name, user_ctx);
        if (mapper_dir && mapper_dir[0]) {
            char map_link[512];
            if (snprintf(map_link, sizeof(map_link), "%s/%s", mapper_dir, part_name) < (int)sizeof(map_link)) {
                if (unlink(map_link) != 0 && errno != ENOENT) return -7;
            }
        }
        return 0;
    }

    int (*open_fn)(const char *, int, void *) =
        (dm_ops && dm_ops->open_ctrl_fn) ? dm_ops->open_ctrl_fn : dm_default_open_ctrl;
    int (*remove_fn)(int, const char *, void *) =
        (dm_ops && dm_ops->remove_fn) ? dm_ops->remove_fn : dm_default_remove;
    int (*status_fn)(int, const char *, void *) =
        (dm_ops && dm_ops->status_fn) ? dm_ops->status_fn : dm_default_status;
    int (*close_fn)(int, void *) =
        (dm_ops && dm_ops->close_fn) ? dm_ops->close_fn : dm_default_close;
    void *octx = dm_ops ? dm_ops->ctx : NULL;

    int dm_fd = open_fn(dm_ctrl_path, O_RDWR | O_CLOEXEC, octx);
    if (dm_fd < 0) return -2;

    int rm_rc = remove_fn(dm_fd, part_name, octx);
    if (rm_rc < 0) {
        (void)close_fn(dm_fd, octx);
        return -4;
    }
    int st_rc = status_fn(dm_fd, part_name, octx);
    (void)close_fn(dm_fd, octx);
    if (st_rc != 0) {
        return (st_rc > 0) ? -6 : -5;
    }

    if (mapper_dir && mapper_dir[0]) {
        char map_link[512];
        if (snprintf(map_link, sizeof(map_link), "%s/%s", mapper_dir, part_name) < (int)sizeof(map_link)) {
            if (unlink(map_link) != 0 && errno != ENOENT) return -7;
        }
    }
    return 0;
}

int rec_lp_remove_dm_device(const char *part_name,
                            const char *dm_ctrl_path,
                            const char *mapper_dir,
                            rec_dm_teardown_hook_t test_hook,
                            void *user_ctx) {
    return rec_lp_remove_dm_device_with_ops(part_name, dm_ctrl_path, mapper_dir,
                                            test_hook, user_ctx, NULL);
}

static int add_unique_teardown_name(char names[128][40], uint32_t *io_count, const char *cand) {
    if (!cand || !is_safe_lp_name(cand) || strcmp(cand, "control") == 0) {
        return 0;
    }
    for (uint32_t i = 0; i < *io_count; ++i) {
        if (strcmp(names[i], cand) == 0) return 0;
    }
    if (*io_count >= 128U) return -1;
    snprintf(names[*io_count], 40U, "%s", cand);
    (*io_count)++;
    return 1;
}

int rec_lp_teardown_dm_devices_with_ops(const rec_lp_metadata_t *meta,
                                        const char *dm_ctrl_path,
                                        const char *mapper_dir,
                                        rec_dm_teardown_hook_t test_hook,
                                        void *user_ctx,
                                        const rec_lp_dm_ops_t *dm_ops,
                                        uint32_t *out_removed_count) {
    if (out_removed_count) *out_removed_count = 0U;
    if (!mapper_dir || !mapper_dir[0]) return -1;

    char names[128][40];
    uint32_t count = 0U;
    memset(names, 0, sizeof(names));

    if (meta) {
        for (uint32_t i = 0; i < meta->num_partitions && i < REC_LP_MAX_PARTITIONS; ++i) {
            const rec_lp_partition_t *pt = &meta->partitions[i];
            if (add_unique_teardown_name(names, &count, pt->name) < 0) {
                return -3;
            }
        }
    }

    DIR *md = opendir(mapper_dir);
    if (md) {
        struct dirent *de;
        while ((de = readdir(md)) != NULL) {
            if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) continue;
            if (add_unique_teardown_name(names, &count, de->d_name) < 0) {
                closedir(md);
                return -3;
            }
        }
        closedir(md);
    }

    int (*open_fn)(const char *, int, void *) =
        (dm_ops && dm_ops->open_ctrl_fn) ? dm_ops->open_ctrl_fn : dm_default_open_ctrl;
    int (*list_fn)(int, char (*)[40], uint32_t, void *) =
        (dm_ops && dm_ops->list_fn) ? dm_ops->list_fn : dm_default_list;
    int (*remove_fn)(int, const char *, void *) =
        (dm_ops && dm_ops->remove_fn) ? dm_ops->remove_fn : dm_default_remove;
    int (*status_fn)(int, const char *, void *) =
        (dm_ops && dm_ops->status_fn) ? dm_ops->status_fn : dm_default_status;
    int (*close_fn)(int, void *) =
        (dm_ops && dm_ops->close_fn) ? dm_ops->close_fn : dm_default_close;
    void *octx = dm_ops ? dm_ops->ctx : NULL;

    int dm_fd = -1;
    if (!test_hook) {
        dm_fd = open_fn(dm_ctrl_path, O_RDWR | O_CLOEXEC, octx);
        if (dm_fd < 0) {
            /* Fail closed: never unlink mapper symlinks or report success if dm control is unavailable */
            return -2;
        }
        char knames[128][40];
        memset(knames, 0, sizeof(knames));
        int kcnt = list_fn(dm_fd, knames, 128U, octx);
        if (kcnt < 0) {
            (void)close_fn(dm_fd, octx);
            return -3;
        }
        for (int k = 0; k < kcnt; ++k) {
            if (add_unique_teardown_name(names, &count, knames[k]) < 0) {
                (void)close_fn(dm_fd, octx);
                return -3;
            }
        }
    }

    uint32_t removed = 0U;
    int first_err = 0;
    for (uint32_t i = 0; i < count; ++i) {
        int kernel_removed = 0;
        if (test_hook) {
            test_hook(names[i], user_ctx);
            kernel_removed = 1;
        } else {
            int rm_rc = remove_fn(dm_fd, names[i], octx);
            if (rm_rc < 0) {
                if (first_err == 0) first_err = -4;
                continue;
            }
            if (rm_rc == 0) {
                kernel_removed = 1;
            }
            int st_rc = status_fn(dm_fd, names[i], octx);
            if (st_rc != 0) {
                if (first_err == 0) first_err = (st_rc > 0) ? -6 : -5;
                continue;
            }
        }

        int link_unlinked = 0;
        char map_link[384];
        if (snprintf(map_link, sizeof(map_link), "%s/%s", mapper_dir, names[i]) < (int)sizeof(map_link)) {
            if (unlink(map_link) == 0) {
                link_unlinked = 1;
            } else if (errno != ENOENT) {
                if (first_err == 0) first_err = -7;
                continue;
            }
        }
        if (kernel_removed || link_unlinked) {
            removed++;
        }
    }

    if (dm_fd >= 0) {
        (void)close_fn(dm_fd, octx);
    }
    if (out_removed_count) *out_removed_count = removed;
    return first_err;
}

int rec_lp_teardown_dm_devices(const rec_lp_metadata_t *meta,
                               const char *dm_ctrl_path,
                               const char *mapper_dir,
                               rec_dm_teardown_hook_t test_hook,
                               void *user_ctx,
                               uint32_t *out_removed_count) {
    return rec_lp_teardown_dm_devices_with_ops(meta, dm_ctrl_path, mapper_dir,
                                               test_hook, user_ctx, NULL,
                                               out_removed_count);
}

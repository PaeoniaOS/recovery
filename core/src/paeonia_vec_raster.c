/* SPDX-License-Identifier: Apache-2.0
 * paeonia_vec_raster.c - Pure C11 zero-malloc-per-frame scanline evenodd
 * vector rasterizer (0.10px adaptive cubic Bezier flattening + analytic X
 * coverage + adaptive 16x / 8x Y SSAA).
 */
#include "paeonia_vec_raster.h"
#include "rec_lz4.h"

#include <limits.h>
#include <math.h>
#include <stdlib.h>
#include <string.h>

#define PAEONIA_BIN_H        (1 << PAEONIA_VEC_BIN_SHIFT)
#define PAEONIA_MAX_STACK    16
#define PAEONIA_MAX_CROSS    512

typedef struct {
    float x0, y0, x1, y1, x2, y2, x3, y3;
    int depth;
} cubic_stack_item_t;

static inline int16_t rd_i16_lo_hi(uint8_t lo, uint8_t hi) {
    uint16_t u = (uint16_t)lo | ((uint16_t)hi << 8);
    return (int16_t)u;
}

int paeonia_vec_decode_stream(const uint8_t *comp, uint32_t comp_len,
                              uint16_t *out_sub_counts, uint32_t total_subs,
                              int16_t *out_xs_q4, int16_t *out_ys_q4, uint32_t total_pts) {
    if (!comp || !out_sub_counts || !out_xs_q4 || !out_ys_q4) return -1;
#if SIZE_MAX / 2U < UINT32_MAX
    if ((size_t)total_subs > (SIZE_MAX / 2U)) return -1;
#endif
    const size_t subs_bytes = (size_t)total_subs * 2U;
    if ((size_t)total_pts > ((SIZE_MAX - subs_bytes) / 4U)) return -1;
    const size_t raw_bytes = subs_bytes + (size_t)total_pts * 4U;
    if (raw_bytes == 0U || raw_bytes > (size_t)INT_MAX) return -1;
    uint8_t *tmp = (uint8_t *)malloc(raw_bytes);
    if (!tmp) return -2;

    int dec = rec_lz4_decompress_block(comp, (size_t)comp_len, tmp, raw_bytes);
    if (dec != (int)raw_bytes) {
        free(tmp);
        return -3;
    }

    for (uint32_t i = 0U; i < total_subs; ++i) {
        out_sub_counts[i] = (uint16_t)((uint16_t)tmp[i * 2U] |
                                       ((uint16_t)tmp[i * 2U + 1U] << 8));
    }

    const size_t off_xlo = (size_t)total_subs * 2U;
    const size_t off_xhi = off_xlo + (size_t)total_pts;
    const size_t off_ylo = off_xhi + (size_t)total_pts;
    const size_t off_yhi = off_ylo + (size_t)total_pts;

    int32_t acc_x = 0;
    int32_t acc_y = 0;
    for (uint32_t i = 0U; i < total_pts; ++i) {
        acc_x += (int32_t)rd_i16_lo_hi(tmp[off_xlo + i], tmp[off_xhi + i]);
        acc_y += (int32_t)rd_i16_lo_hi(tmp[off_ylo + i], tmp[off_yhi + i]);
        out_xs_q4[i] = (int16_t)acc_x;
        out_ys_q4[i] = (int16_t)acc_y;
    }

    free(tmp);
    return 0;
}

static inline void push_edge(paeonia_vec_scene_t *scene,
                             float x0, float y0, float x1, float y1) {
    if (scene->total_edges >= PAEONIA_VEC_MAX_EDGES) return;
    if (y0 > y1) {
        float tx = x0; x0 = x1; x1 = tx;
        float ty = y0; y0 = y1; y1 = ty;
    }
    if (!(y1 > y0)) return;
    float dy = y1 - y0;

    paeonia_vec_edge_t *e = &scene->edges[scene->total_edges++];
    e->x0 = x0;
    e->y0 = y0;
    e->x1 = x1;
    e->y1 = y1;
    e->dx_dy = (x1 - x0) / dy;
}

static void flatten_and_emit_cubic(paeonia_vec_scene_t *scene,
                                   float x0, float y0, float x1, float y1,
                                   float x2, float y2, float x3, float y3,
                                   float tol2) {
    cubic_stack_item_t stack[PAEONIA_MAX_STACK];
    int sp = 0;
    stack[sp].x0 = x0; stack[sp].y0 = y0;
    stack[sp].x1 = x1; stack[sp].y1 = y1;
    stack[sp].x2 = x2; stack[sp].y2 = y2;
    stack[sp].x3 = x3; stack[sp].y3 = y3;
    stack[sp].depth = 0;
    sp++;

    while (sp > 0) {
        cubic_stack_item_t cur = stack[--sp];
        float dx = cur.x3 - cur.x0;
        float dy = cur.y3 - cur.y0;
        float l2 = dx * dx + dy * dy;
        float max_d2;
        if (l2 < 1e-8f) {
            float d1 = (cur.x1 - cur.x0) * (cur.x1 - cur.x0) +
                       (cur.y1 - cur.y0) * (cur.y1 - cur.y0);
            float d2 = (cur.x2 - cur.x0) * (cur.x2 - cur.x0) +
                       (cur.y2 - cur.y0) * (cur.y2 - cur.y0);
            max_d2 = d1 > d2 ? d1 : d2;
        } else {
            float c1 = (cur.x1 - cur.x0) * dy - (cur.y1 - cur.y0) * dx;
            float c2 = (cur.x2 - cur.x0) * dy - (cur.y2 - cur.y0) * dx;
            float m = (c1 * c1) > (c2 * c2) ? (c1 * c1) : (c2 * c2);
            max_d2 = m / l2;
        }

        if (max_d2 <= tol2 || cur.depth >= 9 || sp + 2 > PAEONIA_MAX_STACK) {
            push_edge(scene, cur.x0, cur.y0, cur.x3, cur.y3);
            continue;
        }

        float m01x = 0.5f * (cur.x0 + cur.x1), m01y = 0.5f * (cur.y0 + cur.y1);
        float m12x = 0.5f * (cur.x1 + cur.x2), m12y = 0.5f * (cur.y1 + cur.y2);
        float m23x = 0.5f * (cur.x2 + cur.x3), m23y = 0.5f * (cur.y2 + cur.y3);
        float m012x = 0.5f * (m01x + m12x), m012y = 0.5f * (m01y + m12y);
        float m123x = 0.5f * (m12x + m23x), m123y = 0.5f * (m12y + m23y);
        float mx = 0.5f * (m012x + m123x), my = 0.5f * (m012y + m123y);

        stack[sp].x0 = mx;    stack[sp].y0 = my;
        stack[sp].x1 = m123x; stack[sp].y1 = m123y;
        stack[sp].x2 = m23x;  stack[sp].y2 = m23y;
        stack[sp].x3 = cur.x3; stack[sp].y3 = cur.y3;
        stack[sp].depth = cur.depth + 1;
        sp++;

        stack[sp].x0 = cur.x0; stack[sp].y0 = cur.y0;
        stack[sp].x1 = m01x;  stack[sp].y1 = m01y;
        stack[sp].x2 = m012x; stack[sp].y2 = m012y;
        stack[sp].x3 = mx;    stack[sp].y3 = my;
        stack[sp].depth = cur.depth + 1;
        sp++;
    }
}

static void build_single_layer(paeonia_vec_scene_t *scene,
                               uint32_t layer_idx,
                               const uint16_t *sub_counts,
                               const int16_t *xs_q4,
                               const int16_t *ys_q4,
                               uint32_t *io_sub_cursor,
                               uint32_t *io_pt_cursor,
                               uint16_t layer_subs,
                               float a, float b, float tx,
                               float c, float d, float ty,
                               float tol2) {
    paeonia_vec_layer_t *L = &scene->layers[layer_idx];
    memset(L, 0, sizeof(*L));
    L->edge_start = scene->total_edges;
    L->min_x = scene->canvas_w;
    L->max_x = -1;
    L->min_y = scene->canvas_h;
    L->max_y = -1;

    if (layer_subs == 0U) return;

    const float q_inv = 1.0f / 16.0f;
    uint32_t s_cur = *io_sub_cursor;
    uint32_t p_cur = *io_pt_cursor;

    for (uint16_t si = 0U; si < layer_subs; ++si) {
        uint16_t n_cub = sub_counts[s_cur++];
        float lx0 = (float)xs_q4[p_cur] * q_inv;
        float ly0 = (float)ys_q4[p_cur] * q_inv;
        p_cur++;
        float cx = a * lx0 + b * ly0 + tx;
        float cy = c * lx0 + d * ly0 + ty;

        for (uint16_t ci = 0U; ci < n_cub; ++ci) {
            float l1x = (float)xs_q4[p_cur] * q_inv;
            float l1y = (float)ys_q4[p_cur] * q_inv;
            p_cur++;
            float l2x = (float)xs_q4[p_cur] * q_inv;
            float l2y = (float)ys_q4[p_cur] * q_inv;
            p_cur++;
            float l3x = (float)xs_q4[p_cur] * q_inv;
            float l3y = (float)ys_q4[p_cur] * q_inv;
            p_cur++;

            float x1 = a * l1x + b * l1y + tx;
            float y1 = c * l1x + d * l1y + ty;
            float x2 = a * l2x + b * l2y + tx;
            float y2 = c * l2x + d * l2y + ty;
            float x3 = a * l3x + b * l3y + tx;
            float y3 = c * l3x + d * l3y + ty;

            flatten_and_emit_cubic(scene, cx, cy, x1, y1, x2, y2, x3, y3, tol2);
            cx = x3;
            cy = y3;
        }
    }

    *io_sub_cursor = s_cur;
    *io_pt_cursor = p_cur;

    L->edge_count = scene->total_edges - L->edge_start;
    if (L->edge_count == 0U) return;

    float fmin_x = 1e9f, fmax_x = -1e9f, fmin_y = 1e9f, fmax_y = -1e9f;
    for (uint32_t ei = 0U; ei < L->edge_count; ++ei) {
        const paeonia_vec_edge_t *e = &scene->edges[L->edge_start + ei];
        if (e->x0 < fmin_x) fmin_x = e->x0;
        if (e->x1 < fmin_x) fmin_x = e->x1;
        if (e->x0 > fmax_x) fmax_x = e->x0;
        if (e->x1 > fmax_x) fmax_x = e->x1;
        if (e->y0 < fmin_y) fmin_y = e->y0;
        if (e->y1 > fmax_y) fmax_y = e->y1;
    }

    int32_t ix0 = (int32_t)floorf(fmin_x);
    int32_t ix1 = (int32_t)floorf(fmax_x);
    int32_t iy0 = (int32_t)floorf(fmin_y);
    int32_t iy1 = (int32_t)ceilf(fmax_y);
    if (ix0 < 0) ix0 = 0;
    if (iy0 < 0) iy0 = 0;
    if (ix1 >= scene->canvas_w) ix1 = scene->canvas_w - 1;
    if (iy1 >= scene->canvas_h) iy1 = scene->canvas_h - 1;
    if (ix0 > ix1 || iy0 > iy1) {
        L->edge_count = 0U;
        return;
    }
    L->min_x = ix0;
    L->max_x = ix1;
    L->min_y = iy0;
    L->max_y = iy1;

    int32_t b_start = iy0 >> PAEONIA_VEC_BIN_SHIFT;
    int32_t b_end = iy1 >> PAEONIA_VEC_BIN_SHIFT;
    int32_t b_cnt = b_end - b_start + 1;
    if (b_cnt <= 0 || (uint32_t)b_cnt > PAEONIA_VEC_MAX_BINS) {
        L->fallback_full = 1;
        return;
    }

    L->bin_y0 = b_start;
    L->bin_count = b_cnt;
    uint32_t counts[PAEONIA_VEC_MAX_BINS];
    memset(counts, 0, (size_t)b_cnt * sizeof(uint32_t));

    for (uint32_t ei = 0U; ei < L->edge_count; ++ei) {
        const paeonia_vec_edge_t *e = &scene->edges[L->edge_start + ei];
        int32_t ey0 = (int32_t)floorf(e->y0);
        int32_t ey1 = (int32_t)floorf(e->y1);
        if (ey1 < iy0 || ey0 > iy1) continue;
        if (ey0 < iy0) ey0 = iy0;
        if (ey1 > iy1) ey1 = iy1;
        int32_t eb0 = (ey0 >> PAEONIA_VEC_BIN_SHIFT) - b_start;
        int32_t eb1 = (ey1 >> PAEONIA_VEC_BIN_SHIFT) - b_start;
        if (eb0 < 0) eb0 = 0;
        if (eb1 >= b_cnt) eb1 = b_cnt - 1;
        for (int32_t bi = eb0; bi <= eb1; ++bi) counts[bi]++;
    }

    uint32_t sum = 0U;
    for (int32_t bi = 0; bi < b_cnt; ++bi) {
        L->bin_offsets[bi] = sum;
        sum += counts[bi];
    }
    L->bin_offsets[b_cnt] = sum;

    if (scene->total_refs + sum > PAEONIA_VEC_MAX_REFS || L->edge_count > 65535U) {
        L->fallback_full = 1;
        return;
    }

    L->ref_start = scene->total_refs;
    uint32_t write_pos[PAEONIA_VEC_MAX_BINS];
    memcpy(write_pos, L->bin_offsets, (size_t)b_cnt * sizeof(uint32_t));

    for (uint32_t ei = 0U; ei < L->edge_count; ++ei) {
        const paeonia_vec_edge_t *e = &scene->edges[L->edge_start + ei];
        int32_t ey0 = (int32_t)floorf(e->y0);
        int32_t ey1 = (int32_t)floorf(e->y1);
        if (ey1 < iy0 || ey0 > iy1) continue;
        if (ey0 < iy0) ey0 = iy0;
        if (ey1 > iy1) ey1 = iy1;
        int32_t eb0 = (ey0 >> PAEONIA_VEC_BIN_SHIFT) - b_start;
        int32_t eb1 = (ey1 >> PAEONIA_VEC_BIN_SHIFT) - b_start;
        if (eb0 < 0) eb0 = 0;
        if (eb1 >= b_cnt) eb1 = b_cnt - 1;
        for (int32_t bi = eb0; bi <= eb1; ++bi) {
            scene->bin_refs[L->ref_start + write_pos[bi]++] = (uint16_t)ei;
        }
    }
    scene->total_refs += sum;
}

void paeonia_vec_build_frame(paeonia_vec_scene_t *scene,
                             int32_t canvas_w,
                             int32_t canvas_h,
                             const uint16_t *sub_counts,
                             const int16_t *xs_q4,
                             const int16_t *ys_q4,
                             uint32_t sub_start,
                             uint32_t pt_start,
                             uint16_t green_subs,
                             uint16_t red_subs,
                             uint16_t pink_subs,
                             float a, float b, float tx,
                             float c, float d, float ty,
                             float flat_tol_px) {
    scene->total_edges = 0U;
    scene->total_refs = 0U;
    scene->canvas_w = canvas_w;
    scene->canvas_h = canvas_h;

    if (flat_tol_px < 0.05f) flat_tol_px = 0.05f;
    float tol2 = flat_tol_px * flat_tol_px;
    uint32_t s_cur = sub_start;
    uint32_t p_cur = pt_start;
    uint16_t layer_subs[PAEONIA_VEC_LAYERS] = { green_subs, red_subs, pink_subs };

    for (uint32_t li = 0U; li < PAEONIA_VEC_LAYERS; ++li) {
        build_single_layer(scene, li, sub_counts, xs_q4, ys_q4,
                           &s_cur, &p_cur, layer_subs[li],
                           a, b, tx, c, d, ty, tol2);
    }
}

void paeonia_vec_raster_row(const paeonia_vec_scene_t *scene,
                            uint32_t layer_idx,
                            int32_t sy,
                            int32_t x_start,
                            int32_t x_end,
                            float *out_cov) {
    const int32_t span = x_end - x_start + 1;
    if (span <= 0) return;
    memset(out_cov, 0, (size_t)span * sizeof(float));
    if (layer_idx >= PAEONIA_VEC_LAYERS) return;

    const paeonia_vec_layer_t *L = &scene->layers[layer_idx];
    if (L->edge_count == 0U || sy < L->min_y || sy > L->max_y) return;

    const paeonia_vec_edge_t *edges = scene->edges + L->edge_start;
    const float fx_min = (float)x_start;
    const float fx_max = (float)(x_end + 1);

    uint32_t r0 = 0U, r1 = L->edge_count;
    int use_bins = 0;
    if (!L->fallback_full && L->bin_count > 0) {
        int32_t bi = (sy >> PAEONIA_VEC_BIN_SHIFT) - L->bin_y0;
        if (bi < 0 || bi >= L->bin_count) return;
        r0 = L->bin_offsets[bi];
        r1 = L->bin_offsets[bi + 1];
        if (r0 >= r1) return;
        use_bins = 1;
    }

    float xs_stack[PAEONIA_MAX_CROSS];
    /* Adaptive Y SSAA: 16x for small early bloom shapes (<=180px tall), 8x otherwise */
    const int n_sub = (L->max_y - L->min_y <= 180) ? 16 : 8;
    const float w_sub = 1.0f / (float)n_sub;
    for (int sub = 0; sub < n_sub; ++sub) {
        const float y_sub = (float)sy + ((float)sub + 0.5f) * w_sub;
        int n_cross = 0;

        if (use_bins) {
            const uint16_t *refs = scene->bin_refs + L->ref_start;
            for (uint32_t ri = r0; ri < r1; ++ri) {
                const paeonia_vec_edge_t *e = &edges[refs[ri]];
                if (e->y0 <= y_sub && y_sub < e->y1) {
                    if (n_cross < PAEONIA_MAX_CROSS) {
                        xs_stack[n_cross++] = e->x0 + (y_sub - e->y0) * e->dx_dy;
                    }
                }
            }
        } else {
            for (uint32_t ei = r0; ei < r1; ++ei) {
                const paeonia_vec_edge_t *e = &edges[ei];
                if (e->y0 <= y_sub && y_sub < e->y1) {
                    if (n_cross < PAEONIA_MAX_CROSS) {
                        xs_stack[n_cross++] = e->x0 + (y_sub - e->y0) * e->dx_dy;
                    }
                }
            }
        }

        if (n_cross < 2) continue;

        /* Insertion sort (n_cross is typically 2..16) */
        for (int i = 1; i < n_cross; ++i) {
            float key = xs_stack[i];
            int j = i - 1;
            while (j >= 0 && xs_stack[j] > key) {
                xs_stack[j + 1] = xs_stack[j];
                j--;
            }
            xs_stack[j + 1] = key;
        }

        /* Even-odd span fill with analytic horizontal coverage */
        for (int i = 0; i + 1 < n_cross; i += 2) {
            float lx = xs_stack[i];
            float rx = xs_stack[i + 1];
            if (rx <= fx_min || lx >= fx_max) continue;
            if (lx < fx_min) lx = fx_min;
            if (rx > fx_max) rx = fx_max;
            if (rx <= lx) continue;

            int32_t ix0 = (int32_t)floorf(lx);
            int32_t ix1 = (int32_t)floorf(rx);
            if (rx == (float)ix1 && ix1 > ix0) ix1--;
            if (ix0 < x_start) ix0 = x_start;
            if (ix1 > x_end) ix1 = x_end;
            if (ix1 < ix0) continue;

            if (ix0 == ix1) {
                out_cov[ix0 - x_start] += (rx - lx) * w_sub;
            } else {
                float cov_l = ((float)(ix0 + 1) - lx) * w_sub;
                float cov_r = (rx - (float)ix1) * w_sub;
                out_cov[ix0 - x_start] += cov_l;
                for (int32_t x = ix0 + 1; x < ix1; ++x) {
                    out_cov[x - x_start] += w_sub;
                }
                out_cov[ix1 - x_start] += cov_r;
            }
        }
    }
}

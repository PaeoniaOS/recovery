/* SPDX-License-Identifier: Apache-2.0
 * paeonia_vec_raster.h - Pure C11 zero-malloc-per-frame scanline evenodd
 * vector rasterizer (0.10px adaptive cubic Bezier flattening + analytic X
 * coverage + adaptive 16x / 8x Y SSAA) for PaeoniaOS Flow 1:1 bloom keyframes.
 */
#ifndef PAEONIA_VEC_RASTER_H
#define PAEONIA_VEC_RASTER_H

#include <stdint.h>

#define PAEONIA_VEC_LAYERS     3U
#define PAEONIA_VEC_MAX_EDGES  24576U
#define PAEONIA_VEC_MAX_BINS   128U
#define PAEONIA_VEC_BIN_SHIFT  3       /* 8-row buckets matching INTRO_ROW_CHUNK */
#define PAEONIA_VEC_MAX_REFS   65536U

typedef struct {
    float x0;
    float y0;
    float x1;
    float y1;
    float dx_dy;
} paeonia_vec_edge_t;

typedef struct {
    uint32_t edge_start;
    uint32_t edge_count;
    int32_t bin_y0;
    int32_t bin_count;
    uint32_t bin_offsets[PAEONIA_VEC_MAX_BINS + 1U];
    uint32_t ref_start;
    int32_t min_x;
    int32_t max_x;
    int32_t min_y;
    int32_t max_y;
    int fallback_full;
} paeonia_vec_layer_t;

/* Reusable per-frame read-only scene built once before MT row dispatch.
 * Heap-allocated inside rec_intro_pool_t (zero per-frame malloc/free). */
typedef struct {
    paeonia_vec_edge_t edges[PAEONIA_VEC_MAX_EDGES];
    uint16_t bin_refs[PAEONIA_VEC_MAX_REFS];
    uint32_t total_edges;
    uint32_t total_refs;
    int32_t canvas_w;
    int32_t canvas_h;
    paeonia_vec_layer_t layers[PAEONIA_VEC_LAYERS];
} paeonia_vec_scene_t;

/* Decode compressed Q4 delta-shuffled bloom vector stream once at init time.
 * Returns 0 on success, negative on corruption. */
int paeonia_vec_decode_stream(const uint8_t *comp, uint32_t comp_len,
                              uint16_t *out_sub_counts, uint32_t total_subs,
                              int16_t *out_xs_q4, int16_t *out_ys_q4, uint32_t total_pts);

/* Build flattened screen-space edge scene for one bloom frame under 2x3 affine:
 *   sx = a * x + b * y + tx
 *   sy = c * x + d * y + ty
 * Layers are in draw order: 0=green, 1=red, 2=pink. */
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
                             float flat_tol_px);

/* Evaluate evenodd analytic-X + adaptive 16x/8x-Y-SSAA coverage [0..1] for one layer on row `sy`.
 * Writes only into out_cov[0 .. (x_end - x_start)] (caller provides zeroed buffer
 * or this function clears the range). Safe for concurrent read-only MT calls. */
void paeonia_vec_raster_row(const paeonia_vec_scene_t *scene,
                            uint32_t layer_idx,
                            int32_t sy,
                            int32_t x_start,
                            int32_t x_end,
                            float *out_cov);

#endif

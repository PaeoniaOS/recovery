/* SPDX-License-Identifier: Apache-2.0
 * rec_intro_anim.c - PaeoniaOS Recovery R-B1 Option C Pure-C11 Renderer.
 *
 * Architecture (True 120fps on XRING O1 1440x3200, XRGB8888, zero per-frame malloc):
 *   1. Bloom Stage (0..1183ms): 143-frame Flow 1:1 vector keyframes decoded once
 *      via rec_lz4.c and rasterized with paeonia_vec_raster.c (0.10px cubic
 *      flattening, evenodd fill, analytic X coverage + adaptive 16x / 8x Y SSAA, 8-row bins);
 *   2. Handoff & Slide (1060..1860ms): inertial horizontal slide + subtle lean
 *      and elastic squash/stretch, seamlessly handing off at t=142/120s to the
 *      3-channel static peony SDF (#D62846 / #F38FA3 / #23644C);
 *   3. Dual-Line Depth-of-Field Wordmark (1660..2770ms): "PaeoniaOS" (wght=500,
 *      #EEEEEE) + Title Case "Recovery" (wght=450, #B4BAC5), 15 unique SDF cells;
 *   4. Calm Hold (2770..3200ms): ZERO L1 sheen, ZERO breathing, max_diff == 0;
 *   5. E2 Defocus Exit (3200..3650ms): 1.00 -> 0.95 scale + separable 1D linear
 *      Gaussian blur (0 -> 6px) + IGN +-0.5/255 dither to pure #000000;
 *   6. Phase 2 Home UI Fade (3650..4000ms): ease-out-cubic fade into home_ref_fb.
 *
 * Public export wordmark SDF baked reproducibly from Noto Sans (SIL Open Font License 1.1).
 */
#include "rec_intro_anim.h"
#include "paeonia_bloom_vec_data.h"
#include "paeonia_recovery_sdf_data.h"
#include "paeonia_vec_raster.h"
#include "rec_lz4.h"

#include <math.h>
#include <pthread.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define INTRO_W           1440
#define INTRO_H           3200
#define INTRO_MAX_THREADS 10U
#define INTRO_ROW_CHUNK   8
#define INTRO_MAX_GLYPHS  (PAEONIA_WM_P_LEN + PAEONIA_WM_R_LEN)

/* E2 linear-light blur window (centered around 1440x3200 lockup [197..1242, 1492..1707]) */
#define E2_WIN_X0         160
#define E2_WIN_Y0         1460
#define E2_WIN_W          1120
#define E2_WIN_H          280
#define E2_BUF_PIXELS     (E2_WIN_W * E2_WIN_H)

#define FLOW_END_T        ((float)(PAEONIA_BLOOM_FRAMES - 1U) / (float)PAEONIA_BLOOM_FPS)
#define REC_EXIT_T0       3.20f
#define REC_EXIT_DUR      0.45f
#define REC_UI_FADE_T0    3.65f
#define REC_UI_FADE_T1    4.00f

#ifndef M_PI
#define M_PI 3.14159265358979323846
#endif

static inline float clampf_s(float v, float lo, float hi) {
    return v < lo ? lo : (v > hi ? hi : v);
}

static inline float clamp01_s(float v) {
    return v < 0.0f ? 0.0f : (v > 1.0f ? 1.0f : v);
}

static inline float seg_s(float t, float t0, float t1) {
    return clamp01_s((t - t0) / (t1 - t0));
}

static inline float smootherstep_s(float a, float b, float x) {
    float u = clamp01_s((x - a) / (b - a));
    return u * u * u * (u * (u * 6.0f - 15.0f) + 10.0f);
}

static inline float ease_out_cubic_s(float v) {
    float inv = 1.0f - clamp01_s(v);
    return 1.0f - inv * inv * inv;
}

static float cubic_bezier_s(float t, float x1, float y1, float x2, float y2) {
    t = clamp01_s(t);
    if (t <= 0.0f) return 0.0f;
    if (t >= 1.0f) return 1.0f;
    float u = t;
    for (int i = 0; i < 12; ++i) {
        float mu = 1.0f - u;
        float x = 3.0f * mu * mu * u * x1 + 3.0f * mu * u * u * x2 + u * u * u;
        float dx = 3.0f * mu * mu * x1 + 6.0f * mu * u * (x2 - x1) + 3.0f * u * u * (1.0f - x2);
        if (fabsf(dx) < 1e-7f) break;
        u = clamp01_s(u - (x - t) / dx);
    }
    float mu = 1.0f - u;
    return 3.0f * mu * mu * u * y1 + 3.0f * mu * u * u * y2 + u * u * u;
}

static inline float srgb_to_lin1_exact(float c) {
    if (c <= 0.0f) return 0.0f;
    return (c <= 0.04045f) ? (c / 12.92f) : powf((c + 0.055f) / 1.055f, 2.4f);
}

static inline float lin_to_srgb1_exact(float c) {
    if (c <= 0.0f) return 0.0f;
    return (c <= 0.0031308f) ? (12.92f * c) : (1.055f * powf(c, 1.0f / 2.4f) - 0.055f);
}

static inline float ign_dither(float x, float y) {
    float d = x * 0.06711056f + y * 0.00583715f;
    float f1 = d - floorf(d);
    float m = 52.9829189f * f1;
    return (m - floorf(m)) - 0.5f;
}

/* Deterministic one-time decoded assets & optical LUTs */
static uint16_t s_bloom_subs[PAEONIA_BLOOM_TOTAL_SUBS];
static int16_t s_bloom_xs_q4[PAEONIA_BLOOM_TOTAL_PTS];
static int16_t s_bloom_ys_q4[PAEONIA_BLOOM_TOTAL_PTS];
static int s_bloom_ready = 0;

static uint8_t s_icon_sdf[PAEONIA_ICON_SDF_RAW_SZ];
static int s_icon_ready = 0;

static uint8_t s_wm_sdf[PAEONIA_WM_RAW_BYTES];
static int s_wm_ready = 0;

static float s_lin_to_srgb[4097];
static float s_srgb_cov_to_lin[256];
static float s_erfc_lut[2049]; /* z in [-4, +4] -> 0.5 * erfc(z) */

static float s_col_red_lin[3];
static float s_col_pink_lin[3];
static float s_col_green_lin[3];
static float s_col_p_lin[3];
static float s_col_r_lin[3];

static pthread_once_t s_init_once = PTHREAD_ONCE_INIT;

static void rgb24_to_lin3(uint32_t rgb, float out[3]) {
    out[0] = srgb_to_lin1_exact((float)((rgb >> 16) & 0xFFU) * (1.0f / 255.0f));
    out[1] = srgb_to_lin1_exact((float)((rgb >> 8) & 0xFFU) * (1.0f / 255.0f));
    out[2] = srgb_to_lin1_exact((float)(rgb & 0xFFU) * (1.0f / 255.0f));
}

static void delta_decode_inplace(uint8_t *buf, size_t n) {
    uint8_t acc = 0U;
    for (size_t i = 0U; i < n; ++i) {
        acc = (uint8_t)(acc + buf[i]);
        buf[i] = acc;
    }
}

static void init_intro_tables_once(void) {
    if (paeonia_vec_decode_stream(kPaeoniaBloomLz4, PAEONIA_BLOOM_COMP_BYTES,
                                  s_bloom_subs, PAEONIA_BLOOM_TOTAL_SUBS,
                                  s_bloom_xs_q4, s_bloom_ys_q4,
                                  PAEONIA_BLOOM_TOTAL_PTS) == 0) {
        s_bloom_ready = 1;
    }

    if (rec_lz4_decompress_block(kPaeoniaIconSdfLz4, sizeof(kPaeoniaIconSdfLz4),
                                 s_icon_sdf, sizeof(s_icon_sdf)) == (int)PAEONIA_ICON_SDF_RAW_SZ) {
        delta_decode_inplace(s_icon_sdf, sizeof(s_icon_sdf));
        s_icon_ready = 1;
    }

    if (rec_lz4_decompress_block(kPaeoniaWmSdfLz4, sizeof(kPaeoniaWmSdfLz4),
                                 s_wm_sdf, sizeof(s_wm_sdf)) == (int)PAEONIA_WM_RAW_BYTES) {
        delta_decode_inplace(s_wm_sdf, sizeof(s_wm_sdf));
        s_wm_ready = 1;
    }

    for (int i = 0; i <= 4096; ++i) {
        s_lin_to_srgb[i] = lin_to_srgb1_exact((float)i * (1.0f / 4096.0f));
    }
    for (int i = 0; i < 256; ++i) {
        s_srgb_cov_to_lin[i] = srgb_to_lin1_exact((float)i * (1.0f / 255.0f));
    }
    for (int i = 0; i <= 2048; ++i) {
        float z = -4.0f + (float)i * (8.0f / 2048.0f);
        s_erfc_lut[i] = 0.5f * erfcf(z);
    }

    rgb24_to_lin3(PAEONIA_COL_RED_RGB24, s_col_red_lin);
    rgb24_to_lin3(PAEONIA_COL_PINK_RGB24, s_col_pink_lin);
    rgb24_to_lin3(PAEONIA_COL_GREEN_RGB24, s_col_green_lin);
    rgb24_to_lin3(PAEONIA_COL_PAEONIA_RGB, s_col_p_lin);
    rgb24_to_lin3(PAEONIA_COL_RECOVERY_RGB, s_col_r_lin);
}

static inline float lut_lin_to_srgb(float c) {
    if (c <= 0.0f) return 0.0f;
    if (c >= 1.0f) return 1.0f;
    float idx_f = c * 4096.0f;
    int idx = (int)idx_f;
    float f = idx_f - (float)idx;
    return s_lin_to_srgb[idx] + (s_lin_to_srgb[idx + 1] - s_lin_to_srgb[idx]) * f;
}

static inline float lut_aa_cov_to_lin(float cov) {
    if (cov <= 0.0f) return 0.0f;
    if (cov >= 1.0f) return 1.0f;
    float fi = cov * 255.0f;
    int idx = (int)fi;
    if (idx >= 255) return 1.0f;
    float f = fi - (float)idx;
    return s_srgb_cov_to_lin[idx] + (s_srgb_cov_to_lin[idx + 1] - s_srgb_cov_to_lin[idx]) * f;
}

static inline float lut_gauss_cdf_neg(float sd_px, float inv_sqrt2_sigma) {
    float z = sd_px * inv_sqrt2_sigma;
    if (z <= -4.0f) return 1.0f;
    if (z >= 4.0f) return 0.0f;
    float idx_f = (z + 4.0f) * (2048.0f / 8.0f);
    int idx = (int)idx_f;
    float f = idx_f - (float)idx;
    return s_erfc_lut[idx] + (s_erfc_lut[idx + 1] - s_erfc_lut[idx]) * f;
}

static inline uint32_t pack_srgb_dither(float sr, float sg, float sb, float sx, float sy) {
    if (sr <= 0.0f && sg <= 0.0f && sb <= 0.0f) return 0U;
    float lum = sr > sg ? (sr > sb ? sr : sb) : (sg > sb ? sg : sb);
    if (lum > 0.00025f) {
        float dit = ign_dither(sx, sy) * (1.0f / 255.0f);
        sr += dit;
        sg += dit;
        sb += dit;
    }
    uint32_t ur = (uint32_t)(clamp01_s(sr) * 255.0f + 0.5f);
    uint32_t ug = (uint32_t)(clamp01_s(sg) * 255.0f + 0.5f);
    uint32_t ub = (uint32_t)(clamp01_s(sb) * 255.0f + 0.5f);
    return (ur << 16) | (ug << 8) | ub;
}

static inline uint32_t pack_lin_rgb_dither(float l0, float l1, float l2, float sx, float sy) {
    if (l0 <= 0.0f && l1 <= 0.0f && l2 <= 0.0f) return 0U;
    return pack_srgb_dither(lut_lin_to_srgb(l0), lut_lin_to_srgb(l1), lut_lin_to_srgb(l2), sx, sy);
}

static inline float sample_sdf_bilinear(const uint8_t *plane, int w, int h, float fx, float fy) {
    if (fx < 0.0f) fx = 0.0f;
    else if (fx > (float)(w - 1)) fx = (float)(w - 1);
    if (fy < 0.0f) fy = 0.0f;
    else if (fy > (float)(h - 1)) fy = (float)(h - 1);
    int x0 = (int)fx;
    int y0 = (int)fy;
    int x1 = (x0 + 1 < w) ? (x0 + 1) : x0;
    int y1 = (y0 + 1 < h) ? (y0 + 1) : y0;
    float wx = fx - (float)x0;
    float wy = fy - (float)y0;
    const uint8_t *r0 = plane + y0 * w;
    const uint8_t *r1 = plane + y1 * w;
    float top = (float)r0[x0] + ((float)r0[x1] - (float)r0[x0]) * wx;
    float bot = (float)r1[x0] + ((float)r1[x1] - (float)r1[x0]) * wx;
    return (top + (bot - top) * wy) * (1.0f / 255.0f);
}

typedef struct {
    float ix;
    float iy;
    float sc;
    float lean_deg;
    float sx;
    float sy;
} slide_kin_t;

static void flow_center_comp(float t, float *out_fx, float *out_fy) {
    if (t >= FLOW_END_T) {
        *out_fx = 0.0f;
        *out_fy = 0.0f;
        return;
    }
    float decay = 1.0f - smootherstep_s(1.00f, FLOW_END_T, t);
    *out_fx = 1.50f * decay;
    *out_fy = 1.50f * decay;
}

static slide_kin_t eval_slide_kin(float t) {
    float fx = 0.0f, fy = 0.0f;
    flow_center_comp(t, &fx, &fy);
    float sx0 = PAEONIA_ICON_X_START + fx;
    float sy0 = PAEONIA_ICON_Y_START + fy;

    slide_kin_t r;
    if (t < 1.06f) {
        r.ix = sx0;
        r.iy = sy0;
        r.sc = PAEONIA_ICON_S_START;
        r.lean_deg = 0.0f;
        r.sx = 1.0f;
        r.sy = 1.0f;
        return r;
    }
    if (t >= 1.86f) {
        r.ix = PAEONIA_ICON_X_END;
        r.iy = PAEONIA_ICON_Y_END;
        r.sc = PAEONIA_ICON_S_END;
        r.lean_deg = 0.0f;
        r.sx = 1.0f;
        r.sy = 1.0f;
        return r;
    }

    float e_sc = cubic_bezier_s(clamp01_s((t - 1.06f) / 0.78f), 0.36f, 0.00f, 0.40f, 1.06f);
    float e_px = cubic_bezier_s(clamp01_s((t - 1.06f) / 0.80f), 0.36f, 0.00f, 0.36f, 1.12f);
    float vn = 0.0f;
    if (t > 1.06f && t < 1.86f) {
        const float dt = 0.015f;
        float e0 = cubic_bezier_s(clamp01_s((t - dt - 1.06f) / 0.80f), 0.36f, 0.00f, 0.36f, 1.12f);
        float e1 = cubic_bezier_s(clamp01_s((t + dt - 1.06f) / 0.80f), 0.36f, 0.00f, 0.36f, 1.12f);
        vn = clampf_s(((e1 - e0) / (2.0f * dt)) * 0.56f, -0.35f, 1.0f);
    }
    float av = fabsf(vn) * (vn >= 0.0f ? 1.0f : 0.5f);
    r.ix = sx0 + (PAEONIA_ICON_X_END - sx0) * e_px;
    r.iy = sy0 + (PAEONIA_ICON_Y_END - sy0) * e_sc;
    r.sc = PAEONIA_ICON_S_START + (PAEONIA_ICON_S_END - PAEONIA_ICON_S_START) * e_sc;
    r.lean_deg = 2.6f * vn;
    r.sx = 1.0f + 0.022f * av;
    r.sy = 1.0f - 0.014f * av;
    return r;
}

typedef struct {
    const uint8_t *plane;
    uint16_t cw;
    uint16_t ch;
    int32_t ix0, ix1, iy0, iy1;
    /* Inverse screen -> SDF texel affine: fx = ax * (sx+0.5) + bx, fy = ay * (sy+0.5) + by */
    float ax, bx, ay, by;
    float sd_to_px;
    float alpha;
    int has_blur;
    float inv_sqrt2_sigma;
    float col_lin[3];
} prepared_wm_glyph_t;

typedef enum {
    JOB_BLOOM_VEC      = 0,
    JOB_STATIC_SDF     = 1,
    JOB_E2_RENDER_BLUR_H = 2,
    JOB_E2_BLUR_V_OUT  = 3,
    JOB_PHASE2_FADE    = 4
} intro_job_kind_t;

typedef struct {
    intro_job_kind_t kind;
    uint32_t *dst_fb;
    const uint32_t *home_ref_fb;
    uint32_t a256;

    int32_t clear_y0, clear_y1;
    int32_t work_y0, work_y1;
    int32_t next_y;

    /* Bloom vector scene (read-only during MT dispatch) */
    paeonia_vec_scene_t *vec_scene;
    int32_t bloom_y0, bloom_y1, bloom_x0, bloom_x1;

    /* Static icon SDF inverse transform (screen -> icon texel coords) */
    int has_icon;
    float ic_ia, ic_ib, ic_itx;
    float ic_ic, ic_id, ic_ity;
    float ic_sd_to_px;
    int32_t ic_x0, ic_x1, ic_y0, ic_y1;

    /* Wordmark glyphs */
    prepared_wm_glyph_t glyphs[INTRO_MAX_GLYPHS];
    uint32_t glyph_count;
    int32_t wm_x0, wm_x1, wm_y0, wm_y1;

    /* E2 blur state (fused SoA render+H-blur into e2_tmp[3][H][W], then L1 strip V-blur) */
    float *e2_tmp;
    float e2_op;
    int e2_r0;
    float e2_frac;
    int32_t e2_dirty_y0, e2_dirty_y1;
    int32_t e2_col_chunks;
    int32_t next_col;
} intro_frame_job_t;

typedef struct {
    float s0[E2_WIN_H * 16];
    float s1[E2_WIN_H * 16];
    float out_ch[3][E2_WIN_H * 16];
    float pref[E2_WIN_H + 1][16];
} e2_strip_scratch_t;

typedef struct {
    rec_intro_pool_t *pool;
    uint32_t worker_id;
} intro_worker_arg_t;

struct rec_intro_pool {
    pthread_t threads[INTRO_MAX_THREADS];
    intro_worker_arg_t wargs[INTRO_MAX_THREADS];
    uint32_t worker_count;
    pthread_mutex_t mu;
    pthread_cond_t cv_start;
    pthread_cond_t cv_done;
    uint64_t epoch;
    uint32_t pending;
    int shutdown;
    intro_frame_job_t *active_job;
    intro_frame_job_t *scratch_job;
    paeonia_vec_scene_t *vec_scene;
    float *e2_tmp;
    e2_strip_scratch_t *e2_strips; /* worker_count+1 private slots, zero stack bloat */
};

static void render_bloom_row(const intro_frame_job_t *j, int32_t sy) {
    uint32_t *drow = j->dst_fb + (size_t)sy * INTRO_W;
    if (sy >= j->clear_y0 && sy <= j->clear_y1) {
        memset(drow, 0, (size_t)INTRO_W * sizeof(uint32_t));
    }
    if (sy < j->bloom_y0 || sy > j->bloom_y1) return;

    const int32_t x0 = j->bloom_x0;
    const int32_t x1 = j->bloom_x1;
    const int32_t span = x1 - x0 + 1;
    if (span <= 0 || span > INTRO_W) return;

    float lin_r[INTRO_W];
    float lin_g[INTRO_W];
    float lin_b[INTRO_W];
    float cov[INTRO_W];
    memset(lin_r, 0, (size_t)span * sizeof(float));
    memset(lin_g, 0, (size_t)span * sizeof(float));
    memset(lin_b, 0, (size_t)span * sizeof(float));

    const float *layer_cols[3] = { s_col_green_lin, s_col_red_lin, s_col_pink_lin };
    const paeonia_vec_scene_t *sc = j->vec_scene;
    for (uint32_t li = 0U; li < PAEONIA_VEC_LAYERS; ++li) {
        const paeonia_vec_layer_t *L = &sc->layers[li];
        if (L->edge_count == 0U || sy < L->min_y || sy > L->max_y) continue;
        int32_t lx0 = L->min_x > x0 ? L->min_x : x0;
        int32_t lx1 = L->max_x < x1 ? L->max_x : x1;
        if (lx0 > lx1) continue;
        paeonia_vec_raster_row(sc, li, sy, lx0, lx1, cov);
        const float *c = layer_cols[li];
        for (int32_t x = lx0; x <= lx1; ++x) {
            float a = cov[x - lx0];
            if (a <= 0.0005f) continue;
            if (a > 1.0f) a = 1.0f;
            float al = lut_aa_cov_to_lin(a);
            int32_t idx = x - x0;
            lin_r[idx] += (c[0] - lin_r[idx]) * al;
            lin_g[idx] += (c[1] - lin_g[idx]) * al;
            lin_b[idx] += (c[2] - lin_b[idx]) * al;
        }
    }

    const float fsy = (float)sy;
    for (int32_t i = 0; i < span; ++i) {
        if (lin_r[i] > 0.0f || lin_g[i] > 0.0f || lin_b[i] > 0.0f) {
            drow[x0 + i] = pack_lin_rgb_dither(lin_r[i], lin_g[i], lin_b[i],
                                               (float)(x0 + i), fsy);
        }
    }
}

static void shade_static_row_linear(const intro_frame_job_t *j,
                                    int32_t sy,
                                    int32_t x0,
                                    int32_t x1,
                                    float *out_r,
                                    float *out_g,
                                    float *out_b) {
    const int32_t span = x1 - x0 + 1;
    memset(out_r, 0, (size_t)span * sizeof(float));
    memset(out_g, 0, (size_t)span * sizeof(float));
    memset(out_b, 0, (size_t)span * sizeof(float));
    const float fy = (float)sy + 0.5f;

    /* Pass 1: Static 3-channel peony SDF (draw order: Red -> Pink -> Green matching rb1.svg) */
    if (j->has_icon && sy >= j->ic_y0 && sy <= j->ic_y1) {
        int32_t ix0 = j->ic_x0 > x0 ? j->ic_x0 : x0;
        int32_t ix1 = j->ic_x1 < x1 ? j->ic_x1 : x1;
        const uint8_t *p_red = s_icon_sdf;
        const uint8_t *p_pink = s_icon_sdf + PAEONIA_ICON_SDF_CH_SZ;
        const uint8_t *p_green = s_icon_sdf + 2 * PAEONIA_ICON_SDF_CH_SZ;
        const float sd_scale = 2.0f * PAEONIA_ICON_SDF_SPREAD * j->ic_sd_to_px;
        const float inv_aa = 1.0f / 0.96f;
        const float max_x = (float)(PAEONIA_ICON_SDF_W - 1);
        const float max_y = (float)(PAEONIA_ICON_SDF_H - 1);

        for (int32_t sx = ix0; sx <= ix1; ++sx) {
            float fx = (float)sx + 0.5f;
            float tx = j->ic_ia * fx + j->ic_ib * fy + j->ic_itx;
            float ty = j->ic_ic * fx + j->ic_id * fy + j->ic_ity;
            if (tx < -0.5f || tx > max_x + 0.5f || ty < -0.5f || ty > max_y + 0.5f) continue;

            float lr = 0.0f, lg = 0.0f, lb = 0.0f;
            float er = sample_sdf_bilinear(p_red, PAEONIA_ICON_SDF_W, PAEONIA_ICON_SDF_H, tx, ty);
            float sdr = (0.5f - er) * sd_scale;
            if (sdr < 0.7f) {
                float a = lut_aa_cov_to_lin(clamp01_s(0.5f - sdr * inv_aa));
                lr += (s_col_red_lin[0] - lr) * a;
                lg += (s_col_red_lin[1] - lg) * a;
                lb += (s_col_red_lin[2] - lb) * a;
            }
            float ep = sample_sdf_bilinear(p_pink, PAEONIA_ICON_SDF_W, PAEONIA_ICON_SDF_H, tx, ty);
            float sdp = (0.5f - ep) * sd_scale;
            if (sdp < 0.7f) {
                float a = lut_aa_cov_to_lin(clamp01_s(0.5f - sdp * inv_aa));
                lr += (s_col_pink_lin[0] - lr) * a;
                lg += (s_col_pink_lin[1] - lg) * a;
                lb += (s_col_pink_lin[2] - lb) * a;
            }
            float eg = sample_sdf_bilinear(p_green, PAEONIA_ICON_SDF_W, PAEONIA_ICON_SDF_H, tx, ty);
            float sdg = (0.5f - eg) * sd_scale;
            if (sdg < 0.7f) {
                float a = lut_aa_cov_to_lin(clamp01_s(0.5f - sdg * inv_aa));
                lr += (s_col_green_lin[0] - lr) * a;
                lg += (s_col_green_lin[1] - lg) * a;
                lb += (s_col_green_lin[2] - lb) * a;
            }
            if (lr > 0.0f || lg > 0.0f || lb > 0.0f) {
                int32_t idx = sx - x0;
                out_r[idx] = lr;
                out_g[idx] = lg;
                out_b[idx] = lb;
            }
        }
    }

    /* Pass 2: Noto Sans OFL SDF Wordmarks ("PaeoniaOS" + "Recovery") */
    if (j->glyph_count > 0U && sy >= j->wm_y0 && sy <= j->wm_y1) {
        const float inv_aa_wm = 1.0f / 0.90f;
        for (uint32_t g = 0U; g < j->glyph_count; ++g) {
            const prepared_wm_glyph_t *pg = &j->glyphs[g];
            if (sy < pg->iy0 || sy > pg->iy1) continue;
            float ty = pg->ay * fy + pg->by;
            if (ty < 0.0f || ty > (float)(pg->ch - 1)) continue;
            int32_t gx0 = pg->ix0 > x0 ? pg->ix0 : x0;
            int32_t gx1 = pg->ix1 < x1 ? pg->ix1 : x1;
            const float max_tx = (float)(pg->cw - 1);
            const float sd_scale = 2.0f * PAEONIA_WM_SPREAD_UPM * pg->sd_to_px;

            for (int32_t sx = gx0; sx <= gx1; ++sx) {
                float tx = pg->ax * ((float)sx + 0.5f) + pg->bx;
                if (tx < 0.0f || tx > max_tx) continue;
                float enc = sample_sdf_bilinear(pg->plane, pg->cw, pg->ch, tx, ty);
                float sd_px = (0.5f - enc) * sd_scale;
                float cov_srgb;
                if (pg->has_blur) {
                    cov_srgb = lut_gauss_cdf_neg(sd_px, pg->inv_sqrt2_sigma);
                } else {
                    if (sd_px >= 0.7f) continue;
                    cov_srgb = clamp01_s(0.5f - sd_px * inv_aa_wm);
                }
                float a_srgb = cov_srgb * pg->alpha;
                if (a_srgb <= 0.0005f) continue;
                float a = lut_aa_cov_to_lin(a_srgb);
                int32_t idx = sx - x0;
                out_r[idx] += (pg->col_lin[0] - out_r[idx]) * a;
                out_g[idx] += (pg->col_lin[1] - out_g[idx]) * a;
                out_b[idx] += (pg->col_lin[2] - out_b[idx]) * a;
            }
        }
    }
}

static void render_static_row(const intro_frame_job_t *j, int32_t sy) {
    uint32_t *drow = j->dst_fb + (size_t)sy * INTRO_W;
    if (sy >= j->clear_y0 && sy <= j->clear_y1) {
        memset(drow, 0, (size_t)INTRO_W * sizeof(uint32_t));
    }

    int32_t rx0 = INTRO_W, rx1 = -1;
    if (j->has_icon && sy >= j->ic_y0 && sy <= j->ic_y1) {
        rx0 = j->ic_x0;
        rx1 = j->ic_x1;
    }
    if (j->glyph_count > 0U && sy >= j->wm_y0 && sy <= j->wm_y1) {
        if (j->wm_x0 < rx0) rx0 = j->wm_x0;
        if (j->wm_x1 > rx1) rx1 = j->wm_x1;
    }
    if (rx0 > rx1) return;

    const int32_t span = rx1 - rx0 + 1;
    if (span > INTRO_W) return;
    float lr[INTRO_W], lg[INTRO_W], lb[INTRO_W];
    shade_static_row_linear(j, sy, rx0, rx1, lr, lg, lb);

    const float fsy = (float)sy;
    if (j->e2_op < 0.9999f) {
        const float op = j->e2_op;
        for (int32_t i = 0; i < span; ++i) {
            if (lr[i] > 0.0f || lg[i] > 0.0f || lb[i] > 0.0f) {
                drow[rx0 + i] = pack_srgb_dither(lut_lin_to_srgb(lr[i]) * op,
                                                 lut_lin_to_srgb(lg[i]) * op,
                                                 lut_lin_to_srgb(lb[i]) * op,
                                                 (float)(rx0 + i), fsy);
            }
        }
    } else {
        for (int32_t i = 0; i < span; ++i) {
            if (lr[i] > 0.0f || lg[i] > 0.0f || lb[i] > 0.0f) {
                drow[rx0 + i] = pack_lin_rgb_dither(lr[i], lg[i], lb[i],
                                                    (float)(rx0 + i), fsy);
            }
        }
    }
}

static void box_blur_1d_float(const float *in, float *out, int n, int r0, float frac) {
    /* Zero-padded O(1) prefix-sum 1D box blur interpolated between r0 and r0+1 */
    float pref[E2_WIN_W + 1];
    pref[0] = 0.0f;
    for (int i = 0; i < n; ++i) pref[i + 1] = pref[i] + in[i];

    const float inv0 = 1.0f / (float)(2 * r0 + 1);
    const int r1 = r0 + 1;
    const float inv1 = 1.0f / (float)(2 * r1 + 1);
    const float w0 = 1.0f - frac;
    const float w1 = frac;

    if (frac <= 0.001f) {
        for (int i = 0; i < n; ++i) {
            int lo = i - r0; if (lo < 0) lo = 0;
            int hi = i + r0 + 1; if (hi > n) hi = n;
            out[i] = (pref[hi] - pref[lo]) * inv0;
        }
    } else {
        for (int i = 0; i < n; ++i) {
            int lo0 = i - r0; if (lo0 < 0) lo0 = 0;
            int hi0 = i + r0 + 1; if (hi0 > n) hi0 = n;
            float v0 = (pref[hi0] - pref[lo0]) * inv0;
            int lo1 = i - r1; if (lo1 < 0) lo1 = 0;
            int hi1 = i + r1 + 1; if (hi1 > n) hi1 = n;
            float v1 = (pref[hi1] - pref[lo1]) * inv1;
            out[i] = v0 * w0 + v1 * w1;
        }
    }
}

static void render_e2_fused_h_row(const intro_frame_job_t *j, int32_t sy) {
    const int32_t wy = sy - E2_WIN_Y0;
    if (wy < 0 || wy >= E2_WIN_H) return;
    float lr[E2_WIN_W], lg[E2_WIN_W], lb[E2_WIN_W];
    float tmp[E2_WIN_W];
    float *planes[3] = {
        j->e2_tmp + (size_t)wy * (size_t)E2_WIN_W,
        j->e2_tmp + (size_t)E2_BUF_PIXELS + (size_t)wy * (size_t)E2_WIN_W,
        j->e2_tmp + 2U * (size_t)E2_BUF_PIXELS + (size_t)wy * (size_t)E2_WIN_W,
    };

    /* Quick skip for rows completely outside scaled icon + wordmarks */
    int has_row = (j->has_icon && sy >= j->ic_y0 && sy <= j->ic_y1) ||
                  (j->glyph_count > 0U && sy >= j->wm_y0 && sy <= j->wm_y1);
    if (!has_row) {
        memset(planes[0], 0, (size_t)E2_WIN_W * sizeof(float));
        memset(planes[1], 0, (size_t)E2_WIN_W * sizeof(float));
        memset(planes[2], 0, (size_t)E2_WIN_W * sizeof(float));
        return;
    }

    shade_static_row_linear(j, sy, E2_WIN_X0, E2_WIN_X0 + E2_WIN_W - 1, lr, lg, lb);
    for (int i = 0; i < E2_WIN_W; ++i) {
        if (lr[i] > 0.0f) lr[i] = lut_lin_to_srgb(lr[i]);
        if (lg[i] > 0.0f) lg[i] = lut_lin_to_srgb(lg[i]);
        if (lb[i] > 0.0f) lb[i] = lut_lin_to_srgb(lb[i]);
    }
    float *srcs[3] = { lr, lg, lb };
    for (int c = 0; c < 3; ++c) {
        box_blur_1d_float(srcs[c], tmp, E2_WIN_W, j->e2_r0, j->e2_frac);
        box_blur_1d_float(tmp, srcs[c], E2_WIN_W, j->e2_r0, j->e2_frac);
        box_blur_1d_float(srcs[c], planes[c], E2_WIN_W, j->e2_r0, j->e2_frac);
    }
}

/* L1-resident single-channel 16-column vertical 3-pass O(1) prefix-sum box blur.
 * Uses per-worker heap scratch to stay safe even on compact embedded thread stacks. */
static void v_box_strip16(const float *in, float *out, float pref[E2_WIN_H + 1][16],
                          int h, int r0, float frac) {
    memset(pref[0], 0, 16U * sizeof(float));
    for (int y = 0; y < h; ++y) {
        const float *src = in + (size_t)y * 16U;
        const float *prev = pref[y];
        float *cur = pref[y + 1];
        for (int k = 0; k < 16; ++k) cur[k] = prev[k] + src[k];
    }
    const float inv0 = 1.0f / (float)(2 * r0 + 1);
    const int r1 = r0 + 1;
    const float inv1 = 1.0f / (float)(2 * r1 + 1);
    const float w0 = 1.0f - frac;
    const float w1 = frac;
    if (frac <= 0.001f) {
        for (int y = 0; y < h; ++y) {
            int lo = y - r0; if (lo < 0) lo = 0;
            int hi = y + r0 + 1; if (hi > h) hi = h;
            float *d = out + (size_t)y * 16U;
            const float *plo = pref[lo], *phi = pref[hi];
            for (int k = 0; k < 16; ++k) d[k] = (phi[k] - plo[k]) * inv0;
        }
    } else {
        for (int y = 0; y < h; ++y) {
            int lo0 = y - r0; if (lo0 < 0) lo0 = 0;
            int hi0 = y + r0 + 1; if (hi0 > h) hi0 = h;
            int lo1 = y - r1; if (lo1 < 0) lo1 = 0;
            int hi1 = y + r1 + 1; if (hi1 > h) hi1 = h;
            float *d = out + (size_t)y * 16U;
            const float *plo0 = pref[lo0], *phi0 = pref[hi0];
            const float *plo1 = pref[lo1], *phi1 = pref[hi1];
            for (int k = 0; k < 16; ++k) {
                d[k] = (phi0[k] - plo0[k]) * (inv0 * w0) + (phi1[k] - plo1[k]) * (inv1 * w1);
            }
        }
    }
}

static void render_e2_blur_v_strip(const intro_frame_job_t *j, e2_strip_scratch_t *ws,
                                   int32_t x_start, int32_t x_end) {
    const int32_t w_cols = x_end - x_start;
    const int32_t wy0 = j->e2_dirty_y0 - E2_WIN_Y0;
    const int32_t h_rows = j->e2_dirty_y1 - j->e2_dirty_y0 + 1;
    if (h_rows <= 0) return;
    float *s0 = ws->s0;
    float *s1 = ws->s1;
    int any_all = 0;

    for (int c = 0; c < 3; ++c) {
        const float *plane = j->e2_tmp + (size_t)c * (size_t)E2_BUF_PIXELS +
                             (size_t)wy0 * (size_t)E2_WIN_W + (size_t)x_start;
        int any = 0;
        for (int32_t y = 0; y < h_rows; ++y) {
            const float *src = plane + (size_t)y * (size_t)E2_WIN_W;
            float *dst = s0 + (size_t)y * 16U;
            for (int32_t k = 0; k < w_cols; ++k) {
                float v = src[k];
                dst[k] = v;
                if (v > 0.0f) any = 1;
            }
            for (int32_t k = w_cols; k < 16; ++k) dst[k] = 0.0f;
        }
        if (!any) {
            memset(ws->out_ch[c], 0, (size_t)h_rows * 16U * sizeof(float));
            continue;
        }
        any_all = 1;
        v_box_strip16(s0, s1, ws->pref, h_rows, j->e2_r0, j->e2_frac);
        v_box_strip16(s1, s0, ws->pref, h_rows, j->e2_r0, j->e2_frac);
        v_box_strip16(s0, ws->out_ch[c], ws->pref, h_rows, j->e2_r0, j->e2_frac);
    }

    if (!any_all) {
        for (int32_t sy = j->e2_dirty_y0; sy <= j->e2_dirty_y1; ++sy) {
            memset(j->dst_fb + (size_t)sy * INTRO_W + (size_t)(E2_WIN_X0 + x_start),
                   0, (size_t)w_cols * sizeof(uint32_t));
        }
        return;
    }

    const float op = j->e2_op;
    for (int32_t y = 0; y < h_rows; ++y) {
        const int32_t sy = j->e2_dirty_y0 + y;
        const size_t roff = (size_t)y * 16U;
        uint32_t *drow = j->dst_fb + (size_t)sy * INTRO_W + (size_t)(E2_WIN_X0 + x_start);
        const float fsy = (float)sy;
        for (int32_t k = 0; k < w_cols; ++k) {
            drow[k] = pack_srgb_dither(ws->out_ch[0][roff + k] * op,
                                       ws->out_ch[1][roff + k] * op,
                                       ws->out_ch[2][roff + k] * op,
                                       (float)(E2_WIN_X0 + x_start + k), fsy);
        }
    }
}

static void render_home_fade_row(const intro_frame_job_t *j, int32_t sy) {
    uint32_t *drow = j->dst_fb + (size_t)sy * INTRO_W;
    const uint32_t *srow = j->home_ref_fb + (size_t)sy * INTRO_W;
    const uint32_t a256 = j->a256;
    for (int32_t sx = 0; sx < INTRO_W; ++sx) {
        uint32_t hp = srow[sx];
        if ((hp & 0x00FFFFFFU) == 0U) {
            drow[sx] = 0U;
        } else {
            uint32_t r = (((hp >> 16) & 0xFFU) * a256) >> 8;
            uint32_t g = (((hp >> 8)  & 0xFFU) * a256) >> 8;
            uint32_t b = ((hp & 0xFFU) * a256) >> 8;
            drow[sx] = (r << 16) | (g << 8) | b;
        }
    }
}

static void execute_job_chunks(intro_frame_job_t *j, e2_strip_scratch_t *ws) {
    if (j->kind == JOB_E2_BLUR_V_OUT) {
        e2_strip_scratch_t *local_ws = ws;
        int owned = 0;
        if (!local_ws) {
            local_ws = (e2_strip_scratch_t *)malloc(sizeof(*local_ws));
            if (!local_ws) return;
            owned = 1;
        }
        /* 16-column blocks avoid cache-line false sharing across dst_fb rows */
        for (;;) {
            int32_t c_idx = __atomic_fetch_add(&j->next_col, 1, __ATOMIC_RELAXED);
            if (c_idx >= j->e2_col_chunks) break;
            int32_t x_start = c_idx * 16;
            int32_t x_end = x_start + 16;
            if (x_end > E2_WIN_W) x_end = E2_WIN_W;
            render_e2_blur_v_strip(j, local_ws, x_start, x_end);
        }
        if (owned) free(local_ws);
        return;
    }
    for (;;) {
        int32_t y_start = __atomic_fetch_add(&j->next_y, INTRO_ROW_CHUNK, __ATOMIC_RELAXED);
        if (y_start > j->work_y1) break;
        int32_t y_end = y_start + INTRO_ROW_CHUNK - 1;
        if (y_end > j->work_y1) y_end = j->work_y1;
        switch (j->kind) {
            case JOB_BLOOM_VEC:
                for (int32_t sy = y_start; sy <= y_end; ++sy) render_bloom_row(j, sy);
                break;
            case JOB_STATIC_SDF:
                for (int32_t sy = y_start; sy <= y_end; ++sy) render_static_row(j, sy);
                break;
            case JOB_E2_RENDER_BLUR_H:
                for (int32_t sy = y_start; sy <= y_end; ++sy) render_e2_fused_h_row(j, sy);
                break;
            case JOB_E2_BLUR_V_OUT:
                break;
            case JOB_PHASE2_FADE:
                for (int32_t sy = y_start; sy <= y_end; ++sy) render_home_fade_row(j, sy);
                break;
        }
    }
}

static void *intro_worker_main(void *arg) {
    intro_worker_arg_t *wa = (intro_worker_arg_t *)arg;
    rec_intro_pool_t *p = wa->pool;
    uint32_t wid = wa->worker_id;
    uint64_t seen_epoch = 0ULL;

    for (;;) {
        pthread_mutex_lock(&p->mu);
        while (!p->shutdown && p->epoch == seen_epoch) {
            pthread_cond_wait(&p->cv_start, &p->mu);
        }
        if (p->shutdown) {
            pthread_mutex_unlock(&p->mu);
            break;
        }
        seen_epoch = p->epoch;
        intro_frame_job_t *job = p->active_job;
        pthread_mutex_unlock(&p->mu);

        if (job) execute_job_chunks(job, &p->e2_strips[wid]);

        pthread_mutex_lock(&p->mu);
        if (p->pending > 0U) {
            p->pending--;
            if (p->pending == 0U) {
                pthread_cond_signal(&p->cv_done);
            }
        }
        pthread_mutex_unlock(&p->mu);
    }
    return NULL;
}

rec_intro_pool_t *rec_intro_pool_create(uint32_t max_threads) {
    (void)pthread_once(&s_init_once, init_intro_tables_once);
    long ncpu = sysconf(_SC_NPROCESSORS_ONLN);
    uint32_t target = (ncpu > 1L) ? (uint32_t)ncpu : 1U;
    if (max_threads > 0U && max_threads < target) target = max_threads;
    if (target > INTRO_MAX_THREADS) target = INTRO_MAX_THREADS;

    rec_intro_pool_t *p = (rec_intro_pool_t *)calloc(1U, sizeof(*p));
    if (!p) return NULL;
    p->scratch_job = (intro_frame_job_t *)calloc(1U, sizeof(*p->scratch_job));
    p->vec_scene = (paeonia_vec_scene_t *)calloc(1U, sizeof(*p->vec_scene));
    p->e2_tmp = (float *)calloc((size_t)E2_BUF_PIXELS * 3U, sizeof(float));
    p->e2_strips = (e2_strip_scratch_t *)calloc((size_t)target, sizeof(*p->e2_strips));
    if (!p->scratch_job || !p->vec_scene || !p->e2_tmp || !p->e2_strips) {
        free(p->scratch_job);
        free(p->vec_scene);
        free(p->e2_tmp);
        free(p->e2_strips);
        free(p);
        return NULL;
    }

    pthread_mutex_init(&p->mu, NULL);
    pthread_cond_init(&p->cv_start, NULL);
    pthread_cond_init(&p->cv_done, NULL);

    uint32_t want_workers = (target > 1U) ? (target - 1U) : 0U;
    for (uint32_t i = 0U; i < want_workers; ++i) {
        p->wargs[i].pool = p;
        p->wargs[i].worker_id = i + 1U; /* slot 0 reserved for caller thread */
        if (pthread_create(&p->threads[i], NULL, intro_worker_main, &p->wargs[i]) != 0) {
            break;
        }
        p->worker_count++;
    }
    return p;
}

void rec_intro_pool_destroy(rec_intro_pool_t *pool) {
    if (!pool) return;
    pthread_mutex_lock(&pool->mu);
    pool->shutdown = 1;
    pthread_cond_broadcast(&pool->cv_start);
    pthread_mutex_unlock(&pool->mu);

    for (uint32_t i = 0U; i < pool->worker_count; ++i) {
        (void)pthread_join(pool->threads[i], NULL);
    }
    pthread_cond_destroy(&pool->cv_done);
    pthread_cond_destroy(&pool->cv_start);
    pthread_mutex_destroy(&pool->mu);
    free(pool->scratch_job);
    free(pool->vec_scene);
    free(pool->e2_tmp);
    free(pool->e2_strips);
    free(pool);
}

static void dispatch_job(rec_intro_pool_t *pool, intro_frame_job_t *job) {
    if (job->work_y0 > job->work_y1) return;
    job->next_y = job->work_y0;

    if (!pool || pool->worker_count == 0U) {
        execute_job_chunks(job, pool ? &pool->e2_strips[0] : NULL);
        return;
    }

    pthread_mutex_lock(&pool->mu);
    pool->active_job = job;
    pool->pending = pool->worker_count;
    pool->epoch++;
    pthread_cond_broadcast(&pool->cv_start);
    pthread_mutex_unlock(&pool->mu);

    execute_job_chunks(job, &pool->e2_strips[0]);

    pthread_mutex_lock(&pool->mu);
    while (pool->pending > 0U) {
        pthread_cond_wait(&pool->cv_done, &pool->mu);
    }
    pool->active_job = NULL;
    pthread_mutex_unlock(&pool->mu);
}

static void prepare_static_icon(intro_frame_job_t *j, const slide_kin_t *sl, float m_scale) {
    j->has_icon = 0;
    if (!s_icon_ready) return;

    /* Forward: rig (rx, ry) -> design canvas -> master scale around (680,340) -> physical (+40,+1260) */
    float ang = sl->lean_deg * (float)M_PI / 180.0f;
    float cs = cosf(ang);
    float sn = sinf(ang);
    float fsx = sl->sc * sl->sx;
    float fsy = sl->sc * sl->sy;

    float a0 = cs * fsx;
    float b0 = -sn * fsy;
    float c0 = sn * fsx;
    float d0 = cs * fsy;
    float tx0 = sl->ix - a0 * PAEONIA_ICON_OX - b0 * PAEONIA_ICON_OY;
    float ty0 = sl->iy - c0 * PAEONIA_ICON_OX - d0 * PAEONIA_ICON_OY;

    /* Apply master E2 scale around design center (680, 340) then offset to 1440x3200 */
    float a = a0 * m_scale;
    float b = b0 * m_scale;
    float c = c0 * m_scale;
    float d = d0 * m_scale;
    float tx = (tx0 - PAEONIA_DESIGN_CX) * m_scale + PAEONIA_DESIGN_CX + PAEONIA_CANVAS_OX;
    float ty = (ty0 - PAEONIA_DESIGN_CY) * m_scale + PAEONIA_DESIGN_CY + PAEONIA_CANVAS_OY;

    float det = a * d - b * c;
    if (fabsf(det) < 1e-8f) return;
    float inv_det = 1.0f / det;

    /* Screen -> rig inverse */
    float ra = d * inv_det;
    float rb = -b * inv_det;
    float rc = -c * inv_det;
    float rd = a * inv_det;
    float rtx = -(ra * tx + rb * ty);
    float rty = -(rc * tx + rd * ty);

    /* Rig -> SDF texel center mapping: tex_x = (rx - X0) * (W / (X1 - X0)) - 0.5 */
    const float sx_tex = (float)PAEONIA_ICON_SDF_W / (PAEONIA_ICON_SDF_X1 - PAEONIA_ICON_SDF_X0);
    const float sy_tex = (float)PAEONIA_ICON_SDF_H / (PAEONIA_ICON_SDF_Y1 - PAEONIA_ICON_SDF_Y0);
    j->ic_ia = ra * sx_tex;
    j->ic_ib = rb * sx_tex;
    j->ic_itx = (rtx - PAEONIA_ICON_SDF_X0) * sx_tex - 0.5f;
    j->ic_ic = rc * sy_tex;
    j->ic_id = rd * sy_tex;
    j->ic_ity = (rty - PAEONIA_ICON_SDF_Y0) * sy_tex - 0.5f;
    j->ic_sd_to_px = sqrtf(fabsf(det));

    /* Project 4 corners of icon rig domain for tight screen bounding box */
    float corners[4][2] = {
        { PAEONIA_ICON_SDF_X0, PAEONIA_ICON_SDF_Y0 },
        { PAEONIA_ICON_SDF_X1, PAEONIA_ICON_SDF_Y0 },
        { PAEONIA_ICON_SDF_X1, PAEONIA_ICON_SDF_Y1 },
        { PAEONIA_ICON_SDF_X0, PAEONIA_ICON_SDF_Y1 },
    };
    float min_x = 1e9f, max_x = -1e9f, min_y = 1e9f, max_y = -1e9f;
    for (int i = 0; i < 4; ++i) {
        float px = a * corners[i][0] + b * corners[i][1] + tx;
        float py = c * corners[i][0] + d * corners[i][1] + ty;
        if (px < min_x) min_x = px;
        if (px > max_x) max_x = px;
        if (py < min_y) min_y = py;
        if (py > max_y) max_y = py;
    }
    int32_t ix0 = (int32_t)floorf(min_x);
    int32_t ix1 = (int32_t)ceilf(max_x);
    int32_t iy0 = (int32_t)floorf(min_y);
    int32_t iy1 = (int32_t)ceilf(max_y);
    if (ix0 < 0) ix0 = 0;
    if (iy0 < 0) iy0 = 0;
    if (ix1 >= INTRO_W) ix1 = INTRO_W - 1;
    if (iy1 >= INTRO_H) iy1 = INTRO_H - 1;
    if (ix0 <= ix1 && iy0 <= iy1) {
        j->ic_x0 = ix0;
        j->ic_x1 = ix1;
        j->ic_y0 = iy0;
        j->ic_y1 = iy1;
        j->has_icon = 1;
    }
}

static void prepare_wm_glyph(intro_frame_job_t *j,
                             const paeonia_wm_glyph_t *g,
                             float outer_s,
                             float outer_tx,
                             float outer_ty,
                             float dx_local,
                             float dy_local,
                             float sc_local,
                             float op,
                             float blur_sigma_px,
                             float m_scale,
                             const float col_lin[3]) {
    if (!s_wm_ready || op <= 0.001f || j->glyph_count >= INTRO_MAX_GLYPHS) return;
    const paeonia_sdf_cell_t *cell = &kPaeoniaWmCells[g->cell_idx];

    /* Local glyph transform matching check_studio.js:
     *   p_line = T(cx+dx, cy+dy) * S(sc) * T(-cx, -cy) * T(tx, ty) * S(g.scale, -g.scale) * p_upm
     *   p_des  = T(outer_tx, outer_ty) * S(outer_s) * p_line
     *   p_scr  = (p_des - (680, 340)) * m_scale + (680, 340) + (40, 1260) */
    const float sx_upm = outer_s * sc_local * g->scale * m_scale;
    const float sy_upm = -sx_upm; /* flip font Y-up to canvas Y-down */
    if (fabsf(sx_upm) < 1e-6f) return;

    float tx_line = (g->cx + dx_local) + (g->tx - g->cx) * sc_local;
    float ty_line = (g->cy + dy_local) + (g->ty - g->cy) * sc_local;
    float tx_des = outer_tx + outer_s * tx_line;
    float ty_des = outer_ty + outer_s * ty_line;
    float tx_scr = (tx_des - PAEONIA_DESIGN_CX) * m_scale + PAEONIA_DESIGN_CX + PAEONIA_CANVAS_OX;
    float ty_scr = (ty_des - PAEONIA_DESIGN_CY) * m_scale + PAEONIA_DESIGN_CY + PAEONIA_CANVAS_OY;

    /* Screen bbox covering SDF UPM bounds (includes blur padding) */
    float px0 = tx_scr + cell->ux0 * sx_upm;
    float px1 = tx_scr + cell->ux1 * sx_upm;
    float py0 = ty_scr + cell->uy1 * sy_upm; /* uy1 maps to top because sy_upm < 0 */
    float py1 = ty_scr + cell->uy0 * sy_upm;

    int32_t ix0 = (int32_t)floorf(px0);
    int32_t ix1 = (int32_t)ceilf(px1);
    int32_t iy0 = (int32_t)floorf(py0);
    int32_t iy1 = (int32_t)ceilf(py1);
    if (ix0 < 0) ix0 = 0;
    if (iy0 < 0) iy0 = 0;
    if (ix1 >= INTRO_W) ix1 = INTRO_W - 1;
    if (iy1 >= INTRO_H) iy1 = INTRO_H - 1;
    if (ix0 > ix1 || iy0 > iy1) return;

    /* Inverse mapping: screen -> UPM -> texel index [0..cw-1] */
    float du = cell->ux1 - cell->ux0;
    float dv = cell->uy1 - cell->uy0;
    float tex_per_upm_x = (float)cell->w / du;
    float tex_per_upm_y = (float)cell->h / dv;

    prepared_wm_glyph_t *pg = &j->glyphs[j->glyph_count++];
    pg->plane = s_wm_sdf + cell->offset;
    pg->cw = cell->w;
    pg->ch = cell->h;
    pg->ix0 = ix0;
    pg->ix1 = ix1;
    pg->iy0 = iy0;
    pg->iy1 = iy1;
    pg->ax = tex_per_upm_x / sx_upm;
    pg->bx = (-tx_scr / sx_upm - cell->ux0) * tex_per_upm_x - 0.5f;
    pg->ay = tex_per_upm_y / sy_upm;
    pg->by = (-ty_scr / sy_upm - cell->uy0) * tex_per_upm_y - 0.5f;
    pg->sd_to_px = fabsf(sx_upm);
    pg->alpha = op;
    if (blur_sigma_px > 0.06f) {
        float sig_eff = sqrtf(blur_sigma_px * blur_sigma_px + 0.35f * 0.35f);
        pg->has_blur = 1;
        pg->inv_sqrt2_sigma = 1.0f / (1.41421356f * sig_eff);
    } else {
        pg->has_blur = 0;
        pg->inv_sqrt2_sigma = 0.0f;
    }
    pg->col_lin[0] = col_lin[0];
    pg->col_lin[1] = col_lin[1];
    pg->col_lin[2] = col_lin[2];

    if (ix0 < j->wm_x0) j->wm_x0 = ix0;
    if (ix1 > j->wm_x1) j->wm_x1 = ix1;
    if (iy0 < j->wm_y0) j->wm_y0 = iy0;
    if (iy1 > j->wm_y1) j->wm_y1 = iy1;
}

static void prepare_wordmarks(intro_frame_job_t *j, float t_eff, float m_scale, int force_settled) {
    j->glyph_count = 0U;
    j->wm_x0 = INTRO_W;
    j->wm_x1 = -1;
    j->wm_y0 = INTRO_H;
    j->wm_y1 = -1;
    if (!s_wm_ready || (!force_settled && t_eff < 1.66f)) return;

    /* Line 1: "PaeoniaOS" (wght=500, #EEEEEE) */
    const float p_outer_ty = PAEONIA_TY_LOCK_BASE + PAEONIA_TEXT_DY;
    for (uint32_t k = 0U; k < PAEONIA_WM_P_LEN; ++k) {
        float t0 = 1.66f + (float)k * 0.044f;
        if (!force_settled && t_eff < t0) continue;
        float ug = force_settled ? 1.0f : clamp01_s((t_eff - t0) / 0.72f);
        float eg = (ug >= 1.0f) ? 1.0f : cubic_bezier_s(ug, 0.34f, 0.00f, 0.36f, 1.10f);
        float ec = (ug >= 1.0f) ? 1.0f : cubic_bezier_s(ug, 0.26f, 0.70f, 0.22f, 1.00f);
        float op = (ug >= 0.40f) ? 1.0f : powf(smootherstep_s(0.0f, 0.40f, ug), 0.85f);
        float dx = -(22.0f + (float)k * 5.2f) * (1.0f - eg);
        float dy = 14.0f * (1.0f - ec);
        float sc = 0.88f + 0.12f * ec;
        float bg = (ug < 0.94f) ? (4.0f * powf(1.0f - ec, 1.35f)) : 0.0f;
        prepare_wm_glyph(j, &kPaeoniaMainGlyphs[k],
                         PAEONIA_S_LOCK, PAEONIA_TX_LOCK, p_outer_ty,
                         dx, dy, sc, op, bg, m_scale, s_col_p_lin);
    }

    /* Line 2: "Recovery" (Title Case, wght=450, #B4BAC5) */
    if (!force_settled && t_eff < 1.94f) return;
    for (uint32_t k = 0U; k < PAEONIA_WM_R_LEN; ++k) {
        float t0 = 1.94f + (float)k * 0.030f;
        if (!force_settled && t_eff < t0) continue;
        float ug = force_settled ? 1.0f : clamp01_s((t_eff - t0) / 0.62f);
        float eg = (ug >= 1.0f) ? 1.0f : cubic_bezier_s(ug, 0.30f, 0.00f, 0.34f, 1.06f);
        float ec = (ug >= 1.0f) ? 1.0f : cubic_bezier_s(ug, 0.24f, 0.70f, 0.22f, 1.00f);
        float op = (ug >= 0.42f) ? 1.0f : powf(smootherstep_s(0.0f, 0.42f, ug), 0.88f);
        float dx = -(10.0f + (float)k * 2.2f) * (1.0f - eg);
        float dy = 12.0f * (1.0f - ec);
        float sc = 0.92f + 0.08f * ec;
        float brg = (ug < 0.94f) ? (3.2f * powf(1.0f - ec, 1.35f)) : 0.0f;
        prepare_wm_glyph(j, &kPaeoniaRecGlyphs[k],
                         1.0f, PAEONIA_REC_TX0, PAEONIA_REC_BASE_Y,
                         dx, dy, sc, op, brg, m_scale, s_col_r_lin);
    }
}

void rec_intro_render_frame_mt_us(rec_intro_pool_t *pool,
                                  uint32_t *dst_fb,
                                  const uint32_t *home_ref_fb,
                                  uint64_t elapsed_us,
                                  int32_t clear_y0,
                                  int32_t clear_y1,
                                  int32_t *out_dirty_y0,
                                  int32_t *out_dirty_y1) {
    if (out_dirty_y0) *out_dirty_y0 = 0;
    if (out_dirty_y1) *out_dirty_y1 = -1;
    if (!dst_fb) return;
    (void)pthread_once(&s_init_once, init_intro_tables_once);

    if (clear_y0 < 0) clear_y0 = 0;
    if (clear_y1 >= INTRO_H) clear_y1 = INTRO_H - 1;

    uint64_t clamped_us = elapsed_us > REC_INTRO_DURATION_US ? REC_INTRO_DURATION_US : elapsed_us;
    float t_sec = (float)((double)clamped_us * 1e-6);

    /* Phase 2: smooth ease-out-cubic fade into Recovery Home UI (3650..4000ms) */
    if (clamped_us > 3650000ULL && home_ref_fb) {
        float ui_alpha = ease_out_cubic_s(seg_s(t_sec, REC_UI_FADE_T0, REC_UI_FADE_T1));
        if (out_dirty_y0) *out_dirty_y0 = 0;
        if (out_dirty_y1) *out_dirty_y1 = INTRO_H - 1;
        if (ui_alpha >= 0.999f) {
            memcpy(dst_fb, home_ref_fb, (size_t)INTRO_W * (size_t)INTRO_H * sizeof(uint32_t));
            return;
        }
        uint32_t a256 = (uint32_t)(ui_alpha * 256.0f + 0.5f);
        if (a256 > 256U) a256 = 256U;
        intro_frame_job_t *job = pool ? pool->scratch_job : (intro_frame_job_t *)calloc(1U, sizeof(*job));
        if (!job) return;
        job->kind = JOB_PHASE2_FADE;
        job->dst_fb = dst_fb;
        job->home_ref_fb = home_ref_fb;
        job->a256 = a256;
        job->work_y0 = 0;
        job->work_y1 = INTRO_H - 1;
        dispatch_job(pool, job);
        if (!pool) free(job);
        return;
    }

    /* Exact pure-#000000 zero-ghosting boundary at t=3650ms (or beyond if home_ref_fb==NULL) */
    if (clamped_us >= 3650000ULL) {
        if (clear_y0 <= clear_y1) {
            memset(dst_fb + (size_t)clear_y0 * INTRO_W, 0,
                   (size_t)(clear_y1 - clear_y0 + 1) * INTRO_W * sizeof(uint32_t));
        }
        return;
    }

    int in_exit = (t_sec >= REC_EXIT_T0);
    float m_op = 1.0f;
    float m_blur = 0.0f;
    float m_scale = 1.0f;
    if (in_exit) {
        float eff = clamp01_s((t_sec - REC_EXIT_T0) / REC_EXIT_DUR);
        float e = cubic_bezier_s(eff, 0.30f, 0.0f, 0.25f, 1.0f);
        m_op = powf(1.0f - e, 1.15f);
        if (m_op < 0.0015f) {
            if (clear_y0 <= clear_y1) {
                memset(dst_fb + (size_t)clear_y0 * INTRO_W, 0,
                       (size_t)(clear_y1 - clear_y0 + 1) * INTRO_W * sizeof(uint32_t));
            }
            return;
        }
        m_blur = 6.0f * e;
        m_scale = 1.0f - 0.05f * e;
    }

    float t_eff = in_exit ? REC_EXIT_T0 : t_sec;
    intro_frame_job_t *j = pool ? pool->scratch_job : (intro_frame_job_t *)calloc(1U, sizeof(*j));
    if (!j) return;
    memset(j, 0, sizeof(*j));
    j->dst_fb = dst_fb;
    j->clear_y0 = clear_y0;
    j->clear_y1 = clear_y1;

    /* Stage A: Flow 1:1 pure vector bloom keyframes (t < 142/120s) */
    if (!in_exit && t_eff < FLOW_END_T && s_bloom_ready) {
        int32_t fi = (int32_t)lrintf(t_eff * (float)PAEONIA_BLOOM_FPS);
        if (fi < 0) fi = 0;
        if (fi >= (int32_t)PAEONIA_BLOOM_FRAMES) fi = (int32_t)PAEONIA_BLOOM_FRAMES - 1;
        const paeonia_bloom_frame_t *fm = &kPaeoniaBloomFrames[fi];
        paeonia_vec_scene_t *scene = pool ? pool->vec_scene : (paeonia_vec_scene_t *)calloc(1U, sizeof(*scene));
        if (!scene) {
            if (!pool) free(j);
            return;
        }

        slide_kin_t sl = eval_slide_kin(t_eff);
        float ang = sl.lean_deg * (float)M_PI / 180.0f;
        float cs = cosf(ang);
        float sn = sinf(ang);
        float fsx = sl.sc * sl.sx;
        float fsy = sl.sc * sl.sy;
        float a = cs * fsx;
        float b = -sn * fsy;
        float c = sn * fsx;
        float d = cs * fsy;
        float tx = sl.ix + PAEONIA_CANVAS_OX - a * PAEONIA_ICON_OX - b * PAEONIA_ICON_OY;
        float ty = sl.iy + PAEONIA_CANVAS_OY - c * PAEONIA_ICON_OX - d * PAEONIA_ICON_OY;

        paeonia_vec_build_frame(scene, INTRO_W, INTRO_H,
                                s_bloom_subs, s_bloom_xs_q4, s_bloom_ys_q4,
                                fm->sub_start, fm->pt_start,
                                fm->green_subs, fm->red_subs, fm->pink_subs,
                                a, b, tx, c, d, ty, 0.10f);

        int32_t bx0 = INTRO_W, bx1 = -1, by0 = INTRO_H, by1 = -1;
        for (uint32_t li = 0U; li < PAEONIA_VEC_LAYERS; ++li) {
            const paeonia_vec_layer_t *L = &scene->layers[li];
            if (L->edge_count == 0U) continue;
            if (L->min_x < bx0) bx0 = L->min_x;
            if (L->max_x > bx1) bx1 = L->max_x;
            if (L->min_y < by0) by0 = L->min_y;
            if (L->max_y > by1) by1 = L->max_y;
        }

        j->kind = JOB_BLOOM_VEC;
        j->vec_scene = scene;
        j->bloom_x0 = bx0;
        j->bloom_x1 = bx1;
        j->bloom_y0 = by0;
        j->bloom_y1 = by1;

        int32_t work_y0 = INTRO_H, work_y1 = -1;
        if (by0 <= by1) {
            work_y0 = by0;
            work_y1 = by1;
        }
        if (clear_y0 <= clear_y1) {
            if (clear_y0 < work_y0) work_y0 = clear_y0;
            if (clear_y1 > work_y1) work_y1 = clear_y1;
        }
        j->work_y0 = work_y0;
        j->work_y1 = work_y1;
        dispatch_job(pool, j);

        if (out_dirty_y0) *out_dirty_y0 = (by0 <= by1) ? by0 : 0;
        if (out_dirty_y1) *out_dirty_y1 = (by0 <= by1) ? by1 : -1;
        if (!pool) {
            free(scene);
            free(j);
        }
        return;
    }

    /* Stage B: Static 3-channel peony SDF + Noto Sans OFL 15-glyph SDF (zero L1 sheen!) */
    slide_kin_t sl = eval_slide_kin(t_eff);
    int force_settled = in_exit || (t_eff >= 2.770f);
    prepare_static_icon(j, &sl, m_scale);
    prepare_wordmarks(j, t_eff, m_scale, force_settled);

    /* Stage C: E2 separable linear-light Gaussian blur exit (3200..3650ms) */
    if (in_exit && m_blur > 0.06f) {
        float *e2_tmp = pool ? pool->e2_tmp : (float *)calloc((size_t)E2_BUF_PIXELS * 3U, sizeof(float));
        if (!e2_tmp) {
            if (!pool) free(j);
            return;
        }

        /* 3-pass box blur radius matching Gaussian sigma = m_blur (continuous via lerp) */
        float r_ideal = 0.5f * (sqrtf(4.0f * m_blur * m_blur + 1.0f) - 1.0f);
        if (r_ideal < 0.0f) r_ideal = 0.0f;
        int r0 = (int)floorf(r_ideal);
        float frac = r_ideal - (float)r0;
        if (r0 > 12) { r0 = 12; frac = 0.0f; }
        int pad = 3 * (r0 + (frac > 0.001f ? 1 : 0)) + 2;
        if (pad > 36) pad = 36;

        j->e2_tmp = e2_tmp;
        j->e2_op = m_op;
        j->e2_r0 = r0;
        j->e2_frac = frac;

        int32_t dy0 = (int32_t)floorf(1600.0f - 110.0f * m_scale - (float)pad);
        int32_t dy1 = (int32_t)ceilf(1600.0f + 110.0f * m_scale + (float)pad);
        if (dy0 < E2_WIN_Y0) dy0 = E2_WIN_Y0;
        if (dy1 >= E2_WIN_Y0 + E2_WIN_H) dy1 = E2_WIN_Y0 + E2_WIN_H - 1;
        j->e2_dirty_y0 = dy0;
        j->e2_dirty_y1 = dy1;

        /* Clear rows inside [clear_y0..clear_y1] that fall outside [dy0..dy1], plus left/right margins */
        if (clear_y0 <= clear_y1) {
            if (clear_y0 < dy0) {
                int32_t c_hi = (clear_y1 < dy0 - 1) ? clear_y1 : (dy0 - 1);
                memset(dst_fb + (size_t)clear_y0 * INTRO_W, 0,
                       (size_t)(c_hi - clear_y0 + 1) * INTRO_W * sizeof(uint32_t));
            }
            if (clear_y1 > dy1) {
                int32_t c_lo = (clear_y0 > dy1 + 1) ? clear_y0 : (dy1 + 1);
                memset(dst_fb + (size_t)c_lo * INTRO_W, 0,
                       (size_t)(clear_y1 - c_lo + 1) * INTRO_W * sizeof(uint32_t));
            }
            int32_t m_lo = clear_y0 > dy0 ? clear_y0 : dy0;
            int32_t m_hi = clear_y1 < dy1 ? clear_y1 : dy1;
            for (int32_t sy = m_lo; sy <= m_hi; ++sy) {
                uint32_t *drow = dst_fb + (size_t)sy * INTRO_W;
                memset(drow, 0, (size_t)E2_WIN_X0 * sizeof(uint32_t));
                memset(drow + (E2_WIN_X0 + E2_WIN_W), 0,
                       (size_t)(INTRO_W - (E2_WIN_X0 + E2_WIN_W)) * sizeof(uint32_t));
            }
        }

        /* Pass 1: Fused sRGB render + horizontal 3-pass O(1) prefix-sum box blur */
        j->kind = JOB_E2_RENDER_BLUR_H;
        j->work_y0 = dy0;
        j->work_y1 = dy1;
        dispatch_job(pool, j);

        /* Pass 2: L1-resident 16-col strip vertical 3-pass blur + opacity + IGN dither */
        j->kind = JOB_E2_BLUR_V_OUT;
        j->e2_col_chunks = (E2_WIN_W + 15) / 16;
        j->next_col = 0;
        j->work_y0 = 0;
        j->work_y1 = 0;
        dispatch_job(pool, j);

        if (out_dirty_y0) *out_dirty_y0 = dy0;
        if (out_dirty_y1) *out_dirty_y1 = dy1;
        if (!pool) {
            free(e2_tmp);
            free(j);
        }
        return;
    }

    int32_t dirty_y0 = INTRO_H, dirty_y1 = -1;
    if (j->has_icon) {
        dirty_y0 = j->ic_y0;
        dirty_y1 = j->ic_y1;
    }
    if (j->glyph_count > 0U && j->wm_y0 <= j->wm_y1) {
        if (j->wm_y0 < dirty_y0) dirty_y0 = j->wm_y0;
        if (j->wm_y1 > dirty_y1) dirty_y1 = j->wm_y1;
    }
    int32_t w0 = dirty_y0, w1 = dirty_y1;
    if (clear_y0 <= clear_y1) {
        if (clear_y0 < w0) w0 = clear_y0;
        if (clear_y1 > w1) w1 = clear_y1;
    }

    j->kind = JOB_STATIC_SDF;
    j->e2_op = in_exit ? m_op : 1.0f;
    j->work_y0 = w0;
    j->work_y1 = w1;
    dispatch_job(pool, j);

    if (out_dirty_y0) *out_dirty_y0 = (dirty_y0 <= dirty_y1) ? dirty_y0 : 0;
    if (out_dirty_y1) *out_dirty_y1 = (dirty_y0 <= dirty_y1) ? dirty_y1 : -1;
    if (!pool) free(j);
}

void rec_intro_render_frame_mt(rec_intro_pool_t *pool,
                               uint32_t *dst_fb,
                               const uint32_t *home_ref_fb,
                               uint32_t elapsed_ms,
                               int32_t clear_y0,
                               int32_t clear_y1,
                               int32_t *out_dirty_y0,
                               int32_t *out_dirty_y1) {
    rec_intro_render_frame_mt_us(pool, dst_fb, home_ref_fb,
                                 (uint64_t)elapsed_ms * 1000ULL,
                                 clear_y0, clear_y1, out_dirty_y0, out_dirty_y1);
}

void rec_intro_render_frame(uint32_t *dst_fb,
                            const uint32_t *home_ref_fb,
                            uint32_t elapsed_ms) {
    rec_intro_render_frame_mt(NULL, dst_fb, home_ref_fb, elapsed_ms,
                              0, INTRO_H - 1, NULL, NULL);
}

const uint8_t *rec_intro_get_icon_sdf_planes(int *out_w, int *out_h, float *out_spread,
                                               float *out_x0, float *out_y0,
                                               float *out_x1, float *out_y1) {
    (void)pthread_once(&s_init_once, init_intro_tables_once);
    if (!s_icon_ready) return NULL;
    if (out_w) *out_w = PAEONIA_ICON_SDF_W;
    if (out_h) *out_h = PAEONIA_ICON_SDF_H;
    if (out_spread) *out_spread = PAEONIA_ICON_SDF_SPREAD;
    if (out_x0) *out_x0 = PAEONIA_ICON_SDF_X0;
    if (out_y0) *out_y0 = PAEONIA_ICON_SDF_Y0;
    if (out_x1) *out_x1 = PAEONIA_ICON_SDF_X1;
    if (out_y1) *out_y1 = PAEONIA_ICON_SDF_Y1;
    return s_icon_sdf;
}

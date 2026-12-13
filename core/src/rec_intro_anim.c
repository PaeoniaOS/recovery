/* SPDX-License-Identifier: Apache-2.0
 * rec_intro_anim.c - High-Speed Multi-Threaded 1:1 Port of `uniohos_scene.c` +
 * `uniohos_shader.h` (`sminCubic` capillary bridge + `opticalFocusCoverage`
 * energy-conserving focus + dual-harmonic domain-warped fluid light field +
 * pure-white SDF wordmarks + two-phase zero-ghosting `#000000` dissolution).
 *
 * Performance Architecture (True 120fps on XRING O1 1440x3200):
 *   1. Exact horizontal mirror symmetry (`px == -px` around `scr_cx = 720.0`):
 *      evaluates all SDFs, coverage, annulus & fluid radial geometry ONCE per
 *      left/right pixel pair (`sx_r`, `1439 - sx_r`) with zero approximation;
 *   2. Deterministic optical LUTs (`srgb8_to_lin`, `lin_to_srgb[4097]`,
 *      `atmo_core[1025]`, `pow185[1025]`, `pow245[1025]`) + minimax trig/atan2;
 *   3. Frame-hoisted arc trig (`arc_precomp_t`), column-hoisted `rip`/`caustic`,
 *      and tight per-shape X/Y bounding culling;
 *   4. Reusable 10-core dynamic 8-row work-stealing pool with zero per-frame
 *      heap allocation, bit-identical between 1-thread and N-thread runs.
 */
#include "rec_intro_anim.h"
#include "rec_intro_wordmark_data.h"
#include "rec_lz4.h"

#include <math.h>
#include <pthread.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define INTRO_W           1440
#define INTRO_H           3200
#define INTRO_HALF_W      720
#define INTRO_MAX_THREADS 10U
#define INTRO_ROW_CHUNK   8
#define INTRO_MAX_GLYPHS  16U

#ifndef M_PI
#define M_PI 3.14159265358979323846
#endif

static inline float clampf_s(float v, float lo, float hi) {
    return v < lo ? lo : (v > hi ? hi : v);
}

static inline float clamp01_s(float v) {
    return v < 0.0f ? 0.0f : (v > 1.0f ? 1.0f : v);
}

static inline float lerpf_s(float a, float b, float t) {
    return a + (b - a) * t;
}

static inline float seg_s(float t, float t0, float t1) {
    return clamp01_s((t - t0) / (t1 - t0));
}

static inline float smoother_s(float v) {
    v = clamp01_s(v);
    return v * v * v * (v * (v * 6.0f - 15.0f) + 10.0f);
}

static inline float smoothstep_s(float e0, float e1, float x) {
    float t = clamp01_s((x - e0) / (e1 - e0));
    return t * t * (3.0f - 2.0f * t);
}

static inline float smooth_bell_s(float t, float t0, float t1) {
    float u = seg_s(t, t0, t1);
    if (u <= 0.0f || u >= 1.0f) return 0.0f;
    float s = sinf(u * (float)M_PI);
    return s * s;
}

static inline float ease_out_cubic_s(float v) {
    float inv = 1.0f - clamp01_s(v);
    return 1.0f - inv * inv * inv;
}

static inline float c2_harmony_lift_s(float v) {
    float s = smoother_s(v);
    return s > 0.0f ? powf(s, 0.72f) : 0.0f;
}

static inline float heptic_c3_s(float v) {
    v = clamp01_s(v);
    float v2 = v * v;
    return v2 * v2 * (35.0f + v * (-84.0f + v * (70.0f - 20.0f * v)));
}

/* Monotone bias warp keeping strict C3 (v=a=j=0) at v=0 and v=1 */
static inline float c3_silk_lift_s(float v, float k) {
    v = clamp01_s(v);
    float inv = 1.0f - v;
    return heptic_c3_s(v + k * v * inv * inv);
}

/* Strict C2 single-lobe bell (peak 1.0 at u=0.5, zero slope/accel at ends) */
static inline float bell_c2_s(float t, float t0, float t1) {
    float u = seg_s(t, t0, t1);
    float m = u * (1.0f - u);
    return 64.0f * m * m * m;
}

/* Damped spring-like lift (Plan C): C3 arrival by v=0.78 + C2 single crest */
static inline float c2_spring_lift_s(float v, float k, float overshoot) {
    v = clamp01_s(v);
    float base = c3_silk_lift_s(clamp01_s(v * (1.0f / 0.78f)), k);
    float b = clamp01_s((v - 0.54f) * (1.0f / 0.46f));
    float m = b * (1.0f - b);
    return base + 64.0f * m * m * m * overshoot;
}

static inline float srgb_to_lin1_exact(float c) {
    if (c <= 0.0f) return 0.0f;
    return (c <= 0.04045f) ? (c / 12.92f) : powf((c + 0.055f) / 1.055f, 2.4f);
}

static inline float lin_to_srgb1_exact(float c) {
    if (c <= 0.0f) return 0.0f;
    return (c <= 0.0031308f) ? (12.92f * c) : (1.055f * powf(c, 1.0f / 2.4f) - 0.055f);
}

static inline float fast_sinf(float x) {
    const float inv_2pi = 0.15915494309189534f;
    const float two_pi  = 6.28318530717958648f;
    const float pi      = 3.14159265358979324f;
    const float half_pi = 1.57079632679489662f;
    float k = floorf(x * inv_2pi + 0.5f);
    x -= k * two_pi;
    if (x > half_pi) x = pi - x;
    else if (x < -half_pi) x = -pi - x;
    float x2 = x * x;
    return x * (1.0f + x2 * (-0.166666567f + x2 * (0.008333025f - x2 * 0.000198074f)));
}

static inline float fast_cosf(float x) {
    return fast_sinf(x + 1.57079632679489662f);
}

static inline float fast_atan2_pos_y(float x, float y) {
    float ax = fabsf(x);
    float z = (ax <= y) ? (ax / y) : (y / ax);
    float z2 = z * z;
    float a = z * (0.9998660f + z2 * (-0.3302995f + z2 * (0.1801410f + z2 * (-0.0851330f + z2 * 0.0208351f))));
    if (ax > y) a = 1.57079632679489662f - a;
    return x < 0.0f ? -a : a;
}

static inline float ign_dither(float x, float y) {
    float d = x * 0.06711056f + y * 0.00583715f;
    float f1 = d - floorf(d);
    float m = 52.9829189f * f1;
    return (m - floorf(m)) - 0.5f;
}

static inline float c2_window_inv(float d, float inv_radius) {
    float r = clamp01_s(d * inv_radius);
    float w = 1.0f - r * r;
    return w * w * w;
}

/* Deterministic one-time tables (wordmark SDF atlas + optical LUTs) */
static uint8_t s_wm_cells[REC_WM_TOTAL_RAW_BYTES];
static int s_wm_ready = 0;
static float s_srgb8_to_lin[256];
static float s_lin_to_srgb[4097];
static float s_atmo_core[1025];
static float s_pow185[1025];
static float s_pow245[1025];
static pthread_once_t s_init_once = PTHREAD_ONCE_INIT;

static void init_intro_tables_once(void) {
    int dec = rec_lz4_decompress_block(kRecWmDeltaLz4, sizeof(kRecWmDeltaLz4),
                                       s_wm_cells, sizeof(s_wm_cells));
    if (dec == (int)REC_WM_TOTAL_RAW_BYTES) {
        uint8_t acc = 0U;
        for (size_t i = 0U; i < REC_WM_TOTAL_RAW_BYTES; ++i) {
            acc = (uint8_t)(acc + s_wm_cells[i]);
            s_wm_cells[i] = acc;
        }
        s_wm_ready = 1;
    }
    for (int i = 0; i < 256; ++i) {
        s_srgb8_to_lin[i] = srgb_to_lin1_exact((float)i * (1.0f / 255.0f));
    }
    for (int i = 0; i <= 4096; ++i) {
        s_lin_to_srgb[i] = lin_to_srgb1_exact((float)i * (1.0f / 4096.0f));
    }
    for (int i = 0; i <= 1024; ++i) {
        float u = (float)i * (4.0f / 1024.0f);
        s_atmo_core[i] = 1.0f / powf(1.0f + u * u, 1.45f);
        float x = (float)i * (1.0f / 1024.0f);
        s_pow185[i] = powf(x, 1.85f);
        s_pow245[i] = powf(x, 2.45f);
    }
}

static inline float lut_lin_to_srgb(float c) {
    if (c <= 0.0f) return 0.0f;
    if (c >= 1.0f) return 1.0f;
    float idx_f = c * 4096.0f;
    int idx = (int)idx_f;
    float f = idx_f - (float)idx;
    return s_lin_to_srgb[idx] + (s_lin_to_srgb[idx + 1] - s_lin_to_srgb[idx]) * f;
}

static inline float lut_pow185(float x) {
    float c = clamp01_s(x);
    return s_pow185[(int)(c * 1024.0f + 0.5f)];
}

static inline float lut_pow245(float x) {
    float c = clamp01_s(x);
    return s_pow245[(int)(c * 1024.0f + 0.5f)];
}

static inline float soft_atmosphere_fast(float sd, float inv_sigma, float max_r, float inv_max_r) {
    float d = sd > 0.0f ? sd : 0.0f;
    if (d >= max_r) return 0.0f;
    float u = d * inv_sigma;
    float core;
    if (u <= 4.0f) {
        core = s_atmo_core[(int)(u * 256.0f + 0.5f)];
    } else {
        float t = 1.0f + u * u;
        core = 1.0f / (t * sqrtf(t));
    }
    return core * c2_window_inv(d, inv_max_r);
}

static inline float optical_focus_fast(float sd, float half_span, float inv_half_span, float ec) {
    if (sd >= half_span) return 0.0f;
    float u = clamp01_s(0.5f - 0.5f * sd * inv_half_span);
    float erf_cov = u * u * u * (u * (u * 6.0f - 15.0f) + 10.0f);
    return erf_cov * ec;
}

typedef struct {
    int valid;
    float anchor_y;
    float k;
    float k2;
    float cos_a;
    float sin_a;
    float end_x;
    float end_y;
} arc_precomp_t;

static void arc_precomp_init(arc_precomp_t *ap, float anchor_y, float half_len, float alpha) {
    if (half_len <= 0.05f) {
        ap->valid = 0;
        ap->anchor_y = anchor_y;
        ap->k = ap->k2 = ap->cos_a = ap->sin_a = ap->end_x = ap->end_y = 0.0f;
        return;
    }
    ap->valid = 1;
    ap->anchor_y = anchor_y;
    float a = clampf_s(alpha, 0.0f, 2.5f);
    ap->k = a / half_len;
    ap->k2 = ap->k * ap->k;
    float sinc_a = (a < 1e-3f) ? (1.0f - a * a / 6.0f) : (sinf(a) / a);
    float ha = 0.5f * a;
    float sinc_ha = (ha < 1e-3f) ? (1.0f - ha * ha / 6.0f) : (sinf(ha) / ha);
    ap->end_x = half_len * sinc_a;
    ap->end_y = half_len * 0.5f * a * sinc_ha * sinc_ha;
    ap->cos_a = cosf(a);
    ap->sin_a = sinf(a);
}

static inline float sd_sym_arc_pos_x(const arc_precomp_t *ap, float dx, float dy) {
    if (dx * ap->cos_a + dy * ap->sin_a > ap->end_x) {
        float ex = dx - ap->end_x;
        float ey = dy - ap->end_y;
        return sqrtf(ex * ex + ey * ey);
    }
    float one_m_kdy = 1.0f - ap->k * dy;
    float u = sqrtf(ap->k2 * dx * dx + one_m_kdy * one_m_kdy);
    return fabsf(ap->k * (dx * dx + dy * dy) - 2.0f * dy) / (u + 1.0f);
}

static inline float sd_teardrop_fast(float qx, float qy2,
                                     float xmin, float xmax, float inv_span,
                                     float base_hw, float r_shrink_k) {
    float cx = clampf_s(qx, xmin, xmax);
    float t_in = clamp01_s((cx - xmin) * inv_span);
    float local_r = base_hw * (1.0f - r_shrink_k * t_in * t_in);
    float dx = qx - cx;
    return sqrtf(dx * dx + qy2) - local_r;
}

static inline void smin_cubic(float a, float b, float k, float inv_k,
                              float *out_d, float *out_side_w) {
    if (k <= 1e-4f) {
        if (a < b) { *out_d = a; *out_side_w = 0.0f; }
        else       { *out_d = b; *out_side_w = 1.0f; }
        return;
    }
    float h = clamp01_s(0.5f + 0.5f * (b - a) * inv_k);
    *out_d = lerpf_s(b, a, h) - k * h * (1.0f - h);
    *out_side_w = 1.0f - h;
}

static inline float sample_wm_cell_bilinear(const uint8_t *cell, float tx, float ty) {
    float sx = clampf_s(tx * (float)(REC_WM_CELL_W - 1), 0.0f, (float)(REC_WM_CELL_W - 1));
    float sy = clampf_s(ty * (float)(REC_WM_CELL_H - 1), 0.0f, (float)(REC_WM_CELL_H - 1));
    int x0 = (int)sx;
    int y0 = (int)sy;
    int x1 = (x0 + 1 < REC_WM_CELL_W) ? (x0 + 1) : x0;
    int y1 = (y0 + 1 < REC_WM_CELL_H) ? (y0 + 1) : y0;
    float fx = sx - (float)x0;
    float fy = sy - (float)y0;

    const uint8_t *r0 = cell + y0 * REC_WM_CELL_W;
    const uint8_t *r1 = cell + y1 * REC_WM_CELL_W;
    float v00 = (float)r0[x0];
    float v10 = (float)r0[x1];
    float v01 = (float)r1[x0];
    float v11 = (float)r1[x1];
    float top = v00 + (v10 - v00) * fx;
    float bot = v01 + (v11 - v01) * fx;
    return (top + (bot - top) * fy) * (1.0f / 255.0f);
}

typedef struct {
    const uint8_t *cell;
    int32_t ix0, ix1, iy0, iy1;
    float px_l, sy_t, inv_w, inv_h;
    float half_span, inv_denom, ec_alpha;
} prepared_glyph_t;

static void prepare_word_line(prepared_glyph_t *out_glyphs,
                              uint32_t *io_cnt,
                              const rec_wm_glyph_t *glyphs,
                              uint32_t glyph_count,
                              float font_logical_px,
                              float line_word_y,
                              float t_start,
                              float t_global_span,
                              float extra_spread_max,
                              float stagger_step,
                              float focus_dur,
                              float lift_dist_upm,
                              float alpha_gain,
                              float story_t,
                              float exit_alpha,
                              float exit_blur,
                              float exit_lift,
                              float u_scale,
                              int32_t *io_min_y,
                              int32_t *io_max_y) {
    if (!s_wm_ready || exit_alpha <= 0.001f || story_t < t_start) return;

    const float unit_px = (font_logical_px * u_scale) * 0.001f;
    const float px_upm  = 1.0f / (unit_px > 1e-4f ? unit_px : 1e-4f);
    const float cx_px   = 0.5f * (float)INTRO_W;
    const float cy_td   = 0.5f * (float)INTRO_H - (line_word_y + exit_lift) * u_scale;

    const float global_p = smoother_s(clamp01_s((story_t - t_start) / t_global_span));
    const float extra_spread = (1.0f - global_p) * extra_spread_max;
    const float exit_blur_upm = (exit_blur / font_logical_px) * 1000.0f;
    const float mid_idx = 0.5f * (float)(glyph_count - 1U);

    for (uint32_t i = 0U; i < glyph_count; ++i) {
        if (*io_cnt >= INTRO_MAX_GLYPHS) break;
        float u = clamp01_s((story_t - (t_start + (float)i * stagger_step)) / focus_dur);
        if (u <= 0.001f) continue;

        float g_alpha = smoother_s(clamp01_s(u * 1.32f)) * exit_alpha * alpha_gain;
        if (g_alpha <= 0.001f) continue;

        float focus_s = smoother_s(u);
        float blur_u  = powf(1.0f - focus_s, 2.2f) * 185.0f + exit_blur_upm;
        float dx_upm  = glyphs[i].base_x_upm + ((float)i - mid_idx) * extra_spread;
        float dy_upm  = (1.0f - focus_s) * lift_dist_upm;

        float gx = cx_px + dx_upm * unit_px;
        float gy = cy_td + dy_upm * unit_px;
        float px_l = gx + glyphs[i].x0_upm * unit_px;
        float px_r = gx + glyphs[i].x1_upm * unit_px;
        float sy_t = gy + glyphs[i].y0_upm * unit_px;
        float sy_b = gy + glyphs[i].y1_upm * unit_px;

        int32_t ix0 = (int32_t)floorf(px_l);
        int32_t ix1 = (int32_t)ceilf(px_r);
        int32_t iy0 = (int32_t)floorf(sy_t);
        int32_t iy1 = (int32_t)ceilf(sy_b);
        if (ix0 < 0) ix0 = 0;
        if (iy0 < 0) iy0 = 0;
        if (ix1 >= INTRO_W) ix1 = INTRO_W - 1;
        if (iy1 >= INTRO_H) iy1 = INTRO_H - 1;
        if (ix0 > ix1 || iy0 > iy1) continue;

        float b = blur_u > 0.0f ? blur_u : 0.0f;
        float half_span = 0.72f * px_upm + b * 1.45f;
        float denom = half_span > 1e-3f ? half_span : 1e-3f;
        const float hw = 56.0f;
        float ec = hw / sqrtf(hw * hw + b * b * 0.55f);

        prepared_glyph_t *pg = &out_glyphs[(*io_cnt)++];
        pg->cell = s_wm_cells + (size_t)glyphs[i].cell_idx * REC_WM_CELL_BYTES;
        pg->ix0 = ix0;
        pg->ix1 = ix1;
        pg->iy0 = iy0;
        pg->iy1 = iy1;
        pg->px_l = px_l;
        pg->sy_t = sy_t;
        pg->inv_w = 1.0f / ((px_r - px_l) > 1e-3f ? (px_r - px_l) : 1e-3f);
        pg->inv_h = 1.0f / ((sy_b - sy_t) > 1e-3f ? (sy_b - sy_t) : 1e-3f);
        pg->half_span = half_span;
        pg->inv_denom = 1.0f / denom;
        pg->ec_alpha = ec * g_alpha;

        if (iy0 < *io_min_y) *io_min_y = iy0;
        if (iy1 > *io_max_y) *io_max_y = iy1;
    }
}

typedef enum {
    JOB_PHASE1_EMBLEM_AND_WM = 0,
    JOB_PHASE2_HOME_FADE     = 1
} intro_job_kind_t;

typedef struct {
    intro_job_kind_t kind;
    uint32_t *dst_fb;
    const uint32_t *home_ref_fb;
    uint32_t a256;

    int32_t clear_y0, clear_y1;
    int32_t sx_r_end; /* Right-half inclusive end index in [720..1439] */
    int32_t y0, y1;
    int32_t work_y0, work_y1;
    int32_t next_y;

    float u_scale, inv_u_scale;
    float scr_cx, scr_cy;

    float r_ring, ring_center_y, ring_alpha, ring_span, ring_inv_span, ring_ec;
    float ring_rad_max, ring_outer_max2, ring_inner_min2;
    float y_bot, mid_alpha, mid_half_len, mid_hw, bend_alpha;
    float main_ymin, main_ymax, main_xmax;
    float side_alpha, side_dist, side_hw, side_pad, side_xmin, side_xmax;
    float td_xmin, td_xmax, td_inv_span, td_r_shrink;
    float smooth_k, inv_smooth_k, color_unify, blue_k_blend;
    float blue_span, blue_inv_span, blue_ec;
    float flash_amp, fluid_amp, breath;
    float ph1, ph2, r_arc, inv_bend_alpha, inv_mid_hw, fa;
    int has_ripple;
    int has_fluid_caustic;
    int has_fluid_arc;

    float left_lin[3], mid_lin[3];
    float deep_sap[3], final_lin[3], lake_silk[3], crys_wat[3], prism_ice[3], wat_pearl[3];
    float half_lake_crys[3];

    arc_precomp_t arc;
    float px_r_col[INTRO_HALF_W];     /* Positive logical X for sx_r = 720 + idx */
    float rip_r_col[INTRO_HALF_W];    /* Even in px */
    float caustic_col[INTRO_W];       /* Full column caustic (asymmetric in px) */

    prepared_glyph_t glyphs[INTRO_MAX_GLYPHS];
    uint32_t glyph_count;
    int32_t wm_y0, wm_y1;
} intro_frame_job_t;

struct rec_intro_pool {
    pthread_t threads[INTRO_MAX_THREADS];
    uint32_t worker_count;
    pthread_mutex_t mu;
    pthread_cond_t cv_start;
    pthread_cond_t cv_done;
    uint64_t epoch;
    uint32_t pending;
    int shutdown;
    intro_frame_job_t *active_job;
    intro_frame_job_t scratch_job; /* Zero per-frame malloc/free */
};

static inline void shade_emblem_side(const intro_frame_job_t *j,
                                     uint32_t *drow,
                                     int32_t sx,
                                     int32_t sy,
                                     float shared_caustic,
                                     int has_gap1, float gap_w1,
                                     int has_gap2, float gap_gc_base,
                                     float rcov, float rb0_base, float rb1_base, float rb2_base,
                                     float ring_kiss_base,
                                     float bcov, float bb0_base, float bb1_base, float bb2_base,
                                     int has_fluid_arc, float u_arc, float v_rad, float tip_calm) {
    float lin0 = 0.0f, lin1 = 0.0f, lin2 = 0.0f;

    if (has_gap1) {
        lin0 += j->lake_silk[0] * gap_w1;
        lin1 += j->lake_silk[1] * gap_w1;
        lin2 += j->lake_silk[2] * gap_w1;
    }
    if (has_gap2) {
        float w = gap_gc_base * (0.025f + 0.055f * shared_caustic);
        lin0 += j->half_lake_crys[0] * w;
        lin1 += j->half_lake_crys[1] * w;
        lin2 += j->half_lake_crys[2] * w;
    }

    if (rcov > 0.001f) {
        float rb0 = rb0_base, rb1 = rb1_base, rb2 = rb2_base;
        if (ring_kiss_base > 0.0f) {
            float kiss = clampf_s(ring_kiss_base * (0.28f + 0.62f * shared_caustic), 0.0f, 0.52f);
            rb0 = lerpf_s(rb0, j->wat_pearl[0], kiss);
            rb1 = lerpf_s(rb1, j->wat_pearl[1], kiss);
            rb2 = lerpf_s(rb2, j->wat_pearl[2], kiss);
        }
        lin0 = lerpf_s(lin0, rb0, rcov);
        lin1 = lerpf_s(lin1, rb1, rcov);
        lin2 = lerpf_s(lin2, rb2, rcov);
    }

    if (bcov > 0.001f) {
        float bb0 = bb0_base, bb1 = bb1_base, bb2 = bb2_base;
        if (has_fluid_arc) {
            float wrp = 0.38f * fast_sinf(u_arc * 2.4f - j->ph1) +
                        0.24f * fast_cosf(u_arc * 3.8f + v_rad * 1.2f + j->ph2);
            float ca = 0.5f + 0.5f * fast_sinf(u_arc * 2.25f + v_rad * 0.78f + wrp - j->ph1 * 1.15f);
            float cb = 0.5f + 0.5f * fast_cosf(u_arc * 3.40f - v_rad * 0.88f - wrp * 0.90f - j->ph2 * 1.28f);
            float silk_flow = lut_pow185(ca * 0.60f + cb * 0.40f) * tip_calm * 0.84f;
            float caus_shim = lut_pow245(ca * cb) * tip_calm * 0.68f;
            float b_cb = 0.38f + 0.62f * cb;
            float fc0 = lerpf_s(lerpf_s(lerpf_s(j->deep_sap[0], j->final_lin[0], b_cb), j->lake_silk[0], silk_flow), j->crys_wat[0], caus_shim);
            float fc1 = lerpf_s(lerpf_s(lerpf_s(j->deep_sap[1], j->final_lin[1], b_cb), j->lake_silk[1], silk_flow), j->crys_wat[1], caus_shim);
            float fc2 = lerpf_s(lerpf_s(lerpf_s(j->deep_sap[2], j->final_lin[2], b_cb), j->lake_silk[2], silk_flow), j->crys_wat[2], caus_shim);
            bb0 = lerpf_s(bb0, fc0, j->fa);
            bb1 = lerpf_s(bb1, fc1, j->fa);
            bb2 = lerpf_s(bb2, fc2, j->fa);
        }
        lin0 = lerpf_s(lin0, bb0, bcov);
        lin1 = lerpf_s(lin1, bb1, bcov);
        lin2 = lerpf_s(lin2, bb2, bcov);
    }

    float sr = lut_lin_to_srgb(lin0);
    float sg = lut_lin_to_srgb(lin1);
    float sb = lut_lin_to_srgb(lin2);
    float lum = sr > sg ? (sr > sb ? sr : sb) : (sg > sb ? sg : sb);
    if (lum > 0.0005f) {
        float dit = ign_dither((float)sx, (float)sy) * (1.0f / 255.0f);
        sr += dit; sg += dit; sb += dit;
    }
    uint32_t ur = (uint32_t)(clamp01_s(sr) * 255.0f + 0.5f);
    uint32_t ug = (uint32_t)(clamp01_s(sg) * 255.0f + 0.5f);
    uint32_t ub = (uint32_t)(clamp01_s(sb) * 255.0f + 0.5f);
    drow[sx] = (ur << 16) | (ug << 8) | ub;
}

static void render_emblem_row(const intro_frame_job_t *j, int32_t sy) {
    uint32_t *drow = j->dst_fb + (size_t)sy * INTRO_W;
    if (sy >= j->clear_y0 && sy <= j->clear_y1) {
        memset(drow, 0, (size_t)INTRO_W * sizeof(uint32_t));
    }

    if (sy >= j->y0 && sy <= j->y1) {
        const float py = (j->scr_cy - ((float)sy + 0.5f)) * j->inv_u_scale;
        const float ring_dy = py - j->ring_center_y;
        const float ring_dy2 = ring_dy * ring_dy;
        const int row_has_ring = (j->ring_alpha > 0.001f && fabsf(ring_dy) <= j->ring_rad_max);
        const float arc_dy = py - j->y_bot;
        const int row_has_main = (j->arc.valid && j->mid_alpha > 0.001f &&
                                  py >= j->main_ymin && py <= j->main_ymax);
        const int row_has_side = (j->side_alpha > 0.001f && fabsf(arc_dy) <= j->side_pad);
        const float arc_dy2 = arc_dy * arc_dy;

        if (row_has_ring || row_has_main || row_has_side) {
            const float ring_prism = j->flash_amp;
            const float ring_ice = (j->flash_amp > 0.001f)
                ? (j->flash_amp * smoothstep_s(80.0f, -140.0f, ring_dy))
                : 0.0f;
            const float blue_prism = j->flash_amp * 0.92f;
            const float gap_whisp = j->flash_amp * 0.85f;
            const float down_face = (j->fluid_amp > 0.01f && py < j->ring_center_y)
                ? clamp01_s(-ring_dy / (j->r_ring > 1.0f ? j->r_ring : 1.0f))
                : 0.0f;

            /* Precompute row-constant ring base color (including flash prism/ice) */
            float rb0_row = 0.942f + 0.015f * j->breath;
            float rb1_row = rb0_row;
            float rb2_row = rb0_row;
            if (ring_ice > 0.002f || ring_prism > 0.002f) {
                float ki = clampf_s(ring_ice * 0.42f, 0.0f, 0.36f);
                float kp = clamp01_s(ring_prism * 0.98f);
                rb0_row = lerpf_s(lerpf_s(rb0_row, j->prism_ice[0], ki), 1.0f, kp);
                rb1_row = lerpf_s(lerpf_s(rb1_row, j->prism_ice[1], ki), 1.0f, kp);
                rb2_row = lerpf_s(lerpf_s(rb2_row, j->prism_ice[2], ki), 1.0f, kp);
            }

            const int has_blue_prism = (blue_prism > 0.002f);
            float bp_slk0 = 0.0f, bp_slk1 = 0.0f, bp_slk2 = 0.0f, bp_kb = 0.0f;
            if (has_blue_prism) {
                float ks = clampf_s(blue_prism * 0.72f, 0.0f, 0.82f);
                bp_kb = clampf_s(blue_prism * 0.80f, 0.0f, 0.82f);
                bp_slk0 = lerpf_s(j->lake_silk[0], j->crys_wat[0], ks);
                bp_slk1 = lerpf_s(j->lake_silk[1], j->crys_wat[1], ks);
                bp_slk2 = lerpf_s(j->lake_silk[2], j->crys_wat[2], ks);
            }

            const float rcy_fluid = arc_dy - j->r_arc;
            const float denom_y_fluid = (-rcy_fluid) > 20.0f ? (-rcy_fluid) : 20.0f;
            const float rcy_fluid2 = rcy_fluid * rcy_fluid;
            const float m_max_alpha = j->mid_alpha > j->side_alpha ? j->mid_alpha : j->side_alpha;
            const float one_m_unify = 1.0f - j->color_unify;
            const float gap_rm_alpha = j->ring_alpha * j->mid_alpha;

            /* Exact horizontal mirror loop: process `(sx_l, sx_r)` pairs simultaneously */
            for (int32_t sx_r = INTRO_HALF_W; sx_r <= j->sx_r_end; ++sx_r) {
                const int32_t h_idx = sx_r - INTRO_HALF_W;
                const float px = j->px_r_col[h_idx]; /* strictly > 0 */
                const float px2 = px * px;

                float r_dist = 0.0f;
                float sd_ring = 1e5f;
                if (row_has_ring) {
                    float d2 = px2 + ring_dy2;
                    if (d2 >= j->ring_inner_min2 && d2 <= j->ring_outer_max2) {
                        r_dist = sqrtf(d2);
                        sd_ring = fabsf(r_dist - j->r_ring) - 30.0f;
                    }
                }

                float sd_main = 1e5f;
                if (row_has_main && px <= j->main_xmax) {
                    float rip = j->has_ripple ? j->rip_r_col[h_idx] : 0.0f;
                    sd_main = sd_sym_arc_pos_x(&j->arc, px, arc_dy) - (j->mid_hw + rip);
                }

                float sd_side = 1e5f;
                if (row_has_side && px >= j->side_xmin && px <= j->side_xmax) {
                    float qx_near = j->side_dist - px;
                    sd_side = sd_teardrop_fast(qx_near, arc_dy2,
                                               j->td_xmin, j->td_xmax, j->td_inv_span,
                                               j->side_hw, j->td_r_shrink);
                }

                float sd_blue = sd_main;
                float side_w = 0.0f;
                if (j->mid_alpha <= 0.001f && j->side_alpha <= 0.001f) {
                    sd_blue = 1e5f;
                } else if (j->side_alpha <= 0.001f) {
                    sd_blue = sd_main;
                } else if (j->mid_alpha <= 0.001f) {
                    sd_blue = sd_side;
                    side_w = 1.0f;
                } else {
                    smin_cubic(sd_main, sd_side, j->smooth_k, j->inv_smooth_k, &sd_blue, &side_w);
                }

                int in_gap_caustic = (sd_ring > 0.0f && sd_ring < 54.0f &&
                                      sd_main > 0.0f && sd_main < 54.0f);
                if (sd_ring >= j->ring_span && sd_blue >= j->blue_span && !in_gap_caustic) {
                    continue;
                }

                int has_gap1 = 0, has_gap2 = 0;
                float gap_w1 = 0.0f, gap_gc_base = 0.0f;
                if (in_gap_caustic) {
                    if (gap_whisp > 0.002f) {
                        float gb = soft_atmosphere_fast(sd_ring, 1.0f / 18.0f, 54.0f, 1.0f / 54.0f) *
                                   soft_atmosphere_fast(sd_main, 1.0f / 18.0f, 54.0f, 1.0f / 54.0f);
                        gap_w1 = gb * gap_whisp * 0.075f * gap_rm_alpha;
                        has_gap1 = 1;
                    }
                    if (j->fluid_amp > 0.01f && sd_ring < 48.0f && sd_main < 48.0f) {
                        float gc = soft_atmosphere_fast(sd_ring, 1.0f / 15.0f, 48.0f, 1.0f / 48.0f) *
                                   soft_atmosphere_fast(sd_main, 1.0f / 15.0f, 48.0f, 1.0f / 48.0f);
                        gap_gc_base = gc * gap_rm_alpha;
                        has_gap2 = 1;
                    }
                }

                float rcov = 0.0f, ring_kiss_base = 0.0f;
                if (sd_ring < j->ring_span) {
                    rcov = optical_focus_fast(sd_ring, j->ring_span, j->ring_inv_span, j->ring_ec) * j->ring_alpha;
                    if (rcov > 0.001f && down_face > 0.0f && sd_main < 95.0f) {
                        float outer_b = smoothstep_s(j->r_ring - 6.0f, j->r_ring + 30.0f, r_dist);
                        float prox = c2_window_inv(sd_main > 0.0f ? sd_main : 0.0f, 1.0f / 95.0f);
                        ring_kiss_base = down_face * outer_b * prox;
                    }
                }

                float bcov = 0.0f, bb0_base = 0.0f, bb1_base = 0.0f, bb2_base = 0.0f;
                float u_arc_pos = 0.0f, v_rad = 0.0f, tip_calm = 0.0f;
                int run_fluid_arc = 0;
                if (sd_blue < j->blue_span) {
                    float blue_vis = lerpf_s(lerpf_s(j->mid_alpha, j->side_alpha, side_w), m_max_alpha, j->blue_k_blend);
                    bcov = optical_focus_fast(sd_blue, j->blue_span, j->blue_inv_span, j->blue_ec) * blue_vis;
                    if (bcov > 0.001f) {
                        float sw_u = side_w * one_m_unify;
                        bb0_base = lerpf_s(j->mid_lin[0], j->left_lin[0], sw_u);
                        bb1_base = lerpf_s(j->mid_lin[1], j->left_lin[1], sw_u);
                        bb2_base = lerpf_s(j->mid_lin[2], j->left_lin[2], sw_u);
                        if (has_blue_prism) {
                            bb0_base = lerpf_s(bb0_base, bp_slk0, bp_kb);
                            bb1_base = lerpf_s(bb1_base, bp_slk1, bp_kb);
                            bb2_base = lerpf_s(bb2_base, bp_slk2, bp_kb);
                        }
                        if (j->has_fluid_arc) {
                            run_fluid_arc = 1;
                            u_arc_pos = fast_atan2_pos_y(px, denom_y_fluid) * j->inv_bend_alpha;
                            v_rad = clampf_s((sqrtf(px2 + rcy_fluid2) - j->r_arc) * j->inv_mid_hw, -1.0f, 1.0f);
                            tip_calm = smoothstep_s(1.16f, 0.18f, u_arc_pos);
                        }
                    }
                }

                const int32_t sx_l = (INTRO_W - 1) - sx_r;
                const float sc_r = j->has_fluid_caustic ? j->caustic_col[sx_r] : 0.0f;
                const float sc_l = j->has_fluid_caustic ? j->caustic_col[sx_l] : 0.0f;

                shade_emblem_side(j, drow, sx_r, sy, sc_r,
                                  has_gap1, gap_w1, has_gap2, gap_gc_base,
                                  rcov, rb0_row, rb1_row, rb2_row, ring_kiss_base,
                                  bcov, bb0_base, bb1_base, bb2_base,
                                  run_fluid_arc, u_arc_pos, v_rad, tip_calm);
                shade_emblem_side(j, drow, sx_l, sy, sc_l,
                                  has_gap1, gap_w1, has_gap2, gap_gc_base,
                                  rcov, rb0_row, rb1_row, rb2_row, ring_kiss_base,
                                  bcov, bb0_base, bb1_base, bb2_base,
                                  run_fluid_arc, -u_arc_pos, v_rad, tip_calm);
            }
        }
    }

    /* Pass 2: Pure-White SDF Wordmarks on this row (disjoint per-row writes) */
    if (j->glyph_count > 0U && sy >= j->wm_y0 && sy <= j->wm_y1) {
        const float fy = (float)sy + 0.5f;
        for (uint32_t g = 0U; g < j->glyph_count; ++g) {
            const prepared_glyph_t *pg = &j->glyphs[g];
            if (sy < pg->iy0 || sy > pg->iy1) continue;
            float ty = (fy - pg->sy_t) * pg->inv_h;
            if (ty < 0.0f || ty > 1.0f) continue;

            for (int32_t sx = pg->ix0; sx <= pg->ix1; ++sx) {
                float tx = ((float)sx + 0.5f - pg->px_l) * pg->inv_w;
                if (tx < 0.0f || tx > 1.0f) continue;

                float enc = sample_wm_cell_bilinear(pg->cell, tx, ty);
                float sd = (0.5f - enc) * (2.0f * REC_WM_SPREAD_UPM);
                if (sd >= pg->half_span) continue;

                float cov_u = clamp01_s(0.5f - 0.5f * sd * pg->inv_denom);
                float cov = cov_u * cov_u * cov_u * (cov_u * (cov_u * 6.0f - 15.0f) + 10.0f);
                float a = clamp01_s(cov * pg->ec_alpha);
                if (a <= 0.001f) continue;

                uint32_t bg = drow[sx];
                if (bg == 0U) {
                    uint32_t u = (uint32_t)(a * 255.0f + 0.5f);
                    drow[sx] = (u << 16) | (u << 8) | u;
                } else {
                    float br = (float)((bg >> 16) & 0xFFU) * (1.0f / 255.0f);
                    float bg_c = (float)((bg >> 8) & 0xFFU) * (1.0f / 255.0f);
                    float bb = (float)(bg & 0xFFU) * (1.0f / 255.0f);
                    uint32_t ur = (uint32_t)(clamp01_s(br + (1.0f - br) * a) * 255.0f + 0.5f);
                    uint32_t ug = (uint32_t)(clamp01_s(bg_c + (1.0f - bg_c) * a) * 255.0f + 0.5f);
                    uint32_t ub = (uint32_t)(clamp01_s(bb + (1.0f - bb) * a) * 255.0f + 0.5f);
                    drow[sx] = (ur << 16) | (ug << 8) | ub;
                }
            }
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

static void execute_job_chunks(intro_frame_job_t *j) {
    for (;;) {
        int32_t y_start = __atomic_fetch_add(&j->next_y, INTRO_ROW_CHUNK, __ATOMIC_RELAXED);
        if (y_start > j->work_y1) break;
        int32_t y_end = y_start + INTRO_ROW_CHUNK - 1;
        if (y_end > j->work_y1) y_end = j->work_y1;
        if (j->kind == JOB_PHASE1_EMBLEM_AND_WM) {
            for (int32_t sy = y_start; sy <= y_end; ++sy) {
                render_emblem_row(j, sy);
            }
        } else {
            for (int32_t sy = y_start; sy <= y_end; ++sy) {
                render_home_fade_row(j, sy);
            }
        }
    }
}

static void *intro_worker_main(void *arg) {
    rec_intro_pool_t *p = (rec_intro_pool_t *)arg;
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

        if (job) {
            execute_job_chunks(job);
        }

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
    pthread_mutex_init(&p->mu, NULL);
    pthread_cond_init(&p->cv_start, NULL);
    pthread_cond_init(&p->cv_done, NULL);

    uint32_t want_workers = (target > 1U) ? (target - 1U) : 0U;
    for (uint32_t i = 0U; i < want_workers; ++i) {
        if (pthread_create(&p->threads[i], NULL, intro_worker_main, p) != 0) {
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
    free(pool);
}

static void dispatch_job(rec_intro_pool_t *pool, intro_frame_job_t *job) {
    if (job->work_y0 > job->work_y1) return;
    job->next_y = job->work_y0;

    if (!pool || pool->worker_count == 0U) {
        execute_job_chunks(job);
        return;
    }

    pthread_mutex_lock(&pool->mu);
    pool->active_job = job;
    pool->pending = pool->worker_count;
    pool->epoch++;
    pthread_cond_broadcast(&pool->cv_start);
    pthread_mutex_unlock(&pool->mu);

    execute_job_chunks(job);

    pthread_mutex_lock(&pool->mu);
    while (pool->pending > 0U) {
        pthread_cond_wait(&pool->cv_done, &pool->mu);
    }
    pool->active_job = NULL;
    pthread_mutex_unlock(&pool->mu);
}

void rec_intro_render_frame_mt(rec_intro_pool_t *pool,
                               uint32_t *dst_fb,
                               const uint32_t *home_ref_fb,
                               uint32_t elapsed_ms,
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

    uint32_t clamped_ms = elapsed_ms > REC_INTRO_DURATION_MS ? REC_INTRO_DURATION_MS : elapsed_ms;
    float t_sec = (float)clamped_ms * 0.001f;

    /* Exact 1:1 story_t speed (0.65x) & 0.45s optical defocus exit parity with uniohos-bootanim */
    float story_t = t_sec * 0.65f;
    float exit_progress = (clamped_ms >= 3650U) ? 1.0f : seg_s(t_sec, 3.20f, 3.65f);
    float ui_alpha = (clamped_ms > 3650U) ? ease_out_cubic_s(seg_s(t_sec, 3.65f, 4.00f)) : 0.0f;

    if (ui_alpha > 0.001f && home_ref_fb) {
        if (out_dirty_y0) *out_dirty_y0 = 0;
        if (out_dirty_y1) *out_dirty_y1 = INTRO_H - 1;
        if (exit_progress >= 0.999f && ui_alpha >= 0.999f) {
            memcpy(dst_fb, home_ref_fb, (size_t)INTRO_W * (size_t)INTRO_H * sizeof(uint32_t));
            return;
        }
        uint32_t a256 = (uint32_t)(ui_alpha * 256.0f + 0.5f);
        if (a256 > 256U) a256 = 256U;
        intro_frame_job_t *job = pool ? &pool->scratch_job : (intro_frame_job_t *)malloc(sizeof(*job));
        if (!job) return;
        job->kind = JOB_PHASE2_HOME_FADE;
        job->dst_fb = dst_fb;
        job->home_ref_fb = home_ref_fb;
        job->a256 = a256;
        job->work_y0 = 0;
        job->work_y1 = INTRO_H - 1;
        dispatch_job(pool, job);
        if (!pool) free(job);
        return;
    }

    float exit_alpha  = 1.0f;
    float exit_blur   = 0.0f;
    float exit_lift   = 0.0f;
    float exit_expand = 0.0f;
    if (exit_progress > 0.0f) {
        float p_out_alpha = smoothstep_s(0.0f, 1.0f, exit_progress);
        float p_out_move  = smoother_s(clamp01_s(exit_progress));
        exit_alpha  = 1.0f - p_out_alpha;
        exit_blur   = p_out_alpha * 30.0f;
        exit_lift   = p_out_move * 20.0f;
        exit_expand = p_out_move;
    }

    if (exit_alpha <= 0.001f) {
        if (clear_y0 <= clear_y1) {
            memset(dst_fb + (size_t)clear_y0 * INTRO_W, 0,
                   (size_t)(clear_y1 - clear_y0 + 1) * INTRO_W * sizeof(uint32_t));
        }
        return;
    }

    intro_frame_job_t *j = pool ? &pool->scratch_job : (intro_frame_job_t *)malloc(sizeof(*j));
    if (!j) return;
    j->kind = JOB_PHASE1_EMBLEM_AND_WM;
    j->dst_fb = dst_fb;
    j->home_ref_fb = NULL;
    j->clear_y0 = clear_y0;
    j->clear_y1 = clear_y1;

    const float max_half_angle = 54.0f * (float)M_PI / 180.0f;
    const float cy_start = 61.6f;
    const float cy_final = 133.6f;

    float r_ring   = 166.0f * (1.0f + 0.048f * exit_expand);
    float r_cradle = 274.0f * (1.0f + 0.048f * exit_expand);
    float target_arc_half_len = r_cradle * max_half_angle;

    float p_ring_focus = c2_harmony_lift_s(seg_s(story_t, 0.04f, 0.56f));
    float ring_alpha   = smoother_s(seg_s(story_t, 0.04f, 0.38f)) * exit_alpha;
    float ring_blur    = (1.0f - p_ring_focus) * 34.0f + exit_blur;
    float ring_float   = (1.0f - p_ring_focus) * (-12.0f);

    float p_blue_focus = c2_harmony_lift_s(seg_s(story_t, 0.00f, 0.46f));
    float blue_blur    = (1.0f - p_blue_focus) * 26.0f + exit_blur;
    float blue_float   = (1.0f - p_blue_focus) * (-10.0f);

    float p_mid_in     = c2_harmony_lift_s(seg_s(story_t, 0.00f, 0.34f));
    float p_approach   = c2_harmony_lift_s(seg_s(story_t, 0.02f, 0.30f));
    float p_snap_fuse  = smoother_s(powf(seg_s(story_t, 0.22f, 0.56f), 1.28f));
    /* Staggered damped-spring upward bend & constant-1:1 lift (Plan C, 1:1 with uniohos_scene.c) */
    float p_bend       = c2_spring_lift_s(seg_s(story_t, 0.36f, 1.36f), 0.32f, 0.032f);
    float p_lift       = c2_spring_lift_s(seg_s(story_t, 0.40f, 1.42f), 0.32f, 0.028f);
    float p_ring_lift  = c2_spring_lift_s(seg_s(story_t, 0.43f, 1.48f), 0.28f, 0.042f);

    float loop_fade    = smoother_s(seg_s(story_t, 1.72f, 2.75f));
    float breath_t     = story_t > 1.72f ? (story_t - 1.72f) : 0.0f;
    float breath       = (0.5f - 0.5f * cosf(breath_t * 1.55f)) * loop_fade;

    float cy_arc        = lerpf_s(cy_start, cy_final, p_lift) + exit_lift;
    float cy_ring       = lerpf_s(cy_start, cy_final, p_ring_lift) + exit_lift;
    float y_bot         = cy_arc - r_cradle + blue_float;
    float cradle_dip    = bell_c2_s(story_t, 0.38f, 0.86f) * (-3.0f);
    float ring_center_y = cy_ring + ring_float + cradle_dip + breath * 1.4f;

    float mid_alpha    = smoother_s(seg_s(story_t, 0.00f, 0.26f)) * exit_alpha;
    float mid_half_len = lerpf_s(102.0f * p_mid_in, target_arc_half_len, p_snap_fuse);

    float ripple_amp = 0.0f;
    {
        float r_tau = seg_s(story_t, 0.32f, 0.64f);
        if (r_tau > 0.0f && r_tau < 1.0f) {
            ripple_amp = bell_c2_s(story_t, 0.32f, 0.64f) * expf(-2.2f * r_tau) *
                         sinf(r_tau * (float)M_PI * 2.0f) * 3.0f;
        }
    }

    float mid_hw     = lerpf_s(25.0f, 30.0f, c3_silk_lift_s(seg_s(story_t, 0.38f, 1.18f), 0.32f))
                     + bell_c2_s(story_t, 0.30f, 0.58f) * 2.0f;
    float bend_alpha = max_half_angle * p_bend;

    float dist_approach = lerpf_s(288.0f, 168.0f, p_approach);
    float side_dist     = lerpf_s(dist_approach, 92.0f, p_snap_fuse);
    float side_stretch  = smooth_bell_s(story_t, 0.12f, 0.42f) * 30.0f;
    float side_fade_in  = smoother_s(seg_s(story_t, 0.02f, 0.24f));
    float side_absorb   = 1.0f - smoother_s(seg_s(p_snap_fuse, 0.48f, 0.96f));
    float side_alpha    = side_fade_in * side_absorb * exit_alpha;
    float side_half_len = lerpf_s(19.0f, 10.0f, p_snap_fuse);
    float side_hw       = lerpf_s(24.0f, 12.0f, p_snap_fuse);
    float smooth_k      = smooth_bell_s(story_t, 0.14f, 0.48f) * 34.0f;
    float color_unify   = smoother_s(seg_s(story_t, 0.24f, 0.56f));

    float flash_amp  = smooth_bell_s(story_t, 1.16f, 1.88f) * exit_alpha;
    float fluid_time = story_t > 1.38f ? (story_t - 1.38f) : 0.0f;
    float fluid_amp  = smoother_s(seg_s(story_t, 1.46f, 2.16f)) * 0.94f;

    const float u_scale = (1440.0f / 900.0f) * 0.446f;
    const float inv_u_scale = 1.0f / u_scale;
    const float px_unit = inv_u_scale;
    const float scr_cx  = 720.0f;
    const float scr_cy  = 1600.0f;

    j->u_scale = u_scale;
    j->inv_u_scale = inv_u_scale;
    j->scr_cx = scr_cx;
    j->scr_cy = scr_cy;

    const float side_lin[3]  = { srgb_to_lin1_exact(0.3608f), srgb_to_lin1_exact(0.6588f), srgb_to_lin1_exact(1.0000f) };
    const float final_lin[3] = { srgb_to_lin1_exact(0.0392f), srgb_to_lin1_exact(0.3490f), srgb_to_lin1_exact(0.9686f) };
    const float deep_sap[3]  = { srgb_to_lin1_exact(0.022f),  srgb_to_lin1_exact(0.275f),  srgb_to_lin1_exact(0.875f) };
    const float lake_silk[3] = { srgb_to_lin1_exact(0.240f),  srgb_to_lin1_exact(0.590f),  srgb_to_lin1_exact(1.0000f) };
    const float crys_wat[3]  = { srgb_to_lin1_exact(0.520f),  srgb_to_lin1_exact(0.800f),  srgb_to_lin1_exact(1.0000f) };
    const float prism_ice[3] = { srgb_to_lin1_exact(0.760f),  srgb_to_lin1_exact(0.910f),  srgb_to_lin1_exact(1.0000f) };
    const float wat_pearl[3] = { srgb_to_lin1_exact(0.740f),  srgb_to_lin1_exact(0.900f),  srgb_to_lin1_exact(1.0000f) };
    for (int c = 0; c < 3; ++c) {
        j->left_lin[c]       = lerpf_s(side_lin[c], final_lin[c], color_unify);
        j->mid_lin[c]        = final_lin[c];
        j->final_lin[c]      = final_lin[c];
        j->deep_sap[c]       = deep_sap[c];
        j->lake_silk[c]      = lake_silk[c];
        j->crys_wat[c]       = crys_wat[c];
        j->prism_ice[c]      = prism_ice[c];
        j->wat_pearl[c]      = wat_pearl[c];
        j->half_lake_crys[c] = 0.5f * (lake_silk[c] + crys_wat[c]);
    }

    j->r_ring = r_ring;
    j->ring_center_y = ring_center_y;
    j->ring_alpha = ring_alpha;
    float rb_pos = ring_blur > 0.0f ? ring_blur : 0.0f;
    j->ring_span = 0.85f * px_unit + rb_pos * 1.35f;
    j->ring_inv_span = 1.0f / (j->ring_span > 1e-4f ? j->ring_span : 1e-4f);
    j->ring_ec = 30.0f / sqrtf(30.0f * 30.0f + rb_pos * rb_pos * 0.75f);

    float ring_pad = j->ring_span > 54.0f ? j->ring_span : 54.0f;
    j->ring_rad_max = r_ring + 30.0f + ring_pad + 2.0f;
    j->ring_outer_max2 = j->ring_rad_max * j->ring_rad_max;
    float r_in = r_ring - 30.0f - ring_pad - 2.0f;
    j->ring_inner_min2 = r_in > 0.0f ? (r_in * r_in) : 0.0f;

    j->y_bot = y_bot;
    j->mid_alpha = mid_alpha;
    j->mid_half_len = mid_half_len;
    j->mid_hw = mid_hw;
    j->bend_alpha = bend_alpha;
    arc_precomp_init(&j->arc, y_bot, mid_half_len, bend_alpha);

    float bb_pos = blue_blur > 0.0f ? blue_blur : 0.0f;
    j->blue_span = 0.85f * px_unit + bb_pos * 1.35f;
    j->blue_inv_span = 1.0f / (j->blue_span > 1e-4f ? j->blue_span : 1e-4f);
    j->blue_ec = mid_hw / sqrtf(mid_hw * mid_hw + bb_pos * bb_pos * 0.75f);

    j->side_alpha = side_alpha;
    j->side_dist = side_dist;
    j->side_hw = side_hw;
    j->td_xmin = -side_half_len;
    j->td_xmax = side_half_len + side_stretch;
    float td_span = j->td_xmax - j->td_xmin;
    j->td_inv_span = 1.0f / (td_span > 1.0f ? td_span : 1.0f);
    j->td_r_shrink = 0.22f * (side_stretch / 32.0f);

    j->smooth_k = smooth_k;
    j->inv_smooth_k = smooth_k > 1e-4f ? (1.0f / smooth_k) : 0.0f;
    j->color_unify = color_unify;
    j->blue_k_blend = clamp01_s(smooth_k * (1.0f / 6.0f));
    j->flash_amp = flash_amp;
    j->fluid_amp = fluid_amp;
    j->breath = breath;
    j->ph1 = fluid_time * 1.42f;
    j->ph2 = fluid_time * 0.92f;
    j->has_ripple = (fabsf(ripple_amp) > 1e-4f) ? 1 : 0;
    j->has_fluid_caustic = (fluid_amp > 0.01f) ? 1 : 0;
    j->has_fluid_arc = (fluid_amp > 0.001f && bend_alpha > 0.10f) ? 1 : 0;
    if (j->has_fluid_arc) {
        j->r_arc = mid_half_len / bend_alpha;
        j->inv_bend_alpha = 1.0f / bend_alpha;
        j->inv_mid_hw = 1.0f / (mid_hw > 1.0f ? mid_hw : 1.0f);
        j->fa = clamp01_s(fluid_amp);
    } else {
        j->r_arc = j->inv_bend_alpha = j->inv_mid_hw = j->fa = 0.0f;
    }

    float blue_pad = (j->blue_span > 54.0f ? j->blue_span : 54.0f) + smooth_k + 4.0f;
    float main_pad = mid_hw + fabsf(ripple_amp) + blue_pad;
    j->main_ymin = y_bot - main_pad;
    j->main_ymax = y_bot + j->arc.end_y + main_pad;
    j->main_xmax = j->arc.end_x + main_pad;
    j->side_pad  = side_hw + blue_pad;
    j->side_xmin = side_dist - (side_half_len + side_stretch + j->side_pad);
    if (j->side_xmin < 0.0f) j->side_xmin = 0.0f;
    j->side_xmax = side_dist + side_half_len + j->side_pad;

    float max_lx = 0.0f, min_ly = 1e6f, max_ly = -1e6f;
    if (ring_alpha > 0.001f) {
        if (j->ring_rad_max > max_lx) max_lx = j->ring_rad_max;
        if (ring_center_y - j->ring_rad_max < min_ly) min_ly = ring_center_y - j->ring_rad_max;
        if (ring_center_y + j->ring_rad_max > max_ly) max_ly = ring_center_y + j->ring_rad_max;
    }
    if (j->arc.valid && mid_alpha > 0.001f) {
        if (j->main_xmax > max_lx) max_lx = j->main_xmax;
        if (j->main_ymin < min_ly) min_ly = j->main_ymin;
        if (j->main_ymax > max_ly) max_ly = j->main_ymax;
    }
    if (side_alpha > 0.001f) {
        if (j->side_xmax > max_lx) max_lx = j->side_xmax;
        if (y_bot - j->side_pad < min_ly) min_ly = y_bot - j->side_pad;
        if (y_bot + j->side_pad > max_ly) max_ly = y_bot + j->side_pad;
    }

    if (max_lx > 0.0f && min_ly <= max_ly) {
        j->sx_r_end = (int32_t)ceilf(scr_cx + max_lx * u_scale);
        if (j->sx_r_end >= INTRO_W) j->sx_r_end = INTRO_W - 1;
        if (j->sx_r_end < INTRO_HALF_W) j->sx_r_end = INTRO_HALF_W;
        j->y0 = (int32_t)floorf(scr_cy - max_ly * u_scale);
        j->y1 = (int32_t)ceilf(scr_cy - min_ly * u_scale);
        if (j->y0 < 0) j->y0 = 0;
        if (j->y1 >= INTRO_H) j->y1 = INTRO_H - 1;
    } else {
        j->sx_r_end = INTRO_HALF_W - 1;
        j->y0 = 0; j->y1 = -1;
    }

    for (int32_t sx_r = INTRO_HALF_W; sx_r <= j->sx_r_end; ++sx_r) {
        int32_t h_idx = sx_r - INTRO_HALF_W;
        float px = (((float)sx_r + 0.5f) - scr_cx) * inv_u_scale;
        j->px_r_col[h_idx] = px;
        if (j->has_ripple) {
            float u_rx = clampf_s(px * (1.0f / 165.0f), -1.5f, 1.5f);
            j->rip_r_col[h_idx] = ripple_amp * cosf(u_rx * (float)M_PI) * expf(-(px * px) * (1.0f / 36000.0f));
        }
        if (j->has_fluid_caustic) {
            int32_t sx_l = (INTRO_W - 1) - sx_r;
            float u_r = clampf_s(px * (1.0f / 235.0f), -1.2f, 1.2f);
            float w_r = 0.38f * sinf(u_r * 2.4f - j->ph1) + 0.24f * cosf(u_r * 3.8f + j->ph2);
            float sa_r = 0.5f + 0.5f * sinf(u_r * 2.25f + w_r - j->ph1 * 1.15f);
            float sb_r = 0.5f + 0.5f * cosf(u_r * 3.40f - w_r * 0.90f - j->ph2 * 1.28f);
            float m_r = sa_r * 0.6f + sb_r * 0.4f;
            j->caustic_col[sx_r] = (m_r * m_r) * fluid_amp;

            float u_l = -u_r;
            float w_l = 0.38f * sinf(u_l * 2.4f - j->ph1) + 0.24f * cosf(u_l * 3.8f + j->ph2);
            float sa_l = 0.5f + 0.5f * sinf(u_l * 2.25f + w_l - j->ph1 * 1.15f);
            float sb_l = 0.5f + 0.5f * cosf(u_l * 3.40f - w_l * 0.90f - j->ph2 * 1.28f);
            float m_l = sa_l * 0.6f + sb_l * 0.4f;
            j->caustic_col[sx_l] = (m_l * m_l) * fluid_amp;
        }
    }

    j->glyph_count = 0U;
    j->wm_y0 = INTRO_H;
    j->wm_y1 = -1;
    const float word_y = (cy_final - r_cradle) - 96.0f;
    prepare_word_line(j->glyphs, &j->glyph_count, kRecWmUniGlyphs, 7U,
                      58.0f, word_y,
                      1.08f, 0.66f, 44.0f, 0.035f, 0.48f, 150.0f, 1.00f,
                      story_t, exit_alpha, exit_blur, exit_lift, u_scale,
                      &j->wm_y0, &j->wm_y1);
    prepare_word_line(j->glyphs, &j->glyph_count, kRecWmRecGlyphs, 8U,
                      40.0f, word_y - 70.0f,
                      1.18f, 0.64f, 38.0f, 0.030f, 0.46f, 140.0f, 0.88f,
                      story_t, exit_alpha, exit_blur, exit_lift, u_scale,
                      &j->wm_y0, &j->wm_y1);

    int32_t dirty_y0 = INTRO_H;
    int32_t dirty_y1 = -1;
    if (j->y0 <= j->y1) {
        dirty_y0 = j->y0;
        dirty_y1 = j->y1;
    }
    if (j->glyph_count > 0U && j->wm_y0 <= j->wm_y1) {
        if (j->wm_y0 < dirty_y0) dirty_y0 = j->wm_y0;
        if (j->wm_y1 > dirty_y1) dirty_y1 = j->wm_y1;
    }

    j->work_y0 = dirty_y0;
    j->work_y1 = dirty_y1;
    if (clear_y0 <= clear_y1) {
        if (clear_y0 < j->work_y0) j->work_y0 = clear_y0;
        if (clear_y1 > j->work_y1) j->work_y1 = clear_y1;
    }

    dispatch_job(pool, j);
    if (!pool) free(j);

    if (out_dirty_y0) *out_dirty_y0 = (dirty_y0 <= dirty_y1) ? dirty_y0 : 0;
    if (out_dirty_y1) *out_dirty_y1 = (dirty_y0 <= dirty_y1) ? dirty_y1 : -1;
}

void rec_intro_render_frame(uint32_t *dst_fb,
                            const uint32_t *home_ref_fb,
                            uint32_t elapsed_ms) {
    rec_intro_render_frame_mt(NULL, dst_fb, home_ref_fb, elapsed_ms,
                              0, INTRO_H - 1, NULL, NULL);
}

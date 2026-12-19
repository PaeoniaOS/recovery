/* SPDX-License-Identifier: Apache-2.0
 * rec_sdf_icons.c - `16x` (4x4 Subpixel) Analytical SDF Vector Renderer
 * for PaeoniaOS Recovery (reusing the official 3-channel peony SDF).
 */
#include "rec_sdf_icons.h"
#include "rec_intro_anim.h"

#include <math.h>
#include <stdlib.h>
#include <string.h>

#ifndef M_PI
#define M_PI 3.14159265358979323846
#endif

static inline float clampf01(float v) {
    return v < 0.0f ? 0.0f : (v > 1.0f ? 1.0f : v);
}

static inline float minf_s(float a, float b) { return a < b ? a : b; }
static inline float maxf_s(float a, float b) { return a > b ? a : b; }

static float sd_circle(float px, float py, float cx, float cy, float r) {
    float dx = px - cx;
    float dy = py - cy;
    return sqrtf(dx * dx + dy * dy) - r;
}

static float sd_ring(float px, float py, float cx, float cy, float r, float half_w) {
    return fabsf(sd_circle(px, py, cx, cy, r)) - half_w;
}

static float sd_round_box(float px, float py, float cx, float cy,
                          float hx, float hy, float r) {
    float qx = fabsf(px - cx) - (hx - r);
    float qy = fabsf(py - cy) - (hy - r);
    float ox = maxf_s(qx, 0.0f);
    float oy = maxf_s(qy, 0.0f);
    return sqrtf(ox * ox + oy * oy) + minf_s(maxf_s(qx, qy), 0.0f) - r;
}

static float sd_segment(float px, float py,
                        float ax, float ay, float bx, float by, float half_w) {
    float pax = px - ax, pay = py - ay;
    float bax = bx - ax, bay = by - ay;
    float denom = bax * bax + bay * bay;
    float h = (denom > 1e-6f) ? clampf01((pax * bax + pay * bay) / denom) : 0.0f;
    float dx = pax - bax * h;
    float dy = pay - bay * h;
    return sqrtf(dx * dx + dy * dy) - half_w;
}

static float sd_arc_round(float px, float py,
                          float cx, float cy,
                          float r, float mid_rad, float span_rad, float half_w) {
    float dx = px - cx;
    float dy = py - cy;
    float cm = cosf(mid_rad);
    float sm = sinf(mid_rad);
    float x_loc =  dx * cm + dy * sm;
    float y_loc = fabsf(-dx * sm + dy * cm);

    float cs = cosf(span_rad);
    float ss = sinf(span_rad);
    if (x_loc * ss >= y_loc * cs) {
        return fabsf(sqrtf(x_loc * x_loc + y_loc * y_loc) - r) - half_w;
    }
    float ex = x_loc - r * cs;
    float ey = y_loc - r * ss;
    return sqrtf(ex * ex + ey * ey) - half_w;
}

typedef struct {
    float r, g, b, a;
} pm_rgba_t;

static inline pm_rgba_t pm_zero(void) {
    pm_rgba_t z = { 0.0f, 0.0f, 0.0f, 0.0f };
    return z;
}

static inline pm_rgba_t pm_from_hex(uint32_t rgb24, float alpha) {
    float a = clampf01(alpha);
    float r = ((float)((rgb24 >> 16) & 0xFFU) / 255.0f) * a;
    float g = ((float)((rgb24 >> 8)  & 0xFFU) / 255.0f) * a;
    float b = ((float)(rgb24 & 0xFFU) / 255.0f) * a;
    pm_rgba_t c = { r, g, b, a };
    return c;
}

static inline pm_rgba_t pm_over(pm_rgba_t dst, pm_rgba_t src) {
    float inv = 1.0f - src.a;
    pm_rgba_t out = {
        src.r + dst.r * inv,
        src.g + dst.g * inv,
        src.b + dst.b * inv,
        src.a + dst.a * inv
    };
    return out;
}

static uint32_t pm_to_argb8888(pm_rgba_t c) {
    float a = clampf01(c.a);
    if (a <= (1.0f / 512.0f)) {
        return 0x00000000U;
    }
    float r = clampf01(c.r / a);
    float g = clampf01(c.g / a);
    float b = clampf01(c.b / a);
    uint32_t ua = (uint32_t)(a * 255.0f + 0.5f);
    uint32_t ur = (uint32_t)(r * 255.0f + 0.5f);
    uint32_t ug = (uint32_t)(g * 255.0f + 0.5f);
    uint32_t ub = (uint32_t)(b * 255.0f + 0.5f);
    return (ua << 24) | (ur << 16) | (ug << 8) | ub;
}

/* Cached read-only handle to the shared 3-channel PaeoniaOS peony SDF */
typedef struct {
    const uint8_t *planes;
    int w;
    int h;
    float spread;
    float x0;
    float y0;
    float x1;
    float y1;
} peony_sdf_ref_t;

static inline float sample_peony_ch(const uint8_t *plane, int w, int h, float fx, float fy) {
    if (fx < 0.0f) fx = 0.0f;
    else if (fx > (float)(w - 1)) fx = (float)(w - 1);
    if (fy < 0.0f) fy = 0.0f;
    else if (fy > (float)(h - 1)) fy = (float)(h - 1);
    int ix0 = (int)fx;
    int iy0 = (int)fy;
    int ix1 = (ix0 + 1 < w) ? (ix0 + 1) : ix0;
    int iy1 = (iy0 + 1 < h) ? (iy0 + 1) : iy0;
    float wx = fx - (float)ix0;
    float wy = fy - (float)iy0;
    const uint8_t *r0 = plane + iy0 * w;
    const uint8_t *r1 = plane + iy1 * w;
    float top = (float)r0[ix0] + ((float)r0[ix1] - (float)r0[ix0]) * wx;
    float bot = (float)r1[ix0] + ((float)r1[ix1] - (float)r1[ix0]) * wx;
    return (top + (bot - top) * wy) * (1.0f / 255.0f);
}

/* Official PaeoniaOS 3-channel flat peony SDF (draw order: Red -> Pink -> Green):
 *   Ch0 Crimson #D62846 (5 main petals)
 *   Ch1 Blush   #F38FA3 (inner petal accent)
 *   Ch2 Jade    #23644C (leaf) */
static pm_rgba_t sample_official_peony_logo(const peony_sdf_ref_t *sdf,
                                            float sx, float sy,
                                            float box_cx, float box_cy, float box_sz,
                                            pm_rgba_t base) {
    if (!sdf || !sdf->planes || sdf->w <= 0 || sdf->h <= 0 || box_sz <= 0.0f) return base;
    float rig_w = sdf->x1 - sdf->x0;
    float rig_h = sdf->y1 - sdf->y0;
    if (rig_w <= 0.0f || rig_h <= 0.0f) return base;
    float rig_max = rig_w > rig_h ? rig_w : rig_h;
    float px_per_rig = box_sz / rig_max;
    float rig_cx = 0.5f * (sdf->x0 + sdf->x1);
    float rig_cy = 0.5f * (sdf->y0 + sdf->y1);

    float rx = rig_cx + (sx - box_cx) / px_per_rig;
    float ry = rig_cy + (sy - box_cy) / px_per_rig;
    float tx = (rx - sdf->x0) * ((float)sdf->w / rig_w) - 0.5f;
    float ty = (ry - sdf->y0) * ((float)sdf->h / rig_h) - 0.5f;
    if (tx < -0.5f || tx > (float)sdf->w - 0.5f ||
        ty < -0.5f || ty > (float)sdf->h - 0.5f) {
        return base;
    }

    size_t ch_sz = (size_t)sdf->w * (size_t)sdf->h;
    const uint8_t *p_red   = sdf->planes;
    const uint8_t *p_pink  = sdf->planes + ch_sz;
    const uint8_t *p_green = sdf->planes + 2U * ch_sz;
    const float sd_scale = 2.0f * sdf->spread * px_per_rig;
    const float inv_aa = 1.0f / 0.85f;

    float er = sample_peony_ch(p_red, sdf->w, sdf->h, tx, ty);
    float sdr = (0.5f - er) * sd_scale;
    if (sdr < 0.7f) {
        base = pm_over(base, pm_from_hex(0xD62846U, clampf01(0.5f - sdr * inv_aa)));
    }
    float ep = sample_peony_ch(p_pink, sdf->w, sdf->h, tx, ty);
    float sdp = (0.5f - ep) * sd_scale;
    if (sdp < 0.7f) {
        base = pm_over(base, pm_from_hex(0xF38FA3U, clampf01(0.5f - sdp * inv_aa)));
    }
    float eg = sample_peony_ch(p_green, sdf->w, sdf->h, tx, ty);
    float sdg = (0.5f - eg) * sd_scale;
    if (sdg < 0.7f) {
        base = pm_over(base, pm_from_hex(0x23644CU, clampf01(0.5f - sdg * inv_aa)));
    }
    return base;
}

static float sd_folder_glyph(float lx, float ly) {
    float body = fabsf(sd_round_box(lx, ly, 50.0f, 55.0f, 24.5f, 16.5f, 7.0f)) - 3.4f;
    float tab  = fabsf(sd_round_box(lx, ly, 37.5f, 37.5f, 11.5f, 5.5f, 4.0f)) - 3.2f;
    if (ly > 41.0f) tab = 10.0f;
    float bar  = sd_segment(lx, ly, 27.5f, 46.5f, 72.5f, 46.5f, 2.8f);
    return minf_s(minf_s(body, tab), bar);
}

static pm_rgba_t eval_subpixel(rec_icon_id_t id, float x, float y,
                               int w, int h, int dark, int batt_pct,
                               const peony_sdf_ref_t *peony_sdf) {
    pm_rgba_t col = pm_zero();

    if (id == REC_ICON_BRAND_HALO) {
        float cx = 108.0f, cy = 108.0f;
        float dist = sqrtf((x - cx) * (x - cx) + (y - cy) * (y - cy));
        if (dist < 107.0f) {
            float t = clampf01(1.0f - (dist / 107.0f));
            float glow_a = (t * t) * (t * t) * (dark ? 0.24f : 0.14f);
            col = pm_over(col, pm_from_hex(0xD62846U, glow_a));
        }
        float d_disc = dist - 88.0f;
        if (d_disc <= 0.0f) {
            uint32_t disc_bg = dark ? 0x171316U : 0xFFFFFFU;
            col = pm_over(col, pm_from_hex(disc_bg, 1.0f));
            if (d_disc >= -1.4f) {
                col = pm_over(col, pm_from_hex(0xD62846U, dark ? 0.24f : 0.14f));
            }
        }
        col = sample_official_peony_logo(peony_sdf, x, y, 108.0f, 108.0f, 128.0f, col);
        return col;
    }

    if (id == REC_ICON_BRAND_LOCK) {
        float cx = 84.0f, cy = 84.0f;
        float d_disc = sd_circle(x, y, cx, cy, 74.0f);
        if (d_disc <= 0.0f) {
            uint32_t disc_bg = dark ? 0x171316U : 0xFFFFFFU;
            col = pm_over(col, pm_from_hex(disc_bg, dark ? 0.88f : 0.94f));
            if (d_disc >= -1.5f) {
                col = pm_over(col, pm_from_hex(0xD62846U, dark ? 0.26f : 0.16f));
            }
        }
        col = sample_official_peony_logo(peony_sdf, x, y, 84.0f, 84.0f, 104.0f, col);
        return col;
    }

    if (id == REC_ICON_PULSE_FB) {
        /* 168x168 glowing Fastbootd crimson center emblem */
        float cx = 84.0f, cy = 84.0f;
        float dist = sqrtf((x - cx) * (x - cx) + (y - cy) * (y - cy));
        uint32_t fb_hex = dark ? 0xD62846U : 0xC82140U;
        if (dist < 82.0f) {
            float t = clampf01(1.0f - (dist / 82.0f));
            col = pm_over(col, pm_from_hex(fb_hex, (t * t) * (dark ? 0.34f : 0.20f)));
        }
        if (dist <= 58.0f) {
            col = pm_over(col, pm_from_hex(fb_hex, 1.0f));
        }
        float lx = x / 1.68f;
        float ly = y / 1.68f;
        float bolt = sd_segment(lx, ly, 54.0f, 29.0f, 38.0f, 52.0f, 3.6f);
        bolt = minf_s(bolt, sd_segment(lx, ly, 38.0f, 52.0f, 52.0f, 52.0f, 3.6f));
        bolt = minf_s(bolt, sd_segment(lx, ly, 52.0f, 52.0f, 45.0f, 71.0f, 3.6f));
        bolt = minf_s(bolt, sd_segment(lx, ly, 45.0f, 71.0f, 62.0f, 48.0f, 3.6f));
        bolt = minf_s(bolt, sd_segment(lx, ly, 62.0f, 48.0f, 48.0f, 48.0f, 3.6f));
        if (bolt <= 0.0f) {
            col = pm_over(col, pm_from_hex(0xFFFFFFU, 1.0f));
        }
        return col;
    }

    /* Squircle Colored-Badge Icons (`TILE_*` = 108x108, `ROW_*` = 96x96) */
    if (id >= REC_ICON_TILE_REBOOT && id <= REC_ICON_ROW_SETTINGS) {
        float cx = 0.5f * (float)w;
        float cy = 0.5f * (float)h;
        float s  = (float)w / 100.0f;
        float lx = x / s;
        float ly = y / s;

        uint32_t bg_hex = 0xD62846U;
        float bg_opa = 0.15f;
        uint32_t fg_hex = 0xD62846U;

        switch (id) {
            case REC_ICON_TILE_REBOOT:
                bg_hex = 0xFFFFFFU; bg_opa = 0.20f; fg_hex = 0xFFFFFFU;
                break;
            case REC_ICON_TILE_UPDATE:
                bg_hex = dark ? 0xF38FA3U : 0xD62846U;
                bg_opa = dark ? 0.19f : 0.12f;
                fg_hex = dark ? 0xF38FA3U : 0xD62846U;
                break;
            case REC_ICON_TILE_BKFLASH:
                bg_hex = dark ? 0xC084FCU : 0x7E3AF2U;
                bg_opa = dark ? 0.20f : 0.12f;
                fg_hex = dark ? 0xC084FCU : 0x7E3AF2U;
                break;
            case REC_ICON_TILE_WIPE:
                bg_hex = dark ? 0xFF7849U : 0xDC4C1EU;
                bg_opa = dark ? 0.19f : 0.11f;
                fg_hex = dark ? 0xFF7849U : 0xDC4C1EU;
                break;
            case REC_ICON_ROW_MOUNT:
                bg_hex = dark ? 0x34B388U : 0x23644CU;
                bg_opa = dark ? 0.19f : 0.12f;
                fg_hex = dark ? 0x34B388U : 0x23644CU;
                break;
            case REC_ICON_ROW_FILEMGR:
                bg_hex = dark ? 0xF5B041U : 0xC97B10U;
                bg_opa = dark ? 0.20f : 0.13f;
                fg_hex = dark ? 0xF5B041U : 0xC97B10U;
                break;
            case REC_ICON_ROW_TERMINAL:
                bg_hex = dark ? 0xB088F9U : 0x6D4AFFU;
                bg_opa = dark ? 0.20f : 0.12f;
                fg_hex = dark ? 0xB088F9U : 0x6D4AFFU;
                break;
            case REC_ICON_ROW_WIFI:
                bg_hex = dark ? 0xF47292U : 0xC82140U;
                bg_opa = dark ? 0.20f : 0.12f;
                fg_hex = dark ? 0xF47292U : 0xC82140U;
                break;
            case REC_ICON_ROW_ADVANCED:
                bg_hex = dark ? 0x45C4B0U : 0x1B7F79U;
                bg_opa = dark ? 0.19f : 0.12f;
                fg_hex = dark ? 0x45C4B0U : 0x1B7F79U;
                break;
            case REC_ICON_ROW_SETTINGS:
            default:
                bg_hex = dark ? 0xCFC6CAU : 0x5C5358U;
                bg_opa = dark ? 0.20f : 0.12f;
                fg_hex = dark ? 0xCFC6CAU : 0x5C5358U;
                break;
        }

        float d_sq = sd_round_box(x, y, cx, cy, cx - 2.0f, cy - 2.0f, 31.0f * s);
        if (d_sq <= 0.0f) {
            col = pm_over(col, pm_from_hex(bg_hex, bg_opa));
        }

        float dg = 1e6f;
        if (id == REC_ICON_TILE_REBOOT) {
            dg = sd_arc_round(lx, ly, 50.0f, 52.0f, 22.0f,
                              (float)(0.68 * M_PI), (float)(0.78 * M_PI), 4.2f);
            dg = minf_s(dg, sd_segment(lx, ly, 71.0f, 44.0f, 59.0f, 41.0f, 4.0f));
            dg = minf_s(dg, sd_segment(lx, ly, 71.0f, 44.0f, 73.5f, 32.0f, 4.0f));
        } else if (id == REC_ICON_TILE_UPDATE) {
            float c1 = sd_circle(lx, ly, 37.0f, 52.0f, 12.5f);
            float c2 = sd_circle(lx, ly, 51.0f, 44.0f, 15.5f);
            float c3 = sd_circle(lx, ly, 64.5f, 53.0f, 11.5f);
            float cb = sd_round_box(lx, ly, 50.5f, 56.5f, 18.0f, 8.0f, 4.0f);
            float cloud_fill = minf_s(minf_s(c1, c2), minf_s(c3, cb));
            float cloud_ring = fabsf(cloud_fill) - 3.6f;
            if (lx > 41.0f && lx < 59.0f && ly > 52.0f) {
                cloud_ring = 10.0f;
            }
            float arr = sd_segment(lx, ly, 50.0f, 44.0f, 50.0f, 72.0f, 3.8f);
            arr = minf_s(arr, sd_segment(lx, ly, 50.0f, 72.5f, 41.0f, 63.5f, 3.8f));
            arr = minf_s(arr, sd_segment(lx, ly, 50.0f, 72.5f, 59.0f, 63.5f, 3.8f));
            dg = minf_s(cloud_ring, arr);
        } else if (id == REC_ICON_TILE_BKFLASH) {
            float outer = fabsf(sd_round_box(lx, ly, 50.0f, 50.0f, 19.0f, 19.0f, 6.0f)) - 3.5f;
            float inner = sd_round_box(lx, ly, 50.0f, 50.0f, 8.5f, 8.5f, 3.0f);
            dg = minf_s(outer, inner);
            const float pins[2] = { 41.5f, 58.5f };
            for (int p = 0; p < 2; ++p) {
                dg = minf_s(dg, sd_segment(lx, ly, pins[p], 23.0f, pins[p], 29.5f, 3.0f));
                dg = minf_s(dg, sd_segment(lx, ly, pins[p], 70.5f, pins[p], 77.0f, 3.0f));
                dg = minf_s(dg, sd_segment(lx, ly, 23.0f, pins[p], 29.5f, pins[p], 3.0f));
                dg = minf_s(dg, sd_segment(lx, ly, 70.5f, pins[p], 77.0f, pins[p], 3.0f));
            }
        } else if (id == REC_ICON_TILE_WIPE) {
            float lid  = sd_segment(lx, ly, 29.0f, 34.0f, 71.0f, 34.0f, 3.6f);
            float hdl  = sd_arc_round(lx, ly, 50.0f, 34.0f, 8.0f,
                                      (float)(-0.5 * M_PI), (float)(0.5 * M_PI), 3.2f);
            float body = fabsf(sd_round_box(lx, ly, 50.0f, 55.5f, 16.5f, 19.5f, 6.0f)) - 3.5f;
            if (ly < 34.0f) body = 10.0f;
            float s1   = sd_segment(lx, ly, 44.0f, 45.0f, 44.0f, 64.0f, 3.0f);
            float s2   = sd_segment(lx, ly, 56.0f, 45.0f, 56.0f, 64.0f, 3.0f);
            dg = minf_s(minf_s(lid, hdl), minf_s(body, minf_s(s1, s2)));
        } else if (id == REC_ICON_ROW_MOUNT) {
            float box = fabsf(sd_round_box(lx, ly, 50.0f, 50.0f, 24.0f, 20.0f, 7.5f)) - 3.5f;
            float mid = sd_segment(lx, ly, 28.0f, 52.0f, 72.0f, 52.0f, 3.0f);
            float led = sd_circle(lx, ly, 63.0f, 61.5f, 3.6f);
            float bar = sd_segment(lx, ly, 36.0f, 61.5f, 48.0f, 61.5f, 3.0f);
            dg = minf_s(minf_s(box, mid), minf_s(led, bar));
        } else if (id == REC_ICON_ROW_FILEMGR) {
            dg = sd_folder_glyph(lx, ly);
        } else if (id == REC_ICON_ROW_TERMINAL) {
            float frm = fabsf(sd_round_box(lx, ly, 50.0f, 50.0f, 24.5f, 20.5f, 8.0f)) - 3.4f;
            float c1  = sd_segment(lx, ly, 36.5f, 41.5f, 46.5f, 50.0f, 3.4f);
            float c2  = sd_segment(lx, ly, 46.5f, 50.0f, 36.5f, 58.5f, 3.4f);
            float us  = sd_segment(lx, ly, 52.0f, 58.5f, 63.5f, 58.5f, 3.4f);
            dg = minf_s(minf_s(frm, us), minf_s(c1, c2));
        } else if (id == REC_ICON_ROW_WIFI) {
            float dot = sd_circle(lx, ly, 50.0f, 68.5f, 4.6f);
            float a1  = sd_arc_round(lx, ly, 50.0f, 68.5f, 14.8f,
                                     (float)(-0.5 * M_PI), (float)(0.24 * M_PI), 3.1f);
            float a2  = sd_arc_round(lx, ly, 50.0f, 68.5f, 25.6f,
                                     (float)(-0.5 * M_PI), (float)(0.24 * M_PI), 3.1f);
            float a3  = sd_arc_round(lx, ly, 50.0f, 68.5f, 36.4f,
                                     (float)(-0.5 * M_PI), (float)(0.24 * M_PI), 3.1f);
            dg = minf_s(minf_s(dot, a1), minf_s(a2, a3));
        } else if (id == REC_ICON_ROW_ADVANCED) {
            float sh1 = sd_segment(lx, ly, 50.0f, 25.0f, 71.0f, 33.5f, 3.5f);
            sh1 = minf_s(sh1, sd_segment(lx, ly, 50.0f, 25.0f, 29.0f, 33.5f, 3.5f));
            sh1 = minf_s(sh1, sd_segment(lx, ly, 29.0f, 33.5f, 31.5f, 54.0f, 3.5f));
            sh1 = minf_s(sh1, sd_segment(lx, ly, 71.0f, 33.5f, 68.5f, 54.0f, 3.5f));
            sh1 = minf_s(sh1, sd_segment(lx, ly, 31.5f, 54.0f, 50.0f, 74.5f, 3.5f));
            sh1 = minf_s(sh1, sd_segment(lx, ly, 68.5f, 54.0f, 50.0f, 74.5f, 3.5f));
            float ck1 = sd_segment(lx, ly, 42.0f, 50.5f, 48.0f, 56.5f, 3.4f);
            float ck2 = sd_segment(lx, ly, 48.0f, 56.5f, 59.0f, 44.5f, 3.4f);
            dg = minf_s(sh1, minf_s(ck1, ck2));
        } else if (id == REC_ICON_ROW_SETTINGS) {
            float body = sd_circle(lx, ly, 50.0f, 50.0f, 18.5f);
            for (int k = 0; k < 8; ++k) {
                float a = (float)k * (float)(0.25 * M_PI);
                float tx = 50.0f + 22.0f * cosf(a);
                float ty = 50.0f + 22.0f * sinf(a);
                body = minf_s(body, sd_circle(lx, ly, tx, ty, 5.2f));
            }
            float hole = sd_circle(lx, ly, 50.0f, 50.0f, 9.2f);
            dg = maxf_s(body, -hole);
        }

        if (dg <= 0.0f) {
            col = pm_over(col, pm_from_hex(fg_hex, 1.0f));
        }
        return col;
    }

    if (id == REC_ICON_SUN) {
        float d = sd_circle(x, y, 22.0f, 22.0f, 8.2f);
        for (int k = 0; k < 8; ++k) {
            float a = (float)k * (float)(0.25 * M_PI);
            float ca = cosf(a), sa = sinf(a);
            d = minf_s(d, sd_segment(x, y,
                                     22.0f + 12.8f * ca, 22.0f + 12.8f * sa,
                                     22.0f + 17.2f * ca, 22.0f + 17.2f * sa, 1.9f));
        }
        if (d <= 0.0f) col = pm_from_hex(0xF5B041U, 1.0f);
        return col;
    }

    if (id == REC_ICON_MOON) {
        float outer = sd_circle(x, y, 22.5f, 22.0f, 13.5f);
        float cut   = sd_circle(x, y, 28.5f, 17.0f, 11.8f);
        if (maxf_s(outer, -cut) <= 0.0f) {
            col = pm_from_hex(0x1F171AU, 1.0f);
        }
        return col;
    }

    if (id == REC_ICON_LANG) {
        uint32_t fg = dark ? 0xF2ECF0U : 0x1F171AU;
        float d = sd_ring(x, y, 18.0f, 18.0f, 12.5f, 1.4f);
        d = minf_s(d, sd_segment(x, y, 6.0f, 18.0f, 30.0f, 18.0f, 1.3f));
        float ex = (x - 18.0f) * 1.95f;
        float ey = (y - 18.0f);
        float dm = fabsf(sqrtf(ex * ex + ey * ey) - 12.5f) - 1.5f;
        if (sd_circle(x, y, 18.0f, 18.0f, 13.2f) > 0.0f) dm = 10.0f;
        if (minf_s(d, dm) <= 0.0f) col = pm_from_hex(fg, 1.0f);
        return col;
    }

    if (id == REC_ICON_BATTERY) {
        uint32_t frame_col = dark ? 0xCFC6CAU : 0x5C5358U;
        float outline = fabsf(sd_round_box(x, y, 23.0f, 14.0f, 20.0f, 10.5f, 5.0f)) - 1.3f;
        float nub = sd_round_box(x, y, 46.8f, 14.0f, 2.0f, 4.8f, 1.5f);
        if (minf_s(outline, nub) <= 0.0f) {
            col = pm_over(col, pm_from_hex(frame_col, 0.90f));
        }
        int pct = batt_pct < 8 ? 8 : (batt_pct > 100 ? 100 : batt_pct);
        float max_w = 31.0f;
        float fw = max_w * ((float)pct / 100.0f);
        if (fw < 4.0f) fw = 4.0f;
        float fill = sd_round_box(x, y, 7.5f + fw * 0.5f, 14.0f, fw * 0.5f, 6.2f, 2.8f);
        if (fill <= 0.0f) {
            uint32_t fcol = (pct <= 20) ? 0xFF6A3DU : (dark ? 0x34B388U : 0x23644CU);
            col = pm_over(col, pm_from_hex(fcol, 1.0f));
        }
        return col;
    }

    if (id == REC_ICON_CHEVRON_R) {
        uint32_t fg = dark ? 0x82757CU : 0x9E9198U;
        float d1 = sd_segment(x, y, 14.0f, 9.5f, 23.0f, 18.0f, 2.0f);
        float d2 = sd_segment(x, y, 23.0f, 18.0f, 14.0f, 26.5f, 2.0f);
        if (minf_s(d1, d2) <= 0.0f) col = pm_from_hex(fg, 1.0f);
        return col;
    }

    if (id == REC_ICON_SLIDE_ARROWS) {
        float a1 = sd_segment(x, y, 16.0f, 17.0f, 27.0f, 28.0f, 2.7f);
        float a2 = sd_segment(x, y, 27.0f, 28.0f, 16.0f, 39.0f, 2.7f);
        float b1 = sd_segment(x, y, 30.0f, 17.0f, 41.0f, 28.0f, 2.7f);
        float b2 = sd_segment(x, y, 41.0f, 28.0f, 30.0f, 39.0f, 2.7f);
        if (minf_s(minf_s(a1, a2), minf_s(b1, b2)) <= 0.0f) {
            col = pm_from_hex(0xFFFFFFU, 1.0f);
        }
        return col;
    }

    if (id == REC_ICON_FASTBOOT) {
        uint32_t fg = dark ? 0xD62846U : 0xC82140U;
        float d = sd_segment(x, y, 25.0f, 7.0f, 13.0f, 23.5f, 2.3f);
        d = minf_s(d, sd_segment(x, y, 13.0f, 23.5f, 23.5f, 23.5f, 2.3f));
        d = minf_s(d, sd_segment(x, y, 23.5f, 23.5f, 19.0f, 37.0f, 2.3f));
        d = minf_s(d, sd_segment(x, y, 19.0f, 37.0f, 31.0f, 20.5f, 2.3f));
        d = minf_s(d, sd_segment(x, y, 31.0f, 20.5f, 20.5f, 20.5f, 2.3f));
        if (d <= 0.0f) col = pm_from_hex(fg, 1.0f);
        return col;
    }

    if (id == REC_ICON_POWER) {
        uint32_t fg = dark ? 0xFF7849U : 0xDC4C1EU;
        float arc  = sd_arc_round(x, y, 22.0f, 23.5f, 12.5f,
                                  (float)(0.5 * M_PI), (float)(0.74 * M_PI), 2.3f);
        float stem = sd_segment(x, y, 22.0f, 7.5f, 22.0f, 21.5f, 2.4f);
        if (minf_s(arc, stem) <= 0.0f) col = pm_from_hex(fg, 1.0f);
        return col;
    }

    if (id == REC_ICON_CHECK) {
        /* 44x44 Crimson Circle + White Checkmark for Radio Modals */
        float c = sd_circle(x, y, 22.0f, 22.0f, 19.0f);
        if (c <= 0.0f) {
            col = pm_over(col, pm_from_hex(0xD62846U, 1.0f));
        }
        float ck1 = sd_segment(x, y, 13.5f, 22.5f, 19.5f, 28.5f, 2.5f);
        float ck2 = sd_segment(x, y, 19.5f, 28.5f, 31.0f, 16.0f, 2.5f);
        if (minf_s(ck1, ck2) <= 0.0f) {
            col = pm_over(col, pm_from_hex(0xFFFFFFU, 1.0f));
        }
        return col;
    }

    if (id == REC_ICON_FOLDER_SM) {
        /* 48x48 Folder icon for File Manager directory rows */
        float s = 48.0f / 100.0f;
        uint32_t fg = dark ? 0xF5B041U : 0xC97B10U;
        if (sd_folder_glyph(x / s, y / s) <= 0.0f) {
            col = pm_from_hex(fg, 1.0f);
        }
        return col;
    }

    if (id == REC_ICON_FILE_PKG) {
        /* 48x48 Package / Image document icon for File Manager file rows */
        float s = 48.0f / 100.0f;
        float lx = x / s, ly = y / s;
        uint32_t fg = dark ? 0xF38FA3U : 0xD62846U;
        float doc = fabsf(sd_round_box(lx, ly, 50.0f, 50.0f, 20.0f, 24.0f, 7.0f)) - 3.4f;
        float l1  = sd_segment(lx, ly, 39.0f, 44.0f, 61.0f, 44.0f, 3.0f);
        float l2  = sd_segment(lx, ly, 39.0f, 56.0f, 55.0f, 56.0f, 3.0f);
        if (minf_s(doc, minf_s(l1, l2)) <= 0.0f) {
            col = pm_from_hex(fg, 1.0f);
        }
        return col;
    }

    if (id == REC_ICON_NAV_BACK) {
        /* 56x56 Crisp minimalist rounded left chevron for bottom navigation bar */
        uint32_t fg = dark ? 0xF2ECF0U : 0x1F171AU;
        float a1 = sd_segment(x, y, 35.0f, 12.0f, 19.0f, 28.0f, 3.1f);
        float a2 = sd_segment(x, y, 19.0f, 28.0f, 35.0f, 44.0f, 3.1f);
        if (minf_s(a1, a2) <= 0.0f) {
            col = pm_from_hex(fg, 1.0f);
        }
        return col;
    }

    if (id == REC_ICON_NAV_HOME) {
        /* 56x56 Crisp minimalist circular ring Home icon for bottom navigation bar */
        uint32_t fg = dark ? 0xF2ECF0U : 0x1F171AU;
        float ring = fabsf(sd_circle(x, y, 28.0f, 28.0f, 16.0f)) - 3.1f;
        if (ring <= 0.0f) {
            col = pm_from_hex(fg, 1.0f);
        }
        return col;
    }

    return col;
}

static void get_icon_dims(rec_icon_id_t id, int *out_w, int *out_h) {
    switch (id) {
        case REC_ICON_BRAND_HALO:
            *out_w = 216; *out_h = 216; break;
        case REC_ICON_BRAND_LOCK:
        case REC_ICON_PULSE_FB:
            *out_w = 168; *out_h = 168; break;
        case REC_ICON_TILE_REBOOT:
        case REC_ICON_TILE_UPDATE:
        case REC_ICON_TILE_BKFLASH:
        case REC_ICON_TILE_WIPE:
            *out_w = 108; *out_h = 108; break;
        case REC_ICON_ROW_MOUNT:
        case REC_ICON_ROW_FILEMGR:
        case REC_ICON_ROW_TERMINAL:
        case REC_ICON_ROW_WIFI:
        case REC_ICON_ROW_ADVANCED:
        case REC_ICON_ROW_SETTINGS:
            *out_w = 96; *out_h = 96; break;
        case REC_ICON_LANG:
        case REC_ICON_CHEVRON_R:
            *out_w = 36; *out_h = 36; break;
        case REC_ICON_BATTERY:
            *out_w = 52; *out_h = 28; break;
        case REC_ICON_SLIDE_ARROWS:
        case REC_ICON_NAV_BACK:
        case REC_ICON_NAV_HOME:
            *out_w = 56; *out_h = 56; break;
        case REC_ICON_FOLDER_SM:
        case REC_ICON_FILE_PKG:
            *out_w = 48; *out_h = 48; break;
        default:
            *out_w = 44; *out_h = 44; break;
    }
}

static int render_single_icon_16x(rec_icon_atlas_t *atlas, rec_icon_id_t id,
                                  int dark, int batt_pct) {
    int w = 44, h = 44;
    get_icon_dims(id, &w, &h);
    size_t count = (size_t)w * (size_t)h;
    if (!atlas->pixels[id]) {
        atlas->pixels[id] = (uint32_t *)malloc(count * sizeof(uint32_t));
        if (!atlas->pixels[id]) return -1;
    }

    peony_sdf_ref_t peony_sdf;
    memset(&peony_sdf, 0, sizeof(peony_sdf));
    if (id == REC_ICON_BRAND_HALO || id == REC_ICON_BRAND_LOCK) {
        peony_sdf.planes = rec_intro_get_icon_sdf_planes(
            &peony_sdf.w, &peony_sdf.h, &peony_sdf.spread,
            &peony_sdf.x0, &peony_sdf.y0, &peony_sdf.x1, &peony_sdf.y1);
    }

    uint32_t *dst = atlas->pixels[id];
    for (int py = 0; py < h; ++py) {
        for (int px = 0; px < w; ++px) {
            pm_rgba_t acc = pm_zero();
            for (int sy = 0; sy < 4; ++sy) {
                float fy = (float)py + ((float)sy + 0.5f) * 0.25f;
                for (int sx = 0; sx < 4; ++sx) {
                    float fx = (float)px + ((float)sx + 0.5f) * 0.25f;
                    pm_rgba_t s = eval_subpixel(id, fx, fy, w, h, dark, batt_pct, &peony_sdf);
                    acc.r += s.r;
                    acc.g += s.g;
                    acc.b += s.b;
                    acc.a += s.a;
                }
            }
            acc.r *= (1.0f / 16.0f);
            acc.g *= (1.0f / 16.0f);
            acc.b *= (1.0f / 16.0f);
            acc.a *= (1.0f / 16.0f);
            dst[(size_t)py * (size_t)w + (size_t)px] = pm_to_argb8888(acc);
        }
    }

    lv_image_dsc_t *dsc = &atlas->dsc[id];
    memset(dsc, 0, sizeof(*dsc));
    dsc->header.magic  = LV_IMAGE_HEADER_MAGIC;
    dsc->header.cf     = LV_COLOR_FORMAT_ARGB8888;
    dsc->header.flags  = 0;
    dsc->header.w      = (uint32_t)w;
    dsc->header.h      = (uint32_t)h;
    dsc->header.stride = (uint32_t)(w * 4);
    dsc->data_size     = (uint32_t)(count * 4U);
    dsc->data          = (const uint8_t *)dst;
    return 0;
}

int rec_icons_init(rec_icon_atlas_t *atlas, int is_dark_theme, int battery_pct) {
    if (!atlas) return -1;
    memset(atlas, 0, sizeof(*atlas));
    atlas->is_dark_theme = is_dark_theme ? 1 : 0;
    atlas->battery_pct = battery_pct;
    for (int i = 0; i < (int)REC_ICON_COUNT; ++i) {
        if (render_single_icon_16x(atlas, (rec_icon_id_t)i,
                                   atlas->is_dark_theme, atlas->battery_pct) != 0) {
            rec_icons_destroy(atlas);
            return -1;
        }
    }
    atlas->initialized = 1;
    return 0;
}

void rec_icons_rebuild_theme(rec_icon_atlas_t *atlas, int is_dark_theme, int battery_pct) {
    if (!atlas || !atlas->initialized) return;
    atlas->is_dark_theme = is_dark_theme ? 1 : 0;
    atlas->battery_pct = battery_pct;
    for (int i = 0; i < (int)REC_ICON_COUNT; ++i) {
        (void)render_single_icon_16x(atlas, (rec_icon_id_t)i,
                                     atlas->is_dark_theme, atlas->battery_pct);
    }
}

void rec_icons_update_battery(rec_icon_atlas_t *atlas, int is_dark_theme, int battery_pct) {
    if (!atlas || !atlas->initialized) return;
    if (atlas->battery_pct == battery_pct && atlas->is_dark_theme == (is_dark_theme ? 1 : 0)) {
        return;
    }
    atlas->is_dark_theme = is_dark_theme ? 1 : 0;
    atlas->battery_pct = battery_pct;
    (void)render_single_icon_16x(atlas, REC_ICON_BATTERY,
                                 atlas->is_dark_theme, atlas->battery_pct);
}

void rec_icons_destroy(rec_icon_atlas_t *atlas) {
    if (!atlas) return;
    for (int i = 0; i < (int)REC_ICON_COUNT; ++i) {
        free(atlas->pixels[i]);
        atlas->pixels[i] = NULL;
    }
    atlas->initialized = 0;
}

const lv_image_dsc_t *rec_icons_get(const rec_icon_atlas_t *atlas, rec_icon_id_t id) {
    if (!atlas || !atlas->initialized || (int)id < 0 || id >= REC_ICON_COUNT) {
        return NULL;
    }
    return &atlas->dsc[id];
}

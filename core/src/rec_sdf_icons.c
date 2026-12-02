/* SPDX-License-Identifier: Apache-2.0
 * rec_sdf_icons.c - `16x` (4x4 Subpixel) Analytical SDF Vector Renderer.
 */
#include "rec_sdf_icons.h"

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

/* Official UniOHOS Logo (`viewBox 0 0 1024 1024`):
 *   - Upper ring: `circle(cx=512, cy=442, r=192, stroke-width=72)`
 *   - Lower cradle arc: `arc(cx=512, cy=442, r=316, 36 deg..144 deg, sw=72, round cap, #0A59F7)` */
static pm_rgba_t sample_official_uniohos_logo(float sx, float sy,
                                              float box_x, float box_y, float box_sz,
                                              uint32_t ring_rgb24, pm_rgba_t base) {
    float scale = 1024.0f / box_sz;
    float vx = (sx - box_x) * scale;
    float vy = (sy - box_y) * scale;

    float d_ring_px = sd_ring(vx, vy, 512.0f, 442.0f, 192.0f, 36.0f) / scale;
    float d_arc_px  = sd_arc_round(vx, vy, 512.0f, 442.0f, 316.0f,
                                   (float)(0.5 * M_PI), (float)(0.3 * M_PI), 36.0f) / scale;

    if (d_ring_px <= 0.0f) {
        base = pm_over(base, pm_from_hex(ring_rgb24, 1.0f));
    }
    if (d_arc_px <= 0.0f) {
        base = pm_over(base, pm_from_hex(0x0A59F7U, 1.0f));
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
                               int w, int h, int dark, int batt_pct) {
    pm_rgba_t col = pm_zero();

    if (id == REC_ICON_BRAND_HALO) {
        float cx = 108.0f, cy = 108.0f;
        float dist = sqrtf((x - cx) * (x - cx) + (y - cy) * (y - cy));
        if (dist < 107.0f) {
            float t = clampf01(1.0f - (dist / 107.0f));
            float glow_a = (t * t) * (t * t) * (dark ? 0.24f : 0.14f);
            col = pm_over(col, pm_from_hex(0x0A59F7U, glow_a));
        }
        float d_disc = dist - 88.0f;
        if (d_disc <= 0.0f) {
            uint32_t disc_bg = dark ? 0x151922U : 0xFFFFFFU;
            col = pm_over(col, pm_from_hex(disc_bg, 1.0f));
            if (d_disc >= -1.4f) {
                uint32_t rim_hex = dark ? 0xFFFFFFU : 0x0A59F7U;
                float rim_a = dark ? 0.11f : 0.12f;
                col = pm_over(col, pm_from_hex(rim_hex, rim_a));
            }
        }
        uint32_t ring_col = dark ? 0xFFFFFFU : 0x182431U;
        col = sample_official_uniohos_logo(x, y, 36.0f, 36.0f, 144.0f, ring_col, col);
        return col;
    }

    if (id == REC_ICON_BRAND_LOCK) {
        float cx = 84.0f, cy = 84.0f;
        float d_disc = sd_circle(x, y, cx, cy, 74.0f);
        if (d_disc <= 0.0f) {
            uint32_t disc_bg = dark ? 0x182030U : 0xFFFFFFU;
            col = pm_over(col, pm_from_hex(disc_bg, dark ? 0.85f : 0.94f));
            if (d_disc >= -1.5f) {
                col = pm_over(col, pm_from_hex(dark ? 0xFFFFFFU : 0x0A59F7U, 0.14f));
            }
        }
        uint32_t ring_col = dark ? 0xFFFFFFU : 0x182431U;
        col = sample_official_uniohos_logo(x, y, 24.0f, 24.0f, 120.0f, ring_col, col);
        return col;
    }

    if (id == REC_ICON_PULSE_FB) {
        /* 168x168 glowing Fastbootd center emblem */
        float cx = 84.0f, cy = 84.0f;
        float dist = sqrtf((x - cx) * (x - cx) + (y - cy) * (y - cy));
        if (dist < 82.0f) {
            float t = clampf01(1.0f - (dist / 82.0f));
            col = pm_over(col, pm_from_hex(0x0A59F7U, (t * t) * (dark ? 0.34f : 0.20f)));
        }
        if (dist <= 58.0f) {
            col = pm_over(col, pm_from_hex(0x0A59F7U, 1.0f));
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

        uint32_t bg_hex = 0x0A59F7U;
        float bg_opa = 0.15f;
        uint32_t fg_hex = 0x0A59F7U;

        switch (id) {
            case REC_ICON_TILE_REBOOT:
                bg_hex = 0xFFFFFFU; bg_opa = 0.20f; fg_hex = 0xFFFFFFU;
                break;
            case REC_ICON_TILE_UPDATE:
                bg_hex = dark ? 0x3B82F6U : 0x0A59F7U;
                bg_opa = dark ? 0.19f : 0.12f;
                fg_hex = dark ? 0x5498FFU : 0x0A59F7U;
                break;
            case REC_ICON_TILE_BKFLASH:
                bg_hex = 0x6366F1U;
                bg_opa = dark ? 0.20f : 0.12f;
                fg_hex = dark ? 0x818CF8U : 0x4F46E5U;
                break;
            case REC_ICON_TILE_WIPE:
                bg_hex = 0xE84026U;
                bg_opa = dark ? 0.19f : 0.11f;
                fg_hex = dark ? 0xFF6B57U : 0xE84026U;
                break;
            case REC_ICON_ROW_MOUNT:
                bg_hex = 0x00A870U;
                bg_opa = dark ? 0.19f : 0.12f;
                fg_hex = dark ? 0x34D399U : 0x00A870U;
                break;
            case REC_ICON_ROW_FILEMGR:
                bg_hex = 0xF59E0BU;
                bg_opa = dark ? 0.20f : 0.13f;
                fg_hex = dark ? 0xFBBF24U : 0xD97706U;
                break;
            case REC_ICON_ROW_TERMINAL:
                bg_hex = 0x8B5CF6U;
                bg_opa = dark ? 0.20f : 0.12f;
                fg_hex = dark ? 0xA78BFAU : 0x7C3AEDU;
                break;
            case REC_ICON_ROW_WIFI:
                bg_hex = 0x0A59F7U;
                bg_opa = dark ? 0.22f : 0.12f;
                fg_hex = dark ? 0x60A5FAU : 0x0A59F7U;
                break;
            case REC_ICON_ROW_ADVANCED:
                bg_hex = 0x0EA5E9U;
                bg_opa = dark ? 0.19f : 0.12f;
                fg_hex = dark ? 0x38BDF8U : 0x0284C7U;
                break;
            case REC_ICON_ROW_SETTINGS:
            default:
                bg_hex = 0x64748BU;
                bg_opa = dark ? 0.22f : 0.12f;
                fg_hex = dark ? 0xCBD5E1U : 0x475569U;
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
        if (d <= 0.0f) col = pm_from_hex(0xFBBF24U, 1.0f);
        return col;
    }

    if (id == REC_ICON_MOON) {
        float outer = sd_circle(x, y, 22.5f, 22.0f, 13.5f);
        float cut   = sd_circle(x, y, 28.5f, 17.0f, 11.8f);
        if (maxf_s(outer, -cut) <= 0.0f) {
            col = pm_from_hex(0x182431U, 1.0f);
        }
        return col;
    }

    if (id == REC_ICON_LANG) {
        uint32_t fg = dark ? 0xE2E8F0U : 0x182431U;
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
        uint32_t frame_col = dark ? 0xCBD5E1U : 0x334155U;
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
            uint32_t fcol = (pct <= 20) ? 0xEF4444U : (dark ? 0x34D399U : 0x00A870U);
            col = pm_over(col, pm_from_hex(fcol, 1.0f));
        }
        return col;
    }

    if (id == REC_ICON_CHEVRON_R) {
        uint32_t fg = dark ? 0x64748BU : 0x94A3B8U;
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
        uint32_t fg = dark ? 0x4C8DFFU : 0x0A59F7U;
        float d = sd_segment(x, y, 25.0f, 7.0f, 13.0f, 23.5f, 2.3f);
        d = minf_s(d, sd_segment(x, y, 13.0f, 23.5f, 23.5f, 23.5f, 2.3f));
        d = minf_s(d, sd_segment(x, y, 23.5f, 23.5f, 19.0f, 37.0f, 2.3f));
        d = minf_s(d, sd_segment(x, y, 19.0f, 37.0f, 31.0f, 20.5f, 2.3f));
        d = minf_s(d, sd_segment(x, y, 31.0f, 20.5f, 20.5f, 20.5f, 2.3f));
        if (d <= 0.0f) col = pm_from_hex(fg, 1.0f);
        return col;
    }

    if (id == REC_ICON_POWER) {
        uint32_t fg = dark ? 0xFF6B57U : 0xE84026U;
        float arc  = sd_arc_round(x, y, 22.0f, 23.5f, 12.5f,
                                  (float)(0.5 * M_PI), (float)(0.74 * M_PI), 2.3f);
        float stem = sd_segment(x, y, 22.0f, 7.5f, 22.0f, 21.5f, 2.4f);
        if (minf_s(arc, stem) <= 0.0f) col = pm_from_hex(fg, 1.0f);
        return col;
    }

    if (id == REC_ICON_CHECK) {
        /* 44x44 Blue Circle + White Checkmark for Radio Modals */
        float c = sd_circle(x, y, 22.0f, 22.0f, 19.0f);
        if (c <= 0.0f) {
            col = pm_over(col, pm_from_hex(0x0A59F7U, 1.0f));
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
        uint32_t fg = dark ? 0xFBBF24U : 0xD97706U;
        if (sd_folder_glyph(x / s, y / s) <= 0.0f) {
            col = pm_from_hex(fg, 1.0f);
        }
        return col;
    }

    if (id == REC_ICON_FILE_PKG) {
        /* 48x48 Package / Image document icon for File Manager file rows */
        float s = 48.0f / 100.0f;
        float lx = x / s, ly = y / s;
        uint32_t fg = dark ? 0x60A5FAU : 0x0A59F7U;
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
        uint32_t fg = dark ? 0xE5EAF3U : 0x1A1D24U;
        float a1 = sd_segment(x, y, 35.0f, 12.0f, 19.0f, 28.0f, 3.1f);
        float a2 = sd_segment(x, y, 19.0f, 28.0f, 35.0f, 44.0f, 3.1f);
        if (minf_s(a1, a2) <= 0.0f) {
            col = pm_from_hex(fg, 1.0f);
        }
        return col;
    }

    if (id == REC_ICON_NAV_HOME) {
        /* 56x56 Crisp minimalist circular ring Home icon for bottom navigation bar */
        uint32_t fg = dark ? 0xE5EAF3U : 0x1A1D24U;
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

    uint32_t *dst = atlas->pixels[id];
    for (int py = 0; py < h; ++py) {
        for (int px = 0; px < w; ++px) {
            pm_rgba_t acc = pm_zero();
            for (int sy = 0; sy < 4; ++sy) {
                float fy = (float)py + ((float)sy + 0.5f) * 0.25f;
                for (int sx = 0; sx < 4; ++sx) {
                    float fx = (float)px + ((float)sx + 0.5f) * 0.25f;
                    pm_rgba_t s = eval_subpixel(id, fx, fy, w, h, dark, batt_pct);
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

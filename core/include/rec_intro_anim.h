/* SPDX-License-Identifier: Apache-2.0
 * rec_intro_anim.h - True `120fps` (`8.33ms` Step, `4.00s` Total)
 * PaeoniaOS Recovery R-B1 Option C Pure-C11 Renderer:
 *   - 143-frame Flow 1:1 bloom vector rasterizer (evenodd, adaptive 16x / 8x Y SSAA)
 *   - 3-channel static peony SDF (#D62846 / #F38FA3 / #23644C)
 *   - Noto Sans OFL 15-glyph SDF wordmarks ("PaeoniaOS" + "Recovery")
 *   - Strict zero-L1-sheen calm hold (2770..3200ms, max_diff == 0)
 *   - E2 optical defocus exit (3200..3650ms) to pure #000000 + UI fade (3650..4000ms)
 *
 * Public export wordmark SDF baked reproducibly from Noto Sans (SIL Open Font License 1.1).
 */
#ifndef PAEONIAOS_REC_INTRO_ANIM_H
#define PAEONIAOS_REC_INTRO_ANIM_H

#include <stdint.h>

#define REC_INTRO_DURATION_MS   4000U      /* 3.20s R-B1 + 0.45s E2 exit + 0.35s UI fade */
#define REC_INTRO_DURATION_US   4000000ULL /* 4.00s in microseconds */
#define REC_INTRO_FRAME_NS      8333333L   /* 120.0 fps */

typedef struct rec_intro_pool rec_intro_pool_t;

/* Reusable worker pool (max_threads==0 auto-detects online CPUs up to 10). */
rec_intro_pool_t *rec_intro_pool_create(uint32_t max_threads);
void rec_intro_pool_destroy(rec_intro_pool_t *pool);

/* Render one frame into `dst_fb` (1440x3200 XRGB8888).
 * Only rows `[clear_y0..clear_y1]` are cleared to `#000000` in Phase 1
 * (pass `0, 3199` for a full-frame clear). Returns the exact non-black row band
 * `[out_dirty_y0..out_dirty_y1]` written on this frame.
 * Bit-identical across single-threaded (`pool==NULL`) and multi-threaded runs. */
void rec_intro_render_frame_mt_us(rec_intro_pool_t *pool,
                                  uint32_t *dst_fb,
                                  const uint32_t *home_ref_fb,
                                  uint64_t elapsed_us,
                                  int32_t clear_y0,
                                  int32_t clear_y1,
                                  int32_t *out_dirty_y0,
                                  int32_t *out_dirty_y1);

void rec_intro_render_frame_mt(rec_intro_pool_t *pool,
                               uint32_t *dst_fb,
                               const uint32_t *home_ref_fb,
                               uint32_t elapsed_ms,
                               int32_t clear_y0,
                               int32_t clear_y1,
                               int32_t *out_dirty_y0,
                               int32_t *out_dirty_y1);

void rec_intro_render_frame(uint32_t *dst_fb,
                            const uint32_t *home_ref_fb,
                            uint32_t elapsed_ms);

/* Shared read-only accessor for the single LZ4-decoded 3-channel peony SDF
 * (Ch0 Crimson #D62846, Ch1 Blush #F38FA3, Ch2 Jade #23644C). Zero extra .rodata. */
const uint8_t *rec_intro_get_icon_sdf_planes(int *out_w, int *out_h, float *out_spread,
                                               float *out_x0, float *out_y0,
                                               float *out_x1, float *out_y1);

#endif

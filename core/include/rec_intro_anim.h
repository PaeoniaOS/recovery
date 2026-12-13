/* SPDX-License-Identifier: Apache-2.0
 * rec_intro_anim.h - True `120fps` (`8.33ms` Step, `4.00s` @ `0.65x` Plan C)
 * Multi-Threaded 1:1 Port of `uniohos_scene.c` + `uniohos_shader.h` ("star_wake",
 * HARMONY, zoom=0.446, 360px boot_logo-matched & dual-axis centered) with Pure-White "UniOHOS" + "Recovery" SDF Wordmarks and
 * Two-Phase Zero-Ghosting Pure-#000000 Optical Dissolution into Recovery UI.
 */
#ifndef UNIOHOS_REC_INTRO_ANIM_H
#define UNIOHOS_REC_INTRO_ANIM_H

#include <stdint.h>

#define REC_INTRO_DURATION_MS   4000U    /* 1:1 0.65x story_t parity + 0.45s exit + 0.35s UI fade */
#define REC_INTRO_FRAME_NS      8333333L /* 120.0 fps */

typedef struct rec_intro_pool rec_intro_pool_t;

/* Reusable worker pool (max_threads==0 auto-detects online CPUs up to 8). */
rec_intro_pool_t *rec_intro_pool_create(uint32_t max_threads);
void rec_intro_pool_destroy(rec_intro_pool_t *pool);

/* Render one frame into `dst_fb` (1440x3200 XRGB8888).
 * Only rows `[clear_y0..clear_y1]` are cleared to `#000000` in Phase 1
 * (pass `0, 3199` for a full-frame clear). Returns the exact non-black row band
 * `[out_dirty_y0..out_dirty_y1]` written on this frame.
 * Bit-identical across single-threaded (`pool==NULL`) and multi-threaded runs. */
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

#endif

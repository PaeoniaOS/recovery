/* SPDX-License-Identifier: Apache-2.0
 * rec_screen_guard.h - Idle Auto-Blank (Default 30s) + Double-Tap to Wake (DT2W)
 * + Awake Slide-to-Unlock (`>= 75%` travel or `1.2s` Power Hold) Anti-Misfire FSM.
 */
#ifndef PAEONIAOS_REC_SCREEN_GUARD_H
#define PAEONIAOS_REC_SCREEN_GUARD_H

#include <stdint.h>

#define REC_SLEEP_DEFAULT_MS       30000U  /* 30s default idle timeout */
#define REC_LOCK_IDLE_REBLANK_MS   15000U  /* 15s idle on lockscreen re-blanks */

#define REC_DT2W_MIN_INTERVAL_MS   80ULL
#define REC_DT2W_MAX_INTERVAL_MS   380ULL
#define REC_DT2W_MAX_DIST_PX       160

#define REC_SLIDE_UNLOCK_PERMILLE  580     /* >= 58.0% travel unlocks effortlessly */
#define REC_POWER_HOLD_UNLOCK_MS   1200ULL /* 1.2s continuous power hold unlocks */

/* Full-screen Left / Right Edge-Swipe Back Gesture (1440x3200 space) */
#define REC_EDGE_BACK_ZONE_PX      44      /* Left [0..44] or Right [1396..1440] edge strip */
#define REC_EDGE_BACK_Y_MIN        220     /* Clear top status bar */
#define REC_EDGE_BACK_Y_MAX        2980    /* Clear bottom 3-key navigation bar */
#define REC_EDGE_BACK_MIN_DX       110     /* Inward horizontal swipe threshold */

typedef enum {
    REC_SCR_ACTIVE_UNLOCKED = 0,
    REC_SCR_BLANKED_LOCKED  = 1,
    REC_SCR_AWAKE_LOCKED    = 2
} rec_screen_state_t;

typedef enum {
    REC_GUARD_EV_NONE            = 0,
    REC_GUARD_EV_BLANKED         = 1, /* Transitioned to BLANKED_LOCKED (set BRI=0) */
    REC_GUARD_EV_WOKE_LOCKED     = 2, /* Transitioned to AWAKE_LOCKED (restore BRI, show lock overlay) */
    REC_GUARD_EV_UNLOCKED        = 3, /* Transitioned to ACTIVE_UNLOCKED (play unlock haptic, hide overlay) */
    REC_GUARD_EV_SLIDE_PROGRESS  = 4, /* Slider knob position updated */
    REC_GUARD_EV_EDGE_BACK       = 5, /* Left or right full-screen edge-swipe back gesture triggered */
    REC_GUARD_EV_EDGE_PROGRESS   = 6  /* Edge-swipe back indicator progress/position updated (120fps) */
} rec_guard_event_t;

typedef struct {
    rec_screen_state_t state;
    uint32_t timeout_ms;          /* 15000, 30000, 60000, 120000, 300000, or 0 (Never) */
    int task_inhibit;             /* >0 while Sideload / Flash / Wipe / Backup runs */
    uint8_t saved_brightness_pct; /* 25, 50, 75, 100 */

    uint64_t last_activity_ms;

    /* DT2W tap tracker while BLANKED_LOCKED */
    int has_first_tap;
    uint64_t first_tap_ms;
    int32_t first_tap_x;
    int32_t first_tap_y;
    int blank_touch_down;

    /* Slide-to-Unlock track geometry & drag state (1440x3200 space) */
    int32_t track_x;
    int32_t track_y;
    int32_t track_w;
    int32_t track_h;
    int32_t knob_w;
    int dragging_slider;
    int32_t drag_start_x;
    int32_t slide_permille;       /* 0..1000 */

    /* Anti-misfire swallow until finger lifts after unlock/wake/edge-back */
    int swallow_until_release;

    /* Left/right edge-swipe back gesture tracker while ACTIVE_UNLOCKED */
    int edge_back_enabled;        /* 1 = allow edge-back + indicator (subpages/sheets), 0 = disabled (Home/PIN lock) */
    int active_touch_down;
    int edge_tracking;            /* 0 = none, 1 = left edge, 2 = right edge */
    int edge_side;                /* Visible indicator side: 0 = hidden, 1 = left, 2 = right */
    int32_t edge_start_x;
    int32_t edge_start_y;
    int32_t edge_cur_y;           /* Clamped vertical center of edge bubble */
    int32_t edge_permille;        /* 0..1000 pull progress (1000 = threshold reached, ready on lift) */
    int edge_ready_tick_pending;  /* 1 = crossed threshold once; fire crisp micro-haptic */

    /* Power key press/hold tracker */
    int power_key_down;
    int power_woke_this_press;
    uint64_t power_down_ms;
} rec_screen_guard_t;

void rec_screen_guard_init(rec_screen_guard_t *g, uint64_t now_ms);

void rec_screen_guard_set_timeout_ms(rec_screen_guard_t *g, uint32_t timeout_ms, uint64_t now_ms);
void rec_screen_guard_set_task_inhibit(rec_screen_guard_t *g, int active, uint64_t now_ms);
void rec_screen_guard_set_track_rect(rec_screen_guard_t *g,
                                     int32_t x, int32_t y, int32_t w, int32_t h, int32_t knob_w);

/* Advance timers (idle blanking & 1.2s power-key hold unlock) */
rec_guard_event_t rec_screen_guard_tick(rec_screen_guard_t *g, uint64_t now_ms);

/* Feed touch state (`pressed` 0/1 at screen coordinates `x, y`).
 * Writes filtered pointer coordinates/state for LVGL into `out_lv_x/y/pressed`
 * (always `pressed=0` unless `state == REC_SCR_ACTIVE_UNLOCKED` and not swallowing!). */
rec_guard_event_t rec_screen_guard_feed_touch(rec_screen_guard_t *g,
                                              int32_t x, int32_t y, int pressed,
                                              uint64_t now_ms,
                                              int32_t *out_lv_x,
                                              int32_t *out_lv_y,
                                              int *out_lv_pressed);

/* Feed physical key event (`key_code`: 116=KEY_POWER, 143=KEY_WAKEUP, 114/115=Vol; `pressed`: 1/0).
 * Sets `*out_pass_to_ui = 1` only when unlocked so locked/blanked presses never misfire menus. */
rec_guard_event_t rec_screen_guard_feed_key(rec_screen_guard_t *g,
                                            uint16_t key_code, int pressed,
                                            uint64_t now_ms,
                                            int *out_pass_to_ui);

#endif

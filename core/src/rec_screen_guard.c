/* SPDX-License-Identifier: Apache-2.0
 * rec_screen_guard.c - Deterministic Screen Timeout, DT2W & Slide-to-Unlock FSM.
 */
#include "rec_screen_guard.h"

#include <string.h>

#define KEY_VOLUMEDOWN_CODE  114U
#define KEY_VOLUMEUP_CODE    115U
#define KEY_POWER_CODE       116U
#define KEY_WAKEUP_CODE      143U

void rec_screen_guard_init(rec_screen_guard_t *g, uint64_t now_ms) {
    if (!g) return;
    memset(g, 0, sizeof(*g));
    g->state = REC_SCR_ACTIVE_UNLOCKED;
    g->timeout_ms = REC_SLEEP_DEFAULT_MS;
    g->saved_brightness_pct = 50U;
    g->last_activity_ms = now_ms;
    g->edge_back_enabled = 1;

    /* Default bottom capsule track on 1440x3200: (160, 2660, 1120 x 184), knob 160 */
    g->track_x = 160;
    g->track_y = 2660;
    g->track_w = 1120;
    g->track_h = 184;
    g->knob_w  = 160;
}

void rec_screen_guard_set_timeout_ms(rec_screen_guard_t *g, uint32_t timeout_ms, uint64_t now_ms) {
    if (!g) return;
    if (timeout_ms != 0U && timeout_ms != 15000U && timeout_ms != 30000U &&
        timeout_ms != 60000U && timeout_ms != 120000U && timeout_ms != 300000U) {
        timeout_ms = REC_SLEEP_DEFAULT_MS;
    }
    g->timeout_ms = timeout_ms;
    g->last_activity_ms = now_ms;
}

void rec_screen_guard_set_task_inhibit(rec_screen_guard_t *g, int active, uint64_t now_ms) {
    if (!g) return;
    g->task_inhibit = active ? 1 : 0;
    g->last_activity_ms = now_ms;
}

void rec_screen_guard_set_track_rect(rec_screen_guard_t *g,
                                     int32_t x, int32_t y, int32_t w, int32_t h, int32_t knob_w) {
    if (!g || w <= knob_w || knob_w <= 0) return;
    g->track_x = x;
    g->track_y = y;
    g->track_w = w;
    g->track_h = h;
    g->knob_w  = knob_w;
}

rec_guard_event_t rec_screen_guard_tick(rec_screen_guard_t *g, uint64_t now_ms) {
    if (!g) return REC_GUARD_EV_NONE;

    /* 1. Check 1.2s Power-Key Hold Unlock while on AWAKE_LOCKED screen */
    if (g->state == REC_SCR_AWAKE_LOCKED && g->power_key_down &&
        now_ms >= g->power_down_ms &&
        (now_ms - g->power_down_ms) >= REC_POWER_HOLD_UNLOCK_MS) {
        g->state = REC_SCR_ACTIVE_UNLOCKED;
        g->slide_permille = 0;
        g->dragging_slider = 0;
        g->power_key_down = 0;
        g->last_activity_ms = now_ms;
        return REC_GUARD_EV_UNLOCKED;
    }

    /* 2. Task execution suspends auto-blanking */
    if (g->task_inhibit) {
        g->last_activity_ms = now_ms;
        return REC_GUARD_EV_NONE;
    }

    if (g->state == REC_SCR_ACTIVE_UNLOCKED) {
        if (g->timeout_ms > 0U && now_ms >= g->last_activity_ms &&
            (now_ms - g->last_activity_ms) >= (uint64_t)g->timeout_ms) {
            g->state = REC_SCR_BLANKED_LOCKED;
            g->has_first_tap = 0;
            g->blank_touch_down = 0;
            g->dragging_slider = 0;
            g->slide_permille = 0;
            g->edge_tracking = 0;
            g->edge_side = 0;
            g->edge_permille = 0;
            g->edge_ready_tick_pending = 0;
            return REC_GUARD_EV_BLANKED;
        }
    } else if (g->state == REC_SCR_AWAKE_LOCKED && !g->dragging_slider && !g->power_key_down) {
        uint32_t lock_to = (g->timeout_ms > 0U && g->timeout_ms < REC_LOCK_IDLE_REBLANK_MS)
                               ? g->timeout_ms
                               : REC_LOCK_IDLE_REBLANK_MS;
        if (now_ms >= g->last_activity_ms &&
            (now_ms - g->last_activity_ms) >= (uint64_t)lock_to) {
            g->state = REC_SCR_BLANKED_LOCKED;
            g->has_first_tap = 0;
            g->blank_touch_down = 0;
            g->slide_permille = 0;
            return REC_GUARD_EV_BLANKED;
        }
    }
    return REC_GUARD_EV_NONE;
}

rec_guard_event_t rec_screen_guard_feed_touch(rec_screen_guard_t *g,
                                              int32_t x, int32_t y, int pressed,
                                              uint64_t now_ms,
                                              int32_t *out_lv_x,
                                              int32_t *out_lv_y,
                                              int *out_lv_pressed) {
    if (out_lv_x) *out_lv_x = x;
    if (out_lv_y) *out_lv_y = y;
    if (out_lv_pressed) *out_lv_pressed = 0;
    if (!g) return REC_GUARD_EV_NONE;

    /* State 1: Screen is BLANKED_LOCKED -> run DT2W detector (80..380 ms, < 160 px) */
    if (g->state == REC_SCR_BLANKED_LOCKED) {
        if (pressed && !g->blank_touch_down) {
            g->blank_touch_down = 1;
            if (g->has_first_tap && now_ms >= g->first_tap_ms) {
                uint64_t dt = now_ms - g->first_tap_ms;
                int64_t dx = (int64_t)x - (int64_t)g->first_tap_x;
                int64_t dy = (int64_t)y - (int64_t)g->first_tap_y;
                int64_t dist2 = dx * dx + dy * dy;
                int64_t limit2 = (int64_t)REC_DT2W_MAX_DIST_PX * (int64_t)REC_DT2W_MAX_DIST_PX;
                if (dt >= REC_DT2W_MIN_INTERVAL_MS &&
                    dt <= REC_DT2W_MAX_INTERVAL_MS &&
                    dist2 < limit2) {
                    g->has_first_tap = 0;
                    g->state = REC_SCR_AWAKE_LOCKED;
                    g->slide_permille = 0;
                    g->dragging_slider = 0;
                    g->swallow_until_release = 1;
                    g->last_activity_ms = now_ms;
                    return REC_GUARD_EV_WOKE_LOCKED;
                }
            }
            g->has_first_tap = 1;
            g->first_tap_ms = now_ms;
            g->first_tap_x = x;
            g->first_tap_y = y;
        } else if (!pressed) {
            g->blank_touch_down = 0;
        }
        return REC_GUARD_EV_NONE;
    }

    /* State 2: Screen is AWAKE_LOCKED -> shield underlying UI & run Slide-to-Unlock */
    if (g->state == REC_SCR_AWAKE_LOCKED) {
        if (!pressed) {
            g->swallow_until_release = 0;
            if (g->dragging_slider) {
                g->dragging_slider = 0;
                if (g->slide_permille >= REC_SLIDE_UNLOCK_PERMILLE) {
                    g->slide_permille = 0;
                    g->state = REC_SCR_ACTIVE_UNLOCKED;
                    g->last_activity_ms = now_ms;
                    return REC_GUARD_EV_UNLOCKED;
                }
                if (g->slide_permille != 0) {
                    g->slide_permille = 0;
                    g->last_activity_ms = now_ms;
                    return REC_GUARD_EV_SLIDE_PROGRESS;
                }
            }
            return REC_GUARD_EV_NONE;
        }

        if (g->swallow_until_release) {
            return REC_GUARD_EV_NONE;
        }

        g->last_activity_ms = now_ms;
        int32_t max_travel = g->track_w - g->knob_w;
        if (max_travel <= 0) max_travel = 1;

        if (!g->dragging_slider) {
            /* Start drag anywhere on the left half of the slider track (generous touch pad) */
            int in_y = (y >= g->track_y - 80 && y <= g->track_y + g->track_h + 80);
            int in_left_x = (x >= g->track_x - 48 && x <= g->track_x + g->knob_w + 300);
            if (in_y && in_left_x) {
                g->dragging_slider = 1;
                g->drag_start_x = x;
                g->slide_permille = 0;
                return REC_GUARD_EV_SLIDE_PROGRESS;
            }
            return REC_GUARD_EV_NONE;
        }

        int32_t delta_x = x - g->drag_start_x;
        if (delta_x < 0) delta_x = 0;
        if (delta_x > max_travel) delta_x = max_travel;
        int32_t perm = (int32_t)(((int64_t)delta_x * 1000LL) / (int64_t)max_travel);
        if (perm >= REC_SLIDE_UNLOCK_PERMILLE) {
            /* Unlock immediately upon crossing >= 75% travel, swallow remainder of touch! */
            g->dragging_slider = 0;
            g->slide_permille = 0;
            g->state = REC_SCR_ACTIVE_UNLOCKED;
            g->swallow_until_release = 1;
            g->last_activity_ms = now_ms;
            return REC_GUARD_EV_UNLOCKED;
        }
        if (perm != g->slide_permille) {
            g->slide_permille = perm;
            return REC_GUARD_EV_SLIDE_PROGRESS;
        }
        return REC_GUARD_EV_NONE;
    }

    /* State 0: ACTIVE_UNLOCKED */
    if (g->swallow_until_release) {
        if (!pressed) {
            g->swallow_until_release = 0;
            g->active_touch_down = 0;
            g->edge_tracking = 0;
            g->edge_side = 0;
            g->edge_permille = 0;
            g->edge_ready_tick_pending = 0;
        }
        return REC_GUARD_EV_NONE;
    }

    if (pressed) {
        g->last_activity_ms = now_ms;
        if (!g->active_touch_down) {
            g->active_touch_down = 1;
            g->edge_tracking = 0;
            g->edge_side = 0;
            g->edge_permille = 0;
            g->edge_ready_tick_pending = 0;
            if (g->edge_back_enabled && y >= REC_EDGE_BACK_Y_MIN && y <= REC_EDGE_BACK_Y_MAX) {
                int32_t cy = y;
                if (cy < 340) cy = 340;
                if (cy > 2860) cy = 2860;
                if (x <= REC_EDGE_BACK_ZONE_PX) {
                    g->edge_tracking = 1;
                    g->edge_side = 1;
                    g->edge_start_x = x;
                    g->edge_start_y = y;
                    g->edge_cur_y = cy;
                    g->edge_permille = 60;
                    return REC_GUARD_EV_EDGE_PROGRESS;
                } else if (x >= (1440 - REC_EDGE_BACK_ZONE_PX)) {
                    g->edge_tracking = 2;
                    g->edge_side = 2;
                    g->edge_start_x = x;
                    g->edge_start_y = y;
                    g->edge_cur_y = cy;
                    g->edge_permille = 60;
                    return REC_GUARD_EV_EDGE_PROGRESS;
                }
            }
        } else if (g->edge_tracking != 0) {
            int32_t dx_in = (g->edge_tracking == 1) ? (x - g->edge_start_x) : (g->edge_start_x - x);
            int32_t dy = y - g->edge_start_y;
            if (dy < 0) dy = -dy;
            if (dy > 96 && dy > dx_in) {
                /* Vertical scroll near screen edge: cancel back gesture, hide indicator & hand over to LVGL */
                g->edge_tracking = 0;
                g->edge_side = 0;
                g->edge_permille = 0;
                g->edge_ready_tick_pending = 0;
                return REC_GUARD_EV_EDGE_PROGRESS;
            }
            int32_t clamped_dx = dx_in > 0 ? dx_in : 0;
            int32_t perm = (int32_t)(((int64_t)clamped_dx * 1000LL) / (int64_t)REC_EDGE_BACK_MIN_DX);
            if (perm < 60) perm = 60;
            if (perm > 1000) perm = 1000;
            if (dy > 0 && (clamped_dx * 10) < (dy * 14) && perm >= 1000) {
                perm = 920; /* Too diagonal: keep below ready threshold */
            }
            int32_t cy = y;
            if (cy < 340) cy = 340;
            if (cy > 2860) cy = 2860;
            if (perm >= 1000 && g->edge_permille < 1000) {
                g->edge_ready_tick_pending = 1;
            }
            int changed = (perm != g->edge_permille || cy != g->edge_cur_y);
            g->edge_permille = perm;
            g->edge_cur_y = cy;
            return changed ? REC_GUARD_EV_EDGE_PROGRESS : REC_GUARD_EV_NONE;
        }
    } else {
        g->active_touch_down = 0;
        if (g->edge_tracking != 0) {
            int fire = (g->edge_permille >= 1000) ? 1 : 0;
            g->edge_tracking = 0;
            g->edge_side = 0;
            g->edge_permille = 0;
            g->edge_ready_tick_pending = 0;
            return fire ? REC_GUARD_EV_EDGE_BACK : REC_GUARD_EV_EDGE_PROGRESS;
        }
    }

    if (out_lv_pressed) {
        *out_lv_pressed = pressed ? 1 : 0;
    }
    return REC_GUARD_EV_NONE;
}

rec_guard_event_t rec_screen_guard_feed_key(rec_screen_guard_t *g,
                                            uint16_t key_code, int pressed,
                                            uint64_t now_ms,
                                            int *out_pass_to_ui) {
    if (out_pass_to_ui) *out_pass_to_ui = 0;
    if (!g) return REC_GUARD_EV_NONE;

    if (g->state == REC_SCR_BLANKED_LOCKED) {
        if (pressed && (key_code == KEY_POWER_CODE || key_code == KEY_WAKEUP_CODE)) {
            g->state = REC_SCR_AWAKE_LOCKED;
            g->slide_permille = 0;
            g->dragging_slider = 0;
            g->has_first_tap = 0;
            g->last_activity_ms = now_ms;
            if (key_code == KEY_POWER_CODE) {
                g->power_key_down = 1;
                g->power_woke_this_press = 1;
                g->power_down_ms = now_ms;
            }
            return REC_GUARD_EV_WOKE_LOCKED;
        }
        return REC_GUARD_EV_NONE;
    }

    if (g->state == REC_SCR_AWAKE_LOCKED) {
        if (key_code == KEY_POWER_CODE) {
            if (pressed) {
                g->power_key_down = 1;
                g->power_woke_this_press = 0;
                g->power_down_ms = now_ms;
                g->last_activity_ms = now_ms;
            } else {
                int short_sleep = (g->power_key_down && !g->power_woke_this_press &&
                                   now_ms >= g->power_down_ms &&
                                   (now_ms - g->power_down_ms) < 500ULL);
                g->power_key_down = 0;
                g->power_woke_this_press = 0;
                if (short_sleep) {
                    g->state = REC_SCR_BLANKED_LOCKED;
                    g->slide_permille = 0;
                    return REC_GUARD_EV_BLANKED;
                }
            }
        }
        return REC_GUARD_EV_NONE;
    }

    /* ACTIVE_UNLOCKED */
    if (pressed) {
        g->last_activity_ms = now_ms;
        if (out_pass_to_ui &&
            (key_code == KEY_VOLUMEDOWN_CODE ||
             key_code == KEY_VOLUMEUP_CODE ||
             key_code == KEY_POWER_CODE)) {
            *out_pass_to_ui = 1;
        }
    }
    return REC_GUARD_EV_NONE;
}

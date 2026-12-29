/* SPDX-License-Identifier: Apache-2.0
 * rec_charger.h - Chipset-Agnostic OLED-Safe Off-Mode Charger State Machine
 * and Pure-C Anti-Burn-In Framebuffer Renderer for PaeoniaOS Recovery.
 *
 * Security & OLED Protection Contracts:
 *   1. Strict mode detection: CLI `--mode=charger` or safe fallback reading
 *      `/run/dijun_recovery_mode == "charger\n"` (rejects `..` path traversal,
 *      symlinks via O_NOFOLLOW, non-regular files, and oversized payloads).
 *   2. Pure `#000000` background (> 90% pure black pixels) + deterministic
 *      wake-cycle pixel shift to prevent OLED burn-in.
 *   3. Configurable auto-blank timer (default 10s, shrinkable to ms in tests)
 *      driving smooth backlight fade to BRI=0 and DRM/DPMS power-off.
 *   4. Three physical interactions:
 *        - Short Power press (< 2s): wake for 10s if blanked, or blank early if awake;
 *        - Long Power hold (>= 3s): trigger normal reboot to HarmonyOS (clear misc);
 *        - Cable unplug (`online == 0` continuously >= 3s): trigger safe power-off.
 *   5. Ultra-low-power sleep polling (`>= 2s` sysfs cadence while blanked) with
 *      instant key wakeup and zero fastbootd / HDC / wipe / data-mount exposure.
 */
#ifndef PAEONIAOS_REC_CHARGER_H
#define PAEONIAOS_REC_CHARGER_H

#include "rec_i18n.h"

#include <stddef.h>
#include <stdint.h>

#define REC_CHG_DEFAULT_MODE_FILE          "/run/dijun_recovery_mode"

#define REC_CHG_DEFAULT_SCREEN_TIMEOUT_MS  10000U  /* 10s OLED auto-blank */
#define REC_CHG_DEFAULT_SHORT_PRESS_MAX_MS 2000U   /* < 2s short power press */
#define REC_CHG_DEFAULT_LONG_REBOOT_MS     3000U   /* >= 3s long press -> reboot OS */
#define REC_CHG_DEFAULT_UNPLUG_POWEROFF_MS 3000U   /* >= 3s unplug debounce -> poweroff */
#define REC_CHG_DEFAULT_AWAKE_POLL_MS      500U    /* 500ms telemetry refresh while awake */
#define REC_CHG_DEFAULT_SLEEP_POLL_MS      2500U   /* >= 2s low-power poll while blanked */
#define REC_CHG_MIN_SLEEP_POLL_MS          2000U   /* Production floor for blanked sysfs poll */
#define REC_CHG_MIN_BOOT_CAPACITY_PCT      5       /* >= 5% battery required before long-press boot */
#define REC_CHG_VALID_TEMP_MIN_DECI_C      (-200)  /* -20.0 deg C raw battery/temp physical lower bound */
#define REC_CHG_VALID_TEMP_MAX_DECI_C      (800)   /* +80.0 deg C raw battery/temp physical upper bound */

/* Standard Linux evdev key codes (chipset-agnostic) */
#define REC_CHG_KEY_POWER                  116U
#define REC_CHG_KEY_WAKEUP                 143U

typedef enum {
    REC_CHG_SCR_BLANKED = 0,
    REC_CHG_SCR_AWAKE   = 1
} rec_chg_screen_state_t;

typedef enum {
    REC_CHG_ACT_NONE          = 0,
    REC_CHG_ACT_REBOOT_SYSTEM = 1, /* Clear misc & reboot(RB_AUTOBOOT) into HarmonyOS */
    REC_CHG_ACT_POWER_OFF     = 2  /* Safe reboot(RB_POWER_OFF) after unplug debounce */
} rec_chg_action_t;

typedef enum {
    REC_CHG_BOOT_BLOCK_NONE            = 0,
    REC_CHG_BOOT_BLOCK_NO_TELEMETRY    = 1,
    REC_CHG_BOOT_BLOCK_UNPLUGGED       = 2,
    REC_CHG_BOOT_BLOCK_LOW_BATTERY     = 3,
    REC_CHG_BOOT_BLOCK_TEMP_ABNORMAL   = 4,
    REC_CHG_BOOT_BLOCK_TEMP_UNKNOWN    = 5,
    REC_CHG_BOOT_BLOCK_MISC_CLEAR_FAIL = 6
} rec_chg_boot_block_reason_t;

typedef enum {
    REC_CHG_SPEED_NONE       = 0,
    REC_CHG_SPEED_NORMAL     = 1,
    REC_CHG_SPEED_FAST       = 2,
    REC_CHG_SPEED_SUPER_FAST = 3,
    REC_CHG_SPEED_WIRELESS   = 4,
    REC_CHG_SPEED_FULL       = 5
} rec_chg_speed_t;

/* Bitmask returned by FSM step functions */
#define REC_CHG_EV_NONE             0U
#define REC_CHG_EV_SCREEN_WOKE      (1U << 0)
#define REC_CHG_EV_SCREEN_BLANKED   (1U << 1)
#define REC_CHG_EV_REDRAW_NEEDED    (1U << 2)
#define REC_CHG_EV_ACTION_TRIGGERED (1U << 3)

typedef struct {
    uint32_t screen_timeout_ms;
    uint32_t power_short_max_ms;
    uint32_t power_long_reboot_ms;
    uint32_t unplug_poweroff_ms;
    uint32_t awake_poll_ms;
    uint32_t sleep_poll_ms;
} rec_charger_config_t;

typedef struct {
    int online_valid;        /* 1 if at least one online sysfs source was readable */
    int charger_online;      /* 1 if wired USB/AC or wireless charger is online */
    int usb_online;          /* 1 if wired USB/AC is online */
    int wireless_online;     /* 1 if wireless pad is online */

    int capacity_valid;      /* 1 if raw battery capacity was strictly within [0, 100] */
    int capacity_pct;        /* Valid battery percentage in [0, 100] when capacity_valid == 1 */

    int power_valid;         /* 1 if live charging wattage is valid */
    int power_mw;            /* Non-negative charging power in mW (0..240000) */
    int voltage_mv;          /* Battery voltage in mV */
    int current_ma;          /* Battery current in mA */

    int temp_valid;          /* 1 if raw battery temperature (0.1 deg C) is within [-200, 800] */
    int batt_temp_deci_c;    /* 0.1 deg C (valid range [-200, 800]) */
    int temp_abnormal;       /* 1 if overheat (>= 48.0 C) or freezing (<= 0.0 C) */

    int is_full;             /* 1 if status == Full or (capacity == 100 && online) */
    rec_chg_speed_t speed;
} rec_charger_telemetry_t;

typedef struct {
    rec_charger_config_t cfg;
    rec_charger_telemetry_t tel;
    int has_telemetry;

    rec_chg_screen_state_t screen_state;
    rec_chg_action_t pending_action;

    uint64_t screen_awake_since_ms;
    uint64_t last_sysfs_poll_ms;
    uint32_t wake_count;

    /* Power key press/hold tracker */
    int power_key_down;
    int power_started_awake;
    uint64_t power_down_ms;

    /* Unplug continuous debounce tracker */
    int unplug_debouncing;
    uint64_t unplug_start_ms;

    /* Last safety block reason when long-press boot was refused */
    rec_chg_boot_block_reason_t last_boot_block_reason;
} rec_charger_fsm_t;

typedef struct {
    uint64_t total_pixels;
    uint64_t pure_black_pixels;
    uint64_t lit_pixels;
    uint32_t black_ratio_permille; /* 0..1000 (OLED safe contract: >= 900) */
    uint32_t frame_crc32;
    int32_t shift_dx;
    int32_t shift_dy;
} rec_charger_render_stats_t;

/* Safely read a single-line mode token from `mode_file_path`.
 * Rejects relative paths, `..` traversal components, symlinked parent dirs,
 * symlinked target files (`O_NOFOLLOW`), non-regular files (FIFOs/devices),
 * files > 256 bytes, and embedded NUL bytes.
 * Returns 0 on success (trimmed token in `out_buf`), < 0 on rejection/error. */
int rec_charger_read_mode_file_safe(const char *mode_file_path,
                                    char *out_buf, size_t out_cap);

/* Determine whether off-mode charger UI should be entered:
 *   1. CLI `--mode=charger` or `--mode charger` -> 1
 *   2. Explicit non-charger CLI `--mode=<other>` -> 0 (overrides mode file)
 *   3. Safe fallback read of `mode_file_path` (default `/run/dijun_recovery_mode`)
 *      exact match `"charger"` (with optional trailing `\n` / `\r\n`) -> 1
 *   4. Otherwise -> 0 (normal Recovery behavior preserved 100%). */
int rec_charger_detect_mode(int argc, char **argv, const char *mode_file_path);

void rec_charger_config_default(rec_charger_config_t *cfg);
void rec_charger_sanitize_telemetry(rec_charger_telemetry_t *tel);

void rec_charger_fsm_init(rec_charger_fsm_t *fsm,
                          const rec_charger_config_t *cfg,
                          uint64_t now_ms);

uint32_t rec_charger_fsm_update_telemetry(rec_charger_fsm_t *fsm,
                                          const rec_charger_telemetry_t *raw_tel,
                                          uint64_t now_ms);

uint32_t rec_charger_fsm_on_key(rec_charger_fsm_t *fsm,
                                uint16_t key_code,
                                int pressed,
                                uint64_t now_ms);

uint32_t rec_charger_fsm_tick(rec_charger_fsm_t *fsm, uint64_t now_ms);

/* Unified safety check for long-press Power boot in off-mode charger:
 * enforces live telemetry, active charger online (not unplug-debouncing),
 * valid & safe temperature, and >= REC_CHG_MIN_BOOT_CAPACITY_PCT battery. */
rec_chg_boot_block_reason_t rec_charger_fsm_boot_block_reason(const rec_charger_fsm_t *fsm);
int rec_charger_fsm_can_boot(const rec_charger_fsm_t *fsm);

/* Returns optimal poll() sleep timeout in ms:
 *   - Blanked steady state: >= sleep_poll_ms (default 2500ms)
 *   - Active key hold / unplug debounce / awake: tight bounded interval. */
uint32_t rec_charger_fsm_next_wait_ms(const rec_charger_fsm_t *fsm, uint64_t now_ms);

int rec_charger_fsm_should_poll_sysfs(const rec_charger_fsm_t *fsm, uint64_t now_ms);
void rec_charger_fsm_mark_sysfs_polled(rec_charger_fsm_t *fsm, uint64_t now_ms);

/* Deterministic anti-burn-in pixel shift offset for `wake_count` scaled to `fb_w x fb_h`. */
void rec_charger_burnin_offset(uint32_t wake_count,
                               uint32_t fb_w, uint32_t fb_h,
                               int32_t *out_dx, int32_t *out_dy);

/* Bilingual primary status label for current charger state (UTF-8, zero U+00B7). */
const char *rec_charger_status_text(rec_lang_t lang, const rec_charger_fsm_t *fsm);

/* Verify every codepoint in a UTF-8 string exists in the built-in pure-C glyph table. */
int rec_charger_has_all_glyphs(const char *utf8_text);

/* Pure-C, zero-dependency, thread-safe OLED charger frame renderer (`XRGB8888`).
 * Clears entire framebuffer to pure `#000000` and draws centered PaeoniaOS Recovery
 * charging ring, percentage, icon, bilingual status, wattage/temp, and burn-in shift.
 * Returns 0 on success, < 0 on invalid arguments. */
int rec_charger_render_frame(uint32_t *fb_xrgb,
                             uint32_t fb_w, uint32_t fb_h,
                             const rec_charger_fsm_t *fsm,
                             rec_lang_t lang,
                             uint64_t now_ms,
                             rec_charger_render_stats_t *out_stats);

#endif

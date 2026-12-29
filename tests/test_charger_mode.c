/* SPDX-License-Identifier: Apache-2.0
 * test_charger_mode.c - Comprehensive 3-Mode Host & Red-Team Unit Tests
 * for PaeoniaOS Recovery `--mode=charger` OLED Off-Mode Charger Core (`10B.6`).
 *
 * Covers:
 *   1. `--mode=charger`, `--mode charger`, explicit non-charger CLI override,
 *      `/run/dijun_recovery_mode == "charger\n"` fallback, `..` traversal,
 *      leaf & directory symlinks, FIFO non-blocking rejection, oversized/NUL payloads;
 *   2. 10s auto-blank (and shrinkable ms timeout) driving BRI=0 + DPMS off;
 *   3. Short power press (< 2s) wake from blank & early blank from awake;
 *   4. 2.5s release deadzone (no accidental reboot), >= 3s long press reboot,
 *      key-repeat immunity, and hold-inhibited auto-blank;
 *   5. Unplug >= 3s continuous debounce -> poweroff, 1s reconnect bounce cancel,
 *      wireless online persistence, and missing sysfs fail-safe;
 *   6. Sleep-state low-power sysfs throttling (>= 2s cadence);
 *   7. Extreme capacity clamping (-5 -> 0, 105 -> 100), abnormal temp, missing sysfs;
 *   8. Pure-C 1440x3200 OLED render: pure-black ratio > 90%, bilingual ZH/EN
 *      100% glyph coverage, anti-burn-in wake shift, and TSan 4-thread race check;
 *   9. Strict fd_delta == 0 file descriptor leak audit.
 */
#define _GNU_SOURCE
#include "rec_charger.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static int g_pass = 0;
static int g_fail = 0;

#define CHECK(cond, msg) do {                                   \
    if (cond) {                                                 \
        g_pass++;                                               \
    } else {                                                    \
        g_fail++;                                               \
        fprintf(stderr, "  [FAIL] %s (line %d)\n", msg, __LINE__); \
    }                                                           \
} while (0)

static int count_open_fds(void) {
    DIR *d = opendir("/proc/self/fd");
    if (!d) return -1;
    int cnt = 0;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (de->d_name[0] == '.') continue;
        cnt++;
    }
    closedir(d);
    return cnt;
}

static int write_raw_file(const char *path, const void *data, size_t len) {
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    if (fd < 0) return -1;
    ssize_t w = (len > 0U) ? write(fd, data, len) : 0;
    close(fd);
    return (w == (ssize_t)len) ? 0 : -1;
}

static void test_mode_detection_and_security(const char *td) {
    char run_dir[512], mode_p[640], real_chg[640], sym_leaf[640], sym_dir[640], sym_nested[640];
    char fifo_p[640], big_p[640], nul_p[640], trav_p[640], multi_p[640];
    snprintf(run_dir, sizeof(run_dir), "%s/run", td);
    CHECK(mkdir(run_dir, 0755) == 0, "mkdir mock /run");

    snprintf(mode_p, sizeof(mode_p), "%s/dijun_recovery_mode", run_dir);
    CHECK(write_raw_file(mode_p, "charger\n", 8U) == 0, "write charger mode file");

    /* 1. CLI detection & precedence */
    {
        char *a1[] = { (char *)"dijun-recovery", (char *)"--mode=charger", NULL };
        CHECK(rec_charger_detect_mode(2, a1, "/nonexistent/mode") == 1,
              "CLI --mode=charger enables charger mode even without mode file");

        char *a2[] = { (char *)"/sbin/dijun-recovery", (char *)"--mode", (char *)"charger", NULL };
        CHECK(rec_charger_detect_mode(3, a2, "/nonexistent/mode") == 1,
              "CLI --mode charger enables charger mode");

        char *a3[] = { (char *)"dijun-recovery", (char *)"--mode=ui", NULL };
        CHECK(rec_charger_detect_mode(2, a3, mode_p) == 0,
              "explicit --mode=ui overrides charger mode file");

        char *a4[] = { (char *)"dijun-recovery", (char *)"--mode=fastbootd", NULL };
        CHECK(rec_charger_detect_mode(2, a4, mode_p) == 0,
              "explicit --mode=fastbootd overrides charger mode file");

        char *a5[] = { (char *)"dijun-recovery", (char *)"--mode=charger_fake", NULL };
        CHECK(rec_charger_detect_mode(2, a5, mode_p) == 0,
              "malformed --mode=charger_fake rejected and does not fall back");

        char *a6[] = { (char *)"dijun-recovery", (char *)"--mode", NULL };
        CHECK(rec_charger_detect_mode(2, a6, "/nonexistent/mode") == 0,
              "dangling --mode without value handled safely");

        char *a7[] = { (char *)"dijun-recovery", NULL };
        CHECK(rec_charger_detect_mode(1, a7, mode_p) == 1,
              "fallback reads /run/dijun_recovery_mode == charger\\n");

        CHECK(rec_charger_detect_mode(0, NULL, mode_p) == 1,
              "NULL argv safely falls back to valid mode file");

        char *a8[] = { (char *)"dijun-recovery", (char *)"--", (char *)"--mode=charger", NULL };
        CHECK(rec_charger_detect_mode(3, a8, "/nonexistent/mode") == 0,
              "CLI '--' sentinel stops option parsing");
    }

    /* 2. CRLF, no-newline, non-charger tokens */
    CHECK(write_raw_file(mode_p, "charger\r\n", 9U) == 0, "write CRLF charger");
    {
        char *a[] = { (char *)"dijun-recovery", NULL };
        CHECK(rec_charger_detect_mode(1, a, mode_p) == 1, "accepts charger\\r\\n");
    }
    CHECK(write_raw_file(mode_p, "charger", 7U) == 0, "write bare charger");
    {
        char *a[] = { (char *)"dijun-recovery", NULL };
        CHECK(rec_charger_detect_mode(1, a, mode_p) == 1, "accepts bare charger token");
    }
    CHECK(write_raw_file(mode_p, "ui\n", 3U) == 0, "write ui mode");
    {
        char *a[] = { (char *)"dijun-recovery", NULL };
        CHECK(rec_charger_detect_mode(1, a, mode_p) == 0, "ui mode keeps normal Recovery (0 regression)");
    }
    CHECK(write_raw_file(mode_p, "fastbootd\n", 10U) == 0, "write fastbootd mode");
    {
        char *a[] = { (char *)"dijun-recovery", NULL };
        CHECK(rec_charger_detect_mode(1, a, mode_p) == 0, "fastbootd mode does not enter charger");
    }
    CHECK(write_raw_file(mode_p, "", 0U) == 0, "write empty mode file");
    {
        char *a[] = { (char *)"dijun-recovery", NULL };
        CHECK(rec_charger_detect_mode(1, a, mode_p) == 0, "empty mode file rejected");
    }

    /* 3. Red-team security defenses: path traversal, symlinks, FIFO, NUL, oversized, multiline */
    snprintf(real_chg, sizeof(real_chg), "%s/real_charger.txt", td);
    CHECK(write_raw_file(real_chg, "charger\n", 8U) == 0, "write real charger target");

    snprintf(sym_leaf, sizeof(sym_leaf), "%s/sym_leaf_mode", run_dir);
    CHECK(symlink(real_chg, sym_leaf) == 0, "create leaf symlink");
    {
        char tok[64];
        CHECK(rec_charger_read_mode_file_safe(sym_leaf, tok, sizeof(tok)) < 0,
              "rejects leaf symlink via O_NOFOLLOW");
        char *a[] = { (char *)"dijun-recovery", NULL };
        CHECK(rec_charger_detect_mode(1, a, sym_leaf) == 0,
              "detect_mode rejects leaf symlink");
    }

    snprintf(sym_dir, sizeof(sym_dir), "%s/sym_run", td);
    CHECK(symlink(run_dir, sym_dir) == 0, "create dir symlink");
    CHECK(write_raw_file(mode_p, "charger\n", 8U) == 0, "restore charger in run_dir");
    snprintf(sym_nested, sizeof(sym_nested), "%s/dijun_recovery_mode", sym_dir);
    {
        char tok[64];
        CHECK(rec_charger_read_mode_file_safe(sym_nested, tok, sizeof(tok)) < 0,
              "rejects symlinked intermediate parent directory");
    }

    snprintf(trav_p, sizeof(trav_p), "%s/../run/dijun_recovery_mode", run_dir);
    {
        char tok[64];
        CHECK(rec_charger_read_mode_file_safe(trav_p, tok, sizeof(tok)) < 0,
              "rejects '..' path traversal component");
        CHECK(rec_charger_read_mode_file_safe("run/dijun_recovery_mode", tok, sizeof(tok)) < 0,
              "rejects relative mode file path");
        CHECK(rec_charger_read_mode_file_safe("/run/bad\nmode", tok, sizeof(tok)) < 0,
              "rejects control character in path");
    }

    snprintf(fifo_p, sizeof(fifo_p), "%s/fifo_mode", run_dir);
    CHECK(mkfifo(fifo_p, 0644) == 0, "create FIFO trap");
    {
        char tok[64];
        CHECK(rec_charger_read_mode_file_safe(fifo_p, tok, sizeof(tok)) < 0,
              "rejects FIFO without blocking");
    }

    snprintf(big_p, sizeof(big_p), "%s/big_mode", run_dir);
    char big_buf[300];
    memset(big_buf, 'a', sizeof(big_buf));
    memcpy(big_buf, "charger", 7U);
    CHECK(write_raw_file(big_p, big_buf, sizeof(big_buf)) == 0, "write oversized mode file");
    {
        char tok[64];
        CHECK(rec_charger_read_mode_file_safe(big_p, tok, sizeof(tok)) < 0,
              "rejects >256B oversized mode file");
    }

    snprintf(nul_p, sizeof(nul_p), "%s/nul_mode", run_dir);
    static const char kNulPayload[10] = { 'c', 'h', 'a', 'r', 'g', 'e', 'r', '\0', 'x', '\n' };
    CHECK(write_raw_file(nul_p, kNulPayload, sizeof(kNulPayload)) == 0, "write NUL payload");
    {
        char tok[64];
        CHECK(rec_charger_read_mode_file_safe(nul_p, tok, sizeof(tok)) < 0,
              "rejects embedded NUL byte in mode file");
    }

    snprintf(multi_p, sizeof(multi_p), "%s/multi_mode", run_dir);
    CHECK(write_raw_file(multi_p, "charger\nsecond\n", 15U) == 0, "write multiline payload");
    {
        char tok[64];
        CHECK(rec_charger_read_mode_file_safe(multi_p, tok, sizeof(tok)) < 0,
              "rejects multiline mode payload");
    }

    /* Cleanup temp entries */
    (void)unlink(multi_p);
    (void)unlink(nul_p);
    (void)unlink(big_p);
    (void)unlink(fifo_p);
    (void)unlink(sym_leaf);
    (void)unlink(sym_dir);
    (void)unlink(real_chg);
    (void)unlink(mode_p);
    (void)rmdir(run_dir);
}

static void test_fsm_screen_power_and_unplug(void) {
    rec_charger_config_t def_cfg;
    rec_charger_config_default(&def_cfg);
    CHECK(def_cfg.screen_timeout_ms == 10000U, "default OLED auto-blank is 10000ms");
    CHECK(def_cfg.power_short_max_ms == 2000U, "default short press max is 2000ms");
    CHECK(def_cfg.power_long_reboot_ms == 3000U, "default long press reboot is 3000ms");
    CHECK(def_cfg.unplug_poweroff_ms == 3000U, "default unplug debounce is 3000ms");
    CHECK(def_cfg.sleep_poll_ms >= 2000U, "default blanked sysfs poll interval >= 2000ms");

    rec_charger_fsm_t fsm;
    rec_charger_fsm_init(&fsm, &def_cfg, 1000ULL);
    CHECK(fsm.screen_state == REC_CHG_SCR_AWAKE, "starts awake on entry");
    CHECK(fsm.pending_action == REC_CHG_ACT_NONE, "starts with no pending action");

    rec_charger_telemetry_t tel;
    memset(&tel, 0, sizeof(tel));
    tel.online_valid = 1;
    tel.charger_online = 1;
    tel.usb_online = 1;
    tel.capacity_valid = 1;
    tel.capacity_pct = 54;
    tel.power_valid = 1;
    tel.power_mw = 45000;
    tel.temp_valid = 1;
    tel.batt_temp_deci_c = 315;
    (void)rec_charger_fsm_update_telemetry(&fsm, &tel, 1000ULL);
    CHECK(fsm.tel.speed == REC_CHG_SPEED_SUPER_FAST, "45W classified as super fast charging");

    /* 1. 10s auto-blank boundary */
    CHECK(rec_charger_fsm_tick(&fsm, 10999ULL) == REC_CHG_EV_NONE &&
          fsm.screen_state == REC_CHG_SCR_AWAKE,
          "remains awake at 9999ms");
    uint32_t ev = rec_charger_fsm_tick(&fsm, 11000ULL);
    CHECK((ev & REC_CHG_EV_SCREEN_BLANKED) != 0U &&
          fsm.screen_state == REC_CHG_SCR_BLANKED,
          "auto-blanks right at 10000ms");

    /* 2. Low-power sleep polling cadence >= 2s */
    rec_charger_fsm_mark_sysfs_polled(&fsm, 11000ULL);
    CHECK(rec_charger_fsm_next_wait_ms(&fsm, 11000ULL) == def_cfg.sleep_poll_ms &&
          rec_charger_fsm_next_wait_ms(&fsm, 11000ULL) >= 2000U,
          "blanked steady-state poll wait >= 2000ms");
    CHECK(rec_charger_fsm_should_poll_sysfs(&fsm, 12999ULL) == 0,
          "does not poll sysfs before sleep_poll_ms");
    CHECK(rec_charger_fsm_should_poll_sysfs(&fsm, 13500ULL) == 1,
          "polls sysfs once sleep_poll_ms elapses");

    /* 3. Short press (< 2s) from blanked -> wakes for 10s & increments wake_count */
    ev = rec_charger_fsm_on_key(&fsm, REC_CHG_KEY_POWER, 1, 15000ULL);
    CHECK((ev & REC_CHG_EV_SCREEN_WOKE) != 0U &&
          fsm.screen_state == REC_CHG_SCR_AWAKE &&
          fsm.wake_count == 1U,
          "power down while blanked wakes immediately and advances wake_count");
    ev = rec_charger_fsm_on_key(&fsm, REC_CHG_KEY_POWER, 0, 15250ULL);
    CHECK(fsm.screen_state == REC_CHG_SCR_AWAKE &&
          fsm.pending_action == REC_CHG_ACT_NONE &&
          (ev & REC_CHG_EV_SCREEN_BLANKED) == 0U,
          "short release from blanked keeps screen awake");
    CHECK(rec_charger_fsm_tick(&fsm, 25249ULL) == REC_CHG_EV_NONE &&
          fsm.screen_state == REC_CHG_SCR_AWAKE,
          "stays awake 9999ms after short-press release");
    CHECK((rec_charger_fsm_tick(&fsm, 25250ULL) & REC_CHG_EV_SCREEN_BLANKED) != 0U &&
          fsm.screen_state == REC_CHG_SCR_BLANKED,
          "auto-blanks again 10s after wake release");

    /* 4. Short press (< 2s) while awake -> early blank */
    (void)rec_charger_fsm_on_key(&fsm, REC_CHG_KEY_POWER, 1, 30000ULL);
    (void)rec_charger_fsm_on_key(&fsm, REC_CHG_KEY_POWER, 0, 30150ULL);
    CHECK(fsm.screen_state == REC_CHG_SCR_AWAKE && fsm.wake_count == 2U, "woke second time");
    (void)rec_charger_fsm_on_key(&fsm, REC_CHG_KEY_POWER, 1, 31000ULL);
    CHECK(fsm.screen_state == REC_CHG_SCR_AWAKE, "press while awake waits for release before blank");
    ev = rec_charger_fsm_on_key(&fsm, REC_CHG_KEY_POWER, 0, 31300ULL);
    CHECK((ev & REC_CHG_EV_SCREEN_BLANKED) != 0U &&
          fsm.screen_state == REC_CHG_SCR_BLANKED &&
          fsm.pending_action == REC_CHG_ACT_NONE,
          "short press while awake blanks early");

    /* 5. 2.5s release deadzone -> NEVER mis-reboots */
    (void)rec_charger_fsm_on_key(&fsm, REC_CHG_KEY_POWER, 1, 40000ULL);
    CHECK(rec_charger_fsm_tick(&fsm, 42499ULL) == REC_CHG_EV_REDRAW_NEEDED &&
          fsm.pending_action == REC_CHG_ACT_NONE,
          "no reboot at 2499ms hold");
    ev = rec_charger_fsm_on_key(&fsm, REC_CHG_KEY_POWER, 0, 42500ULL);
    CHECK(fsm.pending_action == REC_CHG_ACT_NONE &&
          (ev & REC_CHG_EV_ACTION_TRIGGERED) == 0U &&
          fsm.screen_state == REC_CHG_SCR_AWAKE,
          "2.5s release does NOT mis-reboot and stays safely awake");

    /* 6. Auto-blank inhibited during hold + duplicate key-repeat press immunity + >= 3s reboot */
    (void)rec_charger_fsm_on_key(&fsm, REC_CHG_KEY_POWER, 1, 52000ULL);
    /* Duplicate pressed=1 at 54000ms must NOT reset power_down_ms! */
    CHECK(rec_charger_fsm_on_key(&fsm, REC_CHG_KEY_POWER, 1, 54000ULL) == REC_CHG_EV_NONE,
          "duplicate key-repeat press ignored");
    CHECK(rec_charger_fsm_tick(&fsm, 54999ULL) == REC_CHG_EV_REDRAW_NEEDED &&
          fsm.pending_action == REC_CHG_ACT_NONE &&
          fsm.screen_state == REC_CHG_SCR_AWAKE,
          "2999ms hold does not reboot yet and inhibits auto-blank");
    ev = rec_charger_fsm_tick(&fsm, 55000ULL);
    CHECK((ev & REC_CHG_EV_ACTION_TRIGGERED) != 0U &&
          fsm.pending_action == REC_CHG_ACT_REBOOT_SYSTEM,
          "3000ms continuous power hold triggers REC_CHG_ACT_REBOOT_SYSTEM");

    /* 7. Unplug 1s bounce cancel + 3s continuous unplug -> POWER_OFF */
    rec_charger_fsm_init(&fsm, &def_cfg, 1000ULL);
    (void)rec_charger_fsm_update_telemetry(&fsm, &tel, 1000ULL);

    rec_charger_telemetry_t off_tel = tel;
    off_tel.charger_online = 0;
    off_tel.usb_online = 0;
    off_tel.power_mw = 0;
    (void)rec_charger_fsm_update_telemetry(&fsm, &off_tel, 2000ULL);
    CHECK(fsm.unplug_debouncing == 1 && fsm.pending_action == REC_CHG_ACT_NONE,
          "unplug starts debounce without immediate poweroff");
    /* 1s later cable bounces back online -> cancel shutdown! */
    (void)rec_charger_fsm_update_telemetry(&fsm, &tel, 3000ULL);
    CHECK(fsm.unplug_debouncing == 0 && fsm.pending_action == REC_CHG_ACT_NONE,
          "1s reconnect cancels unplug poweroff debounce");
    CHECK(rec_charger_fsm_tick(&fsm, 10000ULL) == REC_CHG_EV_NONE &&
          fsm.pending_action == REC_CHG_ACT_NONE,
          "no ghost poweroff after 1s bounce reconnect");

    /* True unplug for 3000ms -> POWER_OFF (at t=22999 screen auto-blanks since t=1000+10s, NO poweroff!) */
    (void)rec_charger_fsm_update_telemetry(&fsm, &off_tel, 20000ULL);
    ev = rec_charger_fsm_tick(&fsm, 22999ULL);
    CHECK((ev & REC_CHG_EV_ACTION_TRIGGERED) == 0U &&
          (ev & REC_CHG_EV_SCREEN_BLANKED) != 0U &&
          fsm.pending_action == REC_CHG_ACT_NONE,
          "unplug 2999ms blanks OLED on idle timeout without premature poweroff");
    ev = rec_charger_fsm_tick(&fsm, 23000ULL);
    CHECK((ev & REC_CHG_EV_ACTION_TRIGGERED) != 0U &&
          fsm.pending_action == REC_CHG_ACT_POWER_OFF,
          "unplug >= 3000ms triggers REC_CHG_ACT_POWER_OFF");

    /* 8. Missing sysfs (online_valid == 0) must NOT false-poweroff */
    rec_charger_fsm_init(&fsm, &def_cfg, 1000ULL);
    rec_charger_telemetry_t miss_tel;
    memset(&miss_tel, 0, sizeof(miss_tel));
    (void)rec_charger_fsm_update_telemetry(&fsm, &miss_tel, 1000ULL);
    (void)rec_charger_fsm_tick(&fsm, 9000ULL);
    CHECK(fsm.pending_action == REC_CHG_ACT_NONE && fsm.unplug_debouncing == 0,
          "missing sysfs never triggers spurious unplug poweroff");

    /* 9. Configurable short ms timeout for fast automated suites */
    rec_charger_config_t fast_cfg = { 50U, 40U, 80U, 60U, 15U, 2000U };
    rec_charger_fsm_init(&fsm, &fast_cfg, 0ULL);
    CHECK(rec_charger_fsm_tick(&fsm, 49ULL) == REC_CHG_EV_NONE &&
          (rec_charger_fsm_tick(&fsm, 50ULL) & REC_CHG_EV_SCREEN_BLANKED) != 0U,
          "shrinkable ms screen_timeout_ms works cleanly");

    /* 10. Unplug deadline forces fresh sysfs poll even if <500ms since jittered poll */
    rec_charger_fsm_init(&fsm, &def_cfg, 1000ULL);
    (void)rec_charger_fsm_update_telemetry(&fsm, &tel, 1000ULL);
    (void)rec_charger_fsm_update_telemetry(&fsm, &off_tel, 13500ULL);
    (void)rec_charger_fsm_update_telemetry(&fsm, &off_tel, 16050ULL); /* 50ms scheduler jitter */
    CHECK(rec_charger_fsm_should_poll_sysfs(&fsm, 16499ULL) == 0,
          "does not force early poll before unplug deadline");
    CHECK(rec_charger_fsm_should_poll_sysfs(&fsm, 16500ULL) == 1,
          "unplug deadline forces live sysfs confirmation even when <500ms since last poll");

    /* 11. Small non-zero -> 0mW transition still requests redraw */
    rec_charger_fsm_init(&fsm, &def_cfg, 1000ULL);
    rec_charger_telemetry_t low_w = tel;
    low_w.power_mw = 300;
    (void)rec_charger_fsm_update_telemetry(&fsm, &low_w, 1000ULL);
    low_w.power_mw = 0;
    CHECK((rec_charger_fsm_update_telemetry(&fsm, &low_w, 1500ULL) & REC_CHG_EV_REDRAW_NEEDED) != 0U,
          "300mW -> 0mW boundary transition requests redraw");
}

static void test_telemetry_sanitization(void) {
    rec_charger_telemetry_t t;
    memset(&t, 0, sizeof(t));
    t.online_valid = 1;
    t.usb_online = 1;
    t.capacity_valid = 1;
    t.capacity_pct = -5;
    t.power_valid = 1;
    t.power_mw = -999;
    t.temp_valid = 1;
    t.batt_temp_deci_c = 520;
    rec_charger_sanitize_telemetry(&t);
    CHECK(t.capacity_valid == 0 && t.capacity_pct == 0,
          "P1-08: out-of-range raw capacity -5 invalidated (capacity_valid=0)");
    CHECK(t.power_mw == 0, "negative power_mw clamped to 0");
    CHECK(t.temp_valid == 1 && t.temp_abnormal == 1, "52.0C flagged temp_abnormal");

    memset(&t, 0, sizeof(t));
    t.online_valid = 1;
    t.usb_online = 1;
    t.capacity_valid = 1;
    t.capacity_pct = 105;
    t.power_valid = 1;
    t.power_mw = 999999;
    t.temp_valid = 1;
    t.batt_temp_deci_c = 9999;
    rec_charger_sanitize_telemetry(&t);
    CHECK(t.capacity_valid == 0 && t.capacity_pct == 0 &&
          t.is_full == 0 && t.speed != REC_CHG_SPEED_FULL,
          "P1-08: out-of-range raw capacity 105 invalidated and NOT marked FULL");
    CHECK(t.power_mw == 240000, "absurd power_mw clamped to 240W");
    CHECK(t.temp_valid == 0 && t.batt_temp_deci_c == 0 && t.temp_abnormal == 0,
          "P1-08: out-of-range temp 999.9C invalidated safely");

    /* Strict [-200..800] deci-C physical bounds */
    memset(&t, 0, sizeof(t));
    t.online_valid = 1; t.usb_online = 1; t.temp_valid = 1; t.batt_temp_deci_c = 801;
    rec_charger_sanitize_telemetry(&t);
    CHECK(t.temp_valid == 0 && t.batt_temp_deci_c == 0, "P1-08: 80.1C (>800 deci-C) invalidated");

    memset(&t, 0, sizeof(t));
    t.online_valid = 1; t.usb_online = 1; t.temp_valid = 1; t.batt_temp_deci_c = -201;
    rec_charger_sanitize_telemetry(&t);
    CHECK(t.temp_valid == 0 && t.batt_temp_deci_c == 0, "P1-08: -20.1C (<-200 deci-C) invalidated");

    memset(&t, 0, sizeof(t));
    t.online_valid = 1; t.usb_online = 1; t.temp_valid = 1; t.batt_temp_deci_c = 800;
    rec_charger_sanitize_telemetry(&t);
    CHECK(t.temp_valid == 1 && t.temp_abnormal == 1, "P1-08: +80.0C boundary valid and flagged abnormal");

    /* Unplugged telemetry MUST clear power_valid/power_mw so discharging draw is not shown as charging wattage */
    memset(&t, 0, sizeof(t));
    t.online_valid = 1;
    t.charger_online = 0;
    t.power_valid = 1;
    t.power_mw = 2640;
    t.speed = REC_CHG_SPEED_FAST;
    rec_charger_sanitize_telemetry(&t);
    CHECK(t.power_valid == 0 && t.power_mw == 0 && t.speed == REC_CHG_SPEED_NONE,
          "offline telemetry zeroes power_valid/power_mw and resets speed");
}

typedef struct {
    int tid;
    uint32_t expected_crc;
    int ok;
} render_thread_arg_t;

static void *tsan_render_worker(void *arg) {
    render_thread_arg_t *ta = (render_thread_arg_t *)arg;
    const uint32_t w = 360U, h = 800U;
    uint32_t *fb = (uint32_t *)calloc((size_t)w * (size_t)h, sizeof(uint32_t));
    if (!fb) { ta->ok = 0; return NULL; }

    rec_charger_fsm_t fsm;
    rec_charger_fsm_init(&fsm, NULL, 1000ULL);
    rec_charger_telemetry_t tel;
    memset(&tel, 0, sizeof(tel));
    tel.online_valid = 1;
    tel.charger_online = 1;
    tel.usb_online = 1;
    tel.capacity_valid = 1;
    tel.capacity_pct = 73;
    tel.power_valid = 1;
    tel.power_mw = 65000;
    tel.temp_valid = 1;
    tel.batt_temp_deci_c = 330;
    (void)rec_charger_fsm_update_telemetry(&fsm, &tel, 1000ULL);

    rec_charger_render_stats_t st;
    int rc = rec_charger_render_frame(fb, w, h, &fsm, REC_LANG_ZH, 1000ULL, &st);
    ta->ok = (rc == 0 && st.black_ratio_permille >= 900U &&
              st.frame_crc32 == ta->expected_crc) ? 1 : 0;
    free(fb);
    return NULL;
}

static void test_oled_renderer_and_burnin_shift(void) {
    /* 1. Verify 100% built-in glyph coverage across ALL bilingual ZH/EN states & hints */
    rec_charger_fsm_t fsm;
    rec_charger_fsm_init(&fsm, NULL, 1000ULL);
    static const rec_chg_speed_t kSpeeds[] = {
        REC_CHG_SPEED_NONE, REC_CHG_SPEED_NORMAL, REC_CHG_SPEED_FAST,
        REC_CHG_SPEED_SUPER_FAST, REC_CHG_SPEED_WIRELESS, REC_CHG_SPEED_FULL
    };
    int all_glyphs_ok = 1;
    for (int l = 0; l < 2; ++l) {
        rec_lang_t lang = (l == 0) ? REC_LANG_ZH : REC_LANG_EN;
        for (size_t si = 0U; si < sizeof(kSpeeds) / sizeof(kSpeeds[0]); ++si) {
            fsm.pending_action = REC_CHG_ACT_NONE;
            fsm.tel.online_valid = 1;
            fsm.tel.charger_online = 1;
            fsm.tel.speed = kSpeeds[si];
            const char *txt = rec_charger_status_text(lang, &fsm);
            if (!txt || !txt[0] || strstr(txt, "\xC2\xB7") != NULL ||
                !rec_charger_has_all_glyphs(txt)) {
                all_glyphs_ok = 0;
            }
        }
        fsm.tel.charger_online = 0;
        if (!rec_charger_has_all_glyphs(rec_charger_status_text(lang, &fsm))) all_glyphs_ok = 0;
        fsm.pending_action = REC_CHG_ACT_REBOOT_SYSTEM;
        if (!rec_charger_has_all_glyphs(rec_charger_status_text(lang, &fsm))) all_glyphs_ok = 0;
        fsm.pending_action = REC_CHG_ACT_POWER_OFF;
        if (!rec_charger_has_all_glyphs(rec_charger_status_text(lang, &fsm))) all_glyphs_ok = 0;
    }
    CHECK(all_glyphs_ok == 1, "100% pure-C glyph coverage and zero U+00B7 across all ZH/EN charger states");
    CHECK(rec_charger_has_all_glyphs("长按电源键开机") == 1 &&
          rec_charger_has_all_glyphs("Hold Power 3s to Boot") == 1 &&
          rec_charger_has_all_glyphs("温度异常") == 1 &&
          rec_charger_has_all_glyphs("Temp Alert") == 1 &&
          rec_charger_has_all_glyphs("开机异常") == 1 &&
          rec_charger_has_all_glyphs("Boot Blocked") == 1 &&
          rec_charger_has_all_glyphs("88.5W   32.4\xC2\xB0""C") == 1,
          "100% glyph coverage for hints, thermal alerts, boot-block alerts, and telemetry readouts");

    /* 2. Full 1440x3200 OLED render validation: pure black > 90% + burn-in shift + extremes */
    const uint32_t W = 1440U, H = 3200U;
    uint32_t *fb = (uint32_t *)calloc((size_t)W * (size_t)H, sizeof(uint32_t));
    CHECK(fb != NULL, "allocate 1440x3200 framebuffer");
    if (fb) {
        rec_charger_fsm_init(&fsm, NULL, 1000ULL);
        rec_charger_telemetry_t tel;
        memset(&tel, 0, sizeof(tel));
        tel.online_valid = 1;
        tel.charger_online = 1;
        tel.usb_online = 1;
        tel.capacity_valid = 1;
        tel.capacity_pct = 84;
        tel.power_valid = 1;
        tel.power_mw = 88400;
        tel.temp_valid = 1;
        tel.batt_temp_deci_c = 324;
        (void)rec_charger_fsm_update_telemetry(&fsm, &tel, 1000ULL);

        rec_charger_render_stats_t s0, s1, s_en;
        CHECK(rec_charger_render_frame(fb, W, H, &fsm, REC_LANG_ZH, 1000ULL, &s0) == 0,
              "1440x3200 ZH super-fast frame renders cleanly");
        CHECK(s0.black_ratio_permille > 900U && s0.lit_pixels > 10000ULL,
              "1440x3200 ZH OLED pure-black pixel ratio strictly > 90%");

        /* Wake cycle burn-in pixel shift changes coordinates and CRC */
        fsm.wake_count = 1U;
        CHECK(rec_charger_render_frame(fb, W, H, &fsm, REC_LANG_ZH, 2000ULL, &s1) == 0,
              "1440x3200 shifted frame renders cleanly");
        CHECK((s1.shift_dx != s0.shift_dx || s1.shift_dy != s0.shift_dy) &&
              s1.frame_crc32 != s0.frame_crc32 &&
              s1.black_ratio_permille > 900U,
              "anti-burn-in wake shift moves OLED pixels and preserves >90% pure black");

        /* Short press (<300ms) must NOT flash hold bar; >=300ms hold shows bar */
        fsm.power_key_down = 1;
        fsm.power_down_ms = 2000ULL;
        rec_charger_render_stats_t s_short, s_hold;
        CHECK(rec_charger_render_frame(fb, 360U, 800U, &fsm, REC_LANG_ZH, 2050ULL, &s_short) == 0 &&
              rec_charger_render_frame(fb, 360U, 800U, &fsm, REC_LANG_ZH, 2600ULL, &s_hold) == 0 &&
              s_short.lit_pixels < s_hold.lit_pixels && s_hold.frame_crc32 != s_short.frame_crc32,
              "hold progress bar suppressed on brief press (<300ms) and rendered on sustained hold");

        /* English + hold progress + abnormal temp still > 90% pure black */
        fsm.power_key_down = 1;
        fsm.power_down_ms = 2000ULL;
        fsm.tel.batt_temp_deci_c = 512;
        fsm.tel.temp_abnormal = 1;
        CHECK(rec_charger_render_frame(fb, W, H, &fsm, REC_LANG_EN, 3500ULL, &s_en) == 0 &&
              s_en.black_ratio_permille > 900U && s_en.lit_pixels > 10000ULL,
              "1440x3200 EN + hold bar + temp alert keeps pure-black ratio > 90%");

        /* Out-of-range -5 / 105 invalidate capacity_valid -> render --% identically to unknown capacity */
        rec_charger_fsm_t f_neg, f_unk, f_over, f_miss;
        rec_charger_fsm_init(&f_neg, NULL, 0ULL);
        rec_charger_fsm_init(&f_unk, NULL, 0ULL);
        rec_charger_fsm_init(&f_over, NULL, 0ULL);
        rec_charger_fsm_init(&f_miss, NULL, 0ULL);

        rec_charger_telemetry_t tn = tel; tn.capacity_pct = -5;
        rec_charger_telemetry_t tu = tel; tu.capacity_valid = 0; tu.capacity_pct = 0;
        rec_charger_telemetry_t to = tel; to.capacity_pct = 105;
        rec_charger_telemetry_t tm; memset(&tm, 0, sizeof(tm));

        (void)rec_charger_fsm_update_telemetry(&f_neg, &tn, 0ULL);
        (void)rec_charger_fsm_update_telemetry(&f_unk, &tu, 0ULL);
        (void)rec_charger_fsm_update_telemetry(&f_over, &to, 0ULL);
        (void)rec_charger_fsm_update_telemetry(&f_miss, &tm, 0ULL);

        rec_charger_render_stats_t sn, su, so, sm;
        CHECK(rec_charger_render_frame(fb, 360U, 800U, &f_neg, REC_LANG_ZH, 0ULL, &sn) == 0 &&
              rec_charger_render_frame(fb, 360U, 800U, &f_unk, REC_LANG_ZH, 0ULL, &su) == 0 &&
              sn.frame_crc32 == su.frame_crc32 && sn.black_ratio_permille > 900U,
              "P1-08: out-of-range capacity -5 renders --% identically to invalid capacity");
        CHECK(rec_charger_render_frame(fb, 360U, 800U, &f_over, REC_LANG_ZH, 0ULL, &so) == 0 &&
              so.frame_crc32 == su.frame_crc32 && so.black_ratio_permille > 900U,
              "P1-08: out-of-range capacity 105 renders --% identically to invalid capacity");
        CHECK(rec_charger_render_frame(fb, 360U, 800U, &f_miss, REC_LANG_EN, 0ULL, &sm) == 0 &&
              sm.black_ratio_permille > 900U && sm.lit_pixels > 500ULL,
              "missing sysfs renders safe --% OLED fallback (>90% pure black)");

        /* Invalid buffer bounds fail cleanly */
        CHECK(rec_charger_render_frame(NULL, W, H, &fsm, REC_LANG_ZH, 0ULL, NULL) < 0 &&
              rec_charger_render_frame(fb, 64U, 64U, &fsm, REC_LANG_ZH, 0ULL, NULL) < 0 &&
              rec_charger_render_frame(fb, W, H, NULL, REC_LANG_ZH, 0ULL, NULL) < 0,
              "invalid render arguments rejected fail-closed");

        free(fb);
    }

    /* 3. TSan 4-thread concurrent stateless render determinism */
    {
        uint32_t *ref_fb = (uint32_t *)calloc(360U * 800U, sizeof(uint32_t));
        rec_charger_fsm_t ref_fsm;
        rec_charger_fsm_init(&ref_fsm, NULL, 1000ULL);
        rec_charger_telemetry_t rtel;
        memset(&rtel, 0, sizeof(rtel));
        rtel.online_valid = 1; rtel.charger_online = 1; rtel.usb_online = 1;
        rtel.capacity_valid = 1; rtel.capacity_pct = 73;
        rtel.power_valid = 1; rtel.power_mw = 65000;
        rtel.temp_valid = 1; rtel.batt_temp_deci_c = 330;
        (void)rec_charger_fsm_update_telemetry(&ref_fsm, &rtel, 1000ULL);
        rec_charger_render_stats_t ref_st;
        CHECK(ref_fb != NULL &&
              rec_charger_render_frame(ref_fb, 360U, 800U, &ref_fsm, REC_LANG_ZH, 1000ULL, &ref_st) == 0,
              "compute TSan reference render CRC");
        free(ref_fb);

        pthread_t th[4];
        render_thread_arg_t args[4];
        for (int i = 0; i < 4; ++i) {
            args[i].tid = i;
            args[i].expected_crc = ref_st.frame_crc32;
            args[i].ok = 0;
            CHECK(pthread_create(&th[i], NULL, tsan_render_worker, &args[i]) == 0,
                  "spawn TSan charger render worker");
        }
        int all_ok = 1;
        for (int i = 0; i < 4; ++i) {
            (void)pthread_join(th[i], NULL);
            if (!args[i].ok) all_ok = 0;
        }
        CHECK(all_ok == 1, "4 concurrent threads render bit-identical OLED frames with zero data races");
    }
}

static void test_p1_08_boot_safety_priority(void) {
    rec_charger_config_t cfg;
    rec_charger_config_default(&cfg);

    rec_charger_telemetry_t safe_tel;
    memset(&safe_tel, 0, sizeof(safe_tel));
    safe_tel.online_valid = 1;
    safe_tel.charger_online = 1;
    safe_tel.usb_online = 1;
    safe_tel.capacity_valid = 1;
    safe_tel.capacity_pct = 12;
    safe_tel.power_valid = 1;
    safe_tel.power_mw = 18000;
    safe_tel.temp_valid = 1;
    safe_tel.batt_temp_deci_c = 310;

    /* 1. No telemetry -> blocks long-press >= 3s boot */
    rec_charger_fsm_t fsm;
    rec_charger_fsm_init(&fsm, &cfg, 1000ULL);
    (void)rec_charger_fsm_on_key(&fsm, REC_CHG_KEY_POWER, 1, 1000ULL);
    (void)rec_charger_fsm_tick(&fsm, 4500ULL);
    CHECK(fsm.pending_action == REC_CHG_ACT_NONE &&
          rec_charger_fsm_boot_block_reason(&fsm) == REC_CHG_BOOT_BLOCK_NO_TELEMETRY &&
          fsm.last_boot_block_reason == REC_CHG_BOOT_BLOCK_NO_TELEMETRY,
          "P1-08: blocks >=3s long-press boot when telemetry is missing");

    /* 2. Low battery (<5%) -> blocks long-press boot, whereas 5% passes */
    rec_charger_fsm_init(&fsm, &cfg, 1000ULL);
    rec_charger_telemetry_t low_tel = safe_tel;
    low_tel.capacity_pct = 4;
    (void)rec_charger_fsm_update_telemetry(&fsm, &low_tel, 1000ULL);
    (void)rec_charger_fsm_on_key(&fsm, REC_CHG_KEY_POWER, 1, 2000ULL);
    (void)rec_charger_fsm_tick(&fsm, 5500ULL);
    CHECK(fsm.pending_action == REC_CHG_ACT_NONE &&
          rec_charger_fsm_boot_block_reason(&fsm) == REC_CHG_BOOT_BLOCK_LOW_BATTERY,
          "P1-08: blocks >=3s long-press boot at 4% low battery");
    low_tel.capacity_pct = REC_CHG_MIN_BOOT_CAPACITY_PCT;
    (void)rec_charger_fsm_update_telemetry(&fsm, &low_tel, 6000ULL);
    CHECK(rec_charger_fsm_can_boot(&fsm) == 1,
          "P1-08: allows boot once battery reaches 5% threshold with safe temp & power");

    /* 3. Overheat (>=48.0C), freezing (<=0.0C), and invalid/out-of-range temp (999.9C) block boot */
    rec_charger_fsm_init(&fsm, &cfg, 1000ULL);
    rec_charger_telemetry_t hot_tel = safe_tel;
    hot_tel.batt_temp_deci_c = 495;
    (void)rec_charger_fsm_update_telemetry(&fsm, &hot_tel, 1000ULL);
    (void)rec_charger_fsm_on_key(&fsm, REC_CHG_KEY_POWER, 1, 2000ULL);
    (void)rec_charger_fsm_tick(&fsm, 5500ULL);
    CHECK(fsm.pending_action == REC_CHG_ACT_NONE &&
          rec_charger_fsm_boot_block_reason(&fsm) == REC_CHG_BOOT_BLOCK_TEMP_ABNORMAL,
          "P1-08: blocks >=3s long-press boot on overheat (49.5C)");

    rec_charger_telemetry_t cold_tel = safe_tel;
    cold_tel.batt_temp_deci_c = -10;
    (void)rec_charger_fsm_update_telemetry(&fsm, &cold_tel, 6000ULL);
    (void)rec_charger_fsm_tick(&fsm, 9500ULL);
    CHECK(fsm.pending_action == REC_CHG_ACT_NONE &&
          rec_charger_fsm_boot_block_reason(&fsm) == REC_CHG_BOOT_BLOCK_TEMP_ABNORMAL,
          "P1-08: blocks >=3s long-press boot on freezing (-1.0C)");

    rec_charger_telemetry_t bad_t = safe_tel;
    bad_t.batt_temp_deci_c = 9999;
    (void)rec_charger_fsm_update_telemetry(&fsm, &bad_t, 10000ULL);
    (void)rec_charger_fsm_tick(&fsm, 13500ULL);
    CHECK(fsm.pending_action == REC_CHG_ACT_NONE &&
          rec_charger_fsm_boot_block_reason(&fsm) == REC_CHG_BOOT_BLOCK_TEMP_UNKNOWN,
          "P1-08: blocks >=3s long-press boot when temp sensor is invalid (999.9C)");

    rec_charger_telemetry_t bad_cap = safe_tel;
    bad_cap.capacity_pct = 105;
    (void)rec_charger_fsm_update_telemetry(&fsm, &bad_cap, 14000ULL);
    (void)rec_charger_fsm_tick(&fsm, 17500ULL);
    CHECK(fsm.pending_action == REC_CHG_ACT_NONE &&
          fsm.tel.capacity_valid == 0 &&
          rec_charger_fsm_boot_block_reason(&fsm) == REC_CHG_BOOT_BLOCK_LOW_BATTERY,
          "P1-08: blocks >=3s long-press boot when raw capacity=105 is out of range");

    /* MISC_CLEAR_FAIL remains sticky across telemetry polls and clears on next Power key press */
    rec_charger_fsm_init(&fsm, &cfg, 1000ULL);
    (void)rec_charger_fsm_update_telemetry(&fsm, &safe_tel, 1000ULL);
    fsm.last_boot_block_reason = REC_CHG_BOOT_BLOCK_MISC_CLEAR_FAIL;
    (void)rec_charger_fsm_update_telemetry(&fsm, &safe_tel, 1500ULL);
    CHECK(fsm.last_boot_block_reason == REC_CHG_BOOT_BLOCK_MISC_CLEAR_FAIL,
          "P1-06: MISC_CLEAR_FAIL banner stays visible across subsequent telemetry updates");
    (void)rec_charger_fsm_on_key(&fsm, REC_CHG_KEY_POWER, 1, 2000ULL);
    CHECK(fsm.last_boot_block_reason == REC_CHG_BOOT_BLOCK_NONE,
          "P1-06: MISC_CLEAR_FAIL banner clears on next Power key press");

    /* 4. Unplugging during Power hold: unplug debounce MUST override long-press boot -> POWER_OFF! */
    rec_charger_fsm_init(&fsm, &cfg, 1000ULL);
    (void)rec_charger_fsm_update_telemetry(&fsm, &safe_tel, 1000ULL);
    (void)rec_charger_fsm_on_key(&fsm, REC_CHG_KEY_POWER, 1, 2000ULL);
    rec_charger_telemetry_t off_tel = safe_tel;
    off_tel.charger_online = 0;
    off_tel.usb_online = 0;
    off_tel.power_mw = 0;
    (void)rec_charger_fsm_update_telemetry(&fsm, &off_tel, 2500ULL);
    /* At t=5100ms Power has been held 3100ms >= 3000ms, while unplug is at 2600ms < 3000ms:
     * MUST NOT reboot! */
    (void)rec_charger_fsm_tick(&fsm, 5100ULL);
    CHECK(fsm.pending_action == REC_CHG_ACT_NONE &&
          rec_charger_fsm_boot_block_reason(&fsm) == REC_CHG_BOOT_BLOCK_UNPLUGGED,
          "P1-08: unplug debounce blocks >=3s long-press reboot while Power is held");
    /* At t=5500ms unplug hits 3000ms while Power is STILL held: MUST trigger POWER_OFF! */
    uint32_t ev = rec_charger_fsm_tick(&fsm, 5500ULL);
    CHECK((ev & REC_CHG_EV_ACTION_TRIGGERED) != 0U &&
          fsm.pending_action == REC_CHG_ACT_POWER_OFF,
          "P1-08: unplug debounce completes POWER_OFF even while Power key remains held");

    /* 5. All boot-block warning status strings have 100% pure-C glyph coverage and zero U+00B7 */
    rec_chg_boot_block_reason_t reasons[] = {
        REC_CHG_BOOT_BLOCK_NO_TELEMETRY,
        REC_CHG_BOOT_BLOCK_UNPLUGGED,
        REC_CHG_BOOT_BLOCK_LOW_BATTERY,
        REC_CHG_BOOT_BLOCK_TEMP_ABNORMAL,
        REC_CHG_BOOT_BLOCK_TEMP_UNKNOWN,
        REC_CHG_BOOT_BLOCK_MISC_CLEAR_FAIL
    };
    int glyphs_ok = 1;
    for (size_t ri = 0U; ri < sizeof(reasons) / sizeof(reasons[0]); ++ri) {
        fsm.pending_action = REC_CHG_ACT_NONE;
        fsm.last_boot_block_reason = reasons[ri];
        for (int l = 0; l < 2; ++l) {
            const char *txt = rec_charger_status_text(l == 0 ? REC_LANG_ZH : REC_LANG_EN, &fsm);
            if (!txt || !txt[0] || strstr(txt, "\xC2\xB7") != NULL ||
                !rec_charger_has_all_glyphs(txt)) {
                glyphs_ok = 0;
            }
        }
    }
    CHECK(glyphs_ok == 1, "P1-08: 100% glyph coverage and zero U+00B7 on all boot-block warning labels");

    /* PaeoniaOS charger palette regression: jade normal ring, crimson reboot ring, zero #D62846 */
    uint32_t *cfb = (uint32_t *)calloc(360U * 800U, sizeof(uint32_t));
    CHECK(cfb != NULL, "allocate charger palette test framebuffer");
    if (cfb) {
        rec_charger_fsm_t cf;
        rec_charger_fsm_init(&cf, NULL, 0ULL);
        rec_charger_telemetry_t ct;
        memset(&ct, 0, sizeof(ct));
        ct.online_valid = 1; ct.charger_online = 1; ct.usb_online = 1;
        ct.capacity_valid = 1; ct.capacity_pct = 75;
        ct.speed = REC_CHG_SPEED_NORMAL;
        (void)rec_charger_fsm_update_telemetry(&cf, &ct, 0ULL);
        (void)rec_charger_render_frame(cfb, 360U, 800U, &cf, REC_LANG_ZH, 0ULL, NULL);
        uint32_t jade_px = 0U, blue_px = 0U;
        for (size_t i = 0U; i < 360U * 800U; ++i) {
            int r = (int)((cfb[i] >> 16) & 0xFFU), g = (int)((cfb[i] >> 8) & 0xFFU), b = (int)(cfb[i] & 0xFFU);
            if (g > 110 && g > r + 25 && b < 170) jade_px++;
            if (abs(r - 0x0A) <= 10 && abs(g - 0x59) <= 12 && abs(b - 0xF7) <= 12) blue_px++;
        }
        cf.pending_action = REC_CHG_ACT_REBOOT_SYSTEM;
        (void)rec_charger_render_frame(cfb, 360U, 800U, &cf, REC_LANG_EN, 0ULL, NULL);
        uint32_t crimson_px = 0U, rb_blue_px = 0U;
        for (size_t i = 0U; i < 360U * 800U; ++i) {
            int r = (int)((cfb[i] >> 16) & 0xFFU), g = (int)((cfb[i] >> 8) & 0xFFU), b = (int)(cfb[i] & 0xFFU);
            if (r > 180 && r > g + 60 && r > b + 60) crimson_px++;
            if (abs(r - 0x0A) <= 10 && abs(g - 0x59) <= 12 && abs(b - 0xF7) <= 12) rb_blue_px++;
        }
        CHECK(jade_px > 500U && crimson_px > 500U && blue_px == 0U && rb_blue_px == 0U,
              "charger OLED uses PaeoniaOS jade/crimson rings with zero #D62846 legacy blue");
        free(cfb);
    }
}

int main(void) {
    printf("=== PaeoniaOS Recovery `--mode=charger` Standalone Core Test Suite ===\n");
    fflush(stdout);

    int fd_before = count_open_fds();

    const char *tmp_base = getenv("TMPDIR");
    if (!tmp_base || !tmp_base[0] || strlen(tmp_base) > 900U) tmp_base = "/tmp";
    char tmpl[1024];
    snprintf(tmpl, sizeof(tmpl), "%s/paeoniaos_charger_test_XXXXXX", tmp_base);
    char *td = mkdtemp(tmpl);
    if (!td) {
        fprintf(stderr, "mkdtemp failed\n");
        return 1;
    }

    test_mode_detection_and_security(td);
    test_fsm_screen_power_and_unplug();
    test_telemetry_sanitization();
    test_oled_renderer_and_burnin_shift();
    test_p1_08_boot_safety_priority();

    (void)rmdir(td);

    int fd_after = count_open_fds();
    CHECK(fd_before >= 0 && fd_after >= 0, "procfs fd count succeeded");
    int fd_delta = (fd_before >= 0 && fd_after >= 0) ? (fd_after - fd_before) : -1;
    CHECK(fd_delta == 0, "zero file descriptor leak across test_charger_mode");

    printf("CORE_TEST_SUMMARY passed=%d failed=%d fd_delta=%d\n", g_pass, g_fail, fd_delta);
    return (g_fail == 0 && fd_delta == 0) ? 0 : 1;
}

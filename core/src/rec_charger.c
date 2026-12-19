/* SPDX-License-Identifier: Apache-2.0
 * rec_charger.c - Chipset-Agnostic OLED-Safe Off-Mode Charger State Machine
 * and Pure-C Analytical SDF + Geometric Stroke Renderer for PaeoniaOS Recovery.
 *
 * Pure C11, zero LVGL / font-file / silicon-header dependencies, TSan race-free.
 */
#define _GNU_SOURCE
#include "rec_charger.h"
#include "rec_crypto.h"

#include <errno.h>
#include <fcntl.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#ifndef M_PI
#define M_PI 3.14159265358979323846
#endif

/* === 1. Hardened Mode File & CLI Detection === */

static int path_has_unsafe_chars_or_traversal(const char *path) {
    if (!path || path[0] != '/') return 1;
    size_t len = strlen(path);
    if (len < 2U || len >= 512U) return 1;
    if (path[len - 1U] == '/') return 1;

    for (size_t i = 0U; i < len; ++i) {
        unsigned char ch = (unsigned char)path[i];
        if (ch < 0x20U || ch == 0x7FU) return 1;
    }

    /* Check every '/'-delimited component for ".." traversal */
    const char *p = path;
    while (*p) {
        while (*p == '/') p++;
        if (!*p) break;
        const char *seg_start = p;
        while (*p && *p != '/') p++;
        size_t seg_len = (size_t)(p - seg_start);
        if (seg_len == 2U && seg_start[0] == '.' && seg_start[1] == '.') {
            return 1;
        }
    }
    return 0;
}

int rec_charger_read_mode_file_safe(const char *mode_file_path,
                                    char *out_buf, size_t out_cap) {
    if (out_buf && out_cap > 0U) out_buf[0] = '\0';
    if (!mode_file_path || !out_buf || out_cap < 16U) return -1;
    if (path_has_unsafe_chars_or_traversal(mode_file_path)) return -2;

    /* Walk every directory component with O_DIRECTORY | O_NOFOLLOW to defeat
     * intermediate directory symlinks, leaf symlinks, and TOCTOU swaps. */
    int dirfd = open("/", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (dirfd < 0) return -3;

    const char *p = mode_file_path;
    while (*p == '/') p++;
    int fd = -1;

    while (*p) {
        const char *seg = p;
        while (*p && *p != '/') p++;
        size_t seg_len = (size_t)(p - seg);
        while (*p == '/') p++;
        int is_last = (*p == '\0') ? 1 : 0;

        if (seg_len == 0U || seg_len >= 256U) {
            close(dirfd);
            return -2;
        }
        char comp[256];
        memcpy(comp, seg, seg_len);
        comp[seg_len] = '\0';
        if (strcmp(comp, ".") == 0 || strcmp(comp, "..") == 0) {
            close(dirfd);
            return -2;
        }

        if (!is_last) {
            int next_dir = openat(dirfd, comp, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
            close(dirfd);
            if (next_dir < 0) return -3;
            dirfd = next_dir;
        } else {
            fd = openat(dirfd, comp, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
            close(dirfd);
            dirfd = -1;
            if (fd < 0) return -4;
        }
    }
    if (dirfd >= 0) close(dirfd);
    if (fd < 0) return -4;

    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        close(fd);
        return -5;
    }
    if (st.st_size <= 0 || st.st_size > 256) {
        close(fd);
        return -6;
    }

    char raw[258];
    size_t got = 0U;
    while (got < 257U) {
        ssize_t n = read(fd, raw + got, 257U - got);
        if (n < 0) {
            if (errno == EINTR) continue;
            close(fd);
            return -7;
        }
        if (n == 0) break;
        got += (size_t)n;
    }
    close(fd);

    if (got == 0U || got > 256U || memchr(raw, '\0', got) != NULL) {
        return -8;
    }

    /* Strip at most one trailing LF (and optional preceding CR) */
    if (got > 0U && raw[got - 1U] == '\n') {
        got--;
        if (got > 0U && raw[got - 1U] == '\r') {
            got--;
        }
    }
    if (got == 0U || got >= out_cap) {
        return -9;
    }
    /* Reject multi-line or control-character payloads */
    for (size_t i = 0U; i < got; ++i) {
        unsigned char c = (unsigned char)raw[i];
        if (c < 0x20U || c == 0x7FU) return -10;
    }

    memcpy(out_buf, raw, got);
    out_buf[got] = '\0';
    return 0;
}

int rec_charger_detect_mode(int argc, char **argv, const char *mode_file_path) {
    int explicit_cli_mode = 0;
    int cli_is_charger = 0;

    if (argc > 1 && argv != NULL) {
        for (int i = 1; i < argc; ++i) {
            const char *arg = argv[i];
            if (!arg) continue;
            if (strcmp(arg, "--") == 0) {
                break;
            }
            if (strncmp(arg, "--mode=", 7U) == 0) {
                explicit_cli_mode = 1;
                cli_is_charger = (strcmp(arg + 7U, "charger") == 0) ? 1 : 0;
            } else if (strcmp(arg, "--mode") == 0 && i + 1 < argc && argv[i + 1] != NULL) {
                explicit_cli_mode = 1;
                cli_is_charger = (strcmp(argv[i + 1], "charger") == 0) ? 1 : 0;
                ++i;
            }
        }
    }

    if (explicit_cli_mode) {
        return cli_is_charger;
    }

    const char *mpath = (mode_file_path && mode_file_path[0])
                            ? mode_file_path
                            : REC_CHG_DEFAULT_MODE_FILE;
    char token[64] = {0};
    if (rec_charger_read_mode_file_safe(mpath, token, sizeof(token)) == 0 &&
        strcmp(token, "charger") == 0) {
        return 1;
    }
    return 0;
}

/* === 2. Configuration, Sanitization & State Machine === */

void rec_charger_config_default(rec_charger_config_t *cfg) {
    if (!cfg) return;
    cfg->screen_timeout_ms  = REC_CHG_DEFAULT_SCREEN_TIMEOUT_MS;
    cfg->power_short_max_ms = REC_CHG_DEFAULT_SHORT_PRESS_MAX_MS;
    cfg->power_long_reboot_ms = REC_CHG_DEFAULT_LONG_REBOOT_MS;
    cfg->unplug_poweroff_ms = REC_CHG_DEFAULT_UNPLUG_POWEROFF_MS;
    cfg->awake_poll_ms      = REC_CHG_DEFAULT_AWAKE_POLL_MS;
    cfg->sleep_poll_ms      = REC_CHG_DEFAULT_SLEEP_POLL_MS;
}

void rec_charger_sanitize_telemetry(rec_charger_telemetry_t *tel) {
    if (!tel) return;

    tel->online_valid    = tel->online_valid ? 1 : 0;
    tel->usb_online      = tel->usb_online ? 1 : 0;
    tel->wireless_online = tel->wireless_online ? 1 : 0;
    if (tel->usb_online || tel->wireless_online) {
        tel->charger_online = 1;
    } else {
        tel->charger_online = tel->charger_online ? 1 : 0;
    }
    if (!tel->online_valid) {
        tel->charger_online = 0;
        tel->usb_online = 0;
        tel->wireless_online = 0;
    }

    if (tel->capacity_valid) {
        if (tel->capacity_pct < 0 || tel->capacity_pct > 100) {
            tel->capacity_valid = 0;
            tel->capacity_pct = 0;
        }
    } else {
        tel->capacity_pct = 0;
    }

    if (tel->power_valid) {
        if (tel->power_mw < 0) tel->power_mw = 0;
        if (tel->power_mw > 240000) tel->power_mw = 240000;
    } else {
        tel->power_mw = 0;
    }

    if (tel->voltage_mv < 0 || tel->voltage_mv > 20000) {
        tel->voltage_mv = 0;
    }

    if (tel->temp_valid) {
        if (tel->batt_temp_deci_c < REC_CHG_VALID_TEMP_MIN_DECI_C ||
            tel->batt_temp_deci_c > REC_CHG_VALID_TEMP_MAX_DECI_C) {
            tel->temp_valid = 0;
            tel->batt_temp_deci_c = 0;
            tel->temp_abnormal = 0;
        } else {
            tel->temp_abnormal = (tel->batt_temp_deci_c >= 480 || tel->batt_temp_deci_c <= 0) ? 1 : 0;
        }
    } else {
        tel->batt_temp_deci_c = 0;
        tel->temp_abnormal = 0;
    }

    if (tel->online_valid && !tel->charger_online) {
        tel->is_full = 0;
        tel->speed = REC_CHG_SPEED_NONE;
        tel->power_valid = 0;
        tel->power_mw = 0;
    } else if (tel->is_full || (tel->capacity_valid && tel->capacity_pct >= 100 && tel->charger_online)) {
        tel->is_full = 1;
        tel->speed = REC_CHG_SPEED_FULL;
    } else if (tel->wireless_online) {
        tel->speed = REC_CHG_SPEED_WIRELESS;
    } else if (tel->speed == REC_CHG_SPEED_NONE && tel->charger_online) {
        if (tel->power_valid && tel->power_mw >= 40000) {
            tel->speed = REC_CHG_SPEED_SUPER_FAST;
        } else if (tel->power_valid && tel->power_mw >= 15000) {
            tel->speed = REC_CHG_SPEED_FAST;
        } else {
            tel->speed = REC_CHG_SPEED_NORMAL;
        }
    }
}

void rec_charger_fsm_init(rec_charger_fsm_t *fsm,
                          const rec_charger_config_t *cfg,
                          uint64_t now_ms) {
    if (!fsm) return;
    memset(fsm, 0, sizeof(*fsm));
    if (cfg) {
        fsm->cfg = *cfg;
    } else {
        rec_charger_config_default(&fsm->cfg);
    }

    if (fsm->cfg.screen_timeout_ms == 0U)    fsm->cfg.screen_timeout_ms = REC_CHG_DEFAULT_SCREEN_TIMEOUT_MS;
    if (fsm->cfg.power_long_reboot_ms == 0U) fsm->cfg.power_long_reboot_ms = REC_CHG_DEFAULT_LONG_REBOOT_MS;
    if (fsm->cfg.power_short_max_ms == 0U)   fsm->cfg.power_short_max_ms = REC_CHG_DEFAULT_SHORT_PRESS_MAX_MS;
    if (fsm->cfg.power_short_max_ms > fsm->cfg.power_long_reboot_ms) {
        fsm->cfg.power_short_max_ms = fsm->cfg.power_long_reboot_ms;
    }
    if (fsm->cfg.unplug_poweroff_ms == 0U)   fsm->cfg.unplug_poweroff_ms = REC_CHG_DEFAULT_UNPLUG_POWEROFF_MS;
    if (fsm->cfg.awake_poll_ms == 0U)        fsm->cfg.awake_poll_ms = REC_CHG_DEFAULT_AWAKE_POLL_MS;
    if (fsm->cfg.sleep_poll_ms == 0U)        fsm->cfg.sleep_poll_ms = REC_CHG_DEFAULT_SLEEP_POLL_MS;

    fsm->screen_state = REC_CHG_SCR_AWAKE;
    fsm->pending_action = REC_CHG_ACT_NONE;
    fsm->screen_awake_since_ms = now_ms;
    fsm->last_sysfs_poll_ms = now_ms;
    fsm->wake_count = 0U;
}

static uint64_t elapsed_u64(uint64_t now_ms, uint64_t start_ms) {
    return (now_ms >= start_ms) ? (now_ms - start_ms) : 0ULL;
}

rec_chg_boot_block_reason_t rec_charger_fsm_boot_block_reason(const rec_charger_fsm_t *fsm) {
    if (!fsm || !fsm->has_telemetry) {
        return REC_CHG_BOOT_BLOCK_NO_TELEMETRY;
    }
    if (fsm->unplug_debouncing || !fsm->tel.online_valid || !fsm->tel.charger_online) {
        return REC_CHG_BOOT_BLOCK_UNPLUGGED;
    }
    if (!fsm->tel.temp_valid) {
        return REC_CHG_BOOT_BLOCK_TEMP_UNKNOWN;
    }
    if (fsm->tel.temp_abnormal) {
        return REC_CHG_BOOT_BLOCK_TEMP_ABNORMAL;
    }
    if (!fsm->tel.capacity_valid || fsm->tel.capacity_pct < REC_CHG_MIN_BOOT_CAPACITY_PCT) {
        return REC_CHG_BOOT_BLOCK_LOW_BATTERY;
    }
    return REC_CHG_BOOT_BLOCK_NONE;
}

int rec_charger_fsm_can_boot(const rec_charger_fsm_t *fsm) {
    return (rec_charger_fsm_boot_block_reason(fsm) == REC_CHG_BOOT_BLOCK_NONE) ? 1 : 0;
}

uint32_t rec_charger_fsm_update_telemetry(rec_charger_fsm_t *fsm,
                                          const rec_charger_telemetry_t *raw_tel,
                                          uint64_t now_ms) {
    if (!fsm || !raw_tel) return REC_CHG_EV_NONE;

    rec_charger_telemetry_t clean = *raw_tel;
    rec_charger_sanitize_telemetry(&clean);

    int visual_changed = (!fsm->has_telemetry) ||
                         (fsm->tel.capacity_valid != clean.capacity_valid) ||
                         (fsm->tel.capacity_pct != clean.capacity_pct) ||
                         (fsm->tel.online_valid != clean.online_valid) ||
                         (fsm->tel.charger_online != clean.charger_online) ||
                         (fsm->tel.wireless_online != clean.wireless_online) ||
                         (fsm->tel.power_valid != clean.power_valid) ||
                         ((fsm->tel.power_mw > 0) != (clean.power_mw > 0)) ||
                         (abs(fsm->tel.power_mw - clean.power_mw) >= 500) ||
                         (fsm->tel.temp_valid != clean.temp_valid) ||
                         (fsm->tel.batt_temp_deci_c != clean.batt_temp_deci_c) ||
                         (fsm->tel.temp_abnormal != clean.temp_abnormal) ||
                         (fsm->tel.is_full != clean.is_full) ||
                         (fsm->tel.speed != clean.speed);

    fsm->tel = clean;
    fsm->has_telemetry = 1;
    fsm->last_sysfs_poll_ms = now_ms;

    uint32_t ev = REC_CHG_EV_NONE;
    if (visual_changed && fsm->screen_state == REC_CHG_SCR_AWAKE) {
        ev |= REC_CHG_EV_REDRAW_NEEDED;
    }

    if (fsm->pending_action != REC_CHG_ACT_NONE) {
        return ev;
    }

    if (clean.online_valid) {
        if (!clean.charger_online) {
            if (!fsm->unplug_debouncing) {
                fsm->unplug_debouncing = 1;
                fsm->unplug_start_ms = now_ms;
            } else if (elapsed_u64(now_ms, fsm->unplug_start_ms) >= (uint64_t)fsm->cfg.unplug_poweroff_ms) {
                /* Safety first: unplug power-off takes precedence even if Power is held */
                fsm->pending_action = REC_CHG_ACT_POWER_OFF;
                ev |= REC_CHG_EV_ACTION_TRIGGERED;
                if (fsm->screen_state == REC_CHG_SCR_AWAKE) {
                    ev |= REC_CHG_EV_REDRAW_NEEDED;
                }
            }
        } else {
            /* Charger reconnected: cancel any pending unplug debounce */
            fsm->unplug_debouncing = 0;
            fsm->unplug_start_ms = 0ULL;
        }
    } else {
        /* Missing sysfs: never falsely trigger unplug shutdown */
        fsm->unplug_debouncing = 0;
        fsm->unplug_start_ms = 0ULL;
    }

    if (fsm->last_boot_block_reason != REC_CHG_BOOT_BLOCK_NONE &&
        fsm->last_boot_block_reason != REC_CHG_BOOT_BLOCK_MISC_CLEAR_FAIL &&
        rec_charger_fsm_can_boot(fsm)) {
        fsm->last_boot_block_reason = REC_CHG_BOOT_BLOCK_NONE;
        if (fsm->screen_state == REC_CHG_SCR_AWAKE) {
            ev |= REC_CHG_EV_REDRAW_NEEDED;
        }
    }

    return ev;
}

uint32_t rec_charger_fsm_on_key(rec_charger_fsm_t *fsm,
                                uint16_t key_code,
                                int pressed,
                                uint64_t now_ms) {
    if (!fsm || fsm->pending_action != REC_CHG_ACT_NONE) return REC_CHG_EV_NONE;

    uint32_t ev = REC_CHG_EV_NONE;

    if (key_code == REC_CHG_KEY_WAKEUP) {
        if (pressed && fsm->screen_state == REC_CHG_SCR_BLANKED) {
            fsm->screen_state = REC_CHG_SCR_AWAKE;
            fsm->screen_awake_since_ms = now_ms;
            fsm->wake_count++;
            ev |= REC_CHG_EV_SCREEN_WOKE | REC_CHG_EV_REDRAW_NEEDED;
        }
        return ev;
    }

    if (key_code != REC_CHG_KEY_POWER) {
        return REC_CHG_EV_NONE;
    }

    if (pressed) {
        /* Ignore duplicate key-repeat press events so hold timer cannot be reset */
        if (fsm->power_key_down) {
            return REC_CHG_EV_NONE;
        }
        fsm->power_key_down = 1;
        fsm->power_down_ms = now_ms;
        fsm->power_started_awake = (fsm->screen_state == REC_CHG_SCR_AWAKE) ? 1 : 0;
        if (fsm->last_boot_block_reason == REC_CHG_BOOT_BLOCK_MISC_CLEAR_FAIL) {
            fsm->last_boot_block_reason = REC_CHG_BOOT_BLOCK_NONE;
            ev |= REC_CHG_EV_REDRAW_NEEDED;
        }

        if (fsm->screen_state == REC_CHG_SCR_BLANKED) {
            fsm->screen_state = REC_CHG_SCR_AWAKE;
            fsm->screen_awake_since_ms = now_ms;
            fsm->wake_count++;
            ev |= REC_CHG_EV_SCREEN_WOKE | REC_CHG_EV_REDRAW_NEEDED;
        }
        return ev;
    }

    /* Key released */
    if (!fsm->power_key_down) {
        return REC_CHG_EV_NONE;
    }
    uint64_t held_ms = elapsed_u64(now_ms, fsm->power_down_ms);
    int started_awake = fsm->power_started_awake;
    fsm->power_key_down = 0;
    fsm->power_started_awake = 0;

    if (held_ms >= (uint64_t)fsm->cfg.power_long_reboot_ms) {
        rec_chg_boot_block_reason_t blk = rec_charger_fsm_boot_block_reason(fsm);
        if (blk == REC_CHG_BOOT_BLOCK_NONE) {
            fsm->last_boot_block_reason = REC_CHG_BOOT_BLOCK_NONE;
            fsm->pending_action = REC_CHG_ACT_REBOOT_SYSTEM;
            ev |= REC_CHG_EV_ACTION_TRIGGERED | REC_CHG_EV_REDRAW_NEEDED;
        } else {
            fsm->last_boot_block_reason = blk;
            fsm->screen_awake_since_ms = now_ms;
            ev |= REC_CHG_EV_REDRAW_NEEDED;
        }
        return ev;
    }

    if (held_ms < (uint64_t)fsm->cfg.power_short_max_ms) {
        if (started_awake) {
            /* Short press while already awake -> blank OLED early */
            fsm->screen_state = REC_CHG_SCR_BLANKED;
            ev |= REC_CHG_EV_SCREEN_BLANKED;
        } else {
            /* Short press from blanked -> keep awake for full 10s from release */
            fsm->screen_awake_since_ms = now_ms;
            ev |= REC_CHG_EV_REDRAW_NEEDED;
        }
        return ev;
    }

    /* Deadzone [short_max, long_reboot) e.g. 2.5s release: neither blank nor mis-reboot */
    fsm->screen_awake_since_ms = now_ms;
    ev |= REC_CHG_EV_REDRAW_NEEDED;
    return ev;
}

static uint64_t chg_hold_bar_show_ms(const rec_charger_fsm_t *fsm) {
    if (!fsm || fsm->cfg.power_long_reboot_ms == 0U) return 300ULL;
    if (fsm->cfg.power_long_reboot_ms >= 600U) return 300ULL;
    uint64_t q = (uint64_t)(fsm->cfg.power_long_reboot_ms / 4U);
    return (q > 0ULL) ? q : 1ULL;
}

uint32_t rec_charger_fsm_tick(rec_charger_fsm_t *fsm, uint64_t now_ms) {
    if (!fsm || fsm->pending_action != REC_CHG_ACT_NONE) return REC_CHG_EV_NONE;

    uint32_t ev = REC_CHG_EV_NONE;

    /* 1. Safety first: continuous unplug debounce >= 3s triggers safe power-off
     *    even if the user is holding Power (never force-boot while unplugged/debouncing). */
    if (fsm->unplug_debouncing &&
        fsm->tel.online_valid && !fsm->tel.charger_online) {
        if (elapsed_u64(now_ms, fsm->unplug_start_ms) >= (uint64_t)fsm->cfg.unplug_poweroff_ms) {
            fsm->pending_action = REC_CHG_ACT_POWER_OFF;
            ev |= REC_CHG_EV_ACTION_TRIGGERED;
            if (fsm->screen_state == REC_CHG_SCR_AWAKE) {
                ev |= REC_CHG_EV_REDRAW_NEEDED;
            }
            return ev;
        }
    }

    /* 2. Long-press Power >= 3s triggers OS reboot ONLY when power/capacity/temp are verified safe */
    if (fsm->power_key_down) {
        uint64_t held_ms = elapsed_u64(now_ms, fsm->power_down_ms);
        rec_chg_boot_block_reason_t blk = rec_charger_fsm_boot_block_reason(fsm);
        if (held_ms >= (uint64_t)fsm->cfg.power_long_reboot_ms) {
            if (blk == REC_CHG_BOOT_BLOCK_NONE) {
                fsm->last_boot_block_reason = REC_CHG_BOOT_BLOCK_NONE;
                fsm->pending_action = REC_CHG_ACT_REBOOT_SYSTEM;
                ev |= REC_CHG_EV_ACTION_TRIGGERED | REC_CHG_EV_REDRAW_NEEDED;
                return ev;
            }
            if (fsm->last_boot_block_reason != blk) {
                fsm->last_boot_block_reason = blk;
                ev |= REC_CHG_EV_REDRAW_NEEDED;
            }
            fsm->screen_awake_since_ms = now_ms;
        } else if (fsm->screen_state == REC_CHG_SCR_AWAKE &&
                   held_ms >= chg_hold_bar_show_ms(fsm)) {
            if (blk != REC_CHG_BOOT_BLOCK_NONE && fsm->last_boot_block_reason != blk) {
                fsm->last_boot_block_reason = blk;
            }
            ev |= REC_CHG_EV_REDRAW_NEEDED;
        }
    }

    /* 3. Auto-blank OLED after 10s awake with no active key hold */
    if (!fsm->power_key_down && fsm->screen_state == REC_CHG_SCR_AWAKE) {
        if (elapsed_u64(now_ms, fsm->screen_awake_since_ms) >= (uint64_t)fsm->cfg.screen_timeout_ms) {
            fsm->screen_state = REC_CHG_SCR_BLANKED;
            ev |= REC_CHG_EV_SCREEN_BLANKED;
        }
    }

    return ev;
}

static uint32_t current_sysfs_poll_interval_ms(const rec_charger_fsm_t *fsm) {
    if (!fsm) return REC_CHG_DEFAULT_SLEEP_POLL_MS;
    if (fsm->unplug_debouncing) {
        uint32_t db = fsm->cfg.unplug_poweroff_ms / 4U;
        if (db < 10U) db = 10U;
        if (db > 500U) db = 500U;
        if (fsm->cfg.sleep_poll_ms < db) db = fsm->cfg.sleep_poll_ms;
        return db;
    }
    if (fsm->screen_state == REC_CHG_SCR_AWAKE) {
        return fsm->cfg.awake_poll_ms;
    }
    return fsm->cfg.sleep_poll_ms;
}

int rec_charger_fsm_should_poll_sysfs(const rec_charger_fsm_t *fsm, uint64_t now_ms) {
    if (!fsm) return 0;
    if (!fsm->has_telemetry) return 1;
    /* Before committing unplug power-off or long-press boot at deadline, ALWAYS force a live
     * sysfs confirmation so stale telemetry cannot cause an unsafe shutdown or boot! */
    if (fsm->unplug_debouncing &&
        elapsed_u64(now_ms, fsm->unplug_start_ms) >= (uint64_t)fsm->cfg.unplug_poweroff_ms &&
        now_ms > fsm->last_sysfs_poll_ms) {
        return 1;
    }
    if (fsm->power_key_down &&
        fsm->last_boot_block_reason == REC_CHG_BOOT_BLOCK_NONE &&
        elapsed_u64(now_ms, fsm->power_down_ms) >= (uint64_t)fsm->cfg.power_long_reboot_ms &&
        now_ms > fsm->last_sysfs_poll_ms) {
        return 1;
    }
    uint32_t interval = current_sysfs_poll_interval_ms(fsm);
    return (elapsed_u64(now_ms, fsm->last_sysfs_poll_ms) >= (uint64_t)interval) ? 1 : 0;
}

void rec_charger_fsm_mark_sysfs_polled(rec_charger_fsm_t *fsm, uint64_t now_ms) {
    if (!fsm) return;
    fsm->last_sysfs_poll_ms = now_ms;
}

uint32_t rec_charger_fsm_next_wait_ms(const rec_charger_fsm_t *fsm, uint64_t now_ms) {
    if (!fsm || fsm->pending_action != REC_CHG_ACT_NONE) return 0U;

    uint32_t best = current_sysfs_poll_interval_ms(fsm);
    if (fsm->has_telemetry) {
        uint64_t since_poll = elapsed_u64(now_ms, fsm->last_sysfs_poll_ms);
        if (since_poll >= (uint64_t)best) {
            best = 0U;
        } else {
            best = (uint32_t)((uint64_t)best - since_poll);
        }
    } else {
        best = 0U;
    }

    if (fsm->power_key_down) {
        uint64_t held = elapsed_u64(now_ms, fsm->power_down_ms);
        if (held < (uint64_t)fsm->cfg.power_long_reboot_ms) {
            uint32_t rem = (uint32_t)((uint64_t)fsm->cfg.power_long_reboot_ms - held);
            uint32_t cap = rem < 100U ? rem : 100U;
            if (cap < best) best = cap;
        } else if (rec_charger_fsm_boot_block_reason(fsm) == REC_CHG_BOOT_BLOCK_NONE) {
            best = 0U;
        } else if (best > 200U) {
            best = 200U;
        }
    }

    if (fsm->unplug_debouncing) {
        uint64_t off_ms = elapsed_u64(now_ms, fsm->unplug_start_ms);
        uint32_t rem = (off_ms >= (uint64_t)fsm->cfg.unplug_poweroff_ms)
                           ? 0U
                           : (uint32_t)((uint64_t)fsm->cfg.unplug_poweroff_ms - off_ms);
        if (rem < best) best = rem;
    }

    if (fsm->screen_state == REC_CHG_SCR_AWAKE && !fsm->power_key_down) {
        uint64_t awake = elapsed_u64(now_ms, fsm->screen_awake_since_ms);
        uint32_t rem = (awake >= (uint64_t)fsm->cfg.screen_timeout_ms)
                           ? 0U
                           : (uint32_t)((uint64_t)fsm->cfg.screen_timeout_ms - awake);
        if (rem < best) best = rem;
    }

    return best;
}

/* === 3. Anti-Burn-In Shift & Bilingual Text === */

void rec_charger_burnin_offset(uint32_t wake_count,
                               uint32_t fb_w, uint32_t fb_h,
                               int32_t *out_dx, int32_t *out_dy) {
    static const int8_t kOffsets[16][2] = {
        {   0,   0 }, {  18, -24 }, { -22,  28 }, {  28,  16 },
        { -16, -36 }, {  34, -12 }, { -32,  -8 }, {  12,  42 },
        { -26, -20 }, {  24,  34 }, { -12,  48 }, {  36,   4 },
        { -36,  18 }, {   8, -48 }, { -20, -44 }, {  26, -34 }
    };
    uint32_t idx = wake_count & 15U;
    float sx = (float)fb_w / 1440.0f;
    float sy = (float)fb_h / 3200.0f;
    float s = sx < sy ? sx : sy;
    if (s < 0.15f) s = 0.15f;
    int32_t dx = (int32_t)lroundf((float)kOffsets[idx][0] * s);
    int32_t dy = (int32_t)lroundf((float)kOffsets[idx][1] * s);
    if (out_dx) *out_dx = dx;
    if (out_dy) *out_dy = dy;
}

const char *rec_charger_status_text(rec_lang_t lang, const rec_charger_fsm_t *fsm) {
    int en = (lang == REC_LANG_EN) ? 1 : 0;
    if (!fsm) {
        return en ? "Charging" : "正在充电";
    }
    if (fsm->pending_action == REC_CHG_ACT_REBOOT_SYSTEM) {
        return en ? "Booting HarmonyOS" : "正在开机";
    }
    if (fsm->pending_action == REC_CHG_ACT_POWER_OFF) {
        return en ? "Powering Off" : "即将关机";
    }
    if (fsm->tel.online_valid && !fsm->tel.charger_online) {
        return en ? "Charger Disconnected" : "充电器已断开";
    }
    switch (fsm->tel.speed) {
        case REC_CHG_SPEED_FULL:
            return en ? "Fully Charged" : "已充满";
        case REC_CHG_SPEED_SUPER_FAST:
            return en ? "Super Fast Charging" : "超级快充";
        case REC_CHG_SPEED_FAST:
            return en ? "Fast Charging" : "快速充电";
        case REC_CHG_SPEED_WIRELESS:
            return en ? "Wireless Charging" : "无线充电";
        case REC_CHG_SPEED_NORMAL:
        case REC_CHG_SPEED_NONE:
        default:
            return en ? "Charging" : "正在充电";
    }
}

/* === 4. Pure-C Analytical SDF & Independent Geometric Stroke Renderer === */

static inline float chg_clamp01(float v) {
    return v < 0.0f ? 0.0f : (v > 1.0f ? 1.0f : v);
}

static inline float chg_minf(float a, float b) { return a < b ? a : b; }
static inline float chg_maxf(float a, float b) { return a > b ? a : b; }

static float chg_sd_segment(float px, float py,
                            float ax, float ay, float bx, float by, float r) {
    float pax = px - ax, pay = py - ay;
    float bax = bx - ax, bay = by - ay;
    float denom = bax * bax + bay * bay;
    float h = (denom > 1e-6f) ? chg_clamp01((pax * bax + pay * bay) / denom) : 0.0f;
    float dx = pax - bax * h;
    float dy = pay - bay * h;
    return sqrtf(dx * dx + dy * dy) - r;
}

static float chg_sd_circle(float px, float py, float cx, float cy, float r) {
    float dx = px - cx, dy = py - cy;
    return sqrtf(dx * dx + dy * dy) - r;
}

static float chg_sd_round_box(float px, float py,
                              float cx, float cy, float hx, float hy, float r) {
    float qx = fabsf(px - cx) - (hx - r);
    float qy = fabsf(py - cy) - (hy - r);
    float ox = chg_maxf(qx, 0.0f);
    float oy = chg_maxf(qy, 0.0f);
    return sqrtf(ox * ox + oy * oy) + chg_minf(chg_maxf(qx, qy), 0.0f) - r;
}

static inline void blend_pixel_xrgb(uint32_t *fb, uint32_t w, uint32_t h,
                                    int32_t x, int32_t y,
                                    uint32_t rgb24, float alpha) {
    if (x < 0 || y < 0 || (uint32_t)x >= w || (uint32_t)y >= h) return;
    float a = chg_clamp01(alpha);
    if (a <= 0.002f) return;

    uint32_t *dst = &fb[(size_t)y * (size_t)w + (size_t)x];
    uint32_t dp = *dst;
    uint32_t dr = (dp >> 16) & 0xFFU;
    uint32_t dg = (dp >> 8) & 0xFFU;
    uint32_t db = dp & 0xFFU;

    uint32_t sr = (rgb24 >> 16) & 0xFFU;
    uint32_t sg = (rgb24 >> 8) & 0xFFU;
    uint32_t sb = rgb24 & 0xFFU;

    float inv = 1.0f - a;
    uint32_t r = (uint32_t)((float)sr * a + (float)dr * inv + 0.5f);
    uint32_t g = (uint32_t)((float)sg * a + (float)dg * inv + 0.5f);
    uint32_t b = (uint32_t)((float)sb * a + (float)db * inv + 0.5f);
    if (r > 255U) r = 255U;
    if (g > 255U) g = 255U;
    if (b > 255U) b = 255U;

    if (r == 0U && g == 0U && b == 0U) {
        *dst = 0x00000000U;
    } else {
        *dst = 0xFF000000U | (r << 16) | (g << 8) | b;
    }
}

static inline uint32_t lerp_rgb24(uint32_t c0, uint32_t c1, float t) {
    t = chg_clamp01(t);
    uint32_t r0 = (c0 >> 16) & 0xFFU, g0 = (c0 >> 8) & 0xFFU, b0 = c0 & 0xFFU;
    uint32_t r1 = (c1 >> 16) & 0xFFU, g1 = (c1 >> 8) & 0xFFU, b1 = c1 & 0xFFU;
    uint32_t r = (uint32_t)((float)r0 + ((float)r1 - (float)r0) * t + 0.5f);
    uint32_t g = (uint32_t)((float)g0 + ((float)g1 - (float)g0) * t + 0.5f);
    uint32_t b = (uint32_t)((float)b0 + ((float)b1 - (float)b0) * t + 0.5f);
    return (r << 16) | (g << 8) | b;
}

static void draw_sdf_capsule(uint32_t *fb, uint32_t w, uint32_t h,
                             float ax, float ay, float bx, float by,
                             float radius, uint32_t rgb24, float max_alpha) {
    float pad = radius + 1.5f;
    int32_t x0 = (int32_t)floorf(chg_minf(ax, bx) - pad);
    int32_t x1 = (int32_t)ceilf(chg_maxf(ax, bx) + pad);
    int32_t y0 = (int32_t)floorf(chg_minf(ay, by) - pad);
    int32_t y1 = (int32_t)ceilf(chg_maxf(ay, by) + pad);
    if (x0 < 0) x0 = 0;
    if (y0 < 0) y0 = 0;
    if (x1 >= (int32_t)w) x1 = (int32_t)w - 1;
    if (y1 >= (int32_t)h) y1 = (int32_t)h - 1;

    for (int32_t y = y0; y <= y1; ++y) {
        float py = (float)y + 0.5f;
        for (int32_t x = x0; x <= x1; ++x) {
            float px = (float)x + 0.5f;
            float d = chg_sd_segment(px, py, ax, ay, bx, by, radius);
            float cov = chg_clamp01(0.5f - d);
            if (cov > 0.002f) {
                blend_pixel_xrgb(fb, w, h, x, y, rgb24, cov * max_alpha);
            }
        }
    }
}

static void draw_sdf_ring_progress(uint32_t *fb, uint32_t w, uint32_t h,
                                   float cx, float cy, float radius, float half_w,
                                   float progress01, uint32_t col_start, uint32_t col_end) {
    float glow_pad = half_w * 2.2f + 2.0f;
    float outer = radius + glow_pad;
    int32_t x0 = (int32_t)floorf(cx - outer);
    int32_t x1 = (int32_t)ceilf(cx + outer);
    int32_t y0 = (int32_t)floorf(cy - outer);
    int32_t y1 = (int32_t)ceilf(cy + outer);
    if (x0 < 0) x0 = 0;
    if (y0 < 0) y0 = 0;
    if (x1 >= (int32_t)w) x1 = (int32_t)w - 1;
    if (y1 >= (int32_t)h) y1 = (int32_t)h - 1;

    float prog = chg_clamp01(progress01);
    float sweep = prog * (2.0f * (float)M_PI);
    float sx = cx;
    float sy = cy - radius;
    float ex = cx + radius * sinf(sweep);
    float ey = cy - radius * cosf(sweep);

    for (int32_t y = y0; y <= y1; ++y) {
        float py = (float)y + 0.5f;
        float dy = py - cy;
        for (int32_t x = x0; x <= x1; ++x) {
            float px = (float)x + 0.5f;
            float dx = px - cx;
            float r = sqrtf(dx * dx + dy * dy);
            float d_ring = fabsf(r - radius) - half_w;
            if (d_ring > glow_pad) continue;

            /* Subtle low-luminance dark track */
            if (d_ring < 1.2f) {
                float trk_cov = chg_clamp01(0.5f - d_ring);
                if (trk_cov > 0.002f) {
                    blend_pixel_xrgb(fb, w, h, x, y, 0x261E22U, trk_cov);
                }
            }

            if (prog <= 0.001f) continue;

            /* Angle clockwise from 12 o'clock in [0, 2*pi) */
            float ang = atan2f(dx, -dy);
            if (ang < 0.0f) ang += 2.0f * (float)M_PI;

            float d_arc = 1e6f;
            float grad_t = 0.0f;
            if (prog >= 0.999f) {
                d_arc = d_ring;
                grad_t = ang / (2.0f * (float)M_PI);
            } else if (ang <= sweep) {
                d_arc = d_ring;
                grad_t = (sweep > 1e-4f) ? (ang / sweep) : 0.0f;
            } else {
                float d_start = chg_sd_circle(px, py, sx, sy, half_w);
                float d_end   = chg_sd_circle(px, py, ex, ey, half_w);
                if (d_start < d_end) {
                    d_arc = d_start;
                    grad_t = 0.0f;
                } else {
                    d_arc = d_end;
                    grad_t = 1.0f;
                }
            }

            uint32_t arc_col = lerp_rgb24(col_start, col_end, grad_t);
            if (d_arc < 1.2f) {
                float cov = chg_clamp01(0.5f - d_arc);
                if (cov > 0.002f) {
                    blend_pixel_xrgb(fb, w, h, x, y, arc_col, cov);
                }
            } else if (d_arc < glow_pad) {
                float u = 1.0f - (d_arc / glow_pad);
                float glow = u * u * 0.22f;
                if (glow > 0.005f) {
                    blend_pixel_xrgb(fb, w, h, x, y, arc_col, glow);
                }
            }
        }
    }
}

static void draw_status_icon(uint32_t *fb, uint32_t w, uint32_t h,
                             float cx, float cy, float sz,
                             const rec_charger_fsm_t *fsm, uint32_t accent) {
    float sw = sz * 0.085f;
    if (sw < 1.5f) sw = 1.5f;

    if (fsm && fsm->pending_action == REC_CHG_ACT_REBOOT_SYSTEM) {
        /* Power icon: open ring + vertical top stem */
        float r = sz * 0.36f;
        int32_t x0 = (int32_t)floorf(cx - r - sw - 2.0f);
        int32_t x1 = (int32_t)ceilf(cx + r + sw + 2.0f);
        int32_t y0 = (int32_t)floorf(cy - r - sw - 2.0f);
        int32_t y1 = (int32_t)ceilf(cy + r + sw + 2.0f);
        for (int32_t y = y0; y <= y1; ++y) {
            float py = (float)y + 0.5f;
            for (int32_t x = x0; x <= x1; ++x) {
                float px = (float)x + 0.5f;
                float dx = px - cx, dy = py - cy;
                float ang = atan2f(dx, -dy);
                float d = fabsf(sqrtf(dx * dx + dy * dy) - r) - sw;
                if (fabsf(ang) > 0.55f && d < 1.2f) {
                    blend_pixel_xrgb(fb, w, h, x, y, accent, chg_clamp01(0.5f - d));
                }
            }
        }
        draw_sdf_capsule(fb, w, h, cx, cy - r * 1.15f, cx, cy - r * 0.10f, sw, accent, 1.0f);
        return;
    }

    if (fsm && fsm->tel.speed == REC_CHG_SPEED_FULL) {
        /* Crisp checkmark */
        draw_sdf_capsule(fb, w, h, cx - sz * 0.30f, cy + sz * 0.02f,
                         cx - sz * 0.06f, cy + sz * 0.26f, sw, accent, 1.0f);
        draw_sdf_capsule(fb, w, h, cx - sz * 0.06f, cy + sz * 0.26f,
                         cx + sz * 0.34f, cy - sz * 0.24f, sw, accent, 1.0f);
        return;
    }

    if (fsm && fsm->tel.speed == REC_CHG_SPEED_WIRELESS) {
        /* Wireless charging: upper twin concentric arcs + central bolt */
        for (int ring = 0; ring < 2; ++ring) {
            float rr = sz * (ring == 0 ? 0.28f : 0.44f);
            float acy = cy + sz * 0.10f;
            int32_t x0 = (int32_t)floorf(cx - rr - sw - 2.0f);
            int32_t x1 = (int32_t)ceilf(cx + rr + sw + 2.0f);
            int32_t y0 = (int32_t)floorf(acy - rr - sw - 2.0f);
            int32_t y1 = (int32_t)ceilf(acy + 2.0f);
            for (int32_t y = y0; y <= y1; ++y) {
                float py = (float)y + 0.5f;
                for (int32_t x = x0; x <= x1; ++x) {
                    float px = (float)x + 0.5f;
                    float dx = px - cx, dy = py - acy;
                    float ang = fabsf(atan2f(dx, -dy));
                    if (ang <= 0.78f) {
                        float d = fabsf(sqrtf(dx * dx + dy * dy) - rr) - (sw * 0.78f);
                        if (d < 1.2f) {
                            blend_pixel_xrgb(fb, w, h, x, y, accent, chg_clamp01(0.5f - d));
                        }
                    }
                }
            }
        }
        draw_sdf_capsule(fb, w, h, cx + sz * 0.03f, cy - sz * 0.05f,
                         cx - sz * 0.09f, cy + sz * 0.14f, sw * 0.75f, accent, 1.0f);
        draw_sdf_capsule(fb, w, h, cx - sz * 0.09f, cy + sz * 0.14f,
                         cx + sz * 0.09f, cy + sz * 0.14f, sw * 0.75f, accent, 1.0f);
        draw_sdf_capsule(fb, w, h, cx + sz * 0.09f, cy + sz * 0.14f,
                         cx - sz * 0.03f, cy + sz * 0.34f, sw * 0.75f, accent, 1.0f);
        return;
    }

    if (fsm && fsm->tel.online_valid && !fsm->tel.charger_online) {
        /* Disconnected: small horizontal dash */
        draw_sdf_capsule(fb, w, h, cx - sz * 0.24f, cy, cx + sz * 0.24f, cy, sw, accent, 1.0f);
        return;
    }

    /* Classic sleek HarmonyOS lightning bolt (double accent for super-fast) */
    draw_sdf_capsule(fb, w, h, cx + sz * 0.06f, cy - sz * 0.40f,
                     cx - sz * 0.20f, cy + sz * 0.02f, sw, accent, 1.0f);
    draw_sdf_capsule(fb, w, h, cx - sz * 0.20f, cy + sz * 0.02f,
                     cx + sz * 0.16f, cy + sz * 0.02f, sw, accent, 1.0f);
    draw_sdf_capsule(fb, w, h, cx + sz * 0.16f, cy + sz * 0.02f,
                     cx - sz * 0.08f, cy + sz * 0.40f, sw, accent, 1.0f);
    if (fsm && fsm->tel.speed == REC_CHG_SPEED_SUPER_FAST) {
        /* Secondary twin micro-bolt shimmer on right for Super Fast Charging */
        float ox = sz * 0.30f;
        draw_sdf_capsule(fb, w, h, cx + ox + sz * 0.04f, cy - sz * 0.22f,
                         cx + ox - sz * 0.11f, cy + sz * 0.01f, sw * 0.65f, 0x45C4B0U, 0.90f);
        draw_sdf_capsule(fb, w, h, cx + ox - sz * 0.11f, cy + sz * 0.01f,
                         cx + ox + sz * 0.09f, cy + sz * 0.01f, sw * 0.65f, 0x45C4B0U, 0.90f);
        draw_sdf_capsule(fb, w, h, cx + ox + sz * 0.09f, cy + sz * 0.01f,
                         cx + ox - sz * 0.05f, cy + sz * 0.24f, sw * 0.65f, 0x45C4B0U, 0.90f);
    }
}

/* === 5. Independent Geometric Vector Stroke Font (ASCII + 27 Charger Hanzi) === */

#define SEG(x0, y0, x1, y1) (uint16_t)((((x0) & 0xFU) << 12) | (((y0) & 0xFU) << 8) | (((x1) & 0xFU) << 4) | ((y1) & 0xFU))

typedef struct {
    uint32_t codepoint;
    uint8_t adv_14; /* Horizontal advance in 0..14 units */
    uint8_t count;
    uint16_t segs[16];
} chg_stroke_glyph_t;

static const chg_stroke_glyph_t kChgGlyphs[] = {
    /* Space */
    { ' ', 7U, 0U, { 0 } },
    /* Digits 0..9 (rounded HarmonyOS-inspired geometric proportions) */
    { '0', 11U, 8U, { SEG(4,1,7,1), SEG(7,1,9,3), SEG(9,3,9,11), SEG(9,11,7,13), SEG(7,13,4,13), SEG(4,13,2,11), SEG(2,11,2,3), SEG(2,3,4,1) } },
    { '1',  9U, 3U, { SEG(3,3,6,1), SEG(6,1,6,13), SEG(3,13,9,13) } },
    { '2', 11U, 6U, { SEG(2,3,4,1), SEG(4,1,7,1), SEG(7,1,9,3), SEG(9,3,9,5), SEG(9,5,2,13), SEG(2,13,9,13) } },
    { '3', 11U, 8U, { SEG(2,2,4,1), SEG(4,1,7,1), SEG(7,1,9,3), SEG(9,3,7,7), SEG(5,7,7,7), SEG(7,7,9,10), SEG(9,10,7,13), SEG(7,13,2,12) } },
    { '4', 11U, 3U, { SEG(8,13,8,1), SEG(8,1,2,9), SEG(2,9,10,9) } },
    { '5', 11U, 7U, { SEG(9,1,2,1), SEG(2,1,2,6), SEG(2,6,7,6), SEG(7,6,9,8), SEG(9,8,9,11), SEG(9,11,7,13), SEG(7,13,2,13) } },
    { '6', 11U, 9U, { SEG(8,1,4,1), SEG(4,1,2,4), SEG(2,4,2,11), SEG(2,11,4,13), SEG(4,13,7,13), SEG(7,13,9,11), SEG(9,11,9,8), SEG(9,8,7,6), SEG(7,6,2,6) } },
    { '7', 11U, 2U, { SEG(2,1,9,1), SEG(9,1,4,13) } },
    { '8', 11U, 15U, { SEG(4,1,7,1), SEG(7,1,9,3), SEG(9,3,9,5), SEG(9,5,7,7), SEG(7,7,4,7), SEG(4,7,2,5), SEG(2,5,2,3), SEG(2,3,4,1), SEG(4,7,2,9), SEG(2,9,2,11), SEG(2,11,4,13), SEG(4,13,7,13), SEG(7,13,9,11), SEG(9,11,9,9), SEG(9,9,7,7) } },
    { '9', 11U, 10U, { SEG(9,6,7,7), SEG(7,7,4,7), SEG(4,7,2,5), SEG(2,5,2,3), SEG(2,3,4,1), SEG(4,1,7,1), SEG(7,1,9,3), SEG(9,3,9,10), SEG(9,10,7,13), SEG(7,13,3,13) } },
    /* Punctuation & Symbols */
    { '%', 13U, 9U, { SEG(2,13,10,1), SEG(3,1,4,2), SEG(4,2,3,4), SEG(3,4,2,2), SEG(2,2,3,1), SEG(9,10,10,11), SEG(10,11,9,13), SEG(9,13,8,11), SEG(8,11,9,10) } },
    { '.',  5U, 1U, { SEG(2,12,2,13) } },
    { '-',  9U, 1U, { SEG(2,7,7,7) } },
    { '+', 10U, 2U, { SEG(2,7,8,7), SEG(5,4,5,10) } },
    { ':',  5U, 2U, { SEG(2,4,2,5), SEG(2,11,2,12) } },
    { '/',  9U, 1U, { SEG(2,13,7,1) } },
    { 0x00B0U, 7U, 4U, { SEG(2,1,5,1), SEG(5,1,5,4), SEG(5,4,2,4), SEG(2,4,2,1) } }, /* ° */
    /* Uppercase A..Z */
    { 'A', 11U, 3U, { SEG(1,13,5,1), SEG(5,1,9,13), SEG(3,9,7,9) } },
    { 'B', 11U, 8U, { SEG(2,1,2,13), SEG(2,1,7,1), SEG(7,1,9,4), SEG(9,4,7,7), SEG(2,7,8,7), SEG(8,7,9,10), SEG(9,10,7,13), SEG(7,13,2,13) } },
    { 'C', 11U, 5U, { SEG(9,3,7,1), SEG(7,1,3,1), SEG(3,1,2,12), SEG(2,12,7,13), SEG(7,13,9,11) } },
    { 'D', 11U, 6U, { SEG(2,1,2,13), SEG(2,1,7,1), SEG(7,1,9,5), SEG(9,5,9,9), SEG(9,9,7,13), SEG(7,13,2,13) } },
    { 'E', 10U, 4U, { SEG(2,1,2,13), SEG(2,1,8,1), SEG(2,7,7,7), SEG(2,13,8,13) } },
    { 'F', 10U, 3U, { SEG(2,1,2,13), SEG(2,1,8,1), SEG(2,7,7,7) } },
    { 'G', 11U, 6U, { SEG(9,3,7,1), SEG(7,1,3,1), SEG(3,1,2,12), SEG(2,12,8,13), SEG(8,13,9,7), SEG(9,7,6,7) } },
    { 'H', 11U, 3U, { SEG(2,1,2,13), SEG(9,1,9,13), SEG(2,7,9,7) } },
    { 'I',  7U, 3U, { SEG(2,1,5,1), SEG(3,1,3,13), SEG(2,13,5,13) } },
    { 'J', 10U, 4U, { SEG(3,1,8,1), SEG(7,1,7,11), SEG(7,11,5,13), SEG(5,13,2,11) } },
    { 'K', 11U, 3U, { SEG(2,1,2,13), SEG(9,1,2,7), SEG(4,6,9,13) } },
    { 'L', 10U, 2U, { SEG(2,1,2,13), SEG(2,13,8,13) } },
    { 'M', 13U, 4U, { SEG(2,13,2,1), SEG(2,1,6,8), SEG(6,8,10,1), SEG(10,1,10,13) } },
    { 'N', 11U, 3U, { SEG(2,13,2,1), SEG(2,1,9,13), SEG(9,13,9,1) } },
    { 'O', 11U, 4U, { SEG(2,1,8,1), SEG(8,1,8,13), SEG(8,13,2,13), SEG(2,13,2,1) } },
    { 'P', 11U, 4U, { SEG(2,13,2,1), SEG(2,1,8,1), SEG(8,1,8,7), SEG(8,7,2,7) } },
    { 'Q', 11U, 5U, { SEG(2,1,8,1), SEG(8,1,8,12), SEG(8,12,2,12), SEG(2,12,2,1), SEG(6,9,9,13) } },
    { 'R', 11U, 5U, { SEG(2,13,2,1), SEG(2,1,8,1), SEG(8,1,8,7), SEG(8,7,2,7), SEG(5,7,9,13) } },
    { 'S', 11U, 5U, { SEG(9,2,3,1), SEG(3,1,2,6), SEG(2,6,9,8), SEG(9,8,8,13), SEG(8,13,2,12) } },
    { 'T', 11U, 2U, { SEG(1,1,9,1), SEG(5,1,5,13) } },
    { 'U', 11U, 4U, { SEG(2,1,2,11), SEG(2,11,5,13), SEG(5,13,8,11), SEG(8,11,8,1) } },
    { 'V', 11U, 2U, { SEG(1,1,5,13), SEG(5,13,9,1) } },
    { 'W', 13U, 4U, { SEG(1,1,3,13), SEG(3,13,6,6), SEG(6,6,9,13), SEG(9,13,11,1) } },
    { 'X', 11U, 2U, { SEG(2,1,9,13), SEG(9,1,2,13) } },
    { 'Y', 11U, 3U, { SEG(1,1,5,7), SEG(9,1,5,7), SEG(5,7,5,13) } },
    { 'Z', 11U, 3U, { SEG(2,1,9,1), SEG(9,1,2,13), SEG(2,13,9,13) } },
    /* Lowercase a..z */
    { 'a', 10U, 5U, { SEG(3,5,8,5), SEG(8,5,8,13), SEG(8,8,2,8), SEG(2,8,2,13), SEG(2,13,8,13) } },
    { 'b', 10U, 4U, { SEG(2,1,2,13), SEG(2,6,8,6), SEG(8,6,8,13), SEG(8,13,2,13) } },
    { 'c',  9U, 3U, { SEG(8,6,2,6), SEG(2,6,2,13), SEG(2,13,8,13) } },
    { 'd', 10U, 4U, { SEG(8,1,8,13), SEG(8,6,2,6), SEG(2,6,2,13), SEG(2,13,8,13) } },
    { 'e', 10U, 5U, { SEG(2,9,8,9), SEG(8,9,8,6), SEG(8,6,2,6), SEG(2,6,2,13), SEG(2,13,8,13) } },
    { 'f',  8U, 3U, { SEG(6,1,4,1), SEG(4,1,4,13), SEG(2,6,6,6) } },
    { 'g', 10U, 5U, { SEG(8,6,2,6), SEG(2,6,2,11), SEG(2,11,8,11), SEG(8,6,8,14), SEG(8,14,3,14) } },
    { 'h', 10U, 3U, { SEG(2,1,2,13), SEG(2,6,8,6), SEG(8,6,8,13) } },
    { 'i',  5U, 2U, { SEG(2,2,2,3), SEG(2,6,2,13) } },
    { 'j',  7U, 3U, { SEG(4,2,4,3), SEG(4,6,4,14), SEG(4,14,2,14) } },
    { 'k',  9U, 3U, { SEG(2,1,2,13), SEG(7,6,2,9), SEG(4,8,8,13) } },
    { 'l',  5U, 1U, { SEG(2,1,2,13) } },
    { 'm', 13U, 4U, { SEG(1,6,1,13), SEG(1,6,11,6), SEG(6,6,6,13), SEG(11,6,11,13) } },
    { 'n', 10U, 3U, { SEG(2,6,2,13), SEG(2,6,8,6), SEG(8,6,8,13) } },
    { 'o', 10U, 4U, { SEG(2,6,8,6), SEG(8,6,8,13), SEG(8,13,2,13), SEG(2,13,2,6) } },
    { 'p', 10U, 4U, { SEG(2,6,2,14), SEG(2,6,8,6), SEG(8,6,8,12), SEG(8,12,2,12) } },
    { 'q', 10U, 4U, { SEG(8,6,8,14), SEG(8,6,2,6), SEG(2,6,2,12), SEG(2,12,8,12) } },
    { 'r',  8U, 2U, { SEG(2,6,2,13), SEG(2,7,7,6) } },
    { 's',  9U, 5U, { SEG(7,6,2,6), SEG(2,6,2,9), SEG(2,9,7,10), SEG(7,10,7,13), SEG(7,13,2,13) } },
    { 't',  8U, 3U, { SEG(4,2,4,13), SEG(2,6,6,6), SEG(4,13,7,13) } },
    { 'u', 10U, 3U, { SEG(2,6,2,13), SEG(2,13,8,13), SEG(8,6,8,13) } },
    { 'v', 10U, 2U, { SEG(2,6,5,13), SEG(5,13,8,6) } },
    { 'w', 12U, 4U, { SEG(1,6,3,13), SEG(3,13,6,8), SEG(6,8,9,13), SEG(9,13,11,6) } },
    { 'x',  9U, 2U, { SEG(2,6,7,13), SEG(7,6,2,13) } },
    { 'y', 10U, 2U, { SEG(2,6,5,11), SEG(8,6,3,14) } },
    { 'z',  9U, 3U, { SEG(2,6,7,6), SEG(7,6,2,13), SEG(2,13,7,13) } },
    /* 27 Independent Simplified Chinese Charger UI Glyphs */
    /* 正 */
    { 0x6B63U, 15U, 5U, { SEG(2,2,12,2), SEG(7,2,7,12), SEG(7,7,11,7), SEG(3,6,3,12), SEG(1,12,13,12) } },
    /* 在 */
    { 0x5728U, 15U, 6U, { SEG(2,3,12,3), SEG(7,1,2,10), SEG(4,7,4,13), SEG(6,7,12,7), SEG(9,5,9,12), SEG(5,12,13,12) } },
    /* 开 */
    { 0x5F00U, 15U, 5U, { SEG(2,3,12,3), SEG(1,7,13,7), SEG(5,3,5,9), SEG(5,9,3,13), SEG(9,3,9,13) } },
    /* 机 */
    { 0x673AU, 15U, 9U, { SEG(1,5,6,5), SEG(4,1,4,13), SEG(4,5,1,11), SEG(4,6,6,9), SEG(8,3,8,10), SEG(8,10,7,13), SEG(8,3,11,3), SEG(11,3,11,12), SEG(11,12,13,12) } },
    /* 即 */
    { 0x5373U, 15U, 11U, { SEG(2,2,6,2), SEG(6,2,6,7), SEG(2,5,6,5), SEG(2,7,6,7), SEG(2,2,2,12), SEG(2,12,6,10), SEG(5,8,7,11), SEG(9,3,13,3), SEG(13,3,13,9), SEG(13,9,11,9), SEG(9,3,9,13) } },
    /* 将 */
    { 0x5C06U, 15U, 10U, { SEG(4,1,4,13), SEG(2,4,3,6), SEG(1,10,4,8), SEG(9,1,6,5), SEG(8,2,12,2), SEG(12,2,6,7), SEG(6,9,13,9), SEG(11,7,11,13), SEG(11,13,9,12), SEG(7,10,9,11) } },
    /* 关 */
    { 0x5173U, 15U, 7U, { SEG(4,1,6,4), SEG(10,1,8,4), SEG(2,5,12,5), SEG(1,8,13,8), SEG(7,5,7,8), SEG(7,8,2,13), SEG(7,8,12,13) } },
    /* 充 */
    { 0x5145U, 15U, 10U, { SEG(7,1,7,3), SEG(2,3,12,3), SEG(7,3,3,7), SEG(3,7,11,7), SEG(10,5,12,8), SEG(5,8,5,10), SEG(5,10,2,13), SEG(9,8,9,12), SEG(9,12,13,12), SEG(13,12,13,10) } },
    /* 电 */
    { 0x7535U, 15U, 8U, { SEG(3,3,11,3), SEG(3,3,3,9), SEG(11,3,11,9), SEG(3,6,11,6), SEG(3,9,11,9), SEG(7,1,7,12), SEG(7,12,13,12), SEG(13,12,13,10) } },
    /* 器 */
    { 0x5668U, 15U, 15U, { SEG(2,2,5,2), SEG(5,2,5,5), SEG(2,5,5,5), SEG(2,2,2,5), SEG(9,2,12,2), SEG(12,2,12,5), SEG(9,5,12,5), SEG(9,2,9,5), SEG(3,7,11,7), SEG(7,5,2,10), SEG(7,7,12,10), SEG(2,10,5,10), SEG(2,13,5,13), SEG(9,10,12,10), SEG(9,13,12,13) } },
    /* 已 */
    { 0x5DF2U, 15U, 6U, { SEG(3,2,11,2), SEG(11,2,11,6), SEG(3,6,11,6), SEG(3,4,3,12), SEG(3,12,12,12), SEG(12,12,12,10) } },
    /* 断 */
    { 0x65ADU, 15U, 12U, { SEG(3,3,4,4), SEG(6,3,5,4), SEG(3,6,7,6), SEG(5,2,5,10), SEG(5,6,3,9), SEG(1,3,1,12), SEG(1,12,7,12), SEG(12,2,9,3), SEG(9,3,9,9), SEG(9,9,7,13), SEG(9,6,13,6), SEG(11,6,11,13) } },
    /* 满 */
    { 0x6EE1U, 15U, 13U, { SEG(2,2,3,4), SEG(1,6,3,7), SEG(2,12,3,9), SEG(5,3,13,3), SEG(7,1,7,4), SEG(11,1,11,4), SEG(5,6,13,6), SEG(5,8,13,8), SEG(5,8,5,13), SEG(13,8,13,13), SEG(9,6,9,12), SEG(7,9,6,12), SEG(11,9,12,12) } },
    /* 超 */
    { 0x8D85U, 15U, 13U, { SEG(2,4,6,4), SEG(4,1,4,7), SEG(1,7,7,7), SEG(4,7,4,11), SEG(4,9,6,9), SEG(2,9,1,13), SEG(2,11,13,13), SEG(8,2,12,2), SEG(12,2,11,6), SEG(10,2,8,6), SEG(8,8,12,8), SEG(12,8,12,11), SEG(8,8,8,11) } },
    /* 级 */
    { 0x7EA7U, 15U, 11U, { SEG(4,1,2,5), SEG(2,5,5,5), SEG(5,4,2,8), SEG(2,8,5,8), SEG(1,11,5,10), SEG(7,3,12,3), SEG(8,3,6,13), SEG(12,3,10,7), SEG(10,7,12,7), SEG(12,7,8,13), SEG(8,7,13,13) } },
    /* 快 */
    { 0x5FEBU, 15U, 9U, { SEG(2,5,1,8), SEG(3,1,3,13), SEG(4,4,5,6), SEG(6,4,12,4), SEG(12,4,12,8), SEG(5,8,13,8), SEG(9,1,9,8), SEG(9,8,5,13), SEG(9,8,13,13) } },
    /* 速 */
    { 0x901FU, 15U, 12U, { SEG(2,2,3,4), SEG(1,6,3,6), SEG(3,6,2,10), SEG(1,11,13,13), SEG(6,3,12,3), SEG(6,5,12,5), SEG(12,5,12,8), SEG(6,8,12,8), SEG(6,5,6,8), SEG(9,1,9,11), SEG(9,8,6,11), SEG(9,8,12,11) } },
    /* 无 */
    { 0x65E0U, 15U, 7U, { SEG(3,3,11,3), SEG(1,7,13,7), SEG(7,3,7,7), SEG(7,7,2,13), SEG(8,7,8,12), SEG(8,12,13,12), SEG(13,12,13,10) } },
    /* 线 */
    { 0x7EBFU, 15U, 11U, { SEG(4,1,2,5), SEG(2,5,5,5), SEG(5,4,2,8), SEG(2,8,5,8), SEG(1,11,5,10), SEG(6,5,12,4), SEG(6,8,13,7), SEG(8,1,12,12), SEG(12,12,13,10), SEG(12,9,7,13), SEG(10,2,12,3) } },
    /* 长 */
    { 0x957FU, 15U, 5U, { SEG(11,2,5,6), SEG(5,2,5,12), SEG(5,12,9,10), SEG(2,7,12,7), SEG(6,7,13,13) } },
    /* 按 */
    { 0x6309U, 15U, 11U, { SEG(1,5,5,5), SEG(3,1,3,13), SEG(1,9,5,7), SEG(9,1,9,3), SEG(6,3,13,3), SEG(6,3,6,5), SEG(13,3,13,5), SEG(9,5,7,10), SEG(7,10,12,12), SEG(11,6,6,13), SEG(5,8,13,8) } },
    /* 源 */
    { 0x6E90U, 15U, 13U, { SEG(2,2,3,4), SEG(1,6,3,7), SEG(2,12,3,9), SEG(5,2,13,2), SEG(5,2,5,12), SEG(7,5,12,5), SEG(12,5,12,9), SEG(7,7,12,7), SEG(7,9,12,9), SEG(7,5,7,9), SEG(9,9,9,13), SEG(7,11,6,12), SEG(11,11,12,12) } },
    /* 键 */
    { 0x952EU, 15U, 14U, { SEG(3,1,1,5), SEG(2,4,5,4), SEG(2,7,5,7), SEG(1,9,5,9), SEG(3,4,3,12), SEG(3,12,5,11), SEG(6,5,8,5), SEG(8,5,6,9), SEG(6,9,13,13), SEG(9,4,12,4), SEG(8,6,13,6), SEG(9,8,12,8), SEG(8,10,13,10), SEG(10,2,10,11) } },
    /* 温 */
    { 0x6E29U, 15U, 13U, { SEG(2,2,3,4), SEG(1,6,3,7), SEG(2,12,3,9), SEG(6,2,12,2), SEG(12,2,12,7), SEG(6,4,12,4), SEG(6,7,12,7), SEG(6,2,6,7), SEG(6,9,12,9), SEG(6,9,6,12), SEG(12,9,12,12), SEG(9,9,9,12), SEG(5,12,13,12) } },
    /* 度 */
    { 0x5EA6U, 15U, 10U, { SEG(7,1,7,3), SEG(3,3,12,3), SEG(3,3,3,9), SEG(3,9,1,13), SEG(4,6,12,6), SEG(6,4,6,8), SEG(10,4,10,8), SEG(6,8,10,8), SEG(5,10,11,10), SEG(11,10,5,13) } },
    /* 异 */
    { 0x5F02U, 15U, 8U, { SEG(3,2,11,2), SEG(11,2,11,5), SEG(3,5,11,5), SEG(3,2,3,7), SEG(3,7,12,7), SEG(2,10,12,10), SEG(5,8,5,13), SEG(9,8,9,13) } },
    /* 常 */
    { 0x5E38U, 15U, 13U, { SEG(7,1,7,3), SEG(4,1,5,3), SEG(10,1,9,3), SEG(2,4,12,4), SEG(2,4,2,6), SEG(12,4,12,6), SEG(5,6,9,6), SEG(5,8,9,8), SEG(3,10,11,10), SEG(3,10,3,13), SEG(11,10,11,13), SEG(7,8,7,13), SEG(5,6,5,8) } }
};

static const chg_stroke_glyph_t *find_glyph(uint32_t cp) {
    size_t n = sizeof(kChgGlyphs) / sizeof(kChgGlyphs[0]);
    for (size_t i = 0U; i < n; ++i) {
        if (kChgGlyphs[i].codepoint == cp) return &kChgGlyphs[i];
    }
    return NULL;
}

static size_t decode_utf8_one(const char *s, uint32_t *out_cp) {
    const unsigned char *p = (const unsigned char *)s;
    if (!p || !p[0]) { *out_cp = 0U; return 0U; }
    if (p[0] < 0x80U) {
        *out_cp = (uint32_t)p[0];
        return 1U;
    }
    if ((p[0] & 0xE0U) == 0xC0U && (p[1] & 0xC0U) == 0x80U) {
        *out_cp = ((uint32_t)(p[0] & 0x1FU) << 6) | (uint32_t)(p[1] & 0x3FU);
        return 2U;
    }
    if ((p[0] & 0xF0U) == 0xE0U && (p[1] & 0xC0U) == 0x80U && (p[2] & 0xC0U) == 0x80U) {
        *out_cp = ((uint32_t)(p[0] & 0x0FU) << 12) |
                  ((uint32_t)(p[1] & 0x3FU) << 6) |
                  (uint32_t)(p[2] & 0x3FU);
        return 3U;
    }
    if ((p[0] & 0xF8U) == 0xF0U && (p[1] & 0xC0U) == 0x80U &&
        (p[2] & 0xC0U) == 0x80U && (p[3] & 0xC0U) == 0x80U) {
        *out_cp = ((uint32_t)(p[0] & 0x07U) << 18) |
                  ((uint32_t)(p[1] & 0x3FU) << 12) |
                  ((uint32_t)(p[2] & 0x3FU) << 6) |
                  (uint32_t)(p[3] & 0x3FU);
        return 4U;
    }
    *out_cp = '?';
    return 1U;
}

int rec_charger_has_all_glyphs(const char *utf8_text) {
    if (!utf8_text) return 0;
    const char *p = utf8_text;
    while (*p) {
        uint32_t cp = 0U;
        size_t step = decode_utf8_one(p, &cp);
        if (step == 0U) break;
        if (!find_glyph(cp)) return 0;
        p += step;
    }
    return 1;
}

static float measure_stroke_text_w(const char *utf8_text, float glyph_h) {
    if (!utf8_text || !utf8_text[0]) return 0.0f;
    float unit = glyph_h / 14.0f;
    float total = 0.0f;
    const char *p = utf8_text;
    while (*p) {
        uint32_t cp = 0U;
        size_t step = decode_utf8_one(p, &cp);
        if (step == 0U) break;
        const chg_stroke_glyph_t *g = find_glyph(cp);
        float adv = g ? (float)g->adv_14 : 9.0f;
        total += adv * unit;
        p += step;
    }
    return total;
}

static void draw_stroke_text_centered(uint32_t *fb, uint32_t w, uint32_t h,
                                      const char *utf8_text,
                                      float cx, float cy, float glyph_h,
                                      float stroke_ratio, uint32_t rgb24, float alpha) {
    if (!utf8_text || !utf8_text[0]) return;
    float total_w = measure_stroke_text_w(utf8_text, glyph_h);
    float unit = glyph_h / 14.0f;
    float rad = glyph_h * stroke_ratio;
    if (rad < 1.1f) rad = 1.1f;

    float pen_x = cx - total_w * 0.5f;
    float top_y = cy - glyph_h * 0.5f;

    const char *p = utf8_text;
    while (*p) {
        uint32_t cp = 0U;
        size_t step = decode_utf8_one(p, &cp);
        if (step == 0U) break;
        const chg_stroke_glyph_t *g = find_glyph(cp);
        if (g) {
            for (uint8_t si = 0U; si < g->count; ++si) {
                uint16_t s = g->segs[si];
                float x0 = pen_x + (float)((s >> 12) & 0xFU) * unit;
                float y0 = top_y + (float)((s >> 8)  & 0xFU) * unit;
                float x1 = pen_x + (float)((s >> 4)  & 0xFU) * unit;
                float y1 = top_y + (float)(s         & 0xFU) * unit;
                draw_sdf_capsule(fb, w, h, x0, y0, x1, y1, rad, rgb24, alpha);
            }
            pen_x += (float)g->adv_14 * unit;
        } else {
            pen_x += 9.0f * unit;
        }
        p += step;
    }
}

static void draw_hold_progress_bar(uint32_t *fb, uint32_t w, uint32_t h,
                                   float cx, float cy, float bar_w, float bar_h,
                                   float frac01) {
    float hx = bar_w * 0.5f;
    float hy = bar_h * 0.5f;
    float r = hy;
    int32_t x0 = (int32_t)floorf(cx - hx - 2.0f);
    int32_t x1 = (int32_t)ceilf(cx + hx + 2.0f);
    int32_t y0 = (int32_t)floorf(cy - hy - 2.0f);
    int32_t y1 = (int32_t)ceilf(cy + hy + 2.0f);
    if (x0 < 0) x0 = 0;
    if (y0 < 0) y0 = 0;
    if (x1 >= (int32_t)w) x1 = (int32_t)w - 1;
    if (y1 >= (int32_t)h) y1 = (int32_t)h - 1;

    float fill_x = (cx - hx) + bar_w * chg_clamp01(frac01);
    for (int32_t y = y0; y <= y1; ++y) {
        float py = (float)y + 0.5f;
        for (int32_t x = x0; x <= x1; ++x) {
            float px = (float)x + 0.5f;
            float d = chg_sd_round_box(px, py, cx, cy, hx, hy, r);
            float cov = chg_clamp01(0.5f - d);
            if (cov > 0.002f) {
                uint32_t col = 0x261E22U;
                if (px <= fill_x) {
                    float t = chg_clamp01((px - (cx - hx)) / (bar_w > 1.0f ? bar_w : 1.0f));
                    col = lerp_rgb24(0xD62846U, 0xF38FA3U, t);
                }
                blend_pixel_xrgb(fb, w, h, x, y, col, cov);
            }
        }
    }
}

int rec_charger_render_frame(uint32_t *fb_xrgb,
                             uint32_t fb_w, uint32_t fb_h,
                             const rec_charger_fsm_t *fsm,
                             rec_lang_t lang,
                             uint64_t now_ms,
                             rec_charger_render_stats_t *out_stats) {
    if (!fb_xrgb || fb_w < 120U || fb_h < 160U || fb_w > 4096U || fb_h > 4096U || !fsm) {
        return -1;
    }

    size_t total_px = (size_t)fb_w * (size_t)fb_h;
    /* Pure `#000000` OLED canvas */
    memset(fb_xrgb, 0, total_px * sizeof(uint32_t));

    rec_charger_telemetry_t tel = fsm->tel;
    rec_charger_sanitize_telemetry(&tel);

    int32_t shift_dx = 0, shift_dy = 0;
    rec_charger_burnin_offset(fsm->wake_count, fb_w, fb_h, &shift_dx, &shift_dy);

    float sx = (float)fb_w / 1440.0f;
    float sy = (float)fb_h / 3200.0f;
    float s = sx < sy ? sx : sy;

    float cx = (float)fb_w * 0.5f + (float)shift_dx;
    float cy = (float)fb_h * 0.42f + (float)shift_dy;

    /* Choose OLED-safe PaeoniaOS botanical/jade accent palette */
    uint32_t col_start = 0x23644CU;
    uint32_t col_end   = 0x34B388U;
    if (fsm->pending_action == REC_CHG_ACT_REBOOT_SYSTEM) {
        col_start = 0xD62846U;
        col_end   = 0xF38FA3U;
    } else if (tel.online_valid && !tel.charger_online) {
        col_start = 0x5E5258U;
        col_end   = 0x82757CU;
    } else if (tel.capacity_valid && tel.capacity_pct <= 15) {
        col_start = 0xFF7849U;
        col_end   = 0xFFA63BU;
    } else if (tel.speed == REC_CHG_SPEED_SUPER_FAST) {
        col_start = 0x23644CU;
        col_end   = 0x45C4B0U;
    } else if (tel.speed == REC_CHG_SPEED_WIRELESS) {
        col_start = 0x28B87EU;
        col_end   = 0x45C4B0U;
    } else if (tel.speed == REC_CHG_SPEED_FULL) {
        col_start = 0x28B87EU;
        col_end   = 0x45D49BU;
    }

    /* 1. Centered PaeoniaOS circular progress ring */
    float ring_r = 232.0f * s;
    float ring_hw = 12.0f * s;
    if (ring_hw < 2.0f) ring_hw = 2.0f;
    float prog = 0.0f;
    if (fsm->pending_action == REC_CHG_ACT_REBOOT_SYSTEM) {
        prog = 1.0f;
    } else if (tel.capacity_valid) {
        prog = (float)tel.capacity_pct / 100.0f;
    }
    draw_sdf_ring_progress(fb_xrgb, fb_w, fb_h, cx, cy, ring_r, ring_hw, prog, col_start, col_end);

    /* 2. Top status icon inside ring */
    draw_status_icon(fb_xrgb, fb_w, fb_h, cx, cy - 92.0f * s, 86.0f * s, fsm, col_end);

    /* 3. Center percentage text inside ring */
    char pct_buf[16];
    if (tel.capacity_valid) {
        snprintf(pct_buf, sizeof(pct_buf), "%d%%", tel.capacity_pct);
    } else {
        snprintf(pct_buf, sizeof(pct_buf), "--%%");
    }
    draw_stroke_text_centered(fb_xrgb, fb_w, fb_h, pct_buf,
                              cx, cy + 28.0f * s, 108.0f * s, 0.055f, 0xFBF8F9U, 1.0f);

    /* 4. Primary bilingual charging status below ring */
    const char *status_str = rec_charger_status_text(lang, fsm);
    draw_stroke_text_centered(fb_xrgb, fb_w, fb_h, status_str,
                              cx, cy + 324.0f * s, 50.0f * s, 0.052f, 0xEDE6EAU, 0.96f);

    /* 5. Secondary telemetry readout (wattage + battery temperature, zero U+00B7) */
    char tel_buf[64] = {0};
    if (tel.power_valid && tel.power_mw > 0 && tel.temp_valid) {
        int pw_d10 = (tel.power_mw + 50) / 100;
        int t_abs = tel.batt_temp_deci_c < 0 ? -tel.batt_temp_deci_c : tel.batt_temp_deci_c;
        snprintf(tel_buf, sizeof(tel_buf), "%d.%dW   %s%d.%d\xC2\xB0""C",
                 pw_d10 / 10, pw_d10 % 10,
                 tel.batt_temp_deci_c < 0 ? "-" : "",
                 t_abs / 10, t_abs % 10);
    } else if (tel.power_valid && tel.power_mw > 0) {
        int pw_d10 = (tel.power_mw + 50) / 100;
        snprintf(tel_buf, sizeof(tel_buf), "%d.%dW", pw_d10 / 10, pw_d10 % 10);
    } else if (tel.temp_valid) {
        int t_abs = tel.batt_temp_deci_c < 0 ? -tel.batt_temp_deci_c : tel.batt_temp_deci_c;
        snprintf(tel_buf, sizeof(tel_buf), "%s%d.%d\xC2\xB0""C",
                 tel.batt_temp_deci_c < 0 ? "-" : "",
                 t_abs / 10, t_abs % 10);
    }
    if (tel_buf[0]) {
        uint32_t tel_col = tel.temp_abnormal ? 0xFFA63BU : 0xA89CA1U;
        draw_stroke_text_centered(fb_xrgb, fb_w, fb_h, tel_buf,
                                  cx, cy + 402.0f * s, 38.0f * s, 0.052f, tel_col, 0.92f);
    }
    if (tel.temp_abnormal) {
        const char *warn_str = (lang == REC_LANG_EN) ? "Temp Alert" : "温度异常";
        draw_stroke_text_centered(fb_xrgb, fb_w, fb_h, warn_str,
                                  cx, cy + 462.0f * s, 36.0f * s, 0.052f, 0xFF7849U, 0.95f);
    } else if (fsm->last_boot_block_reason != REC_CHG_BOOT_BLOCK_NONE) {
        const char *warn_str = (lang == REC_LANG_EN) ? "Power Alert" : "电源异常";
        if (fsm->last_boot_block_reason == REC_CHG_BOOT_BLOCK_UNPLUGGED) {
            warn_str = (lang == REC_LANG_EN) ? "Charger Disconnected" : "充电器已断开";
        } else if (fsm->last_boot_block_reason == REC_CHG_BOOT_BLOCK_LOW_BATTERY) {
            warn_str = (lang == REC_LANG_EN) ? "Low Battery" : "正在充电";
        } else if (fsm->last_boot_block_reason == REC_CHG_BOOT_BLOCK_MISC_CLEAR_FAIL) {
            warn_str = (lang == REC_LANG_EN) ? "Boot Blocked" : "开机异常";
        }
        draw_stroke_text_centered(fb_xrgb, fb_w, fb_h, warn_str,
                                  cx, cy + 462.0f * s, 36.0f * s, 0.052f, 0xFF7849U, 0.95f);
    }

    /* 6. Visual hold-to-boot bar only when safe to boot and hold exceeds short-press threshold */
    if (fsm->power_key_down && fsm->cfg.power_long_reboot_ms > 0U &&
        rec_charger_fsm_can_boot(fsm)) {
        uint64_t held_ms = elapsed_u64(now_ms, fsm->power_down_ms);
        if (held_ms >= chg_hold_bar_show_ms(fsm)) {
            float frac = (float)held_ms / (float)fsm->cfg.power_long_reboot_ms;
            draw_hold_progress_bar(fb_xrgb, fb_w, fb_h, cx, cy + 528.0f * s,
                                   360.0f * s, 14.0f * s, frac);
        }
    }

    /* 7. Low-luminance bottom hint (anti-burn-in subtle gray) */
    const char *hint_str = (lang == REC_LANG_EN) ? "Hold Power 3s to Boot" : "长按电源键开机";
    draw_stroke_text_centered(fb_xrgb, fb_w, fb_h, hint_str,
                              cx, (float)fb_h * 0.86f + (float)shift_dy * 0.5f,
                              34.0f * s, 0.050f, 0x90848AU, 0.88f);

    if (out_stats) {
        uint64_t black = 0ULL;
        uint64_t lit = 0ULL;
        for (size_t i = 0U; i < total_px; ++i) {
            if ((fb_xrgb[i] & 0x00FFFFFFU) == 0U) {
                black++;
            } else {
                lit++;
            }
        }
        out_stats->total_pixels = (uint64_t)total_px;
        out_stats->pure_black_pixels = black;
        out_stats->lit_pixels = lit;
        out_stats->black_ratio_permille = (total_px > 0U)
                                              ? (uint32_t)((black * 1000ULL) / (uint64_t)total_px)
                                              : 0U;
        out_stats->frame_crc32 = rec_crc32_ieee((const uint8_t *)fb_xrgb,
                                                total_px * sizeof(uint32_t));
        out_stats->shift_dx = shift_dx;
        out_stats->shift_dy = shift_dy;
    }
    return 0;
}

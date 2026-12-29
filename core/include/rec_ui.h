/* SPDX-License-Identifier: Apache-2.0
 * rec_ui.h - PaeoniaOS Recovery Pixel-Refined LVGL v9.2 + TinyTTF + 16x SDF UI
 * (`1440x3200` @ `120fps` / `640 DPI`, Default `OLED Pure Black #000000` + One-Tap
 * `Soft Porcelain Light #F6F3F4`, 100% Bilingual `zh-CN`/`en-US`, Punch-Hole `[680,44,80,80]`
 * Avoidance, Safe `128px` Corner Margins, Dual-Slot Preflight, 3-State Native
 * `HDC Sideload`, Per-Partition `MS_REMOUNT`, File Manager & Humanized Terminal).
 */
#ifndef PAEONIAOS_REC_UI_H
#define PAEONIAOS_REC_UI_H

#include "rec_boot_ctrl.h"
#include "rec_file_mgr.h"
#include "rec_hdc_sideload.h"
#include "rec_i18n.h"
#include "rec_ota_engine.h"
#include "rec_pin_auth.h"
#include "rec_screen_guard.h"
#include "rec_sdf_icons.h"
#include "rec_storage_box.h"
#include "rec_terminal.h"
#include "rec_wifi.h"

#include <stddef.h>
#include <stdint.h>

#define REC_UI_WIDTH              1440
#define REC_UI_HEIGHT             3200
#define REC_UI_DPI                640
#define REC_UI_HOME_ITEMS         12
#define REC_UI_ADV_ITEMS          4

/* Canonical PaeoniaOS Color Tokens */
#define REC_BG_PAEONIA_LIGHT_RGB24  0x00F6F3F4U
#define REC_BG_OLED_DARK_RGB24      0x00000000U
#define REC_ACCENT_PAEONIA_CRIMSON  0x00D62846U
#define REC_ACCENT_PAEONIA_GRAD     0x00AD1D38U
#define REC_DANGER_PAEONIA_ORANGE   0x00B83412U
#define REC_DANGER_PAEONIA_BTN      0x00B83412U
#define REC_READY_PAEONIA_JADE      0x0023644CU

/* Legacy macro aliases retained for external compatibility */
#define REC_BG_HMOS_LIGHT_RGB24     REC_BG_PAEONIA_LIGHT_RGB24
#define REC_ACCENT_HMOS_BLUE        REC_ACCENT_PAEONIA_CRIMSON
#define REC_ACCENT_GRAD_BLUE        REC_ACCENT_PAEONIA_GRAD
#define REC_DANGER_HMOS_RED         REC_DANGER_PAEONIA_ORANGE
#define REC_READY_HMOS_GREEN        REC_READY_PAEONIA_JADE

typedef enum {
    REC_THEME_HMOS_LIGHT = 0,
    REC_THEME_OLED_DARK  = 1
} rec_ui_theme_t;

typedef enum {
    REC_VIEW_HOME           = 0,
    REC_VIEW_REBOOT_SHEET   = 1,
    REC_VIEW_SLOT_SWITCH    = 2,
    REC_VIEW_UPDATE         = 3,
    REC_VIEW_HDC_SIDELOAD   = 4,
    REC_VIEW_FASTBOOTD      = 5,
    REC_VIEW_MOUNT          = 6,
    REC_VIEW_FILE_MGR       = 7,
    REC_VIEW_FM_RENAME      = 8,
    REC_VIEW_FM_CHMOD       = 9,
    REC_VIEW_FM_DELETE      = 10,
    REC_VIEW_BACKUP_FLASH   = 11,
    REC_VIEW_RESTORE_SELECT = 12,
    REC_VIEW_RESTORE_PARTS  = 13,
    REC_VIEW_TASK_CONFIRM   = 14,
    REC_VIEW_TASK_PROGRESS  = 15,
    REC_VIEW_WIPE_MENU      = 16,
    REC_VIEW_WIPE_YES       = 17,
    REC_VIEW_TERMINAL       = 18,
    REC_VIEW_SETTINGS       = 19,
    REC_VIEW_SLEEP_PICKER   = 20,
    REC_VIEW_ADVANCED       = 21,
    REC_VIEW_SELINUX_PICKER = 22,
    REC_VIEW_LOG_VIEWER     = 23,
    REC_VIEW_PIN_PAD        = 24,
    REC_VIEW_POWER_CONFIRM  = 25,
    REC_VIEW_WIFI           = 26,
    REC_VIEW_WIFI_PASS      = 27
} rec_ui_view_t;

typedef enum {
    REC_HAPTIC_CLICK  = 0,
    REC_HAPTIC_TOGGLE = 1,
    REC_HAPTIC_UNLOCK = 2
} rec_ui_haptic_kind_t;

typedef enum {
    REC_TASK_NONE       = 0,
    REC_TASK_FLASH_IMG  = 1,
    REC_TASK_FLASH_ZIP  = 2,
    REC_TASK_BACKUP     = 3,
    REC_TASK_RESTORE    = 4
} rec_task_kind_t;

typedef enum {
    REC_PIN_MODE_VERIFY            = 0,
    REC_PIN_MODE_VERIFY_FOR_CHANGE = 1,
    REC_PIN_MODE_VERIFY_FOR_CLEAR  = 2,
    REC_PIN_MODE_SET_FIRST         = 3,
    REC_PIN_MODE_CONFIRM_SECOND    = 4
} rec_pin_pad_mode_t;

typedef enum {
    REC_ACT_NONE                        = 0,
    REC_ACT_REBOOT_SYSTEM               = 1,
    REC_ACT_REBOOT_BOOTLOADER           = 2,
    REC_ACT_REBOOT_RECOVERY             = 3,
    REC_ACT_POWER_OFF                   = 4,
    REC_ACT_TOGGLE_THEME                = 5,
    REC_ACT_TOGGLE_LANG                 = 6,

    /* Dual-Slot Preflight & Safe Coordination */
    REC_ACT_OPEN_SLOT_SWITCH            = 7,
    REC_ACT_SLOT_SWITCH_AND_REBOOT_REC  = 8,
    REC_ACT_SLOT_STAGE_NEXT_ONLY        = 9,
    REC_ACT_SLOT_UNDO_NEXT              = 10,

    /* Update, Native HDC Sideload & Fastbootd */
    REC_ACT_OPEN_UPDATE                 = 11,
    REC_ACT_OPEN_HDC_SIDELOAD           = 12,
    REC_ACT_STOP_SIDELOAD               = 13,
    REC_ACT_PICK_PKG_INTERNAL           = 14,
    REC_ACT_PICK_PKG_OTG                = 15,
    REC_ACT_ENTER_FASTBOOTD             = 16,
    REC_ACT_EXIT_FASTBOOTD              = 17,

    /* Mount Manager (`pending_mount_id`, `pending_mount_enable`, `pending_mount_rw`) */
    REC_ACT_OPEN_MOUNT                  = 18,
    REC_ACT_TOGGLE_MOUNT_ITEM           = 19,
    REC_ACT_REMOUNT_TOGGLE_RW           = 20,
    REC_ACT_MOUNT_COMMON                = 21,
    REC_ACT_UNMOUNT_ALL                 = 22,

    /* File Manager */
    REC_ACT_OPEN_FILE_MGR               = 23,
    REC_ACT_FM_MOUNT_REQUIRED           = 24,
    REC_ACT_FM_PASTE                    = 25,
    REC_ACT_FM_RENAME_COMMIT            = 26,
    REC_ACT_FM_CHMOD_COMMIT             = 27,
    REC_ACT_FM_DELETE_COMMIT            = 28,

    /* Flash, Backup, Restore & Unified Task Runner */
    REC_ACT_OPEN_BACKUP_FLASH           = 29,
    REC_ACT_CHOOSE_FLASH_FILE           = 30,
    REC_ACT_SCAN_BACKUP_SETS            = 31,
    REC_ACT_EXECUTE_CONFIRMED_TASK      = 32,

    /* Wipe & Maintenance */
    REC_ACT_OPEN_WIPE_MENU              = 33,
    REC_ACT_OPEN_WIPE_YES               = 34,
    REC_ACT_EXECUTE_WIPE_F2FS           = 35,
    REC_ACT_RUN_LOSSLESS_FSCK           = 36,

    /* Full-Screen Terminal */
    REC_ACT_OPEN_TERMINAL               = 37,

    /* Settings */
    REC_ACT_OPEN_SETTINGS               = 38,
    REC_ACT_APPLY_SETTINGS_HW           = 39,

    /* Advanced, SELinux, Logs & 6-Digit PIN */
    REC_ACT_OPEN_ADVANCED               = 40,
    REC_ACT_APPLY_SELINUX_MODE          = 41,
    REC_ACT_EXPORT_RESCUE_BUNDLE        = 42,
    REC_ACT_OPEN_LOG_VIEWER             = 43,
    REC_ACT_LOG_SOURCE_PSTORE           = 44,
    REC_ACT_LOG_SOURCE_DMESG            = 45,
    REC_ACT_LOG_SOURCE_RECOVERY         = 46,
    REC_ACT_LOG_EXPORT_INTERNAL         = 47,
    REC_ACT_LOG_EXPORT_OTG              = 48,
    REC_ACT_OPEN_PIN_PAD                = 49,
    REC_ACT_PIN_COMMIT_NEW              = 50,
    REC_ACT_PIN_CLEAR_EXISTING          = 51,

    REC_ACT_BACK_HOME                   = 52,
    REC_ACT_CONFIRM_POWER_EXEC          = 53,

    /* On-Demand Wi-Fi & Wireless HDC Debugging */
    REC_ACT_OPEN_WIFI                   = 54,
    REC_ACT_WIFI_TOGGLE                 = 55,
    REC_ACT_WIFI_SCAN                   = 56,
    REC_ACT_WIFI_CONNECT                = 57,
    REC_ACT_WIFI_DISCONNECT             = 58,
    REC_ACT_WIFI_TOGGLE_HDC             = 59,

    /* Pure-Local Auto-Sanitized Fault Bundle Export */
    REC_ACT_EXPORT_FAULT_BUNDLE         = 60
} rec_ui_action_t;

typedef struct {
    int battery_valid;
    int battery_pct;             /* 0..100 */
    int voltage_mv;
    int power_mw;
    int temp_valid;
    int batt_temp_deci_c;        /* e.g. 312 => 31.2 C */
    int soc_temp_deci_c;         /* e.g. 315 => 31.5 C */
    char running_slot[12];       /* Immutable before reboot: "B", "A", "UNKNOWN", or "CONFLICT" */
    char next_boot_slot[12];     /* Staged next boot slot: "B", "A", "UNKNOWN", or "CONFLICT" */
    char active_slot[12];        /* Alias kept in sync with running_slot */
    uint32_t display_hz;         /* 120 */
    int usb_mode;                /* 1=ACM Ready, 2=Fastbootd, 3=HDC Sideload */
    int usb_shell_ready;
    int otg_mounted;
    rec_selinux_mode_t selinux_mode;
    int pin_configured;
    int pin_unlocked;
} rec_ui_telemetry_t;

typedef void (*rec_ui_present_cb_t)(int32_t x1, int32_t y1, int32_t x2, int32_t y2,
                                    const uint8_t *px_map, int is_last_part,
                                    void *user_ctx);
typedef void (*rec_ui_haptic_cb_t)(rec_ui_haptic_kind_t kind, void *user_ctx);

typedef struct rec_ui_ctx rec_ui_ctx_t;

struct rec_ui_ctx {
    rec_ui_theme_t theme;
    rec_lang_t lang;
    rec_ui_view_t current_view;
    rec_ui_view_t return_view;
    rec_ui_action_t pending_action;
    rec_ui_action_t deferred_sensitive_action;
    rec_ui_action_t pending_power_action;
    rec_ui_view_t power_confirm_return_view;

    rec_ui_present_cb_t present_cb;
    rec_ui_haptic_cb_t haptic_cb;
    void *cb_user_ctx;

    /* Pointer & physical key state */
    int32_t pointer_x;
    int32_t pointer_y;
    int pointer_pressed;
    int focused_home_idx;
    int focused_adv_idx;

    /* Settings & Screen Guard */
    rec_screen_guard_t screen_guard;
    int haptics_enabled;         /* 1 = ON (default), 0 = OFF */
    uint8_t haptic_strength_pct; /* 10..100 in 10% magnetic steps, default 70% */
    int vib_test_pulse_pending;  /* 1 = fire HW test vibration right after strength sync */
    int als_available;           /* 1 = HW ALS detected; 0 = hide fake auto-brightness toggle */
    int auto_brightness;         /* 1 = ON (when ALS available), 0 = Manual */
    uint8_t brightness_pct;      /* 5..100 continuous, default 45% */

    /* Embedded TinyTTF font handles */
    uint8_t *ttf_buf;
    size_t ttf_size;
    void *font_hero;             /* 56px */
    void *font_card;             /* 38px */
    void *font_body;             /* 28px */
    void *font_mono;             /* 24px */

    /* 16x Supersampled Analytical SDF Icon Atlas */
    rec_icon_atlas_t icons;

    /* LVGL draw buffer & handles */
    uint8_t *draw_buf;
    size_t draw_buf_bytes;
    void *lv_disp;
    void *lv_touch_indev;

    /* Live telemetry, Slot Health, PIN, Wipe, File Manager & Terminal */
    rec_ui_telemetry_t telemetry;
    rec_slot_health_t slot_health_a;
    rec_slot_health_t slot_health_b;
    rec_wipe_yes_sm_t wipe_sm;
    rec_pin_state_t *pin_state;
    rec_pin_pad_mode_t pin_pad_mode;
    int pin_gate_locked;         /* 1 = mandatory full-screen non-bypassable lock (boot / wake) */
    int pin_wrong_flag;          /* 1 = wrong 6-digit password entered */
    int pin_clear_verified;      /* 1 = current password verified for REC_ACT_PIN_CLEAR_EXISTING */
    char pin_stage_buf[8];
    char pin_committed_buf[8];
    int pin_mismatch_flag;

    rec_file_mgr_t file_mgr;
    int fm_enforce_mounts;
    int fm_unmounted_mnt_id;
    int fm_current_is_ro;
    char fm_rename_buf[96];
    uint32_t fm_chmod_mode;

    rec_terminal_t terminal;
    int term_shift_mode;
    int term_sym_mode;
    uint8_t term_kb_height_lvl;  /* 0 = Compact, 1 = Standard (default), 2 = Tall */

    /* On-Demand Wi-Fi & Wireless HDC Debugging UI State */
    rec_wifi_snapshot_t wifi_snap;
    rec_wifi_ap_t wifi_target_ap;
    char wifi_pass_buf[REC_WIFI_PSK_MAX];
    int wifi_pass_show;
    int wifi_pass_shift;
    int wifi_pass_sym;
    int wifi_req_enable;
    int wifi_req_hdc_enable;

    /* Native HDC Sideload 3-state (`0=Standby 0%`, `1=Active 1..99%`, `2=Done 100%`) */
    int hdc_state;
    int hdc_verify_enabled;
    uint32_t ota_pct;
    char ota_stage_text[160];
    char hdc_log_text[2048];

    /* Flash, Backup, Restore & Unified Task Runner */
    int bkflash_tab;             /* 0 = Flash, 1 = Backup & Restore */
    int flash_is_zip;            /* 0 = .img, 1 = .zip/.sota */
    int flash_verify_enabled;
    rec_flash_slot_mode_t flash_slot_mode;
    uint32_t selected_flash_target_idx;
    char selected_flash_file[256];
    char selected_flash_name[96];
    uint64_t selected_flash_bytes;

    rec_sota_pkg_entry_t ota_pkgs[OTA_MAX_SCAN_PKGS];
    uint32_t ota_pkg_count;
    rec_img_file_entry_t img_files[REC_MAX_SCAN_IMGS];
    uint32_t img_file_count;

    uint32_t backup_part_mask;   /* Default `0x7FF` (ALL 11 partitions checked!) */
    int backup_use_otg;          /* 0 = Internal, 1 = OTG */
    int backup_verify_enabled;

    rec_backup_set_entry_t backup_sets[REC_MAX_BACKUP_SETS];
    uint32_t backup_set_count;
    uint32_t selected_backup_set_idx;
    uint32_t restore_part_mask;
    int restore_verify_enabled;

    rec_task_kind_t pending_task_kind;
    char task_summary_lines[512];
    int task_running;
    int task_failed;
    uint32_t task_pct;
    char task_stage_text[160];
    char task_log_text[2560];

    /* 17-Partition Mount Manager */
    rec_mount_table_t mounts;
    rec_mnt_id_t pending_mount_id;
    int pending_mount_enable;
    int pending_mount_rw;

    /* Fastbootd, SELinux, 3-Tab Crash Log Viewer & Toast */
    char fastbootd_last_cmd[192];
    uint64_t fastbootd_dl_mib;
    uint32_t fastbootd_flashed_count;
    uint32_t fastbootd_pct;
    rec_selinux_mode_t pending_selinux_mode;
    int log_tab;                 /* 0 = pstore, 1 = dmesg, 2 = recovery.log */
    char log_text[3584];
    char status_banner[192];

    /* Active LVGL widget pointers (valid for current screen) */
    void *dot_top_usb;
    void *lbl_top_usb;
    void *lbl_top_lang;
    void *img_top_theme;
    void *lbl_top_metrics;
    void *img_top_batt;
    void *lbl_home_sub;
    void *lbl_home_wifi_sub;
    void *lbl_toast;
    void *box_toast;
    void *home_items[REC_UI_HOME_ITEMS];
    void *adv_items[REC_UI_ADV_ITEMS];
    void *lbl_wifi_pass_in;

    void *lbl_wipe_input;
    void *lbl_wipe_hint;
    void *btn_wipe_confirm;
    void *arc_ota;
    void *lbl_ota_pct;
    void *lbl_ota_stage;
    void *lbl_hdc_log;
    void *lbl_fb_stats;
    void *bar_fb_prog;
    void *lbl_task_pct;
    void *lbl_task_stage;
    void *lbl_task_log;
    void *bar_task_prog;
    void *lbl_log_body;
    void *lbl_pin_mask;
    void *lbl_pin_hint;
    void *lbl_fm_rename_in;
    void *lbl_set_vib_val;
    void *vib_tick_dots[10];
    void *lbl_set_bri_val;
    void *sl_set_bri;
    void *sw_set_auto_bri;
    void *lbl_term_cwd;
    void *lbl_term_out;
    void *box_term_scroll;
    void *lbl_term_cmd;

    /* Purified Lockscreen & Edge-Swipe Back Indicator overlay widgets */
    void *lock_overlay;
    void *lock_knob;
    void *edge_back_pill;
    void *edge_back_icon;
};

int rec_ui_init(rec_ui_ctx_t *ui,
                const char *ttf_path,
                rec_ui_theme_t initial_theme,
                rec_pin_state_t *pin_state,
                rec_ui_present_cb_t present_cb,
                rec_ui_haptic_cb_t haptic_cb,
                void *cb_user_ctx);

void rec_ui_destroy(rec_ui_ctx_t *ui);

typedef struct {
    uint32_t bg;
    uint32_t sheet_bg;
    uint32_t card;
    uint32_t card_inner;
    uint32_t card_focus;
    uint32_t accent;
    uint32_t accent_grad;
    uint32_t accent_soft;
    uint32_t accent_text;
    uint32_t danger;
    uint32_t danger_btn;
    uint32_t danger_soft;
    uint32_t ok;
    uint32_t ok_soft;
    uint32_t text_main;
    uint32_t text_sub;
    uint32_t divider;
} rec_ui_palette_tokens_t;

void rec_ui_get_palette_tokens(rec_ui_theme_t theme, rec_ui_palette_tokens_t *out);

uint32_t rec_ui_current_bg_rgb24(const rec_ui_ctx_t *ui);

void rec_ui_set_theme(rec_ui_ctx_t *ui, rec_ui_theme_t theme);
void rec_ui_set_lang(rec_ui_ctx_t *ui, rec_lang_t lang);
void rec_ui_set_als_available(rec_ui_ctx_t *ui, int available);
void rec_ui_show_view(rec_ui_ctx_t *ui, rec_ui_view_t view);
void rec_ui_trigger_back(rec_ui_ctx_t *ui);
void rec_ui_enforce_pin_gate(rec_ui_ctx_t *ui, rec_ui_view_t resume_view);
void rec_ui_sync_lock_overlay(rec_ui_ctx_t *ui);
void rec_ui_sync_edge_back_overlay(rec_ui_ctx_t *ui);
void rec_ui_force_full_redraw(rec_ui_ctx_t *ui);

void rec_ui_set_status(rec_ui_ctx_t *ui, const char *msg);
void rec_ui_update_telemetry(rec_ui_ctx_t *ui, const rec_ui_telemetry_t *tel);
void rec_ui_set_slot_health(rec_ui_ctx_t *ui,
                            const rec_slot_health_t *slot_a,
                            const rec_slot_health_t *slot_b);
void rec_ui_set_ota_packages(rec_ui_ctx_t *ui, const rec_sota_pkg_entry_t *pkgs, uint32_t count);
void rec_ui_set_img_files(rec_ui_ctx_t *ui, const rec_img_file_entry_t *imgs, uint32_t count);
void rec_ui_set_backup_sets(rec_ui_ctx_t *ui, const rec_backup_set_entry_t *sets, uint32_t count);
void rec_ui_set_mounts(rec_ui_ctx_t *ui, const rec_mount_table_t *mounts);
void rec_ui_update_wifi(rec_ui_ctx_t *ui, const rec_wifi_snapshot_t *snap);

void rec_ui_update_hdc_state(rec_ui_ctx_t *ui, int hdc_state, uint32_t pct,
                             const char *stage_msg, const char *log_text);
void rec_ui_update_ota_progress(rec_ui_ctx_t *ui, uint32_t pct, const char *stage_msg);
void rec_ui_update_task_progress(rec_ui_ctx_t *ui, int running, int failed,
                                 uint32_t pct, const char *stage_msg, const char *append_line);
void rec_ui_update_fastbootd_info(rec_ui_ctx_t *ui, uint64_t dl_mib,
                                  uint32_t flashed_count, const char *last_cmd);
void rec_ui_set_log_content(rec_ui_ctx_t *ui, int log_tab, const char *text);
void rec_ui_select_flash_file(rec_ui_ctx_t *ui, const char *full_path,
                              const char *leaf_name, uint64_t size_bytes, int is_zip);

/* Physical Volume Up / Down / Power navigation */
void rec_ui_focus_step(rec_ui_ctx_t *ui, int delta);
void rec_ui_activate_focused(rec_ui_ctx_t *ui);

/* Pointer feed + 120fps (8ms) tick */
void rec_ui_set_pointer(rec_ui_ctx_t *ui, int32_t x, int32_t y, int pressed);
void rec_ui_tick(rec_ui_ctx_t *ui, uint32_t elapsed_ms);
rec_ui_action_t rec_ui_pop_action(rec_ui_ctx_t *ui);

/* Parse `--view <name>` CLI flag for deterministic headless 1440x3200 preview rendering */
int rec_ui_parse_view_arg(const char *arg,
                          rec_ui_view_t *out_view,
                          rec_ui_theme_t *out_theme,
                          rec_lang_t *out_lang,
                          int *out_lockscreen);

#endif

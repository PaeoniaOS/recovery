/* SPDX-License-Identifier: Apache-2.0
 * rec_ui.c - PaeoniaOS Recovery Pixel-Refined LVGL v9.2 + TinyTTF + 16x SDF UI
 * (`1440x3200` @ `120fps` / `640 DPI`, Default OLED `#000000` + Soft Porcelain Light `#F6F3F4`).
 * Zero `U+00B7` middle dots, safe `128px` corner margins (`Y <= 3036, X = 72..1368`).
 */
#define _GNU_SOURCE
#include "rec_ui.h"
#include "lvgl.h"

#include <ctype.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

/* Partial render buffer: 1440 * 200 * 4 = 1,152,000 bytes */
#define REC_LVGL_BUF_LINES  200U
#define REC_LVGL_BUF_BYTES  ((size_t)REC_UI_WIDTH * REC_LVGL_BUF_LINES * 4U)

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
} rec_palette_t;

static const rec_ui_action_t kHomeItemActions[REC_UI_HOME_ITEMS] = {
    REC_ACT_NONE,               /* 0: Reboot Tile -> opens Reboot Bottom Sheet */
    REC_ACT_OPEN_UPDATE,        /* 1: Update Tile */
    REC_ACT_OPEN_BACKUP_FLASH,  /* 2: Flash & Backup Tile */
    REC_ACT_OPEN_WIPE_MENU,     /* 3: Wipe Data Tile */
    REC_ACT_OPEN_MOUNT,         /* 4: Row 0 - Mount */
    REC_ACT_OPEN_FILE_MGR,      /* 5: Row 1 - File Manager */
    REC_ACT_OPEN_TERMINAL,      /* 6: Row 2 - Terminal */
    REC_ACT_OPEN_WIFI,          /* 7: Row 3 - Wi-Fi & Wireless HDC */
    REC_ACT_OPEN_ADVANCED,      /* 8: Row 4 - Advanced */
    REC_ACT_OPEN_SETTINGS,      /* 9: Row 5 - Settings */
    REC_ACT_ENTER_FASTBOOTD,    /* 10: Bottom Capsule - Fastbootd */
    REC_ACT_POWER_OFF           /* 11: Bottom Capsule - Power Off */
};

static uint8_t snap_vib_10pct(int val) {
    if (val <= 10) return 10U;
    if (val >= 100) return 100U;
    return (uint8_t)(((val + 5) / 10) * 10);
}

static rec_palette_t get_palette(rec_ui_theme_t theme) {
    rec_palette_t p;
    if (theme == REC_THEME_OLED_DARK) {
        p.bg          = REC_BG_OLED_DARK_RGB24;     /* #000000 True OLED Black */
        p.sheet_bg    = 0x121012U;                  /* Warm Obsidian Sheet */
        p.card        = 0x181518U;                  /* Warm Obsidian Card */
        p.card_inner  = 0x231E22U;
        p.card_focus  = 0x2D1820U;
        p.accent      = REC_ACCENT_PAEONIA_CRIMSON; /* #D62846 Peony Crimson */
        p.accent_grad = REC_ACCENT_PAEONIA_GRAD;    /* #AD1D38 Deep Peony Crimson */
        p.accent_soft = 0x2E141CU;
        p.accent_text = 0xF38FA3U;                  /* Official Blush Pink (>= 8.0:1 on card) */
        p.danger      = 0xFF7849U;                  /* Warning Burnt Orange (6.93:1 on card) */
        p.danger_btn  = REC_DANGER_PAEONIA_BTN;     /* #B83412 Solid High-Risk Button (5.94:1 w/ #FFF) */
        p.danger_soft = 0x341A12U;
        p.ok          = 0x34B388U;                  /* Bright Jade Green */
        p.ok_soft     = 0x102820U;
        p.text_main   = 0xFBF8F9U;
        p.text_sub    = 0xA09499U;
        p.divider     = 0xFFF4F6U;
    } else {
        p.bg          = REC_BG_PAEONIA_LIGHT_RGB24; /* #F6F3F4 Soft Porcelain Light */
        p.sheet_bg    = 0xFAF8F9U;
        p.card        = 0xFFFFFFU;                  /* #FFFFFF Pure White */
        p.card_inner  = 0xF0ECEEU;
        p.card_focus  = 0xFBEBEFU;
        p.accent      = REC_ACCENT_PAEONIA_CRIMSON; /* #D62846 */
        p.accent_grad = REC_ACCENT_PAEONIA_GRAD;    /* #AD1D38 Deep Peony Crimson */
        p.accent_soft = 0xFCECEFU;
        p.accent_text = 0xB81D3AU;                  /* Deep Peony Crimson (>= 5.8:1 on light) */
        p.danger      = REC_DANGER_PAEONIA_ORANGE;  /* #B83412 (>= 5.3:1 on all light surfaces) */
        p.danger_btn  = REC_DANGER_PAEONIA_BTN;     /* #B83412 Solid High-Risk Button (5.94:1 w/ #FFF) */
        p.danger_soft = 0xFFF0E8U;
        p.ok          = REC_READY_PAEONIA_JADE;     /* #23644C Official Jade */
        p.ok_soft     = 0xE6F4EEU;
        p.text_main   = 0x1F171AU;
        p.text_sub    = 0x6E6167U;
        p.divider     = 0xE8E2E5U;
    }
    return p;
}

void rec_ui_get_palette_tokens(rec_ui_theme_t theme, rec_ui_palette_tokens_t *out) {
    if (!out) return;
    rec_palette_t p = get_palette(theme);
    out->bg          = p.bg;
    out->sheet_bg    = p.sheet_bg;
    out->card        = p.card;
    out->card_inner  = p.card_inner;
    out->card_focus  = p.card_focus;
    out->accent      = p.accent;
    out->accent_grad = p.accent_grad;
    out->accent_soft = p.accent_soft;
    out->accent_text = p.accent_text;
    out->danger      = p.danger;
    out->danger_btn  = p.danger_btn;
    out->danger_soft = p.danger_soft;
    out->ok          = p.ok;
    out->ok_soft     = p.ok_soft;
    out->text_main   = p.text_main;
    out->text_sub    = p.text_sub;
    out->divider     = p.divider;
}

uint32_t rec_ui_current_bg_rgb24(const rec_ui_ctx_t *ui) {
    if (!ui) return REC_BG_OLED_DARK_RGB24;
    return (ui->theme == REC_THEME_OLED_DARK) ? REC_BG_OLED_DARK_RGB24 : REC_BG_HMOS_LIGHT_RGB24;
}

static const lv_font_t *font_or(const void *f, const lv_font_t *fb) {
    return f ? (const lv_font_t *)f : fb;
}

static void emit_haptic(rec_ui_ctx_t *ui, rec_ui_haptic_kind_t kind) {
    if (!ui || !ui->haptics_enabled) return;
    if (ui->screen_guard.state == REC_SCR_BLANKED_LOCKED) return;
    if (ui->haptic_cb) {
        ui->haptic_cb(kind, ui->cb_user_ctx);
    }
}

static void lvgl_flush_cb(lv_display_t *disp, const lv_area_t *area, uint8_t *px_map) {
    rec_ui_ctx_t *ui = (rec_ui_ctx_t *)lv_display_get_user_data(disp);
    int is_last = lv_display_flush_is_last(disp) ? 1 : 0;
    if (ui && ui->present_cb && area && px_map) {
        ui->present_cb(area->x1, area->y1, area->x2, area->y2,
                       px_map, is_last, ui->cb_user_ctx);
    }
    lv_display_flush_ready(disp);
}

static void lvgl_touch_read_cb(lv_indev_t *indev, lv_indev_data_t *data) {
    rec_ui_ctx_t *ui = (rec_ui_ctx_t *)lv_indev_get_user_data(indev);
    if (!ui || !data) return;
    data->point.x = ui->pointer_x;
    data->point.y = ui->pointer_y;
    data->state = (ui->pointer_pressed && ui->screen_guard.state == REC_SCR_ACTIVE_UNLOCKED)
                      ? LV_INDEV_STATE_PRESSED
                      : LV_INDEV_STATE_RELEASED;
}

static uint8_t *load_file_bytes(const char *path, size_t *out_sz) {
    if (out_sz) *out_sz = 0;
    if (!path || !path[0]) return NULL;
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return NULL;
    struct stat st;
    if (fstat(fd, &st) != 0 || st.st_size <= 0 || st.st_size > (16 * 1024 * 1024)) {
        close(fd);
        return NULL;
    }
    size_t sz = (size_t)st.st_size;
    uint8_t *buf = (uint8_t *)malloc(sz);
    if (!buf) {
        close(fd);
        return NULL;
    }
    size_t off = 0;
    while (off < sz) {
        ssize_t r = read(fd, buf + off, sz - off);
        if (r <= 0) {
            free(buf);
            close(fd);
            return NULL;
        }
        off += (size_t)r;
    }
    close(fd);
    if (out_sz) *out_sz = sz;
    return buf;
}

static void style_elevated_card(lv_obj_t *obj, rec_ui_theme_t theme,
                                uint32_t bg_hex, int32_t radius) {
    lv_obj_set_style_radius(obj, radius, 0);
    lv_obj_set_style_bg_color(obj, lv_color_hex(bg_hex), 0);
    lv_obj_set_style_bg_opa(obj, LV_OPA_COVER, 0);
    lv_obj_set_style_pad_all(obj, 0, 0);
    if (theme == REC_THEME_OLED_DARK) {
        lv_obj_set_style_border_width(obj, 1, 0);
        lv_obj_set_style_border_color(obj, lv_color_hex(0xFFFFFFU), 0);
        lv_obj_set_style_border_opa(obj, 15, 0);
        lv_obj_set_style_shadow_width(obj, 0, 0);
    } else {
        lv_obj_set_style_border_width(obj, 0, 0);
        lv_obj_set_style_shadow_width(obj, 42, 0);
        lv_obj_set_style_shadow_color(obj, lv_color_hex(0x1F1016U), 0);
        lv_obj_set_style_shadow_opa(obj, 15, 0);
        lv_obj_set_style_shadow_offset_y(obj, 10, 0);
        lv_obj_set_style_shadow_spread(obj, 0, 0);
    }
}

static void style_hmos_switch(lv_obj_t *sw, rec_ui_theme_t theme,
                              uint32_t on_hex, int is_on, int is_disabled) {
    uint32_t off_hex = (theme == REC_THEME_OLED_DARK) ? 0x322B30U : 0xD5CDD1U;
    lv_obj_remove_flag(sw, LV_OBJ_FLAG_CLICKABLE);
    if (is_on) lv_obj_add_state(sw, LV_STATE_CHECKED);
    else       lv_obj_remove_state(sw, LV_STATE_CHECKED);
    if (is_disabled) lv_obj_add_state(sw, LV_STATE_DISABLED);

    lv_obj_set_style_radius(sw, LV_RADIUS_CIRCLE, LV_PART_MAIN);
    lv_obj_set_style_bg_color(sw, lv_color_hex(off_hex), LV_PART_MAIN);
    lv_obj_set_style_bg_opa(sw, LV_OPA_COVER, LV_PART_MAIN);
    lv_obj_set_style_bg_color(sw, lv_color_hex(off_hex), LV_PART_MAIN | LV_STATE_DISABLED);
    lv_obj_set_style_bg_opa(sw, 180, LV_PART_MAIN | LV_STATE_DISABLED);
    lv_obj_set_style_border_width(sw, 0, LV_PART_MAIN);

    lv_obj_set_style_radius(sw, LV_RADIUS_CIRCLE, LV_PART_INDICATOR);
    lv_obj_set_style_bg_opa(sw, LV_OPA_TRANSP, LV_PART_INDICATOR);
    lv_obj_set_style_bg_color(sw, lv_color_hex(on_hex), LV_PART_INDICATOR | LV_STATE_CHECKED);
    lv_obj_set_style_bg_opa(sw, LV_OPA_COVER, LV_PART_INDICATOR | LV_STATE_CHECKED);
    lv_obj_set_style_bg_color(sw, lv_color_hex(on_hex), LV_PART_INDICATOR | LV_STATE_CHECKED | LV_STATE_DISABLED);
    lv_obj_set_style_bg_opa(sw, 190, LV_PART_INDICATOR | LV_STATE_CHECKED | LV_STATE_DISABLED);

    lv_obj_set_style_radius(sw, LV_RADIUS_CIRCLE, LV_PART_KNOB);
    lv_obj_set_style_bg_color(sw, lv_color_hex(0xFFFFFFU), LV_PART_KNOB);
    lv_obj_set_style_bg_opa(sw, LV_OPA_COVER, LV_PART_KNOB);
    lv_obj_set_style_bg_color(sw, lv_color_hex(0xFBF8F9U), LV_PART_KNOB | LV_STATE_DISABLED);
    lv_obj_set_style_bg_opa(sw, 235, LV_PART_KNOB | LV_STATE_DISABLED);
    lv_obj_set_style_pad_all(sw, -6, LV_PART_KNOB);
}

static lv_obj_t *add_sdf_icon(lv_obj_t *parent, const rec_ui_ctx_t *ui,
                              rec_icon_id_t icon_id, int32_t x, int32_t y) {
    const lv_image_dsc_t *dsc = rec_icons_get(&ui->icons, icon_id);
    if (!dsc) return NULL;
    lv_obj_t *img = lv_image_create(parent);
    lv_image_set_src(img, dsc);
    lv_obj_remove_flag(img, LV_OBJ_FLAG_CLICKABLE);
    lv_obj_remove_flag(img, LV_OBJ_FLAG_SCROLLABLE);
    lv_obj_set_pos(img, x, y);
    return img;
}

/* Exact 0..360 degree continuous LVGL arc mapping (0% = 0 deg, 100% = full 360 deg closed circle) */
static void sync_arc_360(lv_obj_t *arc, uint32_t pct) {
    if (!arc) return;
    if (pct > 100U) pct = 100U;
    uint32_t end_deg = (pct * 360U + 50U) / 100U;
    lv_arc_set_rotation(arc, 270);
    lv_arc_set_bg_angles(arc, 0, 360);
    lv_arc_set_range(arc, 0, 100);
    lv_arc_set_value(arc, (int32_t)pct);
    lv_arc_set_angles(arc, 0, (int32_t)end_deg);
    lv_obj_set_style_arc_rounded(arc, (pct > 0U && pct < 100U), LV_PART_INDICATOR);
}

static const char *effective_running_slot(const rec_ui_ctx_t *ui) {
    if (ui->telemetry.running_slot[0]) return ui->telemetry.running_slot;
    if (ui->telemetry.active_slot[0]) return ui->telemetry.active_slot;
    return "UNKNOWN";
}

static const char *effective_next_slot(const rec_ui_ctx_t *ui) {
    if (ui->telemetry.next_boot_slot[0]) return ui->telemetry.next_boot_slot;
    return effective_running_slot(ui);
}

static void refresh_top_and_home_labels(rec_ui_ctx_t *ui) {
    if (!ui) return;
    rec_palette_t p = get_palette(ui->theme);
    const char *run_s = effective_running_slot(ui);
    const char *nxt_s = effective_next_slot(ui);
    int bpct_icon = ui->telemetry.battery_valid ? ui->telemetry.battery_pct : 0;

    rec_icons_update_battery(&ui->icons, ui->theme == REC_THEME_OLED_DARK, bpct_icon);
    if (ui->img_top_batt) {
        const lv_image_dsc_t *bdsc = rec_icons_get(&ui->icons, REC_ICON_BATTERY);
        if (bdsc) lv_image_set_src((lv_obj_t *)ui->img_top_batt, bdsc);
    }

    if (ui->dot_top_usb && ui->lbl_top_usb) {
        uint32_t col = p.ok;
        rec_str_id_t sid = REC_STR_USB_READY;
        if (ui->telemetry.usb_mode == 2 || ui->current_view == REC_VIEW_FASTBOOTD) {
            col = p.accent;
            sid = REC_STR_USB_FASTBOOTD;
        } else if (ui->telemetry.usb_mode == 3 || ui->current_view == REC_VIEW_HDC_SIDELOAD) {
            col = p.accent;
            sid = REC_STR_USB_HDC_SIDELOAD;
        } else if (ui->telemetry.pin_configured && !ui->telemetry.pin_unlocked) {
            col = p.danger;
            sid = REC_STR_USB_PIN_LOCKED;
        }
        lv_obj_set_style_bg_color((lv_obj_t *)ui->dot_top_usb, lv_color_hex(col), 0);
        lv_label_set_text((lv_obj_t *)ui->lbl_top_usb, rec_tr(ui->lang, sid));
    }

    if (ui->lbl_top_lang) {
        lv_label_set_text((lv_obj_t *)ui->lbl_top_lang, rec_tr(ui->lang, REC_STR_LANG_TOGGLE_BADGE));
    }

    if (ui->lbl_top_metrics) {
        int have_temp = (ui->telemetry.temp_valid != 0) ||
                        (ui->telemetry.batt_temp_deci_c > 0 || ui->telemetry.soc_temp_deci_c > 0);
        char t_str[24];
        char b_str[16];
        char mtxt[64];
        if (have_temp) {
            int raw_deci = ui->telemetry.batt_temp_deci_c;
            if (raw_deci == 0 && ui->telemetry.soc_temp_deci_c != 0) {
                raw_deci = ui->telemetry.soc_temp_deci_c;
            }
            snprintf(t_str, sizeof(t_str), "%d\xC2\xB0""C", raw_deci / 10);
        } else {
            snprintf(t_str, sizeof(t_str), "--\xC2\xB0""C");
        }
        if (ui->telemetry.battery_valid) {
            snprintf(b_str, sizeof(b_str), "%d%%", ui->telemetry.battery_pct);
        } else {
            snprintf(b_str, sizeof(b_str), "--%%");
        }
        snprintf(mtxt, sizeof(mtxt), "%s  %s", t_str, b_str);
        lv_label_set_text((lv_obj_t *)ui->lbl_top_metrics, mtxt);
    }

    if (ui->lbl_home_sub) {
        char stxt[96];
        if (strcmp(run_s, nxt_s) != 0) {
            snprintf(stxt, sizeof(stxt), rec_tr(ui->lang, REC_STR_SLOT_RUN_NEXT_FMT),
                     run_s, nxt_s);
        } else {
            snprintf(stxt, sizeof(stxt), rec_tr(ui->lang, REC_STR_SLOT_RUN_ONLY_FMT),
                     run_s);
        }
        lv_label_set_text((lv_obj_t *)ui->lbl_home_sub, stxt);
    }

    if (ui->box_toast && ui->lbl_toast) {
        if (ui->status_banner[0]) {
            lv_label_set_text((lv_obj_t *)ui->lbl_toast, ui->status_banner);
            lv_obj_remove_flag((lv_obj_t *)ui->box_toast, LV_OBJ_FLAG_HIDDEN);
        } else {
            lv_obj_add_flag((lv_obj_t *)ui->box_toast, LV_OBJ_FLAG_HIDDEN);
        }
    }
}

static void refresh_home_focus_ring(rec_ui_ctx_t *ui) {
    if (!ui || ui->current_view != REC_VIEW_HOME) return;
    rec_palette_t p = get_palette(ui->theme);
    for (int i = 0; i < REC_UI_HOME_ITEMS; ++i) {
        lv_obj_t *it = (lv_obj_t *)ui->home_items[i];
        if (!it) continue;
        int foc = (i == ui->focused_home_idx);
        if (i == 0) {
            lv_obj_set_style_border_width(it, foc ? 4 : 0, 0);
            lv_obj_set_style_border_color(
                it, lv_color_hex(ui->theme == REC_THEME_OLED_DARK ? 0xFFFFFFU : 0xB81D3AU), 0);
            lv_obj_set_style_border_opa(it, foc ? 245 : 0, 0);
        } else if (i >= 4 && i <= 8) {
            lv_obj_set_style_bg_opa(it, foc ? LV_OPA_COVER : LV_OPA_TRANSP, 0);
            lv_obj_set_style_bg_color(it, lv_color_hex(p.card_focus), 0);
        } else {
            if (foc) {
                lv_obj_set_style_bg_color(it, lv_color_hex(i == 10 ? p.danger_soft : p.card_focus), 0);
                lv_obj_set_style_border_width(it, 4, 0);
                lv_obj_set_style_border_color(it, lv_color_hex(i == 10 ? p.danger : p.accent_text), 0);
                lv_obj_set_style_border_opa(it, 255, 0);
            } else if (ui->theme == REC_THEME_OLED_DARK) {
                lv_obj_set_style_bg_color(it, lv_color_hex(p.card), 0);
                lv_obj_set_style_border_width(it, 1, 0);
                lv_obj_set_style_border_color(it, lv_color_hex(0xFFFFFFU), 0);
                lv_obj_set_style_border_opa(it, 15, 0);
            } else {
                lv_obj_set_style_bg_color(it, lv_color_hex(p.card), 0);
                lv_obj_set_style_border_width(it, 0, 0);
            }
        }
    }
}

static void refresh_adv_focus_ring(rec_ui_ctx_t *ui) {
    if (!ui || ui->current_view != REC_VIEW_ADVANCED) return;
    rec_palette_t p = get_palette(ui->theme);
    for (int i = 0; i < REC_UI_ADV_ITEMS; ++i) {
        lv_obj_t *it = (lv_obj_t *)ui->adv_items[i];
        if (!it) continue;
        int foc = (i == ui->focused_adv_idx);
        if (foc) {
            lv_obj_set_style_bg_color(it, lv_color_hex(p.card_focus), 0);
            lv_obj_set_style_border_width(it, 4, 0);
            lv_obj_set_style_border_color(it, lv_color_hex(p.accent_text), 0);
            lv_obj_set_style_border_opa(it, 255, 0);
        } else if (ui->theme == REC_THEME_OLED_DARK) {
            lv_obj_set_style_bg_color(it, lv_color_hex(p.card), 0);
            lv_obj_set_style_border_width(it, 1, 0);
            lv_obj_set_style_border_color(it, lv_color_hex(0xFFFFFFU), 0);
            lv_obj_set_style_border_opa(it, 15, 0);
        } else {
            lv_obj_set_style_bg_color(it, lv_color_hex(p.card), 0);
            lv_obj_set_style_border_width(it, 0, 0);
        }
    }
}

static void queue_action(rec_ui_ctx_t *ui, rec_ui_action_t act, rec_ui_haptic_kind_t hkind) {
    if (!ui || act == REC_ACT_NONE) return;

    /* Mandatory full-screen 6-digit password lock: block all navigation/bypass actions
     * except cosmetic language/appearance switches on the lock screen itself! */
    if (ui->pin_gate_locked &&
        act != REC_ACT_TOGGLE_THEME &&
        act != REC_ACT_TOGGLE_LANG) {
        return;
    }

    emit_haptic(ui, hkind);

    int is_sensitive = (act == REC_ACT_EXPORT_RESCUE_BUNDLE ||
                        act == REC_ACT_EXPORT_FAULT_BUNDLE ||
                        act == REC_ACT_OPEN_TERMINAL ||
                        act == REC_ACT_OPEN_FILE_MGR);
    if (is_sensitive && ui->pin_state &&
        !rec_pin_is_action_permitted(ui->pin_state, REC_AUTH_DEBUG_SENSITIVE)) {
        ui->deferred_sensitive_action = act;
        ui->pin_pad_mode = REC_PIN_MODE_VERIFY;
        ui->pin_wrong_flag = 0;
        rec_pin_input_clear(ui->pin_state);
        rec_ui_show_view(ui, REC_VIEW_PIN_PAD);
        return;
    }

    switch (act) {
        case REC_ACT_TOGGLE_THEME: {
            rec_ui_theme_t next = (ui->theme == REC_THEME_OLED_DARK)
                                      ? REC_THEME_HMOS_LIGHT
                                      : REC_THEME_OLED_DARK;
            ui->status_banner[0] = '\0';
            rec_ui_set_theme(ui, next);
            return;
        }
        case REC_ACT_TOGGLE_LANG: {
            rec_lang_t next_l = (ui->lang == REC_LANG_ZH) ? REC_LANG_EN : REC_LANG_ZH;
            ui->status_banner[0] = '\0';
            rec_ui_set_lang(ui, next_l);
            return;
        }
        case REC_ACT_OPEN_UPDATE:
            rec_ui_show_view(ui, REC_VIEW_UPDATE);
            return;
        case REC_ACT_OPEN_WIPE_MENU:
            rec_ui_show_view(ui, REC_VIEW_WIPE_MENU);
            return;
        case REC_ACT_OPEN_WIPE_YES:
            rec_wipe_yes_reset(&ui->wipe_sm);
            rec_ui_show_view(ui, REC_VIEW_WIPE_YES);
            return;
        case REC_ACT_OPEN_TERMINAL:
            rec_ui_show_view(ui, REC_VIEW_TERMINAL);
            return;
        case REC_ACT_OPEN_WIFI:
            rec_ui_show_view(ui, REC_VIEW_WIFI);
            return;
        case REC_ACT_OPEN_SETTINGS:
            rec_ui_show_view(ui, REC_VIEW_SETTINGS);
            return;
        case REC_ACT_OPEN_ADVANCED:
            rec_ui_show_view(ui, REC_VIEW_ADVANCED);
            return;
        case REC_ACT_OPEN_PIN_PAD:
            if (ui->pin_state) rec_pin_input_clear(ui->pin_state);
            ui->pin_mismatch_flag = 0;
            ui->pin_wrong_flag = 0;
            ui->pin_clear_verified = 0;
            ui->pin_pad_mode = (ui->pin_state && ui->pin_state->configured)
                                   ? REC_PIN_MODE_VERIFY_FOR_CHANGE
                                   : REC_PIN_MODE_SET_FIRST;
            rec_ui_show_view(ui, REC_VIEW_PIN_PAD);
            return;
        case REC_ACT_REBOOT_SYSTEM:
        case REC_ACT_REBOOT_BOOTLOADER:
        case REC_ACT_REBOOT_RECOVERY:
        case REC_ACT_POWER_OFF:
            /* Mandatory secondary confirmation for EVERY reboot & power-off action! */
            ui->pending_power_action = act;
            ui->power_confirm_return_view =
                (ui->current_view == REC_VIEW_POWER_CONFIRM) ? REC_VIEW_HOME : ui->current_view;
            rec_ui_show_view(ui, REC_VIEW_POWER_CONFIRM);
            return;
        case REC_ACT_CONFIRM_POWER_EXEC:
            if (ui->pending_power_action == REC_ACT_REBOOT_SYSTEM ||
                ui->pending_power_action == REC_ACT_REBOOT_BOOTLOADER ||
                ui->pending_power_action == REC_ACT_REBOOT_RECOVERY ||
                ui->pending_power_action == REC_ACT_POWER_OFF) {
                ui->pending_action = ui->pending_power_action;
                ui->pending_power_action = REC_ACT_NONE;
            }
            return;
        case REC_ACT_BACK_HOME:
            if (ui->current_view == REC_VIEW_HDC_SIDELOAD) {
                ui->pending_action = REC_ACT_STOP_SIDELOAD;
            } else if (ui->current_view == REC_VIEW_FASTBOOTD) {
                ui->pending_action = REC_ACT_EXIT_FASTBOOTD;
            }
            ui->file_mgr.pick_mode = REC_FM_PICK_NONE;
            rec_ui_show_view(ui, REC_VIEW_HOME);
            return;
        default:
            ui->pending_action = act;
            break;
    }
}

static void on_action_clicked(lv_event_t *e) {
    if (lv_event_get_code(e) != LV_EVENT_CLICKED) return;
    lv_obj_t *t = lv_event_get_target_obj(e);
    rec_ui_ctx_t *ui = (rec_ui_ctx_t *)lv_event_get_user_data(e);
    if (!ui || !t) return;
    rec_ui_action_t act = (rec_ui_action_t)(uintptr_t)lv_obj_get_user_data(t);
    queue_action(ui, act, REC_HAPTIC_CLICK);
}

static void on_goto_view_clicked(lv_event_t *e) {
    if (lv_event_get_code(e) != LV_EVENT_CLICKED) return;
    lv_obj_t *t = lv_event_get_target_obj(e);
    rec_ui_ctx_t *ui = (rec_ui_ctx_t *)lv_event_get_user_data(e);
    if (!ui || !t) return;
    rec_ui_view_t v = (rec_ui_view_t)(uintptr_t)lv_obj_get_user_data(t);
    emit_haptic(ui, REC_HAPTIC_CLICK);
    rec_ui_show_view(ui, v);
}

static void on_home_item_clicked(lv_event_t *e) {
    if (lv_event_get_code(e) != LV_EVENT_CLICKED) return;
    lv_obj_t *t = lv_event_get_target_obj(e);
    rec_ui_ctx_t *ui = (rec_ui_ctx_t *)lv_event_get_user_data(e);
    if (!ui || !t) return;
    int idx = (int)(intptr_t)lv_obj_get_user_data(t);
    if (idx < 0 || idx >= REC_UI_HOME_ITEMS) return;
    ui->focused_home_idx = idx;
    if (idx == 0) {
        emit_haptic(ui, REC_HAPTIC_CLICK);
        rec_ui_show_view(ui, REC_VIEW_REBOOT_SHEET);
        return;
    }
    queue_action(ui, kHomeItemActions[idx], REC_HAPTIC_CLICK);
}

static lv_obj_t *make_pill_btn(lv_obj_t *parent, rec_ui_ctx_t *ui,
                               int32_t x, int32_t y, int32_t w, int32_t h, int32_t r,
                               uint32_t bg_hex, uint32_t fg_hex,
                               const char *txt, const lv_font_t *font,
                               rec_ui_action_t act) {
    lv_obj_t *b = lv_button_create(parent);
    lv_obj_set_pos(b, x, y);
    lv_obj_set_size(b, w, h);
    style_elevated_card(b, ui->theme, bg_hex, r);
    if (bg_hex == REC_ACCENT_PAEONIA_CRIMSON || bg_hex == REC_DANGER_PAEONIA_ORANGE || bg_hex == 0xFF7849U) {
        lv_obj_set_style_border_width(b, 0, 0);
    }
    if (act != REC_ACT_NONE) {
        lv_obj_set_user_data(b, (void *)(uintptr_t)act);
        lv_obj_add_event_cb(b, on_action_clicked, LV_EVENT_CLICKED, ui);
    }
    lv_obj_t *l = lv_label_create(b);
    lv_label_set_long_mode(l, LV_LABEL_LONG_DOT);
    int32_t single_h = font ? (lv_font_get_line_height(font) + 6) : 32;
    if (single_h > h) single_h = h;
    lv_obj_set_size(l, w > 48 ? (w - 32) : w, single_h);
    lv_obj_set_style_text_align(l, LV_TEXT_ALIGN_CENTER, 0);
    lv_label_set_text(l, txt);
    lv_obj_set_style_text_font(l, font, 0);
    lv_obj_set_style_text_color(l, lv_color_hex(fg_hex), 0);
    lv_obj_center(l);
    return b;
}

/* === Top Status Bar (`Y = 0..168`, strictly clearing `[680, 44, 80, 80]` punch-hole) === */
static void build_status_bar(lv_obj_t *scr, rec_ui_ctx_t *ui) {
    rec_palette_t p = get_palette(ui->theme);
    const lv_font_t *f_mono = font_or(ui->font_mono, LV_FONT_DEFAULT);

    lv_obj_t *usb_pill = lv_obj_create(scr);
    lv_obj_remove_flag(usb_pill, LV_OBJ_FLAG_SCROLLABLE);
    lv_obj_set_pos(usb_pill, 44, 50);
    lv_obj_set_size(usb_pill, 364, 96);
    style_elevated_card(usb_pill, ui->theme, p.card, 48);

    lv_obj_t *dot = lv_obj_create(usb_pill);
    lv_obj_remove_flag(dot, LV_OBJ_FLAG_SCROLLABLE);
    lv_obj_set_size(dot, 22, 22);
    lv_obj_align(dot, LV_ALIGN_LEFT_MID, 26, 0);
    lv_obj_set_style_radius(dot, 11, 0);
    lv_obj_set_style_bg_color(dot, lv_color_hex(p.ok), 0);
    lv_obj_set_style_border_width(dot, 0, 0);
    ui->dot_top_usb = dot;

    lv_obj_t *l_usb = lv_label_create(usb_pill);
    lv_obj_set_style_text_font(l_usb, f_mono, 0);
    lv_obj_set_style_text_color(l_usb, lv_color_hex(p.text_main), 0);
    lv_obj_align(l_usb, LV_ALIGN_LEFT_MID, 60, 0);
    ui->lbl_top_usb = l_usb;

    lv_obj_t *btn_lang = lv_button_create(scr);
    lv_obj_set_pos(btn_lang, 828, 50);
    lv_obj_set_size(btn_lang, 160, 96);
    lv_obj_set_ext_click_area(btn_lang, 28);
    style_elevated_card(btn_lang, ui->theme, p.card, 48);
    lv_obj_set_user_data(btn_lang, (void *)(uintptr_t)REC_ACT_TOGGLE_LANG);
    lv_obj_add_event_cb(btn_lang, on_action_clicked, LV_EVENT_CLICKED, ui);
    lv_obj_t *ic_lang = add_sdf_icon(btn_lang, ui, REC_ICON_LANG, 22, 30);
    if (ic_lang) lv_obj_remove_flag(ic_lang, LV_OBJ_FLAG_CLICKABLE);

    lv_obj_t *l_lang = lv_label_create(btn_lang);
    lv_obj_remove_flag(l_lang, LV_OBJ_FLAG_CLICKABLE);
    lv_obj_set_style_text_font(l_lang, f_mono, 0);
    lv_obj_set_style_text_color(l_lang, lv_color_hex(p.text_main), 0);
    lv_obj_align(l_lang, LV_ALIGN_RIGHT_MID, -22, 0);
    ui->lbl_top_lang = l_lang;

    lv_obj_t *btn_theme = lv_button_create(scr);
    lv_obj_set_pos(btn_theme, 1000, 50);
    lv_obj_set_size(btn_theme, 100, 96);
    lv_obj_set_ext_click_area(btn_theme, 28);
    style_elevated_card(btn_theme, ui->theme, p.card, 48);
    lv_obj_set_user_data(btn_theme, (void *)(uintptr_t)REC_ACT_TOGGLE_THEME);
    lv_obj_add_event_cb(btn_theme, on_action_clicked, LV_EVENT_CLICKED, ui);
    ui->img_top_theme = add_sdf_icon(
        btn_theme, ui,
        (ui->theme == REC_THEME_OLED_DARK) ? REC_ICON_SUN : REC_ICON_MOON,
        28, 26);
    if (ui->img_top_theme) lv_obj_remove_flag((lv_obj_t *)ui->img_top_theme, LV_OBJ_FLAG_CLICKABLE);

    lv_obj_t *met_pill = lv_obj_create(scr);
    lv_obj_remove_flag(met_pill, LV_OBJ_FLAG_SCROLLABLE);
    lv_obj_set_pos(met_pill, 1112, 50);
    lv_obj_set_size(met_pill, 284, 96);
    style_elevated_card(met_pill, ui->theme, p.card, 48);

    lv_obj_t *l_met = lv_label_create(met_pill);
    lv_obj_set_style_text_font(l_met, f_mono, 0);
    lv_obj_set_style_text_color(l_met, lv_color_hex(p.text_main), 0);
    lv_obj_align(l_met, LV_ALIGN_LEFT_MID, 20, 0);
    ui->lbl_top_metrics = l_met;

    ui->img_top_batt = add_sdf_icon(met_pill, ui, REC_ICON_BATTERY, 218, 34);
}

static lv_obj_t *create_fullscreen_subpage(rec_ui_ctx_t *ui,
                                           const char *title_txt,
                                           rec_ui_action_t back_act,
                                           rec_ui_view_t back_view_if_none) {
    (void)back_act;
    (void)back_view_if_none;
    rec_palette_t p = get_palette(ui->theme);
    const lv_font_t *f_card = font_or(ui->font_card, LV_FONT_DEFAULT);

    lv_obj_t *scr = lv_obj_create(NULL);
    lv_obj_remove_flag(scr, LV_OBJ_FLAG_SCROLLABLE);
    lv_obj_set_style_bg_color(scr, lv_color_hex(p.bg), 0);
    lv_obj_set_style_bg_opa(scr, LV_OPA_COVER, 0);

    build_status_bar(scr, ui);

    /* Global persistent bottom `<` / `O` bar + animated edge-swipe back handle navigation;
     * zero redundant top-left `< Back` button! */
    if (title_txt && title_txt[0]) {
        lv_obj_t *lt = lv_label_create(scr);
        lv_label_set_text(lt, title_txt);
        lv_obj_set_style_text_font(lt, f_card, 0);
        lv_obj_set_style_text_color(lt, lv_color_hex(p.text_main), 0);
        lv_obj_set_pos(lt, 56, 190);
    }

    refresh_top_and_home_labels(ui);
    return scr;
}

/* === Home Base Canvas (`1440 x 3200` One-Screen 5-Row Flagship Layout) === */
static lv_obj_t *build_home_canvas(rec_ui_ctx_t *ui, int interactive_home) {
    rec_palette_t p = get_palette(ui->theme);
    const lv_font_t *f_hero = font_or(ui->font_hero, LV_FONT_DEFAULT);
    const lv_font_t *f_card = font_or(ui->font_card, LV_FONT_DEFAULT);
    const lv_font_t *f_body = font_or(ui->font_body, LV_FONT_DEFAULT);

    lv_obj_t *scr = lv_obj_create(NULL);
    lv_obj_remove_flag(scr, LV_OBJ_FLAG_SCROLLABLE);
    lv_obj_set_style_bg_color(scr, lv_color_hex(p.bg), 0);
    lv_obj_set_style_bg_opa(scr, LV_OPA_COVER, 0);

    build_status_bar(scr, ui);

    /* 1. Centered 216x216 Brand Halo + Official PaeoniaOS Peony + Minimalist Header */
    (void)add_sdf_icon(scr, ui, REC_ICON_BRAND_HALO, 612, 192);

    lv_obj_t *lbl_brand = lv_label_create(scr);
    lv_label_set_text(lbl_brand, rec_tr(ui->lang, REC_STR_BRAND_TITLE));
    lv_obj_set_style_text_font(lbl_brand, f_hero, 0);
    lv_obj_set_style_text_color(lbl_brand, lv_color_hex(p.text_main), 0);
    lv_obj_align(lbl_brand, LV_ALIGN_TOP_MID, 0, 412);

    lv_obj_t *lbl_sub = lv_label_create(scr);
    lv_obj_set_style_text_font(lbl_sub, f_body, 0);
    lv_obj_set_style_text_color(lbl_sub, lv_color_hex(p.text_sub), 0);
    lv_obj_align(lbl_sub, LV_ALIGN_TOP_MID, 0, 506);
    ui->lbl_home_sub = lbl_sub;

    /* 2. 2x2 Rounded Squircle Primary Tiles (`W=648, H=372, radius=86`) */
    static const struct {
        int32_t x, y;
        rec_icon_id_t icon;
        rec_str_id_t title;
        rec_str_id_t sub;
    } kTiles[4] = {
        {  56,  584, REC_ICON_TILE_REBOOT,  REC_STR_TILE_REBOOT,       REC_STR_TILE_REBOOT_SUB },
        { 736,  584, REC_ICON_TILE_UPDATE,  REC_STR_TILE_UPDATE,       REC_STR_TILE_UPDATE_SUB },
        {  56,  984, REC_ICON_TILE_BKFLASH, REC_STR_TILE_BACKUP_FLASH, REC_STR_TILE_BACKUP_FLASH_SUB },
        { 736,  984, REC_ICON_TILE_WIPE,    REC_STR_TILE_WIPE,         REC_STR_TILE_WIPE_SUB }
    };

    for (int i = 0; i < 4; ++i) {
        lv_obj_t *tile = lv_button_create(scr);
        lv_obj_set_pos(tile, kTiles[i].x, kTiles[i].y);
        lv_obj_set_size(tile, 648, 372);
        if (i == 0) {
            lv_obj_set_style_radius(tile, 86, 0);
            lv_obj_set_style_bg_color(tile, lv_color_hex(p.accent), 0);
            lv_obj_set_style_bg_grad_color(tile, lv_color_hex(p.accent_grad), 0);
            lv_obj_set_style_bg_grad_dir(tile, LV_GRAD_DIR_HOR, 0);
            lv_obj_set_style_bg_opa(tile, LV_OPA_COVER, 0);
            lv_obj_set_style_border_width(tile, 0, 0);
            lv_obj_set_style_pad_all(tile, 0, 0);
            if (ui->theme == REC_THEME_HMOS_LIGHT) {
                lv_obj_set_style_shadow_width(tile, 44, 0);
                lv_obj_set_style_shadow_color(tile, lv_color_hex(p.accent), 0);
                lv_obj_set_style_shadow_opa(tile, 48, 0);
                lv_obj_set_style_shadow_offset_y(tile, 12, 0);
            } else {
                lv_obj_set_style_shadow_width(tile, 0, 0);
            }
        } else {
            style_elevated_card(tile, ui->theme, p.card, 86);
        }

        (void)add_sdf_icon(tile, ui, kTiles[i].icon, 46, 36);

        lv_obj_t *lt = lv_label_create(tile);
        lv_label_set_text(lt, rec_tr(ui->lang, kTiles[i].title));
        lv_obj_set_style_text_font(lt, f_card, 0);
        lv_obj_set_style_text_color(lt, lv_color_hex(i == 0 ? 0xFFFFFFU : p.text_main), 0);
        lv_obj_set_pos(lt, 48, 194);

        lv_obj_t *ls = lv_label_create(tile);
        lv_label_set_text(ls, rec_tr(ui->lang, kTiles[i].sub));
        lv_obj_set_style_text_font(ls, f_body, 0);
        lv_obj_set_style_text_color(ls, lv_color_hex(i == 0 ? 0xFFFFFFU : p.text_sub), 0);
        lv_obj_set_pos(ls, 48, 274);

        if (interactive_home) {
            lv_obj_set_user_data(tile, (void *)(intptr_t)i);
            lv_obj_add_event_cb(tile, on_home_item_clicked, LV_EVENT_CLICKED, ui);
            ui->home_items[i] = tile;
        } else {
            lv_obj_remove_flag(tile, LV_OBJ_FLAG_CLICKABLE);
        }
    }

    /* 3. Borderless Rounded Grouped List (`6` Rows: Mount, File Manager, Terminal, Wi-Fi, Advanced, Settings) */
    lv_obj_t *grp = lv_obj_create(scr);
    lv_obj_remove_flag(grp, LV_OBJ_FLAG_SCROLLABLE);
    lv_obj_set_pos(grp, 56, 1388);
    lv_obj_set_size(grp, 1328, 1152);
    style_elevated_card(grp, ui->theme, p.card, 86);

    static const struct {
        rec_icon_id_t icon;
        rec_str_id_t title;
        rec_str_id_t sub;
    } kRows[6] = {
        { REC_ICON_ROW_MOUNT,    REC_STR_ROW_MOUNT,    REC_STR_ROW_MOUNT_SUB },
        { REC_ICON_ROW_FILEMGR,  REC_STR_ROW_FILEMGR,  REC_STR_ROW_FILEMGR_SUB },
        { REC_ICON_ROW_TERMINAL, REC_STR_ROW_TERMINAL, REC_STR_ROW_TERMINAL_SUB },
        { REC_ICON_ROW_WIFI,     REC_STR_ROW_WIFI,     REC_STR_ROW_WIFI_SUB },
        { REC_ICON_ROW_ADVANCED, REC_STR_ROW_ADVANCED, REC_STR_ROW_ADVANCED_SUB },
        { REC_ICON_ROW_SETTINGS, REC_STR_ROW_SETTINGS, REC_STR_ROW_SETTINGS_SUB }
    };

    for (int r = 0; r < 6; ++r) {
        lv_obj_t *row = lv_button_create(grp);
        lv_obj_set_pos(row, 0, r * 192);
        lv_obj_set_size(row, 1328, 192);
        lv_obj_set_style_radius(row, 48, 0);
        lv_obj_set_style_bg_opa(row, LV_OPA_TRANSP, 0);
        lv_obj_set_style_border_width(row, 0, 0);
        lv_obj_set_style_shadow_width(row, 0, 0);
        lv_obj_set_style_pad_all(row, 0, 0);

        (void)add_sdf_icon(row, ui, kRows[r].icon, 48, 48);

        lv_obj_t *rt = lv_label_create(row);
        lv_label_set_text(rt, rec_tr(ui->lang, kRows[r].title));
        lv_obj_set_style_text_font(rt, f_card, 0);
        lv_obj_set_style_text_color(rt, lv_color_hex(p.text_main), 0);
        lv_obj_set_pos(rt, 180, 26);

        lv_obj_t *rs = lv_label_create(row);
        lv_label_set_long_mode(rs, LV_LABEL_LONG_DOT);
        lv_obj_set_size(rs, 1020, 52);
        if (r == 3 && ui->wifi_snap.state == REC_WIFI_CONNECTED && ui->wifi_snap.ip_addr[0]) {
            char wsub[144];
            if (ui->wifi_snap.wireless_hdc_active) {
                snprintf(wsub, sizeof(wsub), "%s | %s:%u",
                         ui->wifi_snap.connected_ssid, ui->wifi_snap.ip_addr,
                         (unsigned)ui->wifi_snap.wireless_hdc_port);
            } else {
                snprintf(wsub, sizeof(wsub), "%s | %s",
                         ui->wifi_snap.connected_ssid, ui->wifi_snap.ip_addr);
            }
            lv_label_set_text(rs, wsub);
            lv_obj_set_style_text_color(rs, lv_color_hex(p.ok), 0);
        } else {
            lv_label_set_text(rs, rec_tr(ui->lang, kRows[r].sub));
            lv_obj_set_style_text_color(rs, lv_color_hex(p.text_sub), 0);
        }
        lv_obj_set_style_text_font(rs, f_body, 0);
        lv_obj_set_pos(rs, 180, 102);
        if (r == 3) ui->lbl_home_wifi_sub = rs;

        (void)add_sdf_icon(row, ui, REC_ICON_CHEVRON_R, 1244, 78);

        if (interactive_home) {
            lv_obj_set_user_data(row, (void *)(intptr_t)(4 + r));
            lv_obj_add_event_cb(row, on_home_item_clicked, LV_EVENT_CLICKED, ui);
            ui->home_items[4 + r] = row;
        } else {
            lv_obj_remove_flag(row, LV_OBJ_FLAG_CLICKABLE);
        }

        if (r < 5) {
            lv_obj_t *div = lv_obj_create(grp);
            lv_obj_remove_flag(div, LV_OBJ_FLAG_SCROLLABLE);
            lv_obj_remove_flag(div, LV_OBJ_FLAG_CLICKABLE);
            lv_obj_set_pos(div, 180, (r + 1) * 192);
            lv_obj_set_size(div, 1100, 1);
            lv_obj_set_style_bg_color(div, lv_color_hex(p.divider), 0);
            lv_obj_set_style_bg_opa(div, ui->theme == REC_THEME_OLED_DARK ? 18 : 255, 0);
            lv_obj_set_style_border_width(div, 0, 0);
        }
    }

    /* 4. Optional Subtle Floating Toast Pill (`Y = 2592`) */
    lv_obj_t *toast = lv_obj_create(scr);
    lv_obj_remove_flag(toast, LV_OBJ_FLAG_SCROLLABLE);
    lv_obj_set_pos(toast, 88, 2592);
    lv_obj_set_size(toast, 1264, 88);
    style_elevated_card(toast, ui->theme, p.card_inner, 44);
    lv_obj_t *l_toast = lv_label_create(toast);
    lv_label_set_long_mode(l_toast, LV_LABEL_LONG_DOT);
    lv_obj_set_size(l_toast, 1180, 54);
    lv_obj_set_style_text_font(l_toast, f_body, 0);
    lv_obj_set_style_text_color(l_toast, lv_color_hex(p.text_main), 0);
    lv_obj_center(l_toast);
    ui->box_toast = toast;
    ui->lbl_toast = l_toast;

    /* 5. Bottom Quick Capsules (`Fastbootd` & `Power Off`, `Y=2864, H=156`, safe from `128px` corners) */
    lv_obj_t *cap_fb = lv_button_create(scr);
    lv_obj_set_pos(cap_fb, 64, 2864);
    lv_obj_set_size(cap_fb, 636, 156);
    style_elevated_card(cap_fb, ui->theme, p.card, 78);

    lv_obj_t *fb_row = lv_obj_create(cap_fb);
    lv_obj_remove_flag(fb_row, LV_OBJ_FLAG_SCROLLABLE);
    lv_obj_remove_flag(fb_row, LV_OBJ_FLAG_CLICKABLE);
    lv_obj_set_style_bg_opa(fb_row, LV_OPA_TRANSP, 0);
    lv_obj_set_style_border_width(fb_row, 0, 0);
    lv_obj_set_size(fb_row, LV_SIZE_CONTENT, 64);
    lv_obj_set_flex_flow(fb_row, LV_FLEX_FLOW_ROW);
    lv_obj_set_flex_align(fb_row, LV_FLEX_ALIGN_CENTER, LV_FLEX_ALIGN_CENTER, LV_FLEX_ALIGN_CENTER);
    lv_obj_set_style_pad_column(fb_row, 18, 0);
    lv_obj_center(fb_row);
    (void)add_sdf_icon(fb_row, ui, REC_ICON_FASTBOOT, 0, 0);
    lv_obj_t *l_fb = lv_label_create(fb_row);
    lv_label_set_text(l_fb, rec_tr(ui->lang, REC_STR_FASTBOOTD));
    lv_obj_set_style_text_font(l_fb, f_card, 0);
    lv_obj_set_style_text_color(l_fb, lv_color_hex(p.text_main), 0);

    lv_obj_t *cap_off = lv_button_create(scr);
    lv_obj_set_pos(cap_off, 740, 2864);
    lv_obj_set_size(cap_off, 636, 156);
    style_elevated_card(cap_off, ui->theme, p.card, 78);

    lv_obj_t *off_row = lv_obj_create(cap_off);
    lv_obj_remove_flag(off_row, LV_OBJ_FLAG_SCROLLABLE);
    lv_obj_remove_flag(off_row, LV_OBJ_FLAG_CLICKABLE);
    lv_obj_set_style_bg_opa(off_row, LV_OPA_TRANSP, 0);
    lv_obj_set_style_border_width(off_row, 0, 0);
    lv_obj_set_size(off_row, LV_SIZE_CONTENT, 64);
    lv_obj_set_flex_flow(off_row, LV_FLEX_FLOW_ROW);
    lv_obj_set_flex_align(off_row, LV_FLEX_ALIGN_CENTER, LV_FLEX_ALIGN_CENTER, LV_FLEX_ALIGN_CENTER);
    lv_obj_set_style_pad_column(off_row, 18, 0);
    lv_obj_center(off_row);
    (void)add_sdf_icon(off_row, ui, REC_ICON_POWER, 0, 0);
    lv_obj_t *l_off = lv_label_create(off_row);
    lv_label_set_text(l_off, rec_tr(ui->lang, REC_STR_POWER_OFF));
    lv_obj_set_style_text_font(l_off, f_card, 0);
    lv_obj_set_style_text_color(l_off, lv_color_hex(p.danger), 0);

    if (interactive_home) {
        lv_obj_set_user_data(cap_fb, (void *)(intptr_t)10);
        lv_obj_add_event_cb(cap_fb, on_home_item_clicked, LV_EVENT_CLICKED, ui);
        ui->home_items[10] = cap_fb;

        lv_obj_set_user_data(cap_off, (void *)(intptr_t)11);
        lv_obj_add_event_cb(cap_off, on_home_item_clicked, LV_EVENT_CLICKED, ui);
        ui->home_items[11] = cap_off;
    } else {
        lv_obj_remove_flag(cap_fb, LV_OBJ_FLAG_CLICKABLE);
        lv_obj_remove_flag(cap_off, LV_OBJ_FLAG_CLICKABLE);
    }

    refresh_top_and_home_labels(ui);
    return scr;
}

static lv_obj_t *build_settings_screen(rec_ui_ctx_t *ui);
static lv_obj_t *build_advanced_screen(rec_ui_ctx_t *ui);
static lv_obj_t *build_wifi_screen(rec_ui_ctx_t *ui);

/* === Floating Rounded Bottom Sheet Builder (`radius = 88px`, bottom safe `Y <= 3096`) === */
static lv_obj_t *create_bottom_sheet_screen(rec_ui_ctx_t *ui,
                                            int32_t sheet_y,
                                            rec_str_id_t title_id,
                                            rec_ui_action_t close_act,
                                            rec_ui_view_t close_view_if_none,
                                            lv_obj_t **out_sheet) {
    rec_palette_t p = get_palette(ui->theme);
    const lv_font_t *f_card = font_or(ui->font_card, LV_FONT_DEFAULT);

    lv_obj_t *scr = NULL;
    if (close_act == REC_ACT_NONE && close_view_if_none == REC_VIEW_SETTINGS) {
        scr = build_settings_screen(ui);
    } else if (close_act == REC_ACT_NONE && close_view_if_none == REC_VIEW_ADVANCED) {
        scr = build_advanced_screen(ui);
    } else if (close_act == REC_ACT_NONE && close_view_if_none == REC_VIEW_WIFI) {
        scr = build_wifi_screen(ui);
    } else {
        scr = build_home_canvas(ui, /*interactive_home=*/0);
    }

    lv_obj_t *scrim = lv_button_create(scr);
    lv_obj_set_pos(scrim, 0, 168);
    lv_obj_set_size(scrim, REC_UI_WIDTH, REC_UI_HEIGHT - 168);
    lv_obj_set_style_radius(scrim, 0, 0);
    lv_obj_set_style_bg_color(scrim, lv_color_hex(0x000000U), 0);
    lv_obj_set_style_bg_opa(scrim, ui->theme == REC_THEME_OLED_DARK ? 184 : 96, 0);
    lv_obj_set_style_border_width(scrim, 0, 0);
    lv_obj_set_style_shadow_width(scrim, 0, 0);
    if (close_act != REC_ACT_NONE) {
        lv_obj_set_user_data(scrim, (void *)(uintptr_t)close_act);
        lv_obj_add_event_cb(scrim, on_action_clicked, LV_EVENT_CLICKED, ui);
    } else {
        lv_obj_set_user_data(scrim, (void *)(uintptr_t)close_view_if_none);
        lv_obj_add_event_cb(scrim, on_goto_view_clicked, LV_EVENT_CLICKED, ui);
    }

    int32_t sh_h = 3028 - sheet_y;
    lv_obj_t *sh = lv_obj_create(scr);
    lv_obj_remove_flag(sh, LV_OBJ_FLAG_SCROLLABLE);
    lv_obj_set_pos(sh, 36, sheet_y);
    lv_obj_set_size(sh, 1368, sh_h);
    lv_obj_set_style_radius(sh, 88, 0);
    lv_obj_set_style_bg_color(sh, lv_color_hex(p.sheet_bg), 0);
    lv_obj_set_style_bg_opa(sh, LV_OPA_COVER, 0);
    lv_obj_set_style_pad_all(sh, 0, 0);
    if (ui->theme == REC_THEME_OLED_DARK) {
        lv_obj_set_style_border_width(sh, 1, 0);
        lv_obj_set_style_border_color(sh, lv_color_hex(0xFFFFFFU), 0);
        lv_obj_set_style_border_opa(sh, 24, 0);
        lv_obj_set_style_shadow_width(sh, 0, 0);
    } else {
        lv_obj_set_style_border_width(sh, 0, 0);
        lv_obj_set_style_shadow_width(sh, 64, 0);
        lv_obj_set_style_shadow_color(sh, lv_color_hex(0x1F1016U), 0);
        lv_obj_set_style_shadow_opa(sh, 36, 0);
        lv_obj_set_style_shadow_offset_y(sh, -8, 0);
    }

    lv_obj_t *grab = lv_obj_create(sh);
    lv_obj_remove_flag(grab, LV_OBJ_FLAG_SCROLLABLE);
    lv_obj_set_size(grab, 112, 12);
    lv_obj_align(grab, LV_ALIGN_TOP_MID, 0, 24);
    lv_obj_set_style_radius(grab, 6, 0);
    lv_obj_set_style_bg_color(grab, lv_color_hex(p.text_sub), 0);
    lv_obj_set_style_bg_opa(grab, 96, 0);
    lv_obj_set_style_border_width(grab, 0, 0);

    lv_obj_t *lt = lv_label_create(sh);
    lv_label_set_text(lt, rec_tr(ui->lang, title_id));
    lv_obj_set_style_text_font(lt, f_card, 0);
    lv_obj_set_style_text_color(lt, lv_color_hex(p.text_main), 0);
    lv_obj_set_pos(lt, 52, 62);

    /* Zero redundant top-right Close button: backdrop tap, bottom nav `<`/`O`, and edge-swipe dismiss cleanly */
    if (out_sheet) *out_sheet = sh;
    return scr;
}

/* === Reboot Sheet + Dual-Slot Inspection & Confirmation Page === */
static lv_obj_t *build_reboot_sheet(rec_ui_ctx_t *ui) {
    rec_palette_t p = get_palette(ui->theme);
    const lv_font_t *f_card = font_or(ui->font_card, LV_FONT_DEFAULT);
    const lv_font_t *f_body = font_or(ui->font_body, LV_FONT_DEFAULT);

    lv_obj_t *sh = NULL;
    lv_obj_t *scr = create_bottom_sheet_screen(ui, 1740, REC_STR_REBOOT_TITLE,
                                               REC_ACT_BACK_HOME, REC_VIEW_HOME, &sh);

    (void)make_pill_btn(sh, ui, 48, 160, 1272, 156, 56,
                        p.accent, 0xFFFFFFU,
                        rec_tr(ui->lang, REC_STR_REBOOT_SYSTEM),
                        f_card, REC_ACT_REBOOT_SYSTEM);

    static const struct {
        rec_str_id_t label;
        rec_ui_action_t act;
        int danger;
    } kOpts[4] = {
        { REC_STR_REBOOT_FASTBOOTD,  REC_ACT_ENTER_FASTBOOTD,   0 },
        { REC_STR_REBOOT_BOOTLOADER, REC_ACT_REBOOT_BOOTLOADER, 0 },
        { REC_STR_REBOOT_RECOVERY,   REC_ACT_REBOOT_RECOVERY,   0 },
        { REC_STR_REBOOT_POWEROFF,   REC_ACT_POWER_OFF,         1 }
    };

    for (int i = 0; i < 4; ++i) {
        int col = i % 2;
        int row = i / 2;
        uint32_t bg = kOpts[i].danger ? p.danger_soft : p.card;
        uint32_t fg = kOpts[i].danger ? p.danger : p.text_main;
        (void)make_pill_btn(sh, ui,
                            48 + col * 652, 344 + row * 180,
                            620, 152, 54, bg, fg,
                            rec_tr(ui->lang, kOpts[i].label), f_card, kOpts[i].act);
    }

    /* Dedicated Slot Inspection Entry (NEVER switches directly without confirmation!) */
    char slot_btn_txt[128];
    const char *run_s = effective_running_slot(ui);
    const char *nxt_s = effective_next_slot(ui);
    if (strcmp(run_s, nxt_s) != 0) {
        snprintf(slot_btn_txt, sizeof(slot_btn_txt), "%s  |  %s -> %s",
                 rec_tr(ui->lang, REC_STR_REBOOT_SWITCH_ENTRY), run_s, nxt_s);
    } else {
        snprintf(slot_btn_txt, sizeof(slot_btn_txt),
                 rec_tr(ui->lang, REC_STR_REBOOT_SWITCH_SLOT_FMT), run_s);
    }
    (void)make_pill_btn(sh, ui, 48, 728, 1272, 152, 56,
                        p.accent_soft, p.accent_text,
                        slot_btn_txt, f_body, REC_ACT_OPEN_SLOT_SWITCH);

    return scr;
}

/* === Mandatory Secondary Confirmation Sheet for All Reboot & Power-Off Actions === */
static lv_obj_t *build_power_confirm_sheet(rec_ui_ctx_t *ui) {
    rec_palette_t p = get_palette(ui->theme);
    const lv_font_t *f_card = font_or(ui->font_card, LV_FONT_DEFAULT);
    const lv_font_t *f_body = font_or(ui->font_body, LV_FONT_DEFAULT);

    rec_ui_action_t pact = ui->pending_power_action;
    if (pact == REC_ACT_NONE) pact = REC_ACT_POWER_OFF;
    int is_poweroff = (pact == REC_ACT_POWER_OFF);
    rec_ui_view_t ret_v = (ui->power_confirm_return_view == REC_VIEW_POWER_CONFIRM)
                              ? REC_VIEW_HOME
                              : ui->power_confirm_return_view;

    rec_str_id_t title_id = REC_STR_REBOOT_TITLE;
    rec_str_id_t msg_id = REC_STR_PWR_MSG_SYSTEM;
    rec_str_id_t ok_id = REC_STR_PWR_BTN_REBOOT;
    if (pact == REC_ACT_POWER_OFF) {
        title_id = REC_STR_POWER_OFF;
        msg_id = REC_STR_PWR_MSG_POWEROFF;
        ok_id = REC_STR_PWR_BTN_POWEROFF;
    } else if (pact == REC_ACT_REBOOT_BOOTLOADER) {
        title_id = REC_STR_REBOOT_BOOTLOADER;
        msg_id = REC_STR_PWR_MSG_BOOTLOADER;
    } else if (pact == REC_ACT_REBOOT_RECOVERY) {
        title_id = REC_STR_REBOOT_RECOVERY;
        msg_id = REC_STR_PWR_MSG_RECOVERY;
    } else {
        title_id = REC_STR_REBOOT_SYSTEM;
        msg_id = REC_STR_PWR_MSG_SYSTEM;
    }
    const char *msg = rec_tr(ui->lang, msg_id);
    const char *ok_txt = rec_tr(ui->lang, ok_id);

    lv_obj_t *sh = NULL;
    lv_obj_t *scr = create_bottom_sheet_screen(ui, 2240, title_id,
                                               REC_ACT_NONE, ret_v, &sh);

    lv_obj_t *lm = lv_label_create(sh);
    lv_label_set_long_mode(lm, LV_LABEL_LONG_WRAP);
    lv_obj_set_width(lm, 1220);
    lv_obj_set_style_text_align(lm, LV_TEXT_ALIGN_CENTER, 0);
    lv_label_set_text(lm, msg);
    lv_obj_set_style_text_font(lm, f_body, 0);
    lv_obj_set_style_text_color(lm, lv_color_hex(p.text_main), 0);
    lv_obj_align(lm, LV_ALIGN_TOP_MID, 0, 210);

    lv_obj_t *bc = make_pill_btn(sh, ui, 48, 560, 616, 168, 76,
                                 p.card, p.text_main,
                                 rec_tr(ui->lang, REC_STR_CANCEL),
                                 f_card, REC_ACT_NONE);
    lv_obj_set_user_data(bc, (void *)(uintptr_t)ret_v);
    lv_obj_add_event_cb(bc, on_goto_view_clicked, LV_EVENT_CLICKED, ui);

    (void)make_pill_btn(sh, ui, 704, 560, 616, 168, 76,
                        is_poweroff ? p.danger_btn : p.accent, 0xFFFFFFU,
                        ok_txt, f_card, REC_ACT_CONFIRM_POWER_EXEC);
    return scr;
}

static lv_obj_t *build_slot_switch_screen(rec_ui_ctx_t *ui) {
    rec_palette_t p = get_palette(ui->theme);
    const lv_font_t *f_card = font_or(ui->font_card, LV_FONT_DEFAULT);
    const lv_font_t *f_body = font_or(ui->font_body, LV_FONT_DEFAULT);
    const lv_font_t *f_mono = font_or(ui->font_mono, LV_FONT_DEFAULT);

    lv_obj_t *scr = create_fullscreen_subpage(ui, rec_tr(ui->lang, REC_STR_SLOT_CHECK_TITLE),
                                              REC_ACT_BACK_HOME, REC_VIEW_HOME);

    const char *run_s = effective_running_slot(ui);
    const char *nxt_s = effective_next_slot(ui);
    int run_is_b = (run_s[0] == 'B' || run_s[0] == 'b');
    const char *target_s = run_is_b ? "A" : "B";
    const rec_slot_health_t *target_h = run_is_b ? &ui->slot_health_a : &ui->slot_health_b;

    /* 1. Running Slot vs Next Boot Slot Status Card */
    lv_obj_t *top_card = lv_obj_create(scr);
    lv_obj_remove_flag(top_card, LV_OBJ_FLAG_SCROLLABLE);
    lv_obj_set_pos(top_card, 64, 304);
    lv_obj_set_size(top_card, 1312, 240);
    style_elevated_card(top_card, ui->theme, p.card, 68);

    char b1[80], b2[80];
    snprintf(b1, sizeof(b1), rec_tr(ui->lang, REC_STR_SLOT_RUNNING_BADGE_FMT), run_s);
    snprintf(b2, sizeof(b2), rec_tr(ui->lang, REC_STR_SLOT_NEXT_BADGE_FMT), nxt_s);

    lv_obj_t *l_run = lv_label_create(top_card);
    lv_label_set_text(l_run, b1);
    lv_obj_set_style_text_font(l_run, f_card, 0);
    lv_obj_set_style_text_color(l_run, lv_color_hex(p.text_main), 0);
    lv_obj_set_pos(l_run, 48, 48);

    lv_obj_t *l_nxt = lv_label_create(top_card);
    lv_label_set_text(l_nxt, b2);
    lv_obj_set_style_text_font(l_nxt, f_card, 0);
    lv_obj_set_style_text_color(l_nxt, lv_color_hex(strcmp(run_s, nxt_s) != 0 ? p.accent_text : p.ok), 0);
    lv_obj_set_pos(l_nxt, 48, 132);

    /* 2. Slot A & Slot B Read-Only Bootability Health Cards */
    const rec_slot_health_t *hs[2] = { &ui->slot_health_a, &ui->slot_health_b };
    const char *snames[2] = { "A", "B" };
    for (int i = 0; i < 2; ++i) {
        int is_target = (strcmp(target_s, snames[i]) == 0);
        lv_obj_t *hc = lv_obj_create(scr);
        lv_obj_remove_flag(hc, LV_OBJ_FLAG_SCROLLABLE);
        lv_obj_set_pos(hc, 64, 576 + i * 280);
        lv_obj_set_size(hc, 1312, 248);
        style_elevated_card(hc, ui->theme, p.card, 64);
        if (is_target) {
            lv_obj_set_style_border_width(hc, 2, 0);
            lv_obj_set_style_border_color(hc, lv_color_hex(hs[i]->all_healthy ? p.accent_text : p.danger), 0);
            lv_obj_set_style_border_opa(hc, 220, 0);
        }

        char htitle[128];
        if (hs[i]->all_healthy) {
            snprintf(htitle, sizeof(htitle), rec_tr(ui->lang, REC_STR_SLOT_HEALTH_OK_FMT),
                     snames[i], (unsigned long long)(hs[i]->system_lp_bytes / (1024ULL * 1024ULL)));
        } else {
            snprintf(htitle, sizeof(htitle), rec_tr(ui->lang, REC_STR_SLOT_HEALTH_BAD_FMT), snames[i]);
        }

        lv_obj_t *ht = lv_label_create(hc);
        lv_label_set_long_mode(ht, LV_LABEL_LONG_DOT);
        lv_obj_set_size(ht, 1008, 68);
        lv_label_set_text(ht, htitle);
        lv_obj_set_style_text_font(ht, f_card, 0);
        lv_obj_set_style_text_color(ht, lv_color_hex(hs[i]->all_healthy ? p.ok : p.danger), 0);
        lv_obj_set_pos(ht, 48, 42);

        lv_obj_t *badge = lv_obj_create(hc);
        lv_obj_remove_flag(badge, LV_OBJ_FLAG_SCROLLABLE);
        lv_obj_set_pos(badge, 1084, 34);
        lv_obj_set_size(badge, 180, 62);
        style_elevated_card(badge, ui->theme, is_target ? (hs[i]->all_healthy ? p.accent_soft : p.danger_soft) : p.ok_soft, 31);
        lv_obj_t *bl = lv_label_create(badge);
        lv_label_set_text(bl, rec_tr(ui->lang, is_target ? REC_STR_SLOT_TARGET_TAG : REC_STR_SLOT_CURRENT_TAG));
        lv_obj_set_style_text_font(bl, f_body, 0);
        lv_obj_set_style_text_color(bl, lv_color_hex(is_target ? (hs[i]->all_healthy ? p.accent_text : p.danger) : p.ok), 0);
        lv_obj_center(bl);

        char hdetail[192];
        snprintf(hdetail, sizeof(hdetail),
                 "boot_%c=%s  |  init_boot_%c=%s  |  vendor_boot_%c=%s  |  system_%c=%llu MiB",
                 i == 0 ? 'a' : 'b', hs[i]->boot_magic_ok ? "OK" : "MISS",
                 i == 0 ? 'a' : 'b', hs[i]->init_boot_magic_ok ? "OK" : "MISS",
                 i == 0 ? 'a' : 'b', hs[i]->vendor_boot_magic_ok ? "OK" : "MISS",
                 i == 0 ? 'a' : 'b',
                 (unsigned long long)(hs[i]->system_lp_bytes / (1024ULL * 1024ULL)));
        lv_obj_t *hd = lv_label_create(hc);
        lv_label_set_long_mode(hd, LV_LABEL_LONG_WRAP);
        lv_obj_set_width(hd, 1216);
        lv_label_set_text(hd, hdetail);
        lv_obj_set_style_text_font(hd, f_mono, 0);
        lv_obj_set_style_text_color(hd, lv_color_hex(p.text_sub), 0);
        lv_obj_set_pos(hd, 48, 128);
    }

    /* 3. Risk Warning or Safe Preflight Banner (`Y = 1152`) */
    lv_obj_t *wcard = lv_obj_create(scr);
    lv_obj_remove_flag(wcard, LV_OBJ_FLAG_SCROLLABLE);
    lv_obj_set_pos(wcard, 64, 1152);
    lv_obj_set_size(wcard, 1312, 200);
    style_elevated_card(wcard, ui->theme, target_h->all_healthy ? p.ok_soft : p.danger_soft, 56);

    lv_obj_t *lw = lv_label_create(wcard);
    lv_label_set_long_mode(lw, LV_LABEL_LONG_WRAP);
    lv_obj_set_width(lw, 1216);
    lv_label_set_text(lw, rec_tr(ui->lang, target_h->all_healthy ? REC_STR_SLOT_SAFE_INFO : REC_STR_SLOT_RISK_WARN));
    lv_obj_set_style_text_font(lw, f_body, 0);
    lv_obj_set_style_text_color(lw, lv_color_hex(target_h->all_healthy ? p.ok : p.danger), 0);
    lv_obj_center(lw);

    /* 4. Bottom Action Buttons (explicit target slot name; muted warning style when target unbootable) */
    char sw_lbl[128], st_lbl[128];
    snprintf(sw_lbl, sizeof(sw_lbl), rec_tr(ui->lang, REC_STR_SLOT_BTN_SWITCH_FMT), target_s);
    snprintf(st_lbl, sizeof(st_lbl), rec_tr(ui->lang, REC_STR_SLOT_BTN_STAGE_FMT), target_s);

    lv_obj_t *b_sw = make_pill_btn(
        scr, ui, 72, 2672, 1296, 156, 78,
        target_h->all_healthy ? p.accent : p.danger_soft,
        target_h->all_healthy ? 0xFFFFFFU : p.danger,
        sw_lbl, f_card, REC_ACT_SLOT_SWITCH_AND_REBOOT_REC);
    if (!target_h->all_healthy) {
        lv_obj_set_style_border_width(b_sw, 2, 0);
        lv_obj_set_style_border_color(b_sw, lv_color_hex(p.danger), 0);
        lv_obj_set_style_border_opa(b_sw, 180, 0);
    }

    if (strcmp(run_s, nxt_s) != 0) {
        (void)make_pill_btn(scr, ui, 72, 2864, 1296, 156, 78,
                            p.card, p.accent_text,
                            rec_tr(ui->lang, REC_STR_SLOT_BTN_UNDO_NEXT),
                            f_card, REC_ACT_SLOT_UNDO_NEXT);
    } else {
        (void)make_pill_btn(scr, ui, 72, 2864, 1296, 156, 78,
                            p.card, p.text_main,
                            st_lbl,
                            f_card, REC_ACT_SLOT_STAGE_NEXT_ONLY);
    }
    return scr;
}

/* === Update Entry Sheet & Dedicated 3-State Full-Screen Native `HDC Sideload` === */
static lv_obj_t *build_update_sheet(rec_ui_ctx_t *ui) {
    rec_palette_t p = get_palette(ui->theme);
    const lv_font_t *f_card = font_or(ui->font_card, LV_FONT_DEFAULT);
    const lv_font_t *f_body = font_or(ui->font_body, LV_FONT_DEFAULT);

    lv_obj_t *sh = NULL;
    lv_obj_t *scr = create_bottom_sheet_screen(ui, 1680, REC_STR_UPDATE_TITLE,
                                               REC_ACT_BACK_HOME, REC_VIEW_HOME, &sh);

    /* Primary Card: Native HDC Sideload */
    lv_obj_t *hdc_btn = lv_button_create(sh);
    lv_obj_set_pos(hdc_btn, 48, 168);
    lv_obj_set_size(hdc_btn, 1272, 288);
    style_elevated_card(hdc_btn, ui->theme, p.accent_soft, 68);
    lv_obj_set_user_data(hdc_btn, (void *)(uintptr_t)REC_ACT_OPEN_HDC_SIDELOAD);
    lv_obj_add_event_cb(hdc_btn, on_action_clicked, LV_EVENT_CLICKED, ui);
    (void)add_sdf_icon(hdc_btn, ui, REC_ICON_TILE_UPDATE, 48, 90);

    lv_obj_t *ht = lv_label_create(hdc_btn);
    lv_label_set_text(ht, rec_tr(ui->lang, REC_STR_HDC_SIDELOAD_TITLE));
    lv_obj_set_style_text_font(ht, f_card, 0);
    lv_obj_set_style_text_color(ht, lv_color_hex(p.accent_text), 0);
    lv_obj_set_pos(ht, 184, 72);

    lv_obj_t *hs = lv_label_create(hdc_btn);
    lv_label_set_text(hs, rec_tr(ui->lang, REC_STR_HDC_SIDELOAD_SUB));
    lv_obj_set_style_text_font(hs, f_body, 0);
    lv_obj_set_style_text_color(hs, lv_color_hex(p.text_main), 0);
    lv_obj_set_pos(hs, 184, 152);

    (void)make_pill_btn(sh, ui, 48, 492, 1272, 168, 64,
                        p.card, p.text_main,
                        rec_tr(ui->lang, REC_STR_PICK_INTERNAL_PKG),
                        f_card, REC_ACT_PICK_PKG_INTERNAL);

    (void)make_pill_btn(sh, ui, 48, 692, 1272, 168, 64,
                        p.card, p.text_main,
                        rec_tr(ui->lang, REC_STR_PICK_OTG_PKG),
                        f_card, REC_ACT_PICK_PKG_OTG);

    (void)make_pill_btn(sh, ui, 48, 892, 1272, 168, 64,
                        p.card, p.accent_text,
                        rec_tr(ui->lang, REC_STR_ENTER_FASTBOOTD_512),
                        f_card, REC_ACT_ENTER_FASTBOOTD);
    return scr;
}

static void on_hdc_verify_toggled(lv_event_t *e) {
    if (lv_event_get_code(e) != LV_EVENT_CLICKED) return;
    rec_ui_ctx_t *ui = (rec_ui_ctx_t *)lv_event_get_user_data(e);
    if (!ui || ui->hdc_state != 0) return; /* Locked while active/done */
    ui->hdc_verify_enabled = !ui->hdc_verify_enabled;
    emit_haptic(ui, REC_HAPTIC_TOGGLE);
    rec_ui_show_view(ui, REC_VIEW_HDC_SIDELOAD);
}

static lv_obj_t *build_hdc_sideload_screen(rec_ui_ctx_t *ui) {
    rec_palette_t p = get_palette(ui->theme);
    const lv_font_t *f_hero = font_or(ui->font_hero, LV_FONT_DEFAULT);
    const lv_font_t *f_card = font_or(ui->font_card, LV_FONT_DEFAULT);
    const lv_font_t *f_body = font_or(ui->font_body, LV_FONT_DEFAULT);
    const lv_font_t *f_mono = font_or(ui->font_mono, LV_FONT_DEFAULT);

    lv_obj_t *scr = create_fullscreen_subpage(ui, rec_tr(ui->lang, REC_STR_HDC_SIDELOAD_TITLE),
                                              REC_ACT_BACK_HOME, REC_VIEW_HOME);

    uint32_t pct = ui->ota_pct > 100U ? 100U : ui->ota_pct;
    int st_mode = ui->hdc_state;
    if (pct >= 100U) st_mode = 2;
    else if (pct > 0U && st_mode == 0) st_mode = 1;

    /* Ring & Stage Hero Card */
    lv_obj_t *rcard = lv_obj_create(scr);
    lv_obj_remove_flag(rcard, LV_OBJ_FLAG_SCROLLABLE);
    lv_obj_set_pos(rcard, 64, 304);
    lv_obj_set_size(rcard, 1312, 1080);
    style_elevated_card(rcard, ui->theme, p.card, 76);

    lv_obj_t *arc = lv_arc_create(rcard);
    lv_obj_set_size(arc, 460, 460);
    lv_obj_align(arc, LV_ALIGN_TOP_MID, 0, 68);
    lv_obj_remove_style(arc, NULL, LV_PART_KNOB);
    lv_obj_remove_flag(arc, LV_OBJ_FLAG_CLICKABLE);
    lv_obj_set_style_arc_width(arc, 34, LV_PART_MAIN);
    lv_obj_set_style_arc_color(arc, lv_color_hex(p.card_inner), LV_PART_MAIN);
    lv_obj_set_style_arc_width(arc, 34, LV_PART_INDICATOR);
    lv_obj_set_style_arc_color(arc, lv_color_hex(st_mode == 2 ? p.ok : p.accent), LV_PART_INDICATOR);
    sync_arc_360(arc, pct);
    ui->arc_ota = arc;

    char ps[16];
    snprintf(ps, sizeof(ps), "%u%%", pct);
    lv_obj_t *lpct = lv_label_create(rcard);
    lv_label_set_text(lpct, ps);
    lv_obj_set_style_text_font(lpct, f_hero, 0);
    lv_obj_set_style_text_color(lpct, lv_color_hex(p.text_main), 0);
    lv_obj_align(lpct, LV_ALIGN_TOP_MID, 0, 264);
    ui->lbl_ota_pct = lpct;

    const char *title_s = rec_tr(ui->lang, REC_STR_HDC_STANDBY_TITLE);
    if (st_mode == 2) {
        title_s = rec_tr(ui->lang, REC_STR_HDC_DONE_TITLE);
    } else if (st_mode == 1) {
        if (ui->ota_stage_text[0]) title_s = ui->ota_stage_text;
        else if (pct < 60U) title_s = rec_tr(ui->lang, REC_STR_HDC_RECV_TITLE);
        else if (pct < 75U) title_s = rec_tr(ui->lang, REC_STR_HDC_VERIFY_TITLE);
        else title_s = rec_tr(ui->lang, REC_STR_HDC_WRITE_TITLE);
    }

    lv_obj_t *lstg = lv_label_create(rcard);
    lv_label_set_long_mode(lstg, LV_LABEL_LONG_DOT);
    lv_obj_set_size(lstg, 1180, 68);
    lv_obj_set_style_text_align(lstg, LV_TEXT_ALIGN_CENTER, 0);
    lv_label_set_text(lstg, title_s);
    lv_obj_set_style_text_font(lstg, f_card, 0);
    lv_obj_set_style_text_color(lstg, lv_color_hex(st_mode == 2 ? p.ok : p.text_main), 0);
    lv_obj_align(lstg, LV_ALIGN_TOP_MID, 0, 576);
    ui->lbl_ota_stage = lstg;

    if (st_mode == 2) {
        lv_obj_t *lsub = lv_label_create(rcard);
        lv_label_set_text(lsub, rec_tr(ui->lang, REC_STR_HDC_DONE_SUB));
        lv_obj_set_style_text_font(lsub, f_body, 0);
        lv_obj_set_style_text_color(lsub, lv_color_hex(p.text_sub), 0);
        lv_obj_align(lsub, LV_ALIGN_TOP_MID, 0, 668);
    } else {
        lv_obj_t *cmd_pill = lv_obj_create(rcard);
        lv_obj_remove_flag(cmd_pill, LV_OBJ_FLAG_SCROLLABLE);
        lv_obj_set_size(cmd_pill, 780, 96);
        lv_obj_align(cmd_pill, LV_ALIGN_TOP_MID, 0, 656);
        style_elevated_card(cmd_pill, ui->theme, p.card_inner, 48);

        lv_obj_t *lcmd = lv_label_create(cmd_pill);
        lv_label_set_text(lcmd, rec_tr(ui->lang, REC_STR_HDC_STANDBY_CMD));
        lv_obj_set_style_text_font(lcmd, f_mono, 0);
        lv_obj_set_style_text_color(lcmd, lv_color_hex(p.accent_text), 0);
        lv_obj_center(lcmd);
    }

    /* Optional Verify Switch Row (unlocked at 0% standby, locked at 1..100%) */
    lv_obj_t *vrow = lv_button_create(rcard);
    lv_obj_set_pos(vrow, 56, 824);
    lv_obj_set_size(vrow, 1200, 188);
    style_elevated_card(vrow, ui->theme, p.card_inner, 52);
    if (st_mode == 0) {
        lv_obj_add_event_cb(vrow, on_hdc_verify_toggled, LV_EVENT_CLICKED, ui);
    } else {
        lv_obj_remove_flag(vrow, LV_OBJ_FLAG_CLICKABLE);
    }

    lv_obj_t *lvt = lv_label_create(vrow);
    lv_label_set_text(lvt, rec_tr(ui->lang, REC_STR_VERIFY_BEFORE_FLASH));
    lv_obj_set_style_text_font(lvt, f_card, 0);
    lv_obj_set_style_text_color(lvt, lv_color_hex(st_mode == 0 ? p.text_main : p.text_sub), 0);
    lv_obj_align(lvt, LV_ALIGN_LEFT_MID, 44, 0);

    lv_obj_t *vsw = lv_switch_create(vrow);
    lv_obj_set_size(vsw, 136, 76);
    lv_obj_align(vsw, LV_ALIGN_RIGHT_MID, -44, 0);
    style_hmos_switch(vsw, ui->theme, p.accent, ui->hdc_verify_enabled, st_mode != 0);

    /* Live Streaming Log Viewport (`Y = 1420..2816`) */
    lv_obj_t *lbox = lv_obj_create(scr);
    lv_obj_set_pos(lbox, 64, 1420);
    lv_obj_set_size(lbox, 1312, st_mode == 0 ? 1580 : 1396);
    lv_obj_set_scroll_dir(lbox, LV_DIR_VER);
    lv_obj_set_style_radius(lbox, 56, 0);
    lv_obj_set_style_bg_color(lbox, lv_color_hex(0x0E0B0DU), 0);
    lv_obj_set_style_bg_opa(lbox, LV_OPA_COVER, 0);
    lv_obj_set_style_border_width(lbox, 1, 0);
    lv_obj_set_style_border_color(lbox, lv_color_hex(0xFFFFFFU), 0);
    lv_obj_set_style_border_opa(lbox, 18, 0);
    lv_obj_set_style_pad_all(lbox, 36, 0);

    lv_obj_t *llog = lv_label_create(lbox);
    lv_label_set_long_mode(llog, LV_LABEL_LONG_WRAP);
    lv_obj_set_width(llog, 1220);
    lv_label_set_text(llog, ui->hdc_log_text[0]
                                ? ui->hdc_log_text
                                : rec_tr(ui->lang, REC_STR_HDC_LOG_READY));
    lv_obj_set_style_text_font(llog, f_mono, 0);
    lv_obj_set_style_text_color(llog, lv_color_hex(0xEDE6EAU), 0);
    ui->lbl_hdc_log = llog;

    /* Bottom Bar (`Y = 2864..3020`; bottom nav `<`/`O` handles return without duplicate button) */
    if (st_mode == 2) {
        (void)make_pill_btn(scr, ui, 72, 2864, 1296, 156, 78,
                            p.accent, 0xFFFFFFU,
                            rec_tr(ui->lang, REC_STR_REBOOT_NOW),
                            f_card, REC_ACT_REBOOT_SYSTEM);
    } else if (st_mode == 1) {
        (void)make_pill_btn(scr, ui, 72, 2864, 1296, 156, 78,
                            p.danger_soft, p.danger,
                            rec_tr(ui->lang, REC_STR_CANCEL),
                            f_card, REC_ACT_STOP_SIDELOAD);
    }
    return scr;
}

/* === Dedicated Full-Screen `Fastbootd` Mode === */
static lv_obj_t *build_fastbootd_screen(rec_ui_ctx_t *ui) {
    rec_palette_t p = get_palette(ui->theme);
    const lv_font_t *f_hero = font_or(ui->font_hero, LV_FONT_DEFAULT);
    const lv_font_t *f_card = font_or(ui->font_card, LV_FONT_DEFAULT);
    const lv_font_t *f_body = font_or(ui->font_body, LV_FONT_DEFAULT);
    const lv_font_t *f_mono = font_or(ui->font_mono, LV_FONT_DEFAULT);

    lv_obj_t *scr = lv_obj_create(NULL);
    lv_obj_remove_flag(scr, LV_OBJ_FLAG_SCROLLABLE);
    lv_obj_set_style_bg_color(scr, lv_color_hex(p.bg), 0);
    lv_obj_set_style_bg_opa(scr, LV_OPA_COVER, 0);

    build_status_bar(scr, ui);

    /* Centered Dynamic Pulse Ring + Official Fastbootd Emblem */
    lv_obj_t *sp = lv_spinner_create(scr);
    lv_obj_set_size(sp, 224, 224);
    lv_obj_set_pos(sp, 608, 220);
    lv_spinner_set_anim_params(sp, 1400, 220);
    lv_obj_set_style_arc_width(sp, 14, LV_PART_MAIN);
    lv_obj_set_style_arc_color(sp, lv_color_hex(p.card_inner), LV_PART_MAIN);
    lv_obj_set_style_arc_width(sp, 14, LV_PART_INDICATOR);
    lv_obj_set_style_arc_color(sp, lv_color_hex(p.accent), LV_PART_INDICATOR);

    (void)add_sdf_icon(scr, ui, REC_ICON_PULSE_FB, 636, 248);

    lv_obj_t *lt = lv_label_create(scr);
    lv_label_set_text(lt, rec_tr(ui->lang, REC_STR_FB_VIEW_TITLE));
    lv_obj_set_style_text_font(lt, f_hero, 0);
    lv_obj_set_style_text_color(lt, lv_color_hex(p.text_main), 0);
    lv_obj_align(lt, LV_ALIGN_TOP_MID, 0, 472);

    /* 2x2 Hardware Status Cards (`Y = 584..1160`) */
    char slot_val[48], buf_val[48];
    const char *run_s = effective_running_slot(ui);
    const char *nxt_s = effective_next_slot(ui);
    if (strcmp(run_s, nxt_s) != 0) {
        snprintf(slot_val, sizeof(slot_val), rec_tr(ui->lang, REC_STR_FB_SLOT_NEXT_FMT), run_s, nxt_s);
    } else {
        snprintf(slot_val, sizeof(slot_val), rec_tr(ui->lang, REC_STR_FB_SLOT_ONLY_FMT), run_s);
    }
    snprintf(buf_val, sizeof(buf_val), "%llu MiB",
             (unsigned long long)(ui->fastbootd_dl_mib ? ui->fastbootd_dl_mib : 512ULL));

    const rec_str_id_t c_titles[4] = {
        REC_STR_FB_CARD_USB, REC_STR_FB_CARD_SLOT, REC_STR_FB_CARD_BUF, REC_STR_FB_CARD_GUARD
    };
    const char *c_vals[4] = {
        rec_tr(ui->lang, REC_STR_FB_CARD_USB_VAL),
        slot_val,
        buf_val,
        rec_tr(ui->lang, REC_STR_FB_CARD_GUARD_VAL)
    };

    for (int i = 0; i < 4; ++i) {
        int col = i % 2;
        int row = i / 2;
        lv_obj_t *c = lv_obj_create(scr);
        lv_obj_remove_flag(c, LV_OBJ_FLAG_SCROLLABLE);
        lv_obj_set_pos(c, 64 + col * 668, 588 + row * 284);
        lv_obj_set_size(c, 644, 256);
        style_elevated_card(c, ui->theme, p.card, 64);

        lv_obj_t *ct = lv_label_create(c);
        lv_label_set_text(ct, rec_tr(ui->lang, c_titles[i]));
        lv_obj_set_style_text_font(ct, f_body, 0);
        lv_obj_set_style_text_color(ct, lv_color_hex(p.text_sub), 0);
        lv_obj_set_pos(ct, 40, 44);

        lv_obj_t *cv = lv_label_create(c);
        lv_label_set_long_mode(cv, LV_LABEL_LONG_DOT);
        lv_obj_set_size(cv, 564, 68);
        lv_label_set_text(cv, c_vals[i]);
        lv_obj_set_style_text_font(cv, f_card, 0);
        lv_obj_set_style_text_color(cv, lv_color_hex(i == 3 ? p.ok : p.text_main), 0);
        lv_obj_set_pos(cv, 40, 128);
    }

    /* Progress Bar + Live Command Log Card (`Y = 1184..2816`) */
    lv_obj_t *lcard = lv_obj_create(scr);
    lv_obj_remove_flag(lcard, LV_OBJ_FLAG_SCROLLABLE);
    lv_obj_set_pos(lcard, 64, 1184);
    lv_obj_set_size(lcard, 1312, 1632);
    style_elevated_card(lcard, ui->theme, p.card, 68);

    lv_obj_t *bar = lv_bar_create(lcard);
    lv_obj_set_pos(bar, 48, 48);
    lv_obj_set_size(bar, 1216, 28);
    lv_bar_set_range(bar, 0, 100);
    lv_bar_set_value(bar, (int32_t)(ui->fastbootd_pct ? ui->fastbootd_pct : (ui->fastbootd_flashed_count > 0 ? 100 : 12)), LV_ANIM_OFF);
    lv_obj_set_style_bg_color(bar, lv_color_hex(p.card_inner), LV_PART_MAIN);
    lv_obj_set_style_bg_color(bar, lv_color_hex(p.accent), LV_PART_INDICATOR);
    ui->bar_fb_prog = bar;

    lv_obj_t *vp = lv_obj_create(lcard);
    lv_obj_set_pos(vp, 44, 112);
    lv_obj_set_size(vp, 1224, 1472);
    lv_obj_set_scroll_dir(vp, LV_DIR_VER);
    lv_obj_set_style_radius(vp, 48, 0);
    lv_obj_set_style_bg_color(vp, lv_color_hex(0x0E0B0DU), 0);
    lv_obj_set_style_bg_opa(vp, LV_OPA_COVER, 0);
    lv_obj_set_style_border_width(vp, 0, 0);
    lv_obj_set_style_pad_all(vp, 36, 0);

    char fb_txt[512];
    snprintf(fb_txt, sizeof(fb_txt),
             rec_tr(ui->lang, REC_STR_FB_LOG_HEADER_FMT),
             buf_val, ui->fastbootd_flashed_count,
             ui->fastbootd_last_cmd[0] ? ui->fastbootd_last_cmd : rec_tr(ui->lang, REC_STR_FB_WAITING_CMD));

    lv_obj_t *ls = lv_label_create(vp);
    lv_label_set_long_mode(ls, LV_LABEL_LONG_WRAP);
    lv_obj_set_width(ls, 1140);
    lv_label_set_text(ls, fb_txt);
    lv_obj_set_style_text_font(ls, f_mono, 0);
    lv_obj_set_style_text_color(ls, lv_color_hex(0xEDE6EAU), 0);
    ui->lbl_fb_stats = ls;

    /* Dual Bottom Buttons (`Y = 2864..3020`) */
    (void)make_pill_btn(scr, ui, 72, 2864, 628, 156, 78,
                        p.accent, 0xFFFFFFU,
                        rec_tr(ui->lang, REC_STR_REBOOT_SYSTEM),
                        f_card, REC_ACT_REBOOT_SYSTEM);
    (void)make_pill_btn(scr, ui, 740, 2864, 628, 156, 78,
                        p.card, p.text_main,
                        rec_tr(ui->lang, REC_STR_FB_EXIT_BTN),
                        f_card, REC_ACT_EXIT_FASTBOOTD);

    refresh_top_and_home_labels(ui);
    return scr;
}

/* === Full-Screen 17-Partition Natural Mount Manager (with `MS_REMOUNT` Pill) === */
static void on_mount_switch_clicked(lv_event_t *e) {
    if (lv_event_get_code(e) != LV_EVENT_CLICKED) return;
    lv_obj_t *t = lv_event_get_target_obj(e);
    rec_ui_ctx_t *ui = (rec_ui_ctx_t *)lv_event_get_user_data(e);
    if (!ui || !t) return;
    rec_mnt_id_t mid = (rec_mnt_id_t)(uintptr_t)lv_obj_get_user_data(t);
    if ((int)mid < 0 || mid >= (rec_mnt_id_t)REC_MNT_ENTRY_COUNT) return;
    ui->pending_mount_id = mid;
    ui->pending_mount_enable = ui->mounts.mounted[mid] ? 0 : 1;
    ui->pending_mount_rw = rec_storage_default_mount_rw(mid);
    queue_action(ui, REC_ACT_TOGGLE_MOUNT_ITEM, REC_HAPTIC_TOGGLE);
}

static void on_mount_rw_pill_clicked(lv_event_t *e) {
    if (lv_event_get_code(e) != LV_EVENT_CLICKED) return;
    lv_obj_t *t = lv_event_get_target_obj(e);
    rec_ui_ctx_t *ui = (rec_ui_ctx_t *)lv_event_get_user_data(e);
    if (!ui || !t) return;
    rec_mnt_id_t mid = (rec_mnt_id_t)(uintptr_t)lv_obj_get_user_data(t);
    if ((int)mid < 0 || mid >= (rec_mnt_id_t)REC_MNT_ENTRY_COUNT) return;
    if (!ui->mounts.mounted[mid]) return;
    ui->pending_mount_id = mid;
    ui->pending_mount_rw = ui->mounts.mounted_rw[mid] ? 0 : 1;
    queue_action(ui, REC_ACT_REMOUNT_TOGGLE_RW, REC_HAPTIC_TOGGLE);
}

static lv_obj_t *build_mount_screen(rec_ui_ctx_t *ui) {
    rec_palette_t p = get_palette(ui->theme);
    const lv_font_t *f_card = font_or(ui->font_card, LV_FONT_DEFAULT);
    const lv_font_t *f_body = font_or(ui->font_body, LV_FONT_DEFAULT);
    const lv_font_t *f_mono = font_or(ui->font_mono, LV_FONT_DEFAULT);

    lv_obj_t *scr = create_fullscreen_subpage(ui, rec_tr(ui->lang, REC_STR_MOUNT_TITLE),
                                              REC_ACT_BACK_HOME, REC_VIEW_HOME);

    /* Scrollable 17-Partition List (`Y = 300..2820`, zero top RO/RW toggle!) */
    lv_obj_t *list = lv_obj_create(scr);
    lv_obj_set_pos(list, 56, 300);
    lv_obj_set_size(list, 1328, 2520);
    lv_obj_set_scroll_dir(list, LV_DIR_VER);
    style_elevated_card(list, ui->theme, p.card, 76);

    for (uint32_t i = 0; i < REC_MNT_ENTRY_COUNT; ++i) {
        const rec_mnt_spec_t *sp = rec_storage_get_mount_spec((rec_mnt_id_t)i);
        if (!sp) continue;
        int mnt_on = ui->mounts.mounted[i];
        int is_rw = ui->mounts.mounted_rw[i];

        lv_obj_t *row = lv_obj_create(list);
        lv_obj_remove_flag(row, LV_OBJ_FLAG_SCROLLABLE);
        lv_obj_set_pos(row, 0, (int32_t)i * 196);
        lv_obj_set_size(row, 1328, 196);
        lv_obj_set_style_bg_opa(row, LV_OPA_TRANSP, 0);
        lv_obj_set_style_border_width(row, 0, 0);
        lv_obj_set_style_pad_all(row, 0, 0);

        lv_obj_t *hit = lv_button_create(row);
        lv_obj_set_pos(hit, 0, 0);
        lv_obj_set_size(hit, (mnt_on && !sp->ro_only_erofs) ? 880 : 1100, 196);
        lv_obj_set_style_bg_opa(hit, LV_OPA_TRANSP, 0);
        lv_obj_set_style_border_width(hit, 0, 0);
        lv_obj_set_style_shadow_width(hit, 0, 0);
        lv_obj_set_user_data(hit, (void *)(uintptr_t)i);
        lv_obj_add_event_cb(hit, on_mount_switch_clicked, LV_EVENT_CLICKED, ui);

        (void)add_sdf_icon(row, ui, REC_ICON_ROW_MOUNT, 40, 50);

        lv_obj_t *lt = lv_label_create(row);
        lv_label_set_text(lt, sp->label);
        lv_obj_set_style_text_font(lt, f_card, 0);
        lv_obj_set_style_text_color(lt, lv_color_hex(p.text_main), 0);
        lv_obj_set_pos(lt, 164, 38);

        char sub_s[128];
        const char *fs = (mnt_on && ui->mounts.fstype[i][0]) ? ui->mounts.fstype[i] : sp->default_fs;
        if (mnt_on) {
            snprintf(sub_s, sizeof(sub_s), "%s  |  %s  |  %s",
                     rec_tr(ui->lang, REC_STR_MOUNTED_TAG), sp->mount_point, fs);
        } else {
            /* Unmounted: show ONLY mount path & fstype — zero extra RO/RW tag! */
            snprintf(sub_s, sizeof(sub_s), "%s  |  %s", sp->mount_point, fs);
        }
        lv_obj_t *ls = lv_label_create(row);
        lv_label_set_text(ls, sub_s);
        lv_obj_set_style_text_font(ls, f_mono, 0);
        lv_obj_set_style_text_color(ls, lv_color_hex(mnt_on ? p.ok : p.text_sub), 0);
        lv_obj_set_pos(ls, 164, 112);

        /* Tappable `读写` / `只读` MS_REMOUNT capsule on writable mounts; muted `只读` badge on RO EROFS mounts */
        if (mnt_on && !sp->ro_only_erofs) {
            lv_obj_t *pill = lv_button_create(row);
            lv_obj_set_pos(pill, 904, 56);
            lv_obj_set_size(pill, 184, 84);
            style_elevated_card(pill, ui->theme, is_rw ? p.accent_soft : p.ok_soft, 42);
            lv_obj_set_style_border_width(pill, 2, 0);
            lv_obj_set_style_border_color(pill, lv_color_hex(is_rw ? p.accent_text : p.ok), 0);
            lv_obj_set_style_border_opa(pill, 220, 0);
            lv_obj_set_user_data(pill, (void *)(uintptr_t)i);
            lv_obj_add_event_cb(pill, on_mount_rw_pill_clicked, LV_EVENT_CLICKED, ui);

            lv_obj_t *pl = lv_label_create(pill);
            lv_label_set_text(pl, rec_tr(ui->lang, is_rw ? REC_STR_PILL_RW : REC_STR_PILL_RO));
            lv_obj_set_style_text_font(pl, f_body, 0);
            lv_obj_set_style_text_color(pl, lv_color_hex(is_rw ? p.accent_text : p.ok), 0);
            lv_obj_center(pl);
        } else if (mnt_on && sp->ro_only_erofs) {
            lv_obj_t *ro_pill = lv_obj_create(row);
            lv_obj_remove_flag(ro_pill, LV_OBJ_FLAG_SCROLLABLE);
            lv_obj_set_pos(ro_pill, 904, 56);
            lv_obj_set_size(ro_pill, 184, 84);
            style_elevated_card(ro_pill, ui->theme, p.card_inner, 42);
            lv_obj_t *pl = lv_label_create(ro_pill);
            lv_label_set_text(pl, rec_tr(ui->lang, REC_STR_PILL_RO));
            lv_obj_set_style_text_font(pl, f_body, 0);
            lv_obj_set_style_text_color(pl, lv_color_hex(p.text_sub), 0);
            lv_obj_center(pl);
        }

        lv_obj_t *sw_btn = lv_button_create(row);
        lv_obj_set_pos(sw_btn, 1112, 48);
        lv_obj_set_size(sw_btn, 184, 100);
        lv_obj_set_style_bg_opa(sw_btn, LV_OPA_TRANSP, 0);
        lv_obj_set_style_border_width(sw_btn, 0, 0);
        lv_obj_set_style_shadow_width(sw_btn, 0, 0);
        lv_obj_set_user_data(sw_btn, (void *)(uintptr_t)i);
        lv_obj_add_event_cb(sw_btn, on_mount_switch_clicked, LV_EVENT_CLICKED, ui);

        lv_obj_t *sw = lv_switch_create(sw_btn);
        lv_obj_set_size(sw, 136, 76);
        lv_obj_center(sw);
        style_hmos_switch(sw, ui->theme, p.accent, mnt_on, 0);

        if (i + 1U < REC_MNT_ENTRY_COUNT) {
            lv_obj_t *div = lv_obj_create(list);
            lv_obj_remove_flag(div, LV_OBJ_FLAG_SCROLLABLE);
            lv_obj_set_pos(div, 164, (int32_t)(i + 1U) * 196);
            lv_obj_set_size(div, 1116, 1);
            lv_obj_set_style_bg_color(div, lv_color_hex(p.divider), 0);
            lv_obj_set_style_bg_opa(div, ui->theme == REC_THEME_OLED_DARK ? 18 : 255, 0);
            lv_obj_set_style_border_width(div, 0, 0);
        }
    }

    /* Fixed Safe Bottom Bar (`Y = 2864..3020`): `挂载常用分区` + `全部卸载` */
    (void)make_pill_btn(scr, ui, 72, 2864, 628, 156, 78,
                        p.accent, 0xFFFFFFU,
                        rec_tr(ui->lang, REC_STR_MNT_COMMON_BTN),
                        f_card, REC_ACT_MOUNT_COMMON);
    (void)make_pill_btn(scr, ui, 740, 2864, 628, 156, 78,
                        p.card, p.text_main,
                        rec_tr(ui->lang, REC_STR_UMNT_ALL_BTN),
                        f_card, REC_ACT_UNMOUNT_ALL);
    return scr;
}

/* === Full-Screen Usable File Manager (`REC_VIEW_FILE_MGR` + Rename / chmod / Delete Modals) === */
static void sync_fm_mount_guard(rec_ui_ctx_t *ui) {
    if (!ui) return;
    ui->fm_unmounted_mnt_id = -1;
    ui->fm_current_is_ro = 0;
    if (ui->fm_enforce_mounts) {
        (void)rec_fm_check_mount_access(&ui->file_mgr, ui->file_mgr.current_dir,
                                        &ui->mounts, &ui->fm_unmounted_mnt_id,
                                        &ui->fm_current_is_ro);
    }
}

static void format_task_summary(rec_ui_ctx_t *ui) {
    if (!ui) return;
    rec_task_kind_t kind = ui->pending_task_kind;
    const char *sep = (ui->lang == REC_LANG_EN) ? ": " : "：";

    if (kind == REC_TASK_FLASH_IMG) {
        uint32_t tidx = ui->selected_flash_target_idx;
        const char *tname = rec_storage_flash_target_title(tidx, ui->lang == REC_LANG_EN);
        const char *slot_lbl = rec_tr(ui->lang, REC_STR_FLASH_SHARED_SUPER);
        if (rec_storage_flash_target_is_slotted(tidx)) {
            if (ui->flash_slot_mode == REC_FLASH_SLOT_A) slot_lbl = rec_tr(ui->lang, REC_STR_FLASH_SLOT_A);
            else if (ui->flash_slot_mode == REC_FLASH_SLOT_BOTH) slot_lbl = rec_tr(ui->lang, REC_STR_FLASH_SLOT_BOTH);
            else slot_lbl = rec_tr(ui->lang, REC_STR_FLASH_SLOT_B);
        }
        snprintf(ui->task_summary_lines, sizeof(ui->task_summary_lines),
                 "%s%s%s\n%s%s%s (%s)\n%s%s%s",
                 rec_tr(ui->lang, REC_STR_SEG_IMG), sep,
                 ui->selected_flash_file[0] ? ui->selected_flash_file : "-",
                 rec_tr(ui->lang, REC_STR_SELECT_TARGET_PART), sep, tname, slot_lbl,
                 rec_tr(ui->lang, REC_STR_VERIFY_BEFORE_FLASH), sep,
                 rec_tr(ui->lang, ui->flash_verify_enabled ? REC_STR_TASK_ON_SHA256 : REC_STR_TASK_OFF));
    } else if (kind == REC_TASK_FLASH_ZIP) {
        snprintf(ui->task_summary_lines, sizeof(ui->task_summary_lines),
                 "%s%s%s\n%s%s%s",
                 rec_tr(ui->lang, REC_STR_SEG_ZIP), sep,
                 ui->selected_flash_file[0] ? ui->selected_flash_file : "-",
                 rec_tr(ui->lang, REC_STR_VERIFY_BEFORE_FLASH), sep,
                 rec_tr(ui->lang, ui->flash_verify_enabled ? REC_STR_TASK_ON : REC_STR_TASK_OFF));
    } else if (kind == REC_TASK_BACKUP) {
        uint32_t cnt = 0U;
        for (uint32_t i = 0; i < REC_BK_PART_COUNT; ++i) {
            if (ui->backup_part_mask & (1U << i)) cnt++;
        }
        char parts_txt[64];
        snprintf(parts_txt, sizeof(parts_txt),
                 rec_tr(ui->lang, REC_STR_TASK_PARTS_OF_FMT),
                 cnt, (unsigned)REC_BK_PART_COUNT);
        snprintf(ui->task_summary_lines, sizeof(ui->task_summary_lines),
                 "%s%s%s\n%s%s%s\n%s%s%s",
                 rec_tr(ui->lang, REC_STR_SELECT_BACKUP_PARTS), sep, parts_txt,
                 rec_tr(ui->lang, REC_STR_TASK_DEST_LABEL), sep,
                 rec_tr(ui->lang, ui->backup_use_otg ? REC_STR_DEST_OTG : REC_STR_DEST_INTERNAL),
                 rec_tr(ui->lang, REC_STR_BK_VERIFY_SWITCH), sep,
                 rec_tr(ui->lang, ui->backup_verify_enabled ? REC_STR_TASK_ON_SHA256 : REC_STR_TASK_OFF));
    } else if (kind == REC_TASK_RESTORE) {
        uint32_t cnt = 0U;
        for (uint32_t i = 0; i < REC_BK_PART_COUNT; ++i) {
            if (ui->restore_part_mask & (1U << i)) cnt++;
        }
        const char *bdir = (ui->selected_backup_set_idx < ui->backup_set_count)
                               ? ui->backup_sets[ui->selected_backup_set_idx].dir_path
                               : "-";
        char parts_txt[64];
        snprintf(parts_txt, sizeof(parts_txt),
                 rec_tr(ui->lang, REC_STR_TASK_PARTS_CNT_FMT), cnt);
        snprintf(ui->task_summary_lines, sizeof(ui->task_summary_lines),
                 "%s%s%s\n%s%s%s\n%s%s%s",
                 rec_tr(ui->lang, REC_STR_RESTORE_LIST_TITLE), sep, bdir,
                 rec_tr(ui->lang, REC_STR_RESTORE_PARTS_TITLE), sep, parts_txt,
                 rec_tr(ui->lang, REC_STR_RESTORE_VERIFY_SWITCH), sep,
                 rec_tr(ui->lang, ui->restore_verify_enabled ? REC_STR_TASK_ON_SHA256 : REC_STR_TASK_OFF));
    }
}

static void prepare_task_confirm(rec_ui_ctx_t *ui, rec_task_kind_t kind) {
    if (!ui) return;
    ui->pending_task_kind = kind;
    ui->return_view = ui->current_view;
    format_task_summary(ui);
    rec_ui_show_view(ui, REC_VIEW_TASK_CONFIRM);
}

static void on_fm_root_clicked(lv_event_t *e) {
    if (lv_event_get_code(e) != LV_EVENT_CLICKED) return;
    lv_obj_t *t = lv_event_get_target_obj(e);
    rec_ui_ctx_t *ui = (rec_ui_ctx_t *)lv_event_get_user_data(e);
    if (!ui || !t) return;
    rec_fm_root_t root = (rec_fm_root_t)(uintptr_t)lv_obj_get_user_data(t);
    emit_haptic(ui, REC_HAPTIC_TOGGLE);
    ui->file_mgr.active_root = root;
    snprintf(ui->file_mgr.current_dir, sizeof(ui->file_mgr.current_dir),
             "%s", rec_fm_root_path(&ui->file_mgr, root));
    sync_fm_mount_guard(ui);
    if (root == REC_FM_ROOT_INTERNAL && ui->fm_unmounted_mnt_id == (int)REC_MNT_ID_DATA) {
        ui->pending_mount_id = REC_MNT_ID_DATA;
        ui->pending_mount_enable = 1;
        ui->pending_mount_rw = 1;
        queue_action(ui, REC_ACT_FM_MOUNT_REQUIRED, REC_HAPTIC_TOGGLE);
        return;
    }
    if (ui->fm_unmounted_mnt_id < 0) {
        (void)rec_fm_open_dir(&ui->file_mgr, ui->file_mgr.current_dir);
    }
    rec_ui_show_view(ui, REC_VIEW_FILE_MGR);
}

static void on_fm_parent_clicked(lv_event_t *e) {
    if (lv_event_get_code(e) != LV_EVENT_CLICKED) return;
    rec_ui_ctx_t *ui = (rec_ui_ctx_t *)lv_event_get_user_data(e);
    if (!ui) return;
    emit_haptic(ui, REC_HAPTIC_CLICK);
    (void)rec_fm_go_parent(&ui->file_mgr);
    sync_fm_mount_guard(ui);
    rec_ui_show_view(ui, REC_VIEW_FILE_MGR);
}

static void on_fm_entry_clicked(lv_event_t *e) {
    if (lv_event_get_code(e) != LV_EVENT_CLICKED) return;
    lv_obj_t *t = lv_event_get_target_obj(e);
    rec_ui_ctx_t *ui = (rec_ui_ctx_t *)lv_event_get_user_data(e);
    if (!ui || !t) return;
    int idx = (int)(intptr_t)lv_obj_get_user_data(t);
    if (idx < 0 || (uint32_t)idx >= ui->file_mgr.entry_count) return;
    emit_haptic(ui, REC_HAPTIC_CLICK);

    const rec_fm_entry_t *ent = &ui->file_mgr.entries[idx];
    if (ent->is_dir) {
        char next_d[256];
        snprintf(next_d, sizeof(next_d), "%s", ent->full_path);
        snprintf(ui->file_mgr.current_dir, sizeof(ui->file_mgr.current_dir), "%s", next_d);
        sync_fm_mount_guard(ui);
        if (ui->fm_unmounted_mnt_id < 0) {
            (void)rec_fm_open_dir(&ui->file_mgr, next_d);
        }
        rec_ui_show_view(ui, REC_VIEW_FILE_MGR);
        return;
    }

    ui->file_mgr.selected_idx = idx;
    rec_ui_show_view(ui, REC_VIEW_FILE_MGR);
}

static void on_fm_use_or_flash_clicked(lv_event_t *e) {
    if (lv_event_get_code(e) != LV_EVENT_CLICKED) return;
    rec_ui_ctx_t *ui = (rec_ui_ctx_t *)lv_event_get_user_data(e);
    if (!ui || ui->file_mgr.selected_idx < 0 ||
        (uint32_t)ui->file_mgr.selected_idx >= ui->file_mgr.entry_count) return;

    const rec_fm_entry_t *ent = &ui->file_mgr.entries[ui->file_mgr.selected_idx];
    int cls = rec_fm_classify_flashable(ent->name);
    if (cls == 0) return;

    emit_haptic(ui, REC_HAPTIC_CLICK);
    rec_ui_select_flash_file(ui, ent->full_path, ent->name, ent->size_bytes, cls == 2 ? 1 : 0);

    rec_fm_pick_mode_t pm = ui->file_mgr.pick_mode;
    ui->file_mgr.pick_mode = REC_FM_PICK_NONE;
    if (pm == REC_FM_PICK_UPDATE_PKG && cls == 2) {
        prepare_task_confirm(ui, REC_TASK_FLASH_ZIP);
    } else {
        ui->bkflash_tab = 0;
        rec_ui_show_view(ui, REC_VIEW_BACKUP_FLASH);
    }
}

static void on_fm_op_clicked(lv_event_t *e) {
    if (lv_event_get_code(e) != LV_EVENT_CLICKED) return;
    lv_obj_t *t = lv_event_get_target_obj(e);
    rec_ui_ctx_t *ui = (rec_ui_ctx_t *)lv_event_get_user_data(e);
    if (!ui || !t) return;
    int op = (int)(intptr_t)lv_obj_get_user_data(t);
    emit_haptic(ui, REC_HAPTIC_CLICK);

    if (op == 6) { /* Clear clipboard */
        rec_fm_clear_clipboard(&ui->file_mgr);
        rec_ui_show_view(ui, REC_VIEW_FILE_MGR);
        return;
    }
    if (op == 5) { /* Paste */
        if (ui->fm_current_is_ro) {
            rec_ui_set_status(ui, rec_tr(ui->lang, REC_STR_FM_RO_BLOCKED));
            rec_ui_show_view(ui, REC_VIEW_FILE_MGR);
            return;
        }
        queue_action(ui, REC_ACT_FM_PASTE, REC_HAPTIC_CLICK);
        return;
    }

    if (ui->file_mgr.selected_idx < 0 ||
        (uint32_t)ui->file_mgr.selected_idx >= ui->file_mgr.entry_count) {
        return;
    }
    const rec_fm_entry_t *ent = &ui->file_mgr.entries[ui->file_mgr.selected_idx];

    if (op == 0) { /* Copy */
        (void)rec_fm_stage_clipboard(&ui->file_mgr, /*is_move=*/0);
        rec_ui_show_view(ui, REC_VIEW_FILE_MGR);
        return;
    }

    /* Write operations (`Move`, `Rename`, `chmod`, `Delete`) check RO mount first */
    if (ui->fm_current_is_ro) {
        rec_ui_set_status(ui, rec_tr(ui->lang, REC_STR_FM_RO_BLOCKED));
        rec_ui_show_view(ui, REC_VIEW_FILE_MGR);
        return;
    }

    if (op == 1) { /* Move */
        (void)rec_fm_stage_clipboard(&ui->file_mgr, /*is_move=*/1);
        rec_ui_show_view(ui, REC_VIEW_FILE_MGR);
    } else if (op == 2) { /* Rename modal */
        snprintf(ui->fm_rename_buf, sizeof(ui->fm_rename_buf), "%s", ent->name);
        rec_ui_show_view(ui, REC_VIEW_FM_RENAME);
    } else if (op == 3) { /* chmod modal */
        ui->fm_chmod_mode = ent->mode ? ent->mode : 0644U;
        rec_ui_show_view(ui, REC_VIEW_FM_CHMOD);
    } else if (op == 4) { /* Delete confirm modal */
        rec_ui_show_view(ui, REC_VIEW_FM_DELETE);
    }
}

static lv_obj_t *build_file_mgr_screen(rec_ui_ctx_t *ui) {
    rec_palette_t p = get_palette(ui->theme);
    const lv_font_t *f_card = font_or(ui->font_card, LV_FONT_DEFAULT);
    const lv_font_t *f_body = font_or(ui->font_body, LV_FONT_DEFAULT);
    const lv_font_t *f_mono = font_or(ui->font_mono, LV_FONT_DEFAULT);

    sync_fm_mount_guard(ui);
    if (ui->fm_unmounted_mnt_id < 0 && ui->file_mgr.entry_count == 0U) {
        (void)rec_fm_refresh(&ui->file_mgr);
    }

    rec_str_id_t tid = (ui->file_mgr.pick_mode != REC_FM_PICK_NONE) ? REC_STR_FM_PICK_TITLE : REC_STR_FM_TITLE;
    rec_ui_view_t back_v = (ui->file_mgr.pick_mode == REC_FM_PICK_UPDATE_PKG)
                               ? REC_VIEW_UPDATE
                               : (ui->file_mgr.pick_mode == REC_FM_PICK_FLASH_PKG ? REC_VIEW_BACKUP_FLASH : REC_VIEW_HOME);
    lv_obj_t *scr = create_fullscreen_subpage(
        ui, rec_tr(ui->lang, tid),
        ui->file_mgr.pick_mode == REC_FM_PICK_NONE ? REC_ACT_BACK_HOME : REC_ACT_NONE,
        back_v);

    /* 4 Root Pills (`Y = 292..388`) */
    static const rec_str_id_t kRootLabels[4] = {
        REC_STR_FM_ROOT_INTERNAL, REC_STR_FM_ROOT_SLASH, REC_STR_FM_ROOT_DATA, REC_STR_FM_ROOT_OTG
    };
    for (int r = 0; r < 4; ++r) {
        int sel = ((int)ui->file_mgr.active_root == r);
        lv_obj_t *rb = lv_button_create(scr);
        lv_obj_set_pos(rb, 56 + r * 336, 292);
        lv_obj_set_size(rb, 320, 96);
        style_elevated_card(rb, ui->theme, sel ? p.accent : p.card, 48);
        if (sel) lv_obj_set_style_border_width(rb, 0, 0);
        lv_obj_set_user_data(rb, (void *)(uintptr_t)r);
        lv_obj_add_event_cb(rb, on_fm_root_clicked, LV_EVENT_CLICKED, ui);

        lv_obj_t *rl = lv_label_create(rb);
        lv_label_set_text(rl, rec_tr(ui->lang, kRootLabels[r]));
        lv_obj_set_style_text_font(rl, f_body, 0);
        lv_obj_set_style_text_color(rl, lv_color_hex(sel ? 0xFFFFFFU : p.text_main), 0);
        lv_obj_center(rl);
    }

    /* Current Directory Bar + `上级目录` (`Y = 408..500`) */
    lv_obj_t *pbar = lv_obj_create(scr);
    lv_obj_remove_flag(pbar, LV_OBJ_FLAG_SCROLLABLE);
    lv_obj_set_pos(pbar, 56, 408);
    lv_obj_set_size(pbar, 1020, 92);
    style_elevated_card(pbar, ui->theme, p.card, 46);

    char dir_lbl[300];
    snprintf(dir_lbl, sizeof(dir_lbl), "%s%s",
             ui->fm_current_is_ro ? rec_tr(ui->lang, REC_STR_FM_RO_PREFIX) : "",
             ui->file_mgr.current_dir);
    lv_obj_t *ldir = lv_label_create(pbar);
    lv_label_set_long_mode(ldir, LV_LABEL_LONG_DOT);
    lv_obj_set_size(ldir, 956, 46);
    lv_label_set_text(ldir, dir_lbl);
    lv_obj_set_style_text_font(ldir, f_mono, 0);
    lv_obj_set_style_text_color(ldir, lv_color_hex(p.accent_text), 0);
    lv_obj_align(ldir, LV_ALIGN_LEFT_MID, 32, 0);

    lv_obj_t *b_up = lv_button_create(scr);
    lv_obj_set_pos(b_up, 1096, 408);
    lv_obj_set_size(b_up, 288, 92);
    style_elevated_card(b_up, ui->theme, p.card, 46);
    lv_obj_add_event_cb(b_up, on_fm_parent_clicked, LV_EVENT_CLICKED, ui);
    lv_obj_t *lup = lv_label_create(b_up);
    lv_label_set_text(lup, rec_tr(ui->lang, REC_STR_FM_PARENT_DIR));
    lv_obj_set_style_text_font(lup, f_body, 0);
    lv_obj_set_style_text_color(lup, lv_color_hex(p.text_main), 0);
    lv_obj_center(lup);

    int has_clip = (ui->file_mgr.clip_path[0] != '\0');
    int sel_flash_cls = 0;
    if (ui->file_mgr.selected_idx >= 0 &&
        (uint32_t)ui->file_mgr.selected_idx < ui->file_mgr.entry_count &&
        !ui->file_mgr.entries[ui->file_mgr.selected_idx].is_dir) {
        sel_flash_cls = rec_fm_classify_flashable(ui->file_mgr.entries[ui->file_mgr.selected_idx].name);
    }

    int32_t list_h = 2312;
    if (has_clip) list_h -= 140;
    if (sel_flash_cls != 0) list_h -= 140;

    lv_obj_t *list = lv_obj_create(scr);
    lv_obj_set_pos(list, 56, 520);
    lv_obj_set_size(list, 1328, list_h);
    lv_obj_set_scroll_dir(list, LV_DIR_VER);
    style_elevated_card(list, ui->theme, p.card, 68);

    if (ui->fm_unmounted_mnt_id >= 0) {
        const rec_mnt_spec_t *sp = rec_storage_get_mount_spec((rec_mnt_id_t)ui->fm_unmounted_mnt_id);
        char um_txt[128];
        snprintf(um_txt, sizeof(um_txt), rec_tr(ui->lang, REC_STR_FM_UNMOUNTED_FMT),
                 sp ? sp->label : ui->file_mgr.current_dir);

        lv_obj_t *lum = lv_label_create(list);
        lv_label_set_text(lum, um_txt);
        lv_obj_set_style_text_font(lum, f_card, 0);
        lv_obj_set_style_text_color(lum, lv_color_hex(p.text_main), 0);
        lv_obj_align(lum, LV_ALIGN_CENTER, 0, -96);

        ui->pending_mount_id = (rec_mnt_id_t)ui->fm_unmounted_mnt_id;
        ui->pending_mount_enable = 1;
        ui->pending_mount_rw = rec_storage_default_mount_rw((rec_mnt_id_t)ui->fm_unmounted_mnt_id);
        (void)make_pill_btn(list, ui, 384, (list_h / 2) + 12, 560, 148, 74,
                            p.accent, 0xFFFFFFU,
                            rec_tr(ui->lang, REC_STR_FM_MOUNT_NOW_BTN),
                            f_card, REC_ACT_FM_MOUNT_REQUIRED);
    } else if (ui->file_mgr.entry_count == 0U) {
        lv_obj_t *le = lv_label_create(list);
        lv_label_set_text(le, rec_tr(ui->lang, REC_STR_FM_EMPTY_DIR));
        lv_obj_set_style_text_font(le, f_body, 0);
        lv_obj_set_style_text_color(le, lv_color_hex(p.text_sub), 0);
        lv_obj_center(le);
    } else {
        for (uint32_t i = 0; i < ui->file_mgr.entry_count; ++i) {
            const rec_fm_entry_t *ent = &ui->file_mgr.entries[i];
            int sel = ((int)i == ui->file_mgr.selected_idx);
            lv_obj_t *er = lv_button_create(list);
            lv_obj_set_pos(er, 24, 20 + (int32_t)i * 168);
            lv_obj_set_size(er, 1280, 152);
            style_elevated_card(er, ui->theme, sel ? p.accent_soft : p.card_inner, 40);
            lv_obj_set_style_border_width(er, sel ? 2 : 0, 0);
            lv_obj_set_style_border_color(er, lv_color_hex(p.accent), 0);
            lv_obj_set_style_border_opa(er, 240, 0);
            lv_obj_set_style_shadow_width(er, 0, 0);
            lv_obj_set_user_data(er, (void *)(intptr_t)i);
            lv_obj_add_event_cb(er, on_fm_entry_clicked, LV_EVENT_CLICKED, ui);

            rec_icon_id_t ic = ent->is_dir ? REC_ICON_FOLDER_SM
                                           : (rec_fm_classify_flashable(ent->name) ? REC_ICON_FILE_PKG : REC_ICON_CHEVRON_R);
            (void)add_sdf_icon(er, ui, ic, 28, 52);

            lv_obj_t *enm = lv_label_create(er);
            lv_label_set_long_mode(enm, LV_LABEL_LONG_DOT);
            lv_obj_set_size(enm, 880, 64);
            lv_label_set_text(enm, ent->name);
            lv_obj_set_style_text_font(enm, f_card, 0);
            lv_obj_set_style_text_color(enm, lv_color_hex(p.text_main), 0);
            lv_obj_set_pos(enm, 100, 22);

            char meta[96];
            if (ent->is_dir) {
                snprintf(meta, sizeof(meta), "%s  |  0%03o",
                         rec_tr(ui->lang, REC_STR_FM_DIR_TAG), ent->mode & 0777U);
            } else if (ent->size_bytes >= 1024ULL * 1024ULL) {
                snprintf(meta, sizeof(meta), "%llu MiB  |  0%03o",
                         (unsigned long long)(ent->size_bytes / (1024ULL * 1024ULL)),
                         ent->mode & 0777U);
            } else {
                snprintf(meta, sizeof(meta), "%llu B  |  0%03o",
                         (unsigned long long)ent->size_bytes, ent->mode & 0777U);
            }
            lv_obj_t *em = lv_label_create(er);
            lv_label_set_text(em, meta);
            lv_obj_set_style_text_font(em, f_mono, 0);
            lv_obj_set_style_text_color(em, lv_color_hex(p.text_sub), 0);
            lv_obj_set_pos(em, 100, 92);
        }
    }

    int32_t cur_y = 520 + list_h + 20;

    /* Jump-to-Flash / Use Selected Pill when `.img`/`.zip`/`.sota` is selected */
    if (sel_flash_cls != 0) {
        lv_obj_t *bf = lv_button_create(scr);
        lv_obj_set_pos(bf, 72, cur_y);
        lv_obj_set_size(bf, 1296, 120);
        style_elevated_card(bf, ui->theme, p.accent, 60);
        lv_obj_set_style_border_width(bf, 0, 0);
        lv_obj_add_event_cb(bf, on_fm_use_or_flash_clicked, LV_EVENT_CLICKED, ui);
        lv_obj_t *lf = lv_label_create(bf);
        lv_label_set_text(lf, rec_tr(ui->lang,
                                     ui->file_mgr.pick_mode != REC_FM_PICK_NONE
                                         ? REC_STR_FM_USE_SELECTED
                                         : REC_STR_FM_FLASH_THIS));
        lv_obj_set_style_text_font(lf, f_card, 0);
        lv_obj_set_style_text_color(lf, lv_color_hex(0xFFFFFFU), 0);
        lv_obj_center(lf);
        cur_y += 140;
    }

    /* Persistent Clipboard Bar (`粘贴到此目录` + `取消`) */
    if (has_clip) {
        lv_obj_t *cbar = lv_obj_create(scr);
        lv_obj_remove_flag(cbar, LV_OBJ_FLAG_SCROLLABLE);
        lv_obj_set_pos(cbar, 72, cur_y);
        lv_obj_set_size(cbar, 1296, 120);
        style_elevated_card(cbar, ui->theme, p.accent_soft, 60);

        char ctxt[160];
        snprintf(ctxt, sizeof(ctxt), rec_tr(ui->lang, REC_STR_FM_CLIP_BAR_FMT),
                 ui->file_mgr.clip_leaf,
                 rec_tr(ui->lang, ui->file_mgr.clip_is_move ? REC_STR_FM_MOVE : REC_STR_FM_COPY));
        lv_obj_t *lc = lv_label_create(cbar);
        lv_label_set_long_mode(lc, LV_LABEL_LONG_DOT);
        lv_obj_set_size(lc, 676, 52);
        lv_label_set_text(lc, ctxt);
        lv_obj_set_style_text_font(lc, f_body, 0);
        lv_obj_set_style_text_color(lc, lv_color_hex(p.text_main), 0);
        lv_obj_align(lc, LV_ALIGN_LEFT_MID, 36, 0);

        lv_obj_t *bp = lv_button_create(cbar);
        lv_obj_set_pos(bp, 732, 16);
        lv_obj_set_size(bp, 340, 88);
        style_elevated_card(bp, ui->theme, p.accent, 44);
        lv_obj_set_style_border_width(bp, 0, 0);
        lv_obj_set_user_data(bp, (void *)(intptr_t)5);
        lv_obj_add_event_cb(bp, on_fm_op_clicked, LV_EVENT_CLICKED, ui);
        lv_obj_t *lpa = lv_label_create(bp);
        lv_label_set_text(lpa, rec_tr(ui->lang, REC_STR_FM_PASTE_HERE));
        lv_obj_set_style_text_font(lpa, f_body, 0);
        lv_obj_set_style_text_color(lpa, lv_color_hex(0xFFFFFFU), 0);
        lv_obj_center(lpa);

        lv_obj_t *bc = lv_button_create(cbar);
        lv_obj_set_pos(bc, 1088, 16);
        lv_obj_set_size(bc, 184, 88);
        style_elevated_card(bc, ui->theme, p.card, 44);
        lv_obj_set_user_data(bc, (void *)(intptr_t)6);
        lv_obj_add_event_cb(bc, on_fm_op_clicked, LV_EVENT_CLICKED, ui);
        lv_obj_t *lca = lv_label_create(bc);
        lv_label_set_text(lca, rec_tr(ui->lang, REC_STR_CANCEL));
        lv_obj_set_style_text_font(lca, f_body, 0);
        lv_obj_set_style_text_color(lca, lv_color_hex(p.text_main), 0);
        lv_obj_center(lca);
    }

    /* Fixed 5-Button File Action Bar (`Y = 2864..3016`, `X = 72..1368`) */
    static const rec_str_id_t kOps[5] = {
        REC_STR_FM_COPY, REC_STR_FM_MOVE, REC_STR_FM_RENAME, REC_STR_FM_CHMOD, REC_STR_FM_DELETE
    };
    for (int i = 0; i < 5; ++i) {
        lv_obj_t *ob = lv_button_create(scr);
        lv_obj_set_pos(ob, 72 + i * 262, 2864);
        lv_obj_set_size(ob, 248, 152);
        style_elevated_card(ob, ui->theme, i == 4 ? p.danger_soft : p.card, 60);
        lv_obj_set_user_data(ob, (void *)(intptr_t)i);
        lv_obj_add_event_cb(ob, on_fm_op_clicked, LV_EVENT_CLICKED, ui);

        lv_obj_t *ol = lv_label_create(ob);
        lv_label_set_text(ol, rec_tr(ui->lang, kOps[i]));
        lv_obj_set_style_text_font(ol, f_body, 0);
        lv_obj_set_style_text_color(ol, lv_color_hex(i == 4 ? p.danger : p.text_main), 0);
        lv_obj_center(ol);
    }

    /* Optional RO / Status Toast Banner on File Manager */
    if (ui->status_banner[0]) {
        lv_obj_t *tb = lv_obj_create(scr);
        lv_obj_remove_flag(tb, LV_OBJ_FLAG_SCROLLABLE);
        lv_obj_set_pos(tb, 520, 184);
        lv_obj_set_size(tb, 864, 88);
        style_elevated_card(tb, ui->theme, p.danger_soft, 44);
        lv_obj_t *ltb = lv_label_create(tb);
        lv_label_set_long_mode(ltb, LV_LABEL_LONG_DOT);
        lv_obj_set_size(ltb, 800, 54);
        lv_label_set_text(ltb, ui->status_banner);
        lv_obj_set_style_text_font(ltb, f_body, 0);
        lv_obj_set_style_text_color(ltb, lv_color_hex(p.danger), 0);
        lv_obj_center(ltb);
    }

    return scr;
}

static void on_fm_rename_key(lv_event_t *e) {
    if (lv_event_get_code(e) != LV_EVENT_CLICKED) return;
    lv_obj_t *t = lv_event_get_target_obj(e);
    rec_ui_ctx_t *ui = (rec_ui_ctx_t *)lv_event_get_user_data(e);
    if (!ui || !t) return;
    int code = (int)(intptr_t)lv_obj_get_user_data(t);
    emit_haptic(ui, REC_HAPTIC_CLICK);
    size_t len = strlen(ui->fm_rename_buf);
    if (code == -1) {
        if (len > 0U) ui->fm_rename_buf[len - 1U] = '\0';
    } else if (code == -2) {
        ui->fm_rename_buf[0] = '\0';
    } else if (code >= 0x20 && code <= 0x7E && code != '/' && len + 1U < sizeof(ui->fm_rename_buf)) {
        ui->fm_rename_buf[len] = (char)code;
        ui->fm_rename_buf[len + 1U] = '\0';
    }
    if (ui->lbl_fm_rename_in) {
        lv_label_set_text((lv_obj_t *)ui->lbl_fm_rename_in, ui->fm_rename_buf);
    }
}

static lv_obj_t *build_fm_rename_sheet(rec_ui_ctx_t *ui) {
    rec_palette_t p = get_palette(ui->theme);
    const lv_font_t *f_card = font_or(ui->font_card, LV_FONT_DEFAULT);
    const lv_font_t *f_body = font_or(ui->font_body, LV_FONT_DEFAULT);
    const lv_font_t *f_mono = font_or(ui->font_mono, LV_FONT_DEFAULT);

    lv_obj_t *sh = NULL;
    lv_obj_t *scr = create_bottom_sheet_screen(ui, 1880, REC_STR_FM_RENAME,
                                               REC_ACT_NONE, REC_VIEW_FILE_MGR, &sh);

    lv_obj_t *ibox = lv_obj_create(sh);
    lv_obj_remove_flag(ibox, LV_OBJ_FLAG_SCROLLABLE);
    lv_obj_set_pos(ibox, 48, 156);
    lv_obj_set_size(ibox, 860, 128);
    style_elevated_card(ibox, ui->theme, p.card, 44);

    lv_obj_t *lin = lv_label_create(ibox);
    lv_label_set_long_mode(lin, LV_LABEL_LONG_DOT);
    lv_obj_set_size(lin, 796, 46);
    lv_label_set_text(lin, ui->fm_rename_buf);
    lv_obj_set_style_text_font(lin, f_mono, 0);
    lv_obj_set_style_text_color(lin, lv_color_hex(p.text_main), 0);
    lv_obj_center(lin);
    ui->lbl_fm_rename_in = lin;

    (void)make_pill_btn(sh, ui, 932, 156, 388, 128, 44,
                        p.accent, 0xFFFFFFU,
                        rec_tr(ui->lang, REC_STR_CONFIRM),
                        f_card, REC_ACT_FM_RENAME_COMMIT);

    static const char *const kRows[4] = {
        "1234567890",
        "qwertyuiop",
        "asdfghjkl_",
        "zxcvbnm.-+"
    };
    for (int r = 0; r < 4; ++r) {
        for (int k = 0; k < 10; ++k) {
            char ks[2] = { kRows[r][k], '\0' };
            lv_obj_t *kb = lv_button_create(sh);
            lv_obj_set_pos(kb, 44 + k * 129, 316 + r * 124);
            lv_obj_set_size(kb, 118, 108);
            style_elevated_card(kb, ui->theme, p.card, 24);
            lv_obj_set_user_data(kb, (void *)(intptr_t)(unsigned char)ks[0]);
            lv_obj_add_event_cb(kb, on_fm_rename_key, LV_EVENT_CLICKED, ui);

            lv_obj_t *kl = lv_label_create(kb);
            lv_label_set_text(kl, ks);
            lv_obj_set_style_text_font(kl, f_card, 0);
            lv_obj_set_style_text_color(kl, lv_color_hex(p.text_main), 0);
            lv_obj_center(kl);
        }
    }

    lv_obj_t *b_clr = lv_button_create(sh);
    lv_obj_set_pos(b_clr, 48, 824);
    lv_obj_set_size(b_clr, 616, 120);
    style_elevated_card(b_clr, ui->theme, p.card_inner, 40);
    lv_obj_set_user_data(b_clr, (void *)(intptr_t)(-2));
    lv_obj_add_event_cb(b_clr, on_fm_rename_key, LV_EVENT_CLICKED, ui);
    lv_obj_t *l_clr = lv_label_create(b_clr);
    lv_label_set_text(l_clr, rec_tr(ui->lang, REC_STR_KEY_CLEAR));
    lv_obj_set_style_text_font(l_clr, f_body, 0);
    lv_obj_set_style_text_color(l_clr, lv_color_hex(p.text_main), 0);
    lv_obj_center(l_clr);

    lv_obj_t *b_del = lv_button_create(sh);
    lv_obj_set_pos(b_del, 704, 824);
    lv_obj_set_size(b_del, 616, 120);
    style_elevated_card(b_del, ui->theme, p.card_inner, 40);
    lv_obj_set_user_data(b_del, (void *)(intptr_t)(-1));
    lv_obj_add_event_cb(b_del, on_fm_rename_key, LV_EVENT_CLICKED, ui);
    lv_obj_t *l_del = lv_label_create(b_del);
    lv_label_set_text(l_del, rec_tr(ui->lang, REC_STR_KEY_DEL));
    lv_obj_set_style_text_font(l_del, f_body, 0);
    lv_obj_set_style_text_color(l_del, lv_color_hex(p.text_main), 0);
    lv_obj_center(l_del);

    return scr;
}

static void on_chmod_opt_clicked(lv_event_t *e) {
    if (lv_event_get_code(e) != LV_EVENT_CLICKED) return;
    lv_obj_t *t = lv_event_get_target_obj(e);
    rec_ui_ctx_t *ui = (rec_ui_ctx_t *)lv_event_get_user_data(e);
    if (!ui || !t) return;
    ui->fm_chmod_mode = (uint32_t)(uintptr_t)lv_obj_get_user_data(t);
    queue_action(ui, REC_ACT_FM_CHMOD_COMMIT, REC_HAPTIC_TOGGLE);
}

static lv_obj_t *build_fm_chmod_sheet(rec_ui_ctx_t *ui) {
    rec_palette_t p = get_palette(ui->theme);
    const lv_font_t *f_card = font_or(ui->font_card, LV_FONT_DEFAULT);

    lv_obj_t *sh = NULL;
    lv_obj_t *scr = create_bottom_sheet_screen(ui, 2060, REC_STR_FM_CHMOD_TITLE,
                                               REC_ACT_NONE, REC_VIEW_FILE_MGR, &sh);

    static const uint32_t kModes[3] = { 0755U, 0644U, 0600U };
    static const char *const kLabels[3] = {
        "0755  (rwxr-xr-x)",
        "0644  (rw-r--r--)",
        "0600  (rw-------)"
    };
    for (int i = 0; i < 3; ++i) {
        int cur = ((ui->fm_chmod_mode & 0777U) == kModes[i]);
        lv_obj_t *r = lv_button_create(sh);
        lv_obj_set_pos(r, 48, 168 + i * 212);
        lv_obj_set_size(r, 1272, 184);
        style_elevated_card(r, ui->theme, cur ? p.accent_soft : p.card, 56);
        lv_obj_set_user_data(r, (void *)(uintptr_t)kModes[i]);
        lv_obj_add_event_cb(r, on_chmod_opt_clicked, LV_EVENT_CLICKED, ui);

        lv_obj_t *lt = lv_label_create(r);
        lv_label_set_text(lt, kLabels[i]);
        lv_obj_set_style_text_font(lt, f_card, 0);
        lv_obj_set_style_text_color(lt, lv_color_hex(cur ? p.accent_text : p.text_main), 0);
        lv_obj_align(lt, LV_ALIGN_LEFT_MID, 48, 0);

        if (cur) {
            (void)add_sdf_icon(r, ui, REC_ICON_CHECK, 1180, 70);
        }
    }
    return scr;
}

static lv_obj_t *build_fm_delete_sheet(rec_ui_ctx_t *ui) {
    rec_palette_t p = get_palette(ui->theme);
    const lv_font_t *f_card = font_or(ui->font_card, LV_FONT_DEFAULT);

    lv_obj_t *sh = NULL;
    lv_obj_t *scr = create_bottom_sheet_screen(ui, 2320, REC_STR_FM_DELETE,
                                               REC_ACT_NONE, REC_VIEW_FILE_MGR, &sh);

    const char *nm = (ui->file_mgr.selected_idx >= 0 &&
                      (uint32_t)ui->file_mgr.selected_idx < ui->file_mgr.entry_count)
                         ? ui->file_mgr.entries[ui->file_mgr.selected_idx].name
                         : "";
    char msg[160];
    snprintf(msg, sizeof(msg), rec_tr(ui->lang, REC_STR_FM_DELETE_CONFIRM_FMT), nm);

    lv_obj_t *lm = lv_label_create(sh);
    lv_label_set_long_mode(lm, LV_LABEL_LONG_WRAP);
    lv_obj_set_width(lm, 1240);
    lv_obj_set_style_text_align(lm, LV_TEXT_ALIGN_CENTER, 0);
    lv_label_set_text(lm, msg);
    lv_obj_set_style_text_font(lm, f_card, 0);
    lv_obj_set_style_text_color(lm, lv_color_hex(p.text_main), 0);
    lv_obj_align(lm, LV_ALIGN_TOP_MID, 0, 200);

    lv_obj_t *bc = make_pill_btn(sh, ui, 48, 460, 616, 160, 72,
                                 p.card, p.text_main,
                                 rec_tr(ui->lang, REC_STR_CANCEL),
                                 f_card, REC_ACT_NONE);
    lv_obj_set_user_data(bc, (void *)(uintptr_t)REC_VIEW_FILE_MGR);
    lv_obj_add_event_cb(bc, on_goto_view_clicked, LV_EVENT_CLICKED, ui);

    (void)make_pill_btn(sh, ui, 704, 460, 616, 160, 72,
                        p.danger_btn, 0xFFFFFFU,
                        rec_tr(ui->lang, REC_STR_FM_DELETE),
                        f_card, REC_ACT_FM_DELETE_COMMIT);
    return scr;
}

/* === Refined Flash (A/B/A+B + `.zip`) & 11-Part Default-All Backup + Complete Restore === */
static void on_bkflash_tab_clicked(lv_event_t *e) {
    if (lv_event_get_code(e) != LV_EVENT_CLICKED) return;
    lv_obj_t *t = lv_event_get_target_obj(e);
    rec_ui_ctx_t *ui = (rec_ui_ctx_t *)lv_event_get_user_data(e);
    if (!ui || !t) return;
    ui->bkflash_tab = (int)(intptr_t)lv_obj_get_user_data(t);
    emit_haptic(ui, REC_HAPTIC_TOGGLE);
    rec_ui_show_view(ui, REC_VIEW_BACKUP_FLASH);
}

static void on_flash_seg_clicked(lv_event_t *e) {
    if (lv_event_get_code(e) != LV_EVENT_CLICKED) return;
    lv_obj_t *t = lv_event_get_target_obj(e);
    rec_ui_ctx_t *ui = (rec_ui_ctx_t *)lv_event_get_user_data(e);
    if (!ui || !t) return;
    ui->flash_is_zip = (int)(intptr_t)lv_obj_get_user_data(t);
    emit_haptic(ui, REC_HAPTIC_TOGGLE);
    rec_ui_show_view(ui, REC_VIEW_BACKUP_FLASH);
}

static void on_flash_target_clicked(lv_event_t *e) {
    if (lv_event_get_code(e) != LV_EVENT_CLICKED) return;
    lv_obj_t *t = lv_event_get_target_obj(e);
    rec_ui_ctx_t *ui = (rec_ui_ctx_t *)lv_event_get_user_data(e);
    if (!ui || !t) return;
    ui->selected_flash_target_idx = (uint32_t)(uintptr_t)lv_obj_get_user_data(t);
    emit_haptic(ui, REC_HAPTIC_TOGGLE);
    rec_ui_show_view(ui, REC_VIEW_BACKUP_FLASH);
}

static void on_flash_slot_clicked(lv_event_t *e) {
    if (lv_event_get_code(e) != LV_EVENT_CLICKED) return;
    lv_obj_t *t = lv_event_get_target_obj(e);
    rec_ui_ctx_t *ui = (rec_ui_ctx_t *)lv_event_get_user_data(e);
    if (!ui || !t) return;
    ui->flash_slot_mode = (rec_flash_slot_mode_t)(uintptr_t)lv_obj_get_user_data(t);
    emit_haptic(ui, REC_HAPTIC_TOGGLE);
    rec_ui_show_view(ui, REC_VIEW_BACKUP_FLASH);
}

static void on_flash_verify_clicked(lv_event_t *e) {
    if (lv_event_get_code(e) != LV_EVENT_CLICKED) return;
    rec_ui_ctx_t *ui = (rec_ui_ctx_t *)lv_event_get_user_data(e);
    if (!ui) return;
    ui->flash_verify_enabled = !ui->flash_verify_enabled;
    emit_haptic(ui, REC_HAPTIC_TOGGLE);
    rec_ui_show_view(ui, REC_VIEW_BACKUP_FLASH);
}

static void on_start_flash_clicked(lv_event_t *e) {
    if (lv_event_get_code(e) != LV_EVENT_CLICKED) return;
    rec_ui_ctx_t *ui = (rec_ui_ctx_t *)lv_event_get_user_data(e);
    if (!ui) return;
    if (!ui->selected_flash_file[0]) {
        queue_action(ui, REC_ACT_CHOOSE_FLASH_FILE, REC_HAPTIC_CLICK);
        return;
    }
    emit_haptic(ui, REC_HAPTIC_CLICK);
    prepare_task_confirm(ui, ui->flash_is_zip ? REC_TASK_FLASH_ZIP : REC_TASK_FLASH_IMG);
}

static void on_bk_quick_mask_clicked(lv_event_t *e) {
    if (lv_event_get_code(e) != LV_EVENT_CLICKED) return;
    lv_obj_t *t = lv_event_get_target_obj(e);
    rec_ui_ctx_t *ui = (rec_ui_ctx_t *)lv_event_get_user_data(e);
    if (!ui || !t) return;
    int kind = (int)(intptr_t)lv_obj_get_user_data(t);
    if (kind == 0) ui->backup_part_mask = REC_BK_MASK_ALL;
    else if (kind == 1) {
        uint32_t inv = (~ui->backup_part_mask) & REC_BK_MASK_ALL;
        ui->backup_part_mask = inv ? inv : REC_BK_MASK_ALL;
    } else {
        ui->backup_part_mask = REC_BK_MASK_BOOT_ONLY;
    }
    emit_haptic(ui, REC_HAPTIC_TOGGLE);
    rec_ui_show_view(ui, REC_VIEW_BACKUP_FLASH);
}

static void on_bk_part_toggled(lv_event_t *e) {
    if (lv_event_get_code(e) != LV_EVENT_CLICKED) return;
    lv_obj_t *t = lv_event_get_target_obj(e);
    rec_ui_ctx_t *ui = (rec_ui_ctx_t *)lv_event_get_user_data(e);
    if (!ui || !t) return;
    uint32_t bit = 1U << (uint32_t)(uintptr_t)lv_obj_get_user_data(t);
    ui->backup_part_mask ^= bit;
    if (ui->backup_part_mask == 0U) ui->backup_part_mask = bit;
    emit_haptic(ui, REC_HAPTIC_TOGGLE);
    rec_ui_show_view(ui, REC_VIEW_BACKUP_FLASH);
}

static void on_bk_dest_clicked(lv_event_t *e) {
    if (lv_event_get_code(e) != LV_EVENT_CLICKED) return;
    lv_obj_t *t = lv_event_get_target_obj(e);
    rec_ui_ctx_t *ui = (rec_ui_ctx_t *)lv_event_get_user_data(e);
    if (!ui || !t) return;
    ui->backup_use_otg = (int)(intptr_t)lv_obj_get_user_data(t);
    emit_haptic(ui, REC_HAPTIC_TOGGLE);
    rec_ui_show_view(ui, REC_VIEW_BACKUP_FLASH);
}

static void on_bk_verify_clicked(lv_event_t *e) {
    if (lv_event_get_code(e) != LV_EVENT_CLICKED) return;
    rec_ui_ctx_t *ui = (rec_ui_ctx_t *)lv_event_get_user_data(e);
    if (!ui) return;
    ui->backup_verify_enabled = !ui->backup_verify_enabled;
    emit_haptic(ui, REC_HAPTIC_TOGGLE);
    rec_ui_show_view(ui, REC_VIEW_BACKUP_FLASH);
}

static void on_start_backup_clicked(lv_event_t *e) {
    if (lv_event_get_code(e) != LV_EVENT_CLICKED) return;
    rec_ui_ctx_t *ui = (rec_ui_ctx_t *)lv_event_get_user_data(e);
    if (!ui) return;
    emit_haptic(ui, REC_HAPTIC_CLICK);
    prepare_task_confirm(ui, REC_TASK_BACKUP);
}

static lv_obj_t *build_backup_flash_screen(rec_ui_ctx_t *ui) {
    rec_palette_t p = get_palette(ui->theme);
    const lv_font_t *f_card = font_or(ui->font_card, LV_FONT_DEFAULT);
    const lv_font_t *f_body = font_or(ui->font_body, LV_FONT_DEFAULT);
    const lv_font_t *f_mono = font_or(ui->font_mono, LV_FONT_DEFAULT);

    const char *title = rec_tr(ui->lang, ui->bkflash_tab == 0 ? REC_STR_FLASH_PAGE_TITLE : REC_STR_BACKUP_PAGE_TITLE);
    lv_obj_t *scr = create_fullscreen_subpage(ui, title, REC_ACT_BACK_HOME, REC_VIEW_HOME);

    /* Top Segmented Tab Bar (`刷写` | `备份与还原`, `Y = 296..404`) */
    lv_obj_t *tbar = lv_obj_create(scr);
    lv_obj_remove_flag(tbar, LV_OBJ_FLAG_SCROLLABLE);
    lv_obj_set_pos(tbar, 56, 296);
    lv_obj_set_size(tbar, 1328, 108);
    style_elevated_card(tbar, ui->theme, p.card, 54);

    for (int t = 0; t < 2; ++t) {
        int act = (ui->bkflash_tab == t);
        lv_obj_t *tb = lv_button_create(tbar);
        lv_obj_set_pos(tb, 12 + t * 656, 10);
        lv_obj_set_size(tb, 648, 88);
        style_elevated_card(tb, ui->theme, act ? p.accent : p.card, 44);
        if (!act) lv_obj_set_style_bg_opa(tb, LV_OPA_TRANSP, 0);
        lv_obj_set_style_border_width(tb, 0, 0);
        lv_obj_set_style_shadow_width(tb, 0, 0);
        lv_obj_set_user_data(tb, (void *)(intptr_t)t);
        lv_obj_add_event_cb(tb, on_bkflash_tab_clicked, LV_EVENT_CLICKED, ui);

        lv_obj_t *tl = lv_label_create(tb);
        lv_label_set_text(tl, rec_tr(ui->lang, t == 0 ? REC_STR_FLASH_PAGE_TITLE : REC_STR_BACKUP_PAGE_TITLE));
        lv_obj_set_style_text_font(tl, f_card, 0);
        lv_obj_set_style_text_color(tl, lv_color_hex(act ? 0xFFFFFFU : p.text_sub), 0);
        lv_obj_center(tl);
    }

    if (ui->bkflash_tab == 0) {
        /* 1. `.img` vs `.zip` Segmented Switch (`Y = 432..536`) */
        lv_obj_t *sbar = lv_obj_create(scr);
        lv_obj_remove_flag(sbar, LV_OBJ_FLAG_SCROLLABLE);
        lv_obj_set_pos(sbar, 56, 432);
        lv_obj_set_size(sbar, 1328, 104);
        style_elevated_card(sbar, ui->theme, p.card, 52);

        for (int s = 0; s < 2; ++s) {
            int act = (ui->flash_is_zip == s);
            lv_obj_t *sb = lv_button_create(sbar);
            lv_obj_set_pos(sb, 12 + s * 656, 10);
            lv_obj_set_size(sb, 648, 84);
            style_elevated_card(sb, ui->theme, act ? p.accent_soft : p.card, 42);
            if (!act) lv_obj_set_style_bg_opa(sb, LV_OPA_TRANSP, 0);
            lv_obj_set_style_border_width(sb, act ? 2 : 0, 0);
            lv_obj_set_style_border_color(sb, lv_color_hex(p.accent_text), 0);
            lv_obj_set_style_shadow_width(sb, 0, 0);
            lv_obj_set_user_data(sb, (void *)(intptr_t)s);
            lv_obj_add_event_cb(sb, on_flash_seg_clicked, LV_EVENT_CLICKED, ui);

            lv_obj_t *sl = lv_label_create(sb);
            lv_label_set_text(sl, rec_tr(ui->lang, s == 0 ? REC_STR_SEG_IMG : REC_STR_SEG_ZIP));
            lv_obj_set_style_text_font(sl, f_body, 0);
            lv_obj_set_style_text_color(sl, lv_color_hex(act ? p.accent_text : p.text_sub), 0);
            lv_obj_center(sl);
        }

        /* 2. Selected File Card + `选择文件` (`Y = 564..772`) */
        lv_obj_t *fcard = lv_obj_create(scr);
        lv_obj_remove_flag(fcard, LV_OBJ_FLAG_SCROLLABLE);
        lv_obj_set_pos(fcard, 56, 564);
        lv_obj_set_size(fcard, 1328, 208);
        style_elevated_card(fcard, ui->theme, p.card, 64);

        lv_obj_t *fnm = lv_label_create(fcard);
        lv_label_set_long_mode(fnm, LV_LABEL_LONG_DOT);
        lv_obj_set_size(fnm, 920, 64);
        lv_label_set_text(fnm, ui->selected_flash_name[0]
                                   ? ui->selected_flash_name
                                   : rec_tr(ui->lang, REC_STR_FLASH_NO_FILE));
        lv_obj_set_style_text_font(fnm, f_card, 0);
        lv_obj_set_style_text_color(fnm, lv_color_hex(ui->selected_flash_name[0] ? p.text_main : p.text_sub), 0);
        lv_obj_set_pos(fnm, 44, 36);

        lv_obj_t *fpth = lv_label_create(fcard);
        lv_label_set_long_mode(fpth, LV_LABEL_LONG_DOT);
        lv_obj_set_size(fpth, 920, 46);
        lv_label_set_text(fpth, ui->selected_flash_file[0]
                                    ? ui->selected_flash_file
                                    : rec_tr(ui->lang, REC_STR_FLASH_PICK_HINT));
        lv_obj_set_style_text_font(fpth, f_mono, 0);
        lv_obj_set_style_text_color(fpth, lv_color_hex(p.text_sub), 0);
        lv_obj_set_pos(fpth, 44, 120);

        (void)make_pill_btn(fcard, ui, 996, 44, 292, 120, 60,
                            p.accent, 0xFFFFFFU,
                            rec_tr(ui->lang, REC_STR_CHOOSE_FILE),
                            f_body, REC_ACT_CHOOSE_FLASH_FILE);

        if (!ui->flash_is_zip) {
            /* 3a. 2x5 Clear Partition Grid (`Y = 804..1664`) */
            lv_obj_t *pcard = lv_obj_create(scr);
            lv_obj_remove_flag(pcard, LV_OBJ_FLAG_SCROLLABLE);
            lv_obj_set_pos(pcard, 56, 804);
            lv_obj_set_size(pcard, 1328, 860);
            style_elevated_card(pcard, ui->theme, p.card, 68);

            lv_obj_t *lpt = lv_label_create(pcard);
            lv_label_set_text(lpt, rec_tr(ui->lang, REC_STR_SELECT_TARGET_PART));
            lv_obj_set_style_text_font(lpt, f_body, 0);
            lv_obj_set_style_text_color(lpt, lv_color_hex(p.text_sub), 0);
            lv_obj_set_pos(lpt, 44, 28);

            for (uint32_t i = 0; i < REC_FLASH_TARGET_COUNT; ++i) {
                uint32_t col = i % 2U;
                uint32_t row = i / 2U;
                int sel = (ui->selected_flash_target_idx == i);
                lv_obj_t *chip = lv_button_create(pcard);
                lv_obj_set_pos(chip, 36 + (int32_t)col * 636, 92 + (int32_t)row * 148);
                lv_obj_set_size(chip, 620, 128);
                style_elevated_card(chip, ui->theme, sel ? p.accent : p.card_inner, 48);
                lv_obj_set_style_border_width(chip, 0, 0);
                lv_obj_set_style_shadow_width(chip, 0, 0);
                lv_obj_set_user_data(chip, (void *)(uintptr_t)i);
                lv_obj_add_event_cb(chip, on_flash_target_clicked, LV_EVENT_CLICKED, ui);

                lv_obj_t *cl = lv_label_create(chip);
                lv_label_set_text(cl, rec_storage_flash_target_title(i, ui->lang == REC_LANG_EN));
                lv_obj_set_style_text_font(cl, f_body, 0);
                lv_obj_set_style_text_color(cl, lv_color_hex(sel ? 0xFFFFFFU : p.text_main), 0);
                lv_obj_center(cl);
            }

            /* 3b. Target Slot Selector (`槽位 B` | `槽位 A` | `双槽 A+B`, `Y = 1696..1932`) */
            lv_obj_t *scard = lv_obj_create(scr);
            lv_obj_remove_flag(scard, LV_OBJ_FLAG_SCROLLABLE);
            lv_obj_set_pos(scard, 56, 1696);
            lv_obj_set_size(scard, 1328, 236);
            style_elevated_card(scard, ui->theme, p.card, 64);

            lv_obj_t *lst = lv_label_create(scard);
            lv_label_set_text(lst, rec_tr(ui->lang, REC_STR_FLASH_WRITE_SLOT));
            lv_obj_set_style_text_font(lst, f_body, 0);
            lv_obj_set_style_text_color(lst, lv_color_hex(p.text_sub), 0);
            lv_obj_set_pos(lst, 44, 26);

            if (rec_storage_flash_target_is_slotted(ui->selected_flash_target_idx)) {
                static const rec_str_id_t kSlotPills[3] = {
                    REC_STR_FLASH_SLOT_B, REC_STR_FLASH_SLOT_A, REC_STR_FLASH_SLOT_BOTH
                };
                for (int m = 0; m < 3; ++m) {
                    int sel = ((int)ui->flash_slot_mode == m);
                    lv_obj_t *mb = lv_button_create(scard);
                    lv_obj_set_pos(mb, 36 + m * 424, 96);
                    lv_obj_set_size(mb, 408, 112);
                    style_elevated_card(mb, ui->theme, sel ? p.accent : p.card_inner, 48);
                    lv_obj_set_style_border_width(mb, 0, 0);
                    lv_obj_set_style_shadow_width(mb, 0, 0);
                    lv_obj_set_user_data(mb, (void *)(uintptr_t)m);
                    lv_obj_add_event_cb(mb, on_flash_slot_clicked, LV_EVENT_CLICKED, ui);

                    lv_obj_t *ml = lv_label_create(mb);
                    lv_label_set_text(ml, rec_tr(ui->lang, kSlotPills[m]));
                    lv_obj_set_style_text_font(ml, f_body, 0);
                    lv_obj_set_style_text_color(ml, lv_color_hex(sel ? 0xFFFFFFU : p.text_main), 0);
                    lv_obj_center(ml);
                }
            } else {
                lv_obj_t *lsh = lv_label_create(scard);
                lv_label_set_text(lsh, rec_tr(ui->lang, REC_STR_FLASH_SHARED_SUPER));
                lv_obj_set_style_text_font(lsh, f_card, 0);
                lv_obj_set_style_text_color(lsh, lv_color_hex(p.ok), 0);
                lv_obj_set_pos(lsh, 44, 112);
            }
        } else {
            /* `.zip` / `.sota` Module & Package Info Card */
            lv_obj_t *zcard = lv_obj_create(scr);
            lv_obj_remove_flag(zcard, LV_OBJ_FLAG_SCROLLABLE);
            lv_obj_set_pos(zcard, 56, 804);
            lv_obj_set_size(zcard, 1328, 360);
            style_elevated_card(zcard, ui->theme, p.card, 68);

            (void)add_sdf_icon(zcard, ui, REC_ICON_TILE_UPDATE, 48, 126);
            lv_obj_t *zt = lv_label_create(zcard);
            lv_label_set_long_mode(zt, LV_LABEL_LONG_WRAP);
            lv_obj_set_width(zt, 1080);
            lv_label_set_text(zt, rec_tr(ui->lang, REC_STR_ZIP_MODULE_READY));
            lv_obj_set_style_text_font(zt, f_card, 0);
            lv_obj_set_style_text_color(zt, lv_color_hex(p.text_main), 0);
            lv_obj_set_pos(zt, 184, 124);
        }

        /* 4. `刷写前校验` Switch (`Y = 1964..2148`) */
        lv_obj_t *vcard = lv_button_create(scr);
        lv_obj_set_pos(vcard, 56, 1964);
        lv_obj_set_size(vcard, 1328, 184);
        style_elevated_card(vcard, ui->theme, p.card, 60);
        lv_obj_add_event_cb(vcard, on_flash_verify_clicked, LV_EVENT_CLICKED, ui);

        lv_obj_t *lvt = lv_label_create(vcard);
        lv_label_set_text(lvt, rec_tr(ui->lang, REC_STR_VERIFY_BEFORE_FLASH));
        lv_obj_set_style_text_font(lvt, f_card, 0);
        lv_obj_set_style_text_color(lvt, lv_color_hex(p.text_main), 0);
        lv_obj_align(lvt, LV_ALIGN_LEFT_MID, 44, 0);

        lv_obj_t *vsw = lv_switch_create(vcard);
        lv_obj_set_size(vsw, 136, 76);
        lv_obj_align(vsw, LV_ALIGN_RIGHT_MID, -44, 0);
        style_hmos_switch(vsw, ui->theme, p.accent, ui->flash_verify_enabled, 0);

        /* 5. Safe Bottom `开始刷写` Button (`Y = 2864..3020`) */
        lv_obj_t *bgo = lv_button_create(scr);
        lv_obj_set_pos(bgo, 72, 2864);
        lv_obj_set_size(bgo, 1296, 156);
        style_elevated_card(bgo, ui->theme, p.accent, 78);
        lv_obj_set_style_border_width(bgo, 0, 0);
        lv_obj_add_event_cb(bgo, on_start_flash_clicked, LV_EVENT_CLICKED, ui);
        lv_obj_t *lgo = lv_label_create(bgo);
        lv_label_set_text(lgo, rec_tr(ui->lang, REC_STR_FLASH_NOW));
        lv_obj_set_style_text_font(lgo, f_card, 0);
        lv_obj_set_style_text_color(lgo, lv_color_hex(0xFFFFFFU), 0);
        lv_obj_center(lgo);
    } else {
        /* Tab 1: Default-All 11-Partition Backup & Complete Restore */
        static const rec_str_id_t kQuick[3] = {
            REC_STR_BK_SEL_ALL, REC_STR_BK_SEL_INVERT, REC_STR_BK_SEL_BOOT
        };
        for (int q = 0; q < 3; ++q) {
            lv_obj_t *qb = lv_button_create(scr);
            lv_obj_set_pos(qb, 56 + q * 452, 432);
            lv_obj_set_size(qb, 424, 96);
            style_elevated_card(qb, ui->theme, p.card, 48);
            lv_obj_set_user_data(qb, (void *)(intptr_t)q);
            lv_obj_add_event_cb(qb, on_bk_quick_mask_clicked, LV_EVENT_CLICKED, ui);

            lv_obj_t *ql = lv_label_create(qb);
            lv_label_set_text(ql, rec_tr(ui->lang, kQuick[q]));
            lv_obj_set_style_text_font(ql, f_body, 0);
            lv_obj_set_style_text_color(ql, lv_color_hex(p.accent_text), 0);
            lv_obj_center(ql);
        }

        lv_obj_t *blist = lv_obj_create(scr);
        lv_obj_set_pos(blist, 56, 552);
        lv_obj_set_size(blist, 1328, 1900);
        lv_obj_set_scroll_dir(blist, LV_DIR_VER);
        style_elevated_card(blist, ui->theme, p.card, 68);

        for (uint32_t i = 0; i < REC_BK_PART_COUNT; ++i) {
            int skip_self_data = (i == 10U && !ui->backup_use_otg);
            int on = !skip_self_data && ((ui->backup_part_mask & (1U << i)) != 0U);
            lv_obj_t *r = lv_button_create(blist);
            lv_obj_set_pos(r, 0, (int32_t)i * 172);
            lv_obj_set_size(r, 1328, 172);
            lv_obj_set_style_bg_opa(r, LV_OPA_TRANSP, 0);
            lv_obj_set_style_border_width(r, 0, 0);
            lv_obj_set_style_shadow_width(r, 0, 0);
            lv_obj_set_style_pad_all(r, 0, 0);
            lv_obj_set_user_data(r, (void *)(uintptr_t)i);
            if (!skip_self_data) {
                lv_obj_add_event_cb(r, on_bk_part_toggled, LV_EVENT_CLICKED, ui);
            } else {
                lv_obj_remove_flag(r, LV_OBJ_FLAG_CLICKABLE);
            }

            lv_obj_t *lt = lv_label_create(r);
            lv_label_set_text(lt, rec_storage_backup_part_name(i));
            lv_obj_set_style_text_font(lt, f_card, 0);
            lv_obj_set_style_text_color(lt, lv_color_hex(skip_self_data ? p.text_sub : p.text_main), 0);
            lv_obj_align(lt, LV_ALIGN_LEFT_MID, 48, skip_self_data ? -22 : 0);

            if (skip_self_data) {
                lv_obj_t *ln = lv_label_create(r);
                lv_label_set_text(ln, rec_tr(ui->lang, REC_STR_BK_USERDATA_OTG_ONLY));
                lv_obj_set_style_text_font(ln, f_mono, 0);
                lv_obj_set_style_text_color(ln, lv_color_hex(p.text_sub), 0);
                lv_obj_align(ln, LV_ALIGN_LEFT_MID, 48, 30);
            }

            lv_obj_t *sw = lv_switch_create(r);
            lv_obj_set_size(sw, 136, 76);
            lv_obj_align(sw, LV_ALIGN_RIGHT_MID, -48, 0);
            style_hmos_switch(sw, ui->theme, p.accent, on, skip_self_data);

            if (i + 1U < REC_BK_PART_COUNT) {
                lv_obj_t *div = lv_obj_create(blist);
                lv_obj_remove_flag(div, LV_OBJ_FLAG_SCROLLABLE);
                lv_obj_set_pos(div, 48, (int32_t)(i + 1U) * 172);
                lv_obj_set_size(div, 1232, 1);
                lv_obj_set_style_bg_color(div, lv_color_hex(p.divider), 0);
                lv_obj_set_style_bg_opa(div, ui->theme == REC_THEME_OLED_DARK ? 18 : 255, 0);
                lv_obj_set_style_border_width(div, 0, 0);
            }
        }

        /* Destination (`内置存储` | `USB OTG`) + `备份后校验` (`Y = 2480..2820`) */
        for (int d = 0; d < 2; ++d) {
            int sel = (ui->backup_use_otg == d);
            lv_obj_t *db = lv_button_create(scr);
            lv_obj_set_pos(db, 56 + d * 676, 2480);
            lv_obj_set_size(db, 652, 140);
            style_elevated_card(db, ui->theme, sel ? p.accent : p.card, 56);
            lv_obj_set_style_border_width(db, 0, 0);
            lv_obj_set_user_data(db, (void *)(intptr_t)d);
            lv_obj_add_event_cb(db, on_bk_dest_clicked, LV_EVENT_CLICKED, ui);

            lv_obj_t *dl = lv_label_create(db);
            lv_label_set_text(dl, rec_tr(ui->lang, d == 0 ? REC_STR_DEST_INTERNAL : REC_STR_DEST_OTG));
            lv_obj_set_style_text_font(dl, f_card, 0);
            lv_obj_set_style_text_color(dl, lv_color_hex(sel ? 0xFFFFFFU : p.text_main), 0);
            lv_obj_center(dl);
        }

        lv_obj_t *bv = lv_button_create(scr);
        lv_obj_set_pos(bv, 56, 2648);
        lv_obj_set_size(bv, 1328, 168);
        style_elevated_card(bv, ui->theme, p.card, 56);
        lv_obj_add_event_cb(bv, on_bk_verify_clicked, LV_EVENT_CLICKED, ui);

        lv_obj_t *lbv = lv_label_create(bv);
        lv_label_set_text(lbv, rec_tr(ui->lang, REC_STR_BK_VERIFY_SWITCH));
        lv_obj_set_style_text_font(lbv, f_card, 0);
        lv_obj_set_style_text_color(lbv, lv_color_hex(p.text_main), 0);
        lv_obj_align(lbv, LV_ALIGN_LEFT_MID, 44, 0);

        lv_obj_t *bsw = lv_switch_create(bv);
        lv_obj_set_size(bsw, 136, 76);
        lv_obj_align(bsw, LV_ALIGN_RIGHT_MID, -44, 0);
        style_hmos_switch(bsw, ui->theme, p.accent, ui->backup_verify_enabled, 0);

        /* Safe Dual Bottom Buttons (`Y = 2864..3020`): `开始备份` + `还原备份` */
        lv_obj_t *bbk = lv_button_create(scr);
        lv_obj_set_pos(bbk, 72, 2864);
        lv_obj_set_size(bbk, 628, 156);
        style_elevated_card(bbk, ui->theme, p.accent, 78);
        lv_obj_set_style_border_width(bbk, 0, 0);
        lv_obj_add_event_cb(bbk, on_start_backup_clicked, LV_EVENT_CLICKED, ui);
        lv_obj_t *lbk = lv_label_create(bbk);
        lv_label_set_text(lbk, rec_tr(ui->lang, REC_STR_BACKUP_NOW));
        lv_obj_set_style_text_font(lbk, f_card, 0);
        lv_obj_set_style_text_color(lbk, lv_color_hex(0xFFFFFFU), 0);
        lv_obj_center(lbk);

        (void)make_pill_btn(scr, ui, 740, 2864, 628, 156, 78,
                            p.card, p.text_main,
                            rec_tr(ui->lang, REC_STR_RESTORE_NOW),
                            f_card, REC_ACT_SCAN_BACKUP_SETS);
    }
    return scr;
}

/* === Complete Restore Browser (`REC_VIEW_RESTORE_SELECT`) & Multi-Part Checklist (`REC_VIEW_RESTORE_PARTS`) === */
static int restore_set_conflicts_userdata(const rec_backup_set_entry_t *bs) {
    if (!bs) return 1;
    if (!bs->from_otg) return 1;
    if (strncmp(bs->dir_path, "/data", 5) == 0 &&
        (bs->dir_path[5] == '\0' || bs->dir_path[5] == '/')) {
        return 1;
    }
    return 0;
}

static void on_backup_set_clicked(lv_event_t *e) {
    if (lv_event_get_code(e) != LV_EVENT_CLICKED) return;
    lv_obj_t *t = lv_event_get_target_obj(e);
    rec_ui_ctx_t *ui = (rec_ui_ctx_t *)lv_event_get_user_data(e);
    if (!ui || !t) return;
    uint32_t idx = (uint32_t)(uintptr_t)lv_obj_get_user_data(t);
    if (idx >= ui->backup_set_count) return;
    emit_haptic(ui, REC_HAPTIC_CLICK);
    ui->selected_backup_set_idx = idx;
    ui->restore_part_mask = ui->backup_sets[idx].avail_part_mask;
    if (restore_set_conflicts_userdata(&ui->backup_sets[idx])) {
        if (ui->restore_part_mask & REC_BK_BIT_USERDATA) {
            ui->restore_part_mask &= ~REC_BK_BIT_USERDATA;
            rec_ui_set_status(ui, rec_tr(ui->lang, REC_STR_MSG_RESTORE_SELF_BLOCKED));
        }
    }
    ui->restore_verify_enabled = ui->backup_sets[idx].has_sha256sums ? 1 : 0;
    rec_ui_show_view(ui, REC_VIEW_RESTORE_PARTS);
}

static lv_obj_t *build_restore_select_screen(rec_ui_ctx_t *ui) {
    rec_palette_t p = get_palette(ui->theme);
    const lv_font_t *f_card = font_or(ui->font_card, LV_FONT_DEFAULT);
    const lv_font_t *f_body = font_or(ui->font_body, LV_FONT_DEFAULT);
    const lv_font_t *f_mono = font_or(ui->font_mono, LV_FONT_DEFAULT);

    lv_obj_t *scr = create_fullscreen_subpage(ui, rec_tr(ui->lang, REC_STR_RESTORE_LIST_TITLE),
                                              REC_ACT_NONE, REC_VIEW_BACKUP_FLASH);

    (void)make_pill_btn(scr, ui, 1128, 180, 256, 88, 44,
                        p.accent_soft, p.accent_text,
                        rec_tr(ui->lang, REC_STR_REFRESH),
                        f_body, REC_ACT_SCAN_BACKUP_SETS);

    lv_obj_t *list = lv_obj_create(scr);
    lv_obj_set_pos(list, 56, 304);
    lv_obj_set_size(list, 1328, 2696);
    lv_obj_set_scroll_dir(list, LV_DIR_VER);
    style_elevated_card(list, ui->theme, p.card, 72);

    if (ui->backup_set_count == 0U) {
        lv_obj_t *le = lv_label_create(list);
        lv_label_set_text(le, rec_tr(ui->lang, REC_STR_RESTORE_EMPTY));
        lv_obj_set_style_text_font(le, f_card, 0);
        lv_obj_set_style_text_color(le, lv_color_hex(p.text_sub), 0);
        lv_obj_center(le);
    } else {
        for (uint32_t i = 0; i < ui->backup_set_count; ++i) {
            const rec_backup_set_entry_t *bs = &ui->backup_sets[i];
            lv_obj_t *r = lv_button_create(list);
            lv_obj_set_pos(r, 28, 28 + (int32_t)i * 236);
            lv_obj_set_size(r, 1272, 212);
            style_elevated_card(r, ui->theme, p.card_inner, 48);
            lv_obj_set_user_data(r, (void *)(uintptr_t)i);
            lv_obj_add_event_cb(r, on_backup_set_clicked, LV_EVENT_CLICKED, ui);

            (void)add_sdf_icon(r, ui, REC_ICON_FOLDER_SM, 36, 82);

            lv_obj_t *ln = lv_label_create(r);
            lv_label_set_long_mode(ln, LV_LABEL_LONG_DOT);
            lv_obj_set_size(ln, 1080, 64);
            lv_label_set_text(ln, bs->display_name);
            lv_obj_set_style_text_font(ln, f_card, 0);
            lv_obj_set_style_text_color(ln, lv_color_hex(p.text_main), 0);
            lv_obj_set_pos(ln, 112, 34);

            char meta[192];
            snprintf(meta, sizeof(meta), rec_tr(ui->lang, REC_STR_RESTORE_META_FMT),
                     bs->part_count,
                     (unsigned long long)(bs->total_bytes / (1024ULL * 1024ULL)),
                     rec_tr(ui->lang, bs->has_sha256sums ? REC_STR_RESTORE_HASH_OK : REC_STR_RESTORE_HASH_NONE),
                     bs->dir_path);
            lv_obj_t *lm = lv_label_create(r);
            lv_label_set_long_mode(lm, LV_LABEL_LONG_DOT);
            lv_obj_set_size(lm, 1100, 44);
            lv_label_set_text(lm, meta);
            lv_obj_set_style_text_font(lm, f_mono, 0);
            lv_obj_set_style_text_color(lm, lv_color_hex(p.text_sub), 0);
            lv_obj_set_pos(lm, 112, 122);
        }
    }

    return scr;
}

static void on_restore_part_toggled(lv_event_t *e) {
    if (lv_event_get_code(e) != LV_EVENT_CLICKED) return;
    lv_obj_t *t = lv_event_get_target_obj(e);
    rec_ui_ctx_t *ui = (rec_ui_ctx_t *)lv_event_get_user_data(e);
    if (!ui || !t || ui->selected_backup_set_idx >= ui->backup_set_count) return;
    const rec_backup_set_entry_t *bs = &ui->backup_sets[ui->selected_backup_set_idx];
    uint32_t avail = bs->avail_part_mask;
    uint32_t bit = (1U << (uint32_t)(uintptr_t)lv_obj_get_user_data(t)) & avail;
    if (!bit) return;
    if (bit == REC_BK_BIT_USERDATA && restore_set_conflicts_userdata(bs)) {
        ui->restore_part_mask &= ~REC_BK_BIT_USERDATA;
        emit_haptic(ui, REC_HAPTIC_CLICK);
        rec_ui_set_status(ui, rec_tr(ui->lang, REC_STR_MSG_RESTORE_SELF_BLOCKED));
        rec_ui_show_view(ui, REC_VIEW_RESTORE_PARTS);
        return;
    }
    ui->restore_part_mask ^= bit;
    if (restore_set_conflicts_userdata(bs)) {
        ui->restore_part_mask &= ~REC_BK_BIT_USERDATA;
    }
    if (ui->restore_part_mask == 0U) ui->restore_part_mask = bit;
    emit_haptic(ui, REC_HAPTIC_TOGGLE);
    rec_ui_show_view(ui, REC_VIEW_RESTORE_PARTS);
}

static void on_restore_verify_clicked(lv_event_t *e) {
    if (lv_event_get_code(e) != LV_EVENT_CLICKED) return;
    rec_ui_ctx_t *ui = (rec_ui_ctx_t *)lv_event_get_user_data(e);
    if (!ui) return;
    ui->restore_verify_enabled = !ui->restore_verify_enabled;
    emit_haptic(ui, REC_HAPTIC_TOGGLE);
    rec_ui_show_view(ui, REC_VIEW_RESTORE_PARTS);
}

static void on_restore_start_clicked(lv_event_t *e) {
    if (lv_event_get_code(e) != LV_EVENT_CLICKED) return;
    rec_ui_ctx_t *ui = (rec_ui_ctx_t *)lv_event_get_user_data(e);
    if (!ui) return;
    if (ui->selected_backup_set_idx >= ui->backup_set_count) {
        rec_ui_set_status(ui, rec_tr(ui->lang, REC_STR_STG_RS_NO_IMAGES));
        return;
    }
    const rec_backup_set_entry_t *bs = &ui->backup_sets[ui->selected_backup_set_idx];
    if ((ui->restore_part_mask & REC_BK_BIT_USERDATA) != 0U &&
        restore_set_conflicts_userdata(bs)) {
        ui->restore_part_mask &= ~REC_BK_BIT_USERDATA;
        emit_haptic(ui, REC_HAPTIC_CLICK);
        rec_ui_set_status(ui, rec_tr(ui->lang, REC_STR_MSG_RESTORE_SELF_BLOCKED));
        rec_ui_show_view(ui, REC_VIEW_RESTORE_PARTS);
        return;
    }
    if (ui->restore_part_mask == 0U) {
        emit_haptic(ui, REC_HAPTIC_CLICK);
        rec_ui_set_status(ui, rec_tr(ui->lang, REC_STR_STG_RS_NO_PARTS));
        return;
    }
    emit_haptic(ui, REC_HAPTIC_CLICK);
    prepare_task_confirm(ui, REC_TASK_RESTORE);
}

static lv_obj_t *build_restore_parts_screen(rec_ui_ctx_t *ui) {
    rec_palette_t p = get_palette(ui->theme);
    const lv_font_t *f_card = font_or(ui->font_card, LV_FONT_DEFAULT);

    lv_obj_t *scr = create_fullscreen_subpage(ui, rec_tr(ui->lang, REC_STR_RESTORE_PARTS_TITLE),
                                              REC_ACT_NONE, REC_VIEW_RESTORE_SELECT);

    uint32_t avail = (ui->selected_backup_set_idx < ui->backup_set_count)
                         ? ui->backup_sets[ui->selected_backup_set_idx].avail_part_mask
                         : 0U;

    lv_obj_t *list = lv_obj_create(scr);
    lv_obj_set_pos(list, 56, 304);
    lv_obj_set_size(list, 1328, 2280);
    lv_obj_set_scroll_dir(list, LV_DIR_VER);
    style_elevated_card(list, ui->theme, p.card, 68);

    int row_y = 0;
    for (uint32_t i = 0; i < REC_BK_PART_COUNT; ++i) {
        if ((avail & (1U << i)) == 0U) continue;
        int on = (ui->restore_part_mask & (1U << i)) != 0U;
        lv_obj_t *r = lv_button_create(list);
        lv_obj_set_pos(r, 0, row_y);
        lv_obj_set_size(r, 1328, 184);
        lv_obj_set_style_bg_opa(r, LV_OPA_TRANSP, 0);
        lv_obj_set_style_border_width(r, 0, 0);
        lv_obj_set_style_shadow_width(r, 0, 0);
        lv_obj_set_style_pad_all(r, 0, 0);
        lv_obj_set_user_data(r, (void *)(uintptr_t)i);
        lv_obj_add_event_cb(r, on_restore_part_toggled, LV_EVENT_CLICKED, ui);

        lv_obj_t *lt = lv_label_create(r);
        lv_label_set_text(lt, rec_storage_backup_part_name(i));
        lv_obj_set_style_text_font(lt, f_card, 0);
        lv_obj_set_style_text_color(lt, lv_color_hex(p.text_main), 0);
        lv_obj_align(lt, LV_ALIGN_LEFT_MID, 48, 0);

        lv_obj_t *sw = lv_switch_create(r);
        lv_obj_set_size(sw, 136, 76);
        lv_obj_align(sw, LV_ALIGN_RIGHT_MID, -48, 0);
        style_hmos_switch(sw, ui->theme, p.accent, on, 0);

        row_y += 184;
    }

    lv_obj_t *rv = lv_button_create(scr);
    lv_obj_set_pos(rv, 56, 2620);
    lv_obj_set_size(rv, 1328, 184);
    style_elevated_card(rv, ui->theme, p.card, 56);
    lv_obj_add_event_cb(rv, on_restore_verify_clicked, LV_EVENT_CLICKED, ui);

    lv_obj_t *lrv = lv_label_create(rv);
    lv_label_set_text(lrv, rec_tr(ui->lang, REC_STR_RESTORE_VERIFY_SWITCH));
    lv_obj_set_style_text_font(lrv, f_card, 0);
    lv_obj_set_style_text_color(lrv, lv_color_hex(p.text_main), 0);
    lv_obj_align(lrv, LV_ALIGN_LEFT_MID, 44, 0);

    lv_obj_t *rsw = lv_switch_create(rv);
    lv_obj_set_size(rsw, 136, 76);
    lv_obj_align(rsw, LV_ALIGN_RIGHT_MID, -44, 0);
    style_hmos_switch(rsw, ui->theme, p.accent, ui->restore_verify_enabled, 0);

    lv_obj_t *bgo = lv_button_create(scr);
    lv_obj_set_pos(bgo, 72, 2864);
    lv_obj_set_size(bgo, 1296, 156);
    style_elevated_card(bgo, ui->theme, p.accent, 78);
    lv_obj_set_style_border_width(bgo, 0, 0);
    lv_obj_add_event_cb(bgo, on_restore_start_clicked, LV_EVENT_CLICKED, ui);
    lv_obj_t *lgo = lv_label_create(bgo);
    lv_label_set_text(lgo, rec_tr(ui->lang, REC_STR_RESTORE_START_BTN));
    lv_obj_set_style_text_font(lgo, f_card, 0);
    lv_obj_set_style_text_color(lgo, lv_color_hex(0xFFFFFFU), 0);
    lv_obj_center(lgo);
    return scr;
}

/* === Unified Task Confirmation Sheet (`REC_VIEW_TASK_CONFIRM`) & Live Progress (`REC_VIEW_TASK_PROGRESS`) === */
static lv_obj_t *build_task_confirm_sheet(rec_ui_ctx_t *ui) {
    rec_palette_t p = get_palette(ui->theme);
    const lv_font_t *f_card = font_or(ui->font_card, LV_FONT_DEFAULT);
    const lv_font_t *f_mono = font_or(ui->font_mono, LV_FONT_DEFAULT);

    rec_ui_view_t ret_v = ui->return_view ? ui->return_view : REC_VIEW_BACKUP_FLASH;
    lv_obj_t *sh = NULL;
    lv_obj_t *scr = create_bottom_sheet_screen(ui, 1920, REC_STR_TASK_CONFIRM_TITLE,
                                               REC_ACT_NONE, ret_v, &sh);

    lv_obj_t *sbox = lv_obj_create(sh);
    lv_obj_remove_flag(sbox, LV_OBJ_FLAG_SCROLLABLE);
    lv_obj_set_pos(sbox, 48, 168);
    lv_obj_set_size(sbox, 1272, 680);
    style_elevated_card(sbox, ui->theme, p.card, 64);

    if (ui->pending_task_kind != REC_TASK_NONE) {
        format_task_summary(ui);
    }
    lv_obj_t *ls = lv_label_create(sbox);
    lv_label_set_long_mode(ls, LV_LABEL_LONG_WRAP);
    lv_obj_set_width(ls, 1176);
    lv_label_set_text(ls, ui->task_summary_lines);
    lv_obj_set_style_text_font(ls, f_mono, 0);
    lv_obj_set_style_text_color(ls, lv_color_hex(p.text_main), 0);
    lv_obj_set_pos(ls, 48, 48);

    lv_obj_t *bc = make_pill_btn(sh, ui, 48, 900, 616, 164, 72,
                                 p.card, p.text_main,
                                 rec_tr(ui->lang, REC_STR_CANCEL),
                                 f_card, REC_ACT_NONE);
    lv_obj_set_user_data(bc, (void *)(uintptr_t)ret_v);
    lv_obj_add_event_cb(bc, on_goto_view_clicked, LV_EVENT_CLICKED, ui);

    int restore_blocked = 0;
    if (ui->pending_task_kind == REC_TASK_RESTORE) {
        if (ui->selected_backup_set_idx >= ui->backup_set_count || ui->restore_part_mask == 0U) {
            restore_blocked = 1;
        } else if ((ui->restore_part_mask & REC_BK_BIT_USERDATA) != 0U &&
                   restore_set_conflicts_userdata(&ui->backup_sets[ui->selected_backup_set_idx])) {
            restore_blocked = 1;
        }
    }
    (void)make_pill_btn(sh, ui, 704, 900, 616, 164, 72,
                        restore_blocked ? p.card : p.accent,
                        restore_blocked ? p.text_sub : 0xFFFFFFU,
                        rec_tr(ui->lang, REC_STR_TASK_START_NOW),
                        f_card, restore_blocked ? REC_ACT_NONE : REC_ACT_EXECUTE_CONFIRMED_TASK);
    return scr;
}

static lv_obj_t *build_task_progress_screen(rec_ui_ctx_t *ui) {
    rec_palette_t p = get_palette(ui->theme);
    const lv_font_t *f_hero = font_or(ui->font_hero, LV_FONT_DEFAULT);
    const lv_font_t *f_card = font_or(ui->font_card, LV_FONT_DEFAULT);
    const lv_font_t *f_mono = font_or(ui->font_mono, LV_FONT_DEFAULT);

    rec_str_id_t hdr_id = ui->task_running
                              ? REC_STR_TASK_RUNNING_TITLE
                              : (ui->task_failed ? REC_STR_TASK_FAIL_TITLE : REC_STR_TASK_DONE_TITLE);
    lv_obj_t *scr = create_fullscreen_subpage(
        ui, rec_tr(ui->lang, hdr_id),
        ui->task_running ? REC_ACT_NONE : REC_ACT_BACK_HOME,
        ui->task_running ? REC_VIEW_TASK_PROGRESS : REC_VIEW_HOME);

    lv_obj_t *pcard = lv_obj_create(scr);
    lv_obj_remove_flag(pcard, LV_OBJ_FLAG_SCROLLABLE);
    lv_obj_set_pos(pcard, 64, 304);
    lv_obj_set_size(pcard, 1312, 460);
    style_elevated_card(pcard, ui->theme, p.card, 68);

    char ps[16];
    snprintf(ps, sizeof(ps), "%u%%", ui->task_pct > 100U ? 100U : ui->task_pct);
    lv_obj_t *lpct = lv_label_create(pcard);
    lv_label_set_text(lpct, ps);
    lv_obj_set_style_text_font(lpct, f_hero, 0);
    lv_obj_set_style_text_color(lpct, lv_color_hex(ui->task_failed ? p.danger : (ui->task_running ? p.accent_text : p.ok)), 0);
    lv_obj_align(lpct, LV_ALIGN_TOP_MID, 0, 56);
    ui->lbl_task_pct = lpct;

    lv_obj_t *bar = lv_bar_create(pcard);
    lv_obj_set_pos(bar, 64, 184);
    lv_obj_set_size(bar, 1184, 36);
    lv_bar_set_range(bar, 0, 100);
    lv_bar_set_value(bar, (int32_t)ui->task_pct, LV_ANIM_OFF);
    lv_obj_set_style_bg_color(bar, lv_color_hex(p.card_inner), LV_PART_MAIN);
    lv_obj_set_style_bg_color(bar, lv_color_hex(ui->task_failed ? p.danger : (ui->task_running ? p.accent : p.ok)), LV_PART_INDICATOR);
    ui->bar_task_prog = bar;

    lv_obj_t *lstg = lv_label_create(pcard);
    lv_label_set_long_mode(lstg, LV_LABEL_LONG_DOT);
    lv_obj_set_size(lstg, 1184, 68);
    lv_obj_set_style_text_align(lstg, LV_TEXT_ALIGN_CENTER, 0);
    lv_label_set_text(lstg, ui->task_stage_text[0] ? ui->task_stage_text : rec_tr(ui->lang, hdr_id));
    lv_obj_set_style_text_font(lstg, f_card, 0);
    lv_obj_set_style_text_color(lstg, lv_color_hex(p.text_main), 0);
    lv_obj_align(lstg, LV_ALIGN_TOP_MID, 0, 276);
    ui->lbl_task_stage = lstg;

    lv_obj_t *lbox = lv_obj_create(scr);
    lv_obj_set_pos(lbox, 64, 804);
    lv_obj_set_size(lbox, 1312, 2012);
    lv_obj_set_scroll_dir(lbox, LV_DIR_VER);
    lv_obj_set_style_radius(lbox, 56, 0);
    lv_obj_set_style_bg_color(lbox, lv_color_hex(0x0E0B0DU), 0);
    lv_obj_set_style_bg_opa(lbox, LV_OPA_COVER, 0);
    lv_obj_set_style_border_width(lbox, 0, 0);
    lv_obj_set_style_pad_all(lbox, 36, 0);

    lv_obj_t *llog = lv_label_create(lbox);
    lv_label_set_long_mode(llog, LV_LABEL_LONG_WRAP);
    lv_obj_set_width(llog, 1220);
    lv_label_set_text(llog, ui->task_log_text);
    lv_obj_set_style_text_font(llog, f_mono, 0);
    lv_obj_set_style_text_color(llog, lv_color_hex(0xEDE6EAU), 0);
    ui->lbl_task_log = llog;
    lv_obj_scroll_to_y(lbox, LV_COORD_MAX, LV_ANIM_OFF);

    if (!ui->task_running) {
        (void)make_pill_btn(scr, ui, 72, 2864, 1296, 156, 78,
                            p.accent, 0xFFFFFFU,
                            rec_tr(ui->lang, REC_STR_REBOOT_NOW),
                            f_card, REC_ACT_REBOOT_SYSTEM);
    }
    return scr;
}

/* === Plain Wipe Menu (`清除缓存` & `格式化 Data`) + Type `"yes"` QWERTY Sheet === */
static lv_obj_t *build_wipe_menu_sheet(rec_ui_ctx_t *ui) {
    rec_palette_t p = get_palette(ui->theme);
    const lv_font_t *f_card = font_or(ui->font_card, LV_FONT_DEFAULT);
    const lv_font_t *f_body = font_or(ui->font_body, LV_FONT_DEFAULT);

    lv_obj_t *sh = NULL;
    lv_obj_t *scr = create_bottom_sheet_screen(ui, 2100, REC_STR_WIPE_TITLE,
                                               REC_ACT_BACK_HOME, REC_VIEW_HOME, &sh);

    lv_obj_t *c1 = lv_button_create(sh);
    lv_obj_set_pos(c1, 48, 172);
    lv_obj_set_size(c1, 1272, 344);
    style_elevated_card(c1, ui->theme, p.card, 68);
    lv_obj_set_user_data(c1, (void *)(uintptr_t)REC_ACT_RUN_LOSSLESS_FSCK);
    lv_obj_add_event_cb(c1, on_action_clicked, LV_EVENT_CLICKED, ui);
    (void)add_sdf_icon(c1, ui, REC_ICON_ROW_MOUNT, 48, 118);

    lv_obj_t *t1 = lv_label_create(c1);
    lv_label_set_text(t1, rec_tr(ui->lang, REC_STR_WIPE_CACHE));
    lv_obj_set_style_text_font(t1, f_card, 0);
    lv_obj_set_style_text_color(t1, lv_color_hex(p.text_main), 0);
    lv_obj_set_pos(t1, 180, 96);

    lv_obj_t *s1 = lv_label_create(c1);
    lv_label_set_text(s1, rec_tr(ui->lang, REC_STR_WIPE_CACHE_SUB));
    lv_obj_set_style_text_font(s1, f_body, 0);
    lv_obj_set_style_text_color(s1, lv_color_hex(p.text_sub), 0);
    lv_obj_set_pos(s1, 180, 176);

    lv_obj_t *c2 = lv_button_create(sh);
    lv_obj_set_pos(c2, 48, 552);
    lv_obj_set_size(c2, 1272, 344);
    style_elevated_card(c2, ui->theme, p.danger_soft, 68);
    lv_obj_set_user_data(c2, (void *)(uintptr_t)REC_ACT_OPEN_WIPE_YES);
    lv_obj_add_event_cb(c2, on_action_clicked, LV_EVENT_CLICKED, ui);
    (void)add_sdf_icon(c2, ui, REC_ICON_TILE_WIPE, 48, 118);

    lv_obj_t *t2 = lv_label_create(c2);
    lv_label_set_text(t2, rec_tr(ui->lang, REC_STR_WIPE_FORMAT_DATA));
    lv_obj_set_style_text_font(t2, f_card, 0);
    lv_obj_set_style_text_color(t2, lv_color_hex(p.danger), 0);
    lv_obj_set_pos(t2, 180, 96);

    lv_obj_t *s2 = lv_label_create(c2);
    lv_label_set_text(s2, rec_tr(ui->lang, REC_STR_WIPE_FORMAT_SUB));
    lv_obj_set_style_text_font(s2, f_body, 0);
    lv_obj_set_style_text_color(s2, lv_color_hex(p.text_main), 0);
    lv_obj_set_pos(s2, 180, 176);

    return scr;
}

static void refresh_wipe_yes_widgets(rec_ui_ctx_t *ui) {
    if (!ui || ui->current_view != REC_VIEW_WIPE_YES) return;
    rec_palette_t p = get_palette(ui->theme);
    int ok = rec_wipe_yes_is_confirmed(&ui->wipe_sm);
    if (ui->lbl_wipe_input) {
        if (ui->wipe_sm.len == 0U) {
            lv_label_set_text((lv_obj_t *)ui->lbl_wipe_input, rec_tr(ui->lang, REC_STR_WIPE_YES_PROMPT));
            lv_obj_set_style_text_color((lv_obj_t *)ui->lbl_wipe_input, lv_color_hex(p.text_sub), 0);
        } else {
            lv_label_set_text((lv_obj_t *)ui->lbl_wipe_input, ui->wipe_sm.buf);
            lv_obj_set_style_text_color((lv_obj_t *)ui->lbl_wipe_input,
                                        lv_color_hex(ok ? p.danger : p.accent_text), 0);
        }
    }
    if (ui->lbl_wipe_hint) {
        lv_label_set_text((lv_obj_t *)ui->lbl_wipe_hint,
                          rec_tr(ui->lang, ok ? REC_STR_WIPE_YES_READY : REC_STR_WIPE_YES_LOCKED));
        lv_obj_set_style_text_color((lv_obj_t *)ui->lbl_wipe_hint,
                                    lv_color_hex(ok ? p.danger : p.text_sub), 0);
    }
    if (ui->btn_wipe_confirm) {
        lv_obj_t *btn = (lv_obj_t *)ui->btn_wipe_confirm;
        lv_obj_set_style_bg_color(btn, lv_color_hex(ok ? p.danger_btn : p.card_inner), 0);
        lv_obj_t *cl = lv_obj_get_child(btn, 0);
        if (cl) {
            lv_obj_set_style_text_color(cl, lv_color_hex(ok ? 0xFFFFFFU : p.text_sub), 0);
        }
    }
}

static void on_wipe_key_clicked(lv_event_t *e) {
    if (lv_event_get_code(e) != LV_EVENT_CLICKED) return;
    lv_obj_t *t = lv_event_get_target_obj(e);
    rec_ui_ctx_t *ui = (rec_ui_ctx_t *)lv_event_get_user_data(e);
    if (!ui || !t) return;
    int code = (int)(intptr_t)lv_obj_get_user_data(t);
    emit_haptic(ui, REC_HAPTIC_CLICK);
    if (code == -1) rec_wipe_yes_backspace(&ui->wipe_sm);
    else if (code == -2) rec_wipe_yes_reset(&ui->wipe_sm);
    else if (code >= 'a' && code <= 'z') (void)rec_wipe_yes_push_char(&ui->wipe_sm, (char)code);
    refresh_wipe_yes_widgets(ui);
}

static void on_wipe_confirm_clicked(lv_event_t *e) {
    if (lv_event_get_code(e) != LV_EVENT_CLICKED) return;
    rec_ui_ctx_t *ui = (rec_ui_ctx_t *)lv_event_get_user_data(e);
    if (!ui) return;
    if (!rec_wipe_yes_is_confirmed(&ui->wipe_sm)) {
        emit_haptic(ui, REC_HAPTIC_CLICK);
        return;
    }
    queue_action(ui, REC_ACT_EXECUTE_WIPE_F2FS, REC_HAPTIC_UNLOCK);
}

static lv_obj_t *build_wipe_yes_sheet(rec_ui_ctx_t *ui) {
    rec_palette_t p = get_palette(ui->theme);
    const lv_font_t *f_card = font_or(ui->font_card, LV_FONT_DEFAULT);
    const lv_font_t *f_body = font_or(ui->font_body, LV_FONT_DEFAULT);

    lv_obj_t *sh = NULL;
    lv_obj_t *scr = create_bottom_sheet_screen(ui, 1980, REC_STR_WIPE_FORMAT_DATA,
                                               REC_ACT_BACK_HOME, REC_VIEW_HOME, &sh);

    /* Prominent Red Irreversible Warning Banner */
    lv_obj_t *wban = lv_obj_create(sh);
    lv_obj_remove_flag(wban, LV_OBJ_FLAG_SCROLLABLE);
    lv_obj_set_pos(wban, 48, 152);
    lv_obj_set_size(wban, 1272, 136);
    style_elevated_card(wban, ui->theme, p.danger_soft, 44);
    lv_obj_set_style_border_width(wban, 2, 0);
    lv_obj_set_style_border_color(wban, lv_color_hex(p.danger), 0);
    lv_obj_set_style_border_opa(wban, 180, 0);
    lv_obj_t *lw = lv_label_create(wban);
    lv_label_set_long_mode(lw, LV_LABEL_LONG_WRAP);
    lv_obj_set_width(lw, 1188);
    lv_obj_set_style_text_align(lw, LV_TEXT_ALIGN_CENTER, 0);
    lv_label_set_text(lw, rec_tr(ui->lang, REC_STR_WIPE_IRREVERSIBLE_WARN));
    lv_obj_set_style_text_font(lw, f_body, 0);
    lv_obj_set_style_text_color(lw, lv_color_hex(p.danger), 0);
    lv_obj_center(lw);

    lv_obj_t *ibox = lv_obj_create(sh);
    lv_obj_remove_flag(ibox, LV_OBJ_FLAG_SCROLLABLE);
    lv_obj_set_pos(ibox, 48, 312);
    lv_obj_set_size(ibox, 824, 132);
    style_elevated_card(ibox, ui->theme, p.card, 44);

    lv_obj_t *lin = lv_label_create(ibox);
    lv_obj_set_style_text_font(lin, f_card, 0);
    lv_obj_center(lin);
    ui->lbl_wipe_input = lin;

    lv_obj_t *b_cfm = lv_button_create(sh);
    lv_obj_set_pos(b_cfm, 896, 312);
    lv_obj_set_size(b_cfm, 424, 132);
    style_elevated_card(b_cfm, ui->theme, p.card_inner, 44);
    lv_obj_add_event_cb(b_cfm, on_wipe_confirm_clicked, LV_EVENT_CLICKED, ui);
    lv_obj_t *l_cfm = lv_label_create(b_cfm);
    lv_label_set_text(l_cfm, rec_tr(ui->lang, REC_STR_WIPE_CONFIRM_BTN));
    lv_obj_set_style_text_font(l_cfm, f_card, 0);
    lv_obj_center(l_cfm);
    ui->btn_wipe_confirm = b_cfm;

    lv_obj_t *l_hint = lv_label_create(sh);
    lv_obj_set_style_text_font(l_hint, f_body, 0);
    lv_obj_align(l_hint, LV_ALIGN_TOP_MID, 0, 468);
    ui->lbl_wipe_hint = l_hint;

    static const char *const kRows[3] = { "qwertyuiop", "asdfghjkl", "zxcvbnm" };
    const int32_t kRowX[3] = { 40, 104, 232 };
    const int32_t kRowY[3] = { 544, 672, 800 };

    for (int r = 0; r < 3; ++r) {
        size_t len = strlen(kRows[r]);
        for (size_t k = 0; k < len; ++k) {
            char ks[2] = { kRows[r][k], '\0' };
            int is_yes_ch = (ks[0] == 'y' || ks[0] == 'e' || ks[0] == 's');
            lv_obj_t *kb = lv_button_create(sh);
            lv_obj_set_pos(kb, kRowX[r] + (int32_t)k * 129, kRowY[r]);
            lv_obj_set_size(kb, 118, 112);
            style_elevated_card(kb, ui->theme, is_yes_ch ? p.accent_soft : p.card, 26);
            lv_obj_set_user_data(kb, (void *)(intptr_t)(unsigned char)ks[0]);
            lv_obj_add_event_cb(kb, on_wipe_key_clicked, LV_EVENT_CLICKED, ui);

            lv_obj_t *kl = lv_label_create(kb);
            lv_label_set_text(kl, ks);
            lv_obj_set_style_text_font(kl, f_card, 0);
            lv_obj_set_style_text_color(kl, lv_color_hex(is_yes_ch ? p.accent_text : p.text_main), 0);
            lv_obj_center(kl);
        }
    }

    lv_obj_t *b_clr = lv_button_create(sh);
    lv_obj_set_pos(b_clr, 40, 800);
    lv_obj_set_size(b_clr, 176, 112);
    style_elevated_card(b_clr, ui->theme, p.card_inner, 26);
    lv_obj_set_user_data(b_clr, (void *)(intptr_t)(-2));
    lv_obj_add_event_cb(b_clr, on_wipe_key_clicked, LV_EVENT_CLICKED, ui);
    lv_obj_t *l_clr = lv_label_create(b_clr);
    lv_label_set_text(l_clr, rec_tr(ui->lang, REC_STR_KEY_CLEAR));
    lv_obj_set_style_text_font(l_clr, f_body, 0);
    lv_obj_set_style_text_color(l_clr, lv_color_hex(p.text_main), 0);
    lv_obj_center(l_clr);

    lv_obj_t *b_del = lv_button_create(sh);
    lv_obj_set_pos(b_del, 1148, 800);
    lv_obj_set_size(b_del, 180, 112);
    style_elevated_card(b_del, ui->theme, p.card_inner, 26);
    lv_obj_set_user_data(b_del, (void *)(intptr_t)(-1));
    lv_obj_add_event_cb(b_del, on_wipe_key_clicked, LV_EVENT_CLICKED, ui);
    lv_obj_t *l_del = lv_label_create(b_del);
    lv_label_set_text(l_del, rec_tr(ui->lang, REC_STR_KEY_DEL));
    lv_obj_set_style_text_font(l_del, f_body, 0);
    lv_obj_set_style_text_color(l_del, lv_color_hex(p.text_main), 0);
    lv_obj_center(l_del);

    refresh_wipe_yes_widgets(ui);
    return scr;
}

/* === Full-Screen Humanized Shell Terminal (`REC_VIEW_TERMINAL`) === */
static void refresh_terminal_widgets(rec_ui_ctx_t *ui) {
    if (!ui || ui->current_view != REC_VIEW_TERMINAL) return;
    if (ui->lbl_term_cwd) {
        lv_label_set_text((lv_obj_t *)ui->lbl_term_cwd, ui->terminal.cwd);
    }
    if (ui->lbl_term_out) {
        lv_label_set_text((lv_obj_t *)ui->lbl_term_out, ui->terminal.out_buf);
        if (ui->box_term_scroll) {
            lv_obj_scroll_to_y((lv_obj_t *)ui->box_term_scroll, LV_COORD_MAX, LV_ANIM_OFF);
        }
    }
    if (ui->lbl_term_cmd) {
        char line[320];
        size_t cur = ui->terminal.cursor_pos <= ui->terminal.cmd_len
                         ? ui->terminal.cursor_pos
                         : ui->terminal.cmd_len;
        snprintf(line, sizeof(line), "root@paeoniaos# %.*s|%s",
                 (int)cur, ui->terminal.cmd_buf,
                 ui->terminal.cmd_buf + cur);
        lv_label_set_text((lv_obj_t *)ui->lbl_term_cmd, line);
    }
}

enum {
    TERM_K_BACKSPACE = -1,
    TERM_K_CLEAR_IN  = -2,
    TERM_K_ENTER     = -3,
    TERM_K_CLEAR_OUT = -4,
    TERM_K_ESC       = -10,
    TERM_K_TAB       = -11,
    TERM_K_CTRL      = -12,
    TERM_K_UP        = -13,
    TERM_K_DOWN      = -14,
    TERM_K_LEFT      = -15,
    TERM_K_RIGHT     = -16,
    TERM_K_SHIFT     = -17,
    TERM_K_SYM       = -18,
    TERM_K_KB_SHORT  = -20,
    TERM_K_KB_TALL   = -21
};

static void on_term_key_clicked(lv_event_t *e) {
    if (lv_event_get_code(e) != LV_EVENT_CLICKED) return;
    lv_obj_t *t = lv_event_get_target_obj(e);
    rec_ui_ctx_t *ui = (rec_ui_ctx_t *)lv_event_get_user_data(e);
    if (!ui || !t) return;
    int code = (int)(intptr_t)lv_obj_get_user_data(t);
    emit_haptic(ui, REC_HAPTIC_CLICK);

    switch (code) {
        case TERM_K_BACKSPACE: rec_term_input_backspace(&ui->terminal); break;
        case TERM_K_CLEAR_IN:  rec_term_input_clear(&ui->terminal);     break;
        case TERM_K_ENTER:     (void)rec_term_execute(&ui->terminal, NULL); break;
        case TERM_K_CLEAR_OUT: rec_term_clear_output(&ui->terminal);    break;
        case TERM_K_ESC:       rec_term_handle_esc(&ui->terminal);      break;
        case TERM_K_TAB:       (void)rec_term_tab_complete(&ui->terminal); break;
        case TERM_K_CTRL:
            ui->terminal.ctrl_armed = !ui->terminal.ctrl_armed;
            rec_ui_show_view(ui, REC_VIEW_TERMINAL);
            return;
        case TERM_K_UP:        rec_term_history_step(&ui->terminal, -1); break;
        case TERM_K_DOWN:      rec_term_history_step(&ui->terminal, +1); break;
        case TERM_K_LEFT:      rec_term_cursor_move(&ui->terminal, -1);  break;
        case TERM_K_RIGHT:     rec_term_cursor_move(&ui->terminal, +1);  break;
        case TERM_K_SHIFT:
            if (ui->term_sym_mode) ui->term_sym_mode = 0;
            else ui->term_shift_mode = !ui->term_shift_mode;
            rec_ui_show_view(ui, REC_VIEW_TERMINAL);
            return;
        case TERM_K_SYM:
            ui->term_sym_mode = !ui->term_sym_mode;
            rec_ui_show_view(ui, REC_VIEW_TERMINAL);
            return;
        case TERM_K_KB_SHORT:
            if (ui->term_kb_height_lvl > 0U) {
                ui->term_kb_height_lvl--;
                rec_ui_show_view(ui, REC_VIEW_TERMINAL);
            }
            return;
        case TERM_K_KB_TALL:
            if (ui->term_kb_height_lvl < 2U) {
                ui->term_kb_height_lvl++;
                rec_ui_show_view(ui, REC_VIEW_TERMINAL);
            }
            return;
        default:
            if (code >= 0x20 && code <= 0x7E) {
                int was_ctrl = ui->terminal.ctrl_armed;
                (void)rec_term_input_push_char(&ui->terminal, (char)code);
                if (was_ctrl) {
                    rec_ui_show_view(ui, REC_VIEW_TERMINAL);
                    return;
                }
            }
            break;
    }
    refresh_terminal_widgets(ui);
}

static void style_key_press_feedback(lv_obj_t *btn, rec_ui_theme_t theme, uint32_t pressed_hex) {
    lv_obj_set_style_bg_color(btn, lv_color_hex(pressed_hex), LV_STATE_PRESSED);
    lv_obj_set_style_bg_opa(btn, LV_OPA_COVER, LV_STATE_PRESSED);
    if (theme == REC_THEME_OLED_DARK) {
        lv_obj_set_style_border_color(btn, lv_color_hex(0xF38FA3U), LV_STATE_PRESSED);
        lv_obj_set_style_border_opa(btn, 140, LV_STATE_PRESSED);
    }
}

static lv_obj_t *build_terminal_screen(rec_ui_ctx_t *ui) {
    rec_palette_t p = get_palette(ui->theme);
    const lv_font_t *f_card = font_or(ui->font_card, LV_FONT_DEFAULT);
    const lv_font_t *f_body = font_or(ui->font_body, LV_FONT_DEFAULT);
    const lv_font_t *f_mono = font_or(ui->font_mono, LV_FONT_DEFAULT);

    lv_obj_t *scr = create_fullscreen_subpage(ui, rec_tr(ui->lang, REC_STR_TERM_TITLE),
                                              REC_ACT_BACK_HOME, REC_VIEW_HOME);

    /* Header Controls (`Y = 178..264`): CWD Pill + Adjustable Keyboard Height (`- | 紧凑/标准/加高 | +`) + Clear */
    lv_obj_t *cwd_pill = lv_obj_create(scr);
    lv_obj_remove_flag(cwd_pill, LV_OBJ_FLAG_SCROLLABLE);
    lv_obj_set_pos(cwd_pill, 310, 178);
    lv_obj_set_size(cwd_pill, 408, 86);
    style_elevated_card(cwd_pill, ui->theme, p.card, 43);
    lv_obj_t *lcwd = lv_label_create(cwd_pill);
    lv_label_set_long_mode(lcwd, LV_LABEL_LONG_DOT);
    lv_obj_set_size(lcwd, 356, 44);
    lv_obj_set_style_text_font(lcwd, f_mono, 0);
    lv_obj_set_style_text_color(lcwd, lv_color_hex(p.accent_text), 0);
    lv_obj_center(lcwd);
    ui->lbl_term_cwd = lcwd;

    uint8_t h_lvl = ui->term_kb_height_lvl > 2U ? 1U : ui->term_kb_height_lvl;
    static const rec_str_id_t kHeightIds[3] = {
        REC_STR_TERM_KB_COMPACT, REC_STR_TERM_KB_STANDARD, REC_STR_TERM_KB_TALL
    };

    lv_obj_t *hbar = lv_obj_create(scr);
    lv_obj_remove_flag(hbar, LV_OBJ_FLAG_SCROLLABLE);
    lv_obj_set_pos(hbar, 736, 178);
    lv_obj_set_size(hbar, 416, 86);
    style_elevated_card(hbar, ui->theme, p.card, 43);

    lv_obj_t *b_hmin = lv_button_create(hbar);
    lv_obj_set_pos(b_hmin, 10, 9);
    lv_obj_set_size(b_hmin, 100, 68);
    lv_obj_set_ext_click_area(b_hmin, 10);
    style_elevated_card(b_hmin, ui->theme, h_lvl > 0U ? p.card_inner : p.card, 34);
    style_key_press_feedback(b_hmin, ui->theme, p.accent_soft);
    lv_obj_set_user_data(b_hmin, (void *)(intptr_t)TERM_K_KB_SHORT);
    lv_obj_add_event_cb(b_hmin, on_term_key_clicked, LV_EVENT_CLICKED, ui);
    lv_obj_t *l_hmin = lv_label_create(b_hmin);
    lv_label_set_text(l_hmin, "-");
    lv_obj_set_style_text_font(l_hmin, f_card, 0);
    lv_obj_set_style_text_color(l_hmin, lv_color_hex(h_lvl > 0U ? p.text_main : p.text_sub), 0);
    lv_obj_center(l_hmin);

    lv_obj_t *l_hlvl = lv_label_create(hbar);
    lv_label_set_text(l_hlvl, rec_tr(ui->lang, kHeightIds[h_lvl]));
    lv_obj_set_style_text_font(l_hlvl, f_body, 0);
    lv_obj_set_style_text_color(l_hlvl, lv_color_hex(p.accent_text), 0);
    lv_obj_center(l_hlvl);

    lv_obj_t *b_hmax = lv_button_create(hbar);
    lv_obj_set_pos(b_hmax, 306, 9);
    lv_obj_set_size(b_hmax, 100, 68);
    lv_obj_set_ext_click_area(b_hmax, 10);
    style_elevated_card(b_hmax, ui->theme, h_lvl < 2U ? p.card_inner : p.card, 34);
    style_key_press_feedback(b_hmax, ui->theme, p.accent_soft);
    lv_obj_set_user_data(b_hmax, (void *)(intptr_t)TERM_K_KB_TALL);
    lv_obj_add_event_cb(b_hmax, on_term_key_clicked, LV_EVENT_CLICKED, ui);
    lv_obj_t *l_hmax = lv_label_create(b_hmax);
    lv_label_set_text(l_hmax, "+");
    lv_obj_set_style_text_font(l_hmax, f_card, 0);
    lv_obj_set_style_text_color(l_hmax, lv_color_hex(h_lvl < 2U ? p.text_main : p.text_sub), 0);
    lv_obj_center(l_hmax);

    lv_obj_t *b_clr_out = lv_button_create(scr);
    lv_obj_set_pos(b_clr_out, 1170, 178);
    lv_obj_set_size(b_clr_out, 214, 86);
    style_elevated_card(b_clr_out, ui->theme, p.card, 43);
    style_key_press_feedback(b_clr_out, ui->theme, p.accent_soft);
    lv_obj_set_user_data(b_clr_out, (void *)(intptr_t)TERM_K_CLEAR_OUT);
    lv_obj_add_event_cb(b_clr_out, on_term_key_clicked, LV_EVENT_CLICKED, ui);
    lv_obj_t *l_clr_out = lv_label_create(b_clr_out);
    lv_label_set_text(l_clr_out, rec_tr(ui->lang, REC_STR_TERM_CLEAR));
    lv_obj_set_style_text_font(l_clr_out, f_body, 0);
    lv_obj_set_style_text_color(l_clr_out, lv_color_hex(p.text_main), 0);
    lv_obj_center(l_clr_out);

    /* Adjustable Normal-IME Horizontal Keycap Geometry (anchored cleanly at `Y = 3020`):
     *   Compact  (0): `130x92`  keycaps (wide landscape IME, giant console)
     *   Standard (1): `130x108` keycaps (classic HarmonyOS IME horizontal rectangle)
     *   Tall     (2): `130x126` keycaps (comfortable square-wide keys, never skinny vertical towers!) */
    static const int32_t kSpecH[3] = {  82,  92, 104 };
    static const int32_t kNumH[3]  = {  86,  98, 114 };
    static const int32_t kKeyH[3]  = {  92, 108, 126 };
    static const int32_t kBotH[3]  = {  96, 112, 130 };
    static const int32_t kGapY[3]  = {  12,  14,  16 };

    int32_t spec_h = kSpecH[h_lvl];
    int32_t num_h  = kNumH[h_lvl];
    int32_t key_h  = kKeyH[h_lvl];
    int32_t bot_h  = kBotH[h_lvl];
    int32_t gap_y  = kGapY[h_lvl];

    int32_t y5 = 3020 - bot_h;
    int32_t y4 = y5 - gap_y - key_h;
    int32_t y3 = y4 - gap_y - key_h;
    int32_t y2 = y3 - gap_y - key_h;
    int32_t y1 = y2 - gap_y - num_h;
    int32_t y0 = y1 - gap_y - spec_h;
    int32_t in_h = 98;
    int32_t in_y = y0 - 16 - in_h;
    int32_t vp_y = 286;
    int32_t vp_h = in_y - 16 - vp_y;
    if (vp_h < 600) vp_h = 600;

    /* Upper Dark Monospace Auto-Scrolling Console (dynamically adapts to keyboard height!) */
    lv_obj_t *vp = lv_obj_create(scr);
    lv_obj_set_pos(vp, 40, vp_y);
    lv_obj_set_size(vp, 1360, vp_h);
    lv_obj_set_scroll_dir(vp, LV_DIR_VER);
    lv_obj_set_style_radius(vp, 48, 0);
    lv_obj_set_style_bg_color(vp, lv_color_hex(0x0E0B0DU), 0);
    lv_obj_set_style_bg_opa(vp, LV_OPA_COVER, 0);
    lv_obj_set_style_border_width(vp, 1, 0);
    lv_obj_set_style_border_color(vp, lv_color_hex(0xFFFFFFU), 0);
    lv_obj_set_style_border_opa(vp, 18, 0);
    lv_obj_set_style_pad_all(vp, 28, 0);
    ui->box_term_scroll = vp;

    lv_obj_t *lout = lv_label_create(vp);
    lv_label_set_long_mode(lout, LV_LABEL_LONG_WRAP);
    lv_obj_set_width(lout, 1288);
    lv_obj_set_style_text_font(lout, f_mono, 0);
    lv_obj_set_style_text_color(lout, lv_color_hex(0xEDE6EAU), 0);
    ui->lbl_term_out = lout;

    /* Live Prompt Input Bar */
    lv_obj_t *ibar = lv_obj_create(scr);
    lv_obj_remove_flag(ibar, LV_OBJ_FLAG_SCROLLABLE);
    lv_obj_set_pos(ibar, 40, in_y);
    lv_obj_set_size(ibar, 1360, in_h);
    style_elevated_card(ibar, ui->theme, p.card, 44);

    lv_obj_t *lcmd = lv_label_create(ibar);
    lv_label_set_long_mode(lcmd, LV_LABEL_LONG_DOT);
    lv_obj_set_size(lcmd, 1280, 46);
    lv_obj_set_style_text_font(lcmd, f_mono, 0);
    lv_obj_set_style_text_color(lcmd, lv_color_hex(p.text_main), 0);
    lv_obj_align(lcmd, LV_ALIGN_LEFT_MID, 36, 0);
    ui->lbl_term_cmd = lcmd;

    /* Row 0: Ergonomic 9-Key Terminal Shortcut Bar */
    static const struct {
        const char *lbl;
        int code;
    } kSpecBar[9] = {
        { "ESC",            TERM_K_ESC },
        { "TAB",            TERM_K_TAB },
        { "CTRL",           TERM_K_CTRL },
        { "\xE2\x86\x91",   TERM_K_UP },
        { "\xE2\x86\x93",   TERM_K_DOWN },
        { "\xE2\x86\x90",   TERM_K_LEFT },
        { "\xE2\x86\x92",   TERM_K_RIGHT },
        { "/",              '/' },
        { "-",              '-' }
    };
    for (int i = 0; i < 9; ++i) {
        int armed = (kSpecBar[i].code == TERM_K_CTRL && ui->terminal.ctrl_armed);
        lv_obj_t *sb = lv_button_create(scr);
        lv_obj_set_pos(sb, 20 + i * 157, y0);
        lv_obj_set_size(sb, 144, spec_h);
        lv_obj_set_ext_click_area(sb, 6);
        style_elevated_card(sb, ui->theme, armed ? p.accent : p.card_inner, 24);
        style_key_press_feedback(sb, ui->theme, p.accent_soft);
        if (armed) lv_obj_set_style_border_width(sb, 0, 0);
        lv_obj_set_user_data(sb, (void *)(intptr_t)kSpecBar[i].code);
        lv_obj_add_event_cb(sb, on_term_key_clicked, LV_EVENT_CLICKED, ui);

        lv_obj_t *sl = lv_label_create(sb);
        lv_label_set_text(sl, kSpecBar[i].lbl);
        lv_obj_set_style_text_font(sl, (i >= 3) ? f_card : f_mono, 0);
        lv_obj_set_style_text_color(sl, lv_color_hex(armed ? 0xFFFFFFU : p.accent_text), 0);
        lv_obj_center(sl);
    }

    const char *row1_src = ui->term_sym_mode ? "!@#$%^&*()" : "1234567890";
    const char *row2_src = ui->term_sym_mode ? "~`\"':;<>?=" : "qwertyuiop";
    const char *row3_src = ui->term_sym_mode ? "+[]{}\\|_*" : "asdfghjkl";
    const char *row4_src = ui->term_sym_mode ? ",.;:$=&"    : "zxcvbnm";

    /* Row 1 (`1..0` / symbols) */
    for (int k = 0; k < 10; ++k) {
        char ch = row1_src[k];
        char ks[2] = { ch, '\0' };
        lv_obj_t *kb = lv_button_create(scr);
        lv_obj_set_pos(kb, 20 + k * 141, y1);
        lv_obj_set_size(kb, 130, num_h);
        lv_obj_set_ext_click_area(kb, 5);
        style_elevated_card(kb, ui->theme, p.card, 24);
        style_key_press_feedback(kb, ui->theme, p.accent_soft);
        lv_obj_set_user_data(kb, (void *)(intptr_t)(unsigned char)ch);
        lv_obj_add_event_cb(kb, on_term_key_clicked, LV_EVENT_CLICKED, ui);

        lv_obj_t *kl = lv_label_create(kb);
        lv_label_set_text(kl, ks);
        lv_obj_set_style_text_font(kl, f_card, 0);
        lv_obj_set_style_text_color(kl, lv_color_hex(p.text_main), 0);
        lv_obj_center(kl);
    }

    /* Row 2 (`qwertyuiop`) */
    for (int k = 0; k < 10; ++k) {
        char ch = row2_src[k];
        if (!ui->term_sym_mode && ui->term_shift_mode && ch >= 'a' && ch <= 'z') {
            ch = (char)(ch - 'a' + 'A');
        }
        char ks[2] = { ch, '\0' };
        lv_obj_t *kb = lv_button_create(scr);
        lv_obj_set_pos(kb, 20 + k * 141, y2);
        lv_obj_set_size(kb, 130, key_h);
        lv_obj_set_ext_click_area(kb, 5);
        style_elevated_card(kb, ui->theme, p.card, 26);
        style_key_press_feedback(kb, ui->theme, p.accent_soft);
        lv_obj_set_user_data(kb, (void *)(intptr_t)(unsigned char)ch);
        lv_obj_add_event_cb(kb, on_term_key_clicked, LV_EVENT_CLICKED, ui);

        lv_obj_t *kl = lv_label_create(kb);
        lv_label_set_text(kl, ks);
        lv_obj_set_style_text_font(kl, f_card, 0);
        lv_obj_set_style_text_color(kl, lv_color_hex(p.text_main), 0);
        lv_obj_center(kl);
    }

    /* Row 3 (`asdfghjkl`, 9 wide keys centered) */
    for (int k = 0; k < 9; ++k) {
        char ch = row3_src[k];
        if (!ui->term_sym_mode && ui->term_shift_mode && ch >= 'a' && ch <= 'z') {
            ch = (char)(ch - 'a' + 'A');
        }
        char ks[2] = { ch, '\0' };
        lv_obj_t *kb = lv_button_create(scr);
        lv_obj_set_pos(kb, 64 + k * 147, y3);
        lv_obj_set_size(kb, 136, key_h);
        lv_obj_set_ext_click_area(kb, 5);
        style_elevated_card(kb, ui->theme, p.card, 26);
        style_key_press_feedback(kb, ui->theme, p.accent_soft);
        lv_obj_set_user_data(kb, (void *)(intptr_t)(unsigned char)ch);
        lv_obj_add_event_cb(kb, on_term_key_clicked, LV_EVENT_CLICKED, ui);

        lv_obj_t *kl = lv_label_create(kb);
        lv_label_set_text(kl, ks);
        lv_obj_set_style_text_font(kl, f_card, 0);
        lv_obj_set_style_text_color(kl, lv_color_hex(p.text_main), 0);
        lv_obj_center(kl);
    }

    /* Row 4 (`Shift`/`|` + 7 keys + wide `DEL`) */
    lv_obj_t *b_shf = lv_button_create(scr);
    lv_obj_set_pos(b_shf, 20, y4);
    lv_obj_set_size(b_shf, 178, key_h);
    lv_obj_set_ext_click_area(b_shf, 5);
    style_elevated_card(b_shf, ui->theme, (!ui->term_sym_mode && ui->term_shift_mode) ? p.accent : p.card_inner, 26);
    style_key_press_feedback(b_shf, ui->theme, p.accent_soft);
    lv_obj_set_user_data(b_shf, (void *)(intptr_t)(ui->term_sym_mode ? (int)'|' : (int)TERM_K_SHIFT));
    lv_obj_add_event_cb(b_shf, on_term_key_clicked, LV_EVENT_CLICKED, ui);
    lv_obj_t *l_shf = lv_label_create(b_shf);
    lv_label_set_text(l_shf, ui->term_sym_mode ? "|" : "Shift");
    lv_obj_set_style_text_font(l_shf, ui->term_sym_mode ? f_card : f_body, 0);
    lv_obj_set_style_text_color(l_shf, lv_color_hex((!ui->term_sym_mode && ui->term_shift_mode) ? 0xFFFFFFU : p.text_main), 0);
    lv_obj_center(l_shf);

    for (int k = 0; k < 7; ++k) {
        char ch = row4_src[k];
        if (!ui->term_sym_mode && ui->term_shift_mode && ch >= 'a' && ch <= 'z') {
            ch = (char)(ch - 'a' + 'A');
        }
        char ks[2] = { ch, '\0' };
        lv_obj_t *kb = lv_button_create(scr);
        lv_obj_set_pos(kb, 212 + k * 147, y4);
        lv_obj_set_size(kb, 136, key_h);
        lv_obj_set_ext_click_area(kb, 5);
        style_elevated_card(kb, ui->theme, p.card, 26);
        style_key_press_feedback(kb, ui->theme, p.accent_soft);
        lv_obj_set_user_data(kb, (void *)(intptr_t)(unsigned char)ch);
        lv_obj_add_event_cb(kb, on_term_key_clicked, LV_EVENT_CLICKED, ui);

        lv_obj_t *kl = lv_label_create(kb);
        lv_label_set_text(kl, ks);
        lv_obj_set_style_text_font(kl, f_card, 0);
        lv_obj_set_style_text_color(kl, lv_color_hex(p.text_main), 0);
        lv_obj_center(kl);
    }

    lv_obj_t *b_del = lv_button_create(scr);
    lv_obj_set_pos(b_del, 1242, y4);
    lv_obj_set_size(b_del, 178, key_h);
    lv_obj_set_ext_click_area(b_del, 5);
    style_elevated_card(b_del, ui->theme, p.card_inner, 26);
    style_key_press_feedback(b_del, ui->theme, p.accent_soft);
    lv_obj_set_user_data(b_del, (void *)(intptr_t)TERM_K_BACKSPACE);
    lv_obj_add_event_cb(b_del, on_term_key_clicked, LV_EVENT_CLICKED, ui);
    lv_obj_t *l_del = lv_label_create(b_del);
    lv_label_set_text(l_del, rec_tr(ui->lang, REC_STR_KEY_DEL));
    lv_obj_set_style_text_font(l_del, f_body, 0);
    lv_obj_set_style_text_color(l_del, lv_color_hex(p.text_main), 0);
    lv_obj_center(l_del);

    /* Row 5: Bottom Action Row (`?123/ABC` | `.` | `Space` | `Clear` | `Enter`) */
    lv_obj_t *b_sym = lv_button_create(scr);
    lv_obj_set_pos(b_sym, 20, y5);
    lv_obj_set_size(b_sym, 206, bot_h);
    style_elevated_card(b_sym, ui->theme, ui->term_sym_mode ? p.accent : p.card_inner, 32);
    style_key_press_feedback(b_sym, ui->theme, p.accent_soft);
    lv_obj_set_user_data(b_sym, (void *)(intptr_t)TERM_K_SYM);
    lv_obj_add_event_cb(b_sym, on_term_key_clicked, LV_EVENT_CLICKED, ui);
    lv_obj_t *l_sym = lv_label_create(b_sym);
    lv_label_set_text(l_sym, ui->term_sym_mode ? "ABC" : "?123");
    lv_obj_set_style_text_font(l_sym, f_body, 0);
    lv_obj_set_style_text_color(l_sym, lv_color_hex(ui->term_sym_mode ? 0xFFFFFFU : p.text_main), 0);
    lv_obj_center(l_sym);

    lv_obj_t *b_dot = lv_button_create(scr);
    lv_obj_set_pos(b_dot, 240, y5);
    lv_obj_set_size(b_dot, 128, bot_h);
    style_elevated_card(b_dot, ui->theme, p.card, 32);
    style_key_press_feedback(b_dot, ui->theme, p.accent_soft);
    lv_obj_set_user_data(b_dot, (void *)(intptr_t)(unsigned char)(ui->term_sym_mode ? '_' : '.'));
    lv_obj_add_event_cb(b_dot, on_term_key_clicked, LV_EVENT_CLICKED, ui);
    lv_obj_t *l_dot = lv_label_create(b_dot);
    lv_label_set_text(l_dot, ui->term_sym_mode ? "_" : ".");
    lv_obj_set_style_text_font(l_dot, f_card, 0);
    lv_obj_set_style_text_color(l_dot, lv_color_hex(p.text_main), 0);
    lv_obj_center(l_dot);

    lv_obj_t *b_spc = lv_button_create(scr);
    lv_obj_set_pos(b_spc, 382, y5);
    lv_obj_set_size(b_spc, 496, bot_h);
    style_elevated_card(b_spc, ui->theme, p.card, 32);
    style_key_press_feedback(b_spc, ui->theme, p.accent_soft);
    lv_obj_set_user_data(b_spc, (void *)(intptr_t)' ');
    lv_obj_add_event_cb(b_spc, on_term_key_clicked, LV_EVENT_CLICKED, ui);
    lv_obj_t *l_spc = lv_label_create(b_spc);
    lv_label_set_text(l_spc, rec_tr(ui->lang, REC_STR_TERM_SPACE));
    lv_obj_set_style_text_font(l_spc, f_body, 0);
    lv_obj_set_style_text_color(l_spc, lv_color_hex(p.text_sub), 0);
    lv_obj_center(l_spc);

    lv_obj_t *b_clin = lv_button_create(scr);
    lv_obj_set_pos(b_clin, 892, y5);
    lv_obj_set_size(b_clin, 206, bot_h);
    style_elevated_card(b_clin, ui->theme, p.card_inner, 32);
    style_key_press_feedback(b_clin, ui->theme, p.accent_soft);
    lv_obj_set_user_data(b_clin, (void *)(intptr_t)TERM_K_CLEAR_IN);
    lv_obj_add_event_cb(b_clin, on_term_key_clicked, LV_EVENT_CLICKED, ui);
    lv_obj_t *l_clin = lv_label_create(b_clin);
    lv_label_set_text(l_clin, rec_tr(ui->lang, REC_STR_KEY_CLEAR));
    lv_obj_set_style_text_font(l_clin, f_body, 0);
    lv_obj_set_style_text_color(l_clin, lv_color_hex(p.text_main), 0);
    lv_obj_center(l_clin);

    lv_obj_t *b_ent = lv_button_create(scr);
    lv_obj_set_pos(b_ent, 1112, y5);
    lv_obj_set_size(b_ent, 308, bot_h);
    style_elevated_card(b_ent, ui->theme, p.accent, 32);
    lv_obj_set_style_border_width(b_ent, 0, 0);
    lv_obj_set_user_data(b_ent, (void *)(intptr_t)TERM_K_ENTER);
    lv_obj_add_event_cb(b_ent, on_term_key_clicked, LV_EVENT_CLICKED, ui);
    lv_obj_t *l_ent = lv_label_create(b_ent);
    lv_label_set_text(l_ent, rec_tr(ui->lang, REC_STR_TERM_ENTER));
    lv_obj_set_style_text_font(l_ent, f_card, 0);
    lv_obj_set_style_text_color(l_ent, lv_color_hex(0xFFFFFFU), 0);
    lv_obj_center(l_ent);

    refresh_terminal_widgets(ui);
    return scr;
}

/* === Refined Settings Page + 6-Option Screen Timeout Radio Modal === */
static rec_str_id_t sleep_timeout_label_id(uint32_t ms) {
    switch (ms) {
        case 15000U:  return REC_STR_SLEEP_15S;
        case 30000U:  return REC_STR_SLEEP_30S;
        case 60000U:  return REC_STR_SLEEP_1M;
        case 120000U: return REC_STR_SLEEP_2M;
        case 300000U: return REC_STR_SLEEP_5M;
        default:      return REC_STR_SLEEP_NEVER;
    }
}

static void on_vib_switch_clicked(lv_event_t *e) {
    if (lv_event_get_code(e) != LV_EVENT_CLICKED) return;
    rec_ui_ctx_t *ui = (rec_ui_ctx_t *)lv_event_get_user_data(e);
    if (!ui) return;
    ui->haptics_enabled = !ui->haptics_enabled;
    ui->pending_action = REC_ACT_APPLY_SETTINGS_HW;
    if (ui->haptics_enabled) emit_haptic(ui, REC_HAPTIC_TOGGLE);
    rec_ui_show_view(ui, REC_VIEW_SETTINGS);
}

static void refresh_vib_tick_dots(rec_ui_ctx_t *ui) {
    if (!ui) return;
    rec_palette_t p = get_palette(ui->theme);
    for (int t = 0; t < 10; ++t) {
        lv_obj_t *tk = (lv_obj_t *)ui->vib_tick_dots[t];
        if (!tk) continue;
        int lit = ui->haptics_enabled && ((t + 1) * 10 <= (int)ui->haptic_strength_pct);
        lv_obj_set_style_bg_color(tk, lv_color_hex(lit ? p.accent : p.text_sub), 0);
        lv_obj_set_style_bg_opa(tk, lit ? 255 : 96, 0);
    }
}

static void on_vib_slider_event(lv_event_t *e) {
    lv_event_code_t code = lv_event_get_code(e);
    lv_obj_t *sl = lv_event_get_target_obj(e);
    rec_ui_ctx_t *ui = (rec_ui_ctx_t *)lv_event_get_user_data(e);
    if (!ui || !sl) return;

    int raw_v = (int)lv_slider_get_value(sl);
    uint8_t snapped = snap_vib_10pct(raw_v);
    uint8_t prev = ui->haptic_strength_pct;
    if ((code == LV_EVENT_VALUE_CHANGED || code == LV_EVENT_RELEASED) && (int)snapped != raw_v) {
        lv_slider_set_value(sl, snapped, LV_ANIM_OFF);
    }
    ui->haptic_strength_pct = snapped;
    if (ui->lbl_set_vib_val) {
        char vs[16];
        snprintf(vs, sizeof(vs), "%u%%", (unsigned)snapped);
        lv_label_set_text((lv_obj_t *)ui->lbl_set_vib_val, vs);
    }
    refresh_vib_tick_dots(ui);
    if (snapped != prev || code == LV_EVENT_RELEASED) {
        /* Sync new strength to CS40L26A first, then play crisp live test pulse! */
        ui->vib_test_pulse_pending = 1;
        ui->pending_action = REC_ACT_APPLY_SETTINGS_HW;
    }
}

static void on_auto_bri_clicked(lv_event_t *e) {
    if (lv_event_get_code(e) != LV_EVENT_CLICKED) return;
    rec_ui_ctx_t *ui = (rec_ui_ctx_t *)lv_event_get_user_data(e);
    if (!ui) return;
    ui->auto_brightness = !ui->auto_brightness;
    emit_haptic(ui, REC_HAPTIC_TOGGLE);
    ui->pending_action = REC_ACT_APPLY_SETTINGS_HW;
    rec_ui_show_view(ui, REC_VIEW_SETTINGS);
}

static void on_bri_slider_event(lv_event_t *e) {
    lv_event_code_t code = lv_event_get_code(e);
    lv_obj_t *sl = lv_event_get_target_obj(e);
    rec_ui_ctx_t *ui = (rec_ui_ctx_t *)lv_event_get_user_data(e);
    if (!ui || !sl) return;

    int val = (int)lv_slider_get_value(sl);
    if (val < 5) val = 5;
    if (val > 100) val = 100;
    ui->brightness_pct = (uint8_t)val;
    ui->screen_guard.saved_brightness_pct = ui->brightness_pct;
    if (ui->auto_brightness) {
        ui->auto_brightness = 0;
        if (ui->sw_set_auto_bri) {
            lv_obj_remove_state((lv_obj_t *)ui->sw_set_auto_bri, LV_STATE_CHECKED);
        }
    }
    if (ui->lbl_set_bri_val) {
        char bs[16];
        snprintf(bs, sizeof(bs), "%u%%", (unsigned)ui->brightness_pct);
        lv_label_set_text((lv_obj_t *)ui->lbl_set_bri_val, bs);
    }
    if (code == LV_EVENT_VALUE_CHANGED || code == LV_EVENT_RELEASED) {
        ui->pending_action = REC_ACT_APPLY_SETTINGS_HW;
    }
}

static lv_obj_t *build_settings_screen(rec_ui_ctx_t *ui) {
    rec_palette_t p = get_palette(ui->theme);
    const lv_font_t *f_card = font_or(ui->font_card, LV_FONT_DEFAULT);
    const lv_font_t *f_body = font_or(ui->font_body, LV_FONT_DEFAULT);
    const lv_font_t *f_mono = font_or(ui->font_mono, LV_FONT_DEFAULT);

    lv_obj_t *scr = create_fullscreen_subpage(ui, rec_tr(ui->lang, REC_STR_SET_TITLE),
                                              REC_ACT_BACK_HOME, REC_VIEW_HOME);

    /* 1. Vibration + 10%-Step Magnetic Snap Slider (`Y = 304..792`) */
    lv_obj_t *vcard = lv_obj_create(scr);
    lv_obj_remove_flag(vcard, LV_OBJ_FLAG_SCROLLABLE);
    lv_obj_set_pos(vcard, 56, 304);
    lv_obj_set_size(vcard, 1328, 488);
    style_elevated_card(vcard, ui->theme, p.card, 72);

    lv_obj_t *v_hit = lv_button_create(vcard);
    lv_obj_set_pos(v_hit, 0, 0);
    lv_obj_set_size(v_hit, 1328, 200);
    lv_obj_set_style_bg_opa(v_hit, LV_OPA_TRANSP, 0);
    lv_obj_set_style_border_width(v_hit, 0, 0);
    lv_obj_set_style_shadow_width(v_hit, 0, 0);
    lv_obj_set_style_pad_all(v_hit, 0, 0);
    lv_obj_add_event_cb(v_hit, on_vib_switch_clicked, LV_EVENT_CLICKED, ui);

    lv_obj_t *lvt = lv_label_create(v_hit);
    lv_label_set_text(lvt, rec_tr(ui->lang, REC_STR_SET_VIB_TITLE));
    lv_obj_set_style_text_font(lvt, f_card, 0);
    lv_obj_set_style_text_color(lvt, lv_color_hex(p.text_main), 0);
    lv_obj_align(lvt, LV_ALIGN_LEFT_MID, 48, 0);

    lv_obj_t *vsw = lv_switch_create(v_hit);
    lv_obj_set_size(vsw, 152, 86);
    lv_obj_align(vsw, LV_ALIGN_RIGHT_MID, -48, 0);
    style_hmos_switch(vsw, ui->theme, p.accent, ui->haptics_enabled, 0);

    lv_obj_t *vdiv = lv_obj_create(vcard);
    lv_obj_remove_flag(vdiv, LV_OBJ_FLAG_SCROLLABLE);
    lv_obj_set_pos(vdiv, 48, 200);
    lv_obj_set_size(vdiv, 1232, 1);
    lv_obj_set_style_bg_color(vdiv, lv_color_hex(p.divider), 0);
    lv_obj_set_style_bg_opa(vdiv, ui->theme == REC_THEME_OLED_DARK ? 18 : 255, 0);
    lv_obj_set_style_border_width(vdiv, 0, 0);

    lv_obj_t *lvst = lv_label_create(vcard);
    lv_label_set_text(lvst, rec_tr(ui->lang, REC_STR_SET_VIB_STRENGTH));
    lv_obj_set_style_text_font(lvst, f_body, 0);
    lv_obj_set_style_text_color(lvst, lv_color_hex(p.text_sub), 0);
    lv_obj_set_pos(lvst, 48, 232);

    char vs_txt[16];
    snprintf(vs_txt, sizeof(vs_txt), "%u%%", (unsigned)ui->haptic_strength_pct);
    lv_obj_t *lvval = lv_label_create(vcard);
    lv_label_set_text(lvval, vs_txt);
    lv_obj_set_style_text_font(lvval, f_mono, 0);
    lv_obj_set_style_text_color(lvval, lv_color_hex(p.accent_text), 0);
    lv_obj_align(lvval, LV_ALIGN_TOP_RIGHT, -52, 232);
    ui->lbl_set_vib_val = lvval;

    lv_obj_t *vsl = lv_slider_create(vcard);
    lv_obj_set_pos(vsl, 64, 322);
    lv_obj_set_size(vsl, 1200, 52);
    lv_obj_set_ext_click_area(vsl, 48);
    lv_slider_set_range(vsl, 10, 100);
    lv_slider_set_value(vsl, ui->haptic_strength_pct, LV_ANIM_OFF);
    lv_obj_set_style_bg_color(vsl, lv_color_hex(p.card_inner), LV_PART_MAIN);
    lv_obj_set_style_bg_color(vsl, lv_color_hex(p.accent), LV_PART_INDICATOR);
    lv_obj_set_style_bg_color(vsl, lv_color_hex(0xFFFFFFU), LV_PART_KNOB);
    lv_obj_set_style_pad_all(vsl, 28, LV_PART_KNOB);
    if (!ui->haptics_enabled) lv_obj_add_state(vsl, LV_STATE_DISABLED);
    lv_obj_add_event_cb(vsl, on_vib_slider_event, LV_EVENT_PRESSING, ui);
    lv_obj_add_event_cb(vsl, on_vib_slider_event, LV_EVENT_VALUE_CHANGED, ui);
    lv_obj_add_event_cb(vsl, on_vib_slider_event, LV_EVENT_RELEASED, ui);

    /* 10 Live Magnetic Step Tick Dots (`10% .. 100%`) */
    for (int t = 0; t < 10; ++t) {
        lv_obj_t *tk = lv_obj_create(vcard);
        lv_obj_remove_flag(tk, LV_OBJ_FLAG_SCROLLABLE | LV_OBJ_FLAG_CLICKABLE);
        lv_obj_set_size(tk, 18, 18);
        lv_obj_set_pos(tk, 55 + (t * 1200) / 9, 412);
        lv_obj_set_style_radius(tk, 9, 0);
        lv_obj_set_style_border_width(tk, 0, 0);
        ui->vib_tick_dots[t] = tk;
    }
    refresh_vib_tick_dots(ui);

    /* 2. Clean Brightness Control Card (pure slider when no HW ALS, zero clutter!) */
    int32_t bcard_h = ui->als_available ? 468 : 284;
    lv_obj_t *bcard = lv_obj_create(scr);
    lv_obj_remove_flag(bcard, LV_OBJ_FLAG_SCROLLABLE);
    lv_obj_set_pos(bcard, 56, 828);
    lv_obj_set_size(bcard, 1328, bcard_h);
    style_elevated_card(bcard, ui->theme, p.card, 72);

    char bs_txt[16];
    snprintf(bs_txt, sizeof(bs_txt), "%u%%", (unsigned)ui->brightness_pct);

    if (ui->als_available) {
        lv_obj_t *a_hit = lv_button_create(bcard);
        lv_obj_set_pos(a_hit, 0, 0);
        lv_obj_set_size(a_hit, 1328, 200);
        lv_obj_set_style_bg_opa(a_hit, LV_OPA_TRANSP, 0);
        lv_obj_set_style_border_width(a_hit, 0, 0);
        lv_obj_set_style_shadow_width(a_hit, 0, 0);
        lv_obj_set_style_pad_all(a_hit, 0, 0);
        lv_obj_add_event_cb(a_hit, on_auto_bri_clicked, LV_EVENT_CLICKED, ui);

        lv_obj_t *lat = lv_label_create(a_hit);
        lv_label_set_text(lat, rec_tr(ui->lang, REC_STR_SET_AUTO_BRI_TITLE));
        lv_obj_set_style_text_font(lat, f_card, 0);
        lv_obj_set_style_text_color(lat, lv_color_hex(p.text_main), 0);
        lv_obj_align(lat, LV_ALIGN_LEFT_MID, 48, 0);

        lv_obj_t *asw = lv_switch_create(a_hit);
        lv_obj_set_size(asw, 152, 86);
        lv_obj_align(asw, LV_ALIGN_RIGHT_MID, -48, 0);
        style_hmos_switch(asw, ui->theme, p.accent, ui->auto_brightness, 0);
        ui->sw_set_auto_bri = asw;

        lv_obj_t *bdiv = lv_obj_create(bcard);
        lv_obj_remove_flag(bdiv, LV_OBJ_FLAG_SCROLLABLE);
        lv_obj_set_pos(bdiv, 48, 200);
        lv_obj_set_size(bdiv, 1232, 1);
        lv_obj_set_style_bg_color(bdiv, lv_color_hex(p.divider), 0);
        lv_obj_set_style_bg_opa(bdiv, ui->theme == REC_THEME_OLED_DARK ? 18 : 255, 0);
        lv_obj_set_style_border_width(bdiv, 0, 0);

        lv_obj_t *lbt = lv_label_create(bcard);
        lv_label_set_text(lbt, rec_tr(ui->lang, REC_STR_SET_BRIGHTNESS_TITLE));
        lv_obj_set_style_text_font(lbt, f_body, 0);
        lv_obj_set_style_text_color(lbt, lv_color_hex(p.text_sub), 0);
        lv_obj_set_pos(lbt, 48, 232);

        lv_obj_t *lbval = lv_label_create(bcard);
        lv_label_set_text(lbval, bs_txt);
        lv_obj_set_style_text_font(lbval, f_mono, 0);
        lv_obj_set_style_text_color(lbval, lv_color_hex(p.accent_text), 0);
        lv_obj_align(lbval, LV_ALIGN_TOP_RIGHT, -52, 232);
        ui->lbl_set_bri_val = lbval;

        lv_obj_t *bsl = lv_slider_create(bcard);
        lv_obj_set_pos(bsl, 64, 336);
        lv_obj_set_size(bsl, 1200, 52);
        lv_obj_set_ext_click_area(bsl, 48);
        lv_slider_set_range(bsl, 5, 100);
        lv_slider_set_value(bsl, ui->brightness_pct, LV_ANIM_OFF);
        lv_obj_set_style_bg_color(bsl, lv_color_hex(p.card_inner), LV_PART_MAIN);
        lv_obj_set_style_bg_color(bsl, lv_color_hex(p.accent), LV_PART_INDICATOR);
        lv_obj_set_style_bg_color(bsl, lv_color_hex(0xFFFFFFU), LV_PART_KNOB);
        lv_obj_set_style_pad_all(bsl, 28, LV_PART_KNOB);
        lv_obj_add_event_cb(bsl, on_bri_slider_event, LV_EVENT_PRESSING, ui);
        lv_obj_add_event_cb(bsl, on_bri_slider_event, LV_EVENT_VALUE_CHANGED, ui);
        lv_obj_add_event_cb(bsl, on_bri_slider_event, LV_EVENT_RELEASED, ui);
        ui->sl_set_bri = bsl;
    } else {
        lv_obj_t *lbt = lv_label_create(bcard);
        lv_label_set_text(lbt, rec_tr(ui->lang, REC_STR_SET_BRIGHTNESS_TITLE));
        lv_obj_set_style_text_font(lbt, f_card, 0);
        lv_obj_set_style_text_color(lbt, lv_color_hex(p.text_main), 0);
        lv_obj_set_pos(lbt, 48, 44);

        lv_obj_t *lbval = lv_label_create(bcard);
        lv_label_set_text(lbval, bs_txt);
        lv_obj_set_style_text_font(lbval, f_card, 0);
        lv_obj_set_style_text_color(lbval, lv_color_hex(p.accent_text), 0);
        lv_obj_align(lbval, LV_ALIGN_TOP_RIGHT, -52, 44);
        ui->lbl_set_bri_val = lbval;

        lv_obj_t *bsl = lv_slider_create(bcard);
        lv_obj_set_pos(bsl, 64, 162);
        lv_obj_set_size(bsl, 1200, 52);
        lv_obj_set_ext_click_area(bsl, 48);
        lv_slider_set_range(bsl, 5, 100);
        lv_slider_set_value(bsl, ui->brightness_pct, LV_ANIM_OFF);
        lv_obj_set_style_bg_color(bsl, lv_color_hex(p.card_inner), LV_PART_MAIN);
        lv_obj_set_style_bg_color(bsl, lv_color_hex(p.accent), LV_PART_INDICATOR);
        lv_obj_set_style_bg_color(bsl, lv_color_hex(0xFFFFFFU), LV_PART_KNOB);
        lv_obj_set_style_pad_all(bsl, 28, LV_PART_KNOB);
        lv_obj_add_event_cb(bsl, on_bri_slider_event, LV_EVENT_PRESSING, ui);
        lv_obj_add_event_cb(bsl, on_bri_slider_event, LV_EVENT_VALUE_CHANGED, ui);
        lv_obj_add_event_cb(bsl, on_bri_slider_event, LV_EVENT_RELEASED, ui);
        ui->sl_set_bri = bsl;
    }

    int32_t next_y = 828 + bcard_h + 36;

    /* 3. Screen Timeout Row -> Opens 6-Option Radio Modal */
    lv_obj_t *scard = lv_button_create(scr);
    lv_obj_set_pos(scard, 56, next_y);
    lv_obj_set_size(scard, 1328, 212);
    style_elevated_card(scard, ui->theme, p.card, 68);
    lv_obj_set_user_data(scard, (void *)(uintptr_t)REC_VIEW_SLEEP_PICKER);
    lv_obj_add_event_cb(scard, on_goto_view_clicked, LV_EVENT_CLICKED, ui);

    lv_obj_t *lst = lv_label_create(scard);
    lv_label_set_text(lst, rec_tr(ui->lang, REC_STR_SET_SLEEP_TITLE));
    lv_obj_set_style_text_font(lst, f_card, 0);
    lv_obj_set_style_text_color(lst, lv_color_hex(p.text_main), 0);
    lv_obj_align(lst, LV_ALIGN_LEFT_MID, 48, 0);

    lv_obj_t *lsv = lv_label_create(scard);
    lv_label_set_text(lsv, rec_tr(ui->lang, sleep_timeout_label_id(ui->screen_guard.timeout_ms)));
    lv_obj_set_style_text_font(lsv, f_card, 0);
    lv_obj_set_style_text_color(lsv, lv_color_hex(p.accent_text), 0);
    lv_obj_align(lsv, LV_ALIGN_RIGHT_MID, -104, 0);
    (void)add_sdf_icon(scard, ui, REC_ICON_CHEVRON_R, 1244, 88);

    /* 4. Appearance & Language Card */
    lv_obj_t *tl_card = lv_obj_create(scr);
    lv_obj_remove_flag(tl_card, LV_OBJ_FLAG_SCROLLABLE);
    lv_obj_set_pos(tl_card, 56, next_y + 248);
    lv_obj_set_size(tl_card, 1328, 280);
    style_elevated_card(tl_card, ui->theme, p.card, 68);

    lv_obj_t *l_app = lv_label_create(tl_card);
    lv_label_set_text(l_app, rec_tr(ui->lang, REC_STR_SET_THEME_TITLE));
    lv_obj_set_style_text_font(l_app, f_body, 0);
    lv_obj_set_style_text_color(l_app, lv_color_hex(p.text_sub), 0);
    lv_obj_set_pos(l_app, 44, 32);

    lv_obj_t *l_lng = lv_label_create(tl_card);
    lv_label_set_text(l_lng, rec_tr(ui->lang, REC_STR_SET_LANG_TITLE));
    lv_obj_set_style_text_font(l_lng, f_body, 0);
    lv_obj_set_style_text_color(l_lng, lv_color_hex(p.text_sub), 0);
    lv_obj_set_pos(l_lng, 684, 32);

    (void)make_pill_btn(
        tl_card, ui, 36, 108, 608, 132, 56,
        p.accent_soft, p.accent_text,
        rec_tr(ui->lang, ui->theme == REC_THEME_OLED_DARK ? REC_STR_SET_THEME_DARK : REC_STR_SET_THEME_LIGHT),
        f_card, REC_ACT_TOGGLE_THEME);

    (void)make_pill_btn(
        tl_card, ui, 684, 108, 608, 132, 56,
        p.accent_soft, p.accent_text,
        rec_tr(ui->lang, REC_STR_SET_LANG_VALUE),
        f_card, REC_ACT_TOGGLE_LANG);

    return scr;
}

static void on_sleep_radio_clicked(lv_event_t *e) {
    if (lv_event_get_code(e) != LV_EVENT_CLICKED) return;
    lv_obj_t *t = lv_event_get_target_obj(e);
    rec_ui_ctx_t *ui = (rec_ui_ctx_t *)lv_event_get_user_data(e);
    if (!ui || !t) return;
    uint32_t ms = (uint32_t)(uintptr_t)lv_obj_get_user_data(t);
    rec_screen_guard_set_timeout_ms(&ui->screen_guard, ms, ui->screen_guard.last_activity_ms);
    emit_haptic(ui, REC_HAPTIC_TOGGLE);
    ui->pending_action = REC_ACT_APPLY_SETTINGS_HW;
    rec_ui_show_view(ui, REC_VIEW_SETTINGS);
}

static lv_obj_t *build_sleep_picker_sheet(rec_ui_ctx_t *ui) {
    rec_palette_t p = get_palette(ui->theme);
    const lv_font_t *f_card = font_or(ui->font_card, LV_FONT_DEFAULT);

    lv_obj_t *sh = NULL;
    lv_obj_t *scr = create_bottom_sheet_screen(ui, 1660, REC_STR_SET_SLEEP_TITLE,
                                               REC_ACT_NONE, REC_VIEW_SETTINGS, &sh);

    static const uint32_t kVals[6] = { 15000U, 30000U, 60000U, 120000U, 300000U, 0U };
    static const rec_str_id_t kIds[6] = {
        REC_STR_SLEEP_15S, REC_STR_SLEEP_30S, REC_STR_SLEEP_1M,
        REC_STR_SLEEP_2M, REC_STR_SLEEP_5M, REC_STR_SLEEP_NEVER
    };

    lv_obj_t *grp = lv_obj_create(sh);
    lv_obj_remove_flag(grp, LV_OBJ_FLAG_SCROLLABLE);
    lv_obj_set_pos(grp, 48, 160);
    lv_obj_set_size(grp, 1272, 1176);
    style_elevated_card(grp, ui->theme, p.card, 68);

    for (int i = 0; i < 6; ++i) {
        int sel = (ui->screen_guard.timeout_ms == kVals[i]);
        lv_obj_t *r = lv_button_create(grp);
        lv_obj_set_pos(r, 0, i * 196);
        lv_obj_set_size(r, 1272, 196);
        lv_obj_set_style_bg_opa(r, LV_OPA_TRANSP, 0);
        lv_obj_set_style_border_width(r, 0, 0);
        lv_obj_set_style_shadow_width(r, 0, 0);
        lv_obj_set_style_pad_all(r, 0, 0);
        lv_obj_set_user_data(r, (void *)(uintptr_t)kVals[i]);
        lv_obj_add_event_cb(r, on_sleep_radio_clicked, LV_EVENT_CLICKED, ui);

        lv_obj_t *rad = lv_obj_create(r);
        lv_obj_remove_flag(rad, LV_OBJ_FLAG_SCROLLABLE | LV_OBJ_FLAG_CLICKABLE);
        lv_obj_set_size(rad, 44, 44);
        lv_obj_align(rad, LV_ALIGN_LEFT_MID, 48, 0);
        lv_obj_set_style_radius(rad, 22, 0);
        lv_obj_set_style_bg_opa(rad, LV_OPA_TRANSP, 0);
        lv_obj_set_style_border_width(rad, 4, 0);
        lv_obj_set_style_border_color(rad, lv_color_hex(sel ? p.accent_text : p.text_sub), 0);
        lv_obj_set_style_pad_all(rad, 0, 0);
        if (sel) {
            lv_obj_t *rdot = lv_obj_create(rad);
            lv_obj_remove_flag(rdot, LV_OBJ_FLAG_SCROLLABLE | LV_OBJ_FLAG_CLICKABLE);
            lv_obj_set_size(rdot, 22, 22);
            lv_obj_center(rdot);
            lv_obj_set_style_radius(rdot, 11, 0);
            lv_obj_set_style_bg_color(rdot, lv_color_hex(p.accent_text), 0);
            lv_obj_set_style_bg_opa(rdot, LV_OPA_COVER, 0);
            lv_obj_set_style_border_width(rdot, 0, 0);
        }

        lv_obj_t *lt = lv_label_create(r);
        lv_label_set_text(lt, rec_tr(ui->lang, kIds[i]));
        lv_obj_set_style_text_font(lt, f_card, 0);
        lv_obj_set_style_text_color(lt, lv_color_hex(sel ? p.accent_text : p.text_main), 0);
        lv_obj_align(lt, LV_ALIGN_LEFT_MID, 118, 0);

        if (sel) {
            (void)add_sdf_icon(r, ui, REC_ICON_CHECK, 1180, 76);
        }

        if (i < 5) {
            lv_obj_t *div = lv_obj_create(grp);
            lv_obj_remove_flag(div, LV_OBJ_FLAG_SCROLLABLE);
            lv_obj_set_pos(div, 48, (i + 1) * 196);
            lv_obj_set_size(div, 1176, 1);
            lv_obj_set_style_bg_color(div, lv_color_hex(p.divider), 0);
            lv_obj_set_style_bg_opa(div, ui->theme == REC_THEME_OLED_DARK ? 18 : 255, 0);
            lv_obj_set_style_border_width(div, 0, 0);
        }
    }
    return scr;
}

/* === Advanced Page + 3-Option SELinux Radio Modal + 3-Tab Crash Log Viewer + Closed-Loop PIN === */
static rec_str_id_t selinux_mode_label_id(rec_selinux_mode_t m) {
    if (m == REC_SELINUX_PERMISSIVE) return REC_STR_SELINUX_PERMISSIVE;
    if (m == REC_SELINUX_ENFORCING_AUDIT) return REC_STR_SELINUX_AUDIT;
    return REC_STR_SELINUX_ENFORCING;
}

static lv_obj_t *build_advanced_screen(rec_ui_ctx_t *ui) {
    rec_palette_t p = get_palette(ui->theme);
    const lv_font_t *f_card = font_or(ui->font_card, LV_FONT_DEFAULT);
    const lv_font_t *f_body = font_or(ui->font_body, LV_FONT_DEFAULT);

    lv_obj_t *scr = create_fullscreen_subpage(ui, rec_tr(ui->lang, REC_STR_ADV_TITLE),
                                              REC_ACT_BACK_HOME, REC_VIEW_HOME);

    /* 1. SELinux Mode Row -> Opens 3-Option Radio Modal */
    lv_obj_t *se_card = lv_button_create(scr);
    lv_obj_set_pos(se_card, 56, 304);
    lv_obj_set_size(se_card, 1328, 256);
    style_elevated_card(se_card, ui->theme, p.card, 68);
    lv_obj_set_user_data(se_card, (void *)(uintptr_t)REC_VIEW_SELINUX_PICKER);
    lv_obj_add_event_cb(se_card, on_goto_view_clicked, LV_EVENT_CLICKED, ui);
    (void)add_sdf_icon(se_card, ui, REC_ICON_ROW_ADVANCED, 44, 80);

    lv_obj_t *st = lv_label_create(se_card);
    lv_label_set_text(st, rec_tr(ui->lang, REC_STR_ADV_SELINUX_TITLE));
    lv_obj_set_style_text_font(st, f_card, 0);
    lv_obj_set_style_text_color(st, lv_color_hex(p.text_main), 0);
    lv_obj_set_pos(st, 176, 58);

    lv_obj_t *ss = lv_label_create(se_card);
    lv_label_set_text(ss, rec_tr(ui->lang, selinux_mode_label_id(ui->telemetry.selinux_mode)));
    lv_obj_set_style_text_font(ss, f_body, 0);
    lv_obj_set_style_text_color(ss, lv_color_hex(ui->telemetry.selinux_mode == REC_SELINUX_PERMISSIVE ? p.danger : p.ok), 0);
    lv_obj_set_pos(ss, 176, 140);
    (void)add_sdf_icon(se_card, ui, REC_ICON_CHEVRON_R, 1244, 110);

    /* 2. Recovery 6-Digit Password Row */
    lv_obj_t *pin_card = lv_button_create(scr);
    lv_obj_set_pos(pin_card, 56, 592);
    lv_obj_set_size(pin_card, 1328, 256);
    style_elevated_card(pin_card, ui->theme, p.card, 68);
    lv_obj_set_user_data(pin_card, (void *)(uintptr_t)REC_ACT_OPEN_PIN_PAD);
    lv_obj_add_event_cb(pin_card, on_action_clicked, LV_EVENT_CLICKED, ui);
    (void)add_sdf_icon(pin_card, ui, REC_ICON_ROW_SETTINGS, 44, 80);

    lv_obj_t *pt = lv_label_create(pin_card);
    lv_label_set_text(pt, rec_tr(ui->lang, REC_STR_ADV_PIN_TITLE));
    lv_obj_set_style_text_font(pt, f_card, 0);
    lv_obj_set_style_text_color(pt, lv_color_hex(p.text_main), 0);
    lv_obj_set_pos(pt, 176, 58);

    rec_str_id_t psid = (!ui->telemetry.pin_configured)
                            ? REC_STR_ADV_PIN_OPEN
                            : (ui->telemetry.pin_unlocked ? REC_STR_ADV_PIN_UNLOCKED : REC_STR_ADV_PIN_LOCKED);
    lv_obj_t *ps = lv_label_create(pin_card);
    lv_label_set_text(ps, rec_tr(ui->lang, psid));
    lv_obj_set_style_text_font(ps, f_body, 0);
    lv_obj_set_style_text_color(ps, lv_color_hex(p.text_sub), 0);
    lv_obj_set_pos(ps, 176, 140);
    (void)add_sdf_icon(pin_card, ui, REC_ICON_CHEVRON_R, 1244, 110);

    /* 3. Crash & System Log Viewer (`pstore` / `dmesg` / `recovery.log`) */
    lv_obj_t *lg_card = lv_button_create(scr);
    lv_obj_set_pos(lg_card, 56, 880);
    lv_obj_set_size(lg_card, 1328, 256);
    style_elevated_card(lg_card, ui->theme, p.card, 68);
    lv_obj_set_user_data(lg_card, (void *)(uintptr_t)REC_ACT_OPEN_LOG_VIEWER);
    lv_obj_add_event_cb(lg_card, on_action_clicked, LV_EVENT_CLICKED, ui);
    (void)add_sdf_icon(lg_card, ui, REC_ICON_ROW_TERMINAL, 44, 80);

    lv_obj_t *lgt = lv_label_create(lg_card);
    lv_label_set_text(lgt, rec_tr(ui->lang, REC_STR_LOG_TITLE));
    lv_obj_set_style_text_font(lgt, f_card, 0);
    lv_obj_set_style_text_color(lgt, lv_color_hex(p.text_main), 0);
    lv_obj_set_pos(lgt, 176, 58);

    lv_obj_t *lgs = lv_label_create(lg_card);
    lv_label_set_text(lgs, rec_tr(ui->lang, REC_STR_ADV_LOG_SUB));
    lv_obj_set_style_text_font(lgs, f_body, 0);
    lv_obj_set_style_text_color(lgs, lv_color_hex(p.text_sub), 0);
    lv_obj_set_pos(lgs, 176, 140);
    (void)add_sdf_icon(lg_card, ui, REC_ICON_CHEVRON_R, 1244, 110);

    /* 4. Export Auto-Sanitized Fault Bundle */
    lv_obj_t *ex_card = lv_button_create(scr);
    lv_obj_set_pos(ex_card, 56, 1168);
    lv_obj_set_size(ex_card, 1328, 256);
    style_elevated_card(ex_card, ui->theme, p.card, 68);
    lv_obj_set_user_data(ex_card, (void *)(uintptr_t)REC_ACT_EXPORT_FAULT_BUNDLE);
    lv_obj_add_event_cb(ex_card, on_action_clicked, LV_EVENT_CLICKED, ui);
    (void)add_sdf_icon(ex_card, ui, REC_ICON_TILE_UPDATE, 44, 80);

    lv_obj_t *et = lv_label_create(ex_card);
    lv_label_set_text(et, rec_tr(ui->lang, REC_STR_ADV_EXPORT_OTG));
    lv_obj_set_style_text_font(et, f_card, 0);
    lv_obj_set_style_text_color(et, lv_color_hex(p.text_main), 0);
    lv_obj_set_pos(et, 176, 58);

    lv_obj_t *es = lv_label_create(ex_card);
    lv_label_set_text(es, rec_tr(ui->lang, REC_STR_ADV_EXPORT_SUB));
    lv_obj_set_style_text_font(es, f_body, 0);
    lv_obj_set_style_text_color(es, lv_color_hex(p.text_sub), 0);
    lv_obj_set_pos(es, 176, 140);
    (void)add_sdf_icon(ex_card, ui, REC_ICON_CHEVRON_R, 1244, 110);

    ui->adv_items[0] = se_card;
    ui->adv_items[1] = pin_card;
    ui->adv_items[2] = lg_card;
    ui->adv_items[3] = ex_card;
    refresh_adv_focus_ring(ui);

    return scr;
}

static void on_selinux_radio_clicked(lv_event_t *e) {
    if (lv_event_get_code(e) != LV_EVENT_CLICKED) return;
    lv_obj_t *t = lv_event_get_target_obj(e);
    rec_ui_ctx_t *ui = (rec_ui_ctx_t *)lv_event_get_user_data(e);
    if (!ui || !t) return;
    ui->pending_selinux_mode = (rec_selinux_mode_t)(uintptr_t)lv_obj_get_user_data(t);
    queue_action(ui, REC_ACT_APPLY_SELINUX_MODE, REC_HAPTIC_TOGGLE);
}

static lv_obj_t *build_selinux_picker_sheet(rec_ui_ctx_t *ui) {
    rec_palette_t p = get_palette(ui->theme);
    const lv_font_t *f_card = font_or(ui->font_card, LV_FONT_DEFAULT);

    lv_obj_t *sh = NULL;
    lv_obj_t *scr = create_bottom_sheet_screen(ui, 2060, REC_STR_ADV_SELINUX_TITLE,
                                               REC_ACT_NONE, REC_VIEW_ADVANCED, &sh);

    static const rec_selinux_mode_t kModes[3] = {
        REC_SELINUX_ENFORCING, REC_SELINUX_ENFORCING_AUDIT, REC_SELINUX_PERMISSIVE
    };
    lv_obj_t *grp = lv_obj_create(sh);
    lv_obj_remove_flag(grp, LV_OBJ_FLAG_SCROLLABLE);
    lv_obj_set_pos(grp, 48, 168);
    lv_obj_set_size(grp, 1272, 636);
    style_elevated_card(grp, ui->theme, p.card, 68);

    for (int i = 0; i < 3; ++i) {
        int sel = (ui->telemetry.selinux_mode == kModes[i]);
        lv_obj_t *r = lv_button_create(grp);
        lv_obj_set_pos(r, 0, i * 212);
        lv_obj_set_size(r, 1272, 212);
        lv_obj_set_style_bg_opa(r, LV_OPA_TRANSP, 0);
        lv_obj_set_style_border_width(r, 0, 0);
        lv_obj_set_style_shadow_width(r, 0, 0);
        lv_obj_set_style_pad_all(r, 0, 0);
        lv_obj_set_user_data(r, (void *)(uintptr_t)kModes[i]);
        lv_obj_add_event_cb(r, on_selinux_radio_clicked, LV_EVENT_CLICKED, ui);

        lv_obj_t *rad = lv_obj_create(r);
        lv_obj_remove_flag(rad, LV_OBJ_FLAG_SCROLLABLE | LV_OBJ_FLAG_CLICKABLE);
        lv_obj_set_size(rad, 44, 44);
        lv_obj_align(rad, LV_ALIGN_LEFT_MID, 48, 0);
        lv_obj_set_style_radius(rad, 22, 0);
        lv_obj_set_style_bg_opa(rad, LV_OPA_TRANSP, 0);
        lv_obj_set_style_border_width(rad, 4, 0);
        lv_obj_set_style_border_color(rad, lv_color_hex(sel ? p.accent_text : p.text_sub), 0);
        lv_obj_set_style_pad_all(rad, 0, 0);
        if (sel) {
            lv_obj_t *rdot = lv_obj_create(rad);
            lv_obj_remove_flag(rdot, LV_OBJ_FLAG_SCROLLABLE | LV_OBJ_FLAG_CLICKABLE);
            lv_obj_set_size(rdot, 22, 22);
            lv_obj_center(rdot);
            lv_obj_set_style_radius(rdot, 11, 0);
            lv_obj_set_style_bg_color(rdot, lv_color_hex(p.accent_text), 0);
            lv_obj_set_style_bg_opa(rdot, LV_OPA_COVER, 0);
            lv_obj_set_style_border_width(rdot, 0, 0);
        }

        lv_obj_t *lt = lv_label_create(r);
        lv_label_set_text(lt, rec_tr(ui->lang, selinux_mode_label_id(kModes[i])));
        lv_obj_set_style_text_font(lt, f_card, 0);
        lv_obj_set_style_text_color(lt, lv_color_hex(sel ? p.accent_text : p.text_main), 0);
        lv_obj_align(lt, LV_ALIGN_LEFT_MID, 118, 0);

        if (sel) {
            (void)add_sdf_icon(r, ui, REC_ICON_CHECK, 1180, 84);
        }

        if (i < 2) {
            lv_obj_t *div = lv_obj_create(grp);
            lv_obj_remove_flag(div, LV_OBJ_FLAG_SCROLLABLE);
            lv_obj_set_pos(div, 48, (i + 1) * 212);
            lv_obj_set_size(div, 1176, 1);
            lv_obj_set_style_bg_color(div, lv_color_hex(p.divider), 0);
            lv_obj_set_style_bg_opa(div, ui->theme == REC_THEME_OLED_DARK ? 18 : 255, 0);
            lv_obj_set_style_border_width(div, 0, 0);
        }
    }
    return scr;
}

static lv_obj_t *build_log_viewer_screen(rec_ui_ctx_t *ui) {
    rec_palette_t p = get_palette(ui->theme);
    const lv_font_t *f_card = font_or(ui->font_card, LV_FONT_DEFAULT);
    const lv_font_t *f_body = font_or(ui->font_body, LV_FONT_DEFAULT);
    const lv_font_t *f_mono = font_or(ui->font_mono, LV_FONT_DEFAULT);

    lv_obj_t *scr = create_fullscreen_subpage(ui, rec_tr(ui->lang, REC_STR_LOG_TITLE),
                                              REC_ACT_NONE, REC_VIEW_ADVANCED);

    static const rec_str_id_t kTabs[3] = {
        REC_STR_LOG_TAB_PSTORE, REC_STR_LOG_TAB_DMESG, REC_STR_LOG_TAB_RECOVERY
    };
    static const rec_ui_action_t kActs[3] = {
        REC_ACT_LOG_SOURCE_PSTORE, REC_ACT_LOG_SOURCE_DMESG, REC_ACT_LOG_SOURCE_RECOVERY
    };

    for (int t = 0; t < 3; ++t) {
        int sel = (ui->log_tab == t);
        (void)make_pill_btn(scr, ui, 56 + t * 452, 296, 424, 108, 54,
                            sel ? p.accent : p.card,
                            sel ? 0xFFFFFFU : p.text_main,
                            rec_tr(ui->lang, kTabs[t]),
                            f_body, kActs[t]);
    }

    lv_obj_t *box = lv_obj_create(scr);
    lv_obj_set_pos(box, 56, 432);
    lv_obj_set_size(box, 1328, 2388);
    lv_obj_set_scroll_dir(box, LV_DIR_VER);
    lv_obj_set_style_radius(box, 56, 0);
    lv_obj_set_style_bg_color(box, lv_color_hex(0x0E0B0DU), 0);
    lv_obj_set_style_bg_opa(box, LV_OPA_COVER, 0);
    lv_obj_set_style_border_width(box, 0, 0);
    lv_obj_set_style_pad_all(box, 36, 0);

    rec_str_id_t empty_log_id = (ui->log_tab == 0)
                                    ? REC_STR_LOG_EMPTY_CRASH
                                    : (ui->log_tab == 1 ? REC_STR_LOG_EMPTY_KERNEL : REC_STR_LOG_EMPTY);
    lv_obj_t *lb = lv_label_create(box);
    lv_label_set_long_mode(lb, LV_LABEL_LONG_WRAP);
    lv_obj_set_width(lb, 1236);
    lv_label_set_text(lb, ui->log_text[0] ? ui->log_text : rec_tr(ui->lang, empty_log_id));
    lv_obj_set_style_text_font(lb, f_mono, 0);
    lv_obj_set_style_text_color(lb, lv_color_hex(0xEDE6EAU), 0);
    ui->lbl_log_body = lb;

    /* Safe Bottom Export Bar (`Y = 2864..3020`): `导出到内置存储` + `导出到 OTG` */
    (void)make_pill_btn(scr, ui, 72, 2864, 628, 156, 78,
                        p.accent, 0xFFFFFFU,
                        rec_tr(ui->lang, REC_STR_LOG_EXPORT_INT),
                        f_card, REC_ACT_LOG_EXPORT_INTERNAL);
    (void)make_pill_btn(scr, ui, 740, 2864, 628, 156, 78,
                        p.card, p.text_main,
                        rec_tr(ui->lang, REC_STR_LOG_EXPORT_OTG),
                        f_card, REC_ACT_LOG_EXPORT_OTG);
    return scr;
}

static void refresh_pin_widgets(rec_ui_ctx_t *ui) {
    if (!ui || ui->current_view != REC_VIEW_PIN_PAD) return;
    rec_palette_t p = get_palette(ui->theme);
    size_t n = ui->pin_state ? ui->pin_state->input_len : 0U;
    if (ui->lbl_pin_mask) {
        char m[32];
        snprintf(m, sizeof(m), "[ %c  %c  %c  %c  %c  %c ]",
                 n > 0 ? '*' : '-', n > 1 ? '*' : '-', n > 2 ? '*' : '-',
                 n > 3 ? '*' : '-', n > 4 ? '*' : '-', n > 5 ? '*' : '-');
        lv_label_set_text((lv_obj_t *)ui->lbl_pin_mask, m);
    }
    if (ui->lbl_pin_hint) {
        rec_str_id_t hid = ui->pin_gate_locked ? REC_STR_PIN_BOOT_LOCK_MSG : REC_STR_PIN_PROMPT_MSG;
        int is_err = (ui->pin_mismatch_flag || ui->pin_wrong_flag);
        if (ui->pin_wrong_flag) {
            hid = REC_STR_PIN_WRONG_MSG;
        } else if (ui->pin_mismatch_flag) {
            hid = REC_STR_PIN_MISMATCH_MSG;
        } else if (ui->pin_pad_mode == REC_PIN_MODE_VERIFY_FOR_CHANGE) {
            hid = REC_STR_PIN_VERIFY_CUR_CHANGE_MSG;
        } else if (ui->pin_pad_mode == REC_PIN_MODE_VERIFY_FOR_CLEAR) {
            hid = REC_STR_PIN_VERIFY_CUR_CLEAR_MSG;
        } else if (ui->pin_pad_mode == REC_PIN_MODE_SET_FIRST) {
            hid = REC_STR_PIN_SET_NEW_MSG;
        } else if (ui->pin_pad_mode == REC_PIN_MODE_CONFIRM_SECOND) {
            hid = REC_STR_PIN_CONFIRM_NEW_MSG;
        } else if (!ui->pin_gate_locked && ui->pin_state && ui->pin_state->unlocked) {
            hid = REC_STR_PIN_UNLOCKED_MSG;
        }
        lv_obj_set_style_text_color((lv_obj_t *)ui->lbl_pin_hint,
                                    lv_color_hex(is_err ? p.danger : p.text_sub), 0);
        lv_label_set_text((lv_obj_t *)ui->lbl_pin_hint, rec_tr(ui->lang, hid));
    }
}

static void on_pin_mode_change_clicked(lv_event_t *e) {
    if (lv_event_get_code(e) != LV_EVENT_CLICKED) return;
    rec_ui_ctx_t *ui = (rec_ui_ctx_t *)lv_event_get_user_data(e);
    if (!ui || !ui->pin_state || ui->pin_gate_locked) return;
    emit_haptic(ui, REC_HAPTIC_TOGGLE);
    rec_pin_input_clear(ui->pin_state);
    ui->pin_mismatch_flag = 0;
    ui->pin_wrong_flag = 0;
    ui->pin_clear_verified = 0;
    ui->pin_pad_mode = ui->pin_state->configured
                           ? REC_PIN_MODE_VERIFY_FOR_CHANGE
                           : REC_PIN_MODE_SET_FIRST;
    rec_ui_show_view(ui, REC_VIEW_PIN_PAD);
}

static void on_pin_mode_clear_clicked(lv_event_t *e) {
    if (lv_event_get_code(e) != LV_EVENT_CLICKED) return;
    rec_ui_ctx_t *ui = (rec_ui_ctx_t *)lv_event_get_user_data(e);
    if (!ui || !ui->pin_state || !ui->pin_state->configured || ui->pin_gate_locked) return;
    emit_haptic(ui, REC_HAPTIC_TOGGLE);
    rec_pin_input_clear(ui->pin_state);
    ui->pin_mismatch_flag = 0;
    ui->pin_wrong_flag = 0;
    ui->pin_clear_verified = 0;
    ui->pin_pad_mode = REC_PIN_MODE_VERIFY_FOR_CLEAR;
    rec_ui_show_view(ui, REC_VIEW_PIN_PAD);
}

static void on_pin_key_clicked(lv_event_t *e) {
    if (lv_event_get_code(e) != LV_EVENT_CLICKED) return;
    lv_obj_t *t = lv_event_get_target_obj(e);
    rec_ui_ctx_t *ui = (rec_ui_ctx_t *)lv_event_get_user_data(e);
    if (!ui || !t || !ui->pin_state) return;
    int code = (int)(intptr_t)lv_obj_get_user_data(t);
    emit_haptic(ui, REC_HAPTIC_CLICK);

    ui->pin_mismatch_flag = 0;
    ui->pin_wrong_flag = 0;
    if (code == -1) {
        rec_pin_input_backspace(ui->pin_state);
    } else if (code == -2) {
        rec_pin_input_clear(ui->pin_state);
    } else if (code >= '0' && code <= '9') {
        if (rec_pin_input_push_digit(ui->pin_state, (char)code) == (int)REC_PIN_DIGITS) {
            if (ui->pin_pad_mode == REC_PIN_MODE_VERIFY) {
                int ok = rec_pin_verify_unlock(ui->pin_state, ui->pin_state->input_buf);
                rec_pin_input_clear(ui->pin_state);
                if (ok == 1) {
                    int was_gate = ui->pin_gate_locked;
                    ui->pin_gate_locked = 0;
                    ui->telemetry.pin_unlocked = 1;
                    ui->telemetry.usb_shell_ready = 1;
                    emit_haptic(ui, REC_HAPTIC_UNLOCK);
                    if (ui->deferred_sensitive_action != REC_ACT_NONE) {
                        rec_ui_action_t resume = ui->deferred_sensitive_action;
                        ui->deferred_sensitive_action = REC_ACT_NONE;
                        queue_action(ui, resume, REC_HAPTIC_CLICK);
                        return;
                    }
                    if (was_gate) {
                        rec_ui_view_t dst = (ui->return_view == REC_VIEW_PIN_PAD)
                                                ? REC_VIEW_HOME
                                                : ui->return_view;
                        ui->return_view = REC_VIEW_HOME;
                        rec_ui_show_view(ui, dst);
                        return;
                    }
                    rec_ui_show_view(ui, REC_VIEW_ADVANCED);
                    return;
                }
                ui->pin_wrong_flag = 1;
            } else if (ui->pin_pad_mode == REC_PIN_MODE_VERIFY_FOR_CHANGE) {
                int ok = rec_pin_verify_current(ui->pin_state, ui->pin_state->input_buf);
                rec_pin_input_clear(ui->pin_state);
                if (ok == 1) {
                    emit_haptic(ui, REC_HAPTIC_UNLOCK);
                    ui->pin_pad_mode = REC_PIN_MODE_SET_FIRST;
                    rec_ui_show_view(ui, REC_VIEW_PIN_PAD);
                    return;
                }
                ui->pin_wrong_flag = 1;
            } else if (ui->pin_pad_mode == REC_PIN_MODE_VERIFY_FOR_CLEAR) {
                int ok = rec_pin_verify_current(ui->pin_state, ui->pin_state->input_buf);
                rec_pin_input_clear(ui->pin_state);
                if (ok == 1) {
                    ui->pin_clear_verified = 1;
                    queue_action(ui, REC_ACT_PIN_CLEAR_EXISTING, REC_HAPTIC_UNLOCK);
                    return;
                }
                ui->pin_wrong_flag = 1;
            } else if (ui->pin_pad_mode == REC_PIN_MODE_SET_FIRST) {
                snprintf(ui->pin_stage_buf, sizeof(ui->pin_stage_buf), "%s", ui->pin_state->input_buf);
                rec_pin_input_clear(ui->pin_state);
                ui->pin_pad_mode = REC_PIN_MODE_CONFIRM_SECOND;
            } else if (ui->pin_pad_mode == REC_PIN_MODE_CONFIRM_SECOND) {
                if (strcmp(ui->pin_stage_buf, ui->pin_state->input_buf) == 0) {
                    snprintf(ui->pin_committed_buf, sizeof(ui->pin_committed_buf), "%s", ui->pin_stage_buf);
                    rec_pin_input_clear(ui->pin_state);
                    queue_action(ui, REC_ACT_PIN_COMMIT_NEW, REC_HAPTIC_UNLOCK);
                    return;
                } else {
                    rec_pin_input_clear(ui->pin_state);
                    ui->pin_pad_mode = REC_PIN_MODE_SET_FIRST;
                    ui->pin_mismatch_flag = 1;
                }
            }
        }
    }
    refresh_pin_widgets(ui);
    refresh_top_and_home_labels(ui);
}

static lv_obj_t *build_pin_screen(rec_ui_ctx_t *ui) {
    rec_palette_t p = get_palette(ui->theme);
    const lv_font_t *f_hero = font_or(ui->font_hero, LV_FONT_DEFAULT);
    const lv_font_t *f_card = font_or(ui->font_card, LV_FONT_DEFAULT);
    const lv_font_t *f_body = font_or(ui->font_body, LV_FONT_DEFAULT);

    lv_obj_t *scr = NULL;
    int32_t mbox_y = 304;
    int32_t pad_y0 = 620;
    int32_t pad_step_y = 224;

    if (ui->pin_gate_locked) {
        /* Full-screen non-bypassable 6-digit password gate (cold boot & wake unlock):
         * ZERO `< Back` button and ZERO bottom escape buttons! */
        scr = lv_obj_create(NULL);
        lv_obj_remove_flag(scr, LV_OBJ_FLAG_SCROLLABLE);
        lv_obj_set_style_bg_color(scr, lv_color_hex(p.bg), 0);
        lv_obj_set_style_bg_opa(scr, LV_OPA_COVER, 0);
        build_status_bar(scr, ui);
        refresh_top_and_home_labels(ui);

        (void)add_sdf_icon(scr, ui, REC_ICON_BRAND_LOCK, 636, 208);

        lv_obj_t *lt = lv_label_create(scr);
        lv_label_set_text(lt, rec_tr(ui->lang, REC_STR_PIN_BOOT_LOCK_TITLE));
        lv_obj_set_style_text_font(lt, f_hero, 0);
        lv_obj_set_style_text_color(lt, lv_color_hex(p.text_main), 0);
        lv_obj_align(lt, LV_ALIGN_TOP_MID, 0, 412);

        mbox_y = 524;
        pad_y0 = 840;
        pad_step_y = 232;
    } else {
        rec_str_id_t tid = REC_STR_PIN_TITLE;
        if (ui->pin_pad_mode == REC_PIN_MODE_VERIFY_FOR_CHANGE) {
            tid = REC_STR_PIN_VERIFY_CUR_CHANGE_TITLE;
        } else if (ui->pin_pad_mode == REC_PIN_MODE_VERIFY_FOR_CLEAR) {
            tid = REC_STR_PIN_VERIFY_CUR_CLEAR_TITLE;
        } else if (ui->pin_pad_mode == REC_PIN_MODE_SET_FIRST) {
            tid = REC_STR_PIN_SET_NEW_TITLE;
        } else if (ui->pin_pad_mode == REC_PIN_MODE_CONFIRM_SECOND) {
            tid = REC_STR_PIN_CONFIRM_NEW_TITLE;
        }
        scr = create_fullscreen_subpage(ui, rec_tr(ui->lang, tid),
                                        REC_ACT_NONE, REC_VIEW_ADVANCED);
    }

    lv_obj_t *mbox = lv_obj_create(scr);
    lv_obj_remove_flag(mbox, LV_OBJ_FLAG_SCROLLABLE);
    lv_obj_set_pos(mbox, 64, mbox_y);
    lv_obj_set_size(mbox, 1312, 260);
    style_elevated_card(mbox, ui->theme, p.card, 68);

    lv_obj_t *lm = lv_label_create(mbox);
    lv_obj_set_style_text_font(lm, f_hero, 0);
    lv_obj_set_style_text_color(lm, lv_color_hex(p.accent_text), 0);
    lv_obj_align(lm, LV_ALIGN_TOP_MID, 0, 44);
    ui->lbl_pin_mask = lm;

    lv_obj_t *lh = lv_label_create(mbox);
    lv_obj_set_style_text_font(lh, f_body, 0);
    lv_obj_set_style_text_color(lh, lv_color_hex((ui->pin_mismatch_flag || ui->pin_wrong_flag) ? p.danger : p.text_sub), 0);
    lv_obj_align(lh, LV_ALIGN_TOP_MID, 0, 164);
    ui->lbl_pin_hint = lh;

    static const int kPadCodes[12] = { '1','2','3', '4','5','6', '7','8','9', -2,'0',-1 };
    for (int i = 0; i < 12; ++i) {
        int col = i % 3;
        int row = i / 3;
        lv_obj_t *b = lv_button_create(scr);
        lv_obj_set_pos(b, 168 + col * 384, pad_y0 + row * pad_step_y);
        lv_obj_set_size(b, 336, 196);
        style_elevated_card(b, ui->theme, kPadCodes[i] < 0 ? p.card_inner : p.card, 56);
        lv_obj_set_user_data(b, (void *)(intptr_t)kPadCodes[i]);
        lv_obj_add_event_cb(b, on_pin_key_clicked, LV_EVENT_CLICKED, ui);

        char lb_s[16];
        if (kPadCodes[i] == -2) snprintf(lb_s, sizeof(lb_s), "%s", rec_tr(ui->lang, REC_STR_KEY_CLEAR));
        else if (kPadCodes[i] == -1) snprintf(lb_s, sizeof(lb_s), "%s", rec_tr(ui->lang, REC_STR_KEY_DEL));
        else snprintf(lb_s, sizeof(lb_s), "%c", (char)kPadCodes[i]);

        lv_obj_t *l = lv_label_create(b);
        lv_label_set_text(l, lb_s);
        lv_obj_set_style_text_font(l, kPadCodes[i] < 0 ? f_card : f_hero, 0);
        lv_obj_set_style_text_color(l, lv_color_hex(p.text_main), 0);
        lv_obj_center(l);
    }

    /* Management controls ONLY when NOT in mandatory boot/wake gate (`!pin_gate_locked`) */
    if (!ui->pin_gate_locked) {
        if (ui->pin_state && ui->pin_state->configured &&
            (ui->pin_pad_mode == REC_PIN_MODE_VERIFY_FOR_CHANGE ||
             ui->pin_pad_mode == REC_PIN_MODE_VERIFY_FOR_CLEAR)) {
            int in_chg = (ui->pin_pad_mode == REC_PIN_MODE_VERIFY_FOR_CHANGE);
            lv_obj_t *bs = lv_button_create(scr);
            lv_obj_set_pos(bs, 72, 2864);
            lv_obj_set_size(bs, 628, 156);
            style_elevated_card(bs, ui->theme, in_chg ? p.accent : p.card, 78);
            if (in_chg) lv_obj_set_style_border_width(bs, 0, 0);
            lv_obj_add_event_cb(bs, on_pin_mode_change_clicked, LV_EVENT_CLICKED, ui);
            lv_obj_t *ls = lv_label_create(bs);
            lv_label_set_text(ls, rec_tr(ui->lang, REC_STR_PIN_SETUP_BTN));
            lv_obj_set_style_text_font(ls, f_card, 0);
            lv_obj_set_style_text_color(ls, lv_color_hex(in_chg ? 0xFFFFFFU : p.accent_text), 0);
            lv_obj_center(ls);

            int in_clr = (ui->pin_pad_mode == REC_PIN_MODE_VERIFY_FOR_CLEAR);
            lv_obj_t *bc = lv_button_create(scr);
            lv_obj_set_pos(bc, 740, 2864);
            lv_obj_set_size(bc, 628, 156);
            style_elevated_card(bc, ui->theme, in_clr ? p.danger_btn : p.danger_soft, 78);
            if (in_clr) lv_obj_set_style_border_width(bc, 0, 0);
            lv_obj_add_event_cb(bc, on_pin_mode_clear_clicked, LV_EVENT_CLICKED, ui);
            lv_obj_t *lc = lv_label_create(bc);
            lv_label_set_text(lc, rec_tr(ui->lang, REC_STR_PIN_CLEAR_BTN));
            lv_obj_set_style_text_font(lc, f_card, 0);
            lv_obj_set_style_text_color(lc, lv_color_hex(in_clr ? 0xFFFFFFU : p.danger), 0);
            lv_obj_center(lc);
        }
    }

    refresh_pin_widgets(ui);
    return scr;
}

/* === On-Demand WLAN & Parallel Wireless HDC Page === */
static void on_wifi_master_sw_clicked(lv_event_t *e) {
    if (lv_event_get_code(e) != LV_EVENT_CLICKED) return;
    rec_ui_ctx_t *ui = (rec_ui_ctx_t *)lv_event_get_user_data(e);
    if (!ui) return;
    int on = ui->wifi_snap.enabled ? 0 : 1;
    ui->wifi_req_enable = on;
    ui->wifi_snap.enabled = on;
    ui->wifi_snap.state = on ? REC_WIFI_STARTING : REC_WIFI_OFF;
    ui->wifi_snap.status_code = on ? REC_WSTAT_STARTING : REC_WSTAT_OFF;
    ui->wifi_snap.status_err = 0;
    snprintf(ui->wifi_snap.status_msg, sizeof(ui->wifi_snap.status_msg), "%s",
             rec_tr(ui->lang, on ? REC_STR_WIFI_ST_STARTING : REC_STR_WIFI_ST_OFF));
    queue_action(ui, REC_ACT_WIFI_TOGGLE, REC_HAPTIC_TOGGLE);
    rec_ui_show_view(ui, REC_VIEW_WIFI);
}

static void on_wifi_hdc_sw_clicked(lv_event_t *e) {
    if (lv_event_get_code(e) != LV_EVENT_CLICKED) return;
    rec_ui_ctx_t *ui = (rec_ui_ctx_t *)lv_event_get_user_data(e);
    if (!ui) return;
    int on = ui->wifi_snap.wireless_hdc_enabled ? 0 : 1;
    ui->wifi_req_hdc_enable = on;
    ui->wifi_snap.wireless_hdc_enabled = on;
    queue_action(ui, REC_ACT_WIFI_TOGGLE_HDC, REC_HAPTIC_TOGGLE);
    rec_ui_show_view(ui, REC_VIEW_WIFI);
}

static void on_wifi_ap_clicked(lv_event_t *e) {
    if (lv_event_get_code(e) != LV_EVENT_CLICKED) return;
    lv_obj_t *btn = lv_event_get_target_obj(e);
    rec_ui_ctx_t *ui = (rec_ui_ctx_t *)lv_event_get_user_data(e);
    if (!ui || !btn) return;
    uint32_t idx = (uint32_t)(uintptr_t)lv_obj_get_user_data(btn);
    if (idx >= ui->wifi_snap.ap_count) return;
    ui->wifi_target_ap = ui->wifi_snap.aps[idx];
    ui->wifi_pass_buf[0] = '\0';
    ui->wifi_pass_show = 0;
    ui->wifi_pass_shift = 0;
    ui->wifi_pass_sym = 0;
    if (ui->wifi_target_ap.sec == REC_WIFI_SEC_OPEN) {
        queue_action(ui, REC_ACT_WIFI_CONNECT, REC_HAPTIC_CLICK);
    } else {
        emit_haptic(ui, REC_HAPTIC_CLICK);
        rec_ui_show_view(ui, REC_VIEW_WIFI_PASS);
    }
}

static const char *wifi_band_label(int32_t freq_mhz) {
    if (freq_mhz >= 5925) return "6GHz";
    if (freq_mhz >= 4900) return "5GHz";
    if (freq_mhz > 0)     return "2.4GHz";
    return "WLAN";
}

static void format_wifi_status_text(const rec_ui_ctx_t *ui, const rec_wifi_snapshot_t *ws,
                                    char *out, size_t cap) {
    if (!out || cap == 0U) return;
    if (!ui || !ws) {
        out[0] = '\0';
        return;
    }
    rec_lang_t lang = ui->lang;
    switch (ws->status_code) {
        case REC_WSTAT_OFF:
            snprintf(out, cap, "%s", rec_tr(lang, REC_STR_WIFI_ST_OFF));
            return;
        case REC_WSTAT_STARTING:
            snprintf(out, cap, "%s", rec_tr(lang, REC_STR_WIFI_ST_STARTING));
            return;
        case REC_WSTAT_SCANNING:
            snprintf(out, cap, "%s", rec_tr(lang, REC_STR_WIFI_ST_SCANNING));
            return;
        case REC_WSTAT_SCANNING_FOUND:
            snprintf(out, cap, rec_tr(lang, REC_STR_WIFI_ST_SCANNING_FOUND_FMT),
                     (unsigned)ws->ap_count);
            return;
        case REC_WSTAT_READY:
            snprintf(out, cap, "%s", rec_tr(lang, REC_STR_WIFI_ST_READY));
            return;
        case REC_WSTAT_FOUND_APS:
            if (ws->ap_count == 1U) {
                snprintf(out, cap, "%s", rec_tr(lang, REC_STR_WIFI_ST_FOUND_ONE));
            } else if (ws->ap_count > 1U) {
                snprintf(out, cap, rec_tr(lang, REC_STR_WIFI_ST_FOUND_MANY_FMT),
                         (unsigned)ws->ap_count);
            } else {
                snprintf(out, cap, "%s", rec_tr(lang, REC_STR_WIFI_ST_NONE_FOUND));
            }
            return;
        case REC_WSTAT_NONE_FOUND:
            snprintf(out, cap, "%s", rec_tr(lang, REC_STR_WIFI_ST_NONE_FOUND));
            return;
        case REC_WSTAT_DISCONNECTED:
            snprintf(out, cap, "%s", rec_tr(lang, REC_STR_WIFI_ST_DISCONNECTED));
            return;
        case REC_WSTAT_CONNECTING:
            snprintf(out, cap, "%s", rec_tr(lang, REC_STR_WIFI_ST_CONNECTING));
            return;
        case REC_WSTAT_RETRYING:
            snprintf(out, cap, "%s", rec_tr(lang, REC_STR_WIFI_ST_RETRYING));
            return;
        case REC_WSTAT_OBTAINING_IP:
            snprintf(out, cap, "%s", rec_tr(lang, REC_STR_WIFI_ST_OBTAINING_IP));
            return;
        case REC_WSTAT_CONNECTED:
            snprintf(out, cap, "%s", rec_tr(lang, REC_STR_WIFI_CONNECTED_TAG));
            return;
        case REC_WSTAT_ERR_PASS_SHORT:
            snprintf(out, cap, "%s", rec_tr(lang, REC_STR_WIFI_ST_ERR_PASS_SHORT));
            return;
        case REC_WSTAT_ERR_PASS_INVALID:
            snprintf(out, cap, "%s", rec_tr(lang, REC_STR_WIFI_ST_ERR_PASS_INVALID));
            return;
        case REC_WSTAT_ERR_AUTH_FAIL:
            snprintf(out, cap, "%s", rec_tr(lang, REC_STR_WIFI_ST_ERR_AUTH_FAIL));
            return;
        case REC_WSTAT_ERR_DHCP_FAIL:
            snprintf(out, cap, "%s", rec_tr(lang, REC_STR_WIFI_ST_ERR_DHCP_FAIL));
            return;
        case REC_WSTAT_ERR_HW_FAIL:
            snprintf(out, cap, rec_tr(lang, REC_STR_WIFI_ST_ERR_HW_FAIL_FMT),
                     (int)ws->status_err);
            return;
        case REC_WSTAT_ERR_CFG_FAIL:
            snprintf(out, cap, "%s", rec_tr(lang, REC_STR_WIFI_ST_ERR_CFG_FAIL));
            return;
        case REC_WSTAT_ERR_SCAN_FAIL:
            snprintf(out, cap, "%s", rec_tr(lang, REC_STR_WIFI_ST_ERR_SCAN_FAIL));
            return;
        case REC_WSTAT_NONE:
        default:
            break;
    }
    if (ws->status_msg[0]) {
        snprintf(out, cap, "%s", ws->status_msg);
        return;
    }
    if (ws->state == REC_WIFI_OFF) {
        snprintf(out, cap, "%s", rec_tr(lang, REC_STR_WIFI_ST_OFF));
    } else if (ws->state == REC_WIFI_STARTING) {
        snprintf(out, cap, "%s", rec_tr(lang, REC_STR_WIFI_ST_STARTING));
    } else if (ws->state == REC_WIFI_SCANNING) {
        snprintf(out, cap, "%s", rec_tr(lang, REC_STR_WIFI_ST_SCANNING));
    } else if (ws->state == REC_WIFI_CONNECTED) {
        snprintf(out, cap, "%s", rec_tr(lang, REC_STR_WIFI_CONNECTED_TAG));
    } else {
        snprintf(out, cap, "%s", rec_tr(lang, REC_STR_WIFI_ST_READY));
    }
}

static lv_obj_t *build_wifi_screen(rec_ui_ctx_t *ui) {
    rec_palette_t p = get_palette(ui->theme);
    const lv_font_t *f_card = font_or(ui->font_card, LV_FONT_DEFAULT);
    const lv_font_t *f_body = font_or(ui->font_body, LV_FONT_DEFAULT);
    const lv_font_t *f_mono = font_or(ui->font_mono, LV_FONT_DEFAULT);

    lv_obj_t *scr = create_fullscreen_subpage(
        ui, rec_tr(ui->lang, REC_STR_WIFI_TITLE), REC_ACT_BACK_HOME, REC_VIEW_HOME);

    const rec_wifi_snapshot_t *ws = &ui->wifi_snap;
    int is_on = ws->enabled ? 1 : 0;
    int is_conn = (is_on && ws->state == REC_WIFI_CONNECTED && ws->ip_addr[0] != '\0');

    if (is_on) {
        int starting = (ws->state == REC_WIFI_STARTING);
        int scanning = (ws->state == REC_WIFI_SCANNING);
        int busy = (starting || scanning);
        rec_str_id_t btn_sid = starting ? REC_STR_WIFI_STARTING_BTN
                                        : (scanning ? REC_STR_WIFI_SCANNING_BTN : REC_STR_WIFI_SCAN_BTN);
        (void)make_pill_btn(scr, ui, 1100, 178, 284, 88, 44,
                            busy ? p.card_inner : p.accent_soft,
                            busy ? p.text_sub : p.accent_text,
                            rec_tr(ui->lang, btn_sid),
                            f_body, REC_ACT_WIFI_SCAN);
    }

    /* 1. Master WLAN Switch & Connection Status Card */
    int32_t c1_y = 296;
    int32_t c1_h = is_conn ? 388 : 264;
    lv_obj_t *c1 = lv_obj_create(scr);
    lv_obj_remove_flag(c1, LV_OBJ_FLAG_SCROLLABLE);
    lv_obj_set_pos(c1, 56, c1_y);
    lv_obj_set_size(c1, 1328, c1_h);
    style_elevated_card(c1, ui->theme, p.card, 68);

    lv_obj_t *lt1 = lv_label_create(c1);
    lv_label_set_text(lt1, rec_tr(ui->lang, REC_STR_WIFI_SWITCH));
    lv_obj_set_style_text_font(lt1, f_card, 0);
    lv_obj_set_style_text_color(lt1, lv_color_hex(p.text_main), 0);
    lv_obj_set_pos(lt1, 48, 44);

    lv_obj_t *sw1_btn = lv_button_create(c1);
    lv_obj_set_pos(sw1_btn, 1112, 26);
    lv_obj_set_size(sw1_btn, 184, 100);
    lv_obj_set_style_bg_opa(sw1_btn, LV_OPA_TRANSP, 0);
    lv_obj_set_style_border_width(sw1_btn, 0, 0);
    lv_obj_set_style_shadow_width(sw1_btn, 0, 0);
    lv_obj_add_event_cb(sw1_btn, on_wifi_master_sw_clicked, LV_EVENT_CLICKED, ui);

    lv_obj_t *sw1 = lv_switch_create(sw1_btn);
    lv_obj_set_size(sw1, 136, 76);
    lv_obj_center(sw1);
    style_hmos_switch(sw1, ui->theme, p.accent, is_on, 0);

    if (!is_on && ws->state != REC_WIFI_ERROR) {
        lv_obj_t *lh = lv_label_create(c1);
        lv_label_set_long_mode(lh, LV_LABEL_LONG_WRAP);
        lv_obj_set_width(lh, 1224);
        lv_label_set_text(lh, rec_tr(ui->lang, REC_STR_WIFI_OFF_HINT));
        lv_obj_set_style_text_font(lh, f_body, 0);
        lv_obj_set_style_text_color(lh, lv_color_hex(p.text_sub), 0);
        lv_obj_set_pos(lh, 48, 136);
    } else if (!is_conn) {
        char st_line[128];
        format_wifi_status_text(ui, ws, st_line, sizeof(st_line));
        lv_obj_t *ls = lv_label_create(c1);
        lv_label_set_long_mode(ls, LV_LABEL_LONG_DOT);
        lv_obj_set_size(ls, 1224, 56);
        lv_label_set_text(ls, st_line);
        lv_obj_set_style_text_font(ls, f_body, 0);
        lv_obj_set_style_text_color(
            ls, lv_color_hex(ws->state == REC_WIFI_ERROR ? p.danger : p.accent_text), 0);
        lv_obj_set_pos(ls, 48, 148);
    } else {
        lv_obj_t *div = lv_obj_create(c1);
        lv_obj_remove_flag(div, LV_OBJ_FLAG_SCROLLABLE | LV_OBJ_FLAG_CLICKABLE);
        lv_obj_set_pos(div, 48, 140);
        lv_obj_set_size(div, 1232, 1);
        lv_obj_set_style_bg_color(div, lv_color_hex(p.divider), 0);
        lv_obj_set_style_bg_opa(div, ui->theme == REC_THEME_OLED_DARK ? 22 : 255, 0);
        lv_obj_set_style_border_width(div, 0, 0);

        lv_obj_t *lssid = lv_label_create(c1);
        lv_label_set_long_mode(lssid, LV_LABEL_LONG_DOT);
        lv_obj_set_size(lssid, 880, 68);
        lv_label_set_text(lssid, ws->connected_ssid);
        lv_obj_set_style_text_font(lssid, f_card, 0);
        lv_obj_set_style_text_color(lssid, lv_color_hex(p.ok), 0);
        lv_obj_set_pos(lssid, 48, 162);

        char ip_line[128];
        if (ws->connected_link_mbps > 0 && ws->connected_bw_mhz > 0) {
            snprintf(ip_line, sizeof(ip_line), "IP %s   %s %dMHz   %d Mbps",
                     ws->ip_addr, wifi_band_label(ws->connected_freq_mhz),
                     (int)ws->connected_bw_mhz, (int)ws->connected_link_mbps);
        } else if (ws->connected_link_mbps > 0) {
            snprintf(ip_line, sizeof(ip_line), "IP %s   %s   %d Mbps",
                     ws->ip_addr, wifi_band_label(ws->connected_freq_mhz),
                     (int)ws->connected_link_mbps);
        } else {
            snprintf(ip_line, sizeof(ip_line), "IP %s   %s   %d dBm",
                     ws->ip_addr, wifi_band_label(ws->connected_freq_mhz),
                     (int)ws->connected_rssi_dbm);
        }
        lv_obj_t *lip = lv_label_create(c1);
        lv_label_set_long_mode(lip, LV_LABEL_LONG_DOT);
        lv_obj_set_size(lip, 880, 48);
        lv_label_set_text(lip, ip_line);
        lv_obj_set_style_text_font(lip, f_mono, 0);
        lv_obj_set_style_text_color(lip, lv_color_hex(p.text_main), 0);
        lv_obj_set_pos(lip, 48, 248);

        char gw_line[128];
        snprintf(gw_line, sizeof(gw_line), "%s %s   DNS %s   %d dBm",
                 rec_tr(ui->lang, REC_STR_WIFI_GW_LABEL),
                 ws->gateway[0] ? ws->gateway : "-",
                 ws->dns_addr[0] ? ws->dns_addr : "-",
                 (int)ws->connected_rssi_dbm);
        lv_obj_t *lgw = lv_label_create(c1);
        lv_label_set_long_mode(lgw, LV_LABEL_LONG_DOT);
        lv_obj_set_size(lgw, 880, 44);
        lv_label_set_text(lgw, gw_line);
        lv_obj_set_style_text_font(lgw, f_mono, 0);
        lv_obj_set_style_text_color(lgw, lv_color_hex(p.text_sub), 0);
        lv_obj_set_pos(lgw, 48, 306);

        (void)make_pill_btn(c1, ui, 964, 212, 316, 112, 56,
                            p.danger_soft, p.danger,
                            rec_tr(ui->lang, REC_STR_WIFI_DISCONNECT_BTN),
                            f_body, REC_ACT_WIFI_DISCONNECT);
    }

    /* 2. Parallel Independent Wireless HDC Card (`TCP :5555`) */
    int32_t c2_y = c1_y + c1_h + 28;
    int32_t c2_h = 286;
    lv_obj_t *c2 = lv_obj_create(scr);
    lv_obj_remove_flag(c2, LV_OBJ_FLAG_SCROLLABLE);
    lv_obj_set_pos(c2, 56, c2_y);
    lv_obj_set_size(c2, 1328, c2_h);
    style_elevated_card(c2, ui->theme, p.card, 68);

    lv_obj_t *lt2 = lv_label_create(c2);
    lv_label_set_text(lt2, rec_tr(ui->lang, REC_STR_WIFI_WHDC_TITLE));
    lv_obj_set_style_text_font(lt2, f_card, 0);
    lv_obj_set_style_text_color(lt2, lv_color_hex(p.text_main), 0);
    lv_obj_set_pos(lt2, 48, 40);

    lv_obj_t *sw2_btn = lv_button_create(c2);
    lv_obj_set_pos(sw2_btn, 1112, 22);
    lv_obj_set_size(sw2_btn, 184, 100);
    lv_obj_set_style_bg_opa(sw2_btn, LV_OPA_TRANSP, 0);
    lv_obj_set_style_border_width(sw2_btn, 0, 0);
    lv_obj_set_style_shadow_width(sw2_btn, 0, 0);
    lv_obj_add_event_cb(sw2_btn, on_wifi_hdc_sw_clicked, LV_EVENT_CLICKED, ui);

    lv_obj_t *sw2 = lv_switch_create(sw2_btn);
    lv_obj_set_size(sw2, 136, 76);
    lv_obj_center(sw2);
    style_hmos_switch(sw2, ui->theme, p.accent, ws->wireless_hdc_enabled, 0);

    if (is_conn && ws->wireless_hdc_active && ws->pin_allowed) {
        lv_obj_t *cmd_box = lv_obj_create(c2);
        lv_obj_remove_flag(cmd_box, LV_OBJ_FLAG_SCROLLABLE | LV_OBJ_FLAG_CLICKABLE);
        lv_obj_set_pos(cmd_box, 48, 136);
        lv_obj_set_size(cmd_box, 1232, 112);
        style_elevated_card(cmd_box, ui->theme, p.accent_soft, 36);

        char cmd_txt[96];
        snprintf(cmd_txt, sizeof(cmd_txt), "hdc tconn %s:%u",
                 ws->ip_addr, (unsigned)(ws->wireless_hdc_port ? ws->wireless_hdc_port : REC_WIFI_TCP_HDC_PORT));
        lv_obj_t *lcmd = lv_label_create(cmd_box);
        lv_label_set_text(lcmd, cmd_txt);
        lv_obj_set_style_text_font(lcmd, f_body, 0);
        lv_obj_set_style_text_color(lcmd, lv_color_hex(p.accent_text), 0);
        lv_obj_center(lcmd);
    } else {
        lv_obj_t *lsub2 = lv_label_create(c2);
        lv_label_set_long_mode(lsub2, LV_LABEL_LONG_WRAP);
        lv_obj_set_width(lsub2, 1224);
        lv_label_set_text(
            lsub2,
            rec_tr(ui->lang, !ws->pin_allowed ? REC_STR_WIFI_WHDC_PIN_LOCKED : REC_STR_WIFI_WHDC_SUB));
        lv_obj_set_style_text_font(lsub2, f_body, 0);
        lv_obj_set_style_text_color(lsub2, lv_color_hex(p.text_sub), 0);
        lv_obj_set_pos(lsub2, 48, 140);
    }

    /* 3. Scrollable Nearby Networks List (only rendered when WLAN is ON) */
    if (is_on) {
        int32_t c3_y = c2_y + c2_h + 28;
        int32_t c3_h = 3016 - c3_y;
        if (c3_h < 420) c3_h = 420;

        lv_obj_t *c3 = lv_obj_create(scr);
        lv_obj_remove_flag(c3, LV_OBJ_FLAG_SCROLLABLE);
        lv_obj_set_pos(c3, 56, c3_y);
        lv_obj_set_size(c3, 1328, c3_h);
        style_elevated_card(c3, ui->theme, p.card, 68);

        lv_obj_t *lsec = lv_label_create(c3);
        lv_label_set_text(lsec, rec_tr(ui->lang, REC_STR_WIFI_NEARBY_TITLE));
        lv_obj_set_style_text_font(lsec, f_body, 0);
        lv_obj_set_style_text_color(lsec, lv_color_hex(p.text_sub), 0);
        lv_obj_set_pos(lsec, 48, 28);

        lv_obj_t *list = lv_obj_create(c3);
        lv_obj_set_pos(list, 0, 92);
        lv_obj_set_size(list, 1328, c3_h - 108);
        lv_obj_set_scroll_dir(list, LV_DIR_VER);
        lv_obj_set_style_bg_opa(list, LV_OPA_TRANSP, 0);
        lv_obj_set_style_border_width(list, 0, 0);
        lv_obj_set_style_pad_all(list, 0, 0);

        if (ws->ap_count == 0U) {
            lv_obj_t *le = lv_label_create(list);
            lv_label_set_text(le, rec_tr(ui->lang,
                                         (ws->state == REC_WIFI_SCANNING || ws->state == REC_WIFI_STARTING)
                                             ? REC_STR_WIFI_SEARCHING_EMPTY
                                             : REC_STR_WIFI_NO_NET_EMPTY));
            lv_obj_set_style_text_font(le, f_body, 0);
            lv_obj_set_style_text_color(le, lv_color_hex(p.text_sub), 0);
            lv_obj_center(le);
        } else {
            for (uint32_t i = 0; i < ws->ap_count; ++i) {
                const rec_wifi_ap_t *ap = &ws->aps[i];
                lv_obj_t *row = lv_button_create(list);
                lv_obj_set_pos(row, 32, (int32_t)i * 168);
                lv_obj_set_size(row, 1264, 152);
                style_elevated_card(row, ui->theme, ap->connected ? p.accent_soft : p.card_inner, 44);
                lv_obj_set_user_data(row, (void *)(uintptr_t)i);
                lv_obj_add_event_cb(row, on_wifi_ap_clicked, LV_EVENT_CLICKED, ui);

                lv_obj_t *lna = lv_label_create(row);
                lv_label_set_long_mode(lna, LV_LABEL_LONG_DOT);
                lv_obj_set_size(lna, 860, 64);
                lv_label_set_text(lna, ap->ssid);
                lv_obj_set_style_text_font(lna, f_card, 0);
                lv_obj_set_style_text_color(lna, lv_color_hex(ap->connected ? p.accent_text : p.text_main), 0);
                lv_obj_set_pos(lna, 36, 22);

                const char *sec_s = (ap->sec == REC_WIFI_SEC_WPA3) ? "WPA3"
                                  : (ap->sec == REC_WIFI_SEC_WPA2) ? "WPA2"
                                  : rec_tr(ui->lang, REC_STR_WIFI_SEC_OPEN);
                char meta[96];
                snprintf(meta, sizeof(meta), "%s   %s   %d dBm",
                         wifi_band_label(ap->freq_mhz), sec_s, (int)ap->rssi_dbm);
                lv_obj_t *lmt = lv_label_create(row);
                lv_label_set_long_mode(lmt, LV_LABEL_LONG_DOT);
                lv_obj_set_size(lmt, 860, 44);
                lv_label_set_text(lmt, meta);
                lv_obj_set_style_text_font(lmt, f_mono, 0);
                lv_obj_set_style_text_color(lmt, lv_color_hex(p.text_sub), 0);
                lv_obj_set_pos(lmt, 36, 94);

                lv_obj_t *badge = lv_obj_create(row);
                lv_obj_remove_flag(badge, LV_OBJ_FLAG_SCROLLABLE | LV_OBJ_FLAG_CLICKABLE);
                lv_obj_set_pos(badge, 1004, 44);
                lv_obj_set_size(badge, 224, 64);
                uint32_t ok_bg = (ui->theme == REC_THEME_OLED_DARK) ? 0x102820U : 0xE6F4EEU;
                uint32_t ok_fg = (ui->theme == REC_THEME_OLED_DARK) ? 0x34B388U : 0x23644CU;
                style_elevated_card(badge, ui->theme, ap->connected ? ok_bg : p.card, 32);
                lv_obj_t *lb = lv_label_create(badge);
                lv_label_set_text(lb, ap->connected
                                          ? rec_tr(ui->lang, REC_STR_WIFI_CONNECTED_TAG)
                                          : sec_s);
                lv_obj_set_style_text_font(lb, f_mono, 0);
                lv_obj_set_style_text_color(lb, lv_color_hex(ap->connected ? ok_fg : p.text_sub), 0);
                lv_obj_center(lb);
            }
        }
    }

    return scr;
}

/* === Wi-Fi Password Bottom Sheet (`sheet_y=2110`, Zero Redundant Close, Normal Horizontal IME) === */
enum {
    WPASS_K_BS     = -1,
    WPASS_K_CLEAR  = -2,
    WPASS_K_SHIFT  = -3,
    WPASS_K_SYM    = -4,
    WPASS_K_SHOW   = -5,
    WPASS_K_SUBMIT = -6
};

static void refresh_wifi_pass_label(rec_ui_ctx_t *ui) {
    if (!ui || !ui->lbl_wifi_pass_in) return;
    rec_palette_t p = get_palette(ui->theme);
    size_t len = strlen(ui->wifi_pass_buf);
    if (len == 0U) {
        lv_label_set_text((lv_obj_t *)ui->lbl_wifi_pass_in, rec_tr(ui->lang, REC_STR_WIFI_PASS_HINT));
        lv_obj_set_style_text_color((lv_obj_t *)ui->lbl_wifi_pass_in, lv_color_hex(p.text_sub), 0);
    } else if (ui->wifi_pass_show) {
        lv_label_set_text((lv_obj_t *)ui->lbl_wifi_pass_in, ui->wifi_pass_buf);
        lv_obj_set_style_text_color((lv_obj_t *)ui->lbl_wifi_pass_in, lv_color_hex(p.text_main), 0);
    } else {
        char mask[REC_WIFI_PSK_MAX];
        size_t n = len < sizeof(mask) - 1U ? len : sizeof(mask) - 1U;
        for (size_t i = 0; i < n; ++i) mask[i] = '*';
        mask[n] = '\0';
        lv_label_set_text((lv_obj_t *)ui->lbl_wifi_pass_in, mask);
        lv_obj_set_style_text_color((lv_obj_t *)ui->lbl_wifi_pass_in, lv_color_hex(p.text_main), 0);
    }
}

static void on_wifi_pass_key_clicked(lv_event_t *e) {
    if (lv_event_get_code(e) != LV_EVENT_CLICKED) return;
    lv_obj_t *t = lv_event_get_target_obj(e);
    rec_ui_ctx_t *ui = (rec_ui_ctx_t *)lv_event_get_user_data(e);
    if (!ui || !t) return;
    int code = (int)(intptr_t)lv_obj_get_user_data(t);
    emit_haptic(ui, REC_HAPTIC_CLICK);

    if (code == WPASS_K_BS) {
        size_t n = strlen(ui->wifi_pass_buf);
        if (n > 0U) ui->wifi_pass_buf[n - 1U] = '\0';
        refresh_wifi_pass_label(ui);
        return;
    }
    if (code == WPASS_K_CLEAR) {
        ui->wifi_pass_buf[0] = '\0';
        refresh_wifi_pass_label(ui);
        return;
    }
    if (code == WPASS_K_SHIFT) {
        ui->wifi_pass_shift = !ui->wifi_pass_shift;
        rec_ui_show_view(ui, REC_VIEW_WIFI_PASS);
        return;
    }
    if (code == WPASS_K_SYM) {
        ui->wifi_pass_sym = !ui->wifi_pass_sym;
        rec_ui_show_view(ui, REC_VIEW_WIFI_PASS);
        return;
    }
    if (code == WPASS_K_SHOW) {
        ui->wifi_pass_show = !ui->wifi_pass_show;
        rec_ui_show_view(ui, REC_VIEW_WIFI_PASS);
        return;
    }
    if (code == WPASS_K_SUBMIT) {
        if (strlen(ui->wifi_pass_buf) >= 8U || ui->wifi_target_ap.sec == REC_WIFI_SEC_OPEN) {
            queue_action(ui, REC_ACT_WIFI_CONNECT, REC_HAPTIC_CLICK);
            rec_ui_show_view(ui, REC_VIEW_WIFI);
        }
        return;
    }
    if (code >= 0x20 && code <= 0x7E) {
        size_t n = strlen(ui->wifi_pass_buf);
        if (n + 1U < sizeof(ui->wifi_pass_buf)) {
            ui->wifi_pass_buf[n] = (char)code;
            ui->wifi_pass_buf[n + 1U] = '\0';
        }
        refresh_wifi_pass_label(ui);
    }
}

static lv_obj_t *build_wifi_pass_sheet(rec_ui_ctx_t *ui) {
    rec_palette_t p = get_palette(ui->theme);
    const lv_font_t *f_card = font_or(ui->font_card, LV_FONT_DEFAULT);
    const lv_font_t *f_body = font_or(ui->font_body, LV_FONT_DEFAULT);
    const lv_font_t *f_mono = font_or(ui->font_mono, LV_FONT_DEFAULT);

    lv_obj_t *sh = NULL;
    lv_obj_t *scr = create_bottom_sheet_screen(ui, 2110, REC_STR_COUNT,
                                               REC_ACT_NONE, REC_VIEW_WIFI, &sh);

    /* Dynamic SSID Title + Security Badge */
    lv_obj_t *lssid = lv_label_create(sh);
    lv_label_set_long_mode(lssid, LV_LABEL_LONG_DOT);
    lv_obj_set_size(lssid, 1020, 68);
    lv_label_set_text(lssid, ui->wifi_target_ap.ssid[0] ? ui->wifi_target_ap.ssid : "WLAN");
    lv_obj_set_style_text_font(lssid, f_card, 0);
    lv_obj_set_style_text_color(lssid, lv_color_hex(p.text_main), 0);
    lv_obj_set_pos(lssid, 52, 54);

    lv_obj_t *sbadge = lv_obj_create(sh);
    lv_obj_remove_flag(sbadge, LV_OBJ_FLAG_SCROLLABLE | LV_OBJ_FLAG_CLICKABLE);
    lv_obj_set_pos(sbadge, 1116, 54);
    lv_obj_set_size(sbadge, 200, 60);
    style_elevated_card(sbadge, ui->theme, p.accent_soft, 30);
    lv_obj_t *lsb = lv_label_create(sbadge);
    lv_label_set_text(lsb, ui->wifi_target_ap.sec == REC_WIFI_SEC_WPA3 ? "WPA3" : "WPA2");
    lv_obj_set_style_text_font(lsb, f_mono, 0);
    lv_obj_set_style_text_color(lsb, lv_color_hex(p.accent_text), 0);
    lv_obj_center(lsb);

    /* Wide Password Box + Show/Hide Toggle (`Y = 144..252`; single Connect button on keyboard bottom-right!) */
    lv_obj_t *ibox = lv_obj_create(sh);
    lv_obj_remove_flag(ibox, LV_OBJ_FLAG_SCROLLABLE);
    lv_obj_set_pos(ibox, 48, 144);
    lv_obj_set_size(ibox, 1072, 108);
    style_elevated_card(ibox, ui->theme, p.card_inner, 36);
    lv_obj_t *lin = lv_label_create(ibox);
    lv_label_set_long_mode(lin, LV_LABEL_LONG_DOT);
    lv_obj_set_size(lin, 1004, 50);
    lv_obj_set_style_text_font(lin, f_mono, 0);
    lv_obj_align(lin, LV_ALIGN_LEFT_MID, 32, 0);
    ui->lbl_wifi_pass_in = lin;
    refresh_wifi_pass_label(ui);

    lv_obj_t *bshow = lv_button_create(sh);
    lv_obj_set_pos(bshow, 1136, 144);
    lv_obj_set_size(bshow, 184, 108);
    style_elevated_card(bshow, ui->theme, p.card, 54);
    style_key_press_feedback(bshow, ui->theme, p.accent_soft);
    lv_obj_set_user_data(bshow, (void *)(intptr_t)WPASS_K_SHOW);
    lv_obj_add_event_cb(bshow, on_wifi_pass_key_clicked, LV_EVENT_CLICKED, ui);
    lv_obj_t *lsh = lv_label_create(bshow);
    lv_label_set_text(lsh, rec_tr(ui->lang, ui->wifi_pass_show ? REC_STR_WIFI_HIDE_PASS : REC_STR_WIFI_SHOW_PASS));
    lv_obj_set_style_text_font(lsh, f_body, 0);
    lv_obj_set_style_text_color(lsh, lv_color_hex(p.text_main), 0);
    lv_obj_center(lsh);

    /* 5-Row Full Normal Horizontal IME Keyboard (`121x106`, `127x106`, `126x106`) */
    const char *r0 = ui->wifi_pass_sym ? "!@#$%^&*()" : "1234567890";
    const char *r1 = ui->wifi_pass_sym ? "~`\"':;<>?=" : "qwertyuiop";
    const char *r2 = ui->wifi_pass_sym ? "+[]{}\\|_*" : "asdfghjkl";
    const char *r3 = ui->wifi_pass_sym ? "-_=,./?"    : "zxcvbnm";

    for (int k = 0; k < 10; ++k) {
        char ch = r0[k];
        char ks[2] = { ch, '\0' };
        lv_obj_t *kb = lv_button_create(sh);
        lv_obj_set_pos(kb, 32 + k * 131, 282);
        lv_obj_set_size(kb, 121, 100);
        style_elevated_card(kb, ui->theme, p.card, 24);
        style_key_press_feedback(kb, ui->theme, p.accent_soft);
        lv_obj_set_user_data(kb, (void *)(intptr_t)(unsigned char)ch);
        lv_obj_add_event_cb(kb, on_wifi_pass_key_clicked, LV_EVENT_CLICKED, ui);
        lv_obj_t *kl = lv_label_create(kb);
        lv_label_set_text(kl, ks);
        lv_obj_set_style_text_font(kl, f_card, 0);
        lv_obj_set_style_text_color(kl, lv_color_hex(p.text_main), 0);
        lv_obj_center(kl);
    }

    for (int k = 0; k < 10; ++k) {
        char ch = r1[k];
        if (!ui->wifi_pass_sym && ui->wifi_pass_shift && ch >= 'a' && ch <= 'z') ch = (char)(ch - 'a' + 'A');
        char ks[2] = { ch, '\0' };
        lv_obj_t *kb = lv_button_create(sh);
        lv_obj_set_pos(kb, 32 + k * 131, 394);
        lv_obj_set_size(kb, 121, 106);
        style_elevated_card(kb, ui->theme, p.card, 26);
        style_key_press_feedback(kb, ui->theme, p.accent_soft);
        lv_obj_set_user_data(kb, (void *)(intptr_t)(unsigned char)ch);
        lv_obj_add_event_cb(kb, on_wifi_pass_key_clicked, LV_EVENT_CLICKED, ui);
        lv_obj_t *kl = lv_label_create(kb);
        lv_label_set_text(kl, ks);
        lv_obj_set_style_text_font(kl, f_card, 0);
        lv_obj_set_style_text_color(kl, lv_color_hex(p.text_main), 0);
        lv_obj_center(kl);
    }

    for (int k = 0; k < 9; ++k) {
        char ch = r2[k];
        if (!ui->wifi_pass_sym && ui->wifi_pass_shift && ch >= 'a' && ch <= 'z') ch = (char)(ch - 'a' + 'A');
        char ks[2] = { ch, '\0' };
        lv_obj_t *kb = lv_button_create(sh);
        lv_obj_set_pos(kb, 72 + k * 137, 512);
        lv_obj_set_size(kb, 127, 106);
        style_elevated_card(kb, ui->theme, p.card, 26);
        style_key_press_feedback(kb, ui->theme, p.accent_soft);
        lv_obj_set_user_data(kb, (void *)(intptr_t)(unsigned char)ch);
        lv_obj_add_event_cb(kb, on_wifi_pass_key_clicked, LV_EVENT_CLICKED, ui);
        lv_obj_t *kl = lv_label_create(kb);
        lv_label_set_text(kl, ks);
        lv_obj_set_style_text_font(kl, f_card, 0);
        lv_obj_set_style_text_color(kl, lv_color_hex(p.text_main), 0);
        lv_obj_center(kl);
    }

    lv_obj_t *bshf = lv_button_create(sh);
    lv_obj_set_pos(bshf, 32, 630);
    lv_obj_set_size(bshf, 166, 106);
    style_elevated_card(bshf, ui->theme, (!ui->wifi_pass_sym && ui->wifi_pass_shift) ? p.accent : p.card_inner, 26);
    style_key_press_feedback(bshf, ui->theme, p.accent_soft);
    lv_obj_set_user_data(bshf, (void *)(intptr_t)(ui->wifi_pass_sym ? (int)'|' : (int)WPASS_K_SHIFT));
    lv_obj_add_event_cb(bshf, on_wifi_pass_key_clicked, LV_EVENT_CLICKED, ui);
    lv_obj_t *lshf = lv_label_create(bshf);
    lv_label_set_text(lshf, ui->wifi_pass_sym ? "|" : "Shift");
    lv_obj_set_style_text_font(lshf, f_body, 0);
    lv_obj_set_style_text_color(lshf, lv_color_hex((!ui->wifi_pass_sym && ui->wifi_pass_shift) ? 0xFFFFFFU : p.text_main), 0);
    lv_obj_center(lshf);

    for (int k = 0; k < 7; ++k) {
        char ch = r3[k];
        if (!ui->wifi_pass_sym && ui->wifi_pass_shift && ch >= 'a' && ch <= 'z') ch = (char)(ch - 'a' + 'A');
        char ks[2] = { ch, '\0' };
        lv_obj_t *kb = lv_button_create(sh);
        lv_obj_set_pos(kb, 210 + k * 136, 630);
        lv_obj_set_size(kb, 126, 106);
        style_elevated_card(kb, ui->theme, p.card, 26);
        style_key_press_feedback(kb, ui->theme, p.accent_soft);
        lv_obj_set_user_data(kb, (void *)(intptr_t)(unsigned char)ch);
        lv_obj_add_event_cb(kb, on_wifi_pass_key_clicked, LV_EVENT_CLICKED, ui);
        lv_obj_t *kl = lv_label_create(kb);
        lv_label_set_text(kl, ks);
        lv_obj_set_style_text_font(kl, f_card, 0);
        lv_obj_set_style_text_color(kl, lv_color_hex(p.text_main), 0);
        lv_obj_center(kl);
    }

    lv_obj_t *bdel = lv_button_create(sh);
    lv_obj_set_pos(bdel, 1164, 630);
    lv_obj_set_size(bdel, 172, 106);
    style_elevated_card(bdel, ui->theme, p.card_inner, 26);
    style_key_press_feedback(bdel, ui->theme, p.accent_soft);
    lv_obj_set_user_data(bdel, (void *)(intptr_t)WPASS_K_BS);
    lv_obj_add_event_cb(bdel, on_wifi_pass_key_clicked, LV_EVENT_CLICKED, ui);
    lv_obj_t *ldel = lv_label_create(bdel);
    lv_label_set_text(ldel, rec_tr(ui->lang, REC_STR_KEY_DEL));
    lv_obj_set_style_text_font(ldel, f_body, 0);
    lv_obj_set_style_text_color(ldel, lv_color_hex(p.text_main), 0);
    lv_obj_center(ldel);

    /* Bottom Row (`Y = 748..858`): ?123/ABC | Space | Clear | Connect */
    static const struct {
        int32_t x, w;
        int code;
        int is_accent;
    } kBotW[4] = {
        {   32, 220, WPASS_K_SYM,    0 },
        {  264, 556, ' ',            0 },
        {  832, 216, WPASS_K_CLEAR,  0 },
        { 1060, 276, WPASS_K_SUBMIT, 1 }
    };
    for (int i = 0; i < 4; ++i) {
        const char *lbl = "";
        if (i == 0) lbl = ui->wifi_pass_sym ? "ABC" : "?123";
        else if (i == 1) lbl = rec_tr(ui->lang, REC_STR_TERM_SPACE);
        else if (i == 2) lbl = rec_tr(ui->lang, REC_STR_KEY_CLEAR);
        else lbl = rec_tr(ui->lang, REC_STR_WIFI_CONNECT_BTN);

        lv_obj_t *bb = lv_button_create(sh);
        lv_obj_set_pos(bb, kBotW[i].x, 748);
        lv_obj_set_size(bb, kBotW[i].w, 110);
        style_elevated_card(bb, ui->theme, kBotW[i].is_accent ? p.accent : p.card_inner, 32);
        if (kBotW[i].is_accent) lv_obj_set_style_border_width(bb, 0, 0);
        style_key_press_feedback(bb, ui->theme, p.accent_soft);
        lv_obj_set_user_data(bb, (void *)(intptr_t)kBotW[i].code);
        lv_obj_add_event_cb(bb, on_wifi_pass_key_clicked, LV_EVENT_CLICKED, ui);
        lv_obj_t *bl = lv_label_create(bb);
        lv_label_set_text(bl, lbl);
        lv_obj_set_style_text_font(bl, f_body, 0);
        lv_obj_set_style_text_color(bl, lv_color_hex(kBotW[i].is_accent ? 0xFFFFFFU : p.text_main), 0);
        lv_obj_center(bl);
    }

    return scr;
}

/* === HarmonyOS-Style 120fps Edge-Swipe Back Indicator Overlay === */
static void attach_edge_back_overlay(lv_obj_t *scr, rec_ui_ctx_t *ui) {
    if (!scr || !ui) return;
    rec_palette_t p = get_palette(ui->theme);

    lv_obj_t *pill = lv_obj_create(scr);
    lv_obj_remove_flag(pill, LV_OBJ_FLAG_SCROLLABLE | LV_OBJ_FLAG_CLICKABLE);
    lv_obj_set_size(pill, 220, 196);
    lv_obj_set_style_radius(pill, 98, 0);
    lv_obj_set_style_pad_all(pill, 0, 0);
    lv_obj_set_style_bg_color(pill, lv_color_hex(p.card_focus), 0);
    lv_obj_set_style_bg_opa(pill, 220, 0);
    lv_obj_set_style_border_width(pill, 2, 0);
    lv_obj_set_style_border_color(pill, lv_color_hex(0xFFFFFFU), 0);
    lv_obj_set_style_border_opa(pill, 36, 0);
    lv_obj_set_style_shadow_width(pill, 32, 0);
    lv_obj_set_style_shadow_color(pill, lv_color_hex(0x000000U), 0);
    lv_obj_set_style_shadow_opa(pill, 96, 0);

    lv_obj_t *ic = add_sdf_icon(pill, ui, REC_ICON_NAV_BACK, 0, 0);
    if (ic) {
        lv_obj_remove_flag(ic, LV_OBJ_FLAG_CLICKABLE);
    }

    ui->edge_back_pill = pill;
    ui->edge_back_icon = ic;
    rec_ui_sync_edge_back_overlay(ui);
}

void rec_ui_sync_edge_back_overlay(rec_ui_ctx_t *ui) {
    if (!ui || !ui->edge_back_pill) return;
    lv_obj_t *pill = (lv_obj_t *)ui->edge_back_pill;
    lv_obj_t *ic = (lv_obj_t *)ui->edge_back_icon;
    int side = ui->screen_guard.edge_side;
    int32_t perm = ui->screen_guard.edge_permille;

    if (side == 0 || perm <= 0 || ui->current_view == REC_VIEW_HOME || ui->pin_gate_locked) {
        lv_obj_add_flag(pill, LV_OBJ_FLAG_HIDDEN);
        return;
    }

    if (perm > 1000) perm = 1000;
    /* Smooth cubic ease-out: ease = 1 - (1 - t)^3 in [0..1000] */
    int64_t inv = 1000 - perm;
    int32_t ease = (int32_t)(1000LL - (inv * inv * inv) / 1000000LL);
    int ready = (perm >= 1000) ? 1 : 0;

    int32_t protrude = 36 + (96 * ease) / 1000 + (ready ? 12 : 0);
    int32_t cy = ui->screen_guard.edge_cur_y;
    if (cy < 340) cy = 340;
    if (cy > 2860) cy = 2860;

    rec_palette_t p = get_palette(ui->theme);
    lv_obj_set_style_bg_color(pill, lv_color_hex(ready ? p.accent : p.card_focus), 0);
    lv_obj_set_style_bg_opa(pill, (lv_opa_t)(ready ? 250 : (140 + (95 * ease) / 1000)), 0);
    lv_obj_set_style_border_opa(pill, (lv_opa_t)(ready ? 0 : 40), 0);

    if (side == 1) {
        /* Left bezel emergence */
        lv_obj_set_pos(pill, protrude - 220, cy - 98);
        if (ic) {
            lv_obj_set_pos(ic, 220 - 56 - 26, 70);
        }
    } else {
        /* Right bezel emergence */
        lv_obj_set_pos(pill, REC_UI_WIDTH - protrude, cy - 98);
        if (ic) {
            lv_obj_set_pos(ic, 26, 70);
        }
    }

    if (ic) {
        lv_obj_set_style_image_recolor(ic, lv_color_hex(ready ? 0xFFFFFFU : p.text_main), 0);
        lv_obj_set_style_image_recolor_opa(ic, ready ? LV_OPA_COVER : LV_OPA_TRANSP, 0);
    }
    lv_obj_remove_flag(pill, LV_OBJ_FLAG_HIDDEN);
}

/* === Purified Lockscreen Overlay (Emblem + Brand Title + Slide Track ONLY!) === */
static void attach_lock_overlay_to_screen(lv_obj_t *scr, rec_ui_ctx_t *ui) {
    rec_palette_t p = get_palette(ui->theme);
    const lv_font_t *f_hero = font_or(ui->font_hero, LV_FONT_DEFAULT);
    const lv_font_t *f_card = font_or(ui->font_card, LV_FONT_DEFAULT);

    lv_obj_t *ov = lv_obj_create(scr);
    lv_obj_remove_flag(ov, LV_OBJ_FLAG_SCROLLABLE);
    lv_obj_set_pos(ov, 0, 0);
    lv_obj_set_size(ov, REC_UI_WIDTH, REC_UI_HEIGHT);
    lv_obj_set_style_radius(ov, 0, 0);
    lv_obj_set_style_bg_color(ov, lv_color_hex(ui->theme == REC_THEME_OLED_DARK ? 0x000000U : 0xF0ECEEU), 0);
    lv_obj_set_style_bg_opa(ov, LV_OPA_COVER, 0);
    lv_obj_set_style_border_width(ov, 0, 0);
    lv_obj_set_style_pad_all(ov, 0, 0);

    (void)add_sdf_icon(ov, ui, REC_ICON_BRAND_LOCK, 636, 628);

    lv_obj_t *lt = lv_label_create(ov);
    lv_label_set_text(lt, rec_tr(ui->lang, REC_STR_BRAND_TITLE));
    lv_obj_set_style_text_font(lt, f_hero, 0);
    lv_obj_set_style_text_color(lt, lv_color_hex(p.text_main), 0);
    lv_obj_align(lt, LV_ALIGN_TOP_MID, 0, 852);

    rec_screen_guard_set_track_rect(&ui->screen_guard, 160, 2660, 1120, 184, 156);

    lv_obj_t *track = lv_obj_create(ov);
    lv_obj_remove_flag(track, LV_OBJ_FLAG_SCROLLABLE);
    lv_obj_set_pos(track, 160, 2660);
    lv_obj_set_size(track, 1120, 184);
    style_elevated_card(track, ui->theme, p.card, 92);

    lv_obj_t *l_sl = lv_label_create(track);
    lv_label_set_text(l_sl, rec_tr(ui->lang, REC_STR_LOCK_SLIDE_HINT));
    lv_obj_set_style_text_font(l_sl, f_card, 0);
    lv_obj_set_style_text_color(l_sl, lv_color_hex(p.text_sub), 0);
    lv_obj_align(l_sl, LV_ALIGN_CENTER, 48, 0);

    lv_obj_t *knob = lv_obj_create(track);
    lv_obj_remove_flag(knob, LV_OBJ_FLAG_SCROLLABLE);
    lv_obj_set_pos(knob, 14, 14);
    lv_obj_set_size(knob, 156, 156);
    lv_obj_set_style_radius(knob, 78, 0);
    lv_obj_set_style_bg_color(knob, lv_color_hex(p.accent), 0);
    lv_obj_set_style_bg_grad_color(knob, lv_color_hex(p.accent_grad), 0);
    lv_obj_set_style_bg_grad_dir(knob, LV_GRAD_DIR_HOR, 0);
    lv_obj_set_style_bg_opa(knob, LV_OPA_COVER, 0);
    lv_obj_set_style_border_width(knob, 0, 0);
    lv_obj_set_style_pad_all(knob, 0, 0);
    (void)add_sdf_icon(knob, ui, REC_ICON_SLIDE_ARROWS, 50, 50);

    ui->lock_overlay = ov;
    ui->lock_knob = knob;
    refresh_top_and_home_labels(ui);
    rec_ui_sync_lock_overlay(ui);
}

void rec_ui_sync_lock_overlay(rec_ui_ctx_t *ui) {
    if (!ui || !ui->lock_overlay) return;
    if (ui->screen_guard.state == REC_SCR_AWAKE_LOCKED) {
        lv_obj_remove_flag((lv_obj_t *)ui->lock_overlay, LV_OBJ_FLAG_HIDDEN);
        if (ui->lock_knob) {
            int32_t max_dx = 1120 - 156 - 28;
            int32_t dx = (max_dx * ui->screen_guard.slide_permille) / 1000;
            if (dx < 0) dx = 0;
            if (dx > max_dx) dx = max_dx;
            lv_obj_set_pos((lv_obj_t *)ui->lock_knob, 14 + dx, 14);
        }
    } else {
        lv_obj_add_flag((lv_obj_t *)ui->lock_overlay, LV_OBJ_FLAG_HIDDEN);
    }
}

void rec_ui_force_full_redraw(rec_ui_ctx_t *ui) {
    if (!ui || !ui->lv_disp) return;
    lv_obj_t *act = lv_screen_active();
    if (act) {
        lv_obj_invalidate(act);
    }
}

static void clear_widget_refs(rec_ui_ctx_t *ui) {
    ui->dot_top_usb = NULL;
    ui->lbl_top_usb = NULL;
    ui->lbl_top_lang = NULL;
    ui->img_top_theme = NULL;
    ui->lbl_top_metrics = NULL;
    ui->img_top_batt = NULL;
    ui->lbl_home_sub = NULL;
    ui->lbl_home_wifi_sub = NULL;
    ui->lbl_toast = NULL;
    ui->box_toast = NULL;
    memset(ui->home_items, 0, sizeof(ui->home_items));
    memset(ui->adv_items, 0, sizeof(ui->adv_items));
    ui->lbl_wifi_pass_in = NULL;
    ui->lbl_wipe_input = NULL;
    ui->lbl_wipe_hint = NULL;
    ui->btn_wipe_confirm = NULL;
    ui->arc_ota = NULL;
    ui->lbl_ota_pct = NULL;
    ui->lbl_ota_stage = NULL;
    ui->lbl_hdc_log = NULL;
    ui->lbl_fb_stats = NULL;
    ui->bar_fb_prog = NULL;
    ui->lbl_task_pct = NULL;
    ui->lbl_task_stage = NULL;
    ui->lbl_task_log = NULL;
    ui->bar_task_prog = NULL;
    ui->lbl_log_body = NULL;
    ui->lbl_pin_mask = NULL;
    ui->lbl_pin_hint = NULL;
    ui->lbl_fm_rename_in = NULL;
    ui->lbl_set_vib_val = NULL;
    memset(ui->vib_tick_dots, 0, sizeof(ui->vib_tick_dots));
    ui->lbl_set_bri_val = NULL;
    ui->sl_set_bri = NULL;
    ui->sw_set_auto_bri = NULL;
    ui->lbl_term_cwd = NULL;
    ui->lbl_term_out = NULL;
    ui->box_term_scroll = NULL;
    ui->lbl_term_cmd = NULL;
    ui->lock_overlay = NULL;
    ui->lock_knob = NULL;
    ui->edge_back_pill = NULL;
    ui->edge_back_icon = NULL;
}

static void on_nav_back_clicked(lv_event_t *e) {
    if (lv_event_get_code(e) != LV_EVENT_CLICKED) return;
    rec_ui_ctx_t *ui = (rec_ui_ctx_t *)lv_event_get_user_data(e);
    if (!ui) return;
    rec_ui_trigger_back(ui);
}

static void on_nav_home_clicked(lv_event_t *e) {
    if (lv_event_get_code(e) != LV_EVENT_CLICKED) return;
    rec_ui_ctx_t *ui = (rec_ui_ctx_t *)lv_event_get_user_data(e);
    if (!ui || ui->pin_gate_locked || ui->task_running) return;
    queue_action(ui, REC_ACT_BACK_HOME, REC_HAPTIC_CLICK);
}

/* === Minimalist Persistent 2-Icon Bottom Navigation Bar (`Y = 3046..3160`, hidden on Home) === */
static void build_bottom_nav_bar(lv_obj_t *scr, rec_ui_ctx_t *ui) {
    if (!scr || !ui || ui->pin_gate_locked || ui->task_running) return;
    if (ui->current_view == REC_VIEW_HOME) return;

    rec_palette_t p = get_palette(ui->theme);

    lv_obj_t *bar = lv_obj_create(scr);
    lv_obj_remove_flag(bar, LV_OBJ_FLAG_SCROLLABLE);
    lv_obj_set_pos(bar, 360, 3046);
    lv_obj_set_size(bar, 720, 114);
    style_elevated_card(bar, ui->theme, p.card, 57);

    lv_obj_t *b_back = lv_button_create(bar);
    lv_obj_set_pos(b_back, 14, 9);
    lv_obj_set_size(b_back, 338, 96);
    lv_obj_set_ext_click_area(b_back, 24);
    style_elevated_card(b_back, ui->theme, p.card_inner, 48);
    style_key_press_feedback(b_back, ui->theme, p.accent_soft);
    lv_obj_add_event_cb(b_back, on_nav_back_clicked, LV_EVENT_CLICKED, ui);
    lv_obj_t *ic_back = add_sdf_icon(b_back, ui, REC_ICON_NAV_BACK, 0, 0);
    if (ic_back) {
        lv_obj_remove_flag(ic_back, LV_OBJ_FLAG_CLICKABLE);
        lv_obj_center(ic_back);
    }

    lv_obj_t *b_home = lv_button_create(bar);
    lv_obj_set_pos(b_home, 368, 9);
    lv_obj_set_size(b_home, 338, 96);
    lv_obj_set_ext_click_area(b_home, 24);
    style_elevated_card(b_home, ui->theme, p.card_inner, 48);
    style_key_press_feedback(b_home, ui->theme, p.accent_soft);
    lv_obj_add_event_cb(b_home, on_nav_home_clicked, LV_EVENT_CLICKED, ui);
    lv_obj_t *ic_home = add_sdf_icon(b_home, ui, REC_ICON_NAV_HOME, 0, 0);
    if (ic_home) {
        lv_obj_remove_flag(ic_home, LV_OBJ_FLAG_CLICKABLE);
        lv_obj_center(ic_home);
    }
}

static void rebuild_active_screen(rec_ui_ctx_t *ui) {
    if (!ui || !ui->lv_disp) return;
    lv_obj_t *old_scr = lv_screen_active();
    clear_widget_refs(ui);

    lv_obj_t *new_scr = NULL;
    switch (ui->current_view) {
        case REC_VIEW_REBOOT_SHEET:   new_scr = build_reboot_sheet(ui);          break;
        case REC_VIEW_SLOT_SWITCH:    new_scr = build_slot_switch_screen(ui);    break;
        case REC_VIEW_UPDATE:         new_scr = build_update_sheet(ui);          break;
        case REC_VIEW_HDC_SIDELOAD:   new_scr = build_hdc_sideload_screen(ui);   break;
        case REC_VIEW_FASTBOOTD:      new_scr = build_fastbootd_screen(ui);      break;
        case REC_VIEW_MOUNT:          new_scr = build_mount_screen(ui);          break;
        case REC_VIEW_FILE_MGR:       new_scr = build_file_mgr_screen(ui);       break;
        case REC_VIEW_FM_RENAME:      new_scr = build_fm_rename_sheet(ui);       break;
        case REC_VIEW_FM_CHMOD:       new_scr = build_fm_chmod_sheet(ui);        break;
        case REC_VIEW_FM_DELETE:      new_scr = build_fm_delete_sheet(ui);       break;
        case REC_VIEW_BACKUP_FLASH:   new_scr = build_backup_flash_screen(ui);   break;
        case REC_VIEW_RESTORE_SELECT: new_scr = build_restore_select_screen(ui); break;
        case REC_VIEW_RESTORE_PARTS:  new_scr = build_restore_parts_screen(ui);  break;
        case REC_VIEW_TASK_CONFIRM:   new_scr = build_task_confirm_sheet(ui);    break;
        case REC_VIEW_TASK_PROGRESS:  new_scr = build_task_progress_screen(ui);  break;
        case REC_VIEW_WIPE_MENU:      new_scr = build_wipe_menu_sheet(ui);       break;
        case REC_VIEW_WIPE_YES:       new_scr = build_wipe_yes_sheet(ui);        break;
        case REC_VIEW_TERMINAL:       new_scr = build_terminal_screen(ui);       break;
        case REC_VIEW_SETTINGS:       new_scr = build_settings_screen(ui);       break;
        case REC_VIEW_SLEEP_PICKER:   new_scr = build_sleep_picker_sheet(ui);    break;
        case REC_VIEW_ADVANCED:       new_scr = build_advanced_screen(ui);       break;
        case REC_VIEW_SELINUX_PICKER: new_scr = build_selinux_picker_sheet(ui);  break;
        case REC_VIEW_LOG_VIEWER:     new_scr = build_log_viewer_screen(ui);     break;
        case REC_VIEW_PIN_PAD:        new_scr = build_pin_screen(ui);            break;
        case REC_VIEW_POWER_CONFIRM:  new_scr = build_power_confirm_sheet(ui);   break;
        case REC_VIEW_WIFI:           new_scr = build_wifi_screen(ui);           break;
        case REC_VIEW_WIFI_PASS:      new_scr = build_wifi_pass_sheet(ui);       break;
        case REC_VIEW_HOME:
        default:
            ui->current_view = REC_VIEW_HOME;
            new_scr = build_home_canvas(ui, /*interactive_home=*/1);
            refresh_home_focus_ring(ui);
            break;
    }

    build_bottom_nav_bar(new_scr, ui);
    attach_edge_back_overlay(new_scr, ui);
    attach_lock_overlay_to_screen(new_scr, ui);
    lv_screen_load(new_scr);
    lv_obj_update_layout(new_scr);
    if (old_scr && old_scr != new_scr) {
        lv_obj_delete(old_scr);
    }
}

int rec_ui_init(rec_ui_ctx_t *ui,
                const char *ttf_path,
                rec_ui_theme_t initial_theme,
                rec_pin_state_t *pin_state,
                rec_ui_present_cb_t present_cb,
                rec_ui_haptic_cb_t haptic_cb,
                void *cb_user_ctx) {
    if (!ui) return -1;
    memset(ui, 0, sizeof(*ui));

    ui->theme = initial_theme;
    ui->lang = REC_LANG_ZH;
    rec_i18n_set_active_lang(ui->lang);
    ui->return_view = REC_VIEW_HOME;
    ui->pin_state = pin_state;
    if (pin_state && pin_state->configured && !pin_state->unlocked) {
        ui->pin_gate_locked = 1;
        ui->pin_pad_mode = REC_PIN_MODE_VERIFY;
        ui->current_view = REC_VIEW_PIN_PAD;
    } else {
        ui->pin_gate_locked = 0;
        ui->pin_pad_mode = (pin_state && pin_state->configured)
                               ? REC_PIN_MODE_VERIFY_FOR_CHANGE
                               : REC_PIN_MODE_SET_FIRST;
        ui->current_view = REC_VIEW_HOME;
    }
    ui->present_cb = present_cb;
    ui->haptic_cb = haptic_cb;
    ui->cb_user_ctx = cb_user_ctx;

    rec_screen_guard_init(&ui->screen_guard, 0ULL);
    ui->haptics_enabled = 1;
    ui->haptic_strength_pct = 70U;
    ui->vib_test_pulse_pending = 0;
    ui->als_available = 1;
    ui->auto_brightness = 1;
    ui->brightness_pct = 45U;
    ui->screen_guard.saved_brightness_pct = 45U;

    ui->hdc_verify_enabled = 1;
    ui->flash_verify_enabled = 1;
    ui->flash_slot_mode = REC_FLASH_SLOT_B;
    ui->backup_part_mask = REC_BK_MASK_DEFAULT; /* ALL 11 checked (`0x7FF`) by default! */
    ui->backup_verify_enabled = 1;
    ui->restore_verify_enabled = 1;
    ui->fm_chmod_mode = 0644U;
    ui->fm_unmounted_mnt_id = -1;

    rec_fm_init(&ui->file_mgr);
    rec_term_init(&ui->terminal, "/");
    ui->term_kb_height_lvl = 1U; /* Standard normal-IME horizontal keycap height */
    ui->wifi_snap.state = REC_WIFI_OFF;
    ui->wifi_snap.status_code = REC_WSTAT_OFF;
    ui->wifi_snap.wireless_hdc_enabled = 1;
    ui->wifi_snap.wireless_hdc_port = REC_WIFI_TCP_HDC_PORT;
    ui->wifi_snap.pin_allowed = 1;

    snprintf(ui->telemetry.running_slot, sizeof(ui->telemetry.running_slot), "UNKNOWN");
    snprintf(ui->telemetry.next_boot_slot, sizeof(ui->telemetry.next_boot_slot), "UNKNOWN");
    snprintf(ui->telemetry.active_slot, sizeof(ui->telemetry.active_slot), "UNKNOWN");
    ui->telemetry.display_hz = 120U;
    ui->telemetry.battery_valid = 0;
    ui->telemetry.battery_pct = 0;
    ui->telemetry.temp_valid = 0;
    ui->telemetry.batt_temp_deci_c = 0;
    ui->telemetry.soc_temp_deci_c = 0;
    ui->telemetry.usb_mode = 1;
    ui->telemetry.usb_shell_ready = (!pin_state || !pin_state->configured || pin_state->unlocked) ? 1 : 0;
    ui->telemetry.selinux_mode = REC_SELINUX_PERMISSIVE;
    ui->telemetry.pin_configured = pin_state ? pin_state->configured : 0;
    ui->telemetry.pin_unlocked = pin_state ? pin_state->unlocked : 1;

    ui->slot_health_b.boot_magic_ok = 1;
    ui->slot_health_b.init_boot_magic_ok = 1;
    ui->slot_health_b.vendor_boot_magic_ok = 1;
    ui->slot_health_b.system_lp_ok = 1;
    ui->slot_health_b.all_healthy = 1;
    ui->slot_health_b.system_lp_bytes = 2560ULL * 1024ULL * 1024ULL;

    if (!lv_is_initialized()) {
        lv_init();
    }

    if (rec_icons_init(&ui->icons, ui->theme == REC_THEME_OLED_DARK, ui->telemetry.battery_pct) != 0) {
        rec_term_destroy(&ui->terminal);
        return -2;
    }

    ui->draw_buf_bytes = REC_LVGL_BUF_BYTES;
    ui->draw_buf = (uint8_t *)malloc(ui->draw_buf_bytes);
    if (!ui->draw_buf) {
        rec_icons_destroy(&ui->icons);
        rec_term_destroy(&ui->terminal);
        return -3;
    }

    lv_display_t *disp = lv_display_create(REC_UI_WIDTH, REC_UI_HEIGHT);
    lv_display_set_dpi(disp, REC_UI_DPI);
    lv_display_set_color_format(disp, LV_COLOR_FORMAT_XRGB8888);
    lv_display_set_user_data(disp, ui);
    lv_display_set_flush_cb(disp, lvgl_flush_cb);
    lv_display_set_buffers(disp, ui->draw_buf, NULL, (uint32_t)ui->draw_buf_bytes,
                           LV_DISPLAY_RENDER_MODE_PARTIAL);
    ui->lv_disp = disp;

    lv_indev_t *indev = lv_indev_create();
    lv_indev_set_type(indev, LV_INDEV_TYPE_POINTER);
    lv_indev_set_display(indev, disp);
    lv_indev_set_user_data(indev, ui);
    lv_indev_set_read_cb(indev, lvgl_touch_read_cb);
    ui->lv_touch_indev = indev;

    if (ttf_path && ttf_path[0]) {
        ui->ttf_buf = load_file_bytes(ttf_path, &ui->ttf_size);
        if (ui->ttf_buf && ui->ttf_size > 256U) {
            ui->font_hero = lv_tiny_ttf_create_data(ui->ttf_buf, ui->ttf_size, 80);
            ui->font_card = lv_tiny_ttf_create_data(ui->ttf_buf, ui->ttf_size, 55);
            ui->font_body = lv_tiny_ttf_create_data(ui->ttf_buf, ui->ttf_size, 42);
            ui->font_mono = lv_tiny_ttf_create_data(ui->ttf_buf, ui->ttf_size, 34);
        }
    }
    if (!ui->font_hero) ui->font_hero = (void *)&lv_font_montserrat_28;
    if (!ui->font_card) ui->font_card = (void *)&lv_font_montserrat_28;
    if (!ui->font_body) ui->font_body = (void *)&lv_font_montserrat_20;
    if (!ui->font_mono) ui->font_mono = (void *)&lv_font_montserrat_14;

    rebuild_active_screen(ui);
    return 0;
}

void rec_ui_destroy(rec_ui_ctx_t *ui) {
    if (!ui) return;
    rec_term_destroy(&ui->terminal);
    if (ui->ttf_buf) {
        if (ui->font_hero && ui->font_hero != &lv_font_montserrat_28)
            lv_tiny_ttf_destroy((lv_font_t *)ui->font_hero);
        if (ui->font_card && ui->font_card != &lv_font_montserrat_28)
            lv_tiny_ttf_destroy((lv_font_t *)ui->font_card);
        if (ui->font_body && ui->font_body != &lv_font_montserrat_20)
            lv_tiny_ttf_destroy((lv_font_t *)ui->font_body);
        if (ui->font_mono && ui->font_mono != &lv_font_montserrat_14)
            lv_tiny_ttf_destroy((lv_font_t *)ui->font_mono);
        free(ui->ttf_buf);
        ui->ttf_buf = NULL;
    }
    if (ui->lv_touch_indev) {
        lv_indev_delete((lv_indev_t *)ui->lv_touch_indev);
        ui->lv_touch_indev = NULL;
    }
    if (ui->lv_disp) {
        lv_display_delete((lv_display_t *)ui->lv_disp);
        ui->lv_disp = NULL;
    }
    free(ui->draw_buf);
    ui->draw_buf = NULL;
    rec_icons_destroy(&ui->icons);
}

void rec_ui_set_theme(rec_ui_ctx_t *ui, rec_ui_theme_t theme) {
    if (!ui) return;
    ui->theme = theme;
    rec_icons_rebuild_theme(&ui->icons, theme == REC_THEME_OLED_DARK,
                            ui->telemetry.battery_valid ? ui->telemetry.battery_pct : 0);
    rebuild_active_screen(ui);
}

void rec_ui_set_lang(rec_ui_ctx_t *ui, rec_lang_t lang) {
    if (!ui) return;
    if (ui->lang != lang) {
        ui->status_banner[0] = '\0';
    }
    ui->lang = lang;
    rec_i18n_set_active_lang(lang);
    rebuild_active_screen(ui);
}

void rec_ui_set_als_available(rec_ui_ctx_t *ui, int available) {
    if (!ui) return;
    int next = available ? 1 : 0;
    int changed = (ui->als_available != next);
    ui->als_available = next;
    if (!next) {
        ui->auto_brightness = 0;
    }
    if (changed && ui->current_view == REC_VIEW_SETTINGS) {
        rebuild_active_screen(ui);
    }
}

void rec_ui_show_view(rec_ui_ctx_t *ui, rec_ui_view_t view) {
    if (!ui) return;
    if (ui->pin_gate_locked && view != REC_VIEW_PIN_PAD) {
        view = REC_VIEW_PIN_PAD;
    }
    ui->current_view = view;
    rebuild_active_screen(ui);
}

void rec_ui_trigger_back(rec_ui_ctx_t *ui) {
    if (!ui || ui->pin_gate_locked || ui->task_running) return;
    switch (ui->current_view) {
        case REC_VIEW_HOME:
            return;
        case REC_VIEW_HDC_SIDELOAD:
        case REC_VIEW_FASTBOOTD:
            queue_action(ui, REC_ACT_BACK_HOME, REC_HAPTIC_CLICK);
            return;
        case REC_VIEW_FM_RENAME:
        case REC_VIEW_FM_CHMOD:
        case REC_VIEW_FM_DELETE:
            emit_haptic(ui, REC_HAPTIC_CLICK);
            rec_ui_show_view(ui, REC_VIEW_FILE_MGR);
            return;
        case REC_VIEW_WIFI_PASS:
            emit_haptic(ui, REC_HAPTIC_CLICK);
            rec_ui_show_view(ui, REC_VIEW_WIFI);
            return;
        case REC_VIEW_RESTORE_SELECT:
            emit_haptic(ui, REC_HAPTIC_CLICK);
            rec_ui_show_view(ui, REC_VIEW_BACKUP_FLASH);
            return;
        case REC_VIEW_RESTORE_PARTS:
            emit_haptic(ui, REC_HAPTIC_CLICK);
            rec_ui_show_view(ui, REC_VIEW_RESTORE_SELECT);
            return;
        case REC_VIEW_TASK_CONFIRM:
            emit_haptic(ui, REC_HAPTIC_CLICK);
            rec_ui_show_view(ui, ui->pending_task_kind == REC_TASK_RESTORE
                                     ? REC_VIEW_RESTORE_PARTS
                                     : REC_VIEW_BACKUP_FLASH);
            return;
        case REC_VIEW_WIPE_YES:
            emit_haptic(ui, REC_HAPTIC_CLICK);
            rec_ui_show_view(ui, REC_VIEW_WIPE_MENU);
            return;
        case REC_VIEW_SLEEP_PICKER:
            emit_haptic(ui, REC_HAPTIC_CLICK);
            rec_ui_show_view(ui, REC_VIEW_SETTINGS);
            return;
        case REC_VIEW_SELINUX_PICKER:
        case REC_VIEW_PIN_PAD:
            emit_haptic(ui, REC_HAPTIC_CLICK);
            rec_ui_show_view(ui, REC_VIEW_ADVANCED);
            return;
        case REC_VIEW_POWER_CONFIRM: {
            rec_ui_view_t dst = (ui->power_confirm_return_view == REC_VIEW_POWER_CONFIRM)
                                    ? REC_VIEW_HOME
                                    : ui->power_confirm_return_view;
            ui->pending_power_action = REC_ACT_NONE;
            emit_haptic(ui, REC_HAPTIC_CLICK);
            rec_ui_show_view(ui, dst);
            return;
        }
        case REC_VIEW_LOG_VIEWER: {
            rec_ui_view_t dst = (ui->return_view != REC_VIEW_LOG_VIEWER &&
                                 ui->return_view != REC_VIEW_PIN_PAD)
                                    ? ui->return_view
                                    : REC_VIEW_ADVANCED;
            ui->return_view = REC_VIEW_ADVANCED;
            emit_haptic(ui, REC_HAPTIC_CLICK);
            rec_ui_show_view(ui, dst);
            return;
        }
        default:
            queue_action(ui, REC_ACT_BACK_HOME, REC_HAPTIC_CLICK);
            return;
    }
}

void rec_ui_enforce_pin_gate(rec_ui_ctx_t *ui, rec_ui_view_t resume_view) {
    if (!ui || !ui->pin_state || !ui->pin_state->configured) return;
    rec_pin_lock_session(ui->pin_state);
    ui->telemetry.pin_configured = 1;
    ui->telemetry.pin_unlocked = 0;
    ui->telemetry.usb_shell_ready = 0;
    ui->pin_gate_locked = 1;
    ui->pin_mismatch_flag = 0;
    ui->pin_wrong_flag = 0;
    ui->pin_clear_verified = 0;
    ui->pin_pad_mode = REC_PIN_MODE_VERIFY;
    ui->return_view = (resume_view == REC_VIEW_PIN_PAD) ? REC_VIEW_HOME : resume_view;
    ui->current_view = REC_VIEW_PIN_PAD;
    rebuild_active_screen(ui);
}

void rec_ui_set_status(rec_ui_ctx_t *ui, const char *msg) {
    if (!ui) return;
    snprintf(ui->status_banner, sizeof(ui->status_banner), "%s", msg ? msg : "");
    refresh_top_and_home_labels(ui);
}

void rec_ui_update_telemetry(rec_ui_ctx_t *ui, const rec_ui_telemetry_t *tel) {
    if (!ui || !tel) return;
    ui->telemetry = *tel;
    if (!ui->telemetry.running_slot[0] && ui->telemetry.active_slot[0]) {
        snprintf(ui->telemetry.running_slot, sizeof(ui->telemetry.running_slot), "%s", ui->telemetry.active_slot);
    }
    if (!ui->telemetry.next_boot_slot[0]) {
        snprintf(ui->telemetry.next_boot_slot, sizeof(ui->telemetry.next_boot_slot), "%s", ui->telemetry.running_slot);
    }
    refresh_top_and_home_labels(ui);
}

void rec_ui_set_slot_health(rec_ui_ctx_t *ui,
                            const rec_slot_health_t *slot_a,
                            const rec_slot_health_t *slot_b) {
    if (!ui) return;
    if (slot_a) ui->slot_health_a = *slot_a;
    if (slot_b) ui->slot_health_b = *slot_b;
    if (ui->current_view == REC_VIEW_SLOT_SWITCH) rebuild_active_screen(ui);
}

void rec_ui_set_ota_packages(rec_ui_ctx_t *ui, const rec_sota_pkg_entry_t *pkgs, uint32_t count) {
    if (!ui) return;
    uint32_t n = count > OTA_MAX_SCAN_PKGS ? OTA_MAX_SCAN_PKGS : count;
    if (pkgs && n > 0U) memcpy(ui->ota_pkgs, pkgs, sizeof(rec_sota_pkg_entry_t) * n);
    ui->ota_pkg_count = n;
}

void rec_ui_set_img_files(rec_ui_ctx_t *ui, const rec_img_file_entry_t *imgs, uint32_t count) {
    if (!ui) return;
    uint32_t n = count > REC_MAX_SCAN_IMGS ? REC_MAX_SCAN_IMGS : count;
    if (imgs && n > 0U) memcpy(ui->img_files, imgs, sizeof(rec_img_file_entry_t) * n);
    ui->img_file_count = n;
}

void rec_ui_set_backup_sets(rec_ui_ctx_t *ui, const rec_backup_set_entry_t *sets, uint32_t count) {
    if (!ui) return;
    uint32_t n = count > REC_MAX_BACKUP_SETS ? REC_MAX_BACKUP_SETS : count;
    if (sets && n > 0U) memcpy(ui->backup_sets, sets, sizeof(rec_backup_set_entry_t) * n);
    ui->backup_set_count = n;
    ui->selected_backup_set_idx = 0U;
    if (ui->current_view == REC_VIEW_RESTORE_SELECT) rebuild_active_screen(ui);
}

void rec_ui_set_mounts(rec_ui_ctx_t *ui, const rec_mount_table_t *mounts) {
    if (!ui || !mounts) return;
    ui->mounts = *mounts;
    if (ui->current_view == REC_VIEW_MOUNT || ui->current_view == REC_VIEW_FILE_MGR) {
        rebuild_active_screen(ui);
    }
}

void rec_ui_update_wifi(rec_ui_ctx_t *ui, const rec_wifi_snapshot_t *snap) {
    if (!ui || !snap) return;
    ui->wifi_snap = *snap;
    if (ui->current_view == REC_VIEW_WIFI) {
        rebuild_active_screen(ui);
    } else if (ui->current_view == REC_VIEW_HOME && ui->lbl_home_wifi_sub) {
        rec_palette_t p = get_palette(ui->theme);
        if (snap->state == REC_WIFI_CONNECTED && snap->ip_addr[0]) {
            char wsub[144];
            if (snap->wireless_hdc_active) {
                snprintf(wsub, sizeof(wsub), "%s | %s:%u",
                         snap->connected_ssid, snap->ip_addr, (unsigned)snap->wireless_hdc_port);
            } else {
                snprintf(wsub, sizeof(wsub), "%s | %s", snap->connected_ssid, snap->ip_addr);
            }
            lv_label_set_text((lv_obj_t *)ui->lbl_home_wifi_sub, wsub);
            lv_obj_set_style_text_color((lv_obj_t *)ui->lbl_home_wifi_sub, lv_color_hex(p.ok), 0);
        } else {
            lv_label_set_text((lv_obj_t *)ui->lbl_home_wifi_sub, rec_tr(ui->lang, REC_STR_ROW_WIFI_SUB));
            lv_obj_set_style_text_color((lv_obj_t *)ui->lbl_home_wifi_sub, lv_color_hex(p.text_sub), 0);
        }
    }
}

void rec_ui_select_flash_file(rec_ui_ctx_t *ui, const char *full_path,
                              const char *leaf_name, uint64_t size_bytes, int is_zip) {
    if (!ui) return;
    snprintf(ui->selected_flash_file, sizeof(ui->selected_flash_file), "%s", full_path ? full_path : "");
    snprintf(ui->selected_flash_name, sizeof(ui->selected_flash_name), "%s", leaf_name ? leaf_name : "");
    ui->selected_flash_bytes = size_bytes;
    ui->flash_is_zip = is_zip ? 1 : 0;
}

void rec_ui_update_hdc_state(rec_ui_ctx_t *ui, int hdc_state, uint32_t pct,
                             const char *stage_msg, const char *log_text) {
    if (!ui) return;
    if (pct > 100U) pct = 100U;
    int prev_state = ui->hdc_state;
    ui->hdc_state = hdc_state;
    ui->ota_pct = pct;
    if (stage_msg) snprintf(ui->ota_stage_text, sizeof(ui->ota_stage_text), "%s", stage_msg);
    if (log_text) snprintf(ui->hdc_log_text, sizeof(ui->hdc_log_text), "%s", log_text);

    if (ui->current_view == REC_VIEW_HDC_SIDELOAD) {
        if (prev_state != hdc_state) {
            rebuild_active_screen(ui);
            return;
        }
        if (ui->arc_ota) sync_arc_360((lv_obj_t *)ui->arc_ota, pct);
        if (ui->lbl_ota_pct) {
            char ps[16];
            snprintf(ps, sizeof(ps), "%u%%", pct);
            lv_label_set_text((lv_obj_t *)ui->lbl_ota_pct, ps);
        }
        if (ui->lbl_ota_stage && stage_msg && stage_msg[0]) {
            lv_label_set_text((lv_obj_t *)ui->lbl_ota_stage, stage_msg);
        }
        if (ui->lbl_hdc_log && log_text) {
            lv_label_set_text((lv_obj_t *)ui->lbl_hdc_log, log_text);
        }
    }
}

void rec_ui_update_ota_progress(rec_ui_ctx_t *ui, uint32_t pct, const char *stage_msg) {
    int st = (pct >= 100U) ? 2 : (pct > 0U ? 1 : 0);
    rec_ui_update_hdc_state(ui, st, pct, stage_msg, NULL);
}

void rec_ui_update_task_progress(rec_ui_ctx_t *ui, int running, int failed,
                                 uint32_t pct, const char *stage_msg, const char *append_line) {
    if (!ui) return;
    int was_running = ui->task_running;
    ui->task_running = running ? 1 : 0;
    ui->task_failed = failed ? 1 : 0;
    ui->task_pct = pct > 100U ? 100U : pct;
    if (stage_msg) snprintf(ui->task_stage_text, sizeof(ui->task_stage_text), "%s", stage_msg);
    if (append_line && append_line[0]) {
        size_t cur = strlen(ui->task_log_text);
        int n = snprintf(ui->task_log_text + cur, sizeof(ui->task_log_text) - cur, "%s\n", append_line);
        (void)n;
    }

    if (ui->current_view == REC_VIEW_TASK_PROGRESS) {
        if (was_running != ui->task_running) {
            rebuild_active_screen(ui);
            return;
        }
        if (ui->bar_task_prog) lv_bar_set_value((lv_obj_t *)ui->bar_task_prog, (int32_t)ui->task_pct, LV_ANIM_OFF);
        if (ui->lbl_task_pct) {
            char ps[16];
            snprintf(ps, sizeof(ps), "%u%%", ui->task_pct);
            lv_label_set_text((lv_obj_t *)ui->lbl_task_pct, ps);
        }
        if (ui->lbl_task_stage && stage_msg) lv_label_set_text((lv_obj_t *)ui->lbl_task_stage, stage_msg);
        if (ui->lbl_task_log) lv_label_set_text((lv_obj_t *)ui->lbl_task_log, ui->task_log_text);
    }
}

void rec_ui_update_fastbootd_info(rec_ui_ctx_t *ui, uint64_t dl_mib,
                                  uint32_t flashed_count, const char *last_cmd) {
    if (!ui) return;
    ui->fastbootd_dl_mib = dl_mib;
    ui->fastbootd_flashed_count = flashed_count;
    if (last_cmd) snprintf(ui->fastbootd_last_cmd, sizeof(ui->fastbootd_last_cmd), "%s", last_cmd);
    if (ui->current_view == REC_VIEW_FASTBOOTD && ui->lbl_fb_stats) {
        char buf_val[48], st[512];
        snprintf(buf_val, sizeof(buf_val), "%llu MiB",
                 (unsigned long long)(ui->fastbootd_dl_mib ? ui->fastbootd_dl_mib : 512ULL));
        snprintf(st, sizeof(st),
                 rec_tr(ui->lang, REC_STR_FB_LOG_HEADER_FMT),
                 buf_val,
                 ui->fastbootd_flashed_count,
                 ui->fastbootd_last_cmd[0] ? ui->fastbootd_last_cmd : rec_tr(ui->lang, REC_STR_FB_WAITING_CMD));
        lv_label_set_text((lv_obj_t *)ui->lbl_fb_stats, st);
    }
}

void rec_ui_set_log_content(rec_ui_ctx_t *ui, int log_tab, const char *text) {
    if (!ui) return;
    ui->log_tab = (log_tab >= 0 && log_tab <= 2) ? log_tab : 0;
    snprintf(ui->log_text, sizeof(ui->log_text), "%s", text ? text : "");
    if (ui->current_view == REC_VIEW_LOG_VIEWER) rebuild_active_screen(ui);
}

void rec_ui_focus_step(rec_ui_ctx_t *ui, int delta) {
    if (!ui || ui->pin_gate_locked || ui->screen_guard.state != REC_SCR_ACTIVE_UNLOCKED) return;
    emit_haptic(ui, REC_HAPTIC_CLICK);
    if (ui->current_view == REC_VIEW_HOME) {
        int next = ui->focused_home_idx + delta;
        while (next < 0) next += REC_UI_HOME_ITEMS;
        next %= REC_UI_HOME_ITEMS;
        ui->focused_home_idx = next;
        refresh_home_focus_ring(ui);
    } else if (ui->current_view == REC_VIEW_ADVANCED) {
        int next = ui->focused_adv_idx + delta;
        while (next < 0) next += REC_UI_ADV_ITEMS;
        next %= REC_UI_ADV_ITEMS;
        ui->focused_adv_idx = next;
        refresh_adv_focus_ring(ui);
    }
}

void rec_ui_activate_focused(rec_ui_ctx_t *ui) {
    if (!ui || ui->pin_gate_locked || ui->screen_guard.state != REC_SCR_ACTIVE_UNLOCKED) return;
    if (ui->current_view == REC_VIEW_ADVANCED) {
        int aidx = ui->focused_adv_idx;
        if (aidx == 0) {
            emit_haptic(ui, REC_HAPTIC_CLICK);
            rec_ui_show_view(ui, REC_VIEW_SELINUX_PICKER);
        } else if (aidx == 1) {
            queue_action(ui, REC_ACT_OPEN_PIN_PAD, REC_HAPTIC_CLICK);
        } else if (aidx == 2) {
            queue_action(ui, REC_ACT_OPEN_LOG_VIEWER, REC_HAPTIC_CLICK);
        } else if (aidx == 3) {
            queue_action(ui, REC_ACT_EXPORT_FAULT_BUNDLE, REC_HAPTIC_CLICK);
        }
        return;
    }
    if (ui->current_view != REC_VIEW_HOME) {
        queue_action(ui, REC_ACT_BACK_HOME, REC_HAPTIC_CLICK);
        return;
    }
    int idx = ui->focused_home_idx;
    if (idx == 0) {
        emit_haptic(ui, REC_HAPTIC_CLICK);
        rec_ui_show_view(ui, REC_VIEW_REBOOT_SHEET);
    } else if (idx > 0 && idx < REC_UI_HOME_ITEMS) {
        queue_action(ui, kHomeItemActions[idx], REC_HAPTIC_CLICK);
    }
}

void rec_ui_set_pointer(rec_ui_ctx_t *ui, int32_t x, int32_t y, int pressed) {
    if (!ui) return;
    ui->pointer_x = x;
    ui->pointer_y = y;
    ui->pointer_pressed = pressed ? 1 : 0;
}

void rec_ui_tick(rec_ui_ctx_t *ui, uint32_t elapsed_ms) {
    if (!ui || !ui->lv_disp) return;
    if (rec_term_poll(&ui->terminal)) {
        refresh_terminal_widgets(ui);
    }
    if (ui->screen_guard.state == REC_SCR_BLANKED_LOCKED) {
        return;
    }
    lv_tick_inc(elapsed_ms > 0U ? elapsed_ms : 8U);
    (void)lv_timer_handler();
}

rec_ui_action_t rec_ui_pop_action(rec_ui_ctx_t *ui) {
    if (!ui) return REC_ACT_NONE;
    rec_ui_action_t a = ui->pending_action;
    ui->pending_action = REC_ACT_NONE;
    return a;
}

int rec_ui_parse_view_arg(const char *arg,
                          rec_ui_view_t *out_view,
                          rec_ui_theme_t *out_theme,
                          rec_lang_t *out_lang,
                          int *out_lockscreen) {
    if (!arg || !out_view || !out_theme) return -1;
    if (out_lang) *out_lang = REC_LANG_ZH;
    if (out_lockscreen) *out_lockscreen = 0;
    *out_theme = REC_THEME_OLED_DARK; /* Default OLED Pure Black */

    if (strcmp(arg, "home_dark") == 0)       { *out_view = REC_VIEW_HOME;           *out_theme = REC_THEME_OLED_DARK;  return 0; }
    if (strcmp(arg, "home_light") == 0)      { *out_view = REC_VIEW_HOME;           *out_theme = REC_THEME_HMOS_LIGHT; return 0; }
    if (strcmp(arg, "home_en") == 0)         { *out_view = REC_VIEW_HOME;           if (out_lang) *out_lang = REC_LANG_EN; return 0; }
    if (strcmp(arg, "lockscreen") == 0)      { *out_view = REC_VIEW_HOME;           if (out_lockscreen) *out_lockscreen = 1; return 0; }
    if (strcmp(arg, "reboot_sheet") == 0)    { *out_view = REC_VIEW_REBOOT_SHEET;   return 0; }
    if (strcmp(arg, "slot_switch") == 0)     { *out_view = REC_VIEW_SLOT_SWITCH;    return 0; }
    if (strcmp(arg, "update_sheet") == 0)    { *out_view = REC_VIEW_UPDATE;         return 0; }
    if (strcmp(arg, "hdc_standby") == 0 || strcmp(arg, "hdc_sideload") == 0 || strcmp(arg, "update_sideload") == 0) {
        *out_view = REC_VIEW_HDC_SIDELOAD; return 0;
    }
    if (strcmp(arg, "hdc_active") == 0)      { *out_view = REC_VIEW_HDC_SIDELOAD;   return 0; }
    if (strcmp(arg, "hdc_done") == 0)        { *out_view = REC_VIEW_HDC_SIDELOAD;   return 0; }
    if (strcmp(arg, "fastbootd") == 0)       { *out_view = REC_VIEW_FASTBOOTD;      return 0; }
    if (strcmp(arg, "mount") == 0)           { *out_view = REC_VIEW_MOUNT;          return 0; }
    if (strcmp(arg, "file_mgr") == 0)        { *out_view = REC_VIEW_FILE_MGR;       return 0; }
    if (strcmp(arg, "flash_img") == 0 || strcmp(arg, "backup_flash") == 0) {
        *out_view = REC_VIEW_BACKUP_FLASH; return 0;
    }
    if (strcmp(arg, "backup_all") == 0)      { *out_view = REC_VIEW_BACKUP_FLASH;   return 0; }
    if (strcmp(arg, "restore_select") == 0)  { *out_view = REC_VIEW_RESTORE_SELECT; return 0; }
    if (strcmp(arg, "task_confirm") == 0)    { *out_view = REC_VIEW_TASK_CONFIRM;   return 0; }
    if (strcmp(arg, "task_progress") == 0)   { *out_view = REC_VIEW_TASK_PROGRESS;  return 0; }
    if (strcmp(arg, "wipe_menu") == 0)       { *out_view = REC_VIEW_WIPE_MENU;      return 0; }
    if (strcmp(arg, "wipe_yes") == 0)        { *out_view = REC_VIEW_WIPE_YES;       return 0; }
    if (strcmp(arg, "terminal") == 0)        { *out_view = REC_VIEW_TERMINAL;       return 0; }
    if (strcmp(arg, "terminal_sym") == 0)    { *out_view = REC_VIEW_TERMINAL;       return 0; }
    if (strcmp(arg, "settings") == 0)        { *out_view = REC_VIEW_SETTINGS;       return 0; }
    if (strcmp(arg, "sleep_picker") == 0)    { *out_view = REC_VIEW_SLEEP_PICKER;   return 0; }
    if (strcmp(arg, "advanced") == 0)        { *out_view = REC_VIEW_ADVANCED;       return 0; }
    if (strcmp(arg, "selinux_picker") == 0)  { *out_view = REC_VIEW_SELINUX_PICKER; return 0; }
    if (strcmp(arg, "log_viewer") == 0)      { *out_view = REC_VIEW_LOG_VIEWER;     return 0; }
    if (strcmp(arg, "pin_pad") == 0)         { *out_view = REC_VIEW_PIN_PAD;        return 0; }
    if (strcmp(arg, "pin_boot_lock") == 0)   { *out_view = REC_VIEW_PIN_PAD;        return 0; }
    if (strcmp(arg, "power_confirm") == 0)   { *out_view = REC_VIEW_POWER_CONFIRM;  return 0; }
    if (strcmp(arg, "wifi") == 0 || strcmp(arg, "wifi_connected") == 0) {
        *out_view = REC_VIEW_WIFI; return 0;
    }
    if (strcmp(arg, "wifi_pass") == 0)       { *out_view = REC_VIEW_WIFI_PASS;    return 0; }
    return -1;
}

/* SPDX-License-Identifier: Apache-2.0
 * rec_sdf_icons.h - Pure-C `16x` (4x4 Subpixel) Analytical SDF Vector Icon Engine
 * for PaeoniaOS Recovery. Zero binary `.png`/`.bmp` assets in repository.
 *
 * Generates `LV_COLOR_FORMAT_ARGB8888` `lv_image_dsc_t` descriptors at runtime:
 *   - Official 3-channel flat `PaeoniaOS` Peony SDF reused from `paeonia_recovery_sdf_data.h`
 *     via `rec_intro_get_icon_sdf_planes()` (#D62846 / #F38FA3 / #23644C, zero extra .rodata)
 *   - 10 rounded squircle colored-badge feature icons (botanical/jade palette) + UI icons
 */
#ifndef PAEONIAOS_REC_SDF_ICONS_H
#define PAEONIAOS_REC_SDF_ICONS_H

#include "lvgl.h"
#include <stdint.h>

typedef enum {
    REC_ICON_BRAND_HALO = 0,   /* 216x216 soft-glow circular pedestal + official PaeoniaOS peony */
    REC_ICON_BRAND_LOCK,       /* 168x168 frosted lockscreen pedestal + official PaeoniaOS peony */
    REC_ICON_PULSE_FB,         /* 168x168 glowing Fastbootd crimson lightning pedestal */

    /* 2x2 Primary Tile Icons (108x108 squircle badges) */
    REC_ICON_TILE_REBOOT,      /* Translucent white badge + white circular arrow */
    REC_ICON_TILE_UPDATE,      /* Cloud + update arrow */
    REC_ICON_TILE_BKFLASH,     /* Silicon chip / flash memory die */
    REC_ICON_TILE_WIPE,        /* Geometric trash bin */

    /* 6 Grouped List Row Icons (96x96 squircle badges) */
    REC_ICON_ROW_MOUNT,        /* Storage disk / partition drive */
    REC_ICON_ROW_FILEMGR,      /* Warm amber folder badge for File Manager */
    REC_ICON_ROW_TERMINAL,     /* `>_` terminal prompt */
    REC_ICON_ROW_WIFI,         /* Concentric Wi-Fi waves for Network & Wireless HDC */
    REC_ICON_ROW_ADVANCED,     /* Security shield */
    REC_ICON_ROW_SETTINGS,     /* Precision 8-tooth gear */

    /* Top Bar, Radio Checkmark, File Manager & Bottom Quick Capsule Icons */
    REC_ICON_SUN,              /* 44x44 Sun (shown in Dark mode) */
    REC_ICON_MOON,             /* 44x44 Crescent Moon (shown in Light mode) */
    REC_ICON_LANG,             /* 36x36 Globe / Language icon */
    REC_ICON_BATTERY,          /* 52x28 Dynamic battery icon */
    REC_ICON_CHEVRON_R,        /* 36x36 Muted right chevron `>` */
    REC_ICON_SLIDE_ARROWS,     /* 56x56 White double right chevron `>>` */
    REC_ICON_FASTBOOT,         /* 44x44 Lightning bolt */
    REC_ICON_POWER,            /* 44x44 Red standby power symbol */
    REC_ICON_CHECK,            /* 44x44 Crimson circle checkmark for radio lists */
    REC_ICON_FOLDER_SM,        /* 48x48 Folder icon for File Manager rows */
    REC_ICON_FILE_PKG,         /* 48x48 Package/Image icon for File Manager rows */
    REC_ICON_NAV_BACK,         /* 56x56 Minimalist vector Back chevron for bottom nav */
    REC_ICON_NAV_HOME,         /* 56x56 Minimalist vector Home ring for bottom nav */

    REC_ICON_COUNT
} rec_icon_id_t;

typedef struct {
    int initialized;
    int is_dark_theme;
    int battery_pct;
    uint32_t *pixels[REC_ICON_COUNT];
    lv_image_dsc_t dsc[REC_ICON_COUNT];
} rec_icon_atlas_t;

int rec_icons_init(rec_icon_atlas_t *atlas, int is_dark_theme, int battery_pct);
void rec_icons_rebuild_theme(rec_icon_atlas_t *atlas, int is_dark_theme, int battery_pct);
void rec_icons_update_battery(rec_icon_atlas_t *atlas, int is_dark_theme, int battery_pct);
void rec_icons_destroy(rec_icon_atlas_t *atlas);

const lv_image_dsc_t *rec_icons_get(const rec_icon_atlas_t *atlas, rec_icon_id_t id);

#endif

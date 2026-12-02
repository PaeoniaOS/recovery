/* SPDX-License-Identifier: Apache-2.0
 * lv_conf.h - Deterministic Minimal LVGL v9.2.2 Configuration for
 * UniOHOS / Dijun HarmonyOS NEXT Recovery v22 (1440x3200 @ 640 DPI, XRGB8888,
 * TinyTTF Chinese Font, Zero abort(), Zero float-printf dependency).
 */
#ifndef LV_CONF_H
#define LV_CONF_H

#define LV_COLOR_DEPTH                32
#define LV_USE_OS                     LV_OS_NONE

/* Memory & C library wrappers */
#define LV_USE_STDLIB_MALLOC          LV_STDLIB_CLIB
#define LV_USE_STDLIB_STRING          LV_STDLIB_CLIB
#define LV_USE_STDLIB_SPRINTF         LV_STDLIB_BUILTIN

/* Display refresh & DPI: 8ms = 120fps high-refresh responsiveness */
#define LV_DEF_REFR_PERIOD            8
#define LV_DPI_DEF                    640

/* Software renderer only (zero proprietary GPU blobs in early recovery) */
#define LV_USE_DRAW_SW                1
#define LV_DRAW_SW_DRAW_UNIT_CNT      1
#define LV_USE_DRAW_SW_ASM            LV_DRAW_SW_ASM_NONE

/* Zero abort() in ELF static security gate */
#define LV_USE_LOG                    0
#define LV_USE_ASSERT_NULL            0
#define LV_USE_ASSERT_MALLOC          0
#define LV_USE_ASSERT_STYLE           0
#define LV_USE_ASSERT_MEM_INTEGRITY   0
#define LV_USE_ASSERT_OBJ             0
#define LV_ASSERT_HANDLER             do { } while(0);

/* Built-in fallback fonts + TinyTTF vector font engine */
#define LV_FONT_MONTSERRAT_14         1
#define LV_FONT_MONTSERRAT_20         1
#define LV_FONT_MONTSERRAT_28         1
#define LV_FONT_DEFAULT               &lv_font_montserrat_20
#define LV_USE_TINY_TTF               1
#define LV_TINY_TTF_FILE_SUPPORT      0
#define LV_FONT_FMT_TXT_LARGE         1

/* Core widgets used by Recovery UI */
#define LV_USE_ANIMIMG                0
#define LV_USE_ARC                    1
#define LV_USE_BAR                    1
#define LV_USE_BUTTON                 1
#define LV_USE_BUTTONMATRIX           0
#define LV_USE_CALENDAR               0
#define LV_USE_CANVAS                 0
#define LV_USE_CHART                  0
#define LV_USE_CHECKBOX               0
#define LV_USE_DROPDOWN               0
#define LV_USE_IMAGE                  1
#define LV_USE_IMAGEBUTTON            0
#define LV_USE_KEYBOARD               0
#define LV_USE_LABEL                  1
#define LV_USE_LED                    0
#define LV_USE_LINE                   1
#define LV_USE_LIST                   0
#define LV_USE_MENU                   0
#define LV_USE_MSGBOX                 0
#define LV_USE_ROLLER                 0
#define LV_USE_SCALE                  0
#define LV_USE_SLIDER                 1
#define LV_USE_SPAN                   0
#define LV_USE_SPINBOX                0
#define LV_USE_SPINNER                1
#define LV_USE_SWITCH                 1
#define LV_USE_TEXTAREA               0
#define LV_USE_TABLE                  0
#define LV_USE_TABVIEW                0
#define LV_USE_TILEVIEW               0
#define LV_USE_WIN                    0

/* Layouts & Theme */
#define LV_USE_FLEX                   1
#define LV_USE_GRID                   1
#define LV_USE_THEME_DEFAULT          1
#define LV_THEME_DEFAULT_DARK         0

/* Disable all demos, examples, and third-party image decoders */
#define LV_BUILD_EXAMPLES             0
#define LV_USE_DEMO_WIDGETS           0
#define LV_USE_DEMO_BENCHMARK         0
#define LV_USE_OBSERVER               0
#define LV_USE_SYSMON                 0
#define LV_USE_PROFILER               0
#define LV_USE_MONKEY                 0

#endif /* LV_CONF_H */

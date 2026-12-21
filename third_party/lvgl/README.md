# LVGL v9.2.2 Subset Notice

This directory contains the MIT-licensed LVGL v9.2.2 pure-C subset used by `PaeoniaOS/recovery` for zero-dependency offline compilation. See `LICENCE.txt` in this directory and `LICENSE-MIT` at the repository root for the full MIT license text.

## Pruned Upstream Files

The following unused commercial-font-derived files have been removed from `src/font/`:

- `src/font/lv_font_simsun_14_cjk.c` (originally generated from `SimSun.woff`)
- `src/font/lv_font_simsun_16_cjk.c` (originally generated from `SimSun.woff`)

Neither `LV_FONT_SIMSUN_14_CJK` nor `LV_FONT_SIMSUN_16_CJK` is enabled in `core/include/lv_conf.h`. Upstream `#if LV_FONT_SIMSUN_*` guards in `lv_conf_template.h`, `src/font/lv_font.h`, `src/lv_conf_internal.h`, and `src/lv_conf_kconfig.h` remain untouched and default to `0`.

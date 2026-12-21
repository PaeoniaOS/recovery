**English** | [简体中文](CREDITS.zh-CN.md)

# Third-Party Credits & Acknowledgements (`PaeoniaOS/recovery`)

- **LVGL v9.2.2** (`MIT`): Embedded graphics library subset vendored in `third_party/lvgl/` (see `third_party/lvgl/LICENCE.txt`, `third_party/lvgl/README.md`, and `LICENSE-MIT`). Unused commercial-font-derived files `lv_font_simsun_{14,16}_cjk.c` (`SimSun.woff`) are pruned.
- **Noto Sans** (`SIL Open Font License 1.1`): Source fonts (`Noto Sans Medium (sha256:635d93d1131d791f) and Noto Sans Regular (sha256:478c558ea716033c) [SIL Open Font License 1.1]`) used by `scripts/gen_wordmark_header.py` to generate the public precomputed SDF wordmark atlas in `core/include/paeonia_recovery_sdf_data.h`.
- **OpenHarmony Project** (`Apache-2.0`): HDC transport and system partition conventions.
- **Linux Kernel & `f2fs-tools`** (`GPL-2.0-only`): Upstream filesystem utilities referenced and fetched externally at build time via `scripts/fetch_f2fs_tools.sh`.

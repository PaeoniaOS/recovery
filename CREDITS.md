**English** | [简体中文](CREDITS.zh-CN.md)

# Third-Party Credits & Acknowledgements (`UniOHOS/recovery`)

- **LVGL v9.2.2** (`MIT`) -- Embedded graphics library subset vendored verbatim in `third_party/lvgl/` (see `third_party/lvgl/LICENCE.txt` and `LICENSE-MIT`).
- **Noto Sans** (`SIL Open Font License 1.1`) -- Used by `scripts/gen_wordmark_header.py` to generate the default precomputed SDF wordmark data in `core/include/rec_intro_wordmark_data.h`.
- **OpenHarmony Project** (`Apache-2.0`) -- HDC transport and system partition conventions.
- **Linux Kernel & `f2fs-tools`** (`GPL-2.0-only`) -- Upstream filesystem utilities referenced and fetched externally at build time via `scripts/fetch_f2fs_tools.sh`.

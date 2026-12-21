**English** | [简体中文](ARCHITECTURE.zh-CN.md)

# PaeoniaOS Recovery Architecture

## 1. Two-Layer Separation

`PaeoniaOS/recovery` intentionally isolates all UI, protocol, storage, security, diagnostics, and animation logic from silicon-specific kernel interfaces:

1. **Core Layer (`PaeoniaOS/recovery/core/`, 20 pure-C11 source files)**: Pure C11 modules compiling on any Linux host or ARM64 target without SoC headers:
   - **UI, Charger FSM & Input (`rec_ui`, `rec_charger`, `rec_sdf_icons`, `rec_i18n`, `rec_screen_guard`)**: Borderless high-refresh-rate LVGL v9.2 UI (reference layout tuned for `1440x3200@120fps`, adaptable per display backend) with OLED pure-black default theme, OLED-safe off-mode charger FSM (`rec_charger`), soft light theme, live English/Chinese switching, 16x analytical SDF icons, full-screen edge-back gesture tracking, configurable idle blanking, and slide-to-unlock.
   - **Multi-Threaded R-B1 Option C Intro Renderer (`rec_intro_anim`, `paeonia_vec_raster`)**: Pure-C11 even-odd vector rasterizer driving the 143-frame peony bloom keyframes (`paeonia_bloom_vec_data.h`), 3-channel static peony SDF (`#D62846` / `#F38FA3` / `#23644C`), depth-of-field dual-line wordmark SDF atlas, dynamic row-chunk worker pool, separable Gaussian E2 exit, and deterministic 1-thread vs N-thread bit-exact output.
   - **Protocols, Diagnostics & Storage (`rec_boot_ctrl`, `rec_log_export`, `rec_hdc_sideload`, `rec_fastbootd`, `rec_liblp`, `rec_ota_engine`, `rec_storage_box`, `rec_file_mgr`, `rec_terminal`)**: Multi-protocol boot control (standard `BCB` / `BCAB` plus extensible dynamic-slot `DJBC`, zero physical GPT sector writes), offline sanitized fault-bundle export, OpenHarmony `HDC Sideload`, userspace `Fastbootd`, multi-extent `liblp` logical partition management, mount/backup/restore, file manager, and touch terminal.
   - **Security & Networking (`rec_crypto`, `rec_pin_auth`, `rec_wifi`)**: SHA-256, HMAC, PBKDF2-HMAC-SHA256 6-digit PIN gate, and lazy on-demand Wi-Fi state management with strongest-BSSID selection for multi-node Mesh networks.
2. **Silicon Adaptation Layer (`PaeoniaOS-Devices/<vendor>-<soc>-bsp/common/recovery-platform/`)**: Implements DRM/KMS atomic modeset, touchscreen/haptics bindings, ConfigFS USB FunctionFS bridges, kernel module DAG loading, fault-bundle board glue, and Stage-1 dynamic A/B boot routing.

## 2. License Hygiene

- `core/`, `scripts/`, and `tests/` are licensed under `Apache-2.0`.
- `third_party/lvgl/` is LVGL v9.2.2 under `MIT` with unused `lv_font_simsun_{14,16}_cjk.c` pruned (see `third_party/lvgl/README.md`).
- `core/include/paeonia_bloom_vec_data.h` and `kPaeoniaIconSdfLz4` in `paeonia_recovery_sdf_data.h` contain pure-geometry peony brand vectors/SDFs only.
- The public wordmark SDF atlas (`kPaeoniaWmSdfLz4`) inside `core/include/paeonia_recovery_sdf_data.h` is baked reproducibly from `Noto Sans Medium (sha256:635d93d1131d791f) and Noto Sans Regular (sha256:478c558ea716033c) [SIL Open Font License 1.1]` via `scripts/gen_wordmark_header.py` (zero binary font tables, zero non-OFL precomputed glyph SDFs).
- Upstream `f2fs-tools 1.17.0` (`GPL-2.0-only`) is never committed into this repository and is fetched externally at image-build time via `scripts/fetch_f2fs_tools.sh`.

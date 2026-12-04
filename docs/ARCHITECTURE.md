**English** | [简体中文](ARCHITECTURE.zh-CN.md)

# UniOHOS Recovery Architecture

## 1. Two-Layer Separation

`UniOHOS/recovery` intentionally isolates all UI, protocol, storage, security, and animation logic from silicon-specific kernel interfaces:

1. **Core Layer (`UniOHOS/recovery/core/`)**: Pure C11 modules compiling cleanly on any Linux host or ARM64 target without SoC headers:
   - **UI & Input (`rec_ui`, `rec_sdf_icons`, `rec_i18n`, `rec_screen_guard`)**: Borderless high-refresh-rate LVGL v9.2 UI (reference layout tuned for `1440x3200@120fps`, adaptable per display backend) with OLED pure-black default theme, soft light theme, live English/Chinese switching, 16x analytical SDF icons, full-screen edge-back gesture tracking, configurable idle blanking, and slide-to-unlock.
   - **Multi-Threaded Intro Renderer (`rec_intro_anim`)**: Dynamic row-chunk worker pool (`rec_intro_pool_create`) with exact horizontal mirror symmetry, lookup-table optical shading, dirty-band tracking, and deterministic 1-thread vs N-thread bit-exact output.
   - **Protocols & Storage (`rec_boot_ctrl`, `rec_hdc_sideload`, `rec_fastbootd`, `rec_liblp`, `rec_ota_engine`, `rec_storage_box`, `rec_file_mgr`, `rec_terminal`)**: Multi-protocol boot control (standard `BCB` / `BCAB` plus extensible platform one-shot `DJBC`, zero physical GPT sector writes), OpenHarmony `HDC Sideload`, userspace `Fastbootd`, `liblp` logical partition management, mount/backup/restore, file manager, and touch terminal.
   - **Security & Networking (`rec_crypto`, `rec_pin_auth`, `rec_wifi`)**: SHA-256, HMAC, PBKDF2-HMAC-SHA256 6-digit PIN gate, and lazy on-demand Wi-Fi state management with strongest-BSSID selection for multi-node Mesh networks.
2. **Silicon Adaptation Layer (`UniOHOS-Devices/<vendor>-<soc>-bsp/common/recovery-platform/`)**: Implements DRM/KMS atomic modeset, touchscreen/haptics bindings, ConfigFS USB FunctionFS bridges, kernel module DAG loading, and Stage-1 smart boot routing.

## 2. License Hygiene

- `core/`, `scripts/`, and `tests/` are licensed under `Apache-2.0`.
- `third_party/lvgl/` is verbatim LVGL v9.2.2 under `MIT`.
- `core/include/rec_intro_wordmark_data.h` stores precomputed Euclidean SDF cells generated reproducibly from SIL OFL 1.1 `Noto Sans Medium` (zero binary font tables).
- Upstream `f2fs-tools 1.17.0` (`GPL-2.0-only`) is never committed into this repository and is fetched externally at image-build time via `scripts/fetch_f2fs_tools.sh`.

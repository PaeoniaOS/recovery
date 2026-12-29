**English** | [简体中文](README.zh-CN.md)

# PaeoniaOS/recovery

[![CI](https://github.com/PaeoniaOS/recovery/actions/workflows/ci.yml/badge.svg)](https://github.com/PaeoniaOS/recovery/actions/workflows/ci.yml) [![Latest Release](https://img.shields.io/github/v/release/PaeoniaOS/recovery?include_prereleases&label=Release)](https://github.com/PaeoniaOS/recovery/releases) [![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-23644C)](LICENSE) [![Docs Portal](https://img.shields.io/badge/Docs-PaeoniaOS_Portal-D62846)](https://paeoniaos.com/tools/recovery)

Hardware-independent graphical recovery core (`core/`, pure C11) for HarmonyOS and OpenHarmony ports. Board display, touch, haptics, USB gadget, and Stage-1 routing live in [`PaeoniaOS-Devices`](https://github.com/PaeoniaOS-Devices) BSP repos (e.g. [`xiaomi-xring-o1-bsp/common/recovery-platform`](https://github.com/PaeoniaOS-Devices/xiaomi-xring-o1-bsp/tree/main/common/recovery-platform)). Part of [`PaeoniaOS/PaeoniaOS`](https://github.com/PaeoniaOS/PaeoniaOS) ([docs](https://paeoniaos.com/tools/recovery)).

> HarmonyOS & OpenHarmony porting project (not a standalone operating system). No firmware or prebuilt images hosted; see [`LEGAL.md`](https://github.com/PaeoniaOS/.github/blob/main/LEGAL.md).

## Layout

| Directory | License | Contents |
| :--- | :--- | :--- |
| [`core/`](core/) | `Apache-2.0` | LVGL v9.2 UI, 120fps R-B1 Option C peony bloom & SDF intro renderer (`paeonia_vec_raster.c`), boot control (`BCB` / `BCAB` / `DJBC`), `rec_log_export`, `HDC Sideload`, streaming Sparse/ZIP64 `Fastbootd`, `liblp`, backup/restore, file manager, terminal, Wi-Fi state machine, CRC32/SHA-256, and 6-digit PBKDF2 PIN lock. |
| [`third_party/lvgl/`](third_party/lvgl/) | `MIT` | LVGL v9.2.2 C subset (unused `lv_font_simsun_{14,16}_cjk.c` pruned). |
| [`scripts/`](scripts/) | `Apache-2.0` | `run_host_tests.py`, `gen_wordmark_header.py`, `fetch_f2fs_tools.sh`, and `check_hygiene.py`. |
| [`tests/`](tests/) | `Apache-2.0` | `test_recovery_core.c`, `test_rec_log_export.c`, `test_charger_mode.c` (20 `core/src/*.c` modules under Normal, ASan+UBSan+LSan, TSan, `-D_FORTIFY_SOURCE=3`). |

## Build, Test & Helpers

```bash
make CC=clang verify

# Optional: rebuild wordmark SDF header from local SIL OFL 1.1 fonts (ships baked from Noto Sans Medium (sha256:635d93d1131d791f) and Noto Sans Regular (sha256:478c558ea716033c) [SIL Open Font License 1.1])
python3 -B scripts/gen_wordmark_header.py --font /path/to/NotoSans-Medium.ttf --font-sub /path/to/NotoSans-Regular.ttf --out core/include/paeonia_recovery_sdf_data.h

# Optional: fetch GPL-2.0-only f2fs-tools 1.17.0 outside Git for image packing
bash scripts/fetch_f2fs_tools.sh
```

## Related

- [`PaeoniaOS/PaeoniaOS`](https://github.com/PaeoniaOS/PaeoniaOS) umbrella repo and [recovery docs](https://paeoniaos.com/tools/recovery)
- [`PaeoniaOS-Devices/xiaomi-xring-o1-bsp`](https://github.com/PaeoniaOS-Devices/xiaomi-xring-o1-bsp) (`common/recovery-platform/`), [`PaeoniaOS/core`](https://github.com/PaeoniaOS/core), [`PaeoniaOS/builder`](https://github.com/PaeoniaOS/builder)
- [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md), [`CREDITS.md`](CREDITS.md), [`NOTICE`](NOTICE)

## License

- Core code: [Apache-2.0](LICENSE). `third_party/lvgl/`: [MIT](LICENSE-MIT) (pruned fonts noted in `third_party/lvgl/README.md`). Wordmark SDF header in `core/include/paeonia_recovery_sdf_data.h` is baked from `Noto Sans Medium (sha256:635d93d1131d791f) and Noto Sans Regular (sha256:478c558ea716033c) [SIL Open Font License 1.1]` (no font binaries committed).
- Source and config only (no proprietary binaries). Commits require `git commit -s` (DCO 1.1). Unofficial project; see [`LEGAL.md`](https://github.com/PaeoniaOS/.github/blob/main/LEGAL.md) and [`CONTRIBUTING.md`](https://github.com/PaeoniaOS/.github/blob/main/CONTRIBUTING.md).

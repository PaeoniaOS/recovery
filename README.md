**English** | [简体中文](README.zh-CN.md)

<div align="center">

<img src="https://raw.githubusercontent.com/PaeoniaOS/.github/main/brand/paeonia-icon.svg" width="68" alt="PaeoniaOS" />

# PaeoniaOS/recovery

Hardware-independent graphical recovery environment (PaeoniaOS Recovery) in pure C11 for HarmonyOS and OpenHarmony ports.

[![CI](https://img.shields.io/github/actions/workflow/status/PaeoniaOS/recovery/ci.yml?branch=main&style=flat-square&label=CI)](https://github.com/PaeoniaOS/recovery/actions/workflows/ci.yml) [![Release](https://img.shields.io/github/v/release/PaeoniaOS/recovery?include_prereleases&style=flat-square&label=Release&color=23644C)](https://github.com/PaeoniaOS/recovery/releases) [![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-23644C?style=flat-square)](LICENSE) [![Docs](https://img.shields.io/badge/Docs-PaeoniaOS-D62846?style=flat-square)](https://paeoniaos.com/tools/recovery)

[Flagship Hub](https://github.com/PaeoniaOS/PaeoniaOS) | [Docs](https://paeoniaos.com/tools/recovery) | [Device Matrix](https://github.com/PaeoniaOS/devices) | [Contributing](https://github.com/PaeoniaOS/.github/blob/main/CONTRIBUTING.md)

</div>

> [!NOTE]
> PaeoniaOS brings HarmonyOS and OpenHarmony to non-native hardware and is not a standalone operating system. Repositories hold only open-source code, configs, and documentation; no firmware or prebuilt images are hosted. See [`LEGAL.md`](https://github.com/PaeoniaOS/.github/blob/main/LEGAL.md).

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/PaeoniaOS/.github/main/brand/diagrams/recovery-architecture-dark.svg" />
    <source media="(prefers-color-scheme: light)" srcset="https://raw.githubusercontent.com/PaeoniaOS/.github/main/brand/diagrams/recovery-architecture-light.svg" />
    <img src="https://raw.githubusercontent.com/PaeoniaOS/.github/main/brand/diagrams/recovery-architecture-light.svg" width="860" alt="PaeoniaOS Recovery two-layer architecture" />
  </picture>
</p>

Board-specific display, touch, haptics, USB gadget, and Stage-1 routing live in [`PaeoniaOS-Devices`](https://github.com/PaeoniaOS-Devices) BSP repositories, such as [`xiaomi-xring-o1-bsp/common/recovery-platform`](https://github.com/PaeoniaOS-Devices/xiaomi-xring-o1-bsp/tree/main/common/recovery-platform).

## Layout

| Directory | License | Role |
| :--- | :--- | :--- |
| [`core/`](core/) | `Apache-2.0` | Pure C11 recovery UI, intro renderer, boot control, sideload, `Fastbootd`, storage, and PIN security. |
| [`third_party/lvgl/`](third_party/lvgl/) | `MIT` | Trimmed LVGL v9.2.2 C subset with unused `lv_font_simsun_{14,16}_cjk.c` removed. |
| [`scripts/`](scripts/) | `Apache-2.0` | Host test runner, wordmark SDF generator, external `f2fs-tools` fetcher, and hygiene check. |
| [`tests/`](tests/) | `Apache-2.0` | Host test suites covering 20 core modules across Normal, ASan/UBSan/LSan, and TSan builds. |

<details>
<summary>Core modules and optional helper scripts</summary>

- **UI and intro animation**: LVGL v9.2 interface, off-mode charger state machine (`rec_charger`), light/dark theme toggle, bilingual text, and the multi-threaded R-B1 Option C peony bloom and SDF intro renderer (`paeonia_vec_raster.c`).
- **Protocols and storage**: `BCB` / `BCAB` / `DJBC` boot control, `rec_log_export`, `HDC Sideload`, streaming Sparse/ZIP64 `Fastbootd`, `liblp`, backup/restore, file manager, terminal, and Wi-Fi state machine.
- **Security and verification**: CRC32/SHA-256, 6-digit PBKDF2 PIN lock, and host suites (`test_recovery_core.c`, `test_rec_log_export.c`, `test_charger_mode.c`) compiled with `-D_FORTIFY_SOURCE=3`.
- **Optional font regeneration**: Rebuild `core/include/paeonia_recovery_sdf_data.h` locally from SIL OFL 1.1 fonts (default baked from `Noto Sans Medium (sha256:635d93d1131d791f) and Noto Sans Regular (sha256:478c558ea716033c) [SIL Open Font License 1.1]`):

```bash
python3 -B scripts/gen_wordmark_header.py --font /path/to/NotoSans-Medium.ttf --font-sub /path/to/NotoSans-Regular.ttf --out core/include/paeonia_recovery_sdf_data.h
```

- **Optional `f2fs-tools`**: Fetch `GPL-2.0-only` `f2fs-tools 1.17.0` outside Git when packing recovery images:

```bash
bash scripts/fetch_f2fs_tools.sh
```

</details>

## Quick Start

```bash
make CC=clang verify
```

## Related

- [`PaeoniaOS/PaeoniaOS`](https://github.com/PaeoniaOS/PaeoniaOS) and [recovery docs](https://paeoniaos.com/tools/recovery)
- [`PaeoniaOS-Devices/xiaomi-xring-o1-bsp`](https://github.com/PaeoniaOS-Devices/xiaomi-xring-o1-bsp) (`common/recovery-platform/`), [`PaeoniaOS/core`](https://github.com/PaeoniaOS/core), [`PaeoniaOS/builder`](https://github.com/PaeoniaOS/builder)
- [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md), [`CREDITS.md`](CREDITS.md), [`NOTICE`](NOTICE)

## License

- Core code: [Apache-2.0](LICENSE). `third_party/lvgl/`: [MIT](LICENSE-MIT) (pruned fonts noted in `third_party/lvgl/README.md`). Wordmark SDF header in `core/include/paeonia_recovery_sdf_data.h` is baked from `Noto Sans Medium (sha256:635d93d1131d791f) and Noto Sans Regular (sha256:478c558ea716033c) [SIL Open Font License 1.1]` with no font binaries committed.
- Source code and configuration only; no proprietary binaries. Please sign commits with `git commit -s` (DCO 1.1). Unofficial community project; see [`LEGAL.md`](https://github.com/PaeoniaOS/.github/blob/main/LEGAL.md) and [`CONTRIBUTING.md`](https://github.com/PaeoniaOS/.github/blob/main/CONTRIBUTING.md).

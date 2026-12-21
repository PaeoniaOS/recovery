**English** | [简体中文](README.zh-CN.md)

# PaeoniaOS/recovery

[![CI](https://github.com/PaeoniaOS/recovery/actions/workflows/ci.yml/badge.svg)](https://github.com/PaeoniaOS/recovery/actions/workflows/ci.yml) [![Latest Release](https://img.shields.io/github/v/release/PaeoniaOS/recovery?include_prereleases&label=Release)](https://github.com/PaeoniaOS/recovery/releases) [![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-23644C)](LICENSE) [![Docs Portal](https://img.shields.io/badge/Docs-PaeoniaOS_Portal-D62846)](https://paeoniaos.github.io/docs/tools/recovery)

**Chipset-Agnostic Graphical Recovery Engine for HarmonyOS & OpenHarmony Porting**

> **Official Documentation**: [Recovery Engine & Boot Control Guide — PaeoniaOS Docs Portal](https://paeoniaos.github.io/docs/tools/recovery)  
> **Project Scope & Compliance**: **Bringing HarmonyOS to more devices.** PaeoniaOS is **not a standalone operating system**; it is an open-source project porting HarmonyOS & OpenHarmony to non-native hardware (BSP, verification, recovery, and tooling). Currently under active development with zero proprietary firmware or prebuilt commercial images hosted; see [`LEGAL.md`](https://github.com/PaeoniaOS/.github/blob/main/LEGAL.md).

---

## 1. Architecture Overview

`PaeoniaOS/recovery` provides the shared, silicon-independent core engine (`core/`) for the PaeoniaOS graphical recovery environment (R-B1 Option C pure-C11 peony bloom engine). Hardware-specific display, touch, haptics, USB gadget, and Stage-1 boot routing layers are maintained separately in per-silicon BSP repositories under [`PaeoniaOS-Devices`](https://github.com/PaeoniaOS-Devices) (for example, [`PaeoniaOS-Devices/xiaomi-xring-o1-bsp/common/recovery-platform`](https://github.com/PaeoniaOS-Devices/xiaomi-xring-o1-bsp/tree/main/common/recovery-platform)).

| Directory | License | Role |
| :--- | :--- | :--- |
| [`core/`](core/) | `Apache-2.0` | Cross-silicon LVGL v9.2 UI, 120fps multi-threaded R-B1 Option C peony bloom & SDF intro renderer (`paeonia_vec_raster.c`), multi-protocol boot control (standard `BCB` / `BCAB` plus extensible platform one-shot control `DJBC`), offline sanitized fault-bundle exporter (`rec_log_export`), `HDC Sideload`, streaming Sparse/ZIP64 userspace `Fastbootd`, multi-extent `liblp` parser, partition mount/backup/restore, file manager, touch terminal, Wi-Fi state machine, ARMv8 CRC32/SHA-256 crypto, and 6-digit PBKDF2 PIN gate. |
| [`third_party/lvgl/`](third_party/lvgl/) | `MIT` | LVGL v9.2.2 pure-C subset (unused `lv_font_simsun_{14,16}_cjk.c` pruned) for zero-dependency offline compilation. |
| [`scripts/`](scripts/) | `Apache-2.0` | Parallel host test runner (`run_host_tests.py`), local wordmark SDF rebake generator (`gen_wordmark_header.py`), upstream `f2fs-tools` fetcher (`fetch_f2fs_tools.sh`), and hygiene gate (`check_hygiene.py`). |
| [`tests/`](tests/) | `Apache-2.0` | Three standalone host test suites (`test_recovery_core.c`, `test_rec_log_export.c`, and `test_charger_mode.c`) verifying all 20 `core/src/*.c` modules under Normal, ASan+UBSan+LSan, and TSan with `-D_FORTIFY_SOURCE=3`. |

---

## 2. Two-Layer Separation & Optional Build Helpers

- **Regenerate Intro Wordmark SDF** from any local SIL OFL 1.1 / open-source font (public export header ships rebaked from `Noto Sans Medium (sha256:635d93d1131d791f) and Noto Sans Regular (sha256:478c558ea716033c) [SIL Open Font License 1.1]`):
  ```bash
  python3 -B scripts/gen_wordmark_header.py --font /path/to/NotoSans-Medium.ttf --font-sub /path/to/NotoSans-Regular.ttf --out core/include/paeonia_recovery_sdf_data.h
  ```
- **Fetch Upstream `f2fs-tools 1.17.0` (`GPL-2.0-only`)** outside Git for device image assembly:
  ```bash
  bash scripts/fetch_f2fs_tools.sh
  ```

---

## 3. Quick Start (3-Mode Host Verification)

```bash
# Run 3-mode host verification (Normal, ASan+UBSan+LSan, TSan)
make CC=clang all
make CC=clang test-sanitizers
```

---

## 4. Related Repositories

- **Official Documentation Portal**: [Recovery Engine Guide](https://paeoniaos.github.io/docs/tools/recovery)
- **Reference Silicon Adaptation**: [`PaeoniaOS-Devices/xiaomi-xring-o1-bsp`](https://github.com/PaeoniaOS-Devices/xiaomi-xring-o1-bsp) (`common/recovery-platform/`)
- **Core Runtime & Builder**: [`PaeoniaOS/core`](https://github.com/PaeoniaOS/core), [`PaeoniaOS/builder`](https://github.com/PaeoniaOS/builder)
- **Architecture Details & Attributions**: [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md), [`CREDITS.md`](CREDITS.md), and [`NOTICE`](NOTICE)

---

## 5. License & Compliance

- Licensed under the [Apache License, Version 2.0](LICENSE). LVGL v9.2.2 sources in `third_party/lvgl/` remain under the [MIT License](LICENSE-MIT) (see `third_party/lvgl/README.md` for pruned unused commercial font files).
- Public wordmark SDF data in `core/include/paeonia_recovery_sdf_data.h` is reproducibly baked from SIL OFL 1.1 open-source fonts (`Noto Sans Medium (sha256:635d93d1131d791f) and Noto Sans Regular (sha256:478c558ea716033c) [SIL Open Font License 1.1]`); zero binary font files or non-OFL precomputed glyph headers are distributed.
- **Compliance & Contributing**: Source and configuration only (zero proprietary binaries); commits require DCO 1.1 sign-off (`git commit -s`); run `make CC=clang verify` (includes hygiene check and all 3 test modes) before opening a PR. See [`LEGAL.md`](https://github.com/PaeoniaOS/.github/blob/main/LEGAL.md) and [`CONTRIBUTING.md`](https://github.com/PaeoniaOS/.github/blob/main/CONTRIBUTING.md).
- **Non-Affiliation**: PaeoniaOS is not a standalone operating system; it is an independent open-source project porting HarmonyOS & OpenHarmony to non-native hardware, not affiliated with any silicon or device vendor; brand names are used solely for hardware compatibility identification.

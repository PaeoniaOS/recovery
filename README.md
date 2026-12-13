**English** | [简体中文](README.zh-CN.md)

# UniOHOS/recovery

[![CI](https://github.com/UniOHOS/recovery/actions/workflows/ci.yml/badge.svg)](https://github.com/UniOHOS/recovery/actions/workflows/ci.yml) [![Latest Release](https://img.shields.io/github/v/release/UniOHOS/recovery?include_prereleases&label=Release)](https://github.com/UniOHOS/recovery/releases) [![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-2563eb)](LICENSE) [![Docs Portal](https://img.shields.io/badge/Docs-UniOHOS_Portal-0A59F7)](https://uniohos.github.io/docs/tools/recovery)

**Chipset-Agnostic Recovery Environment for OpenHarmony / HarmonyOS Porting**

> **Official Documentation**: [Recovery Engine & Boot Control Guide — UniOHOS Docs Portal](https://uniohos.github.io/docs/tools/recovery)  
> **Early Development & Compliance**: UniOHOS is under active development and interfaces may change. Public repositories contain source code, recipes, and documentation only (no proprietary firmware or prebuilt commercial images); see [`LEGAL.md`](https://github.com/UniOHOS/.github/blob/main/LEGAL.md) for full compliance and non-affiliation terms.

---

## 1. Architecture Overview

`UniOHOS/recovery` provides the shared, silicon-independent core engine (`core/`) for the UniOHOS graphical recovery environment. Hardware-specific display, touch, haptics, USB gadget, and Stage-1 boot routing layers are maintained separately in per-silicon BSP repositories under [`UniOHOS-Devices`](https://github.com/UniOHOS-Devices) (for example, [`UniOHOS-Devices/xiaomi-xring-o1-bsp/common/recovery-platform`](https://github.com/UniOHOS-Devices/xiaomi-xring-o1-bsp/tree/main/common/recovery-platform)).

| Directory | License | Role |
| :--- | :--- | :--- |
| [`core/`](core/) | `Apache-2.0` | Cross-silicon LVGL v9.2 UI, 120fps multi-threaded intro renderer, multi-protocol boot control (standard `BCB` / `BCAB` plus extensible platform one-shot control `DJBC`), offline sanitized fault-bundle exporter (`rec_log_export`), `HDC Sideload`, streaming Sparse/ZIP64 userspace `Fastbootd`, multi-extent `liblp` parser, partition mount/backup/restore, file manager, touch terminal, Wi-Fi state machine, ARMv8 CRC32/SHA-256 crypto, and 6-digit PBKDF2 PIN gate. |
| [`third_party/lvgl/`](third_party/lvgl/) | `MIT` | Verbatim LVGL v9.2.2 pure-C subset used for zero-dependency offline compilation. |
| [`scripts/`](scripts/) | `Apache-2.0` | Parallel host test runner (`run_host_tests.py`), local wordmark SDF generator (`gen_wordmark_header.py`), upstream `f2fs-tools` fetcher (`fetch_f2fs_tools.sh`), and hygiene gate (`check_hygiene.py`). |
| [`tests/`](tests/) | `Apache-2.0` | Three standalone host test suites (`test_recovery_core.c`, `test_rec_log_export.c`, and `test_charger_mode.c`) verifying all 19 `core/` modules under Normal, ASan+UBSan+LSan, and TSan with `-D_FORTIFY_SOURCE=3`. |

---

## 2. Two-Layer Separation & Optional Build Helpers

- **Regenerate Intro Wordmark SDF** from any local OpenType/TrueType font (default header ships precomputed from SIL OFL 1.1 `Noto Sans Medium`):
  ```bash
  python3 -B scripts/gen_wordmark_header.py --font /path/to/font.ttf --out core/include/rec_intro_wordmark_data.h
  ```
- **Fetch Upstream `f2fs-tools 1.17.0` (`GPL-2.0-only`)** outside Git for device image assembly:
  ```bash
  bash scripts/fetch_f2fs_tools.sh
  ```

---

## 3. Quick Start (30-Second 3-Mode Host Verification)

```bash
# Run hygiene check and 3-mode host verification (Normal, ASan+UBSan, TSan)
make CC=clang verify
```

---

## 4. Upstream & Downstream Ecosystem

- **Official Documentation Portal**: [Recovery Engine Guide](https://uniohos.github.io/docs/tools/recovery)
- **Reference Silicon Adaptation**: [`UniOHOS-Devices/xiaomi-xring-o1-bsp`](https://github.com/UniOHOS-Devices/xiaomi-xring-o1-bsp) (`common/recovery-platform/`)
- **Core Runtime & Builder**: [`UniOHOS/core`](https://github.com/UniOHOS/core), [`UniOHOS/builder`](https://github.com/UniOHOS/builder)
- **Architecture Details & Attributions**: [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md), [`CREDITS.md`](CREDITS.md), and [`NOTICE`](NOTICE)

---

## 5. License & Compliance

- Licensed under the [Apache License, Version 2.0](LICENSE). Verbatim LVGL v9.2.2 sources in `third_party/lvgl/` remain under the [MIT License](LICENSE-MIT).
- **Compliance & Contributing**: Source and configuration only (zero proprietary binaries); commits require DCO 1.1 sign-off (`git commit -s`). See [`LEGAL.md`](https://github.com/UniOHOS/.github/blob/main/LEGAL.md) and [`CONTRIBUTING.md`](https://github.com/UniOHOS/.github/blob/main/CONTRIBUTING.md).
- **Non-Affiliation**: Independent open-source community, not affiliated with any silicon or device vendor; brand names are used solely for hardware compatibility identification.

[English](README.md) | **简体中文**

# PaeoniaOS/recovery

[![CI 状态](https://github.com/PaeoniaOS/recovery/actions/workflows/ci.yml/badge.svg)](https://github.com/PaeoniaOS/recovery/actions/workflows/ci.yml) [![最新版本](https://img.shields.io/github/v/release/PaeoniaOS/recovery?include_prereleases&label=%E7%89%88%E6%9C%AC)](https://github.com/PaeoniaOS/recovery/releases) [![开源许可证：Apache-2.0](https://img.shields.io/badge/%E8%AE%B8%E5%8F%AF%E8%AF%81-Apache--2.0-23644C)](LICENSE) [![官方文档站](https://img.shields.io/badge/%E6%96%87%E6%A1%A3-PaeoniaOS_%E4%B8%AD%E6%96%87%E9%97%A8%E6%88%B7-D62846)](https://paeoniaos.com/zh/tools/recovery)

面向 HarmonyOS 与 OpenHarmony 移植的芯片无关图形恢复核心（`core/`，纯 C11）。显示、触控、马达、USB 复合通道与 Stage-1 路由放在 [`PaeoniaOS-Devices`](https://github.com/PaeoniaOS-Devices) 对应 BSP 仓（如 [`xiaomi-xring-o1-bsp/common/recovery-platform`](https://github.com/PaeoniaOS-Devices/xiaomi-xring-o1-bsp/tree/main/common/recovery-platform)）。所属总仓 [`PaeoniaOS/PaeoniaOS`](https://github.com/PaeoniaOS/PaeoniaOS)（[文档](https://paeoniaos.com/zh/tools/recovery)）。

> HarmonyOS 与 OpenHarmony 移植项目（并非独立操作系统）。不托管固件或预编译镜像，详见 [`LEGAL.zh-CN.md`](https://github.com/PaeoniaOS/.github/blob/main/LEGAL.zh-CN.md)。

## 目录结构

| 目录 | 许可 | 内容 |
| :--- | :--- | :--- |
| [`core/`](core/) | `Apache-2.0` | LVGL v9.2 界面、120fps R-B1 方案 C 牡丹绽放与 SDF 入场渲染（`paeonia_vec_raster.c`）、启动控制（`BCB` / `BCAB` / `DJBC`）、`rec_log_export`、`HDC Sideload`、流式 Sparse/ZIP64 `Fastbootd`、`liblp`、备份还原、文件管理、终端、Wi-Fi 状态机、CRC32/SHA-256 与 6 位 PBKDF2 密码锁。 |
| [`third_party/lvgl/`](third_party/lvgl/) | `MIT` | LVGL v9.2.2 纯 C 子集（已裁剪未用的 `lv_font_simsun_{14,16}_cjk.c`）。 |
| [`scripts/`](scripts/) | `Apache-2.0` | `run_host_tests.py`、`gen_wordmark_header.py`、`fetch_f2fs_tools.sh` 与 `check_hygiene.py`。 |
| [`tests/`](tests/) | `Apache-2.0` | `test_recovery_core.c`、`test_rec_log_export.c`、`test_charger_mode.c`（`-D_FORTIFY_SOURCE=3`，Normal、ASan+UBSan+LSan、TSan 三模覆盖 20 个 `core/src/*.c` 模块）。 |

## 构建、测试与辅助脚本

```bash
make CC=clang verify

# 可选：用本地 SIL OFL 1.1 字体重新生成字标 SDF 头文件（默认由 Noto Sans Medium (sha256:635d93d1131d791f) and Noto Sans Regular (sha256:478c558ea716033c) [SIL Open Font License 1.1] 烘焙）
python3 -B scripts/gen_wordmark_header.py --font /path/to/NotoSans-Medium.ttf --font-sub /path/to/NotoSans-Regular.ttf --out core/include/paeonia_recovery_sdf_data.h

# 可选：在 Git 外拉取 GPL-2.0-only 的 f2fs-tools 1.17.0 用于打包镜像
bash scripts/fetch_f2fs_tools.sh
```

## 相关仓库

- 总仓 [`PaeoniaOS/PaeoniaOS`](https://github.com/PaeoniaOS/PaeoniaOS) 与[文档](https://paeoniaos.com/zh/tools/recovery)
- [`PaeoniaOS-Devices/xiaomi-xring-o1-bsp`](https://github.com/PaeoniaOS-Devices/xiaomi-xring-o1-bsp)（`common/recovery-platform/`）、[`PaeoniaOS/core`](https://github.com/PaeoniaOS/core)、[`PaeoniaOS/builder`](https://github.com/PaeoniaOS/builder)
- [`docs/ARCHITECTURE.zh-CN.md`](docs/ARCHITECTURE.zh-CN.md)、[`CREDITS.zh-CN.md`](CREDITS.zh-CN.md)、[`NOTICE`](NOTICE)

## 许可

- 核心代码：[Apache-2.0](LICENSE)。`third_party/lvgl/`：[MIT](LICENSE-MIT)（裁剪记录见 `third_party/lvgl/README.md`）。`core/include/paeonia_recovery_sdf_data.h` 字标 SDF 由 `Noto Sans Medium (sha256:635d93d1131d791f) and Noto Sans Regular (sha256:478c558ea716033c) [SIL Open Font License 1.1]` 生成，仓库不含字体二进制。
- 仅收源码与配置，不含闭源二进制；提交附 `git commit -s`（DCO 1.1）。非官方项目，详见 [`LEGAL.zh-CN.md`](https://github.com/PaeoniaOS/.github/blob/main/LEGAL.zh-CN.md) 与 [`CONTRIBUTING.zh-CN.md`](https://github.com/PaeoniaOS/.github/blob/main/CONTRIBUTING.zh-CN.md)。

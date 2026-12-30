[English](README.md) | **简体中文**

<div align="center">

<img src="https://raw.githubusercontent.com/PaeoniaOS/.github/main/brand/paeonia-icon.svg" width="68" alt="PaeoniaOS" />

# PaeoniaOS/recovery

面向 HarmonyOS 与 OpenHarmony 移植的纯 C11 图形恢复环境（PaeoniaOS Recovery），与具体芯片平台（SoC）解耦。

[![CI 状态](https://img.shields.io/github/actions/workflow/status/PaeoniaOS/recovery/ci.yml?branch=main&style=flat-square&label=CI)](https://github.com/PaeoniaOS/recovery/actions/workflows/ci.yml) [![最新版本](https://img.shields.io/github/v/release/PaeoniaOS/recovery?include_prereleases&style=flat-square&label=%E7%89%88%E6%9C%AC&color=23644C)](https://github.com/PaeoniaOS/recovery/releases) [![许可证：Apache-2.0](https://img.shields.io/badge/%E8%AE%B8%E5%8F%AF%E8%AF%81-Apache--2.0-23644C?style=flat-square)](LICENSE) [![官网文档](https://img.shields.io/badge/%E6%96%87%E6%A1%A3-PaeoniaOS-D62846?style=flat-square)](https://paeoniaos.com/zh/tools/recovery)

[总仓入口](https://github.com/PaeoniaOS/PaeoniaOS) | [官网文档](https://paeoniaos.com/zh/tools/recovery) | [机型矩阵](https://github.com/PaeoniaOS/devices) | [参与贡献](https://github.com/PaeoniaOS/.github/blob/main/CONTRIBUTING.zh-CN.md)

</div>

> [!NOTE]
> PaeoniaOS 并非独立操作系统，仅为 HarmonyOS 与 OpenHarmony 非原生硬件移植提供开源适配代码，不托管固件（[`LEGAL.zh-CN.md`](https://github.com/PaeoniaOS/.github/blob/main/LEGAL.zh-CN.md)）。

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/PaeoniaOS/.github/main/brand/diagrams/recovery-architecture-zh-dark.svg" />
    <source media="(prefers-color-scheme: light)" srcset="https://raw.githubusercontent.com/PaeoniaOS/.github/main/brand/diagrams/recovery-architecture-zh-light.svg" />
    <img src="https://raw.githubusercontent.com/PaeoniaOS/.github/main/brand/diagrams/recovery-architecture-zh-light.svg" width="860" alt="PaeoniaOS 图形恢复环境双层架构" />
  </picture>
</p>

显示、触控、马达、USB 复合通道与 Stage-1 路由放在 [`PaeoniaOS-Devices`](https://github.com/PaeoniaOS-Devices) 对应的芯片 BSP 仓中，例如 [`xiaomi-xring-o1-bsp/common/recovery-platform`](https://github.com/PaeoniaOS-Devices/xiaomi-xring-o1-bsp/tree/main/common/recovery-platform)。

## 目录结构

| 目录 | 许可证 | 职责 |
| :--- | :--- | :--- |
| [`core/`](core/) | `Apache-2.0` | 纯 C11 界面、开场动画、启动控制、线刷、存储管理与密码锁。 |
| [`third_party/lvgl/`](third_party/lvgl/) | `MIT` | 精简版 LVGL v9.2.2 C 子集，已移除未使用的 `lv_font_simsun_{14,16}_cjk.c`。 |
| [`scripts/`](scripts/) | `Apache-2.0` | 宿主机测试驱动、字标 SDF 生成器、外部 `f2fs-tools` 拉取与卫生检查脚本。 |
| [`tests/`](tests/) | `Apache-2.0` | 覆盖 20 个核心模块的宿主机测试集，支持 Normal、ASan/UBSan/LSan 与 TSan 三种模式。 |

## 快速验证

完整三模校验（`normal`、`asan_ubsan`、`tsan`）需安装 `clang`；默认 `make test` 亦兼容 `gcc`。

CI 范围：自动校验仓库卫生与 20 个核心模块的宿主机三模测试（normal、ASan/UBSan/LSan、TSan）；ARM64 交叉编译、外部 `f2fs-tools` 镜像打包与真机显示/触控/USB 联测在 CI 外另行完成。

```bash
make CC=clang verify
```

<details>
<summary>核心模块说明与可选辅助脚本</summary>

- **界面与开场动效**：基于 LVGL v9.2 的高刷界面，包含关机充电状态机（`rec_charger`）、深浅主题切换、中英文界面与多线程 R-B1 方案 C 牡丹绽放渲染器（`paeonia_vec_raster.c`）。
- **协议与存储**：支持 `BCB` / `BCAB` / `DJBC` 启动控制、`rec_log_export`、`HDC Sideload`、流式 Sparse/ZIP64 `Fastbootd`、`liblp`、备份还原、文件管理、终端与 Wi-Fi 状态机。
- **安全与自检**：内置 CRC32/SHA-256 与 6 位 PBKDF2 密码锁；`test_recovery_core.c`、`test_rec_log_export.c`、`test_charger_mode.c` 均在 `-D_FORTIFY_SOURCE=3` 下验证。
- **可选字标重建**：**仅在**重新生成 `core/include/paeonia_recovery_sdf_data.h` 时才需要 `numpy` 与 `fonttools`（默认已由 `Noto Sans Medium (sha256:635d93d1131d791f) and Noto Sans Regular (sha256:478c558ea716033c) [SIL Open Font License 1.1]` 生成）：

```bash
# 请将 FONT_PATH 与 FONT_SUB_PATH 指向本机 NotoSans-Medium.ttf / NotoSans-Regular.ttf
python3 -B scripts/gen_wordmark_header.py --font "$FONT_PATH" --font-sub "$FONT_SUB_PATH" --out core/include/paeonia_recovery_sdf_data.h
```

- **可选 `f2fs-tools`**：打包镜像时可在仓库外按需拉取 `GPL-2.0-only` 的 `f2fs-tools 1.17.0`：

```bash
bash scripts/fetch_f2fs_tools.sh
```

</details>

## 参考资料与致谢

- [OpenHarmony](https://www.openharmony.cn/)（`Apache-2.0`）与 [`developtools_hdc`](https://gitcode.com/openharmony/developtools_hdc)（`Apache-2.0`）。
- [LVGL](https://github.com/lvgl/lvgl)（`MIT`）：精简版 v9.2.2 C 图形 UI 核心。
- [`f2fs-tools`](https://git.kernel.org/pub/scm/linux/kernel/git/jaegeuk/f2fs-tools.git)（`GPL-2.0-only` / `LGPL-2.1`）：打包镜像时按需外部拉取。
- [Android `fastbootd`](https://source.android.com/docs/core/architecture/bootloader/fastbootd) 与 [动态分区（`liblp`）](https://source.android.com/docs/core/ota/dynamic_partitions/implement)（`Apache-2.0`）。
- [Google Noto Sans](https://github.com/notofonts/latin-greek-cyrillic)（`SIL OFL 1.1`）：字标 SDF 字体来源。
- [LLVM / Clang](https://llvm.org/)（`Apache-2.0 WITH LLVM-exception`）与 [SPDX License List](https://spdx.org/licenses/)。

## 相关仓库

- 总仓 [`PaeoniaOS/PaeoniaOS`](https://github.com/PaeoniaOS/PaeoniaOS) 与[恢复环境文档](https://paeoniaos.com/zh/tools/recovery)
- [`PaeoniaOS-Devices/xiaomi-xring-o1-bsp`](https://github.com/PaeoniaOS-Devices/xiaomi-xring-o1-bsp)（`common/recovery-platform/`）、[`PaeoniaOS/core`](https://github.com/PaeoniaOS/core)、[`PaeoniaOS/builder`](https://github.com/PaeoniaOS/builder)
- [`docs/ARCHITECTURE.zh-CN.md`](docs/ARCHITECTURE.zh-CN.md)、[`CREDITS.zh-CN.md`](CREDITS.zh-CN.md)、[`NOTICE`](NOTICE)

## 许可

- 核心代码：[Apache-2.0](LICENSE)。`third_party/lvgl/`：[MIT](LICENSE-MIT)（裁剪记录见 `third_party/lvgl/README.md`）。`core/include/paeonia_recovery_sdf_data.h` 字标 SDF 由 `Noto Sans Medium (sha256:635d93d1131d791f) and Noto Sans Regular (sha256:478c558ea716033c) [SIL Open Font License 1.1]` 生成，仓库不含字体二进制。
合规与 DCO 1.1：[`LEGAL.zh-CN.md`](https://github.com/PaeoniaOS/.github/blob/main/LEGAL.zh-CN.md) | [`CONTRIBUTING.zh-CN.md`](https://github.com/PaeoniaOS/.github/blob/main/CONTRIBUTING.zh-CN.md)。

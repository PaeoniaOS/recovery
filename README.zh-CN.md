[English](README.md) | **简体中文**

# UniOHOS/recovery

[![CI 状态](https://github.com/UniOHOS/recovery/actions/workflows/ci.yml/badge.svg)](https://github.com/UniOHOS/recovery/actions/workflows/ci.yml) [![最新版本](https://img.shields.io/github/v/release/UniOHOS/recovery?include_prereleases&label=Release)](https://github.com/UniOHOS/recovery/releases) [![开源许可证: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-2563eb)](LICENSE) [![官方文档站](https://img.shields.io/badge/Docs-UniOHOS_Portal-0A59F7)](https://uniohos.github.io/docs/zh/tools/recovery)

**面向开源鸿蒙与跨硬件移植的芯片无关通用恢复模式核心仓库**

> **官方文档专题**：[Recovery 恢复模式与启动控制文档 — UniOHOS 文档站](https://uniohos.github.io/docs/zh/tools/recovery)  
> **开发阶段与合规说明**：UniOHOS 处于早期迭代阶段，接口与目录结构仍可能调整。公开仓库仅存放开源代码、构建配方与文档，不托管任何闭源固件或商业预编译镜像；完整合规与非官方关联说明见 [`LEGAL.zh-CN.md`](https://github.com/UniOHOS/.github/blob/main/LEGAL.zh-CN.md)。

---

## 1. 目录结构

`UniOHOS/recovery` 承载 UniOHOS 图形化恢复模式的跨芯片通用核心引擎（`core/`）。与具体芯片强相关的显示、触控、线性马达、USB 复合通道及 Stage-1 路由代码独立维护在 [`UniOHOS-Devices`](https://github.com/UniOHOS-Devices) 下对应的芯片 BSP 仓库中（例如 [`UniOHOS-Devices/xiaomi-xring-o1-bsp/common/recovery-platform`](https://github.com/UniOHOS-Devices/xiaomi-xring-o1-bsp/tree/main/common/recovery-platform)），实现全生态零代码重复。

| 目录 | 许可证 | 核心职责 |
| :--- | :--- | :--- |
| [`core/`](core/) | `Apache-2.0` | 跨芯片 LVGL v9.2 恢复界面、120fps 多核入场动效引擎、多协议启动控制（标准 `BCB` / `BCAB` 与可扩展平台一次性控制 `DJBC`）、离线脱敏日志包导出（`rec_log_export`）、`HDC Sideload`、流式 Sparse/ZIP64 用户态 `Fastbootd`、多 extent `liblp` 逻辑分区解析、全分区挂载与备份还原、文件管理、触屏终端、按需 Wi-Fi 状态机、ARMv8 CRC32/SHA-256 密码原语与 6 位 PBKDF2 密码锁。 |
| [`third_party/lvgl/`](third_party/lvgl/) | `MIT` | 上游 LVGL v9.2.2 纯 C 子集，支持零联网依赖离线编译与宿主机单测。 |
| [`scripts/`](scripts/) | `Apache-2.0` | 多核宿主机测试驱动（`run_host_tests.py`）、本地字标 SDF 生成器（`gen_wordmark_header.py`）、上游 `f2fs-tools` 拉取脚本（`fetch_f2fs_tools.sh`）与卫生门禁（`check_hygiene.py`）。 |
| [`tests/`](tests/) | `Apache-2.0` | 三套独立宿主机单测（`test_recovery_core.c`、`test_rec_log_export.c` 与 `test_charger_mode.c`），在 `-D_FORTIFY_SOURCE=3` 下以 Normal、ASan+UBSan+LSan 与 TSan 三模校验全部 19 个核心模块。 |

---

## 2. 跨芯片解耦与可选构建辅助脚本

- **重算入场动画字标 SDF**（仓内默认头文件由 SIL OFL 1.1 开源字体 `Noto Sans Medium` 确定性生成，可在本地替换为任意开源字体）：
  ```bash
  python3 -B scripts/gen_wordmark_header.py --font /path/to/font.ttf --out core/include/rec_intro_wordmark_data.h
  ```
- **按需拉取上游 `f2fs-tools 1.17.0`（`GPL-2.0-only`）**用于真机镜像打包：
  ```bash
  bash scripts/fetch_f2fs_tools.sh
  ```

---

## 3. 快速上手（30 秒本地构建与三模验证）

```bash
# 运行仓库卫生门禁与三模宿主机单测（Normal / ASan+UBSan / TSan）
make CC=clang verify
```

---

## 4. 上下游协同与关联仓库

- **官方文档站点**：[Recovery 恢复模式专题](https://uniohos.github.io/docs/zh/tools/recovery)
- **参考芯片硬件适配层**：[`UniOHOS-Devices/xiaomi-xring-o1-bsp`](https://github.com/UniOHOS-Devices/xiaomi-xring-o1-bsp)（`common/recovery-platform/`）
- **核心运行态与构建工具**：[`UniOHOS/core`](https://github.com/UniOHOS/core)、[`UniOHOS/builder`](https://github.com/UniOHOS/builder)
- **架构文档与开源致谢**：[`docs/ARCHITECTURE.zh-CN.md`](docs/ARCHITECTURE.zh-CN.md)、[`CREDITS.zh-CN.md`](CREDITS.zh-CN.md) 与 [`NOTICE`](NOTICE)

---

## 5. 开源许可证与合规

- 本项目核心代码遵循 [Apache License 2.0](LICENSE)；`third_party/lvgl/` 保留上游 [MIT 许可证](LICENSE-MIT)。
- **开源合规与贡献**：仅接收纯文本源码与配置（不含任何闭源固件或编译二进制），提交须附带 DCO 1.1 签名（`git commit -s`），详见 [`LEGAL.zh-CN.md`](https://github.com/UniOHOS/.github/blob/main/LEGAL.zh-CN.md) 与 [`CONTRIBUTING.zh-CN.md`](https://github.com/UniOHOS/.github/blob/main/CONTRIBUTING.zh-CN.md)。
- **非官方声明**：本项目为独立开源社区维护，与各芯片及终端厂商无隶属或背书关系，文中品牌名称仅用于硬件兼容说明。

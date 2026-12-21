[English](README.md) | **简体中文**

# PaeoniaOS/recovery

[![CI 状态](https://github.com/PaeoniaOS/recovery/actions/workflows/ci.yml/badge.svg)](https://github.com/PaeoniaOS/recovery/actions/workflows/ci.yml) [![最新版本](https://img.shields.io/github/v/release/PaeoniaOS/recovery?include_prereleases&label=%E7%89%88%E6%9C%AC)](https://github.com/PaeoniaOS/recovery/releases) [![开源许可证：Apache-2.0](https://img.shields.io/badge/%E8%AE%B8%E5%8F%AF%E8%AF%81-Apache--2.0-23644C)](LICENSE) [![官方文档站](https://img.shields.io/badge/%E6%96%87%E6%A1%A3-PaeoniaOS_%E4%B8%AD%E6%96%87%E9%97%A8%E6%88%B7-D62846)](https://paeoniaos.github.io/docs/zh/tools/recovery)

**面向非原生硬件 HarmonyOS 与 OpenHarmony 移植的芯片无关通用恢复模式核心仓库**

> **官方文档专题**：[Recovery 恢复模式与启动控制文档：PaeoniaOS 文档站](https://paeoniaos.github.io/docs/zh/tools/recovery)  
> **项目定位与合规说明**：**把鸿蒙带到更多设备。** PaeoniaOS **并非独立操作系统**，而是将 HarmonyOS 与 OpenHarmony 移植到非原生硬件的开源项目（提供硬件适配层、内核校验、图形恢复与测试工具）。当前处于早期迭代阶段，公开仓库不托管闭源固件或商业预编译镜像；完整合规与非官方关联说明见 [`LEGAL.zh-CN.md`](https://github.com/PaeoniaOS/.github/blob/main/LEGAL.zh-CN.md)。

---

## 1. 目录结构

`PaeoniaOS/recovery` 承载 PaeoniaOS 图形化恢复模式的跨芯片通用核心引擎（`core/`，含 R-B1 方案 C 纯 C11 牡丹绽放与矢量光栅引擎）。与具体芯片强相关的显示、触控、线性马达、USB 复合通道及 Stage-1 路由代码独立维护在 [`PaeoniaOS-Devices`](https://github.com/PaeoniaOS-Devices) 下对应的芯片 BSP 仓库中（例如 [`PaeoniaOS-Devices/xiaomi-xring-o1-bsp/common/recovery-platform`](https://github.com/PaeoniaOS-Devices/xiaomi-xring-o1-bsp/tree/main/common/recovery-platform)），实现全生态零代码重复。

| 目录 | 许可证 | 核心职责 |
| :--- | :--- | :--- |
| [`core/`](core/) | `Apache-2.0` | 跨芯片 LVGL v9.2 恢复界面、120fps 多核 R-B1 方案 C 牡丹绽放与 SDF 入场动效引擎（`paeonia_vec_raster.c`）、多协议启动控制（标准 `BCB` / `BCAB` 与可扩展平台一次性控制 `DJBC`）、离线脱敏日志包导出（`rec_log_export`）、`HDC Sideload`、流式 Sparse/ZIP64 用户态 `Fastbootd`、多 extent `liblp` 逻辑分区解析、全分区挂载与备份还原、文件管理、触屏终端、按需 Wi-Fi 状态机、ARMv8 CRC32/SHA-256 密码原语与 6 位 PBKDF2 密码锁。 |
| [`third_party/lvgl/`](third_party/lvgl/) | `MIT` | 上游 LVGL v9.2.2 纯 C 子集（已裁剪未启用的 `lv_font_simsun_{14,16}_cjk.c`），支持零联网依赖离线编译与宿主机单测。 |
| [`scripts/`](scripts/) | `Apache-2.0` | 多核宿主机测试驱动（`run_host_tests.py`）、本地字标 SDF 重烘焙脚本（`gen_wordmark_header.py`）、上游 `f2fs-tools` 拉取脚本（`fetch_f2fs_tools.sh`）与卫生门禁（`check_hygiene.py`）。 |
| [`tests/`](tests/) | `Apache-2.0` | 三套独立宿主机单测（`test_recovery_core.c`、`test_rec_log_export.c` 与 `test_charger_mode.c`），在 `-D_FORTIFY_SOURCE=3` 下以 Normal、ASan+UBSan+LSan 与 TSan 三模校验全部 20 个核心源文件。 |

---

## 2. 跨芯片解耦与可选构建辅助脚本

- **重算入场动画字标 SDF**（公开导出头文件已由 `Noto Sans Medium (sha256:635d93d1131d791f) and Noto Sans Regular (sha256:478c558ea716033c) [SIL Open Font License 1.1]` 确定性重烘焙，保留纯几何牡丹三通道 SDF 并可在本地替换为任意 SIL OFL 1.1 开源字体）：
  ```bash
  python3 -B scripts/gen_wordmark_header.py --font /path/to/NotoSans-Medium.ttf --font-sub /path/to/NotoSans-Regular.ttf --out core/include/paeonia_recovery_sdf_data.h
  ```
- **按需拉取上游 `f2fs-tools 1.17.0`（`GPL-2.0-only`）**用于真机镜像打包：
  ```bash
  bash scripts/fetch_f2fs_tools.sh
  ```

---

## 3. 快速上手（本地构建与三模验证）

```bash
# 运行三模宿主机单测（Normal / ASan+UBSan+LSan / TSan）
make CC=clang all
make CC=clang test-sanitizers
```

---

## 4. 相关仓库

- **官方文档站点**：[Recovery 恢复模式专题](https://paeoniaos.github.io/docs/zh/tools/recovery)
- **参考芯片硬件适配层**：[`PaeoniaOS-Devices/xiaomi-xring-o1-bsp`](https://github.com/PaeoniaOS-Devices/xiaomi-xring-o1-bsp)（`common/recovery-platform/`）
- **核心运行态与构建工具**：[`PaeoniaOS/core`](https://github.com/PaeoniaOS/core)、[`PaeoniaOS/builder`](https://github.com/PaeoniaOS/builder)
- **架构文档与开源致谢**：[`docs/ARCHITECTURE.zh-CN.md`](docs/ARCHITECTURE.zh-CN.md)、[`CREDITS.zh-CN.md`](CREDITS.zh-CN.md) 与 [`NOTICE`](NOTICE)

---

## 5. 开源许可证与合规

- 本项目核心代码遵循 [Apache License 2.0](LICENSE)；`third_party/lvgl/` 保留上游 [MIT 许可证](LICENSE-MIT)（已裁剪商业字体衍生文件详见 `third_party/lvgl/README.md`）。
- 公开版 `core/include/paeonia_recovery_sdf_data.h` 字标 SDF 由 SIL OFL 1.1 开源字体（`Noto Sans Medium (sha256:635d93d1131d791f) and Noto Sans Regular (sha256:478c558ea716033c) [SIL Open Font License 1.1]`）可复现生成，不含任何二进制字体表或非 OFL 预计算字形头文件。
- **开源合规与贡献**：仅接收纯文本源码与配置（不含任何闭源固件或编译二进制），提交须附带 DCO 1.1 签名（`git commit -s`），提交 PR 前可运行 `make CC=clang verify`（含卫生门禁与三模测试）自检，详见 [`LEGAL.zh-CN.md`](https://github.com/PaeoniaOS/.github/blob/main/LEGAL.zh-CN.md) 与 [`CONTRIBUTING.zh-CN.md`](https://github.com/PaeoniaOS/.github/blob/main/CONTRIBUTING.zh-CN.md)。
- **项目定位与非官方声明**：PaeoniaOS 并非独立操作系统，而是将 HarmonyOS 与 OpenHarmony 移植到非原生硬件的独立开源项目，与各芯片及终端厂商无隶属或背书关系，文中品牌名称仅用于硬件兼容说明。

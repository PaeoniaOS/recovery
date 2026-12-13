[English](ARCHITECTURE.md) | **简体中文**

# UniOHOS Recovery 架构说明

## 1. 跨芯片双层解耦

`UniOHOS/recovery` 将全部界面、协议、存储、安全、离线日志导出与动效逻辑与具体芯片驱动解耦：

1. **通用核心层（`UniOHOS/recovery/core/`，19 个纯 C11 模块）**：无需任何芯片私有头文件即可在宿主机或任意 ARM64 平台独立编译与验证：
   - **界面、关机充电与交互（`rec_ui`、`rec_charger`、`rec_sdf_icons`、`rec_i18n`、`rec_screen_guard`）**：基于 LVGL v9.2 的无边界高刷界面（参考布局按 `1440x3200@120fps` 调优，可随显示后端适配），支持 OLED 纯黑与浅色主题一键切换、OLED 安全关机充电状态机（`rec_charger`）、中英文实时切换、16x 解析 SDF 矢量图标、全面屏边缘侧滑返回、可调闲置息屏与滑动解锁。
   - **多核入场动效引擎（`rec_intro_anim`）**：动态分块线程池（`rec_intro_pool_create`）结合精确左右镜像复用、光学查表与脏带追踪，单核与多核输出逐字节位级一致。
   - **协议、离线取证与存储运维（`rec_boot_ctrl`、`rec_log_export`、`rec_hdc_sideload`、`rec_fastbootd`、`rec_liblp`、`rec_ota_engine`、`rec_storage_box`、`rec_file_mgr`、`rec_terminal`）**：多协议启动控制（兼容标准 `BCB` / `BCAB` 与动态槽位 `DJBC`，零物理 GPT 写操作）、一键脱敏日志包导出、开源鸿蒙 `HDC Sideload`、用户态 `Fastbootd`、多 extent `liblp` 动态逻辑分区解析、全分区挂载/备份还原、文件管理与触屏终端。
   - **安全与无线（`rec_crypto`、`rec_pin_auth`、`rec_wifi`）**：SHA-256/HMAC/PBKDF2 6 位密码锁，以及按需懒加载 Wi-Fi 状态机与同名多节点最强 BSSID 优选。
2. **芯片硬件适配层（`UniOHOS-Devices/<厂商>-<芯片>-bsp/common/recovery-platform/`）**：承载具体平台的 DRM/KMS 显示、触控与线性马达、ConfigFS FunctionFS USB 桥接、驱动拓扑加载、脱敏日志胶水及 Stage-1 动态 A/B 启动路由。

## 2. 许可证隔离边界

- `core/`、`scripts/` 与 `tests/` 采用 `Apache-2.0`。
- `third_party/lvgl/` 保留上游 LVGL v9.2.2 原样代码与 `MIT` 许可证。
- `core/include/rec_intro_wordmark_data.h` 由 SIL OFL 1.1 开源字体 `Noto Sans Medium` 通过 `scripts/gen_wordmark_header.py` 确定性计算，仓库内不含任何二进制字体表。
- 上游 `f2fs-tools 1.17.0`（`GPL-2.0-only`）不入本仓，在本地构建镜像时通过 `scripts/fetch_f2fs_tools.sh` 独立拉取并编译为独立静态可执行文件。

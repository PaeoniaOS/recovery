[English](CREDITS.md) | **简体中文**

# 第三方开源致谢（`PaeoniaOS/recovery`）

- **LVGL v9.2.2**（`MIT`）：嵌入式图形库纯 C 子集，保留于 `third_party/lvgl/`（详见 `third_party/lvgl/LICENCE.txt`、`third_party/lvgl/README.md` 与 `LICENSE-MIT`）。已裁剪未启用的商业字体衍生文件 `lv_font_simsun_{14,16}_cjk.c`（`SimSun.woff`）。
- **Noto Sans**（`SIL Open Font License 1.1`）：源字体（`Noto Sans Medium (sha256:635d93d1131d791f) and Noto Sans Regular (sha256:478c558ea716033c) [SIL Open Font License 1.1]`），用于通过 `scripts/gen_wordmark_header.py` 确定性生成公开版 `core/include/paeonia_recovery_sdf_data.h` 中的字标 SDF 图集。
- **OpenHarmony 开源项目**（`Apache-2.0`）：HDC 调试协议与分区规范参考。
- **Linux Kernel 与 `f2fs-tools`**（`GPL-2.0-only`）：镜像构建期经 `scripts/fetch_f2fs_tools.sh` 外部拉取的上游 F2FS 文件系统工具。

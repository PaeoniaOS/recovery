/* SPDX-License-Identifier: Apache-2.0
 * rec_i18n.c - Refined Concise Bilingual Dictionary for UniOHOS Recovery.
 * Zero U+00B7 middle dots, zero verbose parenthetical clutter.
 */
#include "rec_i18n.h"

typedef struct {
    const char *zh;
    const char *en;
} rec_i18n_pair_t;

static const rec_i18n_pair_t kDict[REC_STR_COUNT] = {
    [REC_STR_BRAND_TITLE]            = { "UniOHOS 系统恢复", "UniOHOS Recovery" },
    [REC_STR_SLOT_120HZ_FMT]         = { "槽位 %s", "Slot %s" },
    [REC_STR_USB_READY]              = { "USB 就绪", "USB Ready" },
    [REC_STR_USB_PIN_LOCKED]         = { "PIN 保护", "PIN Guard" },
    [REC_STR_USB_FASTBOOTD]          = { "Fastbootd", "Fastbootd" },
    [REC_STR_USB_HDC_SIDELOAD]       = { "HDC 线刷", "HDC Link" },
    [REC_STR_LANG_TOGGLE_BADGE]      = { "EN", "中" },

    /* 2x2 Primary Tiles */
    [REC_STR_TILE_REBOOT]            = { "重启", "Reboot" },
    [REC_STR_TILE_REBOOT_SUB]        = { "重启与切换槽位", "Reboot & Slot" },
    [REC_STR_TILE_UPDATE]            = { "更新系统", "Update" },
    [REC_STR_TILE_UPDATE_SUB]        = { "HDC 线刷与升级包", "HDC & Package" },
    [REC_STR_TILE_BACKUP_FLASH]      = { "刷写与备份", "Flash & Backup" },
    [REC_STR_TILE_BACKUP_FLASH_SUB]  = { "镜像、模块与备份", "Image, Zip & Backup" },
    [REC_STR_TILE_WIPE]              = { "清除数据", "Wipe Data" },
    [REC_STR_TILE_WIPE_SUB]          = { "清缓存与格式化", "Cache & Format" },

    /* 5 Grouped List Rows */
    [REC_STR_ROW_MOUNT]              = { "分区挂载", "Mount" },
    [REC_STR_ROW_MOUNT_SUB]          = { "系统与数据分区", "Partitions" },
    [REC_STR_ROW_FILEMGR]            = { "文件管理", "File Manager" },
    [REC_STR_ROW_FILEMGR_SUB]        = { "浏览与管理文件", "Browse & Edit" },
    [REC_STR_ROW_TERMINAL]           = { "终端", "Terminal" },
    [REC_STR_ROW_TERMINAL_SUB]       = { "命令行控制台", "Command Shell" },
    [REC_STR_ROW_ADVANCED]           = { "高级选项", "Advanced" },
    [REC_STR_ROW_ADVANCED_SUB]       = { "SELinux、PIN 与日志", "SELinux, PIN & Logs" },
    [REC_STR_ROW_SETTINGS]           = { "设置", "Settings" },
    [REC_STR_ROW_SETTINGS_SUB]       = { "亮度、振动与熄屏", "Display, Haptics & Sleep" },

    /* Bottom Quick Capsules & Common Actions */
    [REC_STR_FASTBOOTD]              = { "Fastbootd", "Fastbootd" },
    [REC_STR_POWER_OFF]              = { "关机", "Power Off" },
    [REC_STR_BACK]                   = { "返回", "Back" },
    [REC_STR_BACK_ARROW]             = { "< 返回", "< Back" },
    [REC_STR_BACK_HOME]              = { "返回主页", "Home" },
    [REC_STR_CLOSE]                  = { "关闭", "Close" },
    [REC_STR_CANCEL]                 = { "取消", "Cancel" },
    [REC_STR_CONFIRM]                = { "确认", "Confirm" },
    [REC_STR_REFRESH]                = { "刷新", "Refresh" },
    [REC_STR_VERIFY_BEFORE_FLASH]    = { "刷写前校验", "Verify Before Flash" },

    /* Reboot Sheet */
    [REC_STR_REBOOT_TITLE]           = { "重启", "Reboot" },
    [REC_STR_REBOOT_SYSTEM]          = { "重启系统", "Reboot System" },
    [REC_STR_REBOOT_FASTBOOTD]       = { "Fastbootd", "Fastbootd" },
    [REC_STR_REBOOT_BOOTLOADER]      = { "Bootloader", "Bootloader" },
    [REC_STR_REBOOT_RECOVERY]        = { "恢复模式", "Recovery" },
    [REC_STR_REBOOT_POWEROFF]        = { "关机", "Power Off" },
    [REC_STR_REBOOT_SWITCH_SLOT_FMT] = { "切换槽位  |  当前槽位 %s", "Switch Slot  |  Current %s" },

    /* Update Sheet & Full-Screen 3-State HDC Sideload */
    [REC_STR_UPDATE_TITLE]           = { "更新系统", "Update" },
    [REC_STR_HDC_SIDELOAD_TITLE]     = { "HDC 线刷更新", "HDC Sideload" },
    [REC_STR_HDC_SIDELOAD_SUB]       = { "通过电脑端 hdc 推送刷入", "Stream update via host hdc" },
    [REC_STR_PICK_INTERNAL_PKG]      = { "从内置存储选择升级包", "From Internal Storage" },
    [REC_STR_PICK_OTG_PKG]           = { "从 USB OTG 选择升级包", "From USB OTG" },
    [REC_STR_ENTER_FASTBOOTD_512]    = { "进入 Fastbootd 模式", "Fastbootd Mode" },
    [REC_STR_APPLY_PICKED_PKG]       = { "立即刷入", "Install Now" },
    [REC_STR_HDC_STANDBY_TITLE]      = { "等待连接并发送升级包", "Waiting for Connection & Package" },
    [REC_STR_HDC_STANDBY_CMD]        = { "hdc sideload update.zip", "hdc sideload update.zip" },
    [REC_STR_HDC_RECV_TITLE]         = { "正在接收升级包", "Receiving Package" },
    [REC_STR_HDC_VERIFY_TITLE]       = { "正在校验", "Verifying Package" },
    [REC_STR_HDC_WRITE_TITLE]        = { "正在写入分区", "Writing Partitions" },
    [REC_STR_HDC_DONE_TITLE]         = { "更新完成", "Update Complete" },
    [REC_STR_HDC_DONE_SUB]           = { "已成功刷入当前槽位", "Successfully flashed to active slot" },
    [REC_STR_REBOOT_NOW]             = { "立即重启", "Reboot Now" },

    /* Full-Screen Fastbootd Mode */
    [REC_STR_FB_VIEW_TITLE]          = { "Fastbootd 模式", "Fastbootd Mode" },
    [REC_STR_FB_CARD_USB]            = { "USB 状态", "USB Status" },
    [REC_STR_FB_CARD_USB_VAL]        = { "ffs.fastboot 就绪", "ffs.fastboot Ready" },
    [REC_STR_FB_CARD_SLOT]           = { "当前槽位", "Active Slot" },
    [REC_STR_FB_CARD_BUF]            = { "传输缓冲", "Buffer Pool" },
    [REC_STR_FB_CARD_GUARD]          = { "安全保护", "Write Guard" },
    [REC_STR_FB_CARD_GUARD_VAL]      = { "GPT 与引导写保护", "GPT & Boot Protected" },
    [REC_STR_FB_WAITING_CMD]         = { "等待主机 fastboot 指令...", "Waiting for host fastboot..." },
    [REC_STR_FB_EXIT_BTN]            = { "退出返回主菜单", "Exit to Menu" },

    /* Standalone File Manager & Unified Picker */
    [REC_STR_FM_TITLE]               = { "文件管理", "File Manager" },
    [REC_STR_FM_PICK_TITLE]          = { "选择文件", "Choose File" },
    [REC_STR_FM_ROOT_INTERNAL]       = { "内置存储", "Internal" },
    [REC_STR_FM_ROOT_SLASH]          = { "根目录", "Root /" },
    [REC_STR_FM_ROOT_DATA]           = { "Data", "Data" },
    [REC_STR_FM_ROOT_OTG]            = { "USB OTG", "USB OTG" },
    [REC_STR_FM_PARENT_DIR]          = { "上级目录", "Up .." },
    [REC_STR_FM_EMPTY_DIR]           = { "当前目录为空", "Empty directory" },
    [REC_STR_FM_COPY]                = { "复制", "Copy" },
    [REC_STR_FM_MOVE]                = { "移动", "Move" },
    [REC_STR_FM_PASTE]               = { "粘贴", "Paste" },
    [REC_STR_FM_RENAME]              = { "重命名", "Rename" },
    [REC_STR_FM_DELETE]              = { "删除", "Delete" },
    [REC_STR_FM_CHMOD]               = { "权限", "chmod" },
    [REC_STR_FM_USE_SELECTED]        = { "选择此文件", "Select File" },

    /* Refined Flash & Backup Pages */
    [REC_STR_FLASH_PAGE_TITLE]       = { "刷写", "Flash" },
    [REC_STR_BACKUP_PAGE_TITLE]      = { "备份与还原", "Backup & Restore" },
    [REC_STR_SEG_IMG]                = { "分区镜像 (.img)", "Partition Image (.img)" },
    [REC_STR_SEG_ZIP]                = { "安装包与模块 (.zip)", "Package & Module (.zip)" },
    [REC_STR_CHOOSE_FILE]            = { "选择文件", "Choose File" },
    [REC_STR_FLASH_NO_FILE]          = { "未选择文件", "No file selected" },
    [REC_STR_SELECT_TARGET_PART]     = { "目标分区", "Target Partition" },
    [REC_STR_ZIP_MODULE_READY]       = { "支持升级包、update-binary 与 uniohos-module 模块", "Supports update-binary & uniohos-module" },
    [REC_STR_FLASH_NOW]              = { "开始刷写", "Start Flash" },
    [REC_STR_SELECT_BACKUP_PARTS]    = { "备份分区", "Backup Partitions" },
    [REC_STR_BK_SEL_ALL]             = { "全选", "All" },
    [REC_STR_BK_SEL_INVERT]          = { "反选", "Invert" },
    [REC_STR_BK_SEL_BOOT]            = { "仅引导", "Boot Only" },
    [REC_STR_DEST_INTERNAL]          = { "内置存储", "Internal" },
    [REC_STR_DEST_OTG]               = { "USB OTG", "USB OTG" },
    [REC_STR_BK_VERIFY_SWITCH]       = { "备份后校验", "Verify Backup" },
    [REC_STR_BACKUP_NOW]             = { "开始备份", "Start Backup" },
    [REC_STR_RESTORE_NOW]            = { "还原备份", "Restore" },

    /* Plain Wipe Menu & Type "yes" Format Sheet */
    [REC_STR_WIPE_TITLE]             = { "清除数据", "Wipe Data" },
    [REC_STR_WIPE_CACHE]             = { "清除缓存", "Wipe Cache" },
    [REC_STR_WIPE_CACHE_SUB]         = { "清理缓存并无损检查分区", "Clean cache & check filesystem" },
    [REC_STR_WIPE_FORMAT_DATA]       = { "格式化 Data", "Format Data" },
    [REC_STR_WIPE_FORMAT_SUB]        = { "清空用户数据并重建 F2FS", "Erase userdata & rebuild F2FS" },
    [REC_STR_WIPE_YES_PROMPT]        = { "输入 yes 确认格式化 Data", "Type yes to format Data" },
    [REC_STR_WIPE_YES_LOCKED]        = { "输入完整 yes 解锁格式化按钮", "Type yes to unlock Format" },
    [REC_STR_WIPE_YES_READY]         = { "已确认，点击右侧按钮执行", "Ready, tap Format to proceed" },
    [REC_STR_WIPE_CONFIRM_BTN]       = { "格式化", "Format" },
    [REC_STR_KEY_CLEAR]              = { "清空", "CLR" },
    [REC_STR_KEY_DEL]                = { "退格", "DEL" },

    /* Natural Per-Partition Mount Manager */
    [REC_STR_MOUNT_TITLE]            = { "分区挂载", "Mount" },
    [REC_STR_PILL_RW]                = { "读写", "RW" },
    [REC_STR_PILL_RO]                = { "只读", "RO" },
    [REC_STR_MOUNTED_TAG]            = { "已挂载", "Mounted" },
    [REC_STR_MNT_COMMON_BTN]         = { "挂载常用分区", "Mount Common" },
    [REC_STR_UMNT_ALL_BTN]           = { "全部卸载", "Unmount All" },

    /* Full-Screen Humanized Terminal */
    [REC_STR_TERM_TITLE]             = { "终端", "Terminal" },
    [REC_STR_TERM_CLEAR]             = { "清屏", "Clear" },
    [REC_STR_TERM_ENTER]             = { "回车", "Enter" },
    [REC_STR_TERM_SPACE]             = { "空格", "Space" },

    /* Advanced Page & 3-Option SELinux Mode Radio Modal */
    [REC_STR_ADV_TITLE]              = { "高级选项", "Advanced" },
    [REC_STR_ADV_SELINUX_TITLE]      = { "设置 SELinux 模式", "SELinux Mode" },
    [REC_STR_SELINUX_ENFORCING]      = { "强制模式 (Enforcing)", "Enforcing" },
    [REC_STR_SELINUX_AUDIT]          = { "强制 + 完整日志 (Enforcing 审计)", "Enforcing + Full Audit" },
    [REC_STR_SELINUX_PERMISSIVE]     = { "宽容模式 (Permissive)", "Permissive" },
    [REC_STR_ADV_PIN_TITLE]          = { "恢复 PIN 锁", "Recovery PIN" },
    [REC_STR_ADV_PIN_OPEN]           = { "未设置", "Not Set" },
    [REC_STR_ADV_PIN_UNLOCKED]       = { "已解锁", "Unlocked" },
    [REC_STR_ADV_PIN_LOCKED]         = { "已开启保护", "Protected" },
    [REC_STR_ADV_EXPORT_OTG]         = { "导出诊断日志", "Export Logs" },
    [REC_STR_ADV_EXPORT_SUB]         = { "保存崩溃与恢复日志到存储", "Save pstore & logs to storage" },
    [REC_STR_ADV_PSTORE_LOG]         = { "查看日志", "View Logs" },

    /* PIN Pad */
    [REC_STR_PIN_TITLE]              = { "输入恢复 PIN", "Verify PIN" },
    [REC_STR_PIN_OPEN_MSG]           = { "当前未设置 PIN", "No PIN configured" },
    [REC_STR_PIN_UNLOCKED_MSG]       = { "PIN 验证已通过", "PIN verified" },
    [REC_STR_PIN_PROMPT_MSG]         = { "请输入 6 位数字 PIN", "Enter 6-digit PIN" },

    /* Settings Page */
    [REC_STR_SET_TITLE]              = { "设置", "Settings" },
    [REC_STR_SET_VIB_TITLE]          = { "振动", "Vibration" },
    [REC_STR_SET_VIB_STRENGTH]       = { "振动强度", "Vibration Strength" },
    [REC_STR_SET_AUTO_BRI_TITLE]     = { "自动亮度", "Auto Brightness" },
    [REC_STR_SET_BRIGHTNESS_TITLE]   = { "屏幕亮度", "Brightness" },
    [REC_STR_SET_SLEEP_TITLE]        = { "自动熄屏时间", "Screen Timeout" },
    [REC_STR_SLEEP_15S]              = { "15 秒", "15 Seconds" },
    [REC_STR_SLEEP_30S]              = { "30 秒", "30 Seconds" },
    [REC_STR_SLEEP_1M]               = { "1 分钟", "1 Minute" },
    [REC_STR_SLEEP_2M]               = { "2 分钟", "2 Minutes" },
    [REC_STR_SLEEP_5M]               = { "5 分钟", "5 Minutes" },
    [REC_STR_SLEEP_NEVER]            = { "永不熄屏", "Never" },
    [REC_STR_SET_THEME_TITLE]        = { "界面外观", "Appearance" },
    [REC_STR_SET_THEME_DARK]         = { "OLED 纯黑", "OLED Dark" },
    [REC_STR_SET_THEME_LIGHT]        = { "浅色柔雾", "Soft Light" },
    [REC_STR_SET_LANG_TITLE]         = { "语言", "Language" },

    /* Purified Lockscreen Overlay */
    [REC_STR_LOCK_SLIDE_HINT]             = { "向右滑动解锁", "Slide to unlock" },

    /* Round-3 Functional Usability Closures */
    [REC_STR_SLOT_RUN_ONLY_FMT]           = { "当前槽位 %s", "Current Slot %s" },
    [REC_STR_SLOT_RUN_NEXT_FMT]           = { "当前槽位 %s  |  下次启动 %s", "Current Slot %s  |  Next %s" },
    [REC_STR_REBOOT_SWITCH_ENTRY]         = { "切换启动槽位", "Switch Boot Slot" },
    [REC_STR_SLOT_CHECK_TITLE]            = { "切换启动槽位", "Switch Boot Slot" },
    [REC_STR_SLOT_RUNNING_BADGE_FMT]      = { "当前运行: 槽位 %s", "Running: Slot %s" },
    [REC_STR_SLOT_NEXT_BADGE_FMT]         = { "下次启动: 槽位 %s", "Next Boot: Slot %s" },
    [REC_STR_SLOT_HEALTH_OK_FMT]          = { "槽位 %s: 引导与 System 完整 (%llu MiB)", "Slot %s: Boot & System valid (%llu MiB)" },
    [REC_STR_SLOT_HEALTH_BAD_FMT]         = { "槽位 %s: 缺失有效引导或 System 分区", "Slot %s: Missing valid boot or System" },
    [REC_STR_SLOT_RISK_WARN]              = { "风险警告: 目标槽位缺少完整系统镜像，切换后可能无法开机", "Warning: Target slot lacks valid system images and may fail to boot" },
    [REC_STR_SLOT_SAFE_INFO]              = { "预检通过: 仅更新启动控制标记，不改写物理 GPT 分区表", "Preflight passed: Updates boot control only, GPT untouched" },
    [REC_STR_SLOT_BTN_SWITCH_REBOOT_REC]  = { "切换槽位并重启恢复模式", "Switch & Reboot Recovery" },
    [REC_STR_SLOT_BTN_STAGE_NEXT]         = { "仅设为下次启动槽位", "Set as Next Boot Only" },
    [REC_STR_SLOT_BTN_UNDO_NEXT]          = { "撤销并恢复原启动槽位", "Undo Pending Slot Switch" },

    [REC_STR_FLASH_WRITE_SLOT]            = { "写入槽位", "Target Slot" },
    [REC_STR_FLASH_SLOT_B]                = { "槽位 B", "Slot B" },
    [REC_STR_FLASH_SLOT_A]                = { "槽位 A", "Slot A" },
    [REC_STR_FLASH_SLOT_BOTH]             = { "双槽 A+B", "Both A+B" },
    [REC_STR_FLASH_SHARED_SUPER]          = { "共享动态分区容器", "Shared Dynamic Container" },

    [REC_STR_RESTORE_LIST_TITLE]          = { "选择备份集", "Select Backup" },
    [REC_STR_RESTORE_EMPTY]               = { "未发现可用备份集", "No backups found" },
    [REC_STR_RESTORE_PARTS_TITLE]         = { "选择还原分区", "Restore Partitions" },
    [REC_STR_RESTORE_VERIFY_SWITCH]       = { "还原前校验 SHA-256", "Verify SHA-256" },
    [REC_STR_RESTORE_START_BTN]           = { "开始还原", "Start Restore" },

    [REC_STR_TASK_CONFIRM_TITLE]          = { "确认执行操作", "Confirm Action" },
    [REC_STR_TASK_START_NOW]              = { "确认开始", "Start Now" },
    [REC_STR_TASK_RUNNING_TITLE]          = { "正在执行操作", "Executing Task" },
    [REC_STR_TASK_DONE_TITLE]             = { "操作已完成", "Completed" },
    [REC_STR_TASK_FAIL_TITLE]             = { "操作未完成", "Action Failed" },

    [REC_STR_FM_UNMOUNTED_FMT]            = { "分区未挂载: %s", "Partition unmounted: %s" },
    [REC_STR_FM_MOUNT_NOW_BTN]            = { "立即挂载", "Mount Now" },
    [REC_STR_FM_RO_BLOCKED]               = { "当前目录只读挂载，禁止写入或删除", "Read-only mount: write blocked" },
    [REC_STR_FM_CLIP_BAR_FMT]             = { "剪贴板: %s (%s)", "Clipboard: %s (%s)" },
    [REC_STR_FM_PASTE_HERE]               = { "粘贴到此目录", "Paste Here" },
    [REC_STR_FM_CHMOD_TITLE]              = { "修改文件权限", "Permissions" },
    [REC_STR_FM_DELETE_CONFIRM_FMT]       = { "确认删除 %s ?", "Delete %s ?" },
    [REC_STR_FM_FLASH_THIS]               = { "刷写此文件", "Flash File" },

    [REC_STR_LOG_TITLE]                   = { "日志查看与导出", "Crash & System Logs" },
    [REC_STR_LOG_TAB_PSTORE]              = { "pstore 崩溃", "pstore" },
    [REC_STR_LOG_TAB_DMESG]               = { "dmesg 内核", "dmesg" },
    [REC_STR_LOG_TAB_RECOVERY]            = { "恢复日志", "recovery.log" },
    [REC_STR_LOG_EXPORT_INT]              = { "导出到内置存储", "Save to Internal" },
    [REC_STR_LOG_EXPORT_OTG]              = { "导出到 OTG", "Save to OTG" },

    [REC_STR_PIN_SET_NEW_TITLE]           = { "设置 6 位恢复密码", "Set 6-Digit Password" },
    [REC_STR_PIN_CONFIRM_NEW_TITLE]       = { "再次输入确认密码", "Confirm 6-Digit Password" },
    [REC_STR_PIN_MISMATCH_MSG]            = { "两次输入不一致，请重新输入", "Mismatch, enter new password again" },
    [REC_STR_PIN_SAVED_MSG]               = { "已开启 6 位恢复密码保护", "6-digit password enabled" },
    [REC_STR_PIN_CLEARED_MSG]             = { "已关闭恢复密码保护", "Recovery password cleared" },
    [REC_STR_PIN_CLEAR_BTN]               = { "关闭密码锁", "Disable PIN" },
    [REC_STR_PIN_SETUP_BTN]               = { "修改密码", "Change PIN" },
    [REC_STR_PIN_BOOT_LOCK_TITLE]         = { "恢复模式密码验证", "Recovery Password Required" },
    [REC_STR_PIN_BOOT_LOCK_MSG]           = { "请输入 6 位恢复密码解锁", "Enter 6-digit password to unlock" },
    [REC_STR_PIN_VERIFY_CUR_CHANGE_TITLE] = { "修改 6 位恢复密码", "Change 6-Digit Password" },
    [REC_STR_PIN_VERIFY_CUR_CHANGE_MSG]   = { "请先输入当前 6 位密码", "Enter current 6-digit password first" },
    [REC_STR_PIN_VERIFY_CUR_CLEAR_TITLE]  = { "关闭恢复密码保护", "Disable Password Lock" },
    [REC_STR_PIN_VERIFY_CUR_CLEAR_MSG]    = { "请输入当前 6 位密码确认关闭", "Enter current 6-digit password to disable" },
    [REC_STR_PIN_WRONG_MSG]               = { "密码错误，请重新输入", "Incorrect password, try again" },

    [REC_STR_WIPE_IRREVERSIBLE_WARN]      = { "不可逆警告: 将彻底清空全部用户数据与内部存储并重建 F2FS", "Warning: Permanently erases all user data & rebuilds F2FS" },
    [REC_STR_BK_USERDATA_OTG_ONLY]        = { "内置存储自动排除 (切 OTG 可备份)", "Skipped on Internal (use USB OTG)" },
    [REC_STR_SLOT_BTN_SWITCH_FMT]         = { "切换到槽位 %s 并重启恢复模式", "Switch to Slot %s & Reboot Recovery" },
    [REC_STR_SLOT_BTN_STAGE_FMT]          = { "仅将槽位 %s 设为下次启动", "Set Slot %s as Next Boot Only" },
    [REC_STR_SLOT_TARGET_TAG]             = { "目标槽位", "Target" },
    [REC_STR_SLOT_CURRENT_TAG]            = { "当前运行", "Active" },

    [REC_STR_ROW_WIFI]                    = { "网络与无线调试", "Wi-Fi & Wireless HDC" },
    [REC_STR_ROW_WIFI_SUB]                = { "默认关闭，按需开启 Wi-Fi 与无线 HDC", "Off by default, on-demand Wi-Fi & TCP HDC" },
    [REC_STR_WIFI_TITLE]                  = { "网络与无线调试", "Wi-Fi & Wireless" },
    [REC_STR_WIFI_SWITCH]                 = { "WLAN 无线网络", "WLAN" },
    [REC_STR_WIFI_OFF_HINT]               = { "默认关闭以保持极速启动；开启后按需加载无线驱动", "Off at boot for fast rescue; loads driver on demand" },
    [REC_STR_WIFI_SCAN_BTN]               = { "刷新", "Scan" },
    [REC_STR_WIFI_DISCONNECT_BTN]         = { "断开连接", "Disconnect" },
    [REC_STR_WIFI_WHDC_TITLE]             = { "无线 HDC 调试", "Wireless HDC" },
    [REC_STR_WIFI_WHDC_SUB]               = { "连上 Wi-Fi 后独立监听 TCP 5555，不中断有线 USB", "Independent TCP 5555 listener alongside USB HDC" },
    [REC_STR_WIFI_NEARBY_TITLE]           = { "附近网络", "Nearby Networks" },
    [REC_STR_WIFI_PASS_HINT]              = { "请输入无线网络密码", "Enter Wi-Fi password" },
    [REC_STR_WIFI_CONNECT_BTN]            = { "连接", "Connect" },
    [REC_STR_WIFI_SHOW_PASS]              = { "显示", "Show" },
    [REC_STR_WIFI_HIDE_PASS]              = { "隐藏", "Hide" }
};

const char *rec_tr(rec_lang_t lang, rec_str_id_t id) {
    if ((int)id < 0 || id >= REC_STR_COUNT) {
        return "";
    }
    const char *s = (lang == REC_LANG_EN) ? kDict[id].en : kDict[id].zh;
    return s ? s : "";
}

/* SPDX-License-Identifier: Apache-2.0
 * rec_boot_ctrl.h - Dual-Protocol misc Partition Boot Control:
 *   1. Standard Android/OpenHarmony BCB (`bootloader_message` at misc + 0x0000..0x07FF):
 *      Supports `boot-updater`, `boot-recovery`, `boot-fastboot`, and recovery flags
 *      `--user_wipe_data`, `--wipe_data`, `--fastboot`, `--update_package=<path>`.
 *   2. Independent 64-byte One-Shot `DJBC` Command Block at misc + 0x1000..0x1040:
 *      Strictly disjoint from BCB (0x0000..0x07FF), BCAB (0x0800..0x0FFF), and
 *      telemetry journals (>= 0x300000).
 */
#ifndef PAEONIAOS_REC_BOOT_CTRL_H
#define PAEONIAOS_REC_BOOT_CTRL_H

#include <stddef.h>
#include <stdint.h>

#define REC_MISC_DEFAULT_PATH  "/dev/block/by-name/misc"
#define REC_BCB_OFFSET         0x0000U
#define REC_BCB_CLEAR_LEN      0x0800U
#define REC_BCAB_OFFSET        0x0800U
#define DJBC_MISC_OFFSET       0x1000U
#define DJBC_BLOCK_SIZE        64U

#define DJBC_MAGIC_STR         "DJBC"
#define DJBC_MAGIC_LE          0x43424A44U
#define DJBC_VERSION_V1        1U

#define DJBC_FLAG_ONESHOT      (1U << 0)
#define DJBC_FLAG_SAFE_BRI25   (1U << 1)

typedef enum {
    DJBC_MODE_NORMAL    = 0,
    DJBC_MODE_RECOVERY  = 1,
    DJBC_MODE_FASTBOOTD = 2,
    DJBC_MODE_AUTO_OTA  = 3,
    DJBC_MODE_WIPE_DATA = 4
} djbc_target_mode_t;

typedef struct {
    uint32_t magic;            /* [0..4)   0x43424A44 ("DJBC") */
    uint16_t version;          /* [4..6)   1 */
    uint16_t flags;            /* [6..8)   DJBC_FLAG_* */
    uint32_t target_mode;      /* [8..12)  djbc_target_mode_t */
    char     slot_hint[4];     /* [12..16) "_a\0\0" or "_b\0\0" */
    uint32_t nonce;            /* [16..20) boot nonce */
    char     ota_pkg_path[40]; /* [20..60) optional /data/ota_package/<pkg>.sota */
    uint32_t crc32;            /* [60..64) IEEE 802.3 CRC32 over bytes [0..60) */
} djbc_block_t;

/* Standard bootloader_message prefix at misc + 0x0000 (864 bytes core fields) */
typedef struct {
    char command[32];
    char status[32];
    char recovery[768];
    char stage[32];
} rec_bcb_msg_t;

typedef enum {
    REC_BCB_ACTION_NONE        = 0,
    REC_BCB_ACTION_RECOVERY_UI = 1,
    REC_BCB_ACTION_WIPE_DATA   = 2,
    REC_BCB_ACTION_FASTBOOTD   = 3,
    REC_BCB_ACTION_UPDATE_PKG  = 4
} rec_bcb_action_t;

typedef struct {
    rec_bcb_action_t action;
    char update_pkg_path[128];
} rec_bcb_parsed_t;

/* Standard BCB (misc + 0x0000) operations */
int rec_bcb_read(const char *misc_path, rec_bcb_msg_t *out_msg);
int rec_bcb_write(const char *misc_path, const char *command, const char *recovery_args);
int rec_bcb_clear(const char *misc_path);
int rec_bcb_parse(const rec_bcb_msg_t *msg, rec_bcb_parsed_t *out_parsed);

/* Unified fail-closed slot resolution codes (zero hardcoded _b fallback) */
#define REC_SLOT_RESOLVE_OK        0
#define REC_SLOT_RESOLVE_INVALID  (-1)
#define REC_SLOT_RESOLVE_UNKNOWN  (-2)
#define REC_SLOT_RESOLVE_CONFLICT (-3)

#define REC_BCAB_DEFAULT_TRIES    7U
#define REC_BCAB_AUTO_OTA_TRIES   3U

/* DJBC (misc + 0x1000) & BCAB (misc + 0x0800) Safe Slot Control (Zero Physical GPT Writes) */
int djbc_pack_block(const djbc_block_t *in, uint8_t out_raw[DJBC_BLOCK_SIZE]);
int djbc_unpack_block(const uint8_t raw[DJBC_BLOCK_SIZE], djbc_block_t *out);
int rec_boot_ctrl_resolve_slot_sources(const char *misc_path,
                                       const char *explicit_slot,
                                       const char *cmdline_text,
                                       const char *bootconfig_text,
                                       char out_slot[4]);
int djbc_write_oneshot_slot(const char *misc_path, const char *slot_suffix,
                            uint32_t target_mode, const char *ota_pkg_path,
                            uint32_t nonce, char *err_buf, size_t err_cap);
int djbc_write_oneshot(const char *misc_path, uint32_t target_mode,
                       const char *ota_pkg_path, uint32_t nonce,
                       char *err_buf, size_t err_cap);
int djbc_peek_oneshot(const char *misc_path, djbc_block_t *out_cmd);
int djbc_consume_oneshot(const char *misc_path, djbc_block_t *out_cmd);

typedef struct {
    int boot_magic_ok;        /* ANDROID! on boot_<slot> */
    int init_boot_magic_ok;   /* ANDROID! on init_boot_<slot> */
    int vendor_boot_magic_ok; /* VNDRBOOT on vendor_boot_<slot> */
    int system_lp_ok;         /* super metadata slot (0=_a, 1=_b) has system_<slot> > 0B */
    uint64_t system_lp_bytes;
    int all_healthy;          /* 1 iff boot + init_boot + vendor_boot + system_lp all valid */
} rec_slot_health_t;

int rec_bcab_read_active_slot(const char *misc_path, char out_slot_suffix[4]);
int rec_boot_ctrl_inspect_slot(const char *by_name_dir, const char *super_path,
                               char slot_char, rec_slot_health_t *out_health);
int rec_boot_ctrl_switch_slot_tries(const char *misc_path, const char *target_slot_suffix,
                                    uint8_t tries_remaining, uint32_t nonce,
                                    char *err_buf, size_t err_cap);
int rec_boot_ctrl_switch_slot(const char *misc_path, const char *target_slot_suffix,
                              uint32_t nonce, char *err_buf, size_t err_cap);
typedef void (*rec_boot_ctrl_hw_step_hook_t)(int step, void *user_ctx);

int rec_boot_ctrl_switch_slot_hw_tries_ex(const char *misc_path,
                                          const char *slot_bootable_dev,
                                          const char *sys_root,
                                          const char *target_slot_suffix,
                                          uint8_t tries_remaining,
                                          uint32_t nonce,
                                          rec_boot_ctrl_hw_step_hook_t step_hook,
                                          void *hook_ctx,
                                          char *err_buf, size_t err_cap);
int rec_boot_ctrl_switch_slot_hw_tries(const char *misc_path,
                                       const char *slot_bootable_dev,
                                       const char *sys_root,
                                       const char *target_slot_suffix,
                                       uint8_t tries_remaining,
                                       uint32_t nonce,
                                       char *err_buf, size_t err_cap);
int rec_boot_ctrl_switch_slot_hw_ex(const char *misc_path,
                                    const char *slot_bootable_dev,
                                    const char *sys_root,
                                    const char *target_slot_suffix,
                                    uint32_t nonce,
                                    rec_boot_ctrl_hw_step_hook_t step_hook,
                                    void *hook_ctx,
                                    char *err_buf, size_t err_cap);
int rec_boot_ctrl_switch_slot_hw(const char *misc_path,
                                 const char *slot_bootable_dev,
                                 const char *sys_root,
                                 const char *target_slot_suffix,
                                 uint32_t nonce,
                                 char *err_buf, size_t err_cap);

#endif

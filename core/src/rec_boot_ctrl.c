/* SPDX-License-Identifier: Apache-2.0
 * rec_boot_ctrl.c - Standard Android/HarmonyOS BCB (0x0000) + DJBC (0x1000)
 */
#define _GNU_SOURCE
#include "rec_boot_ctrl.h"
#include "rec_crypto.h"
#include "rec_liblp.h"

#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

static void bc_set_err(char *buf, size_t cap, const char *msg) {
    if (!buf || cap == 0) return;
    if (!msg) {
        buf[0] = '\0';
        return;
    }
    size_t n = strlen(msg);
    if (n >= cap) n = cap - 1U;
    memcpy(buf, msg, n);
    buf[n] = '\0';
}

static void put_le16(uint8_t out[2], uint16_t v) {
    out[0] = (uint8_t)(v & 0xFFU);
    out[1] = (uint8_t)((v >> 8) & 0xFFU);
}

static void put_le32(uint8_t out[4], uint32_t v) {
    out[0] = (uint8_t)(v & 0xFFU);
    out[1] = (uint8_t)((v >> 8) & 0xFFU);
    out[2] = (uint8_t)((v >> 16) & 0xFFU);
    out[3] = (uint8_t)((v >> 24) & 0xFFU);
}

static uint16_t get_le16(const uint8_t in[2]) {
    return (uint16_t)((uint16_t)in[0] | ((uint16_t)in[1] << 8));
}

static uint32_t get_le32(const uint8_t in[4]) {
    return (uint32_t)in[0] |
           ((uint32_t)in[1] << 8) |
           ((uint32_t)in[2] << 16) |
           ((uint32_t)in[3] << 24);
}

static int pread_exact(int fd, uint8_t *buf, size_t len, off_t off) {
    size_t got = 0;
    while (got < len) {
        ssize_t r = pread(fd, buf + got, len - got, off + (off_t)got);
        if (r < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        if (r == 0) return -1;
        got += (size_t)r;
    }
    return 0;
}

static int pwrite_exact(int fd, const uint8_t *buf, size_t len, off_t off) {
    size_t sent = 0;
    while (sent < len) {
        ssize_t w = pwrite(fd, buf + sent, len - sent, off + (off_t)sent);
        if (w < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        if (w == 0) return -1;
        sent += (size_t)w;
    }
    return 0;
}

static int is_all_zero(const uint8_t *buf, size_t len) {
    uint8_t acc = 0;
    for (size_t i = 0; i < len; ++i) acc |= buf[i];
    return acc == 0;
}

int rec_bcb_read(const char *misc_path, rec_bcb_msg_t *out_msg) {
    if (!out_msg) return -1;
    memset(out_msg, 0, sizeof(*out_msg));
    const char *path = (misc_path && misc_path[0]) ? misc_path : REC_MISC_DEFAULT_PATH;
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return -2;

    uint8_t raw[sizeof(rec_bcb_msg_t)];
    if (pread_exact(fd, raw, sizeof(raw), (off_t)REC_BCB_OFFSET) != 0) {
        close(fd);
        return -3;
    }
    close(fd);
    memcpy(out_msg, raw, sizeof(*out_msg));
    out_msg->command[sizeof(out_msg->command) - 1U] = '\0';
    out_msg->status[sizeof(out_msg->status) - 1U] = '\0';
    out_msg->recovery[sizeof(out_msg->recovery) - 1U] = '\0';
    out_msg->stage[sizeof(out_msg->stage) - 1U] = '\0';
    return 0;
}

int rec_bcb_write(const char *misc_path, const char *command, const char *recovery_args) {
    const char *path = (misc_path && misc_path[0]) ? misc_path : REC_MISC_DEFAULT_PATH;
    int fd = open(path, O_RDWR | O_CLOEXEC);
    if (fd < 0) return -1;

    uint8_t raw[REC_BCB_CLEAR_LEN];
    memset(raw, 0, sizeof(raw));
    rec_bcb_msg_t msg;
    memset(&msg, 0, sizeof(msg));
    if (command && command[0]) {
        snprintf(msg.command, sizeof(msg.command), "%s", command);
    }
    if (recovery_args && recovery_args[0]) {
        snprintf(msg.recovery, sizeof(msg.recovery), "%s", recovery_args);
    }
    memcpy(raw, &msg, sizeof(msg));
    int rc = (pwrite_exact(fd, raw, sizeof(raw), (off_t)REC_BCB_OFFSET) == 0 && fsync(fd) == 0)
                 ? 0 : -2;
    close(fd);
    return rc;
}

int rec_bcb_clear(const char *misc_path) {
    const char *path = (misc_path && misc_path[0]) ? misc_path : REC_MISC_DEFAULT_PATH;
    int fd = open(path, O_RDWR | O_CLOEXEC);
    if (fd < 0) return -1;
    uint8_t zero_buf[REC_BCB_CLEAR_LEN];
    memset(zero_buf, 0, sizeof(zero_buf));
    int rc = (pwrite_exact(fd, zero_buf, sizeof(zero_buf), (off_t)REC_BCB_OFFSET) == 0 &&
              fsync(fd) == 0) ? 0 : -2;
    close(fd);
    return rc;
}

int rec_bcb_parse(const rec_bcb_msg_t *msg, rec_bcb_parsed_t *out_parsed) {
    if (!msg || !out_parsed) return -1;
    memset(out_parsed, 0, sizeof(*out_parsed));

    int is_rec_cmd = (strcmp(msg->command, "boot-updater") == 0 ||
                      strcmp(msg->command, "boot-recovery") == 0);
    int is_fb_cmd  = (strcmp(msg->command, "boot-fastboot") == 0);

    if (!is_rec_cmd && !is_fb_cmd) {
        out_parsed->action = REC_BCB_ACTION_NONE;
        return 0;
    }
    if (is_fb_cmd) {
        out_parsed->action = REC_BCB_ACTION_FASTBOOTD;
        return 0;
    }

    /* Scan newline-separated recovery arguments (e.g. "recovery\n--user_wipe_data\n") */
    char copy[sizeof(msg->recovery)];
    memcpy(copy, msg->recovery, sizeof(copy));
    copy[sizeof(copy) - 1U] = '\0';

    char *savep = NULL;
    for (char *tok = strtok_r(copy, "\r\n", &savep); tok != NULL;
         tok = strtok_r(NULL, "\r\n", &savep)) {
        while (*tok == ' ' || *tok == '\t') tok++;
        if (strcmp(tok, "--user_wipe_data") == 0 ||
            strcmp(tok, "--wipe_data") == 0 ||
            strncmp(tok, "--user_wipe_data=", 17) == 0 ||
            strncmp(tok, "--wipe_data=", 12) == 0) {
            out_parsed->action = REC_BCB_ACTION_WIPE_DATA;
            return 0;
        }
        if (strcmp(tok, "--fastboot") == 0) {
            out_parsed->action = REC_BCB_ACTION_FASTBOOTD;
            return 0;
        }
        if (strncmp(tok, "--update_package=", 17) == 0) {
            const char *pkg = tok + 17;
            if (pkg[0] == '/' && strstr(pkg, "..") == NULL) {
                snprintf(out_parsed->update_pkg_path, sizeof(out_parsed->update_pkg_path),
                         "%s", pkg);
                out_parsed->action = REC_BCB_ACTION_UPDATE_PKG;
                return 0;
            }
        }
    }

    out_parsed->action = REC_BCB_ACTION_RECOVERY_UI;
    return 0;
}

/* ---------------- DJBC One-Shot Block (misc + 0x1000) ---------------- */
int djbc_pack_block(const djbc_block_t *in, uint8_t out_raw[DJBC_BLOCK_SIZE]) {
    if (!in || !out_raw) return -1;
    if (in->target_mode > DJBC_MODE_WIPE_DATA) return -2;
    if (strcmp(in->slot_hint, "_b") != 0 && strcmp(in->slot_hint, "_a") != 0) return -3;

    memset(out_raw, 0, DJBC_BLOCK_SIZE);
    put_le32(out_raw + 0, DJBC_MAGIC_LE);
    put_le16(out_raw + 4, DJBC_VERSION_V1);
    put_le16(out_raw + 6, (uint16_t)(in->flags | DJBC_FLAG_ONESHOT));
    put_le32(out_raw + 8, in->target_mode);
    memcpy(out_raw + 12, in->slot_hint, 2U);
    put_le32(out_raw + 16, in->nonce);

    size_t plen = strnlen(in->ota_pkg_path, sizeof(in->ota_pkg_path) - 1U);
    if (plen > 0) {
        memcpy(out_raw + 20, in->ota_pkg_path, plen);
    }
    uint32_t crc = rec_crc32_ieee(out_raw, 60U);
    put_le32(out_raw + 60, crc);
    return 0;
}

int djbc_unpack_block(const uint8_t raw[DJBC_BLOCK_SIZE], djbc_block_t *out) {
    if (!raw || !out) return -1;
    if (is_all_zero(raw, DJBC_BLOCK_SIZE)) return 0;

    uint32_t magic = get_le32(raw + 0);
    if (magic != DJBC_MAGIC_LE) return -2;

    uint32_t expect_crc = rec_crc32_ieee(raw, 60U);
    uint32_t got_crc = get_le32(raw + 60);
    if (expect_crc != got_crc) return -3;

    uint16_t ver = get_le16(raw + 4);
    if (ver != DJBC_VERSION_V1) return -4;

    uint32_t mode = get_le32(raw + 8);
    if (mode > DJBC_MODE_WIPE_DATA) return -5;

    memset(out, 0, sizeof(*out));
    out->magic = magic;
    out->version = ver;
    out->flags = get_le16(raw + 6);
    out->target_mode = mode;
    memcpy(out->slot_hint, raw + 12, 3U);
    out->slot_hint[3] = '\0';
    if (strcmp(out->slot_hint, "_b") != 0 && strcmp(out->slot_hint, "_a") != 0) return -6;
    out->nonce = get_le32(raw + 16);
    memcpy(out->ota_pkg_path, raw + 20, 39U);
    out->ota_pkg_path[39] = '\0';
    out->crc32 = got_crc;

    if (out->target_mode == DJBC_MODE_AUTO_OTA) {
        if (out->ota_pkg_path[0] != '/' || strstr(out->ota_pkg_path, "..") != NULL) {
            return -7;
        }
    }
    return 1;
}

static int parse_proc_slot_token(const char *txt, char out_slot[4]) {
    if (!txt || !txt[0] || !out_slot) return 0;
    const char *key = "androidboot.slot_suffix";
    const size_t klen = strlen(key);
    int found = 0;
    char chosen[4] = {0};

    const char *p = txt;
    while ((p = strstr(p, key)) != NULL) {
        if (p != txt && !isspace((unsigned char)p[-1]) && p[-1] != ';') {
            p += klen;
            continue;
        }
        const char *q = p + klen;
        while (*q == ' ' || *q == '\t') q++;
        if (*q != '=') {
            p += klen;
            continue;
        }
        q++;
        while (*q == ' ' || *q == '\t') q++;
        char quote_ch = 0;
        if (*q == '"' || *q == '\'') {
            quote_ch = *q;
            q++;
        }
        if ((q[0] == '_' && (q[1] == 'a' || q[1] == 'b')) &&
            ((quote_ch != 0 && q[2] == quote_ch &&
              (q[3] == '\0' || isspace((unsigned char)q[3]) || q[3] == ';')) ||
             (quote_ch == 0 &&
              (q[2] == '\0' || isspace((unsigned char)q[2]) || q[2] == ';')))) {
            if (found && (chosen[1] != q[1])) {
                return -1; /* conflicting slot tokens */
            }
            chosen[0] = '_';
            chosen[1] = q[1];
            chosen[2] = '\0';
            chosen[3] = '\0';
            found = 1;
        } else {
            return -1; /* malformed or non-whitelisted slot_suffix */
        }
        p = q + 2;
    }
    if (found) {
        memcpy(out_slot, chosen, 4U);
        return 1;
    }
    return 0;
}

static int read_small_proc_file(const char *path, char *out, size_t cap) {
    if (!path || !out || cap < 2U) return -1;
    out[0] = '\0';
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return -1;
    size_t got = 0U;
    while (got < cap - 1U) {
        ssize_t n = read(fd, out + got, cap - 1U - got);
        if (n < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (n == 0) break;
        got += (size_t)n;
    }
    close(fd);
    if (got == 0U) return -1;
    out[got] = '\0';
    return 0;
}

int rec_boot_ctrl_resolve_slot_sources(const char *misc_path,
                                       const char *explicit_slot,
                                       const char *cmdline_text,
                                       const char *bootconfig_text,
                                       char out_slot[4]) {
    if (!out_slot) return -1;
    memset(out_slot, 0, 4U);
    if (explicit_slot && explicit_slot[0]) {
        if (strcmp(explicit_slot, "_a") != 0 && strcmp(explicit_slot, "_b") != 0) {
            return -1;
        }
        memcpy(out_slot, explicit_slot, 3U);
        return 0;
    }
    /* Priority 1: valid BCAB active slot already recorded in misc+0x0800 */
    char bcab_slot[4] = {0};
    if (misc_path && misc_path[0] &&
        rec_bcab_read_active_slot(misc_path, bcab_slot) == 0 &&
        (strcmp(bcab_slot, "_a") == 0 || strcmp(bcab_slot, "_b") == 0)) {
        memcpy(out_slot, bcab_slot, 3U);
        return 0;
    }
    /* Priority 2: active kernel /proc/cmdline or /proc/bootconfig slot_suffix */
    char cmd_slot[4] = {0};
    char bc_slot[4] = {0};
    int has_cmd = (cmdline_text && cmdline_text[0]) ? parse_proc_slot_token(cmdline_text, cmd_slot) : 0;
    int has_bc  = (bootconfig_text && bootconfig_text[0]) ? parse_proc_slot_token(bootconfig_text, bc_slot) : 0;
    if (has_cmd == 1 && has_bc == 1 && strcmp(cmd_slot, bc_slot) == 0) {
        memcpy(out_slot, cmd_slot, 3U);
        return 0;
    }
    if (has_cmd == 1 && has_bc == 0) {
        memcpy(out_slot, cmd_slot, 3U);
        return 0;
    }
    if (has_bc == 1 && has_cmd == 0) {
        memcpy(out_slot, bc_slot, 3U);
        return 0;
    }
    /* Priority 3: safe default fallback "_b" */
    memcpy(out_slot, "_b", 3U);
    return 0;
}

static int djbc_resolve_slot_hint(const char *misc_path, const char *explicit_slot,
                                  char out_slot[4]) {
    if (explicit_slot && explicit_slot[0]) {
        return rec_boot_ctrl_resolve_slot_sources(NULL, explicit_slot, NULL, NULL, out_slot);
    }
    char cmd_buf[4096];
    char bc_buf[8192];
    const char *cmd_p = (read_small_proc_file("/proc/cmdline", cmd_buf, sizeof(cmd_buf)) == 0)
                            ? cmd_buf : NULL;
    const char *bc_p  = (read_small_proc_file("/proc/bootconfig", bc_buf, sizeof(bc_buf)) == 0)
                            ? bc_buf : NULL;
    return rec_boot_ctrl_resolve_slot_sources(misc_path, NULL, cmd_p, bc_p, out_slot);
}

int djbc_write_oneshot_slot(const char *misc_path, const char *slot_suffix,
                            uint32_t target_mode, const char *ota_pkg_path,
                            uint32_t nonce, char *err_buf, size_t err_cap) {
    const char *path = (misc_path && misc_path[0]) ? misc_path : REC_MISC_DEFAULT_PATH;
    if (target_mode > DJBC_MODE_WIPE_DATA) {
        bc_set_err(err_buf, err_cap, "invalid DJBC target_mode");
        return -1;
    }
    if (target_mode == DJBC_MODE_AUTO_OTA) {
        if (!ota_pkg_path || ota_pkg_path[0] != '/' ||
            strlen(ota_pkg_path) >= 40U || strstr(ota_pkg_path, "..") != NULL) {
            bc_set_err(err_buf, err_cap, "invalid or overlong AUTO_OTA package path");
            return -2;
        }
    }

    char resolved_slot[4] = {0};
    if (djbc_resolve_slot_hint(path, slot_suffix, resolved_slot) != 0) {
        bc_set_err(err_buf, err_cap, "invalid DJBC slot_suffix (only _a or _b allowed)");
        return -1;
    }

    int fd = open(path, O_RDWR | O_CLOEXEC);
    if (fd < 0) {
        bc_set_err(err_buf, err_cap, "cannot open misc device for DJBC write");
        return -3;
    }

    uint8_t cur[DJBC_BLOCK_SIZE];
    if (pread_exact(fd, cur, DJBC_BLOCK_SIZE, (off_t)DJBC_MISC_OFFSET) != 0) {
        close(fd);
        bc_set_err(err_buf, err_cap, "misc smaller than 0x1040 or pread failed");
        return -4;
    }

    if (!is_all_zero(cur, DJBC_BLOCK_SIZE) && memcmp(cur, DJBC_MAGIC_STR, 4U) != 0) {
        close(fd);
        bc_set_err(err_buf, err_cap, "BLOCKED: misc+0x1000 holds non-zero non-DJBC data");
        return -5;
    }

    djbc_block_t blk;
    memset(&blk, 0, sizeof(blk));
    blk.magic = DJBC_MAGIC_LE;
    blk.version = DJBC_VERSION_V1;
    blk.flags = DJBC_FLAG_ONESHOT | DJBC_FLAG_SAFE_BRI25;
    blk.target_mode = target_mode;
    memcpy(blk.slot_hint, resolved_slot, 3U);
    blk.nonce = nonce;
    if (ota_pkg_path && ota_pkg_path[0]) {
        snprintf(blk.ota_pkg_path, sizeof(blk.ota_pkg_path), "%s", ota_pkg_path);
    }

    uint8_t raw[DJBC_BLOCK_SIZE];
    if (djbc_pack_block(&blk, raw) != 0) {
        close(fd);
        bc_set_err(err_buf, err_cap, "failed packing DJBC block");
        return -6;
    }

    if (pwrite_exact(fd, raw, DJBC_BLOCK_SIZE, (off_t)DJBC_MISC_OFFSET) != 0 || fsync(fd) != 0) {
        close(fd);
        bc_set_err(err_buf, err_cap, "failed pwrite/fsync of DJBC at misc+0x1000");
        return -7;
    }
    close(fd);
    bc_set_err(err_buf, err_cap, "");
    return 0;
}

int djbc_write_oneshot(const char *misc_path, uint32_t target_mode,
                       const char *ota_pkg_path, uint32_t nonce,
                       char *err_buf, size_t err_cap) {
    return djbc_write_oneshot_slot(misc_path, NULL, target_mode, ota_pkg_path,
                                   nonce, err_buf, err_cap);
}

int djbc_peek_oneshot(const char *misc_path, djbc_block_t *out_cmd) {
    const char *path = (misc_path && misc_path[0]) ? misc_path : REC_MISC_DEFAULT_PATH;
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return -1;

    uint8_t raw[DJBC_BLOCK_SIZE];
    if (pread_exact(fd, raw, DJBC_BLOCK_SIZE, (off_t)DJBC_MISC_OFFSET) != 0) {
        close(fd);
        return -2;
    }
    close(fd);
    djbc_block_t tmp;
    return djbc_unpack_block(raw, out_cmd ? out_cmd : &tmp);
}

int djbc_consume_oneshot(const char *misc_path, djbc_block_t *out_cmd) {
    const char *path = (misc_path && misc_path[0]) ? misc_path : REC_MISC_DEFAULT_PATH;
    int fd = open(path, O_RDWR | O_CLOEXEC);
    if (fd < 0) return -1;

    uint8_t raw[DJBC_BLOCK_SIZE];
    if (pread_exact(fd, raw, DJBC_BLOCK_SIZE, (off_t)DJBC_MISC_OFFSET) != 0) {
        close(fd);
        return -2;
    }
    if (is_all_zero(raw, DJBC_BLOCK_SIZE)) {
        close(fd);
        return 0;
    }
    if (memcmp(raw, DJBC_MAGIC_STR, 4U) != 0) {
        close(fd);
        return 0;
    }

    djbc_block_t parsed;
    int urc = djbc_unpack_block(raw, &parsed);

    uint8_t zero_blk[DJBC_BLOCK_SIZE];
    memset(zero_blk, 0, sizeof(zero_blk));
    int clr_err = (pwrite_exact(fd, zero_blk, DJBC_BLOCK_SIZE, (off_t)DJBC_MISC_OFFSET) != 0 ||
                   fsync(fd) != 0);
    close(fd);
    if (clr_err) return -8;
    if (urc <= 0) return urc;
    if (out_cmd) *out_cmd = parsed;
    return 1;
}

#define BCAB_MAGIC_LE    0x42414342U /* "BCAB" */
#define BCAB_STRUCT_LEN  32U

int rec_bcab_read_active_slot(const char *misc_path, char out_slot_suffix[4]) {
    if (!out_slot_suffix) return -1;
    memset(out_slot_suffix, 0, 4U);
    const char *path = (misc_path && misc_path[0]) ? misc_path : REC_MISC_DEFAULT_PATH;
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return -2;

    uint8_t raw[BCAB_STRUCT_LEN];
    if (pread_exact(fd, raw, sizeof(raw), (off_t)REC_BCAB_OFFSET) != 0) {
        close(fd);
        return -3;
    }
    close(fd);

    if (get_le32(raw + 4U) != BCAB_MAGIC_LE || raw[8] != 1U) {
        return -4;
    }
    uint32_t exp_crc = rec_crc32_ieee(raw, 28U);
    if (get_le32(raw + 28U) != exp_crc) {
        return -5;
    }
    if ((raw[0] == '_' && (raw[1] == 'a' || raw[1] == 'b') && raw[2] == '\0')) {
        memcpy(out_slot_suffix, raw, 3U);
        return 0;
    }
    return -6;
}

int rec_boot_ctrl_switch_slot(const char *misc_path, const char *target_slot_suffix,
                              uint32_t nonce, char *err_buf, size_t err_cap) {
    if (!target_slot_suffix ||
        (strcmp(target_slot_suffix, "_a") != 0 && strcmp(target_slot_suffix, "_b") != 0)) {
        bc_set_err(err_buf, err_cap, "invalid target slot suffix");
        return -1;
    }
    const char *path = (misc_path && misc_path[0]) ? misc_path : REC_MISC_DEFAULT_PATH;
    int fd = open(path, O_RDWR | O_CLOEXEC);
    if (fd < 0) {
        bc_set_err(err_buf, err_cap, "cannot open misc partition");
        return -2;
    }

    uint8_t bcab[BCAB_STRUCT_LEN];
    memset(bcab, 0, sizeof(bcab));
    if (pread_exact(fd, bcab, sizeof(bcab), (off_t)REC_BCAB_OFFSET) != 0) {
        close(fd);
        bc_set_err(err_buf, err_cap, "misc smaller than 0x0820");
        return -3;
    }

    /* Preserve existing BCAB metadata when valid; otherwise initialize clean AOSP v1 header */
    if (get_le32(bcab + 4U) != BCAB_MAGIC_LE || bcab[8] != 1U) {
        memset(bcab, 0, sizeof(bcab));
        put_le32(bcab + 4U, BCAB_MAGIC_LE);
        bcab[8] = 1U;  /* BOOT_CTRL_VERSION = 1 */
        bcab[9] = 2U;  /* nb_slot = 2 */
    }
    memset(bcab, 0, 4U);
    memcpy(bcab, target_slot_suffix, 2U);

    /* Update slot_info[0] (_a) & slot_info[1] (_b): priority(4b) | tries(3b)<<4 | ok(1b)<<7 */
    int tgt_idx = (target_slot_suffix[1] == 'b') ? 1 : 0;
    int oth_idx = 1 - tgt_idx;
    bcab[12 + tgt_idx * 2] = (uint8_t)(15U | (7U << 4) | (1U << 7));
    bcab[12 + tgt_idx * 2 + 1] = 0U;
    bcab[12 + oth_idx * 2] = (uint8_t)(14U | (7U << 4) | (1U << 7));
    bcab[12 + oth_idx * 2 + 1] = 0U;

    uint32_t crc = rec_crc32_ieee(bcab, 28U);
    put_le32(bcab + 28U, crc);

    if (pwrite_exact(fd, bcab, sizeof(bcab), (off_t)REC_BCAB_OFFSET) != 0) {
        close(fd);
        bc_set_err(err_buf, err_cap, "failed writing BCAB at misc+0x0800");
        return -4;
    }

    /* Also update DJBC slot_hint at misc+0x1000 if safe (zero or DJBC) */
    uint8_t cur_dj[DJBC_BLOCK_SIZE];
    if (pread_exact(fd, cur_dj, sizeof(cur_dj), (off_t)DJBC_MISC_OFFSET) == 0 &&
        (is_all_zero(cur_dj, sizeof(cur_dj)) || memcmp(cur_dj, DJBC_MAGIC_STR, 4U) == 0)) {
        djbc_block_t blk;
        memset(&blk, 0, sizeof(blk));
        blk.magic = DJBC_MAGIC_LE;
        blk.version = DJBC_VERSION_V1;
        blk.flags = DJBC_FLAG_ONESHOT | DJBC_FLAG_SAFE_BRI25;
        blk.target_mode = DJBC_MODE_NORMAL;
        memcpy(blk.slot_hint, target_slot_suffix, 3U);
        blk.nonce = nonce;
        uint8_t raw_dj[DJBC_BLOCK_SIZE];
        if (djbc_pack_block(&blk, raw_dj) == 0) {
            (void)pwrite_exact(fd, raw_dj, sizeof(raw_dj), (off_t)DJBC_MISC_OFFSET);
        }
    }

    (void)fsync(fd);
    close(fd);
    bc_set_err(err_buf, err_cap, "");
    return 0;
}

static int check_part_magic8(const char *by_name_dir, const char *part_name, const char magic8[8]) {
    char p[384];
    snprintf(p, sizeof(p), "%s/%s",
             (by_name_dir && by_name_dir[0]) ? by_name_dir : "/dev/block/by-name",
             part_name);
    int fd = open(p, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return 0;
    uint8_t hdr[8] = {0};
    int ok = (pread_exact(fd, hdr, 8U, 0) == 0 && memcmp(hdr, magic8, 8U) == 0) ? 1 : 0;
    close(fd);
    return ok;
}

int rec_boot_ctrl_inspect_slot(const char *by_name_dir, const char *super_path,
                               char slot_char, rec_slot_health_t *out_health) {
    if (!out_health) return -1;
    memset(out_health, 0, sizeof(*out_health));
    char sc = (slot_char == 'a' || slot_char == 'A') ? 'a' : 'b';
    uint32_t lp_slot = (sc == 'a') ? 0U : 1U;

    char p_boot[32], p_ib[32], p_vb[32], p_sys[32];
    snprintf(p_boot, sizeof(p_boot), "boot_%c", sc);
    snprintf(p_ib,   sizeof(p_ib),   "init_boot_%c", sc);
    snprintf(p_vb,   sizeof(p_vb),   "vendor_boot_%c", sc);
    snprintf(p_sys,  sizeof(p_sys),  "system_%c", sc);

    out_health->boot_magic_ok        = check_part_magic8(by_name_dir, p_boot, "ANDROID!");
    out_health->init_boot_magic_ok   = check_part_magic8(by_name_dir, p_ib,   "ANDROID!");
    out_health->vendor_boot_magic_ok = check_part_magic8(by_name_dir, p_vb,   "VNDRBOOT");

    char sp_default[384];
    if (!super_path || !super_path[0]) {
        snprintf(sp_default, sizeof(sp_default), "%s/super",
                 (by_name_dir && by_name_dir[0]) ? by_name_dir : "/dev/block/by-name");
        super_path = sp_default;
    }

    rec_lp_metadata_t meta;
    char lperr[64];
    if (rec_lp_parse_super(super_path, lp_slot, &meta, lperr, sizeof(lperr)) == 0) {
        for (uint32_t i = 0U; i < meta.num_partitions; ++i) {
            if (strcmp(meta.partitions[i].name, p_sys) == 0) {
                uint64_t total_sec = 0ULL;
                for (uint32_t e = 0U; e < meta.partitions[i].num_extents; ++e) {
                    uint32_t ei = meta.partitions[i].first_extent_index + e;
                    if (ei < meta.num_extents) {
                        total_sec += meta.extents[ei].num_sectors;
                    }
                }
                out_health->system_lp_bytes = total_sec * 512ULL;
                if (out_health->system_lp_bytes > 0ULL) {
                    out_health->system_lp_ok = 1;
                }
                break;
            }
        }
    }

    out_health->all_healthy = (out_health->boot_magic_ok &&
                               out_health->init_boot_magic_ok &&
                               out_health->vendor_boot_magic_ok &&
                               out_health->system_lp_ok) ? 1 : 0;
    return 0;
}

static void write_small_node_str(const char *path, const char *s, int include_nul) {
    if (!path || !path[0] || !s) return;
    int fd = open(path, O_WRONLY | O_CLOEXEC);
    if (fd < 0) return;
    size_t n = strlen(s) + (include_nul ? 1U : 0U);
    ssize_t wr = write(fd, s, n);
    (void)wr;
    close(fd);
}

int rec_boot_ctrl_switch_slot_hw(const char *misc_path,
                                 const char *slot_bootable_dev,
                                 const char *sys_root,
                                 const char *target_slot_suffix,
                                 uint32_t nonce,
                                 char *err_buf, size_t err_cap) {
    if (!target_slot_suffix ||
        (strcmp(target_slot_suffix, "_a") != 0 && strcmp(target_slot_suffix, "_b") != 0)) {
        bc_set_err(err_buf, err_cap, "invalid target slot suffix");
        return -1;
    }
    unsigned int slot_idx = (target_slot_suffix[1] == 'b') ? 1U : 0U;
    unsigned int bootlu   = slot_idx + 1U; /* XRING O1: _a -> LUN 1, _b -> LUN 2 */

    /* 1. Update misc BCAB (0x0800) + DJBC (0x1000) — zero physical GPT sector writes */
    int rc = rec_boot_ctrl_switch_slot(misc_path, target_slot_suffix, nonce, err_buf, err_cap);
    if (rc != 0) return rc;

    /* 2. Coordinate XRING O1 `ab_slot_bootable_ctrl.ko` (`/dev/slot_bootable`: `"%u 1\0"`) */
    const char *sb_dev = (slot_bootable_dev && slot_bootable_dev[0])
                             ? slot_bootable_dev
                             : "/dev/slot_bootable";
    char sb_cmd[16];
    snprintf(sb_cmd, sizeof(sb_cmd), "%u 1", slot_idx);
    write_small_node_str(sb_dev, sb_cmd, 1);

    /* 3. Coordinate XRING UFS `bootlu_sel` (`"1\0"` for A, `"2\0"` for B):
     *    Real dijun silicon uses `e1a40000.dwc_ufs/xring-ufs/bootlu_sel`; keep `e0200000.ufshci` as fallback. */
    const char *sr = (sys_root && sys_root[0]) ? sys_root : "/sys";
    char blu_s[8], p_node[384];
    snprintf(blu_s, sizeof(blu_s), "%u", bootlu);
    static const char *const kUfsBootluPaths[4] = {
        "devices/platform/soc/e1a40000.dwc_ufs/xring-ufs/bootlu_sel",
        "devices/platform/soc/e1a40000.dwc_ufs/bootlu_sel",
        "devices/platform/soc/e0200000.ufshci/xring-ufs/bootlu_sel",
        "devices/platform/soc/e0200000.ufshci/bootlu_sel"
    };
    for (int ui = 0; ui < 4; ++ui) {
        snprintf(p_node, sizeof(p_node), "%s/%s", sr, kUfsBootluPaths[ui]);
        write_small_node_str(p_node, blu_s, 1);
    }
    return 0;
}

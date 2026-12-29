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
#include <stdlib.h>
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
    int rc = 0;
    uint8_t verify_buf[REC_BCB_CLEAR_LEN];
    if (pwrite_exact(fd, raw, sizeof(raw), (off_t)REC_BCB_OFFSET) != 0 ||
        fsync(fd) != 0) {
        rc = -2;
    } else if (pread_exact(fd, verify_buf, sizeof(verify_buf), (off_t)REC_BCB_OFFSET) != 0 ||
               memcmp(verify_buf, raw, sizeof(raw)) != 0) {
        rc = -3;
    }
    if (close(fd) != 0 && rc == 0) rc = -4;
    return rc;
}

int rec_bcb_clear(const char *misc_path) {
    const char *path = (misc_path && misc_path[0]) ? misc_path : REC_MISC_DEFAULT_PATH;
    int fd = open(path, O_RDWR | O_CLOEXEC);
    if (fd < 0) return -1;
    uint8_t zero_buf[REC_BCB_CLEAR_LEN];
    uint8_t verify_buf[REC_BCB_CLEAR_LEN];
    memset(zero_buf, 0, sizeof(zero_buf));
    memset(verify_buf, 0xA5, sizeof(verify_buf));
    int rc = 0;
    if (pwrite_exact(fd, zero_buf, sizeof(zero_buf), (off_t)REC_BCB_OFFSET) != 0 ||
        fsync(fd) != 0) {
        rc = -2;
    } else if (pread_exact(fd, verify_buf, sizeof(verify_buf), (off_t)REC_BCB_OFFSET) != 0 ||
               !is_all_zero(verify_buf, sizeof(verify_buf))) {
        rc = -3;
    }
    if (close(fd) != 0 && rc == 0) rc = -4;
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

static const char *bc_skip_hash_comment(const char *p, const char *end) {
    while (p < end && *p != '\n' && *p != '\r') p++;
    return p;
}

static const char *bc_skip_stmt_span(const char *p, const char *end) {
    char qch = 0;
    while (p < end) {
        if (qch != 0) {
            if (*p == '\n' || *p == '\r') return p;
            if (*p == qch) qch = 0;
            p++;
            continue;
        }
        if (*p == '"' || *p == '\'') {
            qch = *p++;
            continue;
        }
        if (*p == ';' || *p == '\n' || *p == '\r') return p + 1;
        if (*p == '#') return bc_skip_hash_comment(p, end);
        p++;
    }
    return p;
}

static const char *bc_skip_cmdline_span(const char *p, const char *end) {
    char qch = 0;
    while (p < end) {
        if (qch != 0) {
            if (*p == '\n' || *p == '\r') return p;
            if (*p == qch) qch = 0;
            p++;
            continue;
        }
        if (*p == '"' || *p == '\'') {
            qch = *p++;
            continue;
        }
        if (isspace((unsigned char)*p) || *p == ';') break;
        p++;
    }
    return p;
}

/* Parse slot_suffix tokens with identical semantics to xring_stage1_router.c (zero _b fallback). */
static void parse_slot_in_text(const char *txt, int is_bootconfig,
                               int *out_seen_a, int *out_seen_b, int *out_invalid) {
    if (out_seen_a) *out_seen_a = 0;
    if (out_seen_b) *out_seen_b = 0;
    if (out_invalid) *out_invalid = 0;
    if (!txt || !txt[0]) return;

    const char *key = "androidboot.slot_suffix";
    const size_t klen = strlen(key);
    int seen_a = 0, seen_b = 0, seen_inv = 0;
    const char *p = txt;
    const char *end = txt + strlen(txt);

    while (p < end) {
        while (p < end && (isspace((unsigned char)*p) || *p == ';')) p++;
        if (p >= end) break;
        if (is_bootconfig && *p == '#') {
            p = bc_skip_hash_comment(p, end);
            continue;
        }
        if (*p == '"' || *p == '\'') {
            p = is_bootconfig ? bc_skip_stmt_span(p, end) : bc_skip_cmdline_span(p, end);
            continue;
        }
        const char *tok_start = p;
        while (p < end && !isspace((unsigned char)*p) && *p != '=' && *p != ';' &&
               *p != '"' && *p != '\'' && !(is_bootconfig && *p == '#')) {
            p++;
        }
        size_t tok_len = (size_t)(p - tok_start);
        const char *q = p;
        if (is_bootconfig) {
            while (q < end && (*q == ' ' || *q == '\t')) q++;
        }
        if (q >= end || *q != '=') {
            p = is_bootconfig ? bc_skip_stmt_span(p, end) : bc_skip_cmdline_span(p, end);
            continue;
        }
        q++;
        if (is_bootconfig) {
            while (q < end && (*q == ' ' || *q == '\t')) q++;
        }

        if (tok_len == klen && memcmp(tok_start, key, klen) == 0) {
            const char *v = q;
            char quote_ch = 0;
            if (v < end && (*v == '"' || *v == '\'')) {
                quote_ch = *v++;
            }
            int valid_end = 0;
            if ((size_t)(end - v) >= 2U && v[0] == '_' && (v[1] == 'a' || v[1] == 'b')) {
                const char *after = v + 2;
                if (quote_ch != 0) {
                    if (after < end && *after == quote_ch) {
                        after++;
                        if (is_bootconfig) {
                            while (after < end && (*after == ' ' || *after == '\t')) after++;
                            valid_end = (after == end || *after == '\n' || *after == '\r' ||
                                         *after == ';' || *after == '#' || *after == '}');
                        } else {
                            valid_end = (after == end || isspace((unsigned char)*after) ||
                                         *after == ';');
                        }
                    }
                } else {
                    if (is_bootconfig) {
                        while (after < end && (*after == ' ' || *after == '\t')) after++;
                        valid_end = (after == end || *after == '\n' || *after == '\r' ||
                                     *after == ';' || *after == '#' || *after == '}');
                    } else {
                        valid_end = (after == end || isspace((unsigned char)*after) ||
                                     *after == ';');
                    }
                }
            }
            if (valid_end) {
                if (v[1] == 'a') seen_a = 1;
                else seen_b = 1;
            } else {
                seen_inv = 1;
            }
        }
        p = is_bootconfig ? bc_skip_stmt_span(q, end) : bc_skip_cmdline_span(q, end);
    }

    if (out_seen_a) *out_seen_a = seen_a;
    if (out_seen_b) *out_seen_b = seen_b;
    if (out_invalid) *out_invalid = seen_inv;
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
    if (!out_slot) return REC_SLOT_RESOLVE_INVALID;
    memset(out_slot, 0, 4U);
    if (explicit_slot && explicit_slot[0]) {
        if (strcmp(explicit_slot, "_a") != 0 && strcmp(explicit_slot, "_b") != 0) {
            return REC_SLOT_RESOLVE_INVALID;
        }
        memcpy(out_slot, explicit_slot, 3U);
        return REC_SLOT_RESOLVE_OK;
    }
    /* Priority 1: valid BCAB active slot already recorded in misc+0x0800 */
    char bcab_slot[4] = {0};
    if (misc_path && misc_path[0] &&
        rec_bcab_read_active_slot(misc_path, bcab_slot) == 0 &&
        (strcmp(bcab_slot, "_a") == 0 || strcmp(bcab_slot, "_b") == 0)) {
        memcpy(out_slot, bcab_slot, 3U);
        return REC_SLOT_RESOLVE_OK;
    }
    /* Priority 2: active kernel /proc/cmdline or /proc/bootconfig slot_suffix (fail-closed) */
    int cmd_a = 0, cmd_b = 0, cmd_inv = 0;
    int bc_a = 0, bc_b = 0, bc_inv = 0;
    parse_slot_in_text(cmdline_text, 0, &cmd_a, &cmd_b, &cmd_inv);
    parse_slot_in_text(bootconfig_text, 1, &bc_a, &bc_b, &bc_inv);

    int any_a = (cmd_a || bc_a) ? 1 : 0;
    int any_b = (cmd_b || bc_b) ? 1 : 0;
    int any_inv = (cmd_inv || bc_inv) ? 1 : 0;

    if ((any_a && any_b) || ((any_a || any_b) && any_inv)) {
        return REC_SLOT_RESOLVE_CONFLICT;
    }
    if (!any_inv && (any_a || any_b)) {
        out_slot[0] = '_';
        out_slot[1] = any_a ? 'a' : 'b';
        out_slot[2] = '\0';
        out_slot[3] = '\0';
        return REC_SLOT_RESOLVE_OK;
    }
    /* Fail closed as UNKNOWN (never default to hardcoded "_b") */
    return REC_SLOT_RESOLVE_UNKNOWN;
}

static int djbc_resolve_slot_hint(const char *misc_path, const char *explicit_slot,
                                  char out_slot[4]) {
    if (explicit_slot && explicit_slot[0]) {
        return rec_boot_ctrl_resolve_slot_sources(NULL, explicit_slot, NULL, NULL, out_slot);
    }
    char cmd_buf[4096];
    const size_t bc_cap = 36864U;
    char *bc_buf = (char *)malloc(bc_cap);
    const char *cmd_p = (read_small_proc_file("/proc/cmdline", cmd_buf, sizeof(cmd_buf)) == 0)
                            ? cmd_buf : NULL;
    const char *bc_p  = (bc_buf && read_small_proc_file("/proc/bootconfig", bc_buf, bc_cap) == 0)
                            ? bc_buf : NULL;
    int rc = rec_boot_ctrl_resolve_slot_sources(misc_path, NULL, cmd_p, bc_p, out_slot);
    free(bc_buf);
    return rc;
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
    int rsrc = djbc_resolve_slot_hint(path, slot_suffix, resolved_slot);
    if (rsrc != REC_SLOT_RESOLVE_OK) {
        if (rsrc == REC_SLOT_RESOLVE_CONFLICT) {
            bc_set_err(err_buf, err_cap, "conflicting slot_suffix across boot sources");
        } else if (rsrc == REC_SLOT_RESOLVE_UNKNOWN) {
            bc_set_err(err_buf, err_cap, "unable to resolve active slot_suffix (unknown)");
        } else {
            bc_set_err(err_buf, err_cap, "invalid DJBC slot_suffix (only _a or _b allowed)");
        }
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
    uint8_t verify_dj[DJBC_BLOCK_SIZE];
    if (pread_exact(fd, verify_dj, sizeof(verify_dj), (off_t)DJBC_MISC_OFFSET) != 0 ||
        memcmp(verify_dj, raw, sizeof(raw)) != 0) {
        close(fd);
        bc_set_err(err_buf, err_cap, "DJBC readback verification mismatch at misc+0x1000");
        return -8;
    }
    if (close(fd) != 0) {
        bc_set_err(err_buf, err_cap, "failed closing misc after DJBC write");
        return -7;
    }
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
    uint8_t verify_blk[DJBC_BLOCK_SIZE];
    memset(zero_blk, 0, sizeof(zero_blk));
    memset(verify_blk, 0xA5, sizeof(verify_blk));
    int clr_err = (pwrite_exact(fd, zero_blk, DJBC_BLOCK_SIZE, (off_t)DJBC_MISC_OFFSET) != 0 ||
                   fsync(fd) != 0 ||
                   pread_exact(fd, verify_blk, DJBC_BLOCK_SIZE, (off_t)DJBC_MISC_OFFSET) != 0 ||
                   !is_all_zero(verify_blk, DJBC_BLOCK_SIZE));
    if (close(fd) != 0) clr_err = 1;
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

static int restore_misc_fd_verified(int fd,
                                    int have_bcab, const uint8_t orig_bcab[BCAB_STRUCT_LEN],
                                    int have_dj, const uint8_t orig_dj[DJBC_BLOCK_SIZE]) {
    int err = 0;
    if (have_bcab) {
        if (pwrite_exact(fd, orig_bcab, BCAB_STRUCT_LEN, (off_t)REC_BCAB_OFFSET) != 0) {
            err = -2;
        }
    }
    if (have_dj) {
        if (pwrite_exact(fd, orig_dj, DJBC_BLOCK_SIZE, (off_t)DJBC_MISC_OFFSET) != 0) {
            if (err == 0) err = -3;
        }
    }
    if (fsync(fd) != 0) {
        if (err == 0) err = -4;
    }
    if (err == 0 && have_bcab) {
        uint8_t chk_bcab[BCAB_STRUCT_LEN];
        if (pread_exact(fd, chk_bcab, sizeof(chk_bcab), (off_t)REC_BCAB_OFFSET) != 0 ||
            memcmp(chk_bcab, orig_bcab, sizeof(chk_bcab)) != 0) {
            err = -5;
        }
    }
    if (err == 0 && have_dj) {
        uint8_t chk_dj[DJBC_BLOCK_SIZE];
        if (pread_exact(fd, chk_dj, sizeof(chk_dj), (off_t)DJBC_MISC_OFFSET) != 0 ||
            memcmp(chk_dj, orig_dj, sizeof(chk_dj)) != 0) {
            err = -6;
        }
    }
    return err;
}

int rec_boot_ctrl_switch_slot_tries(const char *misc_path, const char *target_slot_suffix,
                                    uint8_t tries_remaining, uint32_t nonce,
                                    char *err_buf, size_t err_cap) {
    if (!target_slot_suffix ||
        (strcmp(target_slot_suffix, "_a") != 0 && strcmp(target_slot_suffix, "_b") != 0)) {
        bc_set_err(err_buf, err_cap, "invalid target slot suffix");
        return -1;
    }
    if (tries_remaining == 0U || tries_remaining > 7U) {
        bc_set_err(err_buf, err_cap, "invalid BCAB tries_remaining (want 1..7)");
        return -1;
    }
    const char *path = (misc_path && misc_path[0]) ? misc_path : REC_MISC_DEFAULT_PATH;
    int fd = open(path, O_RDWR | O_CLOEXEC);
    if (fd < 0) {
        bc_set_err(err_buf, err_cap, "cannot open misc partition");
        return -2;
    }

    uint8_t old_bcab[BCAB_STRUCT_LEN];
    uint8_t bcab[BCAB_STRUCT_LEN];
    memset(old_bcab, 0, sizeof(old_bcab));
    memset(bcab, 0, sizeof(bcab));
    if (pread_exact(fd, old_bcab, sizeof(old_bcab), (off_t)REC_BCAB_OFFSET) != 0) {
        close(fd);
        bc_set_err(err_buf, err_cap, "misc smaller than 0x0820");
        return -3;
    }
    memcpy(bcab, old_bcab, sizeof(bcab));

    int old_bcab_valid = (get_le32(old_bcab + 4U) == BCAB_MAGIC_LE &&
                          old_bcab[8] == 1U &&
                          get_le32(old_bcab + 28U) == rec_crc32_ieee(old_bcab, 28U));

    /* Preserve existing valid BCAB metadata (especially the peer slot's real health fields);
     * otherwise initialize clean AOSP v1 header without fabricating successful_boot=1. */
    int tgt_idx = (target_slot_suffix[1] == 'b') ? 1 : 0;
    int oth_idx = 1 - tgt_idx;
    if (!old_bcab_valid) {
        memset(bcab, 0, sizeof(bcab));
        put_le32(bcab + 4U, BCAB_MAGIC_LE);
        bcab[8] = 1U;  /* BOOT_CTRL_VERSION = 1 */
        bcab[9] = 2U;  /* nb_slot = 2 */
        bcab[12 + oth_idx * 2] = 14U; /* priority=14, tries=0, successful_boot=0 */
        bcab[12 + oth_idx * 2 + 1] = 0U;
    } else {
        /* Keep peer slot tries_remaining, successful_boot, and verity_corrupted intact;
         * only lower priority to 14 if it was >= 15 so the newly selected slot boots first. */
        uint8_t oth_b0 = bcab[12 + oth_idx * 2];
        uint8_t oth_prio = (uint8_t)(oth_b0 & 0x0FU);
        if (oth_prio >= 15U) {
            oth_prio = 14U;
        }
        bcab[12 + oth_idx * 2] = (uint8_t)((oth_b0 & 0xF0U) | oth_prio);
    }
    memset(bcab, 0, 4U);
    memcpy(bcab, target_slot_suffix, 2U);

    /* Newly switched target slot starts unverified (successful_boot=0,
     * tries_remaining=tries_remaining, priority=15, verity_corrupted=0);
     * real OS boot marks successful_boot=1 once healthy. */
    bcab[12 + tgt_idx * 2] = (uint8_t)(15U | ((uint8_t)(tries_remaining & 0x07U) << 4));
    bcab[12 + tgt_idx * 2 + 1] = 0U;

    uint32_t crc = rec_crc32_ieee(bcab, 28U);
    put_le32(bcab + 28U, crc);

    uint8_t old_dj[DJBC_BLOCK_SIZE];
    uint8_t raw_dj[DJBC_BLOCK_SIZE];
    int write_dj = 0;
    if (pread_exact(fd, old_dj, sizeof(old_dj), (off_t)DJBC_MISC_OFFSET) == 0 &&
        (is_all_zero(old_dj, sizeof(old_dj)) || memcmp(old_dj, DJBC_MAGIC_STR, 4U) == 0)) {
        djbc_block_t blk;
        memset(&blk, 0, sizeof(blk));
        blk.magic = DJBC_MAGIC_LE;
        blk.version = DJBC_VERSION_V1;
        blk.flags = DJBC_FLAG_ONESHOT | DJBC_FLAG_SAFE_BRI25;
        blk.target_mode = DJBC_MODE_NORMAL;
        memcpy(blk.slot_hint, target_slot_suffix, 3U);
        blk.nonce = nonce;
        if (djbc_pack_block(&blk, raw_dj) != 0) {
            close(fd);
            bc_set_err(err_buf, err_cap, "failed packing DJBC slot_hint");
            return -5;
        }
        write_dj = 1;
    }

    if (pwrite_exact(fd, bcab, sizeof(bcab), (off_t)REC_BCAB_OFFSET) != 0) {
        int rb = restore_misc_fd_verified(fd, 1, old_bcab, 0, old_dj);
        int cl = close(fd);
        bc_set_err(err_buf, err_cap,
                   (rb == 0 && cl == 0)
                       ? "failed writing BCAB at misc+0x0800 (rollback verified)"
                       : "failed writing BCAB at misc+0x0800 (state uncertain; rollback unconfirmed)");
        return (rb == 0 && cl == 0) ? -4 : -14;
    }

    if (write_dj) {
        if (pwrite_exact(fd, raw_dj, sizeof(raw_dj), (off_t)DJBC_MISC_OFFSET) != 0) {
            int rb = restore_misc_fd_verified(fd, 1, old_bcab, 1, old_dj);
            int cl = close(fd);
            bc_set_err(err_buf, err_cap,
                       (rb == 0 && cl == 0)
                           ? "failed writing DJBC at misc+0x1000 (rollback verified)"
                           : "failed writing DJBC at misc+0x1000 (state uncertain; rollback unconfirmed)");
            return (rb == 0 && cl == 0) ? -6 : -14;
        }
    }

    if (fsync(fd) != 0) {
        int rb = restore_misc_fd_verified(fd, 1, old_bcab, write_dj, old_dj);
        int cl = close(fd);
        bc_set_err(err_buf, err_cap,
                   (rb == 0 && cl == 0)
                       ? "fsync failed after misc slot switch write (rollback verified)"
                       : "fsync failed after misc slot switch write (state uncertain; rollback unconfirmed)");
        return (rb == 0 && cl == 0) ? -7 : -14;
    }

    uint8_t verify_bcab[BCAB_STRUCT_LEN];
    if (pread_exact(fd, verify_bcab, sizeof(verify_bcab), (off_t)REC_BCAB_OFFSET) != 0 ||
        memcmp(verify_bcab, bcab, sizeof(bcab)) != 0) {
        int rb = restore_misc_fd_verified(fd, 1, old_bcab, write_dj, old_dj);
        int cl = close(fd);
        bc_set_err(err_buf, err_cap,
                   (rb == 0 && cl == 0)
                       ? "BCAB readback verification mismatch (rollback verified)"
                       : "BCAB readback verification mismatch (state uncertain; rollback unconfirmed)");
        return (rb == 0 && cl == 0) ? -8 : -14;
    }
    if (write_dj) {
        uint8_t verify_dj[DJBC_BLOCK_SIZE];
        if (pread_exact(fd, verify_dj, sizeof(verify_dj), (off_t)DJBC_MISC_OFFSET) != 0 ||
            memcmp(verify_dj, raw_dj, sizeof(raw_dj)) != 0) {
            int rb = restore_misc_fd_verified(fd, 1, old_bcab, 1, old_dj);
            int cl = close(fd);
            bc_set_err(err_buf, err_cap,
                       (rb == 0 && cl == 0)
                           ? "DJBC readback verification mismatch (rollback verified)"
                           : "DJBC readback verification mismatch (state uncertain; rollback unconfirmed)");
            return (rb == 0 && cl == 0) ? -8 : -14;
        }
    }

    if (close(fd) != 0) {
        bc_set_err(err_buf, err_cap, "close failed after misc slot switch");
        return -7;
    }
    bc_set_err(err_buf, err_cap, "");
    return 0;
}

int rec_boot_ctrl_switch_slot(const char *misc_path, const char *target_slot_suffix,
                              uint32_t nonce, char *err_buf, size_t err_cap) {
    return rec_boot_ctrl_switch_slot_tries(misc_path, target_slot_suffix,
                                           (uint8_t)REC_BCAB_DEFAULT_TRIES,
                                           nonce, err_buf, err_cap);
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

static int write_small_node_bytes(const char *path, const char *buf, size_t n, int *out_touched) {
    if (out_touched) *out_touched = 0;
    if (!path || !path[0] || (!buf && n > 0U)) return -1;
    int fd = open(path, O_WRONLY | O_CLOEXEC);
    if (fd < 0) return -1;
    if (out_touched) *out_touched = 1;
    size_t sent = 0U;
    while (sent < n) {
        ssize_t wr = write(fd, buf + sent, n - sent);
        if (wr < 0) {
            if (errno == EINTR) continue;
            close(fd);
            return -2;
        }
        if (wr == 0) {
            close(fd);
            return -2;
        }
        sent += (size_t)wr;
    }
    struct stat st;
    if (fstat(fd, &st) == 0 && S_ISREG(st.st_mode)) {
        if (ftruncate(fd, (off_t)n) != 0) {
            close(fd);
            return -3;
        }
    }
    if (fsync(fd) != 0 && errno != EINVAL && errno != EROFS) {
        close(fd);
        return -3;
    }
    if (close(fd) != 0) return -4;
    return 0;
}

static int write_small_node_str(const char *path, const char *s, int include_nul, int *out_touched) {
    if (!s) return -1;
    return write_small_node_bytes(path, s, strlen(s) + (include_nul ? 1U : 0U), out_touched);
}

static int read_small_node_str(const char *path, char *out, size_t cap, int *out_is_chr) {
    if (out_is_chr) *out_is_chr = 0;
    if (!path || !path[0] || !out || cap < 2U) return -1;
    out[0] = '\0';
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        struct stat st;
        if (stat(path, &st) == 0 && S_ISCHR(st.st_mode) && out_is_chr) {
            *out_is_chr = 1;
        }
        return -1;
    }
    struct stat st;
    if (fstat(fd, &st) == 0 && S_ISCHR(st.st_mode) && out_is_chr) {
        *out_is_chr = 1;
    }
    ssize_t r;
    do {
        r = read(fd, out, cap - 1U);
    } while (r < 0 && errno == EINTR);
    close(fd);
    if (r < 0) return -2;
    out[r] = '\0';
    return (int)r;
}

static int parse_bootlu_value(const char *txt, unsigned int *out_val) {
    if (!txt || !out_val) return -1;
    const char *p = txt;
    while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') p++;
    if (!*p) return -1;
    char *endp = NULL;
    errno = 0;
    unsigned long v = strtoul(p, &endp, 0);
    if (errno != 0 || endp == p) return -1;
    while (*endp == ' ' || *endp == '\t' || *endp == '\r' || *endp == '\n') endp++;
    if (*endp != '\0') return -1;
    *out_val = (unsigned int)v;
    return 0;
}

static int rollback_misc_slot_snapshot(const char *misc_path,
                                       int have_bcab, const uint8_t orig_bcab[BCAB_STRUCT_LEN],
                                       int have_dj, const uint8_t orig_dj[DJBC_BLOCK_SIZE]) {
    if (!have_bcab && !have_dj) return 0;
    const char *path = (misc_path && misc_path[0]) ? misc_path : REC_MISC_DEFAULT_PATH;
    int fd = open(path, O_RDWR | O_CLOEXEC);
    if (fd < 0) return -1;
    int err = restore_misc_fd_verified(fd, have_bcab, orig_bcab, have_dj, orig_dj);
    if (close(fd) != 0 && err == 0) {
        err = -7;
    }
    return err;
}

int rec_boot_ctrl_switch_slot_hw_tries_ex(const char *misc_path,
                                          const char *slot_bootable_dev,
                                          const char *sys_root,
                                          const char *target_slot_suffix,
                                          uint8_t tries_remaining,
                                          uint32_t nonce,
                                          rec_boot_ctrl_hw_step_hook_t step_hook,
                                          void *hook_ctx,
                                          char *err_buf, size_t err_cap) {
    if (!target_slot_suffix ||
        (strcmp(target_slot_suffix, "_a") != 0 && strcmp(target_slot_suffix, "_b") != 0)) {
        bc_set_err(err_buf, err_cap, "invalid target slot suffix");
        return -1;
    }
    if (tries_remaining == 0U || tries_remaining > 7U) {
        bc_set_err(err_buf, err_cap, "invalid BCAB tries_remaining (want 1..7)");
        return -1;
    }
    unsigned int slot_idx = (target_slot_suffix[1] == 'b') ? 1U : 0U;
    unsigned int bootlu   = slot_idx + 1U; /* XRING O1: _a -> LUN 1, _b -> LUN 2 */

    /* Snapshot misc BCAB + DJBC so failed hardware slot sync rolls back with verified readback */
    uint8_t orig_bcab[BCAB_STRUCT_LEN];
    uint8_t orig_dj[DJBC_BLOCK_SIZE];
    int have_orig_bcab = 0;
    int have_orig_dj = 0;
    int orig_slot_idx = -1;
    {
        const char *mpath = (misc_path && misc_path[0]) ? misc_path : REC_MISC_DEFAULT_PATH;
        int mfd = open(mpath, O_RDONLY | O_CLOEXEC);
        if (mfd >= 0) {
            have_orig_bcab = (pread_exact(mfd, orig_bcab, sizeof(orig_bcab), (off_t)REC_BCAB_OFFSET) == 0);
            have_orig_dj   = (pread_exact(mfd, orig_dj, sizeof(orig_dj), (off_t)DJBC_MISC_OFFSET) == 0);
            close(mfd);
            if (have_orig_bcab &&
                get_le32(orig_bcab + 4U) == BCAB_MAGIC_LE &&
                orig_bcab[8] == 1U &&
                get_le32(orig_bcab + 28U) == rec_crc32_ieee(orig_bcab, 28U)) {
                if (orig_bcab[0] == '_' && orig_bcab[1] == 'a') orig_slot_idx = 0;
                else if (orig_bcab[0] == '_' && orig_bcab[1] == 'b') orig_slot_idx = 1;
            }
        }
    }

    /* Pre-snapshot /dev/slot_bootable before any write */
    const char *sb_dev = (slot_bootable_dev && slot_bootable_dev[0])
                             ? slot_bootable_dev
                             : "/dev/slot_bootable";
    char sb_orig_buf[32];
    size_t sb_orig_len = 0U;
    int sb_is_chr = 0;
    int have_sb_orig = 0;
    int sb_modified = 0;
    {
        int rn = read_small_node_str(sb_dev, sb_orig_buf, sizeof(sb_orig_buf), &sb_is_chr);
        if (rn >= 0 && !sb_is_chr) {
            have_sb_orig = 1;
            sb_orig_len = (size_t)rn;
        }
    }

    /* Pre-snapshot all existing UFS bootlu_sel nodes before any write */
    const char *sr = (sys_root && sys_root[0]) ? sys_root : "/sys";
    static const char *const kUfsBootluPaths[4] = {
        "devices/platform/soc/e1a40000.dwc_ufs/xring-ufs/bootlu_sel",
        "devices/platform/soc/e1a40000.dwc_ufs/bootlu_sel",
        "devices/platform/soc/e0200000.ufshci/xring-ufs/bootlu_sel",
        "devices/platform/soc/e0200000.ufshci/bootlu_sel"
    };
    char bootlu_paths[4][384];
    int bootlu_exists[4] = {0, 0, 0, 0};
    int bootlu_have_orig[4] = {0, 0, 0, 0};
    unsigned int bootlu_orig_val[4] = {0U, 0U, 0U, 0U};
    int bootlu_modified[4] = {0, 0, 0, 0};
    for (int ui = 0; ui < 4; ++ui) {
        snprintf(bootlu_paths[ui], sizeof(bootlu_paths[ui]), "%s/%s", sr, kUfsBootluPaths[ui]);
        if (access(bootlu_paths[ui], F_OK) == 0) {
            bootlu_exists[ui] = 1;
            char rb[32];
            int bchr = 0;
            unsigned int v = 0U;
            if (read_small_node_str(bootlu_paths[ui], rb, sizeof(rb), &bchr) > 0 &&
                parse_bootlu_value(rb, &v) == 0) {
                bootlu_have_orig[ui] = 1;
                bootlu_orig_val[ui] = v;
                if (orig_slot_idx < 0 && (v == 1U || v == 2U)) {
                    orig_slot_idx = (int)(v - 1U);
                }
            }
        }
    }

    /* 1. Update misc BCAB (0x0800) + DJBC (0x1000) -- zero physical GPT sector writes */
    int rc = rec_boot_ctrl_switch_slot_tries(misc_path, target_slot_suffix,
                                             tries_remaining, nonce, err_buf, err_cap);
    if (rc != 0) return rc;
    if (step_hook) step_hook(1, hook_ctx);

    const char *fail_reason = NULL;
    int fail_rc = 0;

    /* 2. Coordinate XRING O1 `ab_slot_bootable_ctrl.ko` (`/dev/slot_bootable`: `"%u 1\0"`) */
    char sb_cmd[16];
    snprintf(sb_cmd, sizeof(sb_cmd), "%u 1", slot_idx);
    {
        int touched = 0;
        if (write_small_node_str(sb_dev, sb_cmd, 1, &touched) != 0) {
            if (touched) sb_modified = 1;
            fail_reason = "failed writing /dev/slot_bootable";
            fail_rc = -10;
            goto rollback_all;
        }
        sb_modified = 1;
    }
    {
        char rb[32];
        int is_chr = 0;
        int rn = read_small_node_str(sb_dev, rb, sizeof(rb), &is_chr);
        if (rn > 0) {
            if (strncmp(rb, sb_cmd, strlen(sb_cmd)) != 0) {
                fail_reason = "slot_bootable readback verification mismatch";
                fail_rc = -11;
                goto rollback_all;
            }
        } else if (!is_chr) {
            fail_reason = "cannot read back slot_bootable state";
            fail_rc = -11;
            goto rollback_all;
        }
    }
    if (step_hook) step_hook(2, hook_ctx);

    /* 3. Coordinate & readback-verify XRING UFS `bootlu_sel` (`"1\0"` for A, `"2\0"` for B):
     *    Real dijun silicon uses `e1a40000.dwc_ufs/xring-ufs/bootlu_sel`; keep `e0200000.ufshci` as fallback. */
    char blu_s[8];
    snprintf(blu_s, sizeof(blu_s), "%u", bootlu);
    int verified_bootlu_nodes = 0;
    for (int ui = 0; ui < 4; ++ui) {
        if (!bootlu_exists[ui]) continue;
        int touched = 0;
        if (write_small_node_str(bootlu_paths[ui], blu_s, 1, &touched) != 0) {
            if (touched) bootlu_modified[ui] = 1;
            fail_reason = "failed writing UFS bootlu_sel";
            fail_rc = -12;
            goto rollback_all;
        }
        bootlu_modified[ui] = 1;
        char rb[32];
        int is_chr = 0;
        unsigned int got_blu = 0U;
        if (read_small_node_str(bootlu_paths[ui], rb, sizeof(rb), &is_chr) <= 0 ||
            parse_bootlu_value(rb, &got_blu) != 0 ||
            got_blu != bootlu) {
            fail_reason = "UFS bootlu_sel readback verification mismatch";
            fail_rc = -13;
            goto rollback_all;
        }
        verified_bootlu_nodes++;
        if (step_hook) step_hook(3 + ui, hook_ctx);
    }
    if (verified_bootlu_nodes == 0) {
        fail_reason = "no UFS bootlu_sel sysfs node available";
        fail_rc = -12;
        goto rollback_all;
    }

    bc_set_err(err_buf, err_cap, "");
    return 0;

rollback_all: {
        int rb_ok = 1;
        for (int ui = 3; ui >= 0; --ui) {
            if (!bootlu_modified[ui]) continue;
            if (!bootlu_have_orig[ui]) {
                rb_ok = 0;
                continue;
            }
            char orig_s[8];
            snprintf(orig_s, sizeof(orig_s), "%u", bootlu_orig_val[ui]);
            if (write_small_node_str(bootlu_paths[ui], orig_s, 1, NULL) != 0) {
                rb_ok = 0;
                continue;
            }
            char vrb[32];
            int vchr = 0;
            unsigned int got_v = 0U;
            if (read_small_node_str(bootlu_paths[ui], vrb, sizeof(vrb), &vchr) <= 0 ||
                parse_bootlu_value(vrb, &got_v) != 0 ||
                got_v != bootlu_orig_val[ui]) {
                rb_ok = 0;
            }
        }
        if (sb_modified) {
            if (have_sb_orig) {
                if (write_small_node_bytes(sb_dev, sb_orig_buf, sb_orig_len, NULL) != 0) {
                    rb_ok = 0;
                } else {
                    char vrb[32];
                    int vchr = 0;
                    int vrn = read_small_node_str(sb_dev, vrb, sizeof(vrb), &vchr);
                    if (vrn != (int)sb_orig_len ||
                        (sb_orig_len > 0U && memcmp(vrb, sb_orig_buf, sb_orig_len) != 0)) {
                        rb_ok = 0;
                    }
                }
            } else if (sb_is_chr && orig_slot_idx >= 0) {
                char orig_sb_cmd[16];
                snprintf(orig_sb_cmd, sizeof(orig_sb_cmd), "%d 1", orig_slot_idx);
                if (write_small_node_str(sb_dev, orig_sb_cmd, 1, NULL) != 0) {
                    rb_ok = 0;
                }
            } else {
                rb_ok = 0;
            }
        }
        if (rollback_misc_slot_snapshot(misc_path, have_orig_bcab, orig_bcab,
                                        have_orig_dj, orig_dj) != 0) {
            rb_ok = 0;
        }
        char msg[160];
        if (rb_ok) {
            snprintf(msg, sizeof(msg), "%s; rollback verified",
                     fail_reason ? fail_reason : "hw slot switch failed");
            bc_set_err(err_buf, err_cap, msg);
            return fail_rc;
        }
        snprintf(msg, sizeof(msg), "%s; state uncertain; rollback unconfirmed",
                 fail_reason ? fail_reason : "hw slot switch failed");
        bc_set_err(err_buf, err_cap, msg);
        return -14;
    }
}

int rec_boot_ctrl_switch_slot_hw_tries(const char *misc_path,
                                       const char *slot_bootable_dev,
                                       const char *sys_root,
                                       const char *target_slot_suffix,
                                       uint8_t tries_remaining,
                                       uint32_t nonce,
                                       char *err_buf, size_t err_cap) {
    return rec_boot_ctrl_switch_slot_hw_tries_ex(misc_path, slot_bootable_dev, sys_root,
                                                 target_slot_suffix, tries_remaining, nonce,
                                                 NULL, NULL, err_buf, err_cap);
}

int rec_boot_ctrl_switch_slot_hw_ex(const char *misc_path,
                                    const char *slot_bootable_dev,
                                    const char *sys_root,
                                    const char *target_slot_suffix,
                                    uint32_t nonce,
                                    rec_boot_ctrl_hw_step_hook_t step_hook,
                                    void *hook_ctx,
                                    char *err_buf, size_t err_cap) {
    return rec_boot_ctrl_switch_slot_hw_tries_ex(misc_path, slot_bootable_dev, sys_root,
                                                 target_slot_suffix,
                                                 (uint8_t)REC_BCAB_DEFAULT_TRIES,
                                                 nonce, step_hook, hook_ctx,
                                                 err_buf, err_cap);
}

int rec_boot_ctrl_switch_slot_hw(const char *misc_path,
                                 const char *slot_bootable_dev,
                                 const char *sys_root,
                                 const char *target_slot_suffix,
                                 uint32_t nonce,
                                 char *err_buf, size_t err_cap) {
    return rec_boot_ctrl_switch_slot_hw_ex(misc_path, slot_bootable_dev, sys_root,
                                           target_slot_suffix, nonce, NULL, NULL,
                                           err_buf, err_cap);
}

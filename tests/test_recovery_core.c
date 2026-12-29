/* SPDX-License-Identifier: Apache-2.0
 * test_recovery_core.c - Standalone chipset-agnostic 3-mode host unit test suite
 * (`Normal`, `ASan+UBSan+LSan`, `TSan`) for `paeoniaos-recovery` (`core/` + LVGL v9.2).
 *
 * Strictly zero XRING O1 / platform headers or source dependencies.
 * Verifies all 17 core modules with `failed == 0` and `fd_delta == 0`.
 */
#define _GNU_SOURCE
#include "rec_boot_ctrl.h"
#include "rec_charger.h"
#include "rec_crypto.h"
#include "rec_fastbootd.h"
#include "rec_file_mgr.h"
#include "rec_hdc_sideload.h"
#include "rec_i18n.h"
#include "rec_intro_anim.h"
#include "rec_log_export.h"
#include "paeonia_vec_raster.h"
#include "rec_liblp.h"
#include "rec_lz4.h"
#include "rec_ota_engine.h"
#include "rec_pin_auth.h"
#include "rec_screen_guard.h"
#include "rec_sdf_icons.h"
#include "rec_storage_box.h"
#include "rec_terminal.h"
#include "rec_ui.h"
#include "rec_wifi.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <math.h>
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

static int g_pass = 0;
static int g_fail = 0;

#define CHECK(cond, msg) do { \
    if (cond) { \
        g_pass++; \
    } else { \
        g_fail++; \
        fprintf(stderr, "[FAIL] %s:%d: %s\n", __func__, __LINE__, (msg)); \
    } \
} while (0)

static int count_open_fds(void) {
    DIR *d = opendir("/proc/self/fd");
    if (!d) return -1;
    int dfd = dirfd(d);
    int count = 0;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (de->d_name[0] == '.') continue;
        int fd = atoi(de->d_name);
        if (fd != dfd) count++;
    }
    closedir(d);
    return count;
}

static void extract_printf_specs(const char *s, char *out, size_t cap) {
    size_t pos = 0;
    if (!out || cap == 0) return;
    out[0] = '\0';
    if (!s) return;
    for (size_t i = 0; s[i] != '\0'; ++i) {
        if (s[i] != '%') continue;
        if (s[i + 1] == '%') {
            i++;
            continue;
        }
        size_t j = i + 1;
        while (s[j] && strchr("-+ #0123456789.*hljz", s[j]) != NULL) j++;
        if (s[j]) {
            if (pos + 2 < cap) {
                out[pos++] = '%';
                out[pos++] = s[j];
            }
            i = j;
        }
    }
    out[pos] = '\0';
}

static int has_cjk_utf8(const char *s) {
    if (!s) return 0;
    const unsigned char *p = (const unsigned char *)s;
    while (*p) {
        if (p[0] >= 0xE4 && p[0] <= 0xE9 && p[1] >= 0x80 && p[2] >= 0x80) return 1;
        p++;
    }
    return 0;
}

static int has_ci_substr(const char *hay, const char *needle) {
    if (!hay || !needle || !needle[0]) return 0;
    size_t nlen = strlen(needle);
    for (size_t i = 0; hay[i] != '\0'; ++i) {
        size_t k = 0;
        while (k < nlen && hay[i + k] != '\0') {
            unsigned char a = (unsigned char)hay[i + k];
            unsigned char b = (unsigned char)needle[k];
            if (a >= 'A' && a <= 'Z') a = (unsigned char)(a - 'A' + 'a');
            if (b >= 'A' && b <= 'Z') b = (unsigned char)(b - 'A' + 'a');
            if (a != b) break;
            k++;
        }
        if (k == nlen) return 1;
    }
    return 0;
}

static int has_ambiguous_f2fs_ver_tag(const char *s) {
    if (!s) return 0;
    if (has_ci_substr(s, "android") && has_ci_substr(s, "v2")) return 1;
    if (has_ci_substr(s, "f2fs") &&
        (has_ci_substr(s, "v2") || has_ci_substr(s, "2.0"))) {
        return 1;
    }
    return 0;
}

static int write_text_file_mode(const char *path, const char *s, mode_t mode) {
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, mode);
    if (fd < 0) return -1;
    size_t len = strlen(s);
    ssize_t w = write(fd, s, len);
    close(fd);
    if (w != (ssize_t)len) return -1;
    (void)chmod(path, mode);
    return 0;
}

static int read_text_file_buf(const char *path, char *buf, size_t cap) {
    if (!path || !buf || cap == 0U) return -1;
    buf[0] = '\0';
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return -1;
    size_t got = 0U;
    while (got + 1U < cap) {
        ssize_t r = read(fd, buf + got, cap - 1U - got);
        if (r <= 0) break;
        got += (size_t)r;
    }
    close(fd);
    buf[got] = '\0';
    return 0;
}

static int noop_hdc_tx(const rec_hdc_pkt_hdr_t *hdr, const uint8_t *payload,
                       size_t payload_len, void *user_ctx) {
    (void)hdr; (void)payload; (void)payload_len; (void)user_ctx;
    return 0;
}

static void test_crypto_and_lz4(void) {
    uint8_t digest[32];
    rec_sha256_oneshot((const uint8_t *)"abc", 3U, digest);
    static const uint8_t kExpected[32] = {
        0xBA,0x78,0x16,0xBF,0x8F,0x01,0xCF,0xEA,0x41,0x41,0x40,0xDE,0x5D,0xAE,0x22,0x23,
        0xB0,0x03,0x61,0xA3,0x96,0x17,0x7A,0x9C,0xB4,0x10,0xFF,0x61,0xF2,0x00,0x15,0xAD
    };
    CHECK(memcmp(digest, kExpected, 32U) == 0, "SHA-256 NIST 'abc' vector");
    CHECK(rec_crc32_ieee((const uint8_t *)"123456789", 9U) == 0xCBF43926U,
          "IEEE 802.3 CRC32 standard vector");

    uint8_t key1[32], key2[32], key3[32];
    rec_pbkdf2_hmac_sha256((const uint8_t *)"123456", 6U, (const uint8_t *)"salt1234", 8U, 100U, key1, 32U);
    rec_pbkdf2_hmac_sha256((const uint8_t *)"123456", 6U, (const uint8_t *)"salt1234", 8U, 100U, key2, 32U);
    rec_pbkdf2_hmac_sha256((const uint8_t *)"654321", 6U, (const uint8_t *)"salt1234", 8U, 100U, key3, 32U);
    CHECK(memcmp(key1, key2, 32U) == 0 && memcmp(key1, key3, 32U) != 0,
          "PBKDF2-HMAC-SHA256 deterministic and sensitive to password");

    static const uint8_t kLz4Lit[] = { 0x50, 'H', 'E', 'L', 'L', 'O' };
    uint8_t out[16];
    memset(out, 0, sizeof(out));
    int dec = rec_lz4_decompress_block(kLz4Lit, sizeof(kLz4Lit), out, sizeof(out));
    CHECK(dec == 5 && memcmp(out, "HELLO", 5U) == 0, "LZ4 literal block decode");

    /* Truncated LZ4 literal block must fail closed */
    static const uint8_t kLz4Bad[] = { 0x90, 'A', 'B' };
    CHECK(rec_lz4_decompress_block(kLz4Bad, sizeof(kLz4Bad), out, sizeof(out)) < 0,
          "LZ4 truncated block rejected fail-closed");
}

static void test_boot_ctrl_and_pin(const char *td) {
    rec_bcb_msg_t bcb;
    memset(&bcb, 0, sizeof(bcb));
    snprintf(bcb.command, sizeof(bcb.command), "boot-recovery");
    snprintf(bcb.recovery, sizeof(bcb.recovery), "recovery\n--fastboot\n");
    rec_bcb_parsed_t parsed;
    CHECK(rec_bcb_parse(&bcb, &parsed) == 0 && parsed.action == REC_BCB_ACTION_FASTBOOTD,
          "BCB parses --fastboot command");

    djbc_block_t in_b, out_b;
    memset(&in_b, 0, sizeof(in_b));
    in_b.magic = DJBC_MAGIC_LE;
    in_b.version = DJBC_VERSION_V1;
    in_b.flags = DJBC_FLAG_ONESHOT;
    in_b.target_mode = DJBC_MODE_RECOVERY;
    memcpy(in_b.slot_hint, "_b", 3U);
    in_b.nonce = 0x12345678U;
    uint8_t raw[DJBC_BLOCK_SIZE];
    CHECK(djbc_pack_block(&in_b, raw) == 0, "DJBC pack succeeds");
    CHECK(djbc_unpack_block(raw, &out_b) == 1 &&
          out_b.target_mode == DJBC_MODE_RECOVERY && out_b.nonce == 0x12345678U,
          "DJBC unpack round-trips with CRC32");

    /* Flip 1 bit in packed DJBC payload and confirm tamper rejection */
    raw[12] ^= 0x01U;
    CHECK(djbc_unpack_block(raw, &out_b) != 1, "DJBC rejects tampered CRC32 block");

    /* Dual-slot _a/_b DJBC oneshot write: dynamic BCAB resolution + explicit slot + illegal rejection */
    {
        char misc_p[1280], bc_err[128] = {0};
        snprintf(misc_p, sizeof(misc_p), "%s/core_misc_ab.img", td);
        int mfd = open(misc_p, O_RDWR | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
        CHECK(mfd >= 0, "create mock misc for dual-slot DJBC test");
        if (mfd >= 0) {
            uint8_t zbuf[8192];
            memset(zbuf, 0, sizeof(zbuf));
            ssize_t wr = write(mfd, zbuf, sizeof(zbuf));
            close(mfd);
            CHECK(wr == (ssize_t)sizeof(zbuf), "zero-init 8KiB mock misc");

            /* Blank misc (no BCAB, no kernel slot_suffix) MUST fail closed (never fallback to _b) */
            CHECK(djbc_write_oneshot(misc_p, DJBC_MODE_RECOVERY, NULL, 101U, bc_err, sizeof(bc_err)) < 0,
                  "P1-05: djbc_write_oneshot blank misc fails closed without hardcoded _b");
            CHECK(djbc_peek_oneshot(misc_p, &out_b) == 0,
                  "P1-05: blank misc remains clean after rejected djbc_write_oneshot");

            /* Switch BCAB to _a -> djbc_write_oneshot automatically follows _a */
            CHECK(rec_boot_ctrl_switch_slot(misc_p, "_a", 102U, bc_err, sizeof(bc_err)) == 0,
                  "switch BCAB active slot to _a");
            CHECK(djbc_write_oneshot(misc_p, DJBC_MODE_FASTBOOTD, NULL, 103U, bc_err, sizeof(bc_err)) == 0,
                  "djbc_write_oneshot after BCAB _a succeeds");
            CHECK(djbc_consume_oneshot(misc_p, &out_b) == 1 &&
                  strcmp(out_b.slot_hint, "_a") == 0 &&
                  out_b.target_mode == DJBC_MODE_FASTBOOTD,
                  "djbc_write_oneshot inherits BCAB _a slot_hint dynamically");

            /* Explicit _a / _b write & invalid slot rejection */
            CHECK(djbc_write_oneshot_slot(misc_p, "_a", DJBC_MODE_RECOVERY, NULL, 104U, bc_err, sizeof(bc_err)) == 0 &&
                  djbc_consume_oneshot(misc_p, &out_b) == 1 && strcmp(out_b.slot_hint, "_a") == 0,
                  "djbc_write_oneshot_slot explicit _a round-trip");
            CHECK(djbc_write_oneshot_slot(misc_p, "_b", DJBC_MODE_WIPE_DATA, NULL, 105U, bc_err, sizeof(bc_err)) == 0 &&
                  djbc_consume_oneshot(misc_p, &out_b) == 1 && strcmp(out_b.slot_hint, "_b") == 0,
                  "djbc_write_oneshot_slot explicit _b round-trip");
            CHECK(djbc_write_oneshot_slot(misc_p, "_c", DJBC_MODE_RECOVERY, NULL, 106U, bc_err, sizeof(bc_err)) < 0 &&
                  djbc_write_oneshot_slot(misc_p, "../_a", DJBC_MODE_RECOVERY, NULL, 107U, bc_err, sizeof(bc_err)) < 0 &&
                  djbc_write_oneshot_slot(misc_p, "_a_b", DJBC_MODE_RECOVERY, NULL, 108U, bc_err, sizeof(bc_err)) < 0,
                  "djbc_write_oneshot_slot rejects invalid/traversal slot suffixes");

            /* P1-05: Priority 1 (BCAB) / Priority 2 (cmdline/bootconfig) / Fail-Closed UNKNOWN/CONFLICT */
            char rs[4] = {0};
            CHECK(rec_boot_ctrl_resolve_slot_sources(NULL, NULL, "androidboot.slot_suffix=_a", NULL, rs) == REC_SLOT_RESOLVE_OK &&
                  strcmp(rs, "_a") == 0, "P1-05: resolve_slot_sources cmdline _a");
            CHECK(rec_boot_ctrl_resolve_slot_sources(NULL, NULL, NULL, "androidboot.slot_suffix = '_a'\n", rs) == REC_SLOT_RESOLVE_OK &&
                  strcmp(rs, "_a") == 0, "P1-05: resolve_slot_sources single-quoted bootconfig _a");
            CHECK(rec_boot_ctrl_resolve_slot_sources(NULL, NULL, NULL,
                                                     "# androidboot.slot_suffix = \"_a\"\nandroidboot.slot_suffix = \"_b\"\n",
                                                     rs) == REC_SLOT_RESOLVE_OK &&
                  strcmp(rs, "_b") == 0, "P1-05: resolve_slot_sources ignores bootconfig # comment");
            CHECK(rec_boot_ctrl_resolve_slot_sources(NULL, NULL, NULL, NULL, rs) == REC_SLOT_RESOLVE_UNKNOWN &&
                  rs[0] == '\0', "P1-05: resolve_slot_sources absent returns UNKNOWN (never _b)");
            CHECK(rec_boot_ctrl_resolve_slot_sources(NULL, NULL, "androidboot.slot_suffix=_a", "androidboot.slot_suffix=\"_b\"", rs) == REC_SLOT_RESOLVE_CONFLICT &&
                  rs[0] == '\0', "P1-05: resolve_slot_sources conflict returns CONFLICT (never _b)");
            CHECK(rec_boot_ctrl_resolve_slot_sources(NULL, NULL, "androidboot.slot_suffix=\"_a'", NULL, rs) == REC_SLOT_RESOLVE_UNKNOWN &&
                  rs[0] == '\0', "P1-05: resolve_slot_sources mismatched quote returns UNKNOWN (never _b)");
            CHECK(rec_boot_ctrl_resolve_slot_sources(NULL, NULL, "androidboot.slot_suffix=_a androidboot.slot_suffix=\"_b'", NULL, rs) == REC_SLOT_RESOLVE_CONFLICT &&
                  rs[0] == '\0', "P1-05: resolve_slot_sources valid+malformed returns CONFLICT (never _b)");
            CHECK(rec_boot_ctrl_resolve_slot_sources(NULL, "_c", "androidboot.slot_suffix=_a", NULL, rs) == REC_SLOT_RESOLVE_INVALID,
                  "P1-05: resolve_slot_sources rejects invalid explicit slot _c");
            /* R3-REV: bootconfig >4096 bytes with slot_suffix past 4KiB boundary */
            char big_bc[5200];
            memset(big_bc, ' ', 4600U);
            memcpy(big_bc, "androidboot.hardware = \"xring\"\n", 31U);
            snprintf(big_bc + 4600U, sizeof(big_bc) - 4600U,
                     "\nandroidboot.slot_suffix = \"_a\"\n");
            CHECK(rec_boot_ctrl_resolve_slot_sources(NULL, NULL, NULL, big_bc, rs) == REC_SLOT_RESOLVE_OK &&
                  strcmp(rs, "_a") == 0,
                  "R3-REV: resolve_slot_sources parses >4KiB bootconfig _a");
            (void)unlink(misc_p);
        }
    }

    char pin_path[1280];
    snprintf(pin_path, sizeof(pin_path), "%s/core_pin.dat", td);
    static const uint8_t kSalt[REC_PIN_SALT_BYTES] = {
        1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16
    };
    CHECK(rec_pin_write_hash_file(pin_path, "12345", kSalt, REC_PIN_MIN_ITERS) != 0,
          "PIN rejects 5-digit short code");
    CHECK(rec_pin_write_hash_file(pin_path, "246810", kSalt, REC_PIN_MIN_ITERS) == 0,
          "PIN write succeeds for 6-digit code");
    rec_pin_state_t loaded;
    memset(&loaded, 0, sizeof(loaded));
    CHECK(rec_pin_load_state(pin_path, &loaded) == 0 && loaded.configured == 1,
          "PIN loads configured state");
    CHECK(rec_pin_verify_unlock(&loaded, "111111") == 0, "PIN rejects wrong code");
    CHECK(rec_pin_verify_unlock(&loaded, "246810") == 1, "PIN unlocks with matching code");
    CHECK(rec_pin_clear_hash_file(pin_path, &loaded) == 0 && loaded.configured == 0,
          "PIN clears cleanly");
    (void)unlink(pin_path);
}

static void test_i18n_full_parity(void) {
    int all_nonempty = 1;
    int zero_middot = 1;
    int fmt_parity_ok = 1;
    int zh_zero_pin = 1;
    int zero_f2fs_ver_tag = 1;
    for (int i = 0; i < (int)REC_STR_COUNT; ++i) {
        const char *zh = rec_tr(REC_LANG_ZH, (rec_str_id_t)i);
        const char *en = rec_tr(REC_LANG_EN, (rec_str_id_t)i);
        if (!zh || !zh[0] || !en || !en[0]) all_nonempty = 0;
        if ((zh && strstr(zh, "\xC2\xB7") != NULL) ||
            (en && strstr(en, "\xC2\xB7") != NULL)) zero_middot = 0;
        char sz[64], se[64];
        extract_printf_specs(zh, sz, sizeof(sz));
        extract_printf_specs(en, se, sizeof(se));
        if (strcmp(sz, se) != 0) fmt_parity_ok = 0;
        if (zh && strstr(zh, "PIN") != NULL) zh_zero_pin = 0;
        if (has_ambiguous_f2fs_ver_tag(zh) || has_ambiguous_f2fs_ver_tag(en)) {
            zero_f2fs_ver_tag = 0;
        }
    }
    CHECK(all_nonempty == 1, "all REC_STR_COUNT entries non-empty in ZH and EN");
    CHECK(zero_middot == 1, "zero U+00B7 middle-dot in entire i18n table");
    CHECK(fmt_parity_ok == 1, "exact printf format specifier parity ZH vs EN");
    CHECK(zh_zero_pin == 1, "zero PIN term leak in ZH dictionary");
    {
        char p1[32], p2[32], p3[32], p4[32];
        snprintf(p1, sizeof(p1), "%s %s", "F2FS", "v2");
        snprintf(p2, sizeof(p2), "%s_%s", "f2fs", "v2");
        snprintf(p3, sizeof(p3), "%s %s", "f2fs", "2.0");
        snprintf(p4, sizeof(p4), "%s %s", "Android", "v2");
        CHECK(has_ambiguous_f2fs_ver_tag(p1) == 1 &&
              has_ambiguous_f2fs_ver_tag(p2) == 1 &&
              has_ambiguous_f2fs_ver_tag(p3) == 1 &&
              has_ambiguous_f2fs_ver_tag(p4) == 1 &&
              has_ambiguous_f2fs_ver_tag("Erase userdata & rebuild F2FS") == 0,
              "ambiguous F2FS version detector catches case/separator/2.0/Android-v2 variants");
    }
    {
        const char *sub_zh = rec_tr(REC_LANG_ZH, REC_STR_WIPE_FORMAT_SUB);
        const char *sub_en = rec_tr(REC_LANG_EN, REC_STR_WIPE_FORMAT_SUB);
        const char *done_zh = rec_tr(REC_LANG_ZH, REC_STR_STG_FMT_DONE);
        const char *done_en = rec_tr(REC_LANG_EN, REC_STR_STG_FMT_DONE);
        CHECK(zero_f2fs_ver_tag == 1 &&
              strstr(sub_zh, "F2FS") != NULL && strstr(sub_en, "F2FS") != NULL &&
              strstr(done_zh, "F2FS") != NULL && strstr(done_en, "F2FS") != NULL &&
              !has_ci_substr(sub_zh, "mkfs") && !has_ci_substr(sub_en, "mkfs") &&
              !has_ci_substr(sub_zh, "ufs") && !has_ci_substr(sub_en, "ufs") &&
              !has_ci_substr(sub_zh, "discard_unit") && !has_ci_substr(sub_en, "discard_unit") &&
              !has_ci_substr(done_zh, "mkfs") && !has_ci_substr(done_en, "mkfs") &&
              !has_ci_substr(done_zh, "ufs") && !has_ci_substr(done_en, "ufs") &&
              !has_ci_substr(done_zh, "discard_unit") && !has_ci_substr(done_en, "discard_unit"),
              "F2FS wipe/done i18n copy stays bilingual, minimal, and free of version suffix/jargon");
    }
    CHECK(strcmp(rec_tr(REC_LANG_ZH, (rec_str_id_t)-1), "") == 0 &&
          strcmp(rec_tr(REC_LANG_EN, REC_STR_COUNT), "") == 0,
          "rec_tr out-of-bounds indices return empty string");
    CHECK(strcmp(rec_tr(REC_LANG_ZH, REC_STR_ROW_WIFI), "WLAN") == 0 &&
          strcmp(rec_tr(REC_LANG_EN, REC_STR_ROW_WIFI), "WLAN") == 0,
          "WLAN row label unified across ZH and EN");

    rec_i18n_set_active_lang(REC_LANG_EN);
    CHECK(rec_i18n_get_active_lang() == REC_LANG_EN, "active lang switches to EN");
    rec_i18n_set_active_lang(REC_LANG_ZH);
    CHECK(rec_i18n_get_active_lang() == REC_LANG_ZH, "active lang switches back to ZH");
}

static void core_noop_dm_teardown_hook(const char *part_name, void *user_ctx) {
    (void)part_name;
    (void)user_ctx;
}

static void test_protocols_storage_and_ota(const char *td) {
    /* Fastbootd */
    rec_fastbootd_ctx_t fb;
    CHECK(rec_fastbootd_init(&fb, 4096U, "/nonexistent", "/nonexistent", NULL) == 0,
          "fastbootd init with explicit 4 KiB buffer");
    char resp[FB_RESP_CAP];
    CHECK(rec_fastbootd_handle_cmd(&fb, "getvar:is-userspace", resp) == 0 &&
          strcmp(resp, "OKAYyes") == 0, "fastbootd reports userspace mode");
    CHECK(rec_fastbootd_handle_cmd(&fb, "getvar:has-slot:system_b", resp) == 0 &&
          strcmp(resp, "OKAYno") == 0, "fastbootd prevents double suffix on slotted name");
    CHECK(rec_fastbootd_handle_cmd(&fb, "oem:invalid-cmd-xyz", resp) == -1 &&
          strncmp(resp, "FAIL", 4U) == 0, "fastbootd returns -1 and FAIL on unknown oem command");
    rec_fastbootd_free(&fb);

    /* liblp round-trip, dual-slot a/b + multi-extent + rollback + corrupt super fail-closed */
    {
        char super_p[1280], bad_p[1280], lp_err[128] = {0};
        snprintf(super_p, sizeof(super_p), "%s/core_super.img", td);
        snprintf(bad_p, sizeof(bad_p), "%s/core_bad_super.img", td);
        rec_lp_metadata_t lp;
        memset(&lp, 0, sizeof(lp));
        CHECK(rec_lp_init_empty_super_file(super_p, 8ULL * 1024ULL * 1024ULL, 65536U, 2U) == 0,
              "liblp initializes empty dual-slot super image");
        CHECK(rec_lp_parse_super(super_p, 1U, &lp, lp_err, sizeof(lp_err)) == 0 &&
              lp.minor_version == 2U && lp.header_size == 256U && lp.num_groups == 3U &&
              strcmp(lp.groups[1].name, "xring_dynamic_partitions_a") == 0 &&
              strcmp(lp.groups[2].name, "xring_dynamic_partitions_b") == 0,
              "liblp parses AOSP v10.2 (header_size=256) dual-slot groups a/b");
        /* Updated for dual-slot a/b policy: legal slot _a and _b allowed; L2/boot_logo/GPT blocked */
        CHECK(rec_lp_create_partition(&lp, "xloader_a", 4096ULL, lp_err, sizeof(lp_err)) != 0 &&
              rec_lp_create_partition(&lp, "boot_logo_a", 4096ULL, lp_err, sizeof(lp_err)) != 0 &&
              rec_lp_create_partition(&lp, "boot_logo_b", 4096ULL, lp_err, sizeof(lp_err)) != 0 &&
              rec_lp_create_partition(&lp, "modem_b", 4096ULL, lp_err, sizeof(lp_err)) != 0 &&
              rec_lp_create_partition(&lp, "system_a_b", 4096ULL, lp_err, sizeof(lp_err)) != 0,
              "liblp rejects protected L2/boot_logo/modem/double-suffix names");
        CHECK(rec_lp_create_partition(&lp, "system_a", 1024ULL * 1024ULL, lp_err, sizeof(lp_err)) == 0 &&
              rec_lp_find_partition(&lp, "system_a") >= 0 &&
              lp.partitions[rec_lp_find_partition(&lp, "system_a")].group_index == 1U,
              "liblp creates system_a in xring_dynamic_partitions_a");
        CHECK(rec_lp_create_partition(&lp, "system_b", 1024ULL * 1024ULL, lp_err, sizeof(lp_err)) == 0 &&
              rec_lp_find_partition(&lp, "system_b") >= 0 &&
              lp.partitions[rec_lp_find_partition(&lp, "system_b")].group_index == 2U,
              "liblp creates system_b in xring_dynamic_partitions_b");
        /* Emulate AOSP lpmake 0-extent partition carrying first_extent_index == num_extents */
        CHECK(rec_lp_create_partition(&lp, "vendor_b", 1024ULL * 1024ULL, lp_err, sizeof(lp_err)) == 0 &&
              rec_lp_create_partition(&lp, "vendor_a", 1024ULL * 1024ULL, lp_err, sizeof(lp_err)) == 0 &&
              rec_lp_create_partition(&lp, "product_b", 1536ULL * 1024ULL, lp_err, sizeof(lp_err)) == 0 &&
              rec_lp_create_partition(&lp, "odm_a", 1536ULL * 1024ULL, lp_err, sizeof(lp_err)) == 0 &&
              rec_lp_create_partition(&lp, "empty_a", 0ULL, lp_err, sizeof(lp_err)) == 0,
              "liblp populates partitions plus 0-extent empty_a");
        lp.partitions[rec_lp_find_partition(&lp, "empty_a")].first_extent_index = lp.num_extents;
        CHECK(rec_lp_delete_partition(&lp, "vendor_b", lp_err, sizeof(lp_err)) == 0 &&
              rec_lp_delete_partition(&lp, "product_b", lp_err, sizeof(lp_err)) == 0 &&
              lp.partitions[rec_lp_find_partition(&lp, "empty_a")].first_extent_index == 0U &&
              rec_lp_delete_partition(&lp, "empty_a", lp_err, sizeof(lp_err)) == 0,
              "liblp builds fragmented layout & canonicalizes lpmake 0-extent first_extent_index");
        /* Grow system_b from 1M to 3M (must span >=2 non-contiguous extents, zero overlap) */
        CHECK(rec_lp_resize_partition(&lp, "system_b", 3ULL * 1024ULL * 1024ULL, lp_err, sizeof(lp_err)) == 0 &&
              lp.partitions[rec_lp_find_partition(&lp, "system_b")].num_extents >= 2U &&
              lp.partitions[rec_lp_find_partition(&lp, "system_b")].total_bytes == 3ULL * 1024ULL * 1024ULL &&
              rec_lp_validate_metadata(&lp, lp_err, sizeof(lp_err)) == 0,
              "liblp multi-extent resize spans disjoint free holes with zero overlap");
        /* Failed resize (too large & uint64 overflow) must leave lp_meta bit-identical */
        rec_lp_metadata_t lp_snap = lp;
        CHECK(rec_lp_resize_partition(&lp, "system_b", 64ULL * 1024ULL * 1024ULL, lp_err, sizeof(lp_err)) != 0 &&
              memcmp(&lp, &lp_snap, sizeof(lp)) == 0 &&
              rec_lp_resize_partition(&lp, "system_b", UINT64_MAX, lp_err, sizeof(lp_err)) != 0 &&
              memcmp(&lp, &lp_snap, sizeof(lp)) == 0,
              "liblp failed resize & overflow roll back metadata atomically");
        /* Validate detects injected extent overlap and metadata-slot overlap */
        rec_lp_metadata_t lp_bad = lp;
        if (lp_bad.num_extents >= 2U) {
            lp_bad.extents[1].target_data = lp_bad.extents[0].target_data;
            CHECK(rec_lp_validate_metadata(&lp_bad, lp_err, sizeof(lp_err)) != 0,
                  "liblp validator rejects overlapping linear extents");
        }
        lp_bad = lp;
        lp_bad.extents[0].target_data = 8ULL;
        CHECK(rec_lp_validate_metadata(&lp_bad, lp_err, sizeof(lp_err)) != 0,
              "liblp validator rejects extent overlapping metadata slots");
        CHECK(rec_lp_write_super_slot(super_p, 1U, &lp, lp_err, sizeof(lp_err)) == 0,
              "liblp writes updated multi-extent slot 1 metadata");
        rec_lp_metadata_t lp_rt;
        CHECK(rec_lp_parse_super(super_p, 1U, &lp_rt, lp_err, sizeof(lp_err)) == 0 &&
              lp_rt.num_partitions == lp.num_partitions &&
              lp_rt.num_extents == lp.num_extents &&
              lp_rt.partitions[rec_lp_find_partition(&lp_rt, "system_b")].num_extents >= 2U,
              "liblp round-trips multi-extent slot 1 metadata losslessly");
        /* Metadata v10.0 (minor_version==0) must NOT set LP_ATTR_UPDATED (AOSP reader.cpp:297) */
        {
            rec_lp_metadata_t lp_v0 = lp_rt;
            lp_v0.minor_version = 0U;
            lp_v0.header_size = 128U;
            CHECK(rec_lp_create_partition(&lp_v0, "cust_a", 4096ULL, lp_err, sizeof(lp_err)) == 0 &&
                  (lp_v0.partitions[rec_lp_find_partition(&lp_v0, "cust_a")].attributes & LP_ATTR_UPDATED) == 0U &&
                  rec_lp_resize_partition(&lp_v0, "cust_a", 8192ULL, lp_err, sizeof(lp_err)) == 0 &&
                  (lp_v0.partitions[rec_lp_find_partition(&lp_v0, "cust_a")].attributes & LP_ATTR_UPDATED) == 0U,
                  "liblp omits LP_ATTR_UPDATED on v10.0 metadata for AOSP lpdump compatibility");
        }
        /* Fastbootd low-battery pre-gate, write-fail rollback, and relock block */
        rec_fastbootd_ctx_t fb2;
        CHECK(rec_fastbootd_init(&fb2, 8192U, "/nonexistent", "/nonexistent", super_p) == 0,
              "fastbootd attaches multi-extent super");
        fb2.battery_valid = 1;
        fb2.battery_pct = 14;
        lp_snap = fb2.lp_meta;
        CHECK(rec_fastbootd_handle_cmd(&fb2, "create-logical-partition:chip_prod_a:4096", resp) == -6 &&
              strncmp(resp, "FAIL", 4U) == 0 &&
              rec_fastbootd_handle_cmd(&fb2, "resize-logical-partition:system_b:4096", resp) == -6 &&
              strncmp(resp, "FAIL", 4U) == 0 &&
              rec_fastbootd_handle_cmd(&fb2, "delete-logical-partition:system_a", resp) == -6 &&
              strncmp(resp, "FAIL", 4U) == 0 &&
              memcmp(&fb2.lp_meta, &lp_snap, sizeof(lp_snap)) == 0,
              "fastbootd <15% battery pre-gate blocks create/resize/delete without mutating lp_meta");
        fb2.battery_pct = 15;
        CHECK(rec_fastbootd_handle_cmd(&fb2, "flashing lock", resp) == -2 &&
              rec_fastbootd_handle_cmd(&fb2, "flashing lock_critical", resp) == -2 &&
              rec_fastbootd_handle_cmd(&fb2, "oem lock", resp) == -2 &&
              rec_fastbootd_handle_cmd(&fb2, "resize-logical-partition:system_b:-1", resp) == -1 &&
              rec_fastbootd_handle_cmd(&fb2, "download:+0000010", resp) == -1 &&
              memcmp(&fb2.lp_meta, &lp_snap, sizeof(lp_snap)) == 0,
              "fastbootd blocks relock, negative resize size, and signed download hex");
        /* Simulate super write failure (invalid path) -> in-memory lp_meta rolls back */
        snprintf(fb2.super_path, sizeof(fb2.super_path), "%s/missing_dir/super", td);
        CHECK(rec_fastbootd_handle_cmd(&fb2, "create-logical-partition:chip_prod_a:4096", resp) == -2 &&
              memcmp(&fb2.lp_meta, &lp_snap, sizeof(lp_snap)) == 0 &&
              rec_fastbootd_handle_cmd(&fb2, "resize-logical-partition:system_b:4096", resp) == -2 &&
              memcmp(&fb2.lp_meta, &lp_snap, sizeof(lp_snap)) == 0 &&
              rec_fastbootd_handle_cmd(&fb2, "delete-logical-partition:system_a", resp) == -2 &&
              memcmp(&fb2.lp_meta, &lp_snap, sizeof(lp_snap)) == 0,
              "fastbootd rolls back in-memory lp_meta when rec_lp_write_super_slot fails");
        rec_fastbootd_free(&fb2);

        /* Adversarial regression checks: reserved/shadow/XRING-O1 L2 names, non-pow2 lbs,
         * v10.0 header_size normalization, backup fallback on semantic overlap, unvalidated meta,
         * getvar traversal, case/whitespace relock, sparse seen_blks wraparound, ZERO extent guard,
         * resize-to-0 mapper unlink, and rec_storage_box multi-extent direct write */
        {
            static const char *const kRejectNames[] = {
                "super_a", "super_b", "dijun_ext_a", "SUPER", "CONTROL",
                "system_A_B", "system_a_B", "xctrl_cpu_a", "xctrl_ddr_b", "lpctrl_a",
                "ddr_param_a", "sec_dtbo_a", "hdcp_a", "pvmfw_a",
                "adsp_a", "isp_a", "npu_a", "sensorhub_a", "gsort",
                "boot_logo_bak", "xloader_bak", "uefi_backup_b", "boot_a", "recovery_b"
            };
            int all_rejected = 1;
            for (size_t i = 0U; i < sizeof(kRejectNames) / sizeof(kRejectNames[0]); ++i) {
                if (rec_lp_create_partition(&lp, kRejectNames[i], 4096ULL, lp_err, sizeof(lp_err)) == 0) {
                    all_rejected = 0;
                    break;
                }
            }
            CHECK(all_rejected,
                  "liblp rejects super_a/SUPER/CONTROL/mixed-case double-suffix/XRING-O1 L2/boot shadows");

            rec_lp_metadata_t lp_np2 = lp;
            lp_np2.logical_block_size = 6144U;
            CHECK(rec_lp_create_partition(&lp_np2, "cust_b", 6144ULL, lp_err, sizeof(lp_err)) == 0 &&
                  lp_np2.partitions[rec_lp_find_partition(&lp_np2, "cust_b")].total_bytes == 6144ULL,
                  "liblp aligns non-power-of-two logical_block_size without bitmask corruption");

            rec_lp_metadata_t lp_bad_in = lp;
            lp_bad_in.num_extents = REC_LP_MAX_EXTENTS + 10U;
            CHECK(rec_lp_create_partition(&lp_bad_in, "patch_a", 4096ULL, lp_err, sizeof(lp_err)) != 0 &&
                  rec_lp_resize_partition(&lp_bad_in, "system_b", 4096ULL, lp_err, sizeof(lp_err)) != 0 &&
                  rec_lp_delete_partition(&lp_bad_in, "system_b", lp_err, sizeof(lp_err)) != 0,
                  "liblp CRUD rejects unvalidated out-of-bounds num_extents without underflow");

            char v0_p[1280];
            snprintf(v0_p, sizeof(v0_p), "%s/core_v0.img", td);
            rec_lp_metadata_t lp_v0w = lp_rt;
            lp_v0w.minor_version = 0U;
            lp_v0w.header_size = 256U; /* stale v10.2 size must serialize as 128B for v10.0 */
            rec_lp_metadata_t lp_v0r;
            CHECK(rec_lp_init_empty_super_file(v0_p, 8ULL * 1024ULL * 1024ULL, 65536U, 2U) == 0 &&
                  rec_lp_write_super_slot(v0_p, 1U, &lp_v0w, lp_err, sizeof(lp_err)) == 0 &&
                  rec_lp_parse_super(v0_p, 1U, &lp_v0r, lp_err, sizeof(lp_err)) == 0 &&
                  lp_v0r.minor_version == 0U && lp_v0r.header_size == 128U,
                  "liblp normalizes v10.0 serialized header_size to 128B");
            (void)unlink(v0_p);

            /* Primary slot copy has valid SHA-256 but semantic extent overlap -> fallback to backup */
            char bak_p[1280];
            snprintf(bak_p, sizeof(bak_p), "%s/core_bak.img", td);
            CHECK(rec_lp_init_empty_super_file(bak_p, 4ULL * 1024ULL * 1024ULL, 65536U, 2U) == 0,
                  "liblp init super for semantic backup fallback test");
            rec_lp_metadata_t bm, bout;
            CHECK(rec_lp_parse_super(bak_p, 1U, &bm, lp_err, sizeof(lp_err)) == 0 &&
                  rec_lp_create_partition(&bm, "system_b", 65536ULL, lp_err, sizeof(lp_err)) == 0 &&
                  rec_lp_create_partition(&bm, "vendor_b", 65536ULL, lp_err, sizeof(lp_err)) == 0 &&
                  rec_lp_write_super_slot(bak_p, 1U, &bm, lp_err, sizeof(lp_err)) == 0,
                  "liblp writes clean primary + backup copies for slot 1");
            int kfd = open(bak_p, O_RDWR | O_CLOEXEC);
            uint8_t *mb = (uint8_t *)malloc(65536U);
            if (kfd >= 0 && mb && pread(kfd, mb, 65536U, 4096 + 8192 + 65536) == 65536) {
                uint32_t hs = (uint32_t)mb[8] | ((uint32_t)mb[9] << 8) |
                              ((uint32_t)mb[10] << 16) | ((uint32_t)mb[11] << 24);
                uint32_t ts = (uint32_t)mb[44] | ((uint32_t)mb[45] << 8) |
                              ((uint32_t)mb[46] << 16) | ((uint32_t)mb[47] << 24);
                uint32_t eo = (uint32_t)mb[92] | ((uint32_t)mb[93] << 8) |
                              ((uint32_t)mb[94] << 16) | ((uint32_t)mb[95] << 24);
                memcpy(mb + hs + eo + 24U + 12U, mb + hs + eo + 12U, 8U);
                rec_sha256_oneshot(mb + hs, ts, mb + 48U);
                memset(mb + 12U, 0, 32U);
                rec_sha256_oneshot(mb, hs, mb + 12U);
                ssize_t pw = pwrite(kfd, mb, 65536U, 4096 + 8192 + 65536);
                (void)pw;
            }
            free(mb);
            if (kfd >= 0) close(kfd);
            CHECK(rec_lp_parse_super(bak_p, 1U, &bout, lp_err, sizeof(lp_err)) == 0 &&
                  bout.num_partitions == 2U,
                  "liblp falls back to valid backup when primary has valid SHA-256 but extent overlap");
            (void)unlink(bak_p);

            /* Sparse v1.0 uint32_t seen_blks wraparound OOB write blocked in both writers */
            char oob_p[1280], es_p[1280];
            snprintf(oob_p, sizeof(oob_p), "%s/core_oob.bin", td);
            snprintf(es_p, sizeof(es_p), "%s/core_evil.simg", td);
            uint8_t init8k[8192], chk4k[4096];
            memset(init8k, 0xAAU, sizeof(init8k));
            size_t slen = 28U + 12U + 8192U + 12U;
            uint8_t *sp = (uint8_t *)calloc(1U, slen);
            int tfd = open(oob_p, O_RDWR | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
            int sfd = open(es_p, O_RDWR | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
            if (sp && tfd >= 0 && sfd >= 0) {
                uint32_t magic = FB_SPARSE_HEADER_MAGIC;
                memcpy(sp + 0, &magic, 4U);
                sp[4] = 1U; sp[8] = 28U; sp[10] = 12U;
                uint32_t bsz = 4096U, tblks = 1U, tchk = 2U;
                memcpy(sp + 12, &bsz, 4U); memcpy(sp + 16, &tblks, 4U); memcpy(sp + 20, &tchk, 4U);
                uint16_t ct0 = FB_CHUNK_TYPE_RAW, ct1 = FB_CHUNK_TYPE_DONT_CARE;
                uint32_t cb0 = 2U, sz0 = 12U + 8192U, cb1 = 0xFFFFFFFFU, sz1 = 12U;
                memcpy(sp + 28, &ct0, 2U); memcpy(sp + 32, &cb0, 4U); memcpy(sp + 36, &sz0, 4U);
                memset(sp + 40, 0xEEU, 8192U);
                memcpy(sp + 40 + 8192, &ct1, 2U); memcpy(sp + 44 + 8192, &cb1, 4U);
                memcpy(sp + 48 + 8192, &sz1, 4U);
                ssize_t w1 = pwrite(tfd, init8k, sizeof(init8k), 0);
                ssize_t w2 = pwrite(sfd, sp, slen, 0);
                (void)w1; (void)w2;
                uint64_t wr = 0ULL;
                int r_mem = rec_fastbootd_write_image_fd(tfd, 0ULL, 4096ULL, sp, slen, &wr, lp_err, sizeof(lp_err));
                ssize_t r1 = pread(tfd, chk4k, sizeof(chk4k), 4096);
                int r_str = rec_fastbootd_write_sparse_stream_fd(sfd, slen, tfd, 0ULL, 4096ULL, &wr, lp_err, sizeof(lp_err));
                ssize_t r2 = pread(tfd, chk4k, sizeof(chk4k), 4096);
                CHECK(r_mem < 0 && r_str < 0 && r1 == 4096 && r2 == 4096 && chk4k[0] == 0xAAU,
                      "sparse writers block uint32 seen_blks wraparound without OOB neighbor write");
            }
            if (sfd >= 0) close(sfd);
            if (tfd >= 0) close(tfd);
            free(sp);
            (void)unlink(oob_p);
            (void)unlink(es_p);

            /* 1-extent ZERO extent guard (fastbootd + storage_box), traversal, relock, resize-to-0 unlink */
            char map_d[1280], zimg[1280], zsup[1280];
            snprintf(map_d, sizeof(map_d), "%s/core_map", td);
            snprintf(zimg, sizeof(zimg), "%s/core_z.img", td);
            snprintf(zsup, sizeof(zsup), "%s/core_zsup.img", td);
            (void)mkdir(map_d, 0755);
            CHECK(rec_lp_init_empty_super_file(zsup, 4ULL * 1024ULL * 1024ULL, 65536U, 2U) == 0,
                  "init super for ZERO-extent & resize-to-0 guard");
            rec_fastbootd_ctx_t fb3;
            CHECK(rec_fastbootd_init(&fb3, 32768U, "/nonexistent", map_d, zsup) == 0,
                  "init fb3 for security hardening checks");
            fb3.dm_teardown_hook = core_noop_dm_teardown_hook;
            fb3.battery_valid = 1;
            fb3.battery_pct = 80;
            CHECK(rec_fastbootd_handle_cmd(&fb3, "getvar:partition-size:../../../../../../../../../../../../etc/passwd", resp) == -1 &&
                  rec_fastbootd_handle_cmd(&fb3, "FLASHING LOCK", resp) == -2 &&
                  rec_fastbootd_handle_cmd(&fb3, "flashing  lock", resp) == -2 &&
                  rec_fastbootd_handle_cmd(&fb3, "OEM  RELOCK", resp) == -2,
                  "fastbootd blocks getvar traversal and case/whitespace relock commands");
            fb3.pending_dl_expect = 16U;
            fb3.dl_size = fb3.dl_cap;
            CHECK(rec_fastbootd_feed_download(&fb3, init8k, 16U, resp) == -1,
                  "rec_fastbootd_feed_download rejects writes exceeding dl_cap");
            fb3.pending_dl_expect = 0U;
            fb3.dl_size = 0U;

            CHECK(rec_fastbootd_handle_cmd(&fb3, "create-logical-partition:vendor_b:16384", resp) == 0,
                  "create vendor_b for resize-to-0 & ZERO tests");
            char mlink[1400];
            snprintf(mlink, sizeof(mlink), "%s/vendor_b", map_d);
            int mfd = open(mlink, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
            if (mfd >= 0) close(mfd);
            struct stat mst;
            CHECK(rec_fastbootd_handle_cmd(&fb3, "resize-logical-partition:vendor_b:0", resp) == 0 &&
                  lstat(mlink, &mst) != 0,
                  "resize-logical-partition to 0 removes stale mapper symlink immediately");

            CHECK(rec_fastbootd_handle_cmd(&fb3, "resize-logical-partition:vendor_b:16384", resp) == 0,
                  "resize vendor_b back to 16 KiB");
            int vi = rec_lp_find_partition(&fb3.lp_meta, "vendor_b");
            fb3.lp_meta.extents[fb3.lp_meta.partitions[vi].first_extent_index].target_type = LP_TARGET_TYPE_ZERO;
            fb3.lp_meta.extents[fb3.lp_meta.partitions[vi].first_extent_index].target_data = 0ULL;
            CHECK(rec_lp_write_super_slot(zsup, 1U, &fb3.lp_meta, lp_err, sizeof(lp_err)) == 0,
                  "persist 1-extent ZERO partition");
            uint8_t zpay[16384];
            memset(zpay, 0xDEU, sizeof(zpay));
            int zfd = open(zimg, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
            if (zfd >= 0) { ssize_t zw = write(zfd, zpay, sizeof(zpay)); (void)zw; close(zfd); }
            (void)rec_fastbootd_handle_cmd(&fb3, "download:00004000", resp);
            (void)rec_fastbootd_feed_download(&fb3, zpay, sizeof(zpay), resp);
            char sha_hex[65]; uint64_t sb_wr = 0ULL;
            rec_lp_metadata_t zchk;
            CHECK(rec_fastbootd_handle_cmd(&fb3, "flash:vendor_b", resp) < 0 &&
                  rec_storage_flash_image_ex(zimg, "vendor_b", 0, "/nonexistent", map_d, zsup,
                                             sha_hex, &sb_wr, lp_err, sizeof(lp_err)) < 0 &&
                  rec_lp_parse_super(zsup, 1U, &zchk, lp_err, sizeof(lp_err)) == 0,
                  "1-extent LP_TARGET_TYPE_ZERO refused by fastbootd & storage_box without wiping super");
            rec_fastbootd_free(&fb3);

            /* Multi-extent direct-to-super RAW write via rec_storage_flash_image_ex (no mapper) */
            CHECK(rec_storage_flash_image_ex(zimg, "system_b", 1, "/nonexistent", map_d, super_p,
                                             sha_hex, &sb_wr, lp_err, sizeof(lp_err)) == 0 &&
                  sb_wr == sizeof(zpay) && strlen(sha_hex) == 64U,
                  "rec_storage_flash_image_ex handles multi-extent direct-to-super RAW write");
            (void)unlink(zimg);
            (void)unlink(zsup);
            (void)rmdir(map_d);
        }

        int bfd = open(bad_p, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
        if (bfd >= 0) {
            uint8_t junk[4096];
            memset(junk, 0x5A, sizeof(junk));
            ssize_t wr = write(bfd, junk, sizeof(junk));
            (void)wr;
            close(bfd);
        }
        CHECK(rec_lp_parse_super(bad_p, 0U, &lp, lp_err, sizeof(lp_err)) != 0,
              "liblp rejects corrupt non-magic super image");
        (void)unlink(super_p);
        (void)unlink(bad_p);
    }

    /* HDC Sideload */
    char sl_p[1280];
    snprintf(sl_p, sizeof(sl_p), "%s/core_hdc.bin", td);
    rec_hdc_sideload_t sl;
    CHECK(rec_hdc_sideload_init(&sl, sl_p, 1, noop_hdc_tx, NULL) == 0 && sl.log_buf[0] == '\0',
          "hdc sideload init starts with clean empty log_buf");
    uint8_t ffs_desc[512];
    CHECK(rec_hdc_build_ffs_descriptors(ffs_desc, sizeof(ffs_desc)) > 0U,
          "hdc sideload generates FFS descriptors");
    rec_hdc_sideload_close(&sl);
    (void)unlink(sl_p);

    /* OTA partition safety policy (dual-slot a/b + hard L2/boot_logo/calibration blocklist) */
    CHECK(ota_is_partition_blacklisted("xloader_a") == 1 &&
          ota_is_partition_blacklisted("bl2_a") == 1 &&
          ota_is_partition_blacklisted("bl31_b") == 1 &&
          ota_is_partition_blacklisted("uefi_b") == 1 &&
          ota_is_partition_blacklisted("xrse_a") == 1 &&
          ota_is_partition_blacklisted("xhee_b") == 1 &&
          ota_is_partition_blacklisted("xspm_a") == 1 &&
          ota_is_partition_blacklisted("xsps_b") == 1 &&
          ota_is_partition_blacklisted("boot_logo") == 1 &&
          ota_is_partition_blacklisted("boot_logo_a") == 1 &&
          ota_is_partition_blacklisted("BOOT_LOGO_B") == 1 &&
          ota_is_partition_blacklisted("rpmb") == 1 &&
          ota_is_partition_blacklisted("persist") == 1 &&
          ota_is_partition_blacklisted("modem_a") == 1 &&
          ota_is_partition_blacklisted("nvdata") == 1 &&
          ota_is_partition_blacklisted("nvcfg") == 1 &&
          ota_is_partition_blacklisted("protect_f") == 1 &&
          ota_is_partition_blacklisted("protect_s") == 1 &&
          ota_is_partition_blacklisted("sap_a") == 1 &&
          ota_is_partition_blacklisted("mcf_ota_b") == 1 &&
          ota_is_partition_blacklisted("frp") == 1 &&
          ota_is_partition_blacklisted("devinfo") == 1,
          "OTA blacklists all critical L2, boot_logo, RPMB, and calibration partitions");
    CHECK(ota_is_partition_allowed("system_a") == 1 &&
          ota_is_partition_allowed("system_b") == 1 &&
          ota_is_partition_allowed("vendor_dlkm_a") == 1 &&
          ota_is_partition_allowed("odm_dlkm_a") == 1 &&
          ota_is_partition_allowed("boot_a") == 1 &&
          ota_is_partition_allowed("recovery_a") == 1 &&
          ota_is_partition_allowed("super") == 1 &&
          ota_is_partition_allowed("super_a") == 0 &&
          ota_is_partition_allowed("boot_logo_a") == 0 &&
          ota_is_partition_allowed("system_a_b") == 0,
          "OTA allows legal dual-slot a/b targets and blocks invalid suffixes");
    CHECK(ota_validate_target_slot("a") == 0 && ota_validate_target_slot("_a") == 0 &&
          ota_validate_target_slot("b") == 0 && ota_validate_target_slot("_b") == 0,
          "OTA accepts valid a/b target slots");
    CHECK(ota_validate_target_slot("../etc") != 0 && ota_validate_target_slot("_c") != 0,
          "OTA rejects invalid and path traversal target slots");
    {
        char oerr[128] = {0};
        CHECK(ota_validate_sota_target("vendor_boot_a", "/dev/block/by-name/vendor_boot_a",
                                       DSOT_KIND_VENDOR_BOOT_B, oerr, sizeof(oerr)) == 0 &&
              ota_validate_sota_target("boot_a", "/dev/block/by-name/boot_a",
                                       DSOT_KIND_BOOT_CHAIN_B, oerr, sizeof(oerr)) == 0 &&
              ota_validate_sota_target("system_a", "/dev/block/mapper/system_a",
                                       DSOT_KIND_SUPER_B_LOG, oerr, sizeof(oerr)) == 0 &&
              ota_validate_sota_target("odm_dlkm_a", "/dev/block/mapper/odm_dlkm_a",
                                       DSOT_KIND_SUPER_B_LOG, oerr, sizeof(oerr)) == 0 &&
              ota_validate_sota_target("boot_logo_a", "/dev/block/by-name/boot_logo_a",
                                       DSOT_KIND_BOOT_CHAIN_B, oerr, sizeof(oerr)) != 0 &&
              ota_validate_sota_target("xloader_a", "/dev/block/by-name/xloader_a",
                                       DSOT_KIND_BOOT_CHAIN_B, oerr, sizeof(oerr)) != 0,
              "OTA DSOT target validator permits safe a/b and blocks boot_logo/L2");
    }
    CHECK(REC_UI_HOME_ITEMS == 12, "REC_UI_HOME_ITEMS remains 12 without drift");
    CHECK(REC_ACT_EXECUTE_WIPE_F2FS == 35, "REC_ACT_EXECUTE_WIPE_F2FS preserves action enum value 35");

    /* Storage box allowlist, bilingual status, empty log tail */
    char mcmd[512], mopts[512];
    CHECK(rec_storage_build_f2fs_spec("/dev/block/by-name/metadata", mcmd, sizeof(mcmd), mopts, sizeof(mopts)) == -2 &&
          rec_storage_build_f2fs_spec("/dev/block/by-name/super", mcmd, sizeof(mcmd), mopts, sizeof(mopts)) == -2 &&
          rec_storage_build_f2fs_spec("/dev/block/../by-name/userdata", mcmd, sizeof(mcmd), mopts, sizeof(mopts)) == -2,
          "build_f2fs_spec enforces strict userdata allowlist and rejects dotdot");

    char st_zh[192] = {0}, st_en[192] = {0};
    rec_wipe_yes_sm_t sm;
    rec_wipe_yes_reset(&sm);
    rec_i18n_set_active_lang(REC_LANG_ZH);
    int rc_zh = rec_storage_format_userdata_f2fs("/dev/block/by-name/userdata", NULL, NULL, &sm, 0, st_zh, sizeof(st_zh));
    rec_i18n_set_active_lang(REC_LANG_EN);
    int rc_en = rec_storage_format_userdata_f2fs("/dev/block/by-name/userdata", NULL, NULL, &sm, 0, st_en, sizeof(st_en));
    CHECK(rc_zh == -1 && rc_en == -1 &&
          has_cjk_utf8(st_zh) && !has_cjk_utf8(st_en) && strstr(st_en, "yes") != NULL,
          "format userdata refusal localizes dynamically for ZH and EN");
    CHECK(rec_storage_format_userdata_f2fs("/dev/block/by-name/metadata", NULL, NULL, NULL, 1, st_en, sizeof(st_en)) == -2 &&
          rec_storage_format_userdata_f2fs("/dev/block/../by-name/userdata", NULL, NULL, NULL, 1, st_en, sizeof(st_en)) == -2,
          "rec_storage_format_userdata_f2fs blocks non-userdata and dotdot targets in auto_bcb_wipe");

    /* Verify rec_storage_format_userdata_f2fs success paths & exact mkfs.f2fs arg invariants */
    {
        char udata[1280], mkfs_b[1280], mkfs_nob[1280], arg_log[1280];
        char script_buf[1600], logged_args[2048];
        snprintf(udata, sizeof(udata), "%s/mock_core_userdata.blk", td);
        snprintf(mkfs_b, sizeof(mkfs_b), "%s/mock_core_mkfs_b.sh", td);
        snprintf(mkfs_nob, sizeof(mkfs_nob), "%s/mock_core_mkfs_nob.sh", td);
        snprintf(arg_log, sizeof(arg_log), "%s/mock_core_mkfs_args.log", td);

        CHECK(write_text_file_mode(udata, "MOCK_USERDATA", 0644) == 0,
              "create mock userdata target for standalone format test");
        snprintf(script_buf, sizeof(script_buf),
                 "#!/bin/sh\nif [ \"$1\" = \"-h\" ]; then echo \"  -b blksize\"; exit 1; fi\n"
                 "echo \"$*\" > \"%s\"\nexit 0\n", arg_log);
        CHECK(write_text_file_mode(mkfs_b, script_buf, 0755) == 0,
              "create mock mkfs.f2fs (-b) script");
        snprintf(script_buf, sizeof(script_buf),
                 "#!/bin/sh\nif [ \"$1\" = \"-h\" ]; then echo \"  -w wanted\"; exit 1; fi\n"
                 "for a in \"$@\"; do if [ \"$a\" = \"-b\" ]; then exit 22; fi; done\n"
                 "echo \"$*\" > \"%s\"\nexit 0\n", arg_log);
        CHECK(write_text_file_mode(mkfs_nob, script_buf, 0755) == 0,
              "create mock mkfs.f2fs (non--b) script");

        rec_wipe_yes_reset(&sm);
        (void)rec_wipe_yes_push_char(&sm, 'y');
        (void)rec_wipe_yes_push_char(&sm, 'e');
        (void)rec_wipe_yes_push_char(&sm, 's');
        rec_i18n_set_active_lang(REC_LANG_ZH);
        st_zh[0] = '\0';
        int rc_ok_b = rec_storage_format_userdata_f2fs(udata, NULL, mkfs_b, &sm, 0, st_zh, sizeof(st_zh));
        int rd_b = read_text_file_buf(arg_log, logged_args, sizeof(logged_args));
        CHECK(rc_ok_b == 0 && rd_b == 0 &&
              strcmp(st_zh, rec_tr(REC_LANG_ZH, REC_STR_STG_FMT_DONE)) == 0 &&
              strstr(st_zh, "F2FS") != NULL && !has_ambiguous_f2fs_ver_tag(st_zh) &&
              strstr(logged_args, "-f -g android -b 4096 -w 4096 -s 1 ") != NULL &&
              strstr(logged_args, "-O extra_attr,inode_checksum,sb_checksum,project_quota,verity,casefold,encrypt") != NULL &&
              strstr(logged_args, "-C utf8 -E db,db-wal,db-shm") != NULL &&
              strstr(logged_args, "compression") == NULL &&
              strstr(logged_args, udata) != NULL,
              "rec_storage_format_userdata_f2fs preserves exact mkfs.f2fs -b 4096 zero-compress args and ZH status");

        rec_i18n_set_active_lang(REC_LANG_EN);
        st_en[0] = '\0';
        int rc_ok_nob = rec_storage_format_userdata_f2fs(udata, NULL, mkfs_nob, NULL, 1, st_en, sizeof(st_en));
        int rd_nob = read_text_file_buf(arg_log, logged_args, sizeof(logged_args));
        CHECK(rc_ok_nob == 0 && rd_nob == 0 &&
              strcmp(st_en, rec_tr(REC_LANG_EN, REC_STR_STG_FMT_DONE)) == 0 &&
              strstr(st_en, "F2FS") != NULL && !has_ambiguous_f2fs_ver_tag(st_en) &&
              strstr(logged_args, "-b 4096") == NULL &&
              strstr(logged_args, "-f -g android -w 4096 -s 1 ") != NULL &&
              strstr(logged_args, "-O extra_attr,inode_checksum,sb_checksum,project_quota,verity,casefold,encrypt") != NULL &&
              strstr(logged_args, "-C utf8 -E db,db-wal,db-shm") != NULL &&
              strstr(logged_args, "compression") == NULL &&
              strstr(logged_args, udata) != NULL,
              "rec_storage_format_userdata_f2fs preserves exact non--b auto_bcb_wipe args and EN status");

        (void)unlink(arg_log);
        (void)unlink(mkfs_nob);
        (void)unlink(mkfs_b);
        (void)unlink(udata);
        rec_i18n_set_active_lang(REC_LANG_ZH);
    }

    char empty_dir[1280], log_zh[256] = {0}, log_en[256] = {0};
    snprintf(empty_dir, sizeof(empty_dir), "%s/empty_logs", td);
    (void)mkdir(empty_dir, 0755);
    rec_i18n_set_active_lang(REC_LANG_ZH);
    (void)rec_storage_read_log_tail(empty_dir, 1, log_zh, sizeof(log_zh));
    rec_i18n_set_active_lang(REC_LANG_EN);
    (void)rec_storage_read_log_tail(empty_dir, 1, log_en, sizeof(log_en));
    CHECK(has_cjk_utf8(log_zh) && !has_cjk_utf8(log_en) && strstr(log_en, "No crash logs") != NULL,
          "empty log tail localizes cleanly without pstore jargon");
    rec_i18n_set_active_lang(REC_LANG_ZH);
    (void)rmdir(empty_dir);

    /* File manager copy/rename/delete without recursive-remove */
    rec_file_mgr_t fm;
    rec_fm_init(&fm);
    CHECK(fm.current_dir[0] == '/', "file manager current_dir initialized");
    char f1[1280], f2[1280], f3[1280];
    snprintf(f1, sizeof(f1), "%s/fm_src.txt", td);
    snprintf(f2, sizeof(f2), "%s/fm_dst.txt", td);
    int fd = open(f1, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    CHECK(fd >= 0, "create temp file for file manager test");
    if (fd >= 0) {
        ssize_t wr = write(fd, "paeonia", 7U);
        (void)wr;
        close(fd);
    }
    CHECK(rec_fm_copy_file(f1, f2) == 0, "file manager copies file");
    CHECK(rec_fm_rename_in_dir(f2, "fm_ren.txt", f3, sizeof(f3)) == 0, "file manager renames file");
    CHECK(rec_fm_delete_entry(f1) == 0 && rec_fm_delete_entry(f3) == 0, "file manager deletes files");
    CHECK(rec_fm_classify_flashable("boot_b.img") == 1 &&
          rec_fm_classify_flashable("update.sota") == 2 &&
          rec_fm_classify_flashable("notes.txt") == 0,
          "file manager classifies flashable extensions");
}

static void put_le16_ut(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)(v & 0xFFU);
    p[1] = (uint8_t)((v >> 8) & 0xFFU);
}

static void put_le32_ut(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v & 0xFFU);
    p[1] = (uint8_t)((v >> 8) & 0xFFU);
    p[2] = (uint8_t)((v >> 16) & 0xFFU);
    p[3] = (uint8_t)((v >> 24) & 0xFFU);
}

static void put_le64_ut(uint8_t *p, uint64_t v) {
    put_le32_ut(p, (uint32_t)(v & 0xFFFFFFFFULL));
    put_le32_ut(p + 4, (uint32_t)(v >> 32));
}

static uint64_t part_max_end_sector(const rec_lp_metadata_t *m, const char *name) {
    int idx = rec_lp_find_partition(m, name);
    if (idx < 0) return 0ULL;
    const rec_lp_partition_t *pt = &m->partitions[idx];
    uint64_t mx = 0ULL;
    for (uint32_t k = 0U; k < pt->num_extents; ++k) {
        const rec_lp_extent_t *ex = &m->extents[pt->first_extent_index + k];
        if (ex->target_type == LP_TARGET_TYPE_LINEAR && ex->num_sectors > 0ULL) {
            uint64_t end = ex->target_data + ex->num_sectors;
            if (end > mx) mx = end;
        }
    }
    return mx;
}

static uint64_t part_min_start_sector(const rec_lp_metadata_t *m, const char *name) {
    int idx = rec_lp_find_partition(m, name);
    if (idx < 0) return UINT64_MAX;
    const rec_lp_partition_t *pt = &m->partitions[idx];
    uint64_t mn = UINT64_MAX;
    for (uint32_t k = 0U; k < pt->num_extents; ++k) {
        const rec_lp_extent_t *ex = &m->extents[pt->first_extent_index + k];
        if (ex->target_type == LP_TARGET_TYPE_LINEAR && ex->num_sectors > 0ULL) {
            if (ex->target_data < mn) mn = ex->target_data;
        }
    }
    return mn;
}

static void test_cross_slot_and_sparse_safety(const char *td) {
    char err[160] = "";
    char resp[FB_RESP_CAP] = "";

    /* 1. Single-slot super (slot_count == 1): zero false-reject on create/resize/flash */
    {
        char s1_p[1280];
        snprintf(s1_p, sizeof(s1_p), "%s/cs_single_super.img", td);
        CHECK(rec_lp_init_empty_super_file(s1_p, 8ULL * 1024ULL * 1024ULL, 65536U, 1U) == 0,
              "cross-slot: init 1-slot super image");
        rec_lp_metadata_t *peers = NULL;
        uint32_t peer_cnt = 99U, skipped = 99U;
        uint32_t pslots[REC_LP_MAX_SLOTS];
        CHECK(rec_lp_load_peer_slots(s1_p, 0U, &peers, &peer_cnt, pslots, &skipped, err, sizeof(err)) == 0 &&
              peers == NULL && peer_cnt == 0U && skipped == 0U,
              "cross-slot: 1-slot super reports zero peer slots without error");

        rec_fastbootd_ctx_t fb1;
        CHECK(rec_fastbootd_init(&fb1, 16384U, "/nonexistent", "/nonexistent", NULL) == 0 &&
              rec_fastbootd_attach_super(&fb1, s1_p, 0U) == 0,
              "cross-slot: fastbootd attaches 1-slot super slot 0");
        fb1.battery_valid = 1;
        fb1.battery_pct = 80;
        snprintf(fb1.current_slot, sizeof(fb1.current_slot), "a");
        CHECK(rec_fastbootd_handle_cmd(&fb1, "create-logical-partition:vendor_a:65536", resp) == 0 &&
              strcmp(resp, "OKAY") == 0 &&
              rec_fastbootd_handle_cmd(&fb1, "resize-logical-partition:vendor_a:131072", resp) == 0 &&
              strcmp(resp, "OKAY") == 0,
              "cross-slot: 1-slot super permits create and resize with zero false reject");
        uint8_t pay4k[4096];
        memset(pay4k, 0x3AU, sizeof(pay4k));
        (void)rec_fastbootd_handle_cmd(&fb1, "download:00001000", resp);
        (void)rec_fastbootd_feed_download(&fb1, pay4k, sizeof(pay4k), resp);
        CHECK(rec_fastbootd_handle_cmd(&fb1, "flash:vendor_a", resp) == 0 &&
              strcmp(resp, "OKAY") == 0,
              "cross-slot: 1-slot super permits flash without false reject");
        rec_fastbootd_free(&fb1);
        (void)unlink(s1_p);
    }

    /* 2. Dual-slot disjoint allocation + independent resize avoids peer slot B completely */
    {
        char s2_p[1280];
        snprintf(s2_p, sizeof(s2_p), "%s/cs_disjoint_super.img", td);
        CHECK(rec_lp_init_empty_super_file(s2_p, 16ULL * 1024ULL * 1024ULL, 65536U, 2U) == 0,
              "cross-slot: init 16 MiB dual-slot super for disjoint allocation");
        rec_lp_metadata_t slot1;
        CHECK(rec_lp_parse_super(s2_p, 1U, &slot1, err, sizeof(err)) == 0 &&
              rec_lp_create_partition(&slot1, "system_b", 2ULL * 1024ULL * 1024ULL, err, sizeof(err)) == 0 &&
              rec_lp_create_partition(&slot1, "vendor_b", 2ULL * 1024ULL * 1024ULL, err, sizeof(err)) == 0 &&
              rec_lp_write_super_slot(s2_p, 1U, &slot1, err, sizeof(err)) == 0,
              "cross-slot: populate slot 1 (system_b + vendor_b)");

        /* Seed canary bytes in slot 1 vendor_b */
        uint64_t vb_start_sec = part_min_start_sector(&slot1, "vendor_b");
        uint64_t b_max_end = part_max_end_sector(&slot1, "vendor_b");
        uint8_t can_b[4096], rd_b[4096];
        memset(can_b, 0xB7U, sizeof(can_b));
        int sfd = open(s2_p, O_RDWR | O_CLOEXEC);
        if (sfd >= 0) {
            ssize_t w = pwrite(sfd, can_b, sizeof(can_b), (off_t)(vb_start_sec * LP_SECTOR_BYTES));
            (void)w;
            close(sfd);
        }

        rec_fastbootd_ctx_t fb0;
        CHECK(rec_fastbootd_init(&fb0, 16384U, "/nonexistent", "/nonexistent", NULL) == 0 &&
              rec_fastbootd_attach_super(&fb0, s2_p, 0U) == 0,
              "cross-slot: fastbootd attaches slot 0");
        fb0.battery_valid = 1;
        fb0.battery_pct = 80;
        snprintf(fb0.current_slot, sizeof(fb0.current_slot), "a");
        CHECK(rec_fastbootd_handle_cmd(&fb0, "create-logical-partition:system_a:1048576", resp) == 0 &&
              rec_fastbootd_handle_cmd(&fb0, "create-logical-partition:vendor_a:1048576", resp) == 0,
              "cross-slot: slot 0 creates system_a + vendor_a via cross-slot aware allocator");
        uint64_t sa_start = part_min_start_sector(&fb0.lp_meta, "system_a");
        uint64_t va_start = part_min_start_sector(&fb0.lp_meta, "vendor_a");
        CHECK(sa_start >= b_max_end && va_start >= b_max_end &&
              lp_check_cross_slot_overlap(&fb0.lp_meta, "system_a", &slot1, 1U, NULL, NULL, err, sizeof(err)) == 0 &&
              lp_check_cross_slot_overlap(&fb0.lp_meta, "vendor_a", &slot1, 1U, NULL, NULL, err, sizeof(err)) == 0,
              "cross-slot: newly created slot 0 partitions placed strictly past slot 1 extents");

        /* Grow independent vendor_a to 2 MiB: must still avoid all slot 1 sectors */
        CHECK(rec_fastbootd_handle_cmd(&fb0, "resize-logical-partition:vendor_a:2097152", resp) == 0 &&
              part_min_start_sector(&fb0.lp_meta, "vendor_a") >= b_max_end &&
              lp_check_cross_slot_overlap(&fb0.lp_meta, "vendor_a", &slot1, 1U, NULL, NULL, err, sizeof(err)) == 0,
              "cross-slot: independent vendor_a resize stays strictly disjoint from slot 1");

        /* Flash vendor_a and verify slot 1 vendor_b canary is bit-identical */
        uint8_t pay_a[4096];
        memset(pay_a, 0xA4U, sizeof(pay_a));
        (void)rec_fastbootd_handle_cmd(&fb0, "download:00001000", resp);
        (void)rec_fastbootd_feed_download(&fb0, pay_a, sizeof(pay_a), resp);
        CHECK(rec_fastbootd_handle_cmd(&fb0, "flash:vendor_a", resp) == 0 && strcmp(resp, "OKAY") == 0,
              "cross-slot: disjoint vendor_a flash succeeds");
        sfd = open(s2_p, O_RDONLY | O_CLOEXEC);
        ssize_t rb = (sfd >= 0) ? pread(sfd, rd_b, sizeof(rd_b), (off_t)(vb_start_sec * LP_SECTOR_BYTES)) : -1;
        if (sfd >= 0) close(sfd);
        CHECK(rb == (ssize_t)sizeof(rd_b) && memcmp(rd_b, can_b, sizeof(can_b)) == 0,
              "cross-slot: slot 1 vendor_b canary remains untouched after slot 0 flash");
        rec_fastbootd_free(&fb0);
        (void)unlink(s2_p);
    }

    /* 3 & 4. Factory shared-sector dual-slot layout:
     *        - Direct flash / resize / storage_box write Fail-Closed (blocks clobbering vendor_b!)
     *        - delete-logical-partition + create-logical-partition auto-places vendor_a in free tail
     *        - Subsequent flash writes tail cleanly while vendor_b canary survives bit-for-bit! */
    {
        char sh_p[1280], map_d[1280], img_p[1280], mock_map[1400];
        snprintf(sh_p, sizeof(sh_p), "%s/cs_shared_super.img", td);
        snprintf(map_d, sizeof(map_d), "%s/cs_map", td);
        snprintf(img_p, sizeof(img_p), "%s/cs_va.img", td);
        snprintf(mock_map, sizeof(mock_map), "%s/vendor_a", map_d);
        (void)mkdir(map_d, 0755);

        CHECK(rec_lp_init_empty_super_file(sh_p, 16ULL * 1024ULL * 1024ULL, 65536U, 2U) == 0,
              "cross-slot: init 16 MiB shared dual-slot super");
        rec_lp_metadata_t m0, m1;
        CHECK(rec_lp_parse_super(sh_p, 0U, &m0, err, sizeof(err)) == 0 &&
              rec_lp_create_partition(&m0, "system_a", 2ULL * 1024ULL * 1024ULL, err, sizeof(err)) == 0 &&
              rec_lp_create_partition(&m0, "vendor_a", 2ULL * 1024ULL * 1024ULL, err, sizeof(err)) == 0 &&
              rec_lp_write_super_slot(sh_p, 0U, &m0, err, sizeof(err)) == 0 &&
              rec_lp_parse_super(sh_p, 1U, &m1, err, sizeof(err)) == 0 &&
              rec_lp_create_partition(&m1, "system_b", 2ULL * 1024ULL * 1024ULL, err, sizeof(err)) == 0 &&
              rec_lp_create_partition(&m1, "vendor_b", 2ULL * 1024ULL * 1024ULL, err, sizeof(err)) == 0 &&
              rec_lp_write_super_slot(sh_p, 1U, &m1, err, sizeof(err)) == 0,
              "cross-slot: construct factory shared-sector slot 0 (_a) & slot 1 (_b)");

        /* Confirm exact overlap via pure lp_check_cross_slot_overlap() */
        uint32_t slot1_id = 1U;
        rec_lp_overlap_info_t ov;
        int ov_rc = lp_check_cross_slot_overlap(&m0, "vendor_a", &m1, 1U, &slot1_id,
                                                &ov, err, sizeof(err));
        uint64_t vb_start = part_min_start_sector(&m1, "vendor_b");
        uint64_t vb_end = part_max_end_sector(&m1, "vendor_b");
        CHECK(ov_rc == 1 && ov.peer_slot_idx == 1U && strcmp(ov.peer_part_name, "vendor_b") == 0 &&
              ov.overlap_start_sector == vb_start && ov.overlap_num_sectors == (vb_end - vb_start),
              "cross-slot: pure lp_check_cross_slot_overlap detects exact vendor_a <-> slot1:vendor_b overlap");

        /* Write vendor_b canary in super and create a decoy mapper_dir/vendor_a node */
        uint8_t can_vb[4096], pay_new[4096], rd_chk[4096];
        memset(can_vb, 0xE1U, sizeof(can_vb));
        memset(pay_new, 0x5CU, sizeof(pay_new));
        int sfd = open(sh_p, O_RDWR | O_CLOEXEC);
        if (sfd >= 0) {
            ssize_t w = pwrite(sfd, can_vb, sizeof(can_vb), (off_t)(vb_start * LP_SECTOR_BYTES));
            (void)w;
            close(sfd);
        }
        int ifd = open(img_p, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
        if (ifd >= 0) { ssize_t w = write(ifd, pay_new, sizeof(pay_new)); (void)w; close(ifd); }
        int mfd = open(mock_map, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
        if (mfd >= 0) { ssize_t w = write(mfd, can_vb, sizeof(can_vb)); (void)w; close(mfd); }

        rec_fastbootd_ctx_t fb;
        CHECK(rec_fastbootd_init(&fb, 16384U, "/nonexistent", map_d, NULL) == 0 &&
              rec_fastbootd_attach_super(&fb, sh_p, 0U) == 0,
              "cross-slot: attach fastbootd to shared super slot 0");
        fb.battery_valid = 1;
        fb.battery_pct = 80;
        snprintf(fb.current_slot, sizeof(fb.current_slot), "a");
        (void)rec_fastbootd_handle_cmd(&fb, "download:00001000", resp);
        (void)rec_fastbootd_feed_download(&fb, pay_new, sizeof(pay_new), resp);

        /* Direct flash:vendor_a MUST Fail-Closed even when mapper_dir/vendor_a exists! */
        uint32_t blk_before = fb.flash_blocked_count;
        int frc = rec_fastbootd_handle_cmd(&fb, "flash:vendor_a", resp);
        CHECK(frc == -7 && strstr(resp, "Cross-slot overlap") != NULL &&
              fb.flash_blocked_count == blk_before + 1U,
              "cross-slot: fastbootd flash:vendor_a Fail-Closed blocks shared-sector clobber");

        /* Direct resize-logical-partition:vendor_a (nonzero) MUST Fail-Closed without mutating lp_meta */
        rec_lp_metadata_t snap0 = fb.lp_meta;
        int rrc = rec_fastbootd_handle_cmd(&fb, "resize-logical-partition:vendor_a:1048576", resp);
        CHECK(rrc == -7 && strstr(resp, "Cross-slot overlap") != NULL &&
              memcmp(&fb.lp_meta, &snap0, sizeof(snap0)) == 0,
              "cross-slot: fastbootd resize:vendor_a Fail-Closed on shared sectors");

        /* rec_storage_flash_image_ex MUST also Fail-Closed on shared vendor_a (even with mapper node) */
        char sb_sha[65] = "";
        uint64_t sb_wr = 0ULL;
        CHECK(rec_storage_flash_image_ex(img_p, "vendor_a", 0, "/nonexistent", map_d, sh_p,
                                         sb_sha, &sb_wr, err, sizeof(err)) == -2 &&
              strstr(err, "Cross-slot overlap") != NULL,
              "cross-slot: rec_storage_flash_image_ex blocks shared vendor_a write");

        /* Verify both super vendor_b and decoy mapper file remain 100% untouched */
        sfd = open(sh_p, O_RDONLY | O_CLOEXEC);
        ssize_t r1 = (sfd >= 0) ? pread(sfd, rd_chk, sizeof(rd_chk), (off_t)(vb_start * LP_SECTOR_BYTES)) : -1;
        if (sfd >= 0) close(sfd);
        CHECK(r1 == (ssize_t)sizeof(rd_chk) && memcmp(rd_chk, can_vb, sizeof(can_vb)) == 0,
              "cross-slot: vendor_b canary untouched after blocked flash/resize/storage_box");
        (void)unlink(mock_map);

        /* Now execute delete-logical-partition:vendor_a + create-logical-partition:vendor_a:1048576
         * while system_a STILL shares sectors with system_b (verifies union-merge handles shared peers!). */
        CHECK(rec_fastbootd_handle_cmd(&fb, "delete-logical-partition:vendor_a", resp) == 0 &&
              strcmp(resp, "OKAY") == 0,
              "cross-slot: delete-logical-partition:vendor_a succeeds cleanly");
        /* Oversized create exceeding remaining tail MUST Fail-Closed (cannot steal vendor_b space!) */
        snap0 = fb.lp_meta;
        CHECK(rec_fastbootd_handle_cmd(&fb, "create-logical-partition:vendor_a:14680064", resp) == -2 &&
              memcmp(&fb.lp_meta, &snap0, sizeof(snap0)) == 0,
              "cross-slot: oversized create fails closed rather than stealing slot 1 space");

        CHECK(rec_fastbootd_handle_cmd(&fb, "create-logical-partition:vendor_a:1048576", resp) == 0 &&
              strcmp(resp, "OKAY") == 0,
              "cross-slot: create-logical-partition:vendor_a auto-places in free tail");
        uint64_t va_new_start = part_min_start_sector(&fb.lp_meta, "vendor_a");
        CHECK(va_new_start >= vb_end &&
              rec_lp_check_super_cross_slot_overlap(sh_p, 0U, &fb.lp_meta, "vendor_a",
                                                    &ov, NULL, err, sizeof(err)) == 0,
              "cross-slot: recreated vendor_a sits strictly in non-overlapping free tail");

        /* Now flash:vendor_a succeeds, writes tail, and vendor_b canary stays bit-identical! */
        (void)rec_fastbootd_handle_cmd(&fb, "download:00001000", resp);
        (void)rec_fastbootd_feed_download(&fb, pay_new, sizeof(pay_new), resp);
        CHECK(rec_fastbootd_handle_cmd(&fb, "flash:vendor_a", resp) == 0 && strcmp(resp, "OKAY") == 0,
              "cross-slot: flash:vendor_a succeeds after delete+create decoupling");

        uint8_t rd_va[4096], rd_vb[4096];
        sfd = open(sh_p, O_RDONLY | O_CLOEXEC);
        ssize_t rva = (sfd >= 0) ? pread(sfd, rd_va, sizeof(rd_va), (off_t)(va_new_start * LP_SECTOR_BYTES)) : -1;
        ssize_t rvb = (sfd >= 0) ? pread(sfd, rd_vb, sizeof(rd_vb), (off_t)(vb_start * LP_SECTOR_BYTES)) : -1;
        if (sfd >= 0) close(sfd);
        CHECK(rva == (ssize_t)sizeof(rd_va) && memcmp(rd_va, pay_new, sizeof(pay_new)) == 0 &&
              rvb == (ssize_t)sizeof(rd_vb) && memcmp(rd_vb, can_vb, sizeof(can_vb)) == 0,
              "cross-slot: flashed vendor_a landed in tail while slot 1 vendor_b remained intact");

        rec_fastbootd_free(&fb);
        (void)unlink(img_p);
        (void)unlink(sh_p);
        (void)rmdir(map_d);
    }

    /* 5. Corrupt/zero-magic peer slot tolerance (3-slot super with zero slot 2 + 2-slot corrupt peer) */
    {
        char s3_p[1280];
        snprintf(s3_p, sizeof(s3_p), "%s/cs_slot3_super.img", td);
        CHECK(rec_lp_init_empty_super_file(s3_p, 12ULL * 1024ULL * 1024ULL, 65536U, 3U) == 0,
              "cross-slot: init 3-slot super (matches real XRING O1 metadata_slot_count=3)");
        rec_lp_metadata_t m0, m1;
        CHECK(rec_lp_parse_super(s3_p, 0U, &m0, err, sizeof(err)) == 0 &&
              rec_lp_create_partition(&m0, "vendor_a", 1048576ULL, err, sizeof(err)) == 0 &&
              rec_lp_write_super_slot(s3_p, 0U, &m0, err, sizeof(err)) == 0 &&
              rec_lp_parse_super(s3_p, 1U, &m1, err, sizeof(err)) == 0 &&
              rec_lp_create_partition(&m1, "vendor_b", 1048576ULL, err, sizeof(err)) == 0 &&
              rec_lp_write_super_slot(s3_p, 1U, &m1, err, sizeof(err)) == 0,
              "cross-slot: seed slot 0 & slot 1 on 3-slot super");

        /* Zero out BOTH primary and backup copies of slot 2 (emulating stock unused slot 2) */
        int sfd = open(s3_p, O_RDWR | O_CLOEXEC);
        uint8_t *z64 = (uint8_t *)calloc(1U, 65536U);
        if (sfd >= 0 && z64) {
            off_t pri2 = 4096 + 8192 + (off_t)65536 * 2;
            off_t bak2 = 4096 + 8192 + (off_t)65536 * 5;
            ssize_t w1 = pwrite(sfd, z64, 65536U, pri2);
            ssize_t w2 = pwrite(sfd, z64, 65536U, bak2);
            (void)w1; (void)w2;
        }
        if (sfd >= 0) close(sfd);

        rec_lp_metadata_t *peers = NULL;
        uint32_t pcnt = 0U, skipped = 0U;
        uint32_t pslots[REC_LP_MAX_SLOTS];
        CHECK(rec_lp_load_peer_slots(s3_p, 0U, &peers, &pcnt, pslots, &skipped, err, sizeof(err)) == 0 &&
              pcnt == 1U && pslots[0] == 1U && skipped == 1U && strstr(err, "warning: skipped 1") != NULL,
              "cross-slot: skips zero-magic slot 2 with warning while loading valid slot 1");
        free(peers);

        /* Overlap against valid slot 1 is still caught despite zero slot 2 */
        rec_lp_overlap_info_t ov;
        CHECK(rec_lp_check_super_cross_slot_overlap(s3_p, 0U, &m0, "vendor_a",
                                                    &ov, &skipped, err, sizeof(err)) == 1 &&
              ov.peer_slot_idx == 1U && skipped == 1U,
              "cross-slot: still blocks overlap with slot 1 when slot 2 is zero-magic");

        /* Corrupt slot 1 primary+backup too -> all peer slots invalid, must NOT false-reject slot 0! */
        sfd = open(s3_p, O_RDWR | O_CLOEXEC);
        if (sfd >= 0 && z64) {
            memset(z64, 0xFF, 65536U);
            off_t pri1 = 4096 + 8192 + (off_t)65536 * 1;
            off_t bak1 = 4096 + 8192 + (off_t)65536 * 4;
            ssize_t w1 = pwrite(sfd, z64, 65536U, pri1);
            ssize_t w2 = pwrite(sfd, z64, 65536U, bak1);
            (void)w1; (void)w2;
        }
        if (sfd >= 0) close(sfd);
        free(z64);

        CHECK(rec_lp_check_super_cross_slot_overlap(s3_p, 0U, &m0, "vendor_a",
                                                    &ov, &skipped, err, sizeof(err)) == 0 &&
              skipped == 2U,
              "cross-slot: corrupt/zero peer slots skipped without false-blocking valid slot 0");

        /* Corrupt geometry (both copies) -> Fail-Closed (< 0) */
        sfd = open(s3_p, O_RDWR | O_CLOEXEC);
        if (sfd >= 0) {
            uint8_t badg[8192];
            memset(badg, 0x55, sizeof(badg));
            ssize_t w = pwrite(sfd, badg, sizeof(badg), 4096);
            (void)w;
            close(sfd);
        }
        CHECK(rec_lp_check_super_cross_slot_overlap(s3_p, 0U, &m0, "vendor_a",
                                                    &ov, &skipped, err, sizeof(err)) < 0,
              "cross-slot: corrupt super geometry fails closed instead of bypassing guard");
        (void)unlink(s3_p);
    }

    /* 6. 64-bit sector overflow, excess partition/extent counts, and >256 multi-slot dynamic occ[] */
    {
        rec_lp_metadata_t cur, peer;
        memset(&cur, 0, sizeof(cur));
        memset(&peer, 0, sizeof(peer));
        cur.metadata_max_size = 65536U;
        cur.metadata_slot_count = 2U;
        cur.logical_block_size = 4096U;
        cur.major_version = 10U;
        cur.minor_version = 2U;
        cur.header_size = 256U;
        cur.first_logical_sector = 2048ULL;
        cur.super_total_bytes = 64ULL * 1024ULL * 1024ULL;
        cur.num_groups = 1U;
        snprintf(cur.groups[0].name, sizeof(cur.groups[0].name), "default");
        cur.num_partitions = 1U;
        snprintf(cur.partitions[0].name, sizeof(cur.partitions[0].name), "vendor_a");
        cur.partitions[0].first_extent_index = 0U;
        cur.partitions[0].num_extents = 1U;
        cur.partitions[0].total_bytes = 16ULL * LP_SECTOR_BYTES;
        cur.num_extents = 1U;
        cur.extents[0].target_type = LP_TARGET_TYPE_LINEAR;
        cur.extents[0].target_data = UINT64_MAX - 8ULL;
        cur.extents[0].num_sectors = 16ULL; /* wraps UINT64_MAX! */
        CHECK(lp_check_cross_slot_overlap(&cur, "vendor_a", &peer, 1U, NULL, NULL, err, sizeof(err)) == -4,
              "cross-slot: rejects 64-bit target extent sector overflow");

        /* Fix target to non-overflowing high-end range [UINT64_MAX-10, UINT64_MAX) */
        cur.extents[0].target_data = UINT64_MAX - 10ULL;
        cur.extents[0].num_sectors = 10ULL;
        peer = cur;
        snprintf(peer.partitions[0].name, sizeof(peer.partitions[0].name), "vendor_b");
        peer.extents[0].target_data = UINT64_MAX - 4ULL;
        peer.extents[0].num_sectors = 8ULL; /* peer wraps UINT64_MAX! */
        CHECK(lp_check_cross_slot_overlap(&cur, "vendor_a", &peer, 1U, NULL, NULL, err, sizeof(err)) == -4,
              "cross-slot: rejects 64-bit peer extent sector overflow");

        /* Valid extreme high-end overlap [UINT64_MAX-5, UINT64_MAX) without overflow */
        peer.extents[0].target_data = UINT64_MAX - 5ULL;
        peer.extents[0].num_sectors = 5ULL;
        rec_lp_overlap_info_t ov;
        CHECK(lp_check_cross_slot_overlap(&cur, "vendor_a", &peer, 1U, NULL, &ov, err, sizeof(err)) == 1 &&
              ov.overlap_start_sector == UINT64_MAX - 5ULL && ov.overlap_num_sectors == 5ULL,
              "cross-slot: exact 64-bit boundary overlap near UINT64_MAX detected without UB");

        /* Excess peer partition/extent counts rejected Fail-Closed */
        rec_lp_metadata_t bad_peer = peer;
        bad_peer.num_partitions = REC_LP_MAX_PARTITIONS + 1U;
        CHECK(lp_check_cross_slot_overlap(&cur, "vendor_a", &bad_peer, 1U, NULL, NULL, err, sizeof(err)) == -2,
              "cross-slot: rejects peer metadata with num_partitions > REC_LP_MAX_PARTITIONS");
        bad_peer = peer;
        bad_peer.num_extents = REC_LP_MAX_EXTENTS + 1U;
        CHECK(lp_check_cross_slot_overlap(&cur, "vendor_a", &bad_peer, 1U, NULL, NULL, err, sizeof(err)) == -2,
              "cross-slot: rejects peer metadata with num_extents > REC_LP_MAX_EXTENTS");

        /* Dynamic occ[] capacity stress test: 4 peer slots * 120 disjoint extents = 480 > 256! */
        rec_lp_metadata_t *many_peers = (rec_lp_metadata_t *)calloc(4U, sizeof(rec_lp_metadata_t));
        rec_lp_metadata_t base_cur;
        memset(&base_cur, 0, sizeof(base_cur));
        base_cur.metadata_max_size = 65536U;
        base_cur.metadata_slot_count = 5U;
        base_cur.logical_block_size = 4096U;
        base_cur.major_version = 10U;
        base_cur.minor_version = 2U;
        base_cur.header_size = 256U;
        base_cur.first_logical_sector = 2048ULL;
        base_cur.super_total_bytes = 64ULL * 1024ULL * 1024ULL;
        base_cur.num_groups = 1U;
        snprintf(base_cur.groups[0].name, sizeof(base_cur.groups[0].name), "default");

        if (many_peers) {
            uint64_t next_sec = 2048ULL;
            for (uint32_t s = 0U; s < 4U; ++s) {
                many_peers[s] = base_cur;
                many_peers[s].num_partitions = 40U;
                many_peers[s].num_extents = 120U;
                for (uint32_t p = 0U; p < 40U; ++p) {
                    rec_lp_partition_t *pt = &many_peers[s].partitions[p];
                    snprintf(pt->name, sizeof(pt->name), "p%u_%u_b", s, p);
                    pt->first_extent_index = p * 3U;
                    pt->num_extents = 3U;
                    pt->total_bytes = 3ULL * 4096ULL;
                    for (uint32_t k = 0U; k < 3U; ++k) {
                        rec_lp_extent_t *ex = &many_peers[s].extents[p * 3U + k];
                        ex->target_type = LP_TARGET_TYPE_LINEAR;
                        ex->target_data = next_sec;
                        ex->num_sectors = 8ULL; /* 4 KiB extent */
                        next_sec += 16ULL;      /* leave 4 KiB gap between extents */
                    }
                }
            }
            /* Request 64 KiB contiguous -> must skip all 480 small 4KiB gaps and land >= next_sec! */
            CHECK(rec_lp_create_partition_ex(&base_cur, "vendor_a", 65536ULL,
                                             many_peers, 4U, err, sizeof(err)) == 0 &&
                  part_min_start_sector(&base_cur, "vendor_a") >= next_sec - 8ULL &&
                  lp_check_cross_slot_overlap(&base_cur, "vendor_a", many_peers, 4U,
                                              NULL, NULL, err, sizeof(err)) == 0,
                  "cross-slot: dynamic occ[] handles 480 (>256) peer extents across 4 slots with zero overflow");

            /* Malformed peer where 64 partitions all alias the same 16 extents (1024 > occ_cap) */
            rec_lp_metadata_t alias_peer = base_cur;
            alias_peer.num_partitions = 64U;
            alias_peer.num_extents = 16U;
            for (uint32_t e = 0U; e < 16U; ++e) {
                alias_peer.extents[e].target_type = LP_TARGET_TYPE_LINEAR;
                alias_peer.extents[e].target_data = 2048ULL + e * 8ULL;
                alias_peer.extents[e].num_sectors = 8ULL;
            }
            for (uint32_t p = 0U; p < 64U; ++p) {
                snprintf(alias_peer.partitions[p].name, sizeof(alias_peer.partitions[p].name), "al%u_b", p);
                alias_peer.partitions[p].first_extent_index = 0U;
                alias_peer.partitions[p].num_extents = 16U;
                alias_peer.partitions[p].total_bytes = 16ULL * 4096ULL;
            }
            rec_lp_metadata_t cur2 = base_cur;
            CHECK(rec_lp_create_partition_ex(&cur2, "system_a", 4096ULL,
                                             &alias_peer, 1U, err, sizeof(err)) == -6,
                  "cross-slot: malformed aliasing peer extents rejected without heap overflow");

            /* Deterministic intra-peer extent aliasing rejected even when cur has >=16 extents */
            rec_lp_metadata_t cur3 = base_cur;
            cur3.num_partitions = 1U;
            snprintf(cur3.partitions[0].name, sizeof(cur3.partitions[0].name), "vendor_a");
            cur3.partitions[0].first_extent_index = 0U;
            cur3.partitions[0].num_extents = 20U;
            cur3.partitions[0].total_bytes = 20ULL * 4096ULL;
            cur3.num_extents = 20U;
            for (uint32_t e = 0U; e < 20U; ++e) {
                cur3.extents[e].target_type = LP_TARGET_TYPE_LINEAR;
                cur3.extents[e].target_data = 2048ULL + e * 8ULL;
                cur3.extents[e].num_sectors = 8ULL;
            }
            rec_lp_metadata_t alias2 = base_cur;
            alias2.num_partitions = 2U;
            alias2.num_extents = 8U;
            for (uint32_t e = 0U; e < 8U; ++e) {
                alias2.extents[e].target_type = LP_TARGET_TYPE_LINEAR;
                alias2.extents[e].target_data = 2048ULL + e * 8ULL;
                alias2.extents[e].num_sectors = 8ULL;
            }
            snprintf(alias2.partitions[0].name, sizeof(alias2.partitions[0].name), "p0_b");
            alias2.partitions[0].first_extent_index = 0U;
            alias2.partitions[0].num_extents = 8U;
            alias2.partitions[0].total_bytes = 8ULL * 4096ULL;
            snprintf(alias2.partitions[1].name, sizeof(alias2.partitions[1].name), "p1_b");
            alias2.partitions[1].first_extent_index = 0U;
            alias2.partitions[1].num_extents = 8U;
            alias2.partitions[1].total_bytes = 8ULL * 4096ULL;
            CHECK(rec_lp_resize_partition_ex(&cur3, "vendor_a", 4096ULL,
                                             &alias2, 1U, err, sizeof(err)) == -6 &&
                  lp_check_cross_slot_overlap(&cur3, "vendor_a", &alias2, 1U,
                                              NULL, NULL, err, sizeof(err)) == -2,
                  "cross-slot: 2-part intra-peer extent aliasing rejected deterministically");
            free(many_peers);
        }
    }

    /* 6b. Adversarial bypass & false-reject regressions:
     *     - fastbootd on slot 1 flashing slot-0 shared vendor_a via mapper_dir
     *     - fastbootd Fail-Closed when super exists on disk but is corrupt (has_lp_meta==0)
     *     - rec_storage_box blocking cross-slot partition residing in non-preferred slot
     *     - rec_storage_box succeeding cleanly on valid 1-slot super containing vendor_b
     *     - SHA-256-verified peer slot with 260 (>256) extents Fail-Closed (-10) instead of skipped
     *     - skipped zero-magic peer slot emits INFO warning in fastbootd */
    {
        char adv_sup[1280], adv_map[1280], adv_va[1400], adv_vb[1400], adv_img[1280], adv_bad[1280];
        snprintf(adv_sup, sizeof(adv_sup), "%s/cs_adv_super.img", td);
        snprintf(adv_map, sizeof(adv_map), "%s/cs_adv_map", td);
        snprintf(adv_va,  sizeof(adv_va),  "%s/vendor_a", adv_map);
        snprintf(adv_vb,  sizeof(adv_vb),  "%s/vendor_b", adv_map);
        snprintf(adv_img, sizeof(adv_img), "%s/cs_adv_pay.img", td);
        snprintf(adv_bad, sizeof(adv_bad), "%s/cs_adv_bad.img", td);
        (void)mkdir(adv_map, 0755);

        uint8_t can4k[4096], pay4k[4096], rd4k[4096];
        memset(can4k, 0xBBU, sizeof(can4k));
        memset(pay4k, 0xAAU, sizeof(pay4k));
        int fd = open(adv_img, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
        if (fd >= 0) { ssize_t w = write(fd, pay4k, sizeof(pay4k)); (void)w; close(fd); }
        fd = open(adv_va, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
        if (fd >= 0) { ssize_t w = write(fd, can4k, sizeof(can4k)); (void)w; close(fd); }
        fd = open(adv_vb, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
        if (fd >= 0) { ssize_t w = write(fd, can4k, sizeof(can4k)); (void)w; close(fd); }

        /* Dual-slot shared super: slot 0 has vendor_a, slot 1 has vendor_b on same sectors */
        CHECK(rec_lp_init_empty_super_file(adv_sup, 16ULL * 1024ULL * 1024ULL, 65536U, 2U) == 0,
              "cross-slot-adv: init shared super");
        rec_lp_metadata_t am0, am1;
        CHECK(rec_lp_parse_super(adv_sup, 0U, &am0, err, sizeof(err)) == 0 &&
              rec_lp_create_partition(&am0, "vendor_a", 1048576ULL, err, sizeof(err)) == 0 &&
              rec_lp_write_super_slot(adv_sup, 0U, &am0, err, sizeof(err)) == 0 &&
              rec_lp_parse_super(adv_sup, 1U, &am1, err, sizeof(err)) == 0 &&
              rec_lp_create_partition(&am1, "vendor_b", 1048576ULL, err, sizeof(err)) == 0 &&
              rec_lp_write_super_slot(adv_sup, 1U, &am1, err, sizeof(err)) == 0,
              "cross-slot-adv: seed slot 0 vendor_a + slot 1 vendor_b shared sectors");

        /* fastbootd attached to slot 1 (_b) MUST STILL block flash:vendor_a through mapper_dir! */
        rec_fastbootd_ctx_t fb_b;
        CHECK(rec_fastbootd_init(&fb_b, 16384U, "/nonexistent", adv_map, NULL) == 0 &&
              rec_fastbootd_attach_super(&fb_b, adv_sup, 1U) == 0,
              "cross-slot-adv: attach fastbootd to slot 1");
        fb_b.battery_valid = 1;
        fb_b.battery_pct = 80;
        (void)rec_fastbootd_handle_cmd(&fb_b, "download:00001000", resp);
        (void)rec_fastbootd_feed_download(&fb_b, pay4k, sizeof(pay4k), resp);
        int frc_cross = rec_fastbootd_handle_cmd(&fb_b, "flash:vendor_a", resp);
        fd = open(adv_va, O_RDONLY | O_CLOEXEC);
        ssize_t rv = (fd >= 0) ? read(fd, rd4k, sizeof(rd4k)) : -1;
        if (fd >= 0) close(fd);
        CHECK(frc_cross == -7 && strstr(resp, "Cross-slot overlap") != NULL &&
              rv == 4096 && memcmp(rd4k, can4k, sizeof(can4k)) == 0,
              "cross-slot-adv: fastbootd on slot 1 blocks flash:vendor_a even when mapper node exists");
        rec_fastbootd_free(&fb_b);

        /* fastbootd with corrupt super on disk (has_lp_meta==0) MUST Fail-Closed on logical flash */
        uint8_t junk16k[16384];
        memset(junk16k, 0x55U, sizeof(junk16k));
        fd = open(adv_bad, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
        if (fd >= 0) { ssize_t w = write(fd, junk16k, sizeof(junk16k)); (void)w; close(fd); }
        rec_fastbootd_ctx_t fb_cor;
        CHECK(rec_fastbootd_init(&fb_cor, 16384U, "/nonexistent", adv_map, adv_bad) == 0 &&
              fb_cor.has_lp_meta == 0,
              "cross-slot-adv: init fastbootd with corrupt super yields has_lp_meta==0");
        fb_cor.battery_valid = 1;
        fb_cor.battery_pct = 80;
        (void)rec_fastbootd_handle_cmd(&fb_cor, "download:00001000", resp);
        (void)rec_fastbootd_feed_download(&fb_cor, pay4k, sizeof(pay4k), resp);
        CHECK(rec_fastbootd_handle_cmd(&fb_cor, "flash:vendor_a", resp) == -5 &&
              strstr(resp, "Cross-slot check failed") != NULL,
              "cross-slot-adv: fastbootd blocks logical flash when super exists on disk but is corrupt");
        rec_fastbootd_free(&fb_cor);

        /* storage_box: vendor_b stored in slot 0 overlapping slot 1 system_b MUST be blocked */
        CHECK(rec_lp_init_empty_super_file(adv_sup, 16ULL * 1024ULL * 1024ULL, 65536U, 2U) == 0 &&
              rec_lp_parse_super(adv_sup, 0U, &am0, err, sizeof(err)) == 0 &&
              rec_lp_create_partition(&am0, "vendor_b", 1048576ULL, err, sizeof(err)) == 0 &&
              rec_lp_write_super_slot(adv_sup, 0U, &am0, err, sizeof(err)) == 0 &&
              rec_lp_parse_super(adv_sup, 1U, &am1, err, sizeof(err)) == 0 &&
              rec_lp_create_partition(&am1, "system_b", 1048576ULL, err, sizeof(err)) == 0 &&
              rec_lp_write_super_slot(adv_sup, 1U, &am1, err, sizeof(err)) == 0,
              "cross-slot-adv: seed slot 0 vendor_b overlapping slot 1 system_b");
        char sb_sha[65] = "";
        uint64_t sb_wr = 0ULL;
        CHECK(rec_storage_flash_image_ex(adv_img, "vendor_b", 0, "/nonexistent", adv_map, adv_sup,
                                         sb_sha, &sb_wr, err, sizeof(err)) == -2 &&
              strstr(err, "Cross-slot overlap") != NULL,
              "cross-slot-adv: storage_box blocks vendor_b in slot 0 overlapping slot 1 system_b");

        /* storage_box: valid 1-slot super containing vendor_b MUST NOT falsely reject (mapper + direct) */
        CHECK(rec_lp_init_empty_super_file(adv_sup, 16ULL * 1024ULL * 1024ULL, 65536U, 1U) == 0 &&
              rec_lp_parse_super(adv_sup, 0U, &am0, err, sizeof(err)) == 0 &&
              rec_lp_create_partition(&am0, "vendor_b", 1048576ULL, err, sizeof(err)) == 0 &&
              rec_lp_write_super_slot(adv_sup, 0U, &am0, err, sizeof(err)) == 0,
              "cross-slot-adv: init valid 1-slot super with vendor_b");
        CHECK(rec_storage_flash_image_ex(adv_img, "vendor_b", 0, "/nonexistent", adv_map, adv_sup,
                                         sb_sha, &sb_wr, err, sizeof(err)) == 0 &&
              sb_wr == sizeof(pay4k),
              "cross-slot-adv: storage_box permits vendor_b via mapper on valid 1-slot super");
        (void)unlink(adv_vb);
        CHECK(rec_storage_flash_image_ex(adv_img, "vendor_b", 0, "/nonexistent", adv_map, adv_sup,
                                         sb_sha, &sb_wr, err, sizeof(err)) == 0 &&
              sb_wr == sizeof(pay4k),
              "cross-slot-adv: storage_box permits direct-to-super vendor_b on valid 1-slot super");

        /* SHA-256-verified peer slot with 260 (>256) extents MUST Fail-Closed (-10), NEVER skip! */
        CHECK(rec_lp_init_empty_super_file(adv_sup, 32ULL * 1024ULL * 1024ULL, 65536U, 2U) == 0 &&
              rec_lp_parse_super(adv_sup, 0U, &am0, err, sizeof(err)) == 0 &&
              rec_lp_create_partition(&am0, "vendor_a", 1048576ULL, err, sizeof(err)) == 0 &&
              rec_lp_write_super_slot(adv_sup, 0U, &am0, err, sizeof(err)) == 0,
              "cross-slot-adv: init super for 260-extent verified peer slot test");
        uint8_t *blob = (uint8_t *)calloc(1U, 65536U);
        if (blob) {
            const uint32_t hs = 256U, e_num = 260U;
            const uint32_t p_off = 0U, e_off = 52U, g_off = 52U + e_num * 24U, b_off = g_off + 48U;
            const uint32_t ts = b_off + 64U;
            uint8_t *tbl = blob + hs;
            memcpy(tbl + p_off, "vendor_b", 8U);
            put_le32_ut(tbl + p_off + 36U, 1U);
            put_le32_ut(tbl + p_off + 40U, 0U);
            put_le32_ut(tbl + p_off + 44U, e_num);
            put_le32_ut(tbl + p_off + 48U, 0U);
            for (uint32_t i = 0U; i < e_num; ++i) {
                uint8_t *ep = tbl + e_off + i * 24U;
                put_le64_ut(ep + 0U, 8ULL);
                put_le32_ut(ep + 8U, LP_TARGET_TYPE_LINEAR);
                put_le64_ut(ep + 12U, am0.first_logical_sector + i * 8ULL);
                put_le32_ut(ep + 20U, 0U);
            }
            memcpy(tbl + g_off, "default", 7U);
            put_le64_ut(tbl + b_off + 0U, am0.first_logical_sector);
            put_le32_ut(tbl + b_off + 8U, 65536U);
            put_le64_ut(tbl + b_off + 16U, am0.super_total_bytes);
            memcpy(tbl + b_off + 24U, "super", 5U);
            put_le32_ut(blob + 0U, LP_METADATA_HEADER_MAGIC);
            put_le16_ut(blob + 4U, 10U);
            put_le16_ut(blob + 6U, 2U);
            put_le32_ut(blob + 8U, hs);
            put_le32_ut(blob + 44U, ts);
            rec_sha256_oneshot(tbl, ts, blob + 48U);
            put_le32_ut(blob + 80U, p_off); put_le32_ut(blob + 84U, 1U);     put_le32_ut(blob + 88U, 52U);
            put_le32_ut(blob + 92U, e_off); put_le32_ut(blob + 96U, e_num);  put_le32_ut(blob + 100U, 24U);
            put_le32_ut(blob + 104U, g_off); put_le32_ut(blob + 108U, 1U);   put_le32_ut(blob + 112U, 48U);
            put_le32_ut(blob + 116U, b_off); put_le32_ut(blob + 120U, 1U);   put_le32_ut(blob + 124U, 64U);
            uint8_t hsha[32];
            rec_sha256_oneshot(blob, hs, hsha);
            memcpy(blob + 12U, hsha, 32U);
            int sfd = open(adv_sup, O_RDWR | O_CLOEXEC);
            if (sfd >= 0) {
                ssize_t w1 = pwrite(sfd, blob, 65536U, 4096 + 8192 + 65536 * 1);
                ssize_t w2 = pwrite(sfd, blob, 65536U, 4096 + 8192 + 65536 * 3);
                (void)w1; (void)w2;
                close(sfd);
            }
            free(blob);
        }
        rec_lp_overlap_info_t ov_big;
        uint32_t sk_big = 99U, fn_big = 99U;
        CHECK(rec_lp_check_super_cross_slot_overlap(adv_sup, 0U, &am0, "vendor_a",
                                                    &ov_big, &sk_big, err, sizeof(err)) == -10 &&
              rec_lp_check_super_any_slot_overlap(adv_sup, "vendor_a", &ov_big,
                                                  &fn_big, &sk_big, err, sizeof(err)) == -10,
              "cross-slot-adv: SHA-256-verified 260-extent peer slot returns -10 Fail-Closed");

        /* Skipped zero-magic peer slot emits INFO warning in fastbootd create/resize/flash */
        CHECK(rec_lp_init_empty_super_file(adv_sup, 12ULL * 1024ULL * 1024ULL, 65536U, 3U) == 0,
              "cross-slot-adv: init 3-slot super for INFO warning test");
        uint8_t *z64 = (uint8_t *)calloc(1U, 65536U);
        int sfd = open(adv_sup, O_RDWR | O_CLOEXEC);
        if (sfd >= 0 && z64) {
            ssize_t w1 = pwrite(sfd, z64, 65536U, 4096 + 8192 + 65536 * 2);
            ssize_t w2 = pwrite(sfd, z64, 65536U, 4096 + 8192 + 65536 * 5);
            (void)w1; (void)w2;
        }
        if (sfd >= 0) close(sfd);
        free(z64);
        rec_fastbootd_ctx_t fb_warn;
        CHECK(rec_fastbootd_init(&fb_warn, 16384U, "/nonexistent", "/nonexistent", NULL) == 0 &&
              rec_fastbootd_attach_super(&fb_warn, adv_sup, 0U) == 0,
              "cross-slot-adv: attach fastbootd to 3-slot super");
        fb_warn.battery_valid = 1;
        fb_warn.battery_pct = 80;
        CHECK(rec_fastbootd_handle_cmd(&fb_warn, "create-logical-partition:vendor_a:65536", resp) == 0 &&
              fb_warn.info_count == 1U && strstr(fb_warn.info_lines[0], "warning: skipped 1") != NULL,
              "cross-slot-adv: fastbootd surfaces skipped peer slot warning via INFO packet");
        rec_fastbootd_free(&fb_warn);

        (void)unlink(adv_va);
        (void)unlink(adv_vb);
        (void)unlink(adv_img);
        (void)unlink(adv_bad);
        (void)unlink(adv_sup);
        (void)rmdir(adv_map);
    }

    /* 7. rec_fastbootd non-use_lp & use_lp sparse stream error paths, partial-write rollback & ftruncate check */
    {
        char tgt_p[1280], src_p[1280];
        snprintf(tgt_p, sizeof(tgt_p), "%s/cs_raw_tgt.bin", td);
        snprintf(src_p, sizeof(src_p), "%s/cs_sp_src.simg", td);

        /* Build a valid 2-RAW-chunk + 1-DONT_CARE + 1-CRC32 sparse image (total 4 blks = 16 KiB) */
        uint8_t b0[4096], b1[4096], bz[4096];
        memset(b0, 0x11U, sizeof(b0));
        memset(b1, 0x22U, sizeof(b1));
        memset(bz, 0x00U, sizeof(bz));
        uint32_t crc = rec_crc32_update(0U, b0, 4096U);
        crc = rec_crc32_update(crc, b1, 4096U);
        crc = rec_crc32_update(crc, bz, 4096U);
        crc = rec_crc32_update(crc, bz, 4096U);

        const size_t full_sp_len = 28U + (12U + 4096U) + (12U + 4096U) + 12U + 16U;
        uint8_t *sp = (uint8_t *)calloc(1U, full_sp_len);
        CHECK(sp != NULL, "sparse-safety: allocate sparse test image");
        if (sp) {
            put_le32_ut(sp + 0,  FB_SPARSE_HEADER_MAGIC);
            put_le16_ut(sp + 4,  1U);
            put_le16_ut(sp + 8,  28U);
            put_le16_ut(sp + 10, 12U);
            put_le32_ut(sp + 12, 4096U);
            put_le32_ut(sp + 16, 4U);
            put_le32_ut(sp + 20, 4U);
            put_le32_ut(sp + 24, crc);
            size_t o = 28U;
            put_le16_ut(sp + o, FB_CHUNK_TYPE_RAW);
            put_le32_ut(sp + o + 4, 1U);
            put_le32_ut(sp + o + 8, 12U + 4096U);
            memcpy(sp + o + 12U, b0, 4096U);
            o += 12U + 4096U;
            put_le16_ut(sp + o, FB_CHUNK_TYPE_RAW);
            put_le32_ut(sp + o + 4, 1U);
            put_le32_ut(sp + o + 8, 12U + 4096U);
            memcpy(sp + o + 12U, b1, 4096U);
            o += 12U + 4096U;
            put_le16_ut(sp + o, FB_CHUNK_TYPE_DONT_CARE);
            put_le32_ut(sp + o + 4, 2U);
            put_le32_ut(sp + o + 8, 12U);
            o += 12U;
            put_le16_ut(sp + o, FB_CHUNK_TYPE_CRC32);
            put_le32_ut(sp + o + 4, 0U);
            put_le32_ut(sp + o + 8, 16U);
            put_le32_ut(sp + o + 12, crc);
            o += 16U;

            /* 7a. Truncated stream pre-flight rejects BEFORE dirtying target (0 bytes written!) */
            uint8_t orig4k[4096], chk4k[4096];
            memset(orig4k, 0x99U, sizeof(orig4k));
            int tfd = open(tgt_p, O_RDWR | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
            int sfd = open(src_p, O_RDWR | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
            if (tfd >= 0 && sfd >= 0) {
                ssize_t wt = pwrite(tfd, orig4k, sizeof(orig4k), 0);
                ssize_t ws = pwrite(sfd, sp, full_sp_len - 32U, 0); /* truncated tail! */
                (void)wt; (void)ws;
                uint64_t wr = 12345ULL;
                int r_tr = rec_fastbootd_write_sparse_stream_fd(
                    sfd, full_sp_len - 32U, tfd, 0ULL, 65536ULL, &wr, err, sizeof(err));
                struct stat tst;
                ssize_t rchk = pread(tfd, chk4k, sizeof(chk4k), 0);
                CHECK(r_tr < 0 && wr == 0ULL && fstat(tfd, &tst) == 0 && tst.st_size == 4096 &&
                      rchk == 4096 && memcmp(chk4k, orig4k, sizeof(orig4k)) == 0,
                      "sparse-safety: truncated stream preflight leaves target 100% untouched");

                /* 7b. In-memory bad CRC32 (both chunk CRC & header-only hdr_crc) rejects with ZERO dirty bytes */
                uint8_t *bad_sp = (uint8_t *)malloc(full_sp_len);
                if (bad_sp) {
                    memcpy(bad_sp, sp, full_sp_len);
                    put_le32_ut(bad_sp + full_sp_len - 4U, crc ^ 0x1U);
                    wr = 99ULL;
                    int r_crc_mem = rec_fastbootd_write_image_fd(
                        tfd, 0ULL, 65536ULL, bad_sp, full_sp_len, &wr, err, sizeof(err));
                    rchk = pread(tfd, chk4k, sizeof(chk4k), 0);
                    CHECK(r_crc_mem == -11 && wr == 0ULL && rchk == 4096 &&
                          memcmp(chk4k, orig4k, sizeof(orig4k)) == 0,
                          "sparse-safety: in-memory bad CRC32 fails closed with 0 target bytes dirtied");

                    /* Header-only hdr_crc mismatch (no trailing CRC32 chunk) */
                    put_le32_ut(bad_sp + 20, 3U); /* drop CRC32 chunk */
                    put_le32_ut(bad_sp + 24, crc ^ 0xFFU);
                    int r_hcrc = rec_fastbootd_write_image_fd(
                        tfd, 0ULL, 65536ULL, bad_sp, full_sp_len - 16U, &wr, err, sizeof(err));
                    rchk = pread(tfd, chk4k, sizeof(chk4k), 0);
                    CHECK(r_hcrc == -11 && wr == 0ULL && rchk == 4096 &&
                          memcmp(chk4k, orig4k, sizeof(orig4k)) == 0,
                          "sparse-safety: header-only hdr_crc mismatch caught with 0 target bytes dirtied");

                    /* 7c. Stream CRC32 mismatch rolls back file growth and tags partial write */
                    memcpy(bad_sp, sp, full_sp_len);
                    put_le32_ut(bad_sp + full_sp_len - 4U, crc ^ 0x55U);
                    (void)ftruncate(sfd, 0);
                    ws = pwrite(sfd, bad_sp, full_sp_len, 0);
                    (void)ws;
                    int r_crc_str = rec_fastbootd_write_sparse_stream_fd(
                        sfd, full_sp_len, tfd, 0ULL, 65536ULL, &wr, err, sizeof(err));
                    CHECK(r_crc_str == -11 && wr == 0ULL &&
                          fstat(tfd, &tst) == 0 && tst.st_size == 4096 &&
                          strstr(err, "partial write") != NULL,
                          "sparse-safety: streaming CRC32 failure rolls back file growth & reports partial write");

                    /* 7d. Pre-truncated regular sparse stream file MUST fail at preflight (-5)
                     *     leaving target block 0 100% untouched (0 bytes dirtied)! */
                    (void)ftruncate(tfd, 0);
                    wt = pwrite(tfd, orig4k, sizeof(orig4k), 0);
                    (void)wt;
                    memcpy(bad_sp, sp, full_sp_len);
                    put_le32_ut(bad_sp + 16, 2U); /* 2 blks */
                    put_le32_ut(bad_sp + 20, 2U); /* 2 RAW chunks */
                    put_le32_ut(bad_sp + 24, 0U); /* no hdr crc */
                    size_t two_raw_len = 28U + (12U + 4096U) + (12U + 4096U);
                    (void)ftruncate(sfd, 0);
                    ws = pwrite(sfd, bad_sp, 28U + 12U + 4096U + 12U + 512U, 0);
                    (void)ws;
                    int r_pre_tr = rec_fastbootd_write_sparse_stream_fd(
                        sfd, two_raw_len, tfd, 0ULL, 65536ULL, &wr, err, sizeof(err));
                    rchk = pread(tfd, chk4k, sizeof(chk4k), 0);
                    CHECK(r_pre_tr == -5 && wr == 0ULL &&
                          fstat(tfd, &tst) == 0 && tst.st_size == 4096 &&
                          rchk == 4096 && memcmp(chk4k, orig4k, sizeof(orig4k)) == 0,
                          "sparse-safety: pre-truncated regular stream rejected at preflight with 0 dirty bytes");

                    /* 7d-2. Truncated 16-byte sparse header magic & absurd 4GiB blk_sz rejected cleanly */
                    uint8_t trunc_hdr[16];
                    memset(trunc_hdr, 0, sizeof(trunc_hdr));
                    put_le32_ut(trunc_hdr, FB_SPARSE_HEADER_MAGIC);
                    uint8_t huge_blk[28];
                    memset(huge_blk, 0, sizeof(huge_blk));
                    put_le32_ut(huge_blk + 0, FB_SPARSE_HEADER_MAGIC);
                    put_le16_ut(huge_blk + 4, 1U);
                    put_le16_ut(huge_blk + 8, 28U);
                    put_le16_ut(huge_blk + 10, 12U);
                    put_le32_ut(huge_blk + 12, 0xFFFFF000U);
                    CHECK(rec_fastbootd_write_image_fd(tfd, 0ULL, 65536ULL, trunc_hdr, sizeof(trunc_hdr),
                                                       &wr, err, sizeof(err)) == -3 &&
                          rec_fastbootd_write_image_fd(tfd, 0ULL, 65536ULL, huge_blk, sizeof(huge_blk),
                                                       &wr, err, sizeof(err)) == -3,
                          "sparse-safety: rejects 16B truncated sparse magic and absurd 4GiB blk_sz");
                    free(bad_sp);
                }

                /* 7e. Base offset INT64_MAX overflow and inconsistent lp_extents args blocked */
                CHECK(rec_fastbootd_write_sparse_stream_fd(
                          sfd, full_sp_len, tfd, (uint64_t)INT64_MAX + 1ULL, 0ULL, &wr, err, sizeof(err)) == -1 &&
                      rec_fastbootd_write_sparse_stream_lp_extents(
                          sfd, full_sp_len, tfd, NULL, NULL, &wr, err, sizeof(err)) == -1,
                      "sparse-safety: rejects INT64_MAX base_offset overflow and NULL lp_extents args");

                /* 7f. Runtime mid-write EFBIG (-8) AND post-write ftruncate EFBIG (-14) roll back growth! */
                (void)ftruncate(sfd, 0);
                ws = pwrite(sfd, sp, full_sp_len, 0);
                (void)ws;
                (void)ftruncate(tfd, 0);
                pid_t pid_mid = fork();
                if (pid_mid == 0) {
                    (void)signal(SIGXFSZ, SIG_IGN);
                    struct rlimit rl;
                    /* Allow chunk 1 (4096 B), fail midway through chunk 2 RAW write (8192 B)! */
                    rl.rlim_cur = 6144;
                    rl.rlim_max = 6144;
                    if (setrlimit(RLIMIT_FSIZE, &rl) != 0) _exit(2);
                    uint64_t cwr = 0ULL;
                    char cerr[128] = "";
                    int rc = rec_fastbootd_write_sparse_stream_fd(
                        sfd, full_sp_len, tfd, 0ULL, 65536ULL, &cwr, cerr, sizeof(cerr));
                    struct stat cst;
                    _exit((rc == -8 && cwr == 0ULL && strstr(cerr, "partial write") != NULL &&
                           fstat(tfd, &cst) == 0 && cst.st_size == 0) ? 0 : 3);
                }
                int st_mid = -1;
                if (pid_mid > 0) (void)waitpid(pid_mid, &st_mid, 0);
                CHECK(pid_mid > 0 && WIFEXITED(st_mid) && WEXITSTATUS(st_mid) == 0,
                      "sparse-safety: runtime mid-write EFBIG returns -8, rolls back size & tags partial write");

                (void)ftruncate(tfd, 0);
                pid_t pid = fork();
                if (pid == 0) {
                    (void)signal(SIGXFSZ, SIG_IGN);
                    struct rlimit rl;
                    /* Allow writing the 2 RAW blocks (8192 B), block ftruncate to total_span (16384 B)! */
                    rl.rlim_cur = 8192;
                    rl.rlim_max = 8192;
                    if (setrlimit(RLIMIT_FSIZE, &rl) != 0) _exit(2);
                    uint64_t cwr = 0ULL;
                    char cerr[128] = "";
                    int rc = rec_fastbootd_write_sparse_stream_fd(
                        sfd, full_sp_len, tfd, 0ULL, 65536ULL, &cwr, cerr, sizeof(cerr));
                    struct stat cst;
                    _exit((rc == -14 && cwr == 0ULL && strstr(cerr, "ftruncate") != NULL &&
                           strstr(cerr, "partial write") != NULL &&
                           fstat(tfd, &cst) == 0 && cst.st_size == 0) ? 0 : 3);
                }
                int st = -1;
                if (pid > 0) (void)waitpid(pid, &st, 0);
                CHECK(pid > 0 && WIFEXITED(st) && WEXITSTATUS(st) == 0,
                      "sparse-safety: non-use_lp ftruncate EFBIG returns -14, rolls back size & tags partial write");

                /* 7g. use_lp streaming sparse error paths: valid multi-extent write, oversize span (-3),
                 *     truncated file (-5, 0 dirty), and bad trailing CRC32 (-11 + partial write) */
                char lp_sp[1280];
                snprintf(lp_sp, sizeof(lp_sp), "%s/cs_uselp_super.img", td);
                CHECK(rec_lp_init_empty_super_file(lp_sp, 4ULL * 1024ULL * 1024ULL, 65536U, 2U) == 0,
                      "sparse-safety-lp: init super for use_lp sparse stream checks");
                rec_lp_metadata_t ulm;
                CHECK(rec_lp_parse_super(lp_sp, 1U, &ulm, err, sizeof(err)) == 0 &&
                      rec_lp_create_partition(&ulm, "system_b", 65536ULL, err, sizeof(err)) == 0 &&
                      rec_lp_create_partition(&ulm, "vendor_b", 8192ULL, err, sizeof(err)) == 0 &&
                      rec_lp_write_super_slot(lp_sp, 1U, &ulm, err, sizeof(err)) == 0,
                      "sparse-safety-lp: create system_b (64K) and vendor_b (8K)");
                int lfd = open(lp_sp, O_RDWR | O_CLOEXEC);
                int sidx = rec_lp_find_partition(&ulm, "system_b");
                int vidx = rec_lp_find_partition(&ulm, "vendor_b");
                if (lfd >= 0 && sidx >= 0 && vidx >= 0) {
                    /* Oversize 16K sparse onto 8K vendor_b -> -3 */
                    CHECK(rec_fastbootd_write_sparse_stream_lp_extents(
                              sfd, full_sp_len, lfd, &ulm, &ulm.partitions[vidx],
                              &wr, err, sizeof(err)) == -3 && wr == 0ULL,
                          "sparse-safety-lp: rejects sparse span exceeding lp_pt->total_bytes");
                    /* Valid 16K sparse onto 64K system_b -> 0, wr == 8192 */
                    CHECK(rec_fastbootd_write_sparse_stream_lp_extents(
                              sfd, full_sp_len, lfd, &ulm, &ulm.partitions[sidx],
                              &wr, err, sizeof(err)) == 0 && wr == 8192ULL && err[0] == '\0',
                          "sparse-safety-lp: valid sparse stream writes cleanly to lp extents");
                    /* Bad CRC32 on use_lp -> -11 + partial write diagnostic */
                    uint8_t *bad_lp = (uint8_t *)malloc(full_sp_len);
                    if (bad_lp) {
                        memcpy(bad_lp, sp, full_sp_len);
                        put_le32_ut(bad_lp + full_sp_len - 4U, crc ^ 0xA5U);
                        (void)ftruncate(sfd, 0);
                        ws = pwrite(sfd, bad_lp, full_sp_len, 0);
                        (void)ws;
                        CHECK(rec_fastbootd_write_sparse_stream_lp_extents(
                                  sfd, full_sp_len, lfd, &ulm, &ulm.partitions[sidx],
                                  &wr, err, sizeof(err)) == -11 &&
                              wr == 0ULL && strstr(err, "partial write") != NULL,
                              "sparse-safety-lp: bad trailing CRC32 returns -11 with partial write note");
                        free(bad_lp);
                    }
                    close(lfd);
                }
                (void)unlink(lp_sp);
            }
            if (sfd >= 0) close(sfd);
            if (tfd >= 0) close(tfd);
            free(sp);
        }
        (void)unlink(tgt_p);
        (void)unlink(src_p);
    }
}

static void test_guard_terminal_icons_wifi(const char *td) {
    rec_screen_guard_t sg;
    rec_screen_guard_init(&sg, 1000ULL);
    CHECK(sg.state == REC_SCR_ACTIVE_UNLOCKED, "screen guard starts active unlocked");
    rec_screen_guard_set_task_inhibit(&sg, 1, 1000ULL);
    CHECK(rec_screen_guard_tick(&sg, 1000ULL + 60000ULL) == REC_GUARD_EV_NONE &&
          sg.state == REC_SCR_ACTIVE_UNLOCKED,
          "screen guard inhibits blanking during critical task");
    rec_screen_guard_set_task_inhibit(&sg, 0, 61000ULL);
    CHECK(rec_screen_guard_tick(&sg, 61000ULL + REC_SLEEP_DEFAULT_MS + 10ULL) == REC_GUARD_EV_BLANKED &&
          sg.state == REC_SCR_BLANKED_LOCKED,
          "screen guard blanks cleanly after idle timeout");

    rec_terminal_t term;
    rec_term_init(&term, td);
    CHECK(rec_term_input_push_char(&term, 'i') == 0 && rec_term_input_push_char(&term, 'd') == 0,
          "terminal pushes input characters");
    rec_term_destroy(&term);

    rec_icon_atlas_t icons_dark, icons_light;
    memset(&icons_dark, 0, sizeof(icons_dark));
    memset(&icons_light, 0, sizeof(icons_light));
    CHECK(rec_icons_init(&icons_dark, 1, 88) == 0 && rec_icons_init(&icons_light, 0, 88) == 0,
          "16x analytical SDF icon atlas generated for dark and light themes");
    rec_icons_destroy(&icons_dark);
    rec_icons_destroy(&icons_light);

    rec_wifi_ctx_t wifi;
    CHECK(rec_wifi_init(&wifi, 1) == 0, "wifi headless sim initializes");
    static const char *kScanSample =
        "bssid / frequency / signal level / flags / ssid\n"
        "aa:bb:cc:dd:ee:01\t5180\t-52\t[WPA2-PSK-CCMP][ESS]\tMeshNet\n"
        "aa:bb:cc:dd:ee:02\t6135\t-48\t[WPA3-SAE-CCMP][ESS]\tMeshNet\n";
    rec_wifi_ap_t best;
    CHECK(rec_wifi_pick_best_bssid(kScanSample, (const uint8_t *)"MeshNet", 7U, &best) == 1 &&
          strcmp(best.bssid, "aa:bb:cc:dd:ee:02") == 0 && best.freq_mhz == 6135,
          "wifi selects strongest 6GHz BSSID on multi-node Mesh");
    rec_wifi_destroy(&wifi);

    /* Layer 1 regression: Wi-Fi kmod dir defaults to /rec_modules/wifi with legacy read-only fallback */
    {
        CHECK(strcmp(REC_WIFI_KMOD_DIR, "/rec_modules/wifi") == 0,
              "REC_WIFI_KMOD_DIR defaults to isolated /rec_modules/wifi");
        char root_both[384], root_fb[384], dir_p[440], file_p[512], resolved[384];
        snprintf(root_both, sizeof(root_both), "%s/wifi_kmod_both", td);
        snprintf(root_fb, sizeof(root_fb), "%s/wifi_kmod_fallback", td);
        (void)mkdir(root_both, 0755);
        snprintf(dir_p, sizeof(dir_p), "%s/rec_modules", root_both); (void)mkdir(dir_p, 0755);
        snprintf(dir_p, sizeof(dir_p), "%s/rec_modules/wifi", root_both); (void)mkdir(dir_p, 0755);
        snprintf(dir_p, sizeof(dir_p), "%s/lib", root_both); (void)mkdir(dir_p, 0755);
        snprintf(dir_p, sizeof(dir_p), "%s/lib/modules", root_both); (void)mkdir(dir_p, 0755);
        snprintf(dir_p, sizeof(dir_p), "%s/lib/modules/wifi", root_both); (void)mkdir(dir_p, 0755);

        snprintf(file_p, sizeof(file_p), "%s/rec_modules/wifi/wlan_drv_gen4m_eap_6639.ko", root_both);
        int fd1 = open(file_p, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
        if (fd1 >= 0) close(fd1);
        snprintf(file_p, sizeof(file_p), "%s/lib/modules/wifi/wlan_drv_gen4m_eap_6639.ko", root_both);
        int fd2 = open(file_p, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
        if (fd2 >= 0) close(fd2);
        snprintf(file_p, sizeof(file_p), "%s/lib/modules/wifi/only_legacy.ko", root_both);
        int fd3 = open(file_p, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
        if (fd3 >= 0) close(fd3);

        char expected[512];
        snprintf(expected, sizeof(expected), "%s/rec_modules/wifi/wlan_drv_gen4m_eap_6639.ko", root_both);
        CHECK(rec_wifi_resolve_kmod_path(root_both, "wlan_drv_gen4m_eap_6639.ko", resolved, sizeof(resolved)) == 0 &&
              strcmp(resolved, expected) == 0,
              "rec_wifi strictly prioritizes /rec_modules/wifi when present");
        CHECK(rec_wifi_resolve_kmod_path(root_both, "only_legacy.ko", resolved, sizeof(resolved)) < 0 &&
              resolved[0] == '\0',
              "rec_wifi does not silently mix /lib/modules/wifi when /rec_modules/wifi dir exists");

        (void)mkdir(root_fb, 0755);
        snprintf(dir_p, sizeof(dir_p), "%s/lib", root_fb); (void)mkdir(dir_p, 0755);
        snprintf(dir_p, sizeof(dir_p), "%s/lib/modules", root_fb); (void)mkdir(dir_p, 0755);
        snprintf(dir_p, sizeof(dir_p), "%s/lib/modules/wifi", root_fb); (void)mkdir(dir_p, 0755);
        snprintf(file_p, sizeof(file_p), "%s/lib/modules/wifi/cfg80211.ko", root_fb);
        int fd4 = open(file_p, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
        if (fd4 >= 0) close(fd4);

        snprintf(expected, sizeof(expected), "%s/lib/modules/wifi/cfg80211.ko", root_fb);
        CHECK(rec_wifi_resolve_kmod_path(root_fb, "cfg80211.ko", resolved, sizeof(resolved)) == 0 &&
              strcmp(resolved, expected) == 0,
              "rec_wifi falls back read-only to /lib/modules/wifi when /rec_modules/wifi is absent");
        CHECK(rec_wifi_resolve_kmod_path(root_fb, "../cfg80211.ko", resolved, sizeof(resolved)) < 0 &&
              rec_wifi_resolve_kmod_path(root_fb, "missing.ko", resolved, sizeof(resolved)) < 0 &&
              rec_wifi_resolve_kmod_path(root_fb, "", resolved, sizeof(resolved)) < 0 &&
              rec_wifi_resolve_kmod_path(root_fb, "cfg80211.ko", resolved, 8U) < 0,
              "rec_wifi rejects traversal, missing files, empty names, and tiny buffers");

        /* Symlink escape rejection in both primary /rec_modules/wifi and fallback /lib/modules/wifi */
        char target_out[440], link_p[512];
        snprintf(target_out, sizeof(target_out), "%s/outside_fake.ko", td);
        int fdo = open(target_out, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
        if (fdo >= 0) close(fdo);
        snprintf(link_p, sizeof(link_p), "%s/rec_modules/wifi/symlink_escape.ko", root_both);
        (void)symlink(target_out, link_p);
        CHECK(rec_wifi_resolve_kmod_path(root_both, "symlink_escape.ko", resolved, sizeof(resolved)) < 0 &&
              resolved[0] == '\0',
              "rec_wifi rejects escaping symlink inside /rec_modules/wifi");
        snprintf(link_p, sizeof(link_p), "%s/lib/modules/wifi/symlink_escape_fb.ko", root_fb);
        (void)symlink(target_out, link_p);
        CHECK(rec_wifi_resolve_kmod_path(root_fb, "symlink_escape_fb.ko", resolved, sizeof(resolved)) < 0 &&
              resolved[0] == '\0',
              "rec_wifi rejects escaping symlink inside fallback /lib/modules/wifi");
    }
}

static void *i18n_stress_worker(void *arg) {
    int id = *(int *)arg;
    for (int i = 0; i < 500; ++i) {
        rec_lang_t lang = ((i + id) & 1) ? REC_LANG_EN : REC_LANG_ZH;
        rec_i18n_set_active_lang(lang);
        rec_lang_t cur = rec_i18n_get_active_lang();
        const char *s = rec_tr(cur, REC_STR_BRAND_TITLE);
        if (!s || !s[0]) return (void *)1;
    }
    return NULL;
}

static void test_tsan_i18n_and_intro_mt(void) {
    pthread_t th[4];
    int ids[4] = {0, 1, 2, 3};
    int ok = 1;
    for (int i = 0; i < 4; ++i) {
        if (pthread_create(&th[i], NULL, i18n_stress_worker, &ids[i]) != 0) ok = 0;
    }
    for (int i = 0; i < 4; ++i) {
        void *ret = NULL;
        (void)pthread_join(th[i], &ret);
        if (ret != NULL) ok = 0;
    }
    rec_i18n_set_active_lang(REC_LANG_ZH);
    CHECK(ok == 1, "4-thread concurrent i18n active-lang read/write race-free");
    CHECK(strcmp(rec_tr(REC_LANG_ZH, REC_STR_BRAND_TITLE), "PaeoniaOS 系统恢复") == 0 &&
          strcmp(rec_tr(REC_LANG_EN, REC_STR_BRAND_TITLE), "PaeoniaOS Recovery") == 0,
          "bilingual brand title updated to PaeoniaOS Recovery");

    /* Rebrand regression: all 26 SDF icons (dark & light) have zero legacy #D62846 blue,
     * and brand badges (halo + lock) render the official 3-channel peony (#D62846/#F38FA3/#23644C). */
    int zero_legacy_blue_icons = 1;
    int peony_badges_ok = 1;
    for (int dark = 0; dark <= 1; ++dark) {
        rec_icon_atlas_t atlas;
        if (rec_icons_init(&atlas, dark, 75) != 0) {
            zero_legacy_blue_icons = 0;
            peony_badges_ok = 0;
            continue;
        }
        for (int id = 0; id < (int)REC_ICON_COUNT; ++id) {
            const lv_image_dsc_t *dsc = rec_icons_get(&atlas, (rec_icon_id_t)id);
            const uint32_t *px = (const uint32_t *)dsc->data;
            uint32_t cnt = dsc->header.w * dsc->header.h;
            uint32_t red_c = 0U, pink_c = 0U, green_c = 0U;
            for (uint32_t pi = 0U; pi < cnt; ++pi) {
                uint32_t argb = px[pi];
                if ((argb >> 24) < 128U) continue;
                int r = (int)((argb >> 16) & 0xFFU);
                int g = (int)((argb >> 8) & 0xFFU);
                int b = (int)(argb & 0xFFU);
                if (abs(r - 0x0A) <= 10 && abs(g - 0x59) <= 12 && abs(b - 0xF7) <= 12) {
                    zero_legacy_blue_icons = 0;
                }
                if (id == (int)REC_ICON_BRAND_HALO || id == (int)REC_ICON_BRAND_LOCK) {
                    if (r > 180 && g < 70 && b < 100) red_c++;
                    else if (r > 210 && g > 115 && g < 170 && b > 135 && b < 190) pink_c++;
                    else if (g > 75 && g > r + 25 && b > 50) green_c++;
                }
            }
            if ((id == (int)REC_ICON_BRAND_HALO || id == (int)REC_ICON_BRAND_LOCK) &&
                (red_c < 200U || pink_c < 40U || green_c < 40U)) {
                peony_badges_ok = 0;
            }
        }
        rec_icons_destroy(&atlas);
    }
    CHECK(zero_legacy_blue_icons == 1, "all 26 SDF icons (dark & light) have zero #D62846 legacy blue");
    CHECK(peony_badges_ok == 1, "brand halo & lock SDF badges render official 3-channel peony (#D62846/#F38FA3/#23644C)");

    const size_t n_px = (size_t)1440U * (size_t)3200U;
    uint32_t *home_ref = (uint32_t *)calloc(n_px, sizeof(uint32_t));
    uint32_t *fb_1t = (uint32_t *)calloc(n_px, sizeof(uint32_t));
    uint32_t *fb_4t = (uint32_t *)calloc(n_px, sizeof(uint32_t));
    CHECK(home_ref && fb_1t && fb_4t, "allocate 1440x3200 intro test framebuffers");
    if (!home_ref || !fb_1t || !fb_4t) {
        free(home_ref); free(fb_1t); free(fb_4t);
        return;
    }

    for (size_t i = 0U; i < n_px; ++i) {
        home_ref[i] = 0x00112233U;
    }

    /* t=1000ms (Flow f120): 408x369 x=[516..923] y=[1416..1784], cx=719.50 cy=1600.00 */
    rec_intro_render_frame(fb_1t, home_ref, 1000U);
    int32_t b_x0 = 1440, b_x1 = -1, b_y0 = 3200, b_y1 = -1;
    uint64_t red_px = 0ULL, pink_px = 0ULL, green_px = 0ULL;
    for (int32_t y = 1380; y < 1820; ++y) {
        for (int32_t x = 480; x < 960; ++x) {
            uint32_t c = fb_1t[(size_t)y * 1440U + (size_t)x];
            uint32_t cr = (c >> 16) & 0xFFU, cg = (c >> 8) & 0xFFU, cb = c & 0xFFU;
            uint32_t m = cr > cg ? (cr > cb ? cr : cb) : (cg > cb ? cg : cb);
            if (m > 16U) {
                if (x < b_x0) b_x0 = x;
                if (x > b_x1) b_x1 = x;
                if (y < b_y0) b_y0 = y;
                if (y > b_y1) b_y1 = y;
            }
            if (cr > 190U && cg < 60U && cb < 90U) red_px++;
            else if (cr > 220U && cg > 120U && cg < 165U && cb > 140U && cb < 185U) pink_px++;
            else if (cg > 80U && cg > cr + 30U && cb > 55U) green_px++;
        }
    }
    CHECK(b_x0 == 516 && b_x1 == 923 && b_y0 == 1416 && b_y1 == 1784 &&
          red_px > 40000ULL && pink_px > 2000ULL && green_px > 4000ULL,
          "intro t=1000ms (Flow f120) matches 408x369 x=[516..923] y=[1416..1784] and Paeonia tri-color");

    /* t=1280ms: 3-channel peony SDF inertial horizontal slide */
    rec_intro_render_frame(fb_1t, home_ref, 1280U);
    uint64_t slide_red = 0ULL;
    for (size_t i = 0U; i < n_px; i += 8U) {
        uint32_t c = fb_1t[i];
        uint32_t cr = (c >> 16) & 0xFFU, cg = (c >> 8) & 0xFFU, cb = c & 0xFFU;
        if (cr > 180U && cg < 80U && cb < 100U) slide_red++;
    }
    CHECK(slide_red > 3000ULL, "intro t=1280ms renders 3-channel peony SDF horizontal slide");

    /* t=3000ms (R-B1 calm hold): 1046x216 x=[197..1242] y=[1492..1707], P_x0==R_x0==487, gap=52 */
    rec_intro_render_frame(fb_1t, home_ref, 3000U);
    uint64_t p_white = 0ULL, r_gray = 0ULL;
    int32_t fx0 = 1440, fx1 = -1, fy0 = 3200, fy1 = -1;
    int32_t fl_x1 = -1, p_x0 = 1440, p_y1 = -1, r_x0 = 1440, r_y0 = 3200, r_y1 = -1;
    for (int32_t y = 0; y < 3200; ++y) {
        for (int32_t x = 0; x < 1440; ++x) {
            uint32_t c = fb_1t[(size_t)y * 1440U + (size_t)x];
            uint32_t cr = (c >> 16) & 0xFFU, cg = (c >> 8) & 0xFFU, cb = c & 0xFFU;
            uint32_t m = cr > cg ? (cr > cb ? cr : cb) : (cg > cb ? cg : cb);
            if (m > 16U) {
                if (x < fx0) fx0 = x;
                if (x > fx1) fx1 = x;
                if (y < fy0) fy0 = y;
                if (y > fy1) fy1 = y;
                int is_col = ((int)cr - (int)cb > 35) || ((int)cg - (int)cr > 18);
                if (is_col) {
                    if (x > fl_x1) fl_x1 = x;
                } else if (x >= 460 && y <= 1630) {
                    if (x < p_x0) p_x0 = x;
                    if (y > p_y1) p_y1 = y;
                    if (cr > 210U && cg > 210U && cb > 210U) p_white++;
                } else if (x >= 460 && y >= 1640) {
                    if (x < r_x0) r_x0 = x;
                    if (y < r_y0) r_y0 = y;
                    if (y > r_y1) r_y1 = y;
                    if (cr > 140U && cg > 140U && cb > 140U) r_gray++;
                }
            }
        }
    }
    double full_cx = 0.5 * (double)(fx0 + fx1);
    double full_cy = 0.5 * (double)(fy0 + fy1);
    CHECK(p_white > 15000ULL && r_gray > 2000ULL,
          "intro t=3000ms renders crisp PaeoniaOS (#EEEEEE) and Recovery (#B4BAC5) SDF wordmarks");
    CHECK(fx0 == 197 && fx1 == 1242 && fy0 == 1492 && fy1 == 1707 &&
          fabs(full_cx - 719.5) <= 0.5 && fabs(full_cy - 1599.5) <= 0.5,
          "intro t=3000ms R-B1 lockup matches 1046x216 x=[197..1242] y=[1492..1707] exact center");
    CHECK(p_x0 == 487 && r_x0 == 487 && (p_x0 - fl_x1 - 1) == 52 &&
          (r_y0 - p_y1 - 1) >= 22 && (r_y0 - p_y1 - 1) <= 25 && r_y1 <= 1707,
          "intro t=3000ms R-B1 satisfies P_x0==R_x0==487, flower-text gap 52px, and y<=1707");

    /* Strict zero-L1-sheen / zero-breathing hold check: 2800..3180ms max_diff == 0 */
    rec_intro_render_frame(fb_4t, home_ref, 2800U);
    int hold_zero_diff = 1;
    for (uint32_t ms = 2820U; ms <= 3180U; ms += 20U) {
        rec_intro_render_frame(fb_1t, home_ref, ms);
        if (memcmp(fb_4t, fb_1t, n_px * sizeof(uint32_t)) != 0) {
            hold_zero_diff = 0;
            break;
        }
    }
    CHECK(hold_zero_diff == 1, "intro hold 2800..3180ms has zero L1 sheen and max_diff == 0");

    /* t=3650ms pure #000000 zero-ghosting boundary & t=4000ms exact home_ref restore */
    rec_intro_render_frame(fb_1t, home_ref, 3650U);
    uint64_t nonblack = 0ULL;
    for (size_t i = 0U; i < n_px; ++i) {
        if ((fb_1t[i] & 0x00FFFFFFU) != 0U) nonblack++;
    }
    CHECK(nonblack == 0ULL, "intro t=3650ms pure #000000 zero-ghosting boundary");
    rec_intro_render_frame(fb_1t, home_ref, 4000U);
    CHECK(memcmp(fb_1t, home_ref, n_px * sizeof(uint32_t)) == 0,
          "intro t=4000ms restores home_ref_fb exactly");

    rec_intro_pool_t *pool = rec_intro_pool_create(4U);
    CHECK(pool != NULL, "create 4-thread intro worker pool");
    if (pool) {
        int32_t dy0 = 0, dy1 = -1;
        uint32_t stages[] = { 1000U, 1280U, 2200U, 3000U, 3425U, 3650U };
        int32_t py0 = 0, py1 = 3199;
        memset(fb_4t, 0, n_px * sizeof(uint32_t));
        int all_mt_ok = 1;
        int all_clean_outside = 1;
        for (size_t si = 0U; si < sizeof(stages) / sizeof(stages[0]); ++si) {
            uint32_t ms = stages[si];
            rec_intro_render_frame(fb_1t, home_ref, ms);
            rec_intro_render_frame_mt(pool, fb_4t, home_ref, ms, py0, py1, &dy0, &dy1);
            if (memcmp(fb_1t, fb_4t, n_px * sizeof(uint32_t)) != 0) all_mt_ok = 0;
            if (dy0 <= dy1) {
                for (int32_t y = 0; y < dy0; ++y) {
                    const uint32_t *row = fb_4t + (size_t)y * 1440U;
                    for (int32_t x = 0; x < 1440; x += 4) {
                        if ((row[x] & 0x00FFFFFFU) != 0U) all_clean_outside = 0;
                    }
                }
                for (int32_t y = dy1 + 1; y < 3200; ++y) {
                    const uint32_t *row = fb_4t + (size_t)y * 1440U;
                    for (int32_t x = 0; x < 1440; x += 4) {
                        if ((row[x] & 0x00FFFFFFU) != 0U) all_clean_outside = 0;
                    }
                }
            }
            py0 = dy0;
            py1 = dy1;
        }
        CHECK(all_mt_ok == 1, "4-thread intro bit-identical to 1-thread across all R-B1 stages");
        CHECK(all_clean_outside == 1, "intro leaves zero residual pixels outside reported dirty band");

        /* Phase 2 fade 1T==4T */
        rec_intro_render_frame(fb_1t, home_ref, 3825U);
        rec_intro_render_frame_mt(pool, fb_4t, home_ref, 3825U, py0, py1, &dy0, &dy1);
        CHECK(memcmp(fb_1t, fb_4t, n_px * sizeof(uint32_t)) == 0,
              "4-thread intro t=3825ms Phase 2 fade bit-identical to 1-thread");

        /* P0-1 regression: E2 sRGB exit curve, m_blur<=0.06 shortcut & zero hard cut f432->f433 */
        uint64_t e2_us[] = { 3222000ULL, 3333333ULL, 3425000ULL, 3500000ULL, 3600000ULL, 3608333ULL, 3650000ULL };
        uint32_t e2_peaks[7] = { 0U, 0U, 0U, 0U, 0U, 0U, 0U };
        for (size_t ei = 0U; ei < 7U; ++ei) {
            rec_intro_render_frame_mt_us(pool, fb_4t, home_ref, e2_us[ei], 0, 3199, &dy0, &dy1);
            uint32_t mx = 0U;
            for (int32_t y = 1460; y <= 1740; ++y) {
                const uint32_t *row = fb_4t + (size_t)y * 1440U;
                for (int32_t x = 160; x <= 1280; ++x) {
                    uint32_t c = row[x];
                    uint32_t r = (c >> 16) & 0xFFU, g = (c >> 8) & 0xFFU, b = c & 0xFFU;
                    uint32_t m = r > g ? (r > b ? r : b) : (g > b ? g : b);
                    if (m > mx) mx = m;
                }
            }
            e2_peaks[ei] = mx;
        }
        CHECK(e2_peaks[0] < 243U && e2_peaks[1] >= 115U && e2_peaks[1] <= 145U &&
              e2_peaks[2] >= 36U && e2_peaks[2] <= 52U && e2_peaks[3] <= 20U &&
              e2_peaks[4] <= 3U && (e2_peaks[4] - e2_peaks[5]) <= 2U && e2_peaks[6] == 0U &&
              e2_peaks[1] > e2_peaks[2] && e2_peaks[2] > e2_peaks[3] &&
              e2_peaks[3] > e2_peaks[4] && e2_peaks[4] >= e2_peaks[5],
              "P0-1 E2 exit fades monotonically in sRGB with no f432->f433 hard cut and m_op on m_blur<=0.06");

        /* P0-2 regression: wordmark DoF fade-in uses sRGB-multiplied alpha curve (f233 & f240) */
        rec_intro_render_frame_mt_us(pool, fb_4t, home_ref, 2000000ULL, 0, 3199, &dy0, &dy1);
        uint64_t f240_wm_fg = 0ULL;
        for (int32_t y = 1490; y <= 1630; ++y) {
            const uint32_t *row = fb_4t + (size_t)y * 1440U;
            for (int32_t x = 480; x <= 1260; ++x) {
                uint32_t c = row[x];
                uint32_t r = (c >> 16) & 0xFFU, g = (c >> 8) & 0xFFU, b = c & 0xFFU;
                uint32_t m = r > g ? (r > b ? r : b) : (g > b ? g : b);
                if (m >= 24U) f240_wm_fg++;
            }
        }
        rec_intro_render_frame_mt_us(pool, fb_4t, home_ref, 1941667ULL, 0, 3199, &dy0, &dy1);
        uint64_t f233_all_fg = 0ULL;
        for (int32_t y = 1400; y < 1800; ++y) {
            const uint32_t *row = fb_4t + (size_t)y * 1440U;
            for (int32_t x = 160; x < 1280; ++x) {
                uint32_t c = row[x];
                uint32_t r = (c >> 16) & 0xFFU, g = (c >> 8) & 0xFFU, b = c & 0xFFU;
                uint32_t m = r > g ? (r > b ? r : b) : (g > b ? g : b);
                if (m >= 24U) f233_all_fg++;
            }
        }
        CHECK(f240_wm_fg >= 19000ULL && f240_wm_fg <= 25000ULL &&
              f233_all_fg >= 44000ULL && f233_all_fg <= 49000ULL,
              "P0-2 wordmark DoF fade-in matches sRGB opacity curve at f233 and f240");

        /* P2-1 regression: microsecond API hits exact f142 handoff (no 1-frame lag) and 1T==4T */
        uint64_t us_chk[] = { 1183333ULL, 2000000ULL, 3222000ULL, 3425000ULL, 3500000ULL, 3608333ULL };
        int us_mt_ok = 1;
        int32_t f142_x0 = 1440, f142_x1 = -1;
        for (size_t ui = 0U; ui < sizeof(us_chk) / sizeof(us_chk[0]); ++ui) {
            rec_intro_render_frame_mt_us(NULL, fb_1t, home_ref, us_chk[ui], 0, 3199, &dy0, &dy1);
            rec_intro_render_frame_mt_us(pool, fb_4t, home_ref, us_chk[ui], 0, 3199, &dy0, &dy1);
            if (memcmp(fb_1t, fb_4t, n_px * sizeof(uint32_t)) != 0) us_mt_ok = 0;
            if (ui == 0U) {
                for (int32_t y = 1400; y < 1800; ++y) {
                    const uint32_t *row = fb_4t + (size_t)y * 1440U;
                    for (int32_t x = 400; x < 1000; ++x) {
                        uint32_t c = row[x];
                        uint32_t r = (c >> 16) & 0xFFU, g = (c >> 8) & 0xFFU, b = c & 0xFFU;
                        uint32_t m = r > g ? (r > b ? r : b) : (g > b ? g : b);
                        if (m > 16U) {
                            if (x < f142_x0) f142_x0 = x;
                            if (x > f142_x1) f142_x1 = x;
                        }
                    }
                }
            }
        }
        CHECK(us_mt_ok == 1 && f142_x0 == 484 && f142_x1 == 889,
              "P2-1 microsecond API hits exact f142 handoff x=[484..889] with 1T==4T parity");

        rec_intro_pool_destroy(pool);
    }

    /* P1-1 regression: paeonia_vec_raster_row zero underflow on sub-1e-6 sliver + decode overflow guards */
    paeonia_vec_scene_t *sliver_sc = (paeonia_vec_scene_t *)calloc(1U, sizeof(*sliver_sc));
    CHECK(sliver_sc != NULL, "allocate synthetic sliver vector scene");
    if (sliver_sc) {
        sliver_sc->canvas_w = 16;
        sliver_sc->canvas_h = 16;
        sliver_sc->layers[0].edge_start = 0U;
        sliver_sc->layers[0].edge_count = 2U;
        sliver_sc->layers[0].min_x = 0;
        sliver_sc->layers[0].max_x = 15;
        sliver_sc->layers[0].min_y = 0;
        sliver_sc->layers[0].max_y = 2;
        sliver_sc->layers[0].fallback_full = 1;
        sliver_sc->edges[0] = (paeonia_vec_edge_t){ 0.0f, 0.0f, 0.0f, 2.0f, 0.0f };
        sliver_sc->edges[1] = (paeonia_vec_edge_t){ nextafterf(0.0f, 1.0f), 0.0f, nextafterf(0.0f, 1.0f), 2.0f, 0.0f };
        float cov_buf[16];
        paeonia_vec_raster_row(sliver_sc, 0U, 0, 0, 15, cov_buf);
        sliver_sc->edges[0] = (paeonia_vec_edge_t){ 15.0f, 0.0f, 15.0f, 2.0f, 0.0f };
        sliver_sc->edges[1] = (paeonia_vec_edge_t){ nextafterf(15.0f, 16.0f), 0.0f, nextafterf(15.0f, 16.0f), 2.0f, 0.0f };
        float cov_one = -1.0f;
        paeonia_vec_raster_row(sliver_sc, 0U, 0, 15, 15, &cov_one);
        uint8_t dummy_b = 0U;
        uint16_t dummy_s = 0U;
        int16_t dummy_xy = 0;
        int ov1 = paeonia_vec_decode_stream(&dummy_b, 1U, &dummy_s, UINT32_MAX, &dummy_xy, &dummy_xy, 1U);
        int ov2 = paeonia_vec_decode_stream(&dummy_b, 1U, &dummy_s, 0U, &dummy_xy, &dummy_xy, 0x40000000U);
        CHECK(cov_buf[0] >= 0.0f && cov_one >= 0.0f && ov1 < 0 && ov2 < 0,
              "P1-1 vector rasterizer prevents out_cov[-1] underflow and rejects decode size overflow");
        free(sliver_sc);
    }

    free(home_ref);
    free(fb_1t);
    free(fb_4t);
}

static uint64_t g_present_calls = 0ULL;
static void dummy_present_cb(int32_t x1, int32_t y1, int32_t x2, int32_t y2,
                             const uint8_t *px, int is_last, void *user_ctx) {
    (void)x1; (void)y1; (void)x2; (void)y2; (void)px; (void)is_last; (void)user_ctx;
    g_present_calls++;
}

static void test_lvgl_ui_headless(void) {
    rec_pin_state_t pin;
    memset(&pin, 0, sizeof(pin));
    rec_ui_ctx_t ui;
    memset(&ui, 0, sizeof(ui));
    g_present_calls = 0ULL;
    CHECK(rec_ui_init(&ui, NULL, REC_THEME_OLED_DARK, &pin, dummy_present_cb, NULL, NULL) == 0,
          "rec_ui_init succeeds headless with built-in fallback font");
    rec_ui_tick(&ui, 32U);
    CHECK(g_present_calls > 0ULL, "LVGL headless UI flushes rendered frames");
    rec_ui_set_theme(&ui, REC_THEME_HMOS_LIGHT);
    rec_ui_set_lang(&ui, REC_LANG_EN);
    CHECK(rec_i18n_get_active_lang() == REC_LANG_EN, "rec_ui_set_lang syncs global active lang");
    rec_ui_tick(&ui, 32U);
    rec_ui_set_lang(&ui, REC_LANG_ZH);
    rec_ui_destroy(&ui);
}

static void test_charger_core_smoke(const char *td) {
    char mdir[512], mfile[640];
    snprintf(mdir, sizeof(mdir), "%s/chg_run", td);
    (void)mkdir(mdir, 0755);
    snprintf(mfile, sizeof(mfile), "%s/dijun_recovery_mode", mdir);
    int fd = open(mfile, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    if (fd >= 0) {
        ssize_t w = write(fd, "charger\n", 8U);
        (void)w;
        close(fd);
    }
    char *av_chg[] = { (char *)"dijun-recovery", (char *)"--mode=charger", NULL };
    char *av_def[] = { (char *)"dijun-recovery", NULL };
    CHECK(rec_charger_detect_mode(2, av_chg, "/nonexistent") == 1,
          "charger core smoke: --mode=charger detected");
    CHECK(rec_charger_detect_mode(1, av_def, mfile) == 1,
          "charger core smoke: /run/dijun_recovery_mode fallback detected");

    rec_charger_fsm_t fsm;
    rec_charger_fsm_init(&fsm, NULL, 0ULL);
    rec_charger_telemetry_t tel;
    memset(&tel, 0, sizeof(tel));
    tel.online_valid = 1; tel.charger_online = 1; tel.usb_online = 1;
    tel.capacity_valid = 1; tel.capacity_pct = 105;
    (void)rec_charger_fsm_update_telemetry(&fsm, &tel, 0ULL);
    CHECK(fsm.tel.capacity_valid == 0 && fsm.tel.capacity_pct == 0 &&
          fsm.tel.speed != REC_CHG_SPEED_FULL,
          "charger core smoke: out-of-range capacity 105 invalidated (P1-08)");
    CHECK((rec_charger_fsm_tick(&fsm, 10000ULL) & REC_CHG_EV_SCREEN_BLANKED) != 0U,
          "charger core smoke: 10s auto-blank triggers");

    uint32_t *fb = (uint32_t *)calloc(360U * 800U, sizeof(uint32_t));
    rec_charger_render_stats_t st;
    CHECK(fb != NULL &&
          rec_charger_render_frame(fb, 360U, 800U, &fsm, REC_LANG_ZH, 0ULL, &st) == 0 &&
          st.black_ratio_permille > 900U,
          "charger core smoke: OLED render >90% pure black");
    free(fb);
    (void)unlink(mfile);
    (void)rmdir(mdir);
}

/* Extern helpers implemented in core/src/rec_storage_box.c and core/src/rec_terminal.c */
typedef ssize_t (*core_inf_read_fn)(void *ctx, uint8_t *buf, size_t cap);
typedef int (*core_inf_write_fn)(void *ctx, const uint8_t *buf, size_t len);
extern int rec_inflate_stream(core_inf_read_fn read_cb, void *read_ctx,
                              core_inf_write_fn write_cb, void *write_ctx,
                              uint64_t max_in_bytes, uint64_t max_out_bytes,
                              uint64_t *out_in_consumed, uint64_t *out_emitted);
extern int rec_storage_extract_zip_fd_ex(int zfd, const char *dest_dir,
                                         uint64_t max_file_bytes,
                                         uint64_t max_total_bytes,
                                         uint32_t max_entries,
                                         int *out_has_paeoniaos_mod,
                                         int *out_has_update_binary,
                                         char *out_sota_entry, size_t sota_cap);
extern void rec_term_exec_sh_or_exit(const char *sh_path, char *const argv[], char *const envp[]);

typedef struct {
    const uint8_t *data;
    size_t len;
    size_t pos;
    size_t max_chunk;
} core_mem_rd_t;

typedef struct {
    uint8_t *buf;
    size_t cap;
    size_t len;
    uint32_t crc;
    int sink_only;
} core_mem_wr_t;

static ssize_t core_mem_read_cb(void *ctx, uint8_t *buf, size_t cap) {
    core_mem_rd_t *r = (core_mem_rd_t *)ctx;
    if (r->pos >= r->len) return 0;
    size_t rem = r->len - r->pos;
    size_t ask = rem < cap ? rem : cap;
    if (r->max_chunk > 0U && ask > r->max_chunk) ask = r->max_chunk;
    memcpy(buf, r->data + r->pos, ask);
    r->pos += ask;
    return (ssize_t)ask;
}

static int core_mem_write_cb(void *ctx, const uint8_t *buf, size_t len) {
    core_mem_wr_t *w = (core_mem_wr_t *)ctx;
    w->crc = rec_crc32_update(w->crc, buf, len);
    if (!w->sink_only) {
        if (len > w->cap - w->len) return -1;
        memcpy(w->buf + w->len, buf, len);
    }
    w->len += len;
    return 0;
}

static void core_put_le16(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)(v & 0xFFU);
    p[1] = (uint8_t)((v >> 8U) & 0xFFU);
}
static void core_put_le32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v & 0xFFU);
    p[1] = (uint8_t)((v >> 8U) & 0xFFU);
    p[2] = (uint8_t)((v >> 16U) & 0xFFU);
    p[3] = (uint8_t)((v >> 24U) & 0xFFU);
}
static void core_put_le64(uint8_t *p, uint64_t v) {
    core_put_le32(p, (uint32_t)(v & 0xFFFFFFFFULL));
    core_put_le32(p + 4U, (uint32_t)(v >> 32U));
}

typedef struct {
    const uint8_t *name;
    uint16_t name_len;
    uint16_t method;
    uint16_t gpbf;
    uint16_t vmb;
    uint32_t ext_attr;
    uint32_t crc;
    const uint8_t *comp;
    uint32_t comp_len;
    uint32_t uncomp_len;
} core_zip_item_t;

static int core_write_std_zip(const char *path, const core_zip_item_t *items, size_t n,
                              size_t *out_total_sz, size_t *out_cd_off) {
    size_t cap = 64U;
    for (size_t i = 0U; i < n; ++i) {
        cap += 30U + items[i].name_len + items[i].comp_len + 46U + items[i].name_len + 16U;
    }
    uint8_t *buf = (uint8_t *)calloc(1U, cap);
    if (!buf) return -1;
    uint32_t *offs = (uint32_t *)calloc(n > 0U ? n : 1U, sizeof(uint32_t));
    if (!offs) { free(buf); return -1; }

    size_t pos = 0U;
    for (size_t i = 0U; i < n; ++i) {
        offs[i] = (uint32_t)pos;
        core_put_le32(buf + pos, 0x04034B50U);
        core_put_le16(buf + pos + 4U, 20U);
        core_put_le16(buf + pos + 6U, items[i].gpbf);
        core_put_le16(buf + pos + 8U, items[i].method);
        if ((items[i].gpbf & 0x0008U) == 0U) {
            core_put_le32(buf + pos + 14U, items[i].crc);
            core_put_le32(buf + pos + 18U, items[i].comp_len);
            core_put_le32(buf + pos + 22U, items[i].uncomp_len);
        }
        core_put_le16(buf + pos + 26U, items[i].name_len);
        core_put_le16(buf + pos + 28U, 0U);
        memcpy(buf + pos + 30U, items[i].name, items[i].name_len);
        pos += 30U + items[i].name_len;
        if (items[i].comp_len > 0U && items[i].comp) {
            memcpy(buf + pos, items[i].comp, items[i].comp_len);
            pos += items[i].comp_len;
        }
        if ((items[i].gpbf & 0x0008U) != 0U) {
            core_put_le32(buf + pos, 0x08074B50U);
            core_put_le32(buf + pos + 4U, items[i].crc);
            core_put_le32(buf + pos + 8U, items[i].comp_len);
            core_put_le32(buf + pos + 12U, items[i].uncomp_len);
            pos += 16U;
        }
    }
    size_t cd_off = pos;
    for (size_t i = 0U; i < n; ++i) {
        core_put_le32(buf + pos, 0x02014B50U);
        core_put_le16(buf + pos + 4U, items[i].vmb ? items[i].vmb : (uint16_t)0x0314U);
        core_put_le16(buf + pos + 6U, 20U);
        core_put_le16(buf + pos + 8U, items[i].gpbf);
        core_put_le16(buf + pos + 10U, items[i].method);
        core_put_le32(buf + pos + 16U, items[i].crc);
        core_put_le32(buf + pos + 20U, items[i].comp_len);
        core_put_le32(buf + pos + 24U, items[i].uncomp_len);
        core_put_le16(buf + pos + 28U, items[i].name_len);
        core_put_le32(buf + pos + 38U, items[i].ext_attr);
        core_put_le32(buf + pos + 42U, offs[i]);
        memcpy(buf + pos + 46U, items[i].name, items[i].name_len);
        pos += 46U + items[i].name_len;
    }
    size_t cd_sz = pos - cd_off;
    core_put_le32(buf + pos, 0x06054B50U);
    core_put_le16(buf + pos + 8U, (uint16_t)n);
    core_put_le16(buf + pos + 10U, (uint16_t)n);
    core_put_le32(buf + pos + 12U, (uint32_t)cd_sz);
    core_put_le32(buf + pos + 16U, (uint32_t)cd_off);
    pos += 22U;

    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    int ok = 0;
    if (fd >= 0) {
        ssize_t w = write(fd, buf, pos);
        if (w == (ssize_t)pos) ok = 1;
        close(fd);
    }
    free(offs);
    free(buf);
    if (out_total_sz) *out_total_sz = pos;
    if (out_cd_off) *out_cd_off = cd_off;
    return ok ? 0 : -1;
}

typedef struct {
    int tid;
    int ok;
} core_inf_mt_arg_t;

static void *core_inflate_mt_worker(void *arg) {
    static const uint8_t kDynLz[74] = {
        0x45U, 0x8aU, 0x51U, 0x0eU, 0xc0U, 0x20U, 0x08U, 0x43U, 0xcfU, 0xaaU, 0x28U, 0x8aU,
        0xdbU, 0xfdU, 0xbfU, 0xd7U, 0x3aU, 0x1aU, 0x12U, 0x9aU, 0xf0U, 0xdaU, 0xd7U, 0xbaU,
        0xf9U, 0xdaU, 0xf1U, 0xbcU, 0xadU, 0xdbU, 0x98U, 0x7cU, 0xe3U, 0x5cU, 0x10U, 0xe2U,
        0xfeU, 0x02U, 0x61U, 0x71U, 0x4aU, 0xcdU, 0x45U, 0xe8U, 0x52U, 0x11U, 0x16U, 0x51U,
        0x6aU, 0x2eU, 0xc2U, 0x29U, 0x15U, 0x61U, 0xb1U, 0x4bU, 0xcdU, 0x45U, 0x38U, 0xa4U,
        0x22U, 0x2cU, 0x56U, 0xa9U, 0xb9U, 0x08U, 0x4dU, 0x2aU, 0xc2U, 0xc2U, 0x4bU, 0xcdU,
        0xe5U, 0x03U
    };
    core_inf_mt_arg_t *a = (core_inf_mt_arg_t *)arg;
    a->ok = 1;
    uint8_t out[256];
    for (int iter = 0; iter < 64; ++iter) {
        core_mem_rd_t rd = { kDynLz, sizeof(kDynLz), 0U, (size_t)((a->tid + iter) % 7 + 1) };
        core_mem_wr_t wr = { out, sizeof(out), 0U, 0U, 0 };
        uint64_t cons = 0ULL, emit = 0ULL;
        if (rec_inflate_stream(core_mem_read_cb, &rd, core_mem_write_cb, &wr,
                               sizeof(kDynLz), sizeof(out), &cons, &emit) != 0 ||
            cons != sizeof(kDynLz) || emit != 235ULL || wr.crc != 0x58707804U) {
            a->ok = 0;
            break;
        }
    }
    return NULL;
}

static void core_rm_tree_small(const char *path) {
    struct stat st;
    if (lstat(path, &st) != 0) return;
    if (S_ISDIR(st.st_mode)) {
        DIR *d = opendir(path);
        if (d) {
            struct dirent *de;
            while ((de = readdir(d)) != NULL) {
                if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) continue;
                char sub[1280];
                int n = snprintf(sub, sizeof(sub), "%s/%s", path, de->d_name);
                if (n > 0 && (size_t)n < sizeof(sub)) core_rm_tree_small(sub);
            }
            closedir(d);
        }
        (void)rmdir(path);
    } else {
        (void)unlink(path);
    }
}

static void test_rfc1951_inflate_zip_and_term_fail(const char *td) {
    static const uint8_t kShFixed[60] = {
        0x53U, 0x56U, 0xd4U, 0x4fU, 0xcaU, 0xccU, 0xd3U, 0x2fU, 0xceU, 0xe0U, 0x4aU, 0x4dU,
        0xceU, 0xc8U, 0x57U, 0x70U, 0x71U, 0x75U, 0xf3U, 0x71U, 0x0cU, 0x71U, 0x75U, 0x89U,
        0xf7U, 0xf7U, 0x56U, 0xb0U, 0x53U, 0x50U, 0x52U, 0xf1U, 0xf5U, 0x77U, 0x09U, 0x70U,
        0x0cU, 0xf1U, 0xd0U, 0xcfU, 0x4dU, 0x2cU, 0xcaU, 0x4eU, 0x2dU, 0xd2U, 0x2bU, 0xa9U,
        0x28U, 0x51U, 0xe2U, 0x4aU, 0xadU, 0xc8U, 0x2cU, 0x51U, 0x30U, 0xe0U, 0x02U, 0x00U
    };
    static const uint8_t kDynLitOnly[76] = {
        0x05U, 0xc1U, 0x01U, 0x01U, 0x00U, 0x00U, 0x08U, 0xc3U, 0xa0U, 0x6cU, 0xecU, 0xf6U,
        0xcfU, 0x24U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U,
        0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U,
        0x00U, 0x00U, 0x00U, 0x54U, 0x55U, 0x55U, 0x55U, 0x55U, 0x55U, 0x55U, 0x55U, 0x55U,
        0x55U, 0x55U, 0x55U, 0x55U, 0x55U, 0x55U, 0x55U, 0x55U, 0x55U, 0x55U, 0x55U, 0x6dU,
        0xdbU, 0xb6U, 0x6dU, 0xdbU, 0xb6U, 0x6dU, 0xdbU, 0xb6U, 0x6dU, 0xdbU, 0x76U, 0x77U,
        0x77U, 0x77U, 0x77U, 0xf7U
    };
    static const uint8_t kDynLz[74] = {
        0x45U, 0x8aU, 0x51U, 0x0eU, 0xc0U, 0x20U, 0x08U, 0x43U, 0xcfU, 0xaaU, 0x28U, 0x8aU,
        0xdbU, 0xfdU, 0xbfU, 0xd7U, 0x3aU, 0x1aU, 0x12U, 0x9aU, 0xf0U, 0xdaU, 0xd7U, 0xbaU,
        0xf9U, 0xdaU, 0xf1U, 0xbcU, 0xadU, 0xdbU, 0x98U, 0x7cU, 0xe3U, 0x5cU, 0x10U, 0xe2U,
        0xfeU, 0x02U, 0x61U, 0x71U, 0x4aU, 0xcdU, 0x45U, 0xe8U, 0x52U, 0x11U, 0x16U, 0x51U,
        0x6aU, 0x2eU, 0xc2U, 0x29U, 0x15U, 0x61U, 0xb1U, 0x4bU, 0xcdU, 0x45U, 0x38U, 0xa4U,
        0x22U, 0x2cU, 0x56U, 0xa9U, 0xb9U, 0x08U, 0x4dU, 0x2aU, 0xc2U, 0xc2U, 0x4bU, 0xcdU,
        0xe5U, 0x03U
    };
    static const uint8_t kWinWrap[60] = {
        0xedU, 0xc1U, 0x31U, 0x01U, 0x00U, 0x00U, 0x0cU, 0x02U, 0xa0U, 0x6cU, 0xaeU, 0x7fU,
        0xa8U, 0x3dU, 0x76U, 0xf0U, 0x01U, 0x02U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U,
        0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0xccU, 0x1dU, 0x00U,
        0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U,
        0x00U, 0x00U, 0x30U, 0x17U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x80U, 0x7aU
    };
    static const uint8_t kBomb64K[78] = {
        0xedU, 0xc1U, 0x01U, 0x01U, 0x00U, 0x00U, 0x00U, 0x80U, 0x90U, 0xfeU, 0xafU, 0xeeU,
        0x08U, 0x0aU, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U,
        0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U,
        0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U,
        0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U,
        0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U,
        0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x6aU
    };
    static const uint8_t kMultiSync[41] = {
        0x2aU, 0x48U, 0x2cU, 0x2aU, 0x31U, 0xd4U, 0x4dU, 0xcbU, 0xacU, 0x48U, 0x4dU, 0xd1U,
        0x05U, 0x00U, 0x00U, 0x00U, 0xffU, 0xffU, 0x2bU, 0x00U, 0xb2U, 0x8dU, 0x74U, 0x13U,
        0xd3U, 0x4aU, 0x52U, 0x8bU, 0x74U, 0x8bU, 0x2bU, 0xf3U, 0x92U, 0x75U, 0xd3U, 0x72U,
        0x4aU, 0x8bU, 0x33U, 0x14U, 0x01U
    };
    static const uint8_t kDist32K[87] = {
        0xedU, 0xc1U, 0xa1U, 0x0dU, 0xc0U, 0x20U, 0x00U, 0x00U, 0x30U, 0x39U, 0x83U, 0xc1U,
        0xceU, 0x60U, 0xb0U, 0x33U, 0x5cU, 0x80U, 0xe1U, 0x02U, 0xb2U, 0x84U, 0x0bU, 0x30U,
        0x5cU, 0x80U, 0xe1U, 0xf6U, 0x1dU, 0xb2U, 0xb6U, 0xd7U, 0xfdU, 0xd4U, 0x3eU, 0x77U,
        0x48U, 0xa5U, 0x8dU, 0x75U, 0x62U, 0x7eU, 0x01U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U,
        0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U,
        0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U,
        0x00U, 0xe0U, 0x87U, 0xaeU, 0xfbU, 0xa9U, 0x7dU, 0xeeU, 0x90U, 0x4aU, 0x1bU, 0xebU,
        0xc4U, 0xfcU, 0x01U
    };
    static const uint8_t kSingleDist[23] = {
        0xedU, 0xc1U, 0x01U, 0x01U, 0x00U, 0x00U, 0x08U, 0x80U, 0xa0U, 0x9bU, 0xd5U, 0xffU,
        0x21U, 0x0dU, 0x11U, 0x18U, 0x20U, 0x6bU, 0x81U, 0xacU, 0x03U, 0xb2U, 0x1eU
    };
    static const uint8_t kEmptyDef[2] = { 0x03U, 0x00U };
    static const uint8_t kStoredBlk[10] = { 0x01U, 0x05U, 0x00U, 0xfaU, 0xffU, 'h', 'e', 'l', 'l', 'o' };

    /* 1. Raw RFC 1951 inflate positive matrix (with 1-byte streaming chunks too) */
    {
        uint8_t out[512];
        uint64_t cons = 0ULL, emit = 0ULL;
        core_mem_rd_t r0 = { kStoredBlk, sizeof(kStoredBlk), 0U, 1U };
        core_mem_wr_t w0 = { out, sizeof(out), 0U, 0U, 0 };
        CHECK(rec_inflate_stream(core_mem_read_cb, &r0, core_mem_write_cb, &w0,
                                 sizeof(kStoredBlk), 5ULL, &cons, &emit) == 0 &&
              cons == sizeof(kStoredBlk) && emit == 5ULL && memcmp(out, "hello", 5U) == 0,
              "rfc1951 stored block BTYPE=00 exact 1-byte stream");

        core_mem_rd_t re = { kEmptyDef, sizeof(kEmptyDef), 0U, 1U };
        core_mem_wr_t we = { out, sizeof(out), 0U, 0U, 0 };
        CHECK(rec_inflate_stream(core_mem_read_cb, &re, core_mem_write_cb, &we,
                                 sizeof(kEmptyDef), 0ULL, &cons, &emit) == 0 &&
              cons == 2ULL && emit == 0ULL && we.crc == 0U,
              "rfc1951 empty fixed deflate stream with max_out=0");

        core_mem_rd_t rf = { kShFixed, sizeof(kShFixed), 0U, 3U };
        core_mem_wr_t wf = { out, sizeof(out), 0U, 0U, 0 };
        CHECK(rec_inflate_stream(core_mem_read_cb, &rf, core_mem_write_cb, &wf,
                                 sizeof(kShFixed), 58ULL, &cons, &emit) == 0 &&
              cons == sizeof(kShFixed) && emit == 58ULL && wf.crc == 0xebbf5148U,
              "rfc1951 fixed Huffman BTYPE=01 matches CRC32");

        core_mem_rd_t rl = { kDynLitOnly, sizeof(kDynLitOnly), 0U, 5U };
        core_mem_wr_t wl = { out, sizeof(out), 0U, 0U, 0 };
        CHECK(rec_inflate_stream(core_mem_read_cb, &rl, core_mem_write_cb, &wl,
                                 sizeof(kDynLitOnly), 320ULL, &cons, &emit) == 0 &&
              cons == sizeof(kDynLitOnly) && emit == 320ULL && wl.crc == 0x7ef9eb1cU,
              "rfc1951 dynamic literal-only Huffman (empty dist tree)");

        core_mem_rd_t rd = { kDynLz, sizeof(kDynLz), 0U, 2U };
        core_mem_wr_t wd = { out, sizeof(out), 0U, 0U, 0 };
        CHECK(rec_inflate_stream(core_mem_read_cb, &rd, core_mem_write_cb, &wd,
                                 sizeof(kDynLz), 235ULL, &cons, &emit) == 0 &&
              cons == sizeof(kDynLz) && emit == 235ULL && wd.crc == 0x58707804U,
              "rfc1951 dynamic Huffman BTYPE=10 with LZ77 matches");

        core_mem_rd_t rm = { kMultiSync, sizeof(kMultiSync), 0U, 1U };
        core_mem_wr_t wm = { out, sizeof(out), 0U, 0U, 0 };
        CHECK(rec_inflate_stream(core_mem_read_cb, &rm, core_mem_write_cb, &wm,
                                 sizeof(kMultiSync), 64ULL, &cons, &emit) == 0 &&
              cons == sizeof(kMultiSync) && emit == 35ULL && wm.crc == 0x9834b3cfU,
              "rfc1951 multi-block with Z_SYNC_FLUSH empty stored block");

        core_mem_rd_t rs = { kSingleDist, sizeof(kSingleDist), 0U, 0U };
        core_mem_wr_t ws = { NULL, 0U, 0U, 0U, 1 };
        CHECK(rec_inflate_stream(core_mem_read_cb, &rs, core_mem_write_cb, &ws,
                                 sizeof(kSingleDist), 3072ULL, &cons, &emit) == 0 &&
              cons == sizeof(kSingleDist) && emit == 3072ULL && ws.crc == 0x82d3ec27U,
              "rfc1951 dynamic Z_RLE single-code distance tree");

        core_mem_rd_t rw = { kWinWrap, sizeof(kWinWrap), 0U, 0U };
        core_mem_wr_t ww = { NULL, 0U, 0U, 0U, 1 };
        CHECK(rec_inflate_stream(core_mem_read_cb, &rw, core_mem_write_cb, &ww,
                                 sizeof(kWinWrap), 40000ULL, &cons, &emit) == 0 &&
              cons == sizeof(kWinWrap) && emit == 40000ULL && ww.crc == 0x9586d93fU,
              "rfc1951 40000B sliding window wraparound");

        core_mem_rd_t r32 = { kDist32K, sizeof(kDist32K), 0U, 0U };
        core_mem_wr_t w32 = { NULL, 0U, 0U, 0U, 1 };
        CHECK(rec_inflate_stream(core_mem_read_cb, &r32, core_mem_write_cb, &w32,
                                 sizeof(kDist32K), 32784ULL, &cons, &emit) == 0 &&
              cons == sizeof(kDist32K) && emit == 32784ULL && w32.crc == 0xa908b847U,
              "rfc1951 exact distance=32768 back-reference");

        /* Exact max_out boundary: 65536 passes, 65535 fails with overflow */
        core_mem_rd_t rb1 = { kBomb64K, sizeof(kBomb64K), 0U, 0U };
        core_mem_wr_t wb1 = { NULL, 0U, 0U, 0U, 1 };
        CHECK(rec_inflate_stream(core_mem_read_cb, &rb1, core_mem_write_cb, &wb1,
                                 sizeof(kBomb64K), 65536ULL, &cons, &emit) == 0 &&
              emit == 65536ULL && wb1.crc == 0xd7978eebU,
              "rfc1951 exact max_out=65536 accepted");
        core_mem_rd_t rb2 = { kBomb64K, sizeof(kBomb64K), 0U, 0U };
        core_mem_wr_t wb2 = { NULL, 0U, 0U, 0U, 1 };
        CHECK(rec_inflate_stream(core_mem_read_cb, &rb2, core_mem_write_cb, &wb2,
                                 sizeof(kBomb64K), 65535ULL, &cons, &emit) < 0,
              "rfc1951 max_out=65535 rejects 65536B stream (zip-bomb guard)");
    }

    /* 2. Raw RFC 1951 malformed bitstream negative checks (exact error code per branch) */
    {
        uint64_t cons = 0ULL, emit = 0ULL;
        const uint8_t bad_btype3[] = { 0x07U, 0x00U };
        const uint8_t bad_nlen[] = { 0x01U, 0x02U, 0x00U, 0x00U, 0x00U, 'a', 'b' };
        const uint8_t bad_trunc_stored[] = { 0x01U, 0x05U, 0x00U, 0xfaU, 0xffU, 'a', 'b' };
        const uint8_t bad_dist_past_start[] = { 0x03U, 0x02U };
        const uint8_t bad_sym_286[] = { 0x1bU, 0x03U };
        const uint8_t bad_sym_287[] = { 0x1bU, 0x07U };
        const uint8_t bad_dist_30[] = { 0x73U, 0x04U, 0x3eU };
        const uint8_t bad_dist_31[] = { 0x73U, 0x04U, 0x7eU };
        const uint8_t bad_hlit[] = { 0xf5U, 0x00U, 0x00U };
        const uint8_t bad_hdist[] = { 0x05U, 0x1eU, 0x00U };
        const uint8_t bad_cl_over[] = { 0x05U, 0x00U, 0x92U, 0x04U };
        const uint8_t bad_cl_incomp[] = { 0x05U, 0x00U, 0x04U, 0x00U };
        const uint8_t bad_rep16_idx0[] = { 0x05U, 0x00U, 0x02U, 0x24U };
        const uint8_t bad_rep18_over[] = { 0x05U, 0x00U, 0x80U, 0xe4U, 0xffU, 0x1fU };
        const uint8_t bad_no_eob[] = {
            0x05U, 0xc0U, 0x01U, 0x09U, 0x00U, 0x00U, 0x00U, 0x00U, 0x10U, 0xfeU, 0xbfU, 0x06U
        };
        const uint8_t bad_single_unassigned[] = {
            0x05U, 0xc0U, 0x01U, 0x09U, 0x00U, 0x00U, 0x00U, 0x00U, 0x90U, 0xffU, 0xafU, 0x15U
        };
        const uint8_t bad_empty_dist_ref[] = {
            0x0dU, 0xc0U, 0x01U, 0x09U, 0x00U, 0x00U, 0x00U, 0x00U, 0x90U, 0xffU, 0xafU, 0x29U, 0x00U
        };

        const struct { const uint8_t *p; size_t n; int exp_rc; const char *lbl; } bads[] = {
            { bad_btype3, sizeof(bad_btype3), -5, "rejects reserved BTYPE=3" },
            { bad_nlen, sizeof(bad_nlen), -6, "rejects stored LEN/NLEN mismatch" },
            { bad_trunc_stored, sizeof(bad_trunc_stored), -4, "rejects truncated stored block" },
            { bad_dist_past_start, sizeof(bad_dist_past_start), -9, "rejects distance > total_out" },
            { bad_sym_286, sizeof(bad_sym_286), -8, "rejects invalid litlen symbol 286" },
            { bad_sym_287, sizeof(bad_sym_287), -8, "rejects invalid litlen symbol 287" },
            { bad_dist_30, sizeof(bad_dist_30), -9, "rejects invalid distance symbol 30" },
            { bad_dist_31, sizeof(bad_dist_31), -9, "rejects invalid distance symbol 31" },
            { bad_hlit, sizeof(bad_hlit), -7, "rejects dynamic HLIT > 286" },
            { bad_hdist, sizeof(bad_hdist), -7, "rejects dynamic HDIST > 30" },
            { bad_cl_over, sizeof(bad_cl_over), -7, "rejects oversubscribed Huffman CL tree" },
            { bad_cl_incomp, sizeof(bad_cl_incomp), -7, "rejects incomplete Huffman CL tree" },
            { bad_rep16_idx0, sizeof(bad_rep16_idx0), -7, "rejects RLE code 16 at index 0" },
            { bad_rep18_over, sizeof(bad_rep18_over), -7, "rejects RLE code 18 overshoot" },
            { bad_no_eob, sizeof(bad_no_eob), -7, "rejects dynamic tree missing EOB symbol 256" },
            { bad_single_unassigned, sizeof(bad_single_unassigned), -8, "rejects unassigned bit in 1-code tree" },
            { bad_empty_dist_ref, sizeof(bad_empty_dist_ref), -9, "rejects back-ref with empty dist tree" },
            { kDynLz, 10U, -4, "rejects truncated dynamic Huffman stream" },
            { kShFixed, sizeof(kShFixed) - 1U, -4, "rejects truncated fixed Huffman stream" },
            { kEmptyDef, 0U, -4, "rejects 0-byte deflate stream" },
            { kEmptyDef, 1U, -4, "rejects 1-byte truncated EOB" },
        };
        for (size_t i = 0U; i < sizeof(bads) / sizeof(bads[0]); ++i) {
            core_mem_rd_t r = { bads[i].p, bads[i].n, 0U, 0U };
            core_mem_wr_t w = { NULL, 0U, 0U, 0U, 1 };
            int got_rc = rec_inflate_stream(core_mem_read_cb, &r, core_mem_write_cb, &w,
                                            bads[i].n, 65536ULL, &cons, &emit);
            CHECK(got_rc == bads[i].exp_rc, bads[i].lbl);
        }
        CHECK(rec_inflate_stream(NULL, NULL, core_mem_write_cb, NULL, 0ULL, 0ULL, NULL, NULL) == -1,
              "rejects NULL callbacks");
    }

    /* 3. End-to-end ZIP extraction + security hardening tests */
    {
        char zroot[1152], zfile[1280], stage[1280], st_msg[256];
        snprintf(zroot, sizeof(zroot), "%s/zip_sec_test", td);
        (void)mkdir(zroot, 0755);

        /* 3a. Deflated module ZIP (fixed + dynamic + stored + empty + benign foo..bar.txt + bit-3 descriptor) */
        const char *stored_txt = "hello-stored";
        const core_zip_item_t ok_items[] = {
            { (const uint8_t *)"paeoniaos-module/", 17U, 0U, 0U, 0x0314U, 0x41ED0000U, 0U, NULL, 0U, 0U },
            { (const uint8_t *)"paeoniaos-module/install.sh", 27U, 8U, 0x0008U, 0x0314U, 0x81ED0000U,
              0xebbf5148U, kShFixed, (uint32_t)sizeof(kShFixed), 58U },
            { (const uint8_t *)"paeoniaos-module/dyn.bin", 24U, 8U, 0U, 0x0314U, 0x81A40000U,
              0x58707804U, kDynLz, (uint32_t)sizeof(kDynLz), 235U },
            { (const uint8_t *)"paeoniaos-module/foo..bar.txt", 29U, 0U, 0U, 0x0314U, 0x81A40000U,
              rec_crc32_ieee((const uint8_t *)stored_txt, 12U), (const uint8_t *)stored_txt, 12U, 12U },
            { (const uint8_t *)"paeoniaos-module/empty.dat", 26U, 8U, 0U, 0x0314U, 0x81A40000U,
              0U, kEmptyDef, 2U, 0U },
        };
        snprintf(zfile, sizeof(zfile), "%s/ok_deflate.zip", zroot);
        snprintf(stage, sizeof(stage), "%s/stage_ok", zroot);
        size_t zsz = 0U, cd_off = 0U;
        CHECK(core_write_std_zip(zfile, ok_items, 5U, &zsz, &cd_off) == 0, "write deflated module zip");
        CHECK(rec_storage_install_zip_package(zfile, NULL, 0, NULL, stage, st_msg, sizeof(st_msg)) == 0,
              "install deflated module zip succeeds in-process with O_CLOEXEC");
        char marker[1320];
        snprintf(marker, sizeof(marker), "%s/paeoniaos-module/marker.txt", stage);
        CHECK(access(marker, R_OK) == 0, "deflated install.sh executed and created marker");

        /* 3b. CRC32 1-bit tamper on deflated entry AND non-zero CRC on 0-byte entry */
        core_zip_item_t bad_crc = ok_items[2];
        bad_crc.crc ^= 1U;
        snprintf(zfile, sizeof(zfile), "%s/bad_crc.zip", zroot);
        snprintf(stage, sizeof(stage), "%s/stage_bad", zroot);
        (void)mkdir(stage, 0755);
        CHECK(core_write_std_zip(zfile, &bad_crc, 1U, NULL, NULL) == 0, "write bad-crc zip");
        int zfd = open(zfile, O_RDONLY | O_CLOEXEC);
        CHECK(zfd >= 0 && rec_storage_extract_zip_fd_ex(zfd, stage, 0ULL, 0ULL, 0U, NULL, NULL, NULL, 0U) < 0,
              "rejects 1-bit CRC32 tamper on deflated entry");
        if (zfd >= 0) close(zfd);
        char leaked[1320];
        snprintf(leaked, sizeof(leaked), "%s/paeoniaos-module/dyn.bin", stage);
        CHECK(access(leaked, F_OK) != 0, "unlinks partial file after CRC32 failure");

        core_zip_item_t bad_empty_crc = ok_items[4];
        bad_empty_crc.crc = 1U;
        CHECK(core_write_std_zip(zfile, &bad_empty_crc, 1U, NULL, NULL) == 0, "write bad-empty-crc zip");
        zfd = open(zfile, O_RDONLY | O_CLOEXEC);
        CHECK(zfd >= 0 && rec_storage_extract_zip_fd_ex(zfd, stage, 0ULL, 0ULL, 0U, NULL, NULL, NULL, 0U) < 0,
              "rejects non-zero CRC32 on 0-byte entry");
        if (zfd >= 0) close(zfd);

        /* 3c. Zip-bomb: single-file limit, total multi-file limit, spoofed small header, max_entries */
        core_zip_item_t bomb = {
            (const uint8_t *)"bomb.bin", 8U, 8U, 0U, 0x0314U, 0x81A40000U,
            0xd7978eebU, kBomb64K, (uint32_t)sizeof(kBomb64K), 65536U
        };
        CHECK(core_write_std_zip(zfile, &bomb, 1U, NULL, NULL) == 0, "write 64K bomb zip");
        zfd = open(zfile, O_RDONLY | O_CLOEXEC);
        CHECK(zfd >= 0 && rec_storage_extract_zip_fd_ex(zfd, stage, 65535ULL, 1048576ULL, 0U, NULL, NULL, NULL, 0U) < 0,
              "zip-bomb rejected when single entry exceeds max_file_bytes");
        if (zfd >= 0) close(zfd);

        core_zip_item_t bomb2[2] = { bomb, bomb };
        bomb2[1].name = (const uint8_t *)"bomb2.bin";
        bomb2[1].name_len = 9U;
        CHECK(core_write_std_zip(zfile, bomb2, 2U, NULL, NULL) == 0, "write 2x64K bomb zip");
        zfd = open(zfile, O_RDONLY | O_CLOEXEC);
        CHECK(zfd >= 0 && rec_storage_extract_zip_fd_ex(zfd, stage, 65536ULL, 100000ULL, 0U, NULL, NULL, NULL, 0U) < 0,
              "zip-bomb rejected when cumulative size exceeds max_total_bytes");
        CHECK(zfd >= 0 && rec_storage_extract_zip_fd_ex(zfd, stage, 65536ULL, 262144ULL, 1U, NULL, NULL, NULL, 0U) < 0,
              "zip-bomb rejected when entry count exceeds max_entries");
        if (zfd >= 0) close(zfd);

        core_zip_item_t spoof_bomb = bomb;
        spoof_bomb.uncomp_len = 16U; /* Header lies; stream emits 65536B */
        CHECK(core_write_std_zip(zfile, &spoof_bomb, 1U, NULL, NULL) == 0, "write spoofed-header bomb zip");
        zfd = open(zfile, O_RDONLY | O_CLOEXEC);
        CHECK(zfd >= 0 && rec_storage_extract_zip_fd_ex(zfd, stage, 0ULL, 0ULL, 0U, NULL, NULL, NULL, 0U) < 0,
              "zip-bomb with spoofed small uncomp_sz stopped by streaming inflate cap");
        if (zfd >= 0) close(zfd);

        /* 3d. Path traversal, absolute path, backslash, double-slash, dot, embedded NUL */
        const uint8_t nul_name[] = { 'a', 'b', '\0', 'c', 'd' };
        const struct { const uint8_t *nm; uint16_t len; const char *lbl; } evil_paths[] = {
            { (const uint8_t *)"../escape", 9U, "rejects ../escape" },
            { (const uint8_t *)"sub/../../escape", 16U, "rejects sub/../../escape" },
            { (const uint8_t *)"/abs/path", 9U, "rejects /abs/path" },
            { (const uint8_t *)"a\\b", 3U, "rejects backslash path" },
            { (const uint8_t *)"a//b", 4U, "rejects empty component a//b" },
            { (const uint8_t *)"./rel", 5U, "rejects ./ component" },
            { nul_name, 5U, "rejects embedded NUL in entry name" },
        };
        for (size_t i = 0U; i < sizeof(evil_paths) / sizeof(evil_paths[0]); ++i) {
            core_zip_item_t ep = {
                evil_paths[i].nm, evil_paths[i].len, 0U, 0U, 0x0314U, 0x81A40000U,
                rec_crc32_ieee((const uint8_t *)"x", 1U), (const uint8_t *)"x", 1U, 1U
            };
            CHECK(core_write_std_zip(zfile, &ep, 1U, NULL, NULL) == 0, "write evil path zip");
            zfd = open(zfile, O_RDONLY | O_CLOEXEC);
            CHECK(zfd >= 0 && rec_storage_extract_zip_fd_ex(zfd, stage, 0ULL, 0ULL, 0U, NULL, NULL, NULL, 0U) < 0,
                  evil_paths[i].lbl);
            if (zfd >= 0) close(zfd);
        }

        /* 3e. Symlink entry (S_IFLNK) & FIFO entry in Central Directory */
        core_zip_item_t sym_it = {
            (const uint8_t *)"link_etc", 8U, 0U, 0U, 0x0314U, 0xA1FF0000U,
            rec_crc32_ieee((const uint8_t *)"/etc", 4U), (const uint8_t *)"/etc", 4U, 4U
        };
        CHECK(core_write_std_zip(zfile, &sym_it, 1U, NULL, NULL) == 0, "write symlink zip");
        zfd = open(zfile, O_RDONLY | O_CLOEXEC);
        CHECK(zfd >= 0 && rec_storage_extract_zip_fd_ex(zfd, stage, 0ULL, 0ULL, 0U, NULL, NULL, NULL, 0U) < 0,
              "rejects UNIX S_IFLNK symlink entry");
        if (zfd >= 0) close(zfd);

        sym_it.vmb = 0x0014U; /* DOS host_os still carrying S_IFLNK bits */
        CHECK(core_write_std_zip(zfile, &sym_it, 1U, NULL, NULL) == 0, "write dos-os symlink zip");
        zfd = open(zfile, O_RDONLY | O_CLOEXEC);
        CHECK(zfd >= 0 && rec_storage_extract_zip_fd_ex(zfd, stage, 0ULL, 0ULL, 0U, NULL, NULL, NULL, 0U) < 0,
              "rejects S_IFLNK entry regardless of host_os");
        if (zfd >= 0) close(zfd);

        core_zip_item_t fifo_it = sym_it;
        fifo_it.vmb = 0x0314U;
        fifo_it.ext_attr = 0x11A40000U; /* S_IFIFO */
        CHECK(core_write_std_zip(zfile, &fifo_it, 1U, NULL, NULL) == 0, "write fifo zip");
        zfd = open(zfile, O_RDONLY | O_CLOEXEC);
        CHECK(zfd >= 0 && rec_storage_extract_zip_fd_ex(zfd, stage, 0ULL, 0ULL, 0U, NULL, NULL, NULL, 0U) < 0,
              "rejects UNIX S_IFIFO special entry");
        if (zfd >= 0) close(zfd);

        /* 3f. Pre-existing disk symlink directory traversal guard (O_NOFOLLOW) */
        char sym_stage[1280], outside[1280], sub_lnk[1320];
        snprintf(sym_stage, sizeof(sym_stage), "%s/stage_sym", zroot);
        snprintf(outside, sizeof(outside), "%s/outside", zroot);
        snprintf(sub_lnk, sizeof(sub_lnk), "%s/sub", sym_stage);
        (void)mkdir(sym_stage, 0755);
        (void)mkdir(outside, 0755);
        CHECK(symlink(outside, sub_lnk) == 0, "create pre-existing symlink dir");
        core_zip_item_t trav_it = {
            (const uint8_t *)"sub/pwn.txt", 11U, 0U, 0U, 0x0314U, 0x81A40000U,
            rec_crc32_ieee((const uint8_t *)"pwn", 3U), (const uint8_t *)"pwn", 3U, 3U
        };
        CHECK(core_write_std_zip(zfile, &trav_it, 1U, NULL, NULL) == 0, "write disk-symlink zip");
        zfd = open(zfile, O_RDONLY | O_CLOEXEC);
        CHECK(zfd >= 0 && rec_storage_extract_zip_fd_ex(zfd, sym_stage, 0ULL, 0ULL, 0U, NULL, NULL, NULL, 0U) < 0,
              "openat O_NOFOLLOW blocks pre-existing symlink directory traversal");
        if (zfd >= 0) close(zfd);
        char pwn_out[1320];
        snprintf(pwn_out, sizeof(pwn_out), "%s/pwn.txt", outside);
        CHECK(access(pwn_out, F_OK) != 0, "outside target remains untouched");

        /* 3g. Empty ZIP, dir-only ZIP, truncated ZIP (mid-payload, mid-CD, mid-EOCD), trailing compressed byte */
        CHECK(core_write_std_zip(zfile, NULL, 0U, NULL, NULL) == 0, "write empty zip");
        zfd = open(zfile, O_RDONLY | O_CLOEXEC);
        CHECK(zfd >= 0 && rec_storage_extract_zip_fd_ex(zfd, stage, 0ULL, 0ULL, 0U, NULL, NULL, NULL, 0U) < 0,
              "rejects empty EOCD zip");
        if (zfd >= 0) close(zfd);
        CHECK(rec_storage_install_zip_package(zfile, NULL, 0, NULL, stage, st_msg, sizeof(st_msg)) < 0,
              "install_zip_package rejects empty zip");

        CHECK(core_write_std_zip(zfile, &ok_items[0], 1U, NULL, NULL) == 0, "write dir-only zip");
        zfd = open(zfile, O_RDONLY | O_CLOEXEC);
        CHECK(zfd >= 0 && rec_storage_extract_zip_fd_ex(zfd, stage, 0ULL, 0ULL, 0U, NULL, NULL, NULL, 0U) < 0,
              "rejects directory-only zip");
        if (zfd >= 0) close(zfd);

        snprintf(zfile, sizeof(zfile), "%s/ok_deflate.zip", zroot);
        char ztrunc[1280];
        snprintf(ztrunc, sizeof(ztrunc), "%s/trunc.zip", zroot);
        const size_t cuts[] = { 10U, 29U, 50U, cd_off + 10U, zsz - 5U, zsz - 1U };
        uint8_t *full = (uint8_t *)malloc(zsz);
        int ffd = open(zfile, O_RDONLY | O_CLOEXEC);
        CHECK(full != NULL && ffd >= 0 && read(ffd, full, zsz) == (ssize_t)zsz, "read ok_deflate.zip");
        if (ffd >= 0) close(ffd);
        if (full) {
            for (size_t i = 0U; i < sizeof(cuts) / sizeof(cuts[0]); ++i) {
                int tfd = open(ztrunc, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
                if (tfd >= 0) {
                    ssize_t w = write(tfd, full, cuts[i]);
                    (void)w;
                    close(tfd);
                }
                zfd = open(ztrunc, O_RDONLY | O_CLOEXEC);
                CHECK(zfd >= 0 && rec_storage_extract_zip_fd_ex(zfd, stage, 0ULL, 0ULL, 0U, NULL, NULL, NULL, 0U) < 0,
                      "rejects truncated zip archive");
                if (zfd >= 0) close(zfd);
            }
            free(full);
        }

        uint8_t dyn_plus1[sizeof(kDynLz) + 1U];
        memcpy(dyn_plus1, kDynLz, sizeof(kDynLz));
        dyn_plus1[sizeof(kDynLz)] = 0xAAU;
        core_zip_item_t trail_it = ok_items[2];
        trail_it.comp = dyn_plus1;
        trail_it.comp_len = (uint32_t)sizeof(dyn_plus1);
        CHECK(core_write_std_zip(ztrunc, &trail_it, 1U, NULL, NULL) == 0, "write trailing-byte deflate zip");
        zfd = open(ztrunc, O_RDONLY | O_CLOEXEC);
        CHECK(zfd >= 0 && rec_storage_extract_zip_fd_ex(zfd, stage, 0ULL, 0ULL, 0U, NULL, NULL, NULL, 0U) < 0,
              "rejects deflate entry with trailing unconsumed garbage byte");
        if (zfd >= 0) close(zfd);

        /* 3h. ZIP64 > INT64_MAX overflow rejected */
        uint8_t z64_oob[30U + 5U + 20U];
        memset(z64_oob, 0, sizeof(z64_oob));
        core_put_le32(z64_oob, 0x04034B50U);
        core_put_le16(z64_oob + 4U, 45U);
        core_put_le32(z64_oob + 18U, 0xFFFFFFFFU);
        core_put_le32(z64_oob + 22U, 0xFFFFFFFFU);
        core_put_le16(z64_oob + 26U, 5U);
        core_put_le16(z64_oob + 28U, 20U);
        memcpy(z64_oob + 30U, "a.bin", 5U);
        core_put_le16(z64_oob + 35U, 0x0001U);
        core_put_le16(z64_oob + 37U, 16U);
        core_put_le64(z64_oob + 39U, 0xFFFFFFFFFFFFFFFFULL);
        core_put_le64(z64_oob + 47U, 0xFFFFFFFFFFFFFFFFULL);
        int oob_fd = open(ztrunc, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
        if (oob_fd >= 0) { ssize_t w = write(oob_fd, z64_oob, sizeof(z64_oob)); (void)w; close(oob_fd); }
        zfd = open(ztrunc, O_RDONLY | O_CLOEXEC);
        CHECK(zfd >= 0 && rec_storage_extract_zip_fd_ex(zfd, stage, 0ULL, 0ULL, 0U, NULL, NULL, NULL, 0U) < 0,
              "rejects ZIP64 uint64 overflow > INT64_MAX");
        if (zfd >= 0) close(zfd);

        /* 3i. Fake .sota zip recursion guard */
        const uint8_t fake_sota[8] = { 'P', 'K', 0x03U, 0x04U, 0U, 0U, 0U, 0U };
        core_zip_item_t fsota = {
            (const uint8_t *)"loop.sota", 9U, 0U, 0U, 0x0314U, 0x81A40000U,
            rec_crc32_ieee(fake_sota, sizeof(fake_sota)), fake_sota, (uint32_t)sizeof(fake_sota), (uint32_t)sizeof(fake_sota)
        };
        CHECK(core_write_std_zip(ztrunc, &fsota, 1U, NULL, NULL) == 0, "write fake .sota zip");
        CHECK(rec_storage_install_zip_package(ztrunc, NULL, 0, NULL, stage, st_msg, sizeof(st_msg)) == -8,
              "rejects non-DSOT nested .sota zip payload (no infinite recursion)");

        /* 3j. R3 hardening regressions: fake EOCD in comment, duplicate entry, prefix collision,
         * atomic rollback on partial failure, dir garbage payload, DOS-host special files,
         * bit-3 mismatch/bad data descriptor, overlapping Fifield span, CD->EOCD gap,
         * truncated 2-entry deflate cut, trailing extra bytes, headerless payload ending in EOCD */
        {
            char rstage[1280];
            snprintf(rstage, sizeof(rstage), "%s/stage_r3", zroot);
            core_rm_tree_small(rstage);
            (void)mkdir(rstage, 0755);

            /* Valid deflated ZIP with fake empty EOCD (PK\x05\x06 + 18 zero bytes) in archive comment */
            size_t one_sz = 0U, one_cd = 0U;
            CHECK(core_write_std_zip(ztrunc, &ok_items[2], 1U, &one_sz, &one_cd) == 0, "write base single zip");
            uint8_t *cbuf = (uint8_t *)calloc(1U, one_sz + 22U);
            int cfd = open(ztrunc, O_RDONLY | O_CLOEXEC);
            CHECK(cbuf != NULL && cfd >= 0 && read(cfd, cbuf, one_sz) == (ssize_t)one_sz, "read base zip");
            if (cfd >= 0) close(cfd);
            if (cbuf) {
                core_put_le16(cbuf + one_sz - 2U, 22U);
                core_put_le32(cbuf + one_sz, 0x06054B50U);
                int wfd = open(zfile, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
                if (wfd >= 0) { ssize_t w = write(wfd, cbuf, one_sz + 22U); (void)w; close(wfd); }
                zfd = open(zfile, O_RDONLY | O_CLOEXEC);
                CHECK(zfd >= 0 && rec_storage_extract_zip_fd_ex(zfd, rstage, 0ULL, 0ULL, 0U, NULL, NULL, NULL, 0U) == 0,
                      "accepts valid deflated zip containing fake empty EOCD in archive comment");
                if (zfd >= 0) close(zfd);

                /* CD->EOCD gap rejected */
                uint8_t *gbuf = (uint8_t *)malloc(one_sz + 8U);
                if (gbuf) {
                    size_t eo = one_sz - 22U;
                    memcpy(gbuf, cbuf, eo);
                    memset(gbuf + eo, 0x5AU, 8U);
                    memcpy(gbuf + eo + 8U, cbuf + eo, 22U);
                    core_put_le16(gbuf + one_sz + 6U, 0U);
                    wfd = open(zfile, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
                    if (wfd >= 0) { ssize_t w = write(wfd, gbuf, one_sz + 8U); (void)w; close(wfd); }
                    zfd = open(zfile, O_RDONLY | O_CLOEXEC);
                    CHECK(zfd >= 0 && rec_storage_extract_zip_fd_ex(zfd, rstage, 0ULL, 0ULL, 0U, NULL, NULL, NULL, 0U) < 0,
                          "rejects zip with unreferenced gap between CD end and EOCD");
                    if (zfd >= 0) close(zfd);
                    free(gbuf);
                }

                /* Standard deflated 1-entry zip truncated right before CD (PK\x01\x02) rejected */
                wfd = open(zfile, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
                if (wfd >= 0) { ssize_t w = write(wfd, cbuf, one_cd); (void)w; close(wfd); }
                zfd = open(zfile, O_RDONLY | O_CLOEXEC);
                CHECK(zfd >= 0 && rec_storage_extract_zip_fd_ex(zfd, rstage, 0ULL, 0ULL, 0U, NULL, NULL, NULL, 0U) < 0,
                      "rejects deflated zip truncated cleanly before CD (no headerless deflate fallback)");
                if (zfd >= 0) close(zfd);
                free(cbuf);
            }

            /* Duplicate file entry rejected (MasterKey shadow defense) */
            core_zip_item_t dup_items[2] = { ok_items[3], ok_items[3] };
            CHECK(core_write_std_zip(zfile, dup_items, 2U, NULL, NULL) == 0, "write duplicate-name zip");
            zfd = open(zfile, O_RDONLY | O_CLOEXEC);
            CHECK(zfd >= 0 && rec_storage_extract_zip_fd_ex(zfd, rstage, 0ULL, 0ULL, 0U, NULL, NULL, NULL, 0U) == -8,
                  "rejects duplicate file entry name in same zip");
            if (zfd >= 0) close(zfd);

            /* File/ancestor prefix collision even with '-' sibling sorting before '/' */
            const uint8_t b1[1] = { 'x' };
            uint32_t bc1 = rec_crc32_ieee(b1, 1U);
            core_zip_item_t pfx_items[3] = {
                { (const uint8_t *)"sub", 3U, 0U, 0U, 0x0314U, 0x81A40000U, bc1, b1, 1U, 1U },
                { (const uint8_t *)"sub-mid", 7U, 0U, 0U, 0x0314U, 0x81A40000U, bc1, b1, 1U, 1U },
                { (const uint8_t *)"sub/child", 9U, 0U, 0U, 0x0314U, 0x81A40000U, bc1, b1, 1U, 1U },
            };
            core_rm_tree_small(rstage);
            (void)mkdir(rstage, 0755);
            CHECK(core_write_std_zip(zfile, pfx_items, 3U, NULL, NULL) == 0, "write prefix-collision zip");
            zfd = open(zfile, O_RDONLY | O_CLOEXEC);
            CHECK(zfd >= 0 && rec_storage_extract_zip_fd_ex(zfd, rstage, 0ULL, 0ULL, 0U, NULL, NULL, NULL, 0U) == -8,
                  "rejects file-vs-ancestor-dir collision across '-' sibling");
            if (zfd >= 0) close(zfd);

            /* Atomic rollback on mid-archive CRC32 failure (entry 1 removed!) */
            core_zip_item_t rb_items[2] = { ok_items[3], bad_crc };
            core_rm_tree_small(rstage);
            (void)mkdir(rstage, 0755);
            CHECK(core_write_std_zip(zfile, rb_items, 2U, NULL, NULL) == 0, "write rollback zip");
            zfd = open(zfile, O_RDONLY | O_CLOEXEC);
            CHECK(zfd >= 0 && rec_storage_extract_zip_fd_ex(zfd, rstage, 0ULL, 0ULL, 0U, NULL, NULL, NULL, 0U) == -5,
                  "fails with -5 when 2nd entry fails CRC32");
            if (zfd >= 0) close(zfd);
            char rb_f1[1340];
            snprintf(rb_f1, sizeof(rb_f1), "%s/paeoniaos-module/foo..bar.txt", rstage);
            CHECK(access(rb_f1, F_OK) != 0, "atomic rollback unlinks earlier entry after later CRC32 failure");

            /* DOS host_os special file S_IFIFO rejected unconditionally */
            core_zip_item_t dos_fifo = fifo_it;
            dos_fifo.vmb = 0x0014U;
            CHECK(core_write_std_zip(zfile, &dos_fifo, 1U, NULL, NULL) == 0, "write dos-host fifo zip");
            zfd = open(zfile, O_RDONLY | O_CLOEXEC);
            CHECK(zfd >= 0 && rec_storage_extract_zip_fd_ex(zfd, rstage, 0ULL, 0ULL, 0U, NULL, NULL, NULL, 0U) == -8,
                  "rejects S_IFIFO special entry regardless of host_os");
            if (zfd >= 0) close(zfd);

            /* Directory with garbage deflated payload & non-zero CRC rejected */
            const uint8_t dgarb[4] = { 0xFFU, 0xFFU, 0xFFU, 0xFFU };
            core_zip_item_t bad_dir[2] = {
                { (const uint8_t *)"bdir/", 5U, 8U, 0U, 0x0314U, 0x41ED0000U, 0xDEADBEEFU, dgarb, 4U, 0U },
                ok_items[3],
            };
            CHECK(core_write_std_zip(zfile, bad_dir, 2U, NULL, NULL) == 0, "write bad-dir zip");
            zfd = open(zfile, O_RDONLY | O_CLOEXEC);
            CHECK(zfd >= 0 && rec_storage_extract_zip_fd_ex(zfd, rstage, 0ULL, 0ULL, 0U, NULL, NULL, NULL, 0U) < 0,
                  "rejects directory entry with garbage deflate stream or non-zero CRC");
            if (zfd >= 0) close(zfd);

            /* Tampered bit-3 Data Descriptor CRC rejected */
            size_t dd_sz = 0U, dd_cd = 0U;
            CHECK(core_write_std_zip(zfile, &ok_items[1], 1U, &dd_sz, &dd_cd) == 0, "write bit3 zip");
            uint8_t *db = (uint8_t *)malloc(dd_sz);
            int dfd = open(zfile, O_RDONLY | O_CLOEXEC);
            if (db && dfd >= 0 && read(dfd, db, dd_sz) == (ssize_t)dd_sz) {
                close(dfd);
                db[dd_cd - 12U] ^= 1U; /* Flip 1 bit of CRC in 16B PK\x07\x08 descriptor */
                int wfd = open(ztrunc, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
                if (wfd >= 0) { ssize_t w = write(wfd, db, dd_sz); (void)w; close(wfd); }
                zfd = open(ztrunc, O_RDONLY | O_CLOEXEC);
                CHECK(zfd >= 0 && rec_storage_extract_zip_fd_ex(zfd, rstage, 0ULL, 0ULL, 0U, NULL, NULL, NULL, 0U) == -6,
                      "rejects bit-3 entry with tampered Data Descriptor CRC");
                if (zfd >= 0) close(zfd);
            } else if (dfd >= 0) {
                close(dfd);
            }
            free(db);

            /* Overlapping local entry spans (Fifield zip-bomb below byte cap) rejected with exact -7 */
            {
                const uint8_t b_pay[2] = { 'o', 'k' };
                uint8_t nested_lfh[30U + 5U + 2U];
                memset(nested_lfh, 0, sizeof(nested_lfh));
                core_put_le32(nested_lfh, 0x04034B50U);
                core_put_le16(nested_lfh + 4U, 20U);
                core_put_le32(nested_lfh + 14U, rec_crc32_ieee(b_pay, 2U));
                core_put_le32(nested_lfh + 18U, 2U);
                core_put_le32(nested_lfh + 22U, 2U);
                core_put_le16(nested_lfh + 26U, 5U);
                memcpy(nested_lfh + 30U, "b.bin", 5U);
                memcpy(nested_lfh + 35U, b_pay, 2U);
                uint32_t outer_crc = rec_crc32_ieee(nested_lfh, sizeof(nested_lfh));
                size_t outer_lfh_sz = 30U + 5U + sizeof(nested_lfh);
                size_t cd1_sz = 46U + 5U;
                size_t cd2_sz = 46U + 5U;
                uint8_t ovbuf[256];
                memset(ovbuf, 0, sizeof(ovbuf));
                /* LFH 1 ("a.bin") embeds valid LFH 2 ("b.bin") inside its payload at offset 35 */
                core_put_le32(ovbuf, 0x04034B50U);
                core_put_le16(ovbuf + 4U, 20U);
                core_put_le32(ovbuf + 14U, outer_crc);
                core_put_le32(ovbuf + 18U, (uint32_t)sizeof(nested_lfh));
                core_put_le32(ovbuf + 22U, (uint32_t)sizeof(nested_lfh));
                core_put_le16(ovbuf + 26U, 5U);
                memcpy(ovbuf + 30U, "a.bin", 5U);
                memcpy(ovbuf + 35U, nested_lfh, sizeof(nested_lfh));
                /* CD 1 -> offset 0 */
                size_t cp = outer_lfh_sz;
                core_put_le32(ovbuf + cp, 0x02014B50U);
                core_put_le16(ovbuf + cp + 4U, 0x0314U);
                core_put_le16(ovbuf + cp + 6U, 20U);
                core_put_le32(ovbuf + cp + 16U, outer_crc);
                core_put_le32(ovbuf + cp + 20U, (uint32_t)sizeof(nested_lfh));
                core_put_le32(ovbuf + cp + 24U, (uint32_t)sizeof(nested_lfh));
                core_put_le16(ovbuf + cp + 28U, 5U);
                core_put_le32(ovbuf + cp + 38U, 0x81A40000U);
                core_put_le32(ovbuf + cp + 42U, 0U);
                memcpy(ovbuf + cp + 46U, "a.bin", 5U);
                cp += cd1_sz;
                /* CD 2 -> offset 35 (nested inside a.bin's payload!) */
                core_put_le32(ovbuf + cp, 0x02014B50U);
                core_put_le16(ovbuf + cp + 4U, 0x0314U);
                core_put_le16(ovbuf + cp + 6U, 20U);
                core_put_le32(ovbuf + cp + 16U, rec_crc32_ieee(b_pay, 2U));
                core_put_le32(ovbuf + cp + 20U, 2U);
                core_put_le32(ovbuf + cp + 24U, 2U);
                core_put_le16(ovbuf + cp + 28U, 5U);
                core_put_le32(ovbuf + cp + 38U, 0x81A40000U);
                core_put_le32(ovbuf + cp + 42U, 35U);
                memcpy(ovbuf + cp + 46U, "b.bin", 5U);
                cp += cd2_sz;
                /* EOCD */
                core_put_le32(ovbuf + cp, 0x06054B50U);
                core_put_le16(ovbuf + cp + 8U, 2U);
                core_put_le16(ovbuf + cp + 10U, 2U);
                core_put_le32(ovbuf + cp + 12U, (uint32_t)(cd1_sz + cd2_sz));
                core_put_le32(ovbuf + cp + 16U, (uint32_t)outer_lfh_sz);
                cp += 22U;
                int wfd = open(ztrunc, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
                if (wfd >= 0) { ssize_t w = write(wfd, ovbuf, cp); (void)w; close(wfd); }
                zfd = open(ztrunc, O_RDONLY | O_CLOEXEC);
                CHECK(zfd >= 0 && rec_storage_extract_zip_fd_ex(zfd, rstage, 0ULL, 0ULL, 0U, NULL, NULL, NULL, 0U) == -7,
                      "rejects overlapping local file spans (Fifield zip-bomb) with -7");
                if (zfd >= 0) close(zfd);
            }

            /* Valid headerless stored ZIP whose payload ends with PK\x05\x06 + 18 zeros succeeds */
            uint8_t hl_pay[26];
            memset(hl_pay, 0, sizeof(hl_pay));
            memcpy(hl_pay, "DATA", 4U);
            core_put_le32(hl_pay + 4U, 0x06054B50U);
            uint8_t hl_zip[30U + 7U + sizeof(hl_pay)];
            memset(hl_zip, 0, sizeof(hl_zip));
            core_put_le32(hl_zip, 0x04034B50U);
            core_put_le16(hl_zip + 4U, 20U);
            core_put_le32(hl_zip + 14U, rec_crc32_ieee(hl_pay, sizeof(hl_pay)));
            core_put_le32(hl_zip + 18U, (uint32_t)sizeof(hl_pay));
            core_put_le32(hl_zip + 22U, (uint32_t)sizeof(hl_pay));
            core_put_le16(hl_zip + 26U, 7U);
            memcpy(hl_zip + 30U, "pay.bin", 7U);
            memcpy(hl_zip + 37U, hl_pay, sizeof(hl_pay));
            int hfd = open(ztrunc, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
            if (hfd >= 0) { ssize_t w = write(hfd, hl_zip, sizeof(hl_zip)); (void)w; close(hfd); }
            zfd = open(ztrunc, O_RDONLY | O_CLOEXEC);
            CHECK(zfd >= 0 && rec_storage_extract_zip_fd_ex(zfd, rstage, 0ULL, 0ULL, 0U, NULL, NULL, NULL, 0U) == 0,
                  "accepts headerless stored zip whose payload ends with PK\\x05\\x06 + 18 zeros");
            if (zfd >= 0) close(zfd);
        }

        core_rm_tree_small(zroot);
    }

    /* 4. Deterministic fuzzing (512 pseudo-random deflate bitstreams: zero crash/UB/leak) */
    {
        uint32_t rng = 0xC0FFEE15U;
        uint8_t fuzz[128];
        for (int c = 0; c < 512; ++c) {
            size_t flen = (size_t)(rng % sizeof(fuzz));
            rng = rng * 1664525U + 1013904223U;
            for (size_t j = 0U; j < flen; ++j) {
                rng = rng * 1664525U + 1013904223U;
                fuzz[j] = (uint8_t)(rng >> 24U);
            }
            core_mem_rd_t r = { fuzz, flen, 0U, (size_t)(c % 5 + 1) };
            core_mem_wr_t w = { NULL, 0U, 0U, 0U, 1 };
            uint64_t cons = 0ULL, emit = 0ULL;
            int irc = rec_inflate_stream(core_mem_read_cb, &r, core_mem_write_cb, &w,
                                         flen, 8192ULL, &cons, &emit);
            if (irc == 0) {
                CHECK(cons <= flen && emit <= 8192ULL, "fuzz success respects strict in/out bounds");
            }
        }
        CHECK(1, "512 deterministic RFC 1951 fuzz streams completed safely");
    }

    /* 5. Multi-threaded TSan reentrancy stress (8 threads x 64 inflates) */
    {
        pthread_t th[8];
        core_inf_mt_arg_t args[8];
        for (int i = 0; i < 8; ++i) {
            args[i].tid = i;
            args[i].ok = 0;
            CHECK(pthread_create(&th[i], NULL, core_inflate_mt_worker, &args[i]) == 0,
                  "spawn inflate TSan thread");
        }
        int all_ok = 1;
        for (int i = 0; i < 8; ++i) {
            (void)pthread_join(th[i], NULL);
            if (!args[i].ok) all_ok = 0;
        }
        CHECK(all_ok, "8-thread concurrent RFC 1951 dynamic inflate race-free");
    }

    /* 6. rec_terminal.c: /bin/sh execve failure outputs clear error and exits 127 (no toybox sh fallback) */
    {
        int pfd[2];
        CHECK(pipe2(pfd, O_CLOEXEC) == 0, "create stderr pipe for term execve failure test");
        pid_t pid = fork();
        if (pid == 0) {
            close(pfd[0]);
            (void)dup2(pfd[1], STDERR_FILENO);
            close(pfd[1]);
            char *av[] = { "/nonexistent/paeoniaos_sh", "-c", "true", NULL };
            char *ev[] = { "PATH=/bin", NULL };
            rec_term_exec_sh_or_exit("/nonexistent/paeoniaos_sh", av, ev);
        }
        close(pfd[1]);
        char ebuf[256];
        memset(ebuf, 0, sizeof(ebuf));
        size_t got = 0U;
        while (got + 1U < sizeof(ebuf)) {
            ssize_t r = read(pfd[0], ebuf + got, sizeof(ebuf) - 1U - got);
            if (r <= 0) {
                if (r < 0 && errno == EINTR) continue;
                break;
            }
            got += (size_t)r;
        }
        close(pfd[0]);
        int st = 0;
        CHECK(pid > 0 && waitpid(pid, &st, 0) == pid && WIFEXITED(st) && WEXITSTATUS(st) == 127,
              "rec_term_exec_sh_or_exit exits 127 when /bin/sh execve fails");
        CHECK(strstr(ebuf, "[ERROR]") != NULL && strstr(ebuf, "errno=2") != NULL,
              "rec_term_exec_sh_or_exit emits clear stderr message with errno=2 (ENOENT)");
    }
}

/* ============================================================================
 * Adversarial Regression Suite for Codex 2 P0 + 8 P1 Closure (P0-01..P1-07)
 * ============================================================================ */

typedef struct {
    rec_lp_io_stage_t cur_stage;
    off_t cur_off;

    int use_fail_pwrite;
    rec_lp_io_stage_t fail_pwrite_stage;
    off_t fail_pwrite_off;
    int fail_pwrite_hits;

    int use_fail_fsync;
    rec_lp_io_stage_t fail_fsync_stage;
    off_t fail_fsync_off;
    int fail_fsync_hits;

    int use_corrupt_pread;
    rec_lp_io_stage_t corrupt_pread_stage;
    off_t corrupt_pread_off;
    int corrupt_pread_hits;

    int pwrite_calls;
    int fsync_calls;
    int pread_calls;
} lp_fault_ctx_t;

static void lp_fault_stage(rec_lp_io_stage_t stage, off_t region_off, void *ctx) {
    lp_fault_ctx_t *fc = (lp_fault_ctx_t *)ctx;
    fc->cur_stage = stage;
    fc->cur_off = region_off;
}

static int lp_fault_pread(int fd, uint8_t *buf, size_t len, off_t off, void *ctx) {
    lp_fault_ctx_t *fc = (lp_fault_ctx_t *)ctx;
    fc->pread_calls++;
    size_t done = 0U;
    while (done < len) {
        ssize_t r = pread(fd, buf + done, len - done, off + (off_t)done);
        if (r < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        if (r == 0) return -1;
        done += (size_t)r;
    }
    if (fc->use_corrupt_pread &&
        fc->cur_stage == fc->corrupt_pread_stage &&
        off == fc->corrupt_pread_off && len > 0U) {
        fc->corrupt_pread_hits++;
        buf[0] ^= 0xA5U;
    }
    return 0;
}

static int lp_fault_pwrite(int fd, const uint8_t *buf, size_t len, off_t off, void *ctx) {
    lp_fault_ctx_t *fc = (lp_fault_ctx_t *)ctx;
    fc->pwrite_calls++;
    if (fc->use_fail_pwrite &&
        fc->cur_stage == fc->fail_pwrite_stage &&
        off == fc->fail_pwrite_off) {
        fc->fail_pwrite_hits++;
        return -1;
    }
    size_t done = 0U;
    while (done < len) {
        ssize_t w = pwrite(fd, buf + done, len - done, off + (off_t)done);
        if (w <= 0) {
            if (w < 0 && errno == EINTR) continue;
            return -1;
        }
        done += (size_t)w;
    }
    return 0;
}

static int lp_fault_fsync(int fd, void *ctx) {
    lp_fault_ctx_t *fc = (lp_fault_ctx_t *)ctx;
    fc->fsync_calls++;
    if (fc->use_fail_fsync &&
        fc->cur_stage == fc->fail_fsync_stage &&
        fc->cur_off == fc->fail_fsync_off) {
        fc->fail_fsync_hits++;
        return -1;
    }
    return fsync(fd);
}

typedef struct {
    int fail_prep;
    int fail_post;
    int prep_calls;
    int post_calls;
    uint32_t last_succeeded_mask;
    uint32_t last_failed_mask;
    uint32_t max_pct_seen;
    int saw_100;
} restore_hook_spy_t;

static int test_restore_prep_spy(uint32_t target_mask, const char *src_backup_dir,
                                 const char *by_name_dir, void *hook_ctx,
                                 char *err_buf, size_t err_cap) {
    (void)target_mask;
    (void)src_backup_dir;
    (void)by_name_dir;
    restore_hook_spy_t *spy = (restore_hook_spy_t *)hook_ctx;
    spy->prep_calls++;
    if (spy->fail_prep) {
        if (err_buf && err_cap > 0U) snprintf(err_buf, err_cap, "simulated unmount busy");
        return -1;
    }
    return 0;
}

static int test_restore_post_spy(uint32_t succeeded_mask, uint32_t failed_mask,
                                 const char *by_name_dir, void *hook_ctx,
                                 char *err_buf, size_t err_cap) {
    (void)by_name_dir;
    restore_hook_spy_t *spy = (restore_hook_spy_t *)hook_ctx;
    spy->post_calls++;
    spy->last_succeeded_mask = succeeded_mask;
    spy->last_failed_mask = failed_mask;
    if (spy->fail_post) {
        if (err_buf && err_cap > 0U) {
            snprintf(err_buf, err_cap, "simulated post-restore super dm-linear remap failure");
        }
        return -5;
    }
    return 0;
}

/* Mock device-mapper fault-injection harness for P0-01 */
typedef struct {
    int fail_open;
    int fail_list;
    uint32_t kernel_count;
    char kernel_names[8][40];
    int kernel_present[8];
    int fail_remove_errno[8];   /* 0 = ok, >0 = return error with this errno (e.g. EBUSY/EIO) */
    int linger_after_remove[8]; /* 1 = remove returns 0, but DM_DEV_STATUS still reports present */
    int open_calls;
    int remove_calls;
    int status_calls;
} dm_fault_ctx_t;

static int dm_fault_open_ctrl(const char *path, int flags, void *ctx) {
    (void)path; (void)flags;
    dm_fault_ctx_t *dc = (dm_fault_ctx_t *)ctx;
    dc->open_calls++;
    if (dc->fail_open) {
        errno = EACCES;
        return -1;
    }
    return 42;
}

static int dm_fault_close(int dm_fd, void *ctx) {
    (void)dm_fd; (void)ctx;
    return 0;
}

static int dm_fault_list(int dm_fd, char names_out[][40], uint32_t max_names, void *ctx) {
    (void)dm_fd;
    dm_fault_ctx_t *dc = (dm_fault_ctx_t *)ctx;
    if (dc->fail_list) return -2;
    uint32_t n = 0U;
    for (uint32_t i = 0U; i < dc->kernel_count && i < 8U; ++i) {
        if (!dc->kernel_present[i]) continue;
        if (n >= max_names) return -4;
        snprintf(names_out[n], 40U, "%s", dc->kernel_names[i]);
        n++;
    }
    return (int)n;
}

static int dm_fault_remove(int dm_fd, const char *part_name, void *ctx) {
    (void)dm_fd;
    dm_fault_ctx_t *dc = (dm_fault_ctx_t *)ctx;
    dc->remove_calls++;
    for (uint32_t i = 0U; i < dc->kernel_count && i < 8U; ++i) {
        if (strcmp(dc->kernel_names[i], part_name) == 0) {
            if (!dc->kernel_present[i]) {
                errno = ENOENT;
                return 1;
            }
            if (dc->fail_remove_errno[i] != 0) {
                errno = dc->fail_remove_errno[i];
                return -2;
            }
            if (!dc->linger_after_remove[i]) {
                dc->kernel_present[i] = 0;
            }
            return 0;
        }
    }
    errno = ENOENT;
    return 1;
}

static int dm_fault_status(int dm_fd, const char *part_name, void *ctx) {
    (void)dm_fd;
    dm_fault_ctx_t *dc = (dm_fault_ctx_t *)ctx;
    dc->status_calls++;
    for (uint32_t i = 0U; i < dc->kernel_count && i < 8U; ++i) {
        if (strcmp(dc->kernel_names[i], part_name) == 0) {
            return dc->kernel_present[i] ? 1 : 0;
        }
    }
    return 0;
}

static int dm_failing_map_hook(const char *part_name, uint64_t start_byte,
                               uint64_t size_bytes, void *user_ctx) {
    (void)part_name; (void)start_byte; (void)size_bytes; (void)user_ctx;
    return -1;
}

/* Concurrent 2-thread publish race harness for P1-02 fallback */
typedef struct {
    pthread_barrier_t *bar;
    char stage_dir[1280];
    char dst_dir[1280];
    int rc;
} pub_race_arg_t;

static void *pub_race_worker(void *arg) {
    pub_race_arg_t *pa = (pub_race_arg_t *)arg;
    (void)pthread_barrier_wait(pa->bar);
    pa->rc = rec_storage_publish_dir_noreplace_ex(pa->stage_dir, pa->dst_dir, 1);
    return NULL;
}

/* Step hook for P1-04 unconfirmed rollback tests */
typedef struct {
    int target_step;
    const char *chmod_path;
    mode_t chmod_mode;
    int fired;
} hw_step_fault_t;

static void p104_hw_step_fault_cb(int step, void *user_ctx) {
    hw_step_fault_t *hf = (hw_step_fault_t *)user_ctx;
    if (hf && step == hf->target_step && hf->chmod_path && hf->chmod_path[0]) {
        if (chmod(hf->chmod_path, hf->chmod_mode) == 0) {
            hf->fired++;
        }
    }
}

static void test_restore_prog_spy(uint32_t pct, const char *stage_msg, void *user_ctx) {
    (void)stage_msg;
    restore_hook_spy_t *spy = (restore_hook_spy_t *)user_ctx;
    if (pct > spy->max_pct_seen) spy->max_pct_seen = pct;
    if (pct >= 100U) spy->saw_100 = 1;
}

typedef struct {
    int valid;
    int pct;
    int calls;
} fb_batt_spy_t;

static int test_fb_batt_refresh_cb(int *out_valid, int *out_pct, void *user_ctx) {
    fb_batt_spy_t *sp = (fb_batt_spy_t *)user_ctx;
    sp->calls++;
    if (out_valid) *out_valid = sp->valid;
    if (out_pct) *out_pct = sp->pct;
    return 0;
}

static void core_write_bytes(const char *path, const uint8_t *buf, size_t len, mode_t mode) {
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, mode);
    if (fd >= 0) {
        size_t off = 0U;
        while (off < len) {
            ssize_t w = write(fd, buf + off, len - off);
            if (w <= 0) break;
            off += (size_t)w;
        }
        close(fd);
    }
}

static void core_write_str(const char *path, const char *s, mode_t mode) {
    core_write_bytes(path, (const uint8_t *)s, strlen(s), mode);
}

static void test_codex_2p0_8p1_adversarial(const char *td) {
    char err[256] = {0};

    /* === P0-02: Data-preserving rec_lp_resize_partition_ex (exact byte-for-byte readback) === */
    {
        char sup_p[1280];
        snprintf(sup_p, sizeof(sup_p), "%s/p002_super.img", td);
        CHECK(rec_lp_init_empty_super_file(sup_p, 16ULL * 1024ULL * 1024ULL, 65536U, 2U) == 0,
              "P0-02: init 16 MiB dual-slot super");
        rec_lp_metadata_t meta;
        CHECK(rec_lp_parse_super(sup_p, 1U, &meta, err, sizeof(err)) == 0 &&
              rec_lp_create_partition(&meta, "pad_b", 1024ULL * 1024ULL, err, sizeof(err)) == 0 &&
              rec_lp_create_partition(&meta, "target_b", 1024ULL * 1024ULL, err, sizeof(err)) == 0 &&
              rec_lp_create_partition(&meta, "blocker_b", 1024ULL * 1024ULL, err, sizeof(err)) == 0 &&
              rec_lp_write_super_slot(sup_p, 1U, &meta, err, sizeof(err)) == 0,
              "P0-02: create pad_b + target_b + blocker_b");

        int ti = rec_lp_find_partition(&meta, "target_b");
        CHECK(ti >= 0 && meta.partitions[ti].num_extents == 1U, "P0-02: target_b has 1 initial extent");
        uint64_t orig_lba = meta.extents[meta.partitions[ti].first_extent_index].target_data;
        uint64_t orig_sec = meta.extents[meta.partitions[ti].first_extent_index].num_sectors;

        /* Write known 1 MiB pseudo-random pattern into target_b */
        const size_t k1M = 1024U * 1024U;
        uint8_t *pat1 = (uint8_t *)malloc(k1M);
        uint8_t *pat2 = (uint8_t *)malloc(k1M);
        uint8_t *rdbuf = (uint8_t *)malloc(k1M * 2U);
        CHECK(pat1 != NULL && pat2 != NULL && rdbuf != NULL, "P0-02: alloc 1 MiB pattern buffers");
        if (pat1 && pat2 && rdbuf) {
            for (size_t i = 0U; i < k1M; ++i) {
                pat1[i] = (uint8_t)(((i * 131U) + 17U) ^ (i >> 8));
                pat2[i] = (uint8_t)(((i * 73U) + 91U) ^ (i >> 9));
            }
            int sfd = open(sup_p, O_RDWR | O_CLOEXEC);
            CHECK(sfd >= 0 &&
                  rec_lp_pwrite_extents(sfd, &meta, &meta.partitions[ti], 0ULL, pat1, k1M) == 0 &&
                  rec_lp_pread_extents(sfd, &meta, &meta.partitions[ti], 0ULL, rdbuf, k1M) == 0 &&
                  memcmp(rdbuf, pat1, k1M) == 0,
                  "P0-02: write & verify 1 MiB known pattern in target_b");

            /* Delete pad_b -> opens a 1 MiB lower-LBA hole BEFORE target_b while blocker_b blocks tail! */
            CHECK(rec_lp_delete_partition(&meta, "pad_b", err, sizeof(err)) == 0,
                  "P0-02: delete pad_b to open lower-LBA hole");

            /* (a) Same-size resize MUST be a pure no-op */
            rec_lp_metadata_t snap_same = meta;
            CHECK(rec_lp_resize_partition(&meta, "target_b", (uint64_t)k1M, err, sizeof(err)) == 0 &&
                  memcmp(&meta, &snap_same, sizeof(meta)) == 0,
                  "P0-02: same-size resize is an exact bit-identical no-op");

            /* (b) Grow 1 MiB -> 2 MiB: MUST keep extent 0 at orig_lba and append extent 1 AFTER it */
            CHECK(rec_lp_resize_partition(&meta, "target_b", 2ULL * k1M, err, sizeof(err)) == 0,
                  "P0-02: grow target_b 1 MiB -> 2 MiB succeeds");
            ti = rec_lp_find_partition(&meta, "target_b");
            uint32_t f0 = meta.partitions[ti].first_extent_index;
            CHECK(meta.partitions[ti].num_extents == 2U &&
                  meta.extents[f0].target_data == orig_lba &&
                  meta.extents[f0].num_sectors == orig_sec,
                  "P0-02: grow preserves original extent 0 LBA & length in exact slot 0");
            memset(rdbuf, 0, k1M);
            CHECK(rec_lp_pread_extents(sfd, &meta, &meta.partitions[ti], 0ULL, rdbuf, k1M) == 0 &&
                  memcmp(rdbuf, pat1, k1M) == 0,
                  "P0-02: 1 MiB existing data reads back byte-for-byte intact after non-adjacent grow");

            /* Write 2nd MiB into appended extent, then grow contiguously (2 MiB -> 2.5 MiB) */
            CHECK(rec_lp_pwrite_extents(sfd, &meta, &meta.partitions[ti], (uint64_t)k1M, pat2, k1M) == 0 &&
                  rec_lp_resize_partition(&meta, "target_b", (uint64_t)k1M * 2ULL + 512ULL * 1024ULL,
                                          err, sizeof(err)) == 0 &&
                  rec_lp_write_super_slot(sup_p, 1U, &meta, err, sizeof(err)) == 0,
                  "P0-02: write 2nd MiB, grow to 2.5 MiB, and persist to disk");
            /* Non-blocking suggestion: re-parse fresh LP metadata from disk and verify prefix block-by-block */
            {
                rec_lp_metadata_t disk_m;
                CHECK(rec_lp_parse_super(sup_p, 1U, &disk_m, err, sizeof(err)) == 0,
                      "P0-02: re-parse persisted super metadata from disk after grow");
                int dti = rec_lp_find_partition(&disk_m, "target_b");
                int blk_ok = (dti >= 0 && disk_m.partitions[dti].total_bytes == (uint64_t)k1M * 2ULL + 512ULL * 1024ULL);
                uint8_t blk4k[4096];
                for (size_t b = 0U; blk_ok && b < (k1M * 2U) / 4096U; ++b) {
                    const uint8_t *exp = (b * 4096U < k1M) ? (pat1 + b * 4096U) : (pat2 + (b * 4096U - k1M));
                    if (rec_lp_pread_extents(sfd, &disk_m, &disk_m.partitions[dti],
                                             (uint64_t)b * 4096ULL, blk4k, sizeof(blk4k)) != 0 ||
                        memcmp(blk4k, exp, sizeof(blk4k)) != 0) {
                        blk_ok = 0;
                    }
                }
                CHECK(blk_ok == 1,
                      "P0-02: disk re-parsed metadata verifies all 512x4KiB (2 MiB) data blocks byte-for-byte after grow");
            }
            ti = rec_lp_find_partition(&meta, "target_b");
            memset(rdbuf, 0, k1M * 2U);
            CHECK(rec_lp_pread_extents(sfd, &meta, &meta.partitions[ti], 0ULL, rdbuf, k1M * 2U) == 0 &&
                  memcmp(rdbuf, pat1, k1M) == 0 &&
                  memcmp(rdbuf + k1M, pat2, k1M) == 0,
                  "P0-02: full 2 MiB data reads back byte-for-byte intact after 2nd grow");

            /* (c) Shrink 2.5 MiB -> 1.5 MiB -> 1 MiB trims tail only and keeps prefix 100% intact */
            CHECK(rec_lp_resize_partition(&meta, "target_b", (uint64_t)k1M + 512ULL * 1024ULL,
                                          err, sizeof(err)) == 0 &&
                  rec_lp_write_super_slot(sup_p, 1U, &meta, err, sizeof(err)) == 0,
                  "P0-02: shrink 2.5 MiB -> 1.5 MiB and persist to disk");
            {
                rec_lp_metadata_t disk_m2;
                CHECK(rec_lp_parse_super(sup_p, 1U, &disk_m2, err, sizeof(err)) == 0,
                      "P0-02: re-parse persisted super metadata from disk after shrink");
                int dti2 = rec_lp_find_partition(&disk_m2, "target_b");
                int blk_ok2 = (dti2 >= 0 && disk_m2.partitions[dti2].total_bytes == (uint64_t)k1M + 512ULL * 1024ULL);
                uint8_t blk4k[4096];
                for (size_t b = 0U; blk_ok2 && b < (k1M + 512U * 1024U) / 4096U; ++b) {
                    const uint8_t *exp = (b * 4096U < k1M) ? (pat1 + b * 4096U) : (pat2 + (b * 4096U - k1M));
                    if (rec_lp_pread_extents(sfd, &disk_m2, &disk_m2.partitions[dti2],
                                             (uint64_t)b * 4096ULL, blk4k, sizeof(blk4k)) != 0 ||
                        memcmp(blk4k, exp, sizeof(blk4k)) != 0) {
                        blk_ok2 = 0;
                    }
                }
                CHECK(blk_ok2 == 1,
                      "P0-02: disk re-parsed metadata verifies all 384x4KiB (1.5 MiB) prefix blocks after shrink");
            }
            ti = rec_lp_find_partition(&meta, "target_b");
            memset(rdbuf, 0, k1M + 512U * 1024U);
            CHECK(rec_lp_pread_extents(sfd, &meta, &meta.partitions[ti], 0ULL,
                                       rdbuf, k1M + 512U * 1024U) == 0 &&
                  memcmp(rdbuf, pat1, k1M) == 0 &&
                  memcmp(rdbuf + k1M, pat2, 512U * 1024U) == 0,
                  "P0-02: shrink to 1.5 MiB preserves prefix bytes byte-for-byte");

            CHECK(rec_lp_resize_partition(&meta, "target_b", (uint64_t)k1M, err, sizeof(err)) == 0,
                  "P0-02: shrink 1.5 MiB -> 1 MiB");
            ti = rec_lp_find_partition(&meta, "target_b");
            CHECK(meta.partitions[ti].num_extents == 1U &&
                  meta.extents[meta.partitions[ti].first_extent_index].target_data == orig_lba &&
                  rec_lp_pread_extents(sfd, &meta, &meta.partitions[ti], 0ULL, rdbuf, k1M) == 0 &&
                  memcmp(rdbuf, pat1, k1M) == 0,
                  "P0-02: shrink back to 1 MiB restores 1-extent original LBA & intact data");

            /* (d) Unexpandable in-place reject when extent table is full (refuses relocation!) */
            rec_lp_metadata_t full_m;
            CHECK(rec_lp_init_empty_super_file(sup_p, 16ULL * 1024ULL * 1024ULL, 65536U, 2U) == 0 &&
                  rec_lp_parse_super(sup_p, 1U, &full_m, err, sizeof(err)) == 0 &&
                  rec_lp_create_partition(&full_m, "hole_b", 65536ULL, err, sizeof(err)) == 0 &&
                  rec_lp_create_partition(&full_m, "target_b", 65536ULL, err, sizeof(err)) == 0 &&
                  rec_lp_create_partition(&full_m, "wall_b", 65536ULL, err, sizeof(err)) == 0 &&
                  rec_lp_delete_partition(&full_m, "hole_b", err, sizeof(err)) == 0,
                  "P0-02: setup full-extent non-adjacent grow test");
            /* Pack wall_b with synthetic non-overlapping extents until num_extents == REC_LP_MAX_EXTENTS */
            int wi = rec_lp_find_partition(&full_m, "wall_b");
            uint64_t next_lba = full_m.extents[full_m.partitions[wi].first_extent_index].target_data +
                                full_m.extents[full_m.partitions[wi].first_extent_index].num_sectors;
            while (full_m.num_extents < REC_LP_MAX_EXTENTS) {
                rec_lp_extent_t *ex = &full_m.extents[full_m.num_extents++];
                ex->num_sectors = 16ULL;
                ex->target_type = LP_TARGET_TYPE_LINEAR;
                ex->target_data = next_lba;
                ex->target_source = 0U;
                next_lba += 16ULL;
                full_m.partitions[wi].num_extents++;
                full_m.partitions[wi].total_bytes += 16ULL * 512ULL;
            }
            rec_lp_metadata_t snap_full = full_m;
            int rfull = rec_lp_resize_partition(&full_m, "target_b", 131072ULL, err, sizeof(err));
            CHECK(rfull < 0 && strstr(err, "without relocating") != NULL &&
                  memcmp(&full_m, &snap_full, sizeof(full_m)) == 0,
                  "P0-02: refuses grow when extent table full rather than relocating existing data");
            if (sfd >= 0) close(sfd);
        }
        free(pat1);
        free(pat2);
        free(rdbuf);
        (void)unlink(sup_p);
    }

    /* === P1-03: super metadata verified backup pre-check, fsync/readback, honest rollback === */
    {
        char sup_p[1280];
        snprintf(sup_p, sizeof(sup_p), "%s/p103_super.img", td);
        CHECK(rec_lp_init_empty_super_file(sup_p, 8ULL * 1024ULL * 1024ULL, 65536U, 2U) == 0,
              "P1-03: init 8 MiB super");
        rec_lp_metadata_t m_orig, m_new;
        CHECK(rec_lp_parse_super(sup_p, 1U, &m_orig, err, sizeof(err)) == 0 &&
              rec_lp_create_partition(&m_orig, "system_b", 1048576ULL, err, sizeof(err)) == 0 &&
              rec_lp_write_super_slot(sup_p, 1U, &m_orig, err, sizeof(err)) == 0,
              "P1-03: seed valid slot 1 primary+backup");
        m_new = m_orig;
        CHECK(rec_lp_create_partition(&m_new, "vendor_b", 524288ULL, err, sizeof(err)) == 0,
              "P1-03: prepare updated metadata m_new");

        const off_t pri_off = 4096 + 8192 + 65536 * 1;
        const off_t bak_off = 4096 + 8192 + 65536 * 3;
        uint8_t *pri_snap = (uint8_t *)malloc(65536U);
        uint8_t *cur_buf = (uint8_t *)malloc(65536U);
        CHECK(pri_snap != NULL && cur_buf != NULL, "P1-03: alloc 64 KiB snapshots");
        if (pri_snap && cur_buf) {
            int sfd = open(sup_p, O_RDWR | O_CLOEXEC);
            CHECK(sfd >= 0 && pread(sfd, pri_snap, 65536U, pri_off) == 65536, "P1-03: snapshot primary");

            /* (a) Corrupt backup copy while primary is valid -> if repair fsync fails, primary untouched! */
            uint8_t garbage[64];
            memset(garbage, 0xEEU, sizeof(garbage));
            CHECK(pwrite(sfd, garbage, sizeof(garbage), bak_off) == (ssize_t)sizeof(garbage),
                  "P1-03: corrupt backup slot on disk");
            lp_fault_ctx_t fc;
            memset(&fc, 0, sizeof(fc));
            fc.use_fail_fsync = 1;
            fc.fail_fsync_stage = REC_LP_IO_STAGE_REPAIR_BACKUP;
            fc.fail_fsync_off = bak_off;
            rec_lp_io_ops_t ops = { lp_fault_pread, lp_fault_pwrite, lp_fault_fsync, lp_fault_stage, &fc };
            CHECK(rec_lp_write_super_slot_with_ops(sup_p, 1U, &m_new, &ops, err, sizeof(err)) < 0 &&
                  fc.fail_fsync_hits == 1 &&
                  pread(sfd, cur_buf, 65536U, pri_off) == 65536 &&
                  memcmp(cur_buf, pri_snap, 65536U) == 0,
                  "P1-03: backup repair fsync failure at bak_off aborts before touching primary slot");

            /* Now allow backup repair to succeed -> repairs backup first, then updates both */
            memset(&fc, 0, sizeof(fc));
            CHECK(rec_lp_write_super_slot_with_ops(sup_p, 1U, &m_new, &ops, err, sizeof(err)) == 0,
                  "P1-03: repairs corrupt backup from valid primary before updating slot");
            rec_lp_metadata_t chk_m;
            CHECK(rec_lp_parse_super(sup_p, 1U, &chk_m, err, sizeof(err)) == 0 &&
                  rec_lp_find_partition(&chk_m, "vendor_b") >= 0,
                  "P1-03: updated slot parses cleanly after backup repair");

            /* (b) Both primary and backup corrupted (non-zero) -> fails closed without touching disk */
            CHECK(pwrite(sfd, garbage, sizeof(garbage), pri_off) == (ssize_t)sizeof(garbage) &&
                  pwrite(sfd, garbage, sizeof(garbage), bak_off) == (ssize_t)sizeof(garbage),
                  "P1-03: corrupt both primary and backup");
            CHECK(rec_lp_write_super_slot(sup_p, 1U, &m_orig, err, sizeof(err)) < 0 &&
                  strstr(err, "invalid") != NULL,
                  "P1-03: refuses write when both primary and backup copies are corrupt");

            /* Restore clean m_orig to both slots for rollback tests */
            CHECK(pwrite(sfd, pri_snap, 65536U, pri_off) == 65536 &&
                  pwrite(sfd, pri_snap, 65536U, bak_off) == 65536 &&
                  fsync(sfd) == 0, "P1-03: restore clean primary+backup");

            /* (c) Primary commit fsync fails at pri_off -> verified rollback succeeds & reports verified */
            memset(&fc, 0, sizeof(fc));
            fc.use_fail_fsync = 1;
            fc.fail_fsync_stage = REC_LP_IO_STAGE_COMMIT_PRIMARY;
            fc.fail_fsync_off = pri_off;
            CHECK(rec_lp_write_super_slot_with_ops(sup_p, 1U, &m_new, &ops, err, sizeof(err)) == -5 &&
                  fc.fail_fsync_hits == 1 &&
                  strstr(err, "rollback verified") != NULL &&
                  pread(sfd, cur_buf, 65536U, pri_off) == 65536 &&
                  memcmp(cur_buf, pri_snap, 65536U) == 0,
                  "P1-03: primary commit fsync failure triggers verified rollback with byte-exact disk state");

            /* (d) Targeted stage/offset injection: PRIMARY readback bit-flip + ROLLBACK_PRIMARY fsync fail! */
            memset(&fc, 0, sizeof(fc));
            fc.use_corrupt_pread = 1;
            fc.corrupt_pread_stage = REC_LP_IO_STAGE_VERIFY_PRIMARY;
            fc.corrupt_pread_off = pri_off;
            fc.use_fail_fsync = 1;
            fc.fail_fsync_stage = REC_LP_IO_STAGE_ROLLBACK_PRIMARY;
            fc.fail_fsync_off = pri_off;
            int wrc_d = rec_lp_write_super_slot_with_ops(sup_p, 1U, &m_new, &ops, err, sizeof(err));
            CHECK(wrc_d == REC_LP_WRITE_ERR_UNCERTAIN_PRI &&
                  rec_lp_write_rc_is_uncertain(wrc_d) == 1 &&
                  fc.corrupt_pread_hits == 1 &&
                  fc.fail_fsync_hits == 1 &&
                  strstr(err, "rolled back") == NULL &&
                  strstr(err, "rollback verified") == NULL &&
                  strstr(err, "state uncertain") != NULL,
                  "P1-03: primary verify bit-flip + rollback fsync fail hits exact stages and reports uncertain");

            /* (e) Restore primary, then fail backup commit pwrite at bak_off + fail rollback_primary fsync! */
            CHECK(pwrite(sfd, pri_snap, 65536U, pri_off) == 65536 &&
                  pwrite(sfd, pri_snap, 65536U, bak_off) == 65536 &&
                  fsync(sfd) == 0, "P1-03: re-seed clean primary+backup");
            memset(&fc, 0, sizeof(fc));
            fc.use_fail_pwrite = 1;
            fc.fail_pwrite_stage = REC_LP_IO_STAGE_COMMIT_BACKUP;
            fc.fail_pwrite_off = bak_off;
            fc.use_fail_fsync = 1;
            fc.fail_fsync_stage = REC_LP_IO_STAGE_ROLLBACK_PRIMARY;
            fc.fail_fsync_off = pri_off;
            int wrc_e = rec_lp_write_super_slot_with_ops(sup_p, 1U, &m_new, &ops, err, sizeof(err));
            CHECK(wrc_e == REC_LP_WRITE_ERR_UNCERTAIN_BAK &&
                  rec_lp_write_rc_is_uncertain(wrc_e) == 1 &&
                  fc.fail_pwrite_hits == 1 &&
                  fc.fail_fsync_hits == 1 &&
                  strstr(err, "rolled back") == NULL &&
                  strstr(err, "rollback verified") == NULL &&
                  strstr(err, "state uncertain") != NULL,
                  "P1-03: backup commit pwrite fail + primary rollback fsync fail reports state uncertain");

            /* (f) Fastbootd consecutive lockout: unconfirmed rollback locks out create/resize/delete/flash! */
            CHECK(pwrite(sfd, pri_snap, 65536U, pri_off) == 65536 &&
                  pwrite(sfd, pri_snap, 65536U, bak_off) == 65536 &&
                  fsync(sfd) == 0, "P1-03: restore clean super for fastbootd uncertain lockout test");
            {
                char fb_byn[1280], fb_map[1280], fb_boot[1360], fresp[FB_RESP_CAP];
                snprintf(fb_byn, sizeof(fb_byn), "%s/p103_fb_byn", td);
                snprintf(fb_map, sizeof(fb_map), "%s/p103_fb_map", td);
                snprintf(fb_boot, sizeof(fb_boot), "%s/boot_b", fb_byn);
                (void)mkdir(fb_byn, 0755);
                (void)mkdir(fb_map, 0755);
                uint8_t dummy4k[4096];
                memset(dummy4k, 0x5AU, sizeof(dummy4k));
                core_write_bytes(fb_boot, dummy4k, sizeof(dummy4k), 0644);

                rec_fastbootd_ctx_t fb_u;
                CHECK(rec_fastbootd_init(&fb_u, 16384U, fb_byn, fb_map, sup_p) == 0 &&
                      fb_u.has_lp_meta == 1 && fb_u.lp_state_uncertain == 0,
                      "P1-03: init fastbootd on clean super");
                fb_u.battery_valid = 1;
                fb_u.battery_pct = 85;
                memset(&fc, 0, sizeof(fc));
                fc.use_corrupt_pread = 1;
                fc.corrupt_pread_stage = REC_LP_IO_STAGE_VERIFY_PRIMARY;
                fc.corrupt_pread_off = pri_off;
                fc.use_fail_fsync = 1;
                fc.fail_fsync_stage = REC_LP_IO_STAGE_ROLLBACK_PRIMARY;
                fc.fail_fsync_off = pri_off;
                fb_u.lp_io_ops = &ops;

                CHECK(rec_fastbootd_handle_cmd(&fb_u, "resize-logical-partition:system_b:524288", fresp) == -8 &&
                      fb_u.lp_state_uncertain == 1 &&
                      fb_u.has_lp_meta == 0 &&
                      fc.corrupt_pread_hits == 1 && fc.fail_fsync_hits == 1,
                      "P1-03: fastbootd sets lp_state_uncertain=1 and clears cached lp_meta on uncertain rollback");

                /* Even after clearing fault injector, ALL subsequent write commands MUST be rejected (-8)! */
                fb_u.lp_io_ops = NULL;
                CHECK(rec_fastbootd_handle_cmd(&fb_u, "create-logical-partition:vendor_b:65536", fresp) == -8 &&
                      strstr(fresp, "uncertain") != NULL,
                      "P1-03: fastbootd rejects subsequent create-logical-partition while uncertain");
                CHECK(rec_fastbootd_handle_cmd(&fb_u, "resize-logical-partition:system_b:524288", fresp) == -8 &&
                      strstr(fresp, "uncertain") != NULL,
                      "P1-03: fastbootd rejects subsequent resize-logical-partition while uncertain");
                CHECK(rec_fastbootd_handle_cmd(&fb_u, "delete-logical-partition:system_b", fresp) == -8 &&
                      strstr(fresp, "uncertain") != NULL,
                      "P1-03: fastbootd rejects subsequent delete-logical-partition while uncertain");
                CHECK(rec_fastbootd_handle_cmd(&fb_u, "download:00001000", fresp) == 0 &&
                      rec_fastbootd_feed_download(&fb_u, dummy4k, sizeof(dummy4k), fresp) == 1 &&
                      rec_fastbootd_handle_cmd(&fb_u, "flash:system_b", fresp) == -8 &&
                      strstr(fresp, "uncertain") != NULL &&
                      rec_fastbootd_handle_cmd(&fb_u, "flash:boot_b", fresp) == -8,
                      "P1-03: fastbootd rejects subsequent flash commands while uncertain");

                /* Safe resync via rec_fastbootd_attach_super clears lockout and restores writes */
                CHECK(pwrite(sfd, pri_snap, 65536U, pri_off) == 65536 &&
                      pwrite(sfd, pri_snap, 65536U, bak_off) == 65536 &&
                      fsync(sfd) == 0 &&
                      rec_fastbootd_attach_super(&fb_u, sup_p, 1U) == 0 &&
                      fb_u.lp_state_uncertain == 0 && fb_u.has_lp_meta == 1 &&
                      rec_fastbootd_handle_cmd(&fb_u, "create-logical-partition:vendor_b:65536", fresp) == 0,
                      "P1-03: resyncing clean super clears lp_state_uncertain lockout");

                rec_fastbootd_free(&fb_u);
                (void)unlink(fb_boot);
                (void)rmdir(fb_map);
                (void)rmdir(fb_byn);
            }

            if (sfd >= 0) close(sfd);
        }
        free(pri_snap);
        free(cur_buf);
        (void)unlink(sup_p);
    }

    /* === P0-01, P1-01, P1-02: Strict backup mount/unique/atomic + restore unmount/excl/partial === */
    {
        char sub[1024], byn[1100], mnt_p[1100], bk_parent[1100], bk_dir[1200], bk_dir2[1280];
        snprintf(sub, sizeof(sub), "%s/p001_p101_p102", td);
        snprintf(byn, sizeof(byn), "%s/byname", sub);
        snprintf(mnt_p, sizeof(mnt_p), "%s/proc_mounts", sub);
        snprintf(bk_parent, sizeof(bk_parent), "%s/bk_parent", sub);
        (void)mkdir(sub, 0755);
        (void)mkdir(byn, 0755);
        (void)mkdir(bk_parent, 0755);

        /* P1-02: verify_real_rw_mount rejects tmpfs/rootfs/ro and accepts real rw */
        char mnt_txt[2560];
        snprintf(mnt_txt, sizeof(mnt_txt),
                 "rootfs / rootfs rw 0 0\n"
                 "tmpfs /data tmpfs rw,nosuid 0 0\n"
                 "/dev/block/sda1 /mnt/otg exfat ro 0 0\n"
                 "%s/userdata %s f2fs rw,seclabel 0 0\n",
                 byn, bk_parent);
        core_write_str(mnt_p, mnt_txt, 0644);
        char fst[32] = {0};
        CHECK(rec_storage_verify_real_rw_mount("/data/media/0", mnt_p, fst, sizeof(fst), err, sizeof(err)) < 0,
              "P1-02: rejects tmpfs /data mount for backup");
        CHECK(rec_storage_verify_real_rw_mount("/mnt/otg/RecoveryBackup", mnt_p, fst, sizeof(fst), err, sizeof(err)) < 0,
              "P1-02: rejects read-only /mnt/otg mount for backup");
        CHECK(rec_storage_verify_real_rw_mount(bk_parent, mnt_p, fst, sizeof(fst), err, sizeof(err)) == 0 &&
              strcmp(fst, "f2fs") == 0,
              "P1-02: accepts real f2fs rw mount");

        /* P1-02: pick_unique_backup_dir auto-increments on name collision */
        char u1[1200], u2[1200];
        snprintf(u1, sizeof(u1), "%s/20261214_120000", bk_parent);
        (void)mkdir(u1, 0755);
        CHECK(rec_storage_pick_unique_backup_dir(bk_parent, "20261214_120000", u2, sizeof(u2)) == 0 &&
              strstr(u2, "20261214_120000_0001") != NULL,
              "P1-02: pick_unique_backup_dir increments suffix on existing dir collision");
        (void)mkdir(u2, 0755);
        char u3[1200];
        CHECK(rec_storage_pick_unique_backup_dir(bk_parent, "20261214_120000", u3, sizeof(u3)) == 0 &&
              strstr(u3, "20261214_120000_0002") != NULL,
              "P1-02: pick_unique_backup_dir advances to _0002 when _0001 exists");
        (void)rmdir(u2);
        (void)rmdir(u1);

        /* Seed 3 partitions: boot_b (4K), init_boot_b (64K), vendor_boot_b (4K), userdata (4K) */
        uint8_t b_img[4096], v_img[4096], u_img[4096];
        uint8_t *ib_img = (uint8_t *)malloc(65536U);
        CHECK(ib_img != NULL, "P1-01/P1-02: alloc 64K init_boot_b image");
        if (ib_img) {
            memset(b_img, 0x11U, sizeof(b_img));
            memset(ib_img, 0x22U, 65536U);
            memset(v_img, 0x33U, sizeof(v_img));
            memset(u_img, 0x44U, sizeof(u_img));
            char p[1240];
            snprintf(p, sizeof(p), "%s/boot_b", byn); core_write_bytes(p, b_img, sizeof(b_img), 0644);
            snprintf(p, sizeof(p), "%s/init_boot_b", byn); core_write_bytes(p, ib_img, 65536U, 0644);
            snprintf(p, sizeof(p), "%s/vendor_boot_b", byn); core_write_bytes(p, v_img, sizeof(v_img), 0644);
            snprintf(p, sizeof(p), "%s/userdata", byn); core_write_bytes(p, u_img, sizeof(u_img), 0644);

            /* P1-02: strict backup refuses tmpfs when require_real_mount=1 */
            snprintf(bk_dir, sizeof(bk_dir), "%s/bk_set1", bk_parent);
            char tmpfs_mnt[1100];
            snprintf(tmpfs_mnt, sizeof(tmpfs_mnt), "%s/proc_mounts_tmpfs", sub);
            snprintf(mnt_txt, sizeof(mnt_txt), "tmpfs %s tmpfs rw 0 0\n", bk_parent);
            core_write_str(tmpfs_mnt, mnt_txt, 0644);
            uint32_t out_c = 99U;
            CHECK(rec_storage_backup_selected_strict(byn, bk_dir, 0x07U, 1, tmpfs_mnt, 1,
                                                     NULL, NULL, &out_c, err, sizeof(err)) < 0 &&
                  access(bk_dir, F_OK) != 0,
                  "P1-02: strict backup aborts on tmpfs mount without creating directory");

            /* P1-02: strict backup fails closed if any selected source partition is missing */
            CHECK(rec_storage_backup_selected_strict(byn, bk_dir,
                                                     REC_BK_BIT_BOOT_B | REC_BK_BIT_SUPER, 1,
                                                     mnt_p, 1, NULL, NULL, &out_c, err, sizeof(err)) < 0 &&
                  access(bk_dir, F_OK) != 0,
                  "P1-02: strict backup aborts before publish when a selected source is missing");

            /* P1-02: strict backup succeeds atomically on real rw mount */
            CHECK(rec_storage_backup_selected_strict(byn, bk_dir,
                                                     0x07U | REC_BK_BIT_USERDATA, 1,
                                                     mnt_p, 1, NULL, NULL, &out_c, err, sizeof(err)) == 0 &&
                  out_c == 4U,
                  "P1-02: strict backup atomically publishes verified 4-partition set");

            /* P1-02: refusing to reuse existing backup dir */
            char sentinel[1280];
            snprintf(sentinel, sizeof(sentinel), "%s/sentinel.txt", bk_dir);
            core_write_str(sentinel, "KEEP_ME", 0644);
            CHECK(rec_storage_backup_selected_strict(byn, bk_dir, 0x07U, 1, mnt_p, 1,
                                                     NULL, NULL, &out_c, err, sizeof(err)) < 0 &&
                  access(sentinel, F_OK) == 0,
                  "P1-02: refuses reusing existing backup directory and preserves contents");
            (void)unlink(sentinel);

            /* P0-01: self-overwrite conflict detection */
            CHECK(rec_storage_check_restore_source_conflict("/data/media/0/RecoveryBackup/s1",
                                                            byn, REC_BK_BIT_USERDATA, NULL,
                                                            err, sizeof(err)) < 0 &&
                  rec_storage_check_restore_source_conflict("/mnt/system/bk",
                                                            byn, REC_BK_BIT_SUPER, NULL,
                                                            err, sizeof(err)) < 0 &&
                  rec_storage_check_restore_source_conflict(bk_dir, byn, REC_BK_BIT_USERDATA,
                                                            mnt_p, err, sizeof(err)) < 0 &&
                  rec_storage_check_restore_source_conflict("/mnt/otg/RecoveryBackup/s1",
                                                            byn, REC_BK_BIT_USERDATA, NULL,
                                                            err, sizeof(err)) == 0,
                  "P0-01: blocks self-overwrite when backup resides on target userdata/super mount");

            /* P0-01: prepare_hook failure aborts before touching target */
            char clean_mnt[1100];
            snprintf(clean_mnt, sizeof(clean_mnt), "%s/proc_mounts_clean", sub);
            core_write_str(clean_mnt, "rootfs / rootfs rw 0 0\n", 0644);

            uint8_t can4k[4096], rd4k[4096];
            memset(can4k, 0xAAU, sizeof(can4k));
            snprintf(p, sizeof(p), "%s/boot_b", byn); core_write_bytes(p, can4k, sizeof(can4k), 0644);

            restore_hook_spy_t spy;
            memset(&spy, 0, sizeof(spy));
            spy.fail_prep = 1;
            rec_restore_report_t rep;
            CHECK(rec_storage_restore_selected_strict(bk_dir, byn, REC_BK_BIT_BOOT_B, 1,
                                                      clean_mnt, test_restore_prep_spy,
                                                      test_restore_post_spy, &spy,
                                                      test_restore_prog_spy, &spy,
                                                      &rep, err, sizeof(err)) < 0 &&
                  rep.prep_failed == 1 && rep.succeeded_count == 0U && spy.saw_100 == 0,
                  "P0-01: prepare_hook failure aborts restore cleanly with prep_failed=1");

            /* P0-01: mounted /data in proc_mounts aborts userdata restore */
            char busy_mnt[1100];
            snprintf(busy_mnt, sizeof(busy_mnt), "%s/proc_mounts_busy", sub);
            core_write_str(busy_mnt, "/dev/block/userdata /data f2fs rw 0 0\n", 0644);
            memset(&spy, 0, sizeof(spy));
            CHECK(rec_storage_restore_selected_strict(bk_dir, byn, REC_BK_BIT_USERDATA, 1,
                                                      busy_mnt, test_restore_prep_spy,
                                                      test_restore_post_spy, &spy,
                                                      test_restore_prog_spy, &spy,
                                                      &rep, err, sizeof(err)) < 0 &&
                  rep.prep_failed == 1 && rep.succeeded_count == 0U,
                  "P0-01: mounted /data aborts userdata restore before any write");

            /* P0-01: flock exclusive lock on target aborts restore with busy error */
            int lock_fd = open(p, O_RDWR | O_CLOEXEC);
            CHECK(lock_fd >= 0 && flock(lock_fd, LOCK_EX | LOCK_NB) == 0, "P0-01: hold flock on boot_b");
            memset(&spy, 0, sizeof(spy));
            CHECK(rec_storage_restore_selected_strict(bk_dir, byn, REC_BK_BIT_BOOT_B, 1,
                                                      clean_mnt, test_restore_prep_spy,
                                                      test_restore_post_spy, &spy,
                                                      test_restore_prog_spy, &spy,
                                                      &rep, err, sizeof(err)) < 0 &&
                  rep.prep_failed == 1 && rep.succeeded_count == 0U,
                  "P0-01: busy flock-locked target aborts restore before any write");
            if (lock_fd >= 0) { (void)flock(lock_fd, LOCK_UN); close(lock_fd); }

            /* P1-01: pre-flight rejects undersized target BEFORE writing 1st partition! */
            char ib_path[1240];
            snprintf(ib_path, sizeof(ib_path), "%s/init_boot_b", byn);
            core_write_bytes(ib_path, can4k, 1024U, 0644); /* 1 KiB < 64 KiB image! */
            memset(&spy, 0, sizeof(spy));
            CHECK(rec_storage_restore_selected_strict(bk_dir, byn, 0x07U, 1,
                                                      clean_mnt, test_restore_prep_spy,
                                                      test_restore_post_spy, &spy,
                                                      test_restore_prog_spy, &spy,
                                                      &rep, err, sizeof(err)) < 0 &&
                  rep.succeeded_count == 0U && spy.saw_100 == 0,
                  "P1-01: pre-flight rejects undersized 2nd target before writing 1st partition");
            int cfd = open(p, O_RDONLY | O_CLOEXEC);
            ssize_t cr = (cfd >= 0) ? read(cfd, rd4k, sizeof(rd4k)) : -1;
            if (cfd >= 0) close(cfd);
            CHECK(cr == 4096 && memcmp(rd4k, can4k, sizeof(can4k)) == 0,
                  "P1-01: 1st partition boot_b remains 100% untouched after pre-flight reject");

            /* Restore 64 KiB size on init_boot_b, then test real mid-write partial failure via RLIMIT_FSIZE */
            core_write_bytes(ib_path, ib_img, 65536U, 0644);
            fflush(NULL);
            pid_t fpid = fork();
            if (fpid == 0) {
                (void)signal(SIGXFSZ, SIG_IGN);
                struct rlimit rl;
                rl.rlim_cur = 16384U;
                rl.rlim_max = 16384U;
                if (setrlimit(RLIMIT_FSIZE, &rl) != 0) _exit(2);
                restore_hook_spy_t cspy;
                memset(&cspy, 0, sizeof(cspy));
                rec_restore_report_t crep;
                char cerr[256] = {0};
                int crc = rec_storage_restore_selected_strict(bk_dir, byn, 0x07U, 1,
                                                              clean_mnt, test_restore_prep_spy,
                                                              test_restore_post_spy, &cspy,
                                                              test_restore_prog_spy, &cspy,
                                                              &crep, cerr, sizeof(cerr));
                int ok = (crc < 0 &&
                          crep.succeeded_count == 1U &&
                          crep.failed_count == 1U &&
                          crep.unexecuted_count == 1U &&
                          crep.succeeded_mask == REC_BK_BIT_BOOT_B &&
                          crep.failed_mask == REC_BK_BIT_INIT_BOOT_B &&
                          crep.unexecuted_mask == REC_BK_BIT_VENDOR_BOOT_B &&
                          cspy.saw_100 == 0 &&
                          cspy.post_calls == 1);
                _exit(ok ? 0 : 10);
            }
            int fst_rc = 0;
            CHECK(fpid > 0 && waitpid(fpid, &fst_rc, 0) == fpid &&
                  WIFEXITED(fst_rc) && WEXITSTATUS(fst_rc) == 0,
                  "P1-01: mid-write 2nd partition failure reports exact 1 ok / 1 fail / 1 unexecuted and NEVER 100%");

            /* Clean full restore invokes prepare_hook + post_hook and reaches 100% ONLY on full success */
            core_write_bytes(ib_path, ib_img, 65536U, 0644);
            memset(&spy, 0, sizeof(spy));
            CHECK(rec_storage_restore_selected_strict(bk_dir, byn, 0x07U, 1,
                                                      clean_mnt, test_restore_prep_spy,
                                                      test_restore_post_spy, &spy,
                                                      test_restore_prog_spy, &spy,
                                                      &rep, err, sizeof(err)) == 0 &&
                  rep.succeeded_count == 3U && rep.failed_count == 0U && rep.unexecuted_count == 0U &&
                  spy.prep_calls == 1 && spy.post_calls == 1 && spy.saw_100 == 1 &&
                  spy.last_succeeded_mask == 0x07U && spy.last_failed_mask == 0U,
                  "P0-01/P1-01: clean strict restore runs prep+post hooks and reports 3/3 100% only on full success");

            /* P0-01 fault 4: post-restore super dm-linear remap failure MUST propagate error & NEVER report 100% */
            memset(&spy, 0, sizeof(spy));
            spy.fail_post = 1;
            err[0] = '\0';
            CHECK(rec_storage_restore_selected_strict(bk_dir, byn, REC_BK_BIT_BOOT_B, 1,
                                                      clean_mnt, test_restore_prep_spy,
                                                      test_restore_post_spy, &spy,
                                                      test_restore_prog_spy, &spy,
                                                      &rep, err, sizeof(err)) == -15 &&
                  spy.post_calls == 1 && spy.saw_100 == 0 &&
                  strstr(err, "remap failure") != NULL,
                  "P0-01(4): post-restore dm-linear remap failure returns -15 and never claims 100%");

            /* P0-01 faults 1..3 + sync failure: dm ctrl unavailable, DM_DEV_REMOVE EBUSY/EIO, deleted link w/ lingering kernel map */
            {
                char dmap[1240], ln_sys[1320], ln_ven[1320], ln_odm[1320];
                snprintf(dmap, sizeof(dmap), "%s/dm_fault_map", sub);
                snprintf(ln_sys, sizeof(ln_sys), "%s/system_b", dmap);
                snprintf(ln_ven, sizeof(ln_ven), "%s/vendor_b", dmap);
                snprintf(ln_odm, sizeof(ln_odm), "%s/odm_b", dmap);
                (void)mkdir(dmap, 0755);
                core_write_str(ln_sys, "lnk", 0644);
                core_write_str(ln_ven, "lnk", 0644);

                dm_fault_ctx_t dc;
                memset(&dc, 0, sizeof(dc));
                rec_lp_dm_ops_t dops = {
                    dm_fault_open_ctrl, dm_fault_list, dm_fault_remove,
                    dm_fault_status, dm_fault_close, &dc
                };
                uint32_t rm_cnt = 99U;

                /* Fault 1: /dev/mapper/control unavailable -> returns -2, removed==0, symlinks NOT deleted! */
                dc.fail_open = 1;
                CHECK(rec_lp_teardown_dm_devices_with_ops(NULL, "/dev/mapper/control", dmap,
                                                          NULL, NULL, &dops, &rm_cnt) == -2 &&
                      rm_cnt == 0U && access(ln_sys, F_OK) == 0 && access(ln_ven, F_OK) == 0,
                      "P0-01(1): unavailable dm control node fails closed (-2) without deleting symlinks");

                /* Fault 2a: DM_DEV_REMOVE returns EBUSY on system_b and EIO on vendor_b -> fails closed, keeps links */
                memset(&dc, 0, sizeof(dc));
                dc.kernel_count = 3U;
                snprintf(dc.kernel_names[0], 40U, "system_b"); dc.kernel_present[0] = 1; dc.fail_remove_errno[0] = EBUSY;
                snprintf(dc.kernel_names[1], 40U, "vendor_b"); dc.kernel_present[1] = 1; dc.fail_remove_errno[1] = EIO;
                snprintf(dc.kernel_names[2], 40U, "odm_b");    dc.kernel_present[2] = 1; dc.fail_remove_errno[2] = 0;
                core_write_str(ln_odm, "lnk", 0644);
                CHECK(rec_lp_teardown_dm_devices_with_ops(NULL, "/dev/mapper/control", dmap,
                                                          NULL, NULL, &dops, &rm_cnt) == -4 &&
                      rm_cnt == 1U &&
                      access(ln_odm, F_OK) != 0 &&
                      access(ln_sys, F_OK) == 0 &&
                      access(ln_ven, F_OK) == 0,
                      "P0-01(2): DM_DEV_REMOVE EBUSY/EIO fails closed (-4), keeps busy symlinks, counts only truly removed");

                /* ENOENT (stale symlink with absent kernel mapping) succeeds and cleans stale symlink */
                (void)unlink(ln_ven);
                memset(&dc, 0, sizeof(dc));
                CHECK(rec_lp_teardown_dm_devices_with_ops(NULL, "/dev/mapper/control", dmap,
                                                          NULL, NULL, &dops, &rm_cnt) == 0 &&
                      rm_cnt == 1U && access(ln_sys, F_OK) != 0,
                      "P0-01(2b): ENOENT kernel absent is distinguished from error and cleans stale symlink");

                /* Fault 3: mapper symlink already deleted & meta==NULL, but kernel mapping still exists! */
                memset(&dc, 0, sizeof(dc));
                dc.kernel_count = 1U;
                snprintf(dc.kernel_names[0], 40U, "system_b");
                dc.kernel_present[0] = 1;
                dc.linger_after_remove[0] = 1; /* remove returns 0, yet DM_DEV_STATUS says still mapped! */
                CHECK(rec_lp_teardown_dm_devices_with_ops(NULL, "/dev/mapper/control", dmap,
                                                          NULL, NULL, &dops, &rm_cnt) == -6 &&
                      rm_cnt == 0U && dc.remove_calls == 1 && dc.status_calls == 1,
                      "P0-01(3a): deleted symlink with lingering kernel dm mapping detected via DM_LIST+STATUS (-6)");

                /* Once kernel genuinely removes it, teardown succeeds and counts removed==1 */
                dc.linger_after_remove[0] = 0;
                CHECK(rec_lp_teardown_dm_devices_with_ops(NULL, "/dev/mapper/control", dmap,
                                                          NULL, NULL, &dops, &rm_cnt) == 0 &&
                      rm_cnt == 1U && dc.kernel_present[0] == 0,
                      "P0-01(3b): deleted symlink with removable kernel mapping is discovered and removed");

                /* rec_lp_sync_dm_linear propagates map failure instead of returning 0 */
                rec_lp_metadata_t sm;
                char ssup[1280];
                snprintf(ssup, sizeof(ssup), "%s/dm_sync_sup.img", sub);
                CHECK(rec_lp_init_empty_super_file(ssup, 4ULL * 1024ULL * 1024ULL, 65536U, 2U) == 0 &&
                      rec_lp_parse_super(ssup, 1U, &sm, err, sizeof(err)) == 0 &&
                      rec_lp_create_partition(&sm, "system_b", 65536ULL, err, sizeof(err)) == 0 &&
                      rec_lp_sync_dm_linear(&sm, ssup, NULL, NULL, dmap, dm_failing_map_hook, NULL, &rm_cnt) < 0 &&
                      rm_cnt == 0U,
                      "P0-01(4b): rec_lp_sync_dm_linear returns negative error when mapping fails");
                (void)unlink(ssup);
                (void)rmdir(dmap);
            }

            /* P1-02 fallback regression: RENAME_NOREPLACE unsupported -> atomic mkdir(0700) + concurrent race */
            {
                char fb_stg[1240], fb_dst[1240], f1[1320], f2[1320], f3[1320];
                snprintf(fb_stg, sizeof(fb_stg), "%s/p102_fb_stage", sub);
                snprintf(fb_dst, sizeof(fb_dst), "%s/p102_fb_dst", sub);
                (void)mkdir(fb_stg, 0755);
                snprintf(f1, sizeof(f1), "%s/boot_b.img", fb_stg); core_write_str(f1, "BOOTDATA", 0644);
                snprintf(f2, sizeof(f2), "%s/SHA256SUMS", fb_stg); core_write_str(f2, "0000  boot_b.img\n", 0644);
                snprintf(f3, sizeof(f3), "%s/manifest.txt", fb_stg); core_write_str(f3, "format=paeoniaos-backup-v1\n", 0644);

                /* (a) Pre-existing EMPTY dst_dir MUST NOT be replaced (inode preserved, rc == -2) */
                CHECK(mkdir(fb_dst, 0700) == 0, "P1-02(fb): create pre-existing empty dst_dir");
                struct stat st_before, st_after;
                CHECK(lstat(fb_dst, &st_before) == 0 &&
                      rec_storage_publish_dir_noreplace_ex(fb_stg, fb_dst, 1) == -2 &&
                      lstat(fb_dst, &st_after) == 0 &&
                      st_before.st_ino == st_after.st_ino &&
                      access(f3, F_OK) == 0,
                      "P1-02(fb): fallback NEVER replaces existing empty dst_dir (inode preserved, rc=-2)");
                (void)rmdir(fb_dst);

                /* (b) Clean publish via fallback moves payload, SHA256SUMS, and manifest.txt last, removes stage */
                CHECK(rec_storage_publish_dir_noreplace_ex(fb_stg, fb_dst, 1) == 0 &&
                      access(fb_stg, F_OK) != 0,
                      "P1-02(fb): clean fallback publish succeeds and removes staging dir");
                char d1[1320], d2[1320], d3[1320];
                snprintf(d1, sizeof(d1), "%s/boot_b.img", fb_dst);
                snprintf(d2, sizeof(d2), "%s/SHA256SUMS", fb_dst);
                snprintf(d3, sizeof(d3), "%s/manifest.txt", fb_dst);
                CHECK(access(d1, F_OK) == 0 && access(d2, F_OK) == 0 && access(d3, F_OK) == 0,
                      "P1-02(fb): all staged files published into dst_dir");
                (void)unlink(d1); (void)unlink(d2); (void)unlink(d3);
                (void)rmdir(fb_dst);

                /* (c) 2-thread concurrent fallback race: exactly 1 winner (0) and 1 loser (-2) every round */
                int race_ok = 1;
                for (int r = 0; r < 8; ++r) {
                    pthread_barrier_t bar;
                    if (pthread_barrier_init(&bar, NULL, 2U) != 0) { race_ok = 0; break; }
                    pub_race_arg_t a0, a1;
                    memset(&a0, 0, sizeof(a0));
                    memset(&a1, 0, sizeof(a1));
                    a0.bar = &bar; a1.bar = &bar;
                    snprintf(a0.stage_dir, sizeof(a0.stage_dir), "%s/p102_r0_%d", sub, r);
                    snprintf(a1.stage_dir, sizeof(a1.stage_dir), "%s/p102_r1_%d", sub, r);
                    snprintf(a0.dst_dir, sizeof(a0.dst_dir), "%s/p102_rdst_%d", sub, r);
                    snprintf(a1.dst_dir, sizeof(a1.dst_dir), "%s/p102_rdst_%d", sub, r);
                    (void)mkdir(a0.stage_dir, 0755);
                    (void)mkdir(a1.stage_dir, 0755);
                    char sf[1360];
                    snprintf(sf, sizeof(sf), "%s/boot_b.img", a0.stage_dir); core_write_str(sf, "WINNER0", 0644);
                    snprintf(sf, sizeof(sf), "%s/manifest.txt", a0.stage_dir); core_write_str(sf, "from=0\n", 0644);
                    snprintf(sf, sizeof(sf), "%s/boot_b.img", a1.stage_dir); core_write_str(sf, "WINNER1", 0644);
                    snprintf(sf, sizeof(sf), "%s/manifest.txt", a1.stage_dir); core_write_str(sf, "from=1\n", 0644);

                    pthread_t t0, t1;
                    if (pthread_create(&t0, NULL, pub_race_worker, &a0) != 0 ||
                        pthread_create(&t1, NULL, pub_race_worker, &a1) != 0) {
                        race_ok = 0;
                    } else {
                        (void)pthread_join(t0, NULL);
                        (void)pthread_join(t1, NULL);
                        int wins = (a0.rc == 0 ? 1 : 0) + (a1.rc == 0 ? 1 : 0);
                        int exists = (a0.rc == -2 ? 1 : 0) + (a1.rc == -2 ? 1 : 0);
                        if (wins != 1 || exists != 1) race_ok = 0;
                    }
                    pthread_barrier_destroy(&bar);

                    /* Clean up race round directories */
                    const char *clean_dirs[3] = { a0.stage_dir, a1.stage_dir, a0.dst_dir };
                    for (int ci = 0; ci < 3; ++ci) {
                        snprintf(sf, sizeof(sf), "%s/boot_b.img", clean_dirs[ci]); (void)unlink(sf);
                        snprintf(sf, sizeof(sf), "%s/manifest.txt", clean_dirs[ci]); (void)unlink(sf);
                        (void)rmdir(clean_dirs[ci]);
                    }
                }
                CHECK(race_ok == 1,
                      "P1-02(fb): 2-thread concurrent fallback publish race guarantees exact 1 win / 1 EEXIST");
            }

            /* Clean up P0-01/P1-01/P1-02 scratch files */
            snprintf(bk_dir2, sizeof(bk_dir2), "%s/boot_b.img", bk_dir); (void)unlink(bk_dir2);
            snprintf(bk_dir2, sizeof(bk_dir2), "%s/init_boot_b.img", bk_dir); (void)unlink(bk_dir2);
            snprintf(bk_dir2, sizeof(bk_dir2), "%s/vendor_boot_b.img", bk_dir); (void)unlink(bk_dir2);
            snprintf(bk_dir2, sizeof(bk_dir2), "%s/userdata.img", bk_dir); (void)unlink(bk_dir2);
            snprintf(bk_dir2, sizeof(bk_dir2), "%s/SHA256SUMS", bk_dir); (void)unlink(bk_dir2);
            snprintf(bk_dir2, sizeof(bk_dir2), "%s/manifest.txt", bk_dir); (void)unlink(bk_dir2);
            (void)rmdir(bk_dir);
            snprintf(p, sizeof(p), "%s/boot_b", byn); (void)unlink(p);
            snprintf(p, sizeof(p), "%s/init_boot_b", byn); (void)unlink(p);
            snprintf(p, sizeof(p), "%s/vendor_boot_b", byn); (void)unlink(p);
            snprintf(p, sizeof(p), "%s/userdata", byn); (void)unlink(p);
            (void)unlink(tmpfs_mnt);
            (void)unlink(clean_mnt);
            (void)unlink(busy_mnt);
            (void)unlink(mnt_p);
            (void)rmdir(bk_parent);
            (void)rmdir(byn);
            (void)rmdir(sub);
        }
        free(ib_img);
    }

    /* === P1-04 & P1-06: BCAB peer health preservation, successful_boot=0, hw rollback, BCB clear verify === */
    {
        char misc_p[1280], sb_p[1280], sys_r[1280];
        snprintf(misc_p, sizeof(misc_p), "%s/p104_misc.img", td);
        snprintf(sb_p, sizeof(sb_p), "%s/p104_slot_bootable", td);
        snprintf(sys_r, sizeof(sys_r), "%s/p104_sys", td);
        uint8_t raw_misc[16384];
        memset(raw_misc, 0, sizeof(raw_misc));
        /* Build valid BCAB: active="_b", slot A: prio=10, tries=2, succ=1, verity=1;
         * slot B: prio=15, tries=3, succ=1, verity=0 */
        uint8_t *bcab = raw_misc + REC_BCAB_OFFSET;
        memcpy(bcab, "_b", 2U);
        put_le32_ut(bcab + 4U, 0x42414342U);
        bcab[8] = 1U;
        bcab[9] = 2U;
        bcab[12] = (uint8_t)((1U << 7) | (2U << 4) | 10U);
        bcab[13] = 1U;
        bcab[14] = (uint8_t)((1U << 7) | (3U << 4) | 15U);
        bcab[15] = 0U;
        put_le32_ut(bcab + 28U, rec_crc32_ieee(bcab, 28U));
        core_write_bytes(misc_p, raw_misc, sizeof(raw_misc), 0644);
        core_write_str(sb_p, "", 0644);

        CHECK(rec_boot_ctrl_switch_slot(misc_p, "_a", 42U, err, sizeof(err)) == 0,
              "P1-04: rec_boot_ctrl_switch_slot to _a succeeds");
        uint8_t got_bcab[32] = {0};
        int mfd = open(misc_p, O_RDONLY | O_CLOEXEC);
        ssize_t mr = (mfd >= 0) ? pread(mfd, got_bcab, sizeof(got_bcab), (off_t)REC_BCAB_OFFSET) : -1;
        if (mfd >= 0) close(mfd);
        uint8_t a_prio = (uint8_t)(got_bcab[12] & 0x0FU);
        uint8_t a_tries = (uint8_t)((got_bcab[12] >> 4) & 0x07U);
        uint8_t a_succ = (uint8_t)((got_bcab[12] >> 7) & 0x01U);
        uint8_t a_ver = got_bcab[13];
        uint8_t b_prio = (uint8_t)(got_bcab[14] & 0x0FU);
        uint8_t b_tries = (uint8_t)((got_bcab[14] >> 4) & 0x07U);
        uint8_t b_succ = (uint8_t)((got_bcab[14] >> 7) & 0x01U);
        uint8_t b_ver = got_bcab[15];
        CHECK(mr == 32 &&
              a_prio == 15U && a_tries == 7U && a_succ == 0U && a_ver == 0U &&
              b_prio == 14U && b_tries == 3U && b_succ == 1U && b_ver == 0U,
              "P1-04: target slot marked pending (successful_boot=0, tries=7) while peer health preserved");

        /* HW switch fails & rolls back misc + slot_bootable when UFS bootlu_sel is missing! */
        (void)mkdir(sys_r, 0755);
        uint8_t pre_hw[32];
        memcpy(pre_hw, got_bcab, sizeof(pre_hw));
        CHECK(rec_boot_ctrl_switch_slot_hw(misc_p, sb_p, sys_r, "_b", 43U, err, sizeof(err)) == -12 &&
              strstr(err, "rollback verified") != NULL,
              "P1-04: hw slot switch fails when no UFS bootlu_sel node exists with verified rollback");
        mfd = open(misc_p, O_RDONLY | O_CLOEXEC);
        mr = (mfd >= 0) ? pread(mfd, got_bcab, sizeof(got_bcab), (off_t)REC_BCAB_OFFSET) : -1;
        if (mfd >= 0) close(mfd);
        struct stat sbst;
        CHECK(mr == 32 && memcmp(got_bcab, pre_hw, sizeof(pre_hw)) == 0 &&
              stat(sb_p, &sbst) == 0 && sbst.st_size == 0,
              "P1-04: failed hw slot switch restores both misc BCAB and original slot_bootable bytes");

        /* P1-04 R2: hardware half-success rollback (misc + slot_bootable + bootlu[0] mutated, bootlu[1] fails!) */
        {
            char d1[1320], d2[1320], d3[1320], d4[1320], d5[1320], blu0[1400], blu1[1400];
            snprintf(d1, sizeof(d1), "%s/devices", sys_r); (void)mkdir(d1, 0755);
            snprintf(d2, sizeof(d2), "%s/platform", d1); (void)mkdir(d2, 0755);
            snprintf(d3, sizeof(d3), "%s/soc", d2); (void)mkdir(d3, 0755);
            snprintf(d4, sizeof(d4), "%s/e1a40000.dwc_ufs", d3); (void)mkdir(d4, 0755);
            snprintf(d5, sizeof(d5), "%s/xring-ufs", d4); (void)mkdir(d5, 0755);
            snprintf(blu0, sizeof(blu0), "%s/bootlu_sel", d5);
            snprintf(blu1, sizeof(blu1), "%s/bootlu_sel", d4);

            core_write_str(sb_p, "0 1", 0644);
            core_write_str(blu0, "1\n", 0644);
            core_write_str(blu1, "1\n", 0444); /* 2nd UFS node read-only -> half-success! */

            int hrc = rec_boot_ctrl_switch_slot_hw(misc_p, sb_p, sys_r, "_b", 44U, err, sizeof(err));
            char sb_got[32] = {0}, blu0_got[32] = {0};
            int sfd2 = open(sb_p, O_RDONLY | O_CLOEXEC);
            ssize_t sr2 = (sfd2 >= 0) ? read(sfd2, sb_got, sizeof(sb_got) - 1U) : -1;
            if (sfd2 >= 0) close(sfd2);
            int bfd0 = open(blu0, O_RDONLY | O_CLOEXEC);
            ssize_t br0 = (bfd0 >= 0) ? read(bfd0, blu0_got, sizeof(blu0_got) - 1U) : -1;
            if (bfd0 >= 0) close(bfd0);
            mfd = open(misc_p, O_RDONLY | O_CLOEXEC);
            mr = (mfd >= 0) ? pread(mfd, got_bcab, sizeof(got_bcab), (off_t)REC_BCAB_OFFSET) : -1;
            if (mfd >= 0) close(mfd);

            CHECK(hrc == -12 && strstr(err, "rollback verified") != NULL &&
                  mr == 32 && memcmp(got_bcab, pre_hw, sizeof(pre_hw)) == 0 &&
                  sr2 == 3 && strcmp(sb_got, "0 1") == 0 &&
                  br0 > 0 && blu0_got[0] == '1',
                  "P1-04: hw half-success restores misc, slot_bootable, and already-written bootlu_sel[0]");

            /* Unconfirmed hardware rollback: step 3 chmods bootlu_sel[0] to 0444 so restore fails! */
            hw_step_fault_t hf = { 3, blu0, 0444, 0 };
            int urc = rec_boot_ctrl_switch_slot_hw_ex(misc_p, sb_p, sys_r, "_b", 45U,
                                                      p104_hw_step_fault_cb, &hf,
                                                      err, sizeof(err));
            CHECK(urc == -14 && hf.fired == 1 &&
                  strstr(err, "state uncertain") != NULL &&
                  strstr(err, "rollback unconfirmed") != NULL &&
                  strstr(err, "rolled back") == NULL &&
                  strstr(err, "rollback verified") == NULL,
                  "P1-04: failed bootlu_sel rollback reports state uncertain and NEVER claims rolled back");
            (void)chmod(blu0, 0644);
            core_write_str(blu0, "1\n", 0644);

            /* Unconfirmed misc rollback: step 1 chmods misc_p to 0444 while sb_p is 0444! */
            (void)chmod(sb_p, 0444);
            hw_step_fault_t hf2 = { 1, misc_p, 0444, 0 };
            int urc2 = rec_boot_ctrl_switch_slot_hw_ex(misc_p, sb_p, sys_r, "_b", 46U,
                                                       p104_hw_step_fault_cb, &hf2,
                                                       err, sizeof(err));
            CHECK(urc2 == -14 && hf2.fired == 1 &&
                  strstr(err, "state uncertain") != NULL &&
                  strstr(err, "rollback unconfirmed") != NULL &&
                  strstr(err, "rolled back") == NULL &&
                  strstr(err, "rollback verified") == NULL,
                  "P1-04: failed misc rollback reports state uncertain and NEVER claims rolled back");
            (void)chmod(misc_p, 0644);
            (void)chmod(sb_p, 0644);
            (void)chmod(blu1, 0644);
            (void)unlink(blu0);
            (void)unlink(blu1);
            (void)rmdir(d5);
            (void)rmdir(d4);
            (void)rmdir(d3);
            (void)rmdir(d2);
            (void)rmdir(d1);
        }

        /* P1-06: BCB clear fails on read-only misc and verifies 2048B zero readback on writable misc */
        CHECK(rec_bcb_write(misc_p, "boot-updater", "recovery\n--user_wipe_data\n") == 0,
              "P1-06: write wipe BCB");
        CHECK(chmod(misc_p, 0444) == 0 && rec_bcb_clear(misc_p) < 0,
              "P1-06: rec_bcb_clear returns error on read-only misc");
        CHECK(chmod(misc_p, 0644) == 0 && rec_bcb_clear(misc_p) == 0,
              "P1-06: rec_bcb_clear succeeds with fsync+readback on writable misc");
        rec_bcb_msg_t bcb_chk;
        CHECK(rec_bcb_read(misc_p, &bcb_chk) == 0 && bcb_chk.command[0] == '\0' && bcb_chk.recovery[0] == '\0',
              "P1-06: cleared BCB reads back all zero");

        (void)unlink(misc_p);
        (void)unlink(sb_p);
        (void)rmdir(sys_r);
    }

    /* === P1-07: Unknown battery blocks fastbootd writes & live refresh callback + UI no fake 86%/31C === */
    {
        char sup_p[1280], resp[FB_RESP_CAP];
        snprintf(sup_p, sizeof(sup_p), "%s/p107_super.img", td);
        CHECK(rec_lp_init_empty_super_file(sup_p, 8ULL * 1024ULL * 1024ULL, 65536U, 2U) == 0,
              "P1-07: init super for fastbootd unknown-battery gate");
        rec_fastbootd_ctx_t fb;
        CHECK(rec_fastbootd_init(&fb, 8192U, "/nonexistent", "/nonexistent", sup_p) == 0 &&
              fb.battery_valid == 0,
              "P1-07: fastbootd starts with battery_valid==0 (no fake battery)");
        CHECK(rec_fastbootd_handle_cmd(&fb, "getvar:battery-soc-ok", resp) == 0 &&
              strcmp(resp, "OKAYno") == 0,
              "P1-07: getvar:battery-soc-ok reports OKAYno when battery telemetry unknown");
        CHECK(rec_fastbootd_handle_cmd(&fb, "create-logical-partition:vendor_b:65536", resp) == -6 &&
              strstr(resp, "unknown") != NULL,
              "P1-07: unknown battery blocks create-logical-partition fail-closed");

        fb_batt_spy_t bspy = { 1, 80, 0 };
        fb.battery_refresh_cb = test_fb_batt_refresh_cb;
        fb.battery_refresh_ctx = &bspy;
        CHECK(rec_fastbootd_handle_cmd(&fb, "getvar:battery-soc-ok", resp) == 0 &&
              strcmp(resp, "OKAYyes") == 0 && bspy.calls >= 1 &&
              rec_fastbootd_handle_cmd(&fb, "create-logical-partition:vendor_b:65536", resp) == 0,
              "P1-07: live battery_refresh_cb 80% permits create-logical-partition");

        /* Live drop to unknown telemetry MUST immediately block resize & delete! */
        bspy.valid = 0;
        bspy.pct = 0;
        CHECK(rec_fastbootd_handle_cmd(&fb, "getvar:battery-soc-ok", resp) == 0 &&
              strcmp(resp, "OKAYno") == 0 &&
              rec_fastbootd_handle_cmd(&fb, "resize-logical-partition:vendor_b:131072", resp) == -6 &&
              rec_fastbootd_handle_cmd(&fb, "delete-logical-partition:vendor_b", resp) == -6,
              "P1-07: live telemetry loss immediately blocks resize/delete fail-closed");

        /* Live drop to 12% MUST also block */
        bspy.valid = 1;
        bspy.pct = 12;
        CHECK(rec_fastbootd_handle_cmd(&fb, "delete-logical-partition:vendor_b", resp) == -6,
              "P1-07: live drop to 12% blocks delete-logical-partition fail-closed");
        rec_fastbootd_free(&fb);
        (void)unlink(sup_p);

        /* UI starts with unknown telemetry (zero fake 86%/31C/B) & blocks internal userdata restore */
        rec_pin_state_t pin;
        memset(&pin, 0, sizeof(pin));
        rec_ui_ctx_t ui;
        memset(&ui, 0, sizeof(ui));
        CHECK(rec_ui_init(&ui, NULL, REC_THEME_OLED_DARK, &pin, dummy_present_cb, NULL, NULL) == 0 &&
              ui.telemetry.battery_valid == 0 &&
              ui.telemetry.temp_valid == 0 &&
              ui.telemetry.battery_pct == 0 &&
              strcmp(ui.telemetry.running_slot, "UNKNOWN") == 0,
              "P1-07/P1-05: rec_ui_init never fabricates 86%/31C/slot B");

        rec_backup_set_entry_t bset;
        memset(&bset, 0, sizeof(bset));
        snprintf(bset.dir_path, sizeof(bset.dir_path), "/data/media/0/RecoveryBackup/set1");
        snprintf(bset.display_name, sizeof(bset.display_name), "set1");
        bset.avail_part_mask = REC_BK_BIT_BOOT_B | REC_BK_BIT_USERDATA;
        bset.part_count = 2U;
        bset.has_sha256sums = 1;
        bset.from_otg = 0;
        rec_ui_set_backup_sets(&ui, &bset, 1U);
        ui.selected_backup_set_idx = 0U;
        ui.pending_task_kind = REC_TASK_RESTORE;
        ui.restore_part_mask = REC_BK_BIT_BOOT_B | REC_BK_BIT_USERDATA;
        rec_ui_show_view(&ui, REC_VIEW_TASK_CONFIRM);
        rec_ui_tick(&ui, 32U);
        /* Bottom sheet y = 1920; Start button at (704..1320, 900..1064) inside sh -> screen (1048, 2902) */
        rec_ui_set_pointer(&ui, 1048, 2902, 1);
        rec_ui_tick(&ui, 32U);
        rec_ui_set_pointer(&ui, 1048, 2902, 0);
        rec_ui_tick(&ui, 32U);
        CHECK(rec_ui_pop_action(&ui) == REC_ACT_NONE,
              "P0-01: UI confirm sheet blocks executing internal userdata restore");
        /* Without USERDATA bit, clicking Start dispatches REC_ACT_EXECUTE_CONFIRMED_TASK */
        ui.restore_part_mask = REC_BK_BIT_BOOT_B;
        rec_ui_show_view(&ui, REC_VIEW_TASK_CONFIRM);
        rec_ui_tick(&ui, 32U);
        rec_ui_set_pointer(&ui, 1048, 2902, 1);
        rec_ui_tick(&ui, 32U);
        rec_ui_set_pointer(&ui, 1048, 2902, 0);
        rec_ui_tick(&ui, 32U);
        CHECK(rec_ui_pop_action(&ui) == REC_ACT_EXECUTE_CONFIRMED_TASK,
              "P0-01: UI confirm sheet allows safe non-userdata restore from internal backup");
        rec_ui_destroy(&ui);
    }
}

static double wcag_chan_lin(uint32_t c8) {
    double v = (double)c8 / 255.0;
    return (v <= 0.04045) ? (v / 12.92) : pow((v + 0.055) / 1.055, 2.4);
}

static double wcag_rel_lum(uint32_t rgb24) {
    double r = wcag_chan_lin((rgb24 >> 16) & 0xFFU);
    double g = wcag_chan_lin((rgb24 >> 8) & 0xFFU);
    double b = wcag_chan_lin(rgb24 & 0xFFU);
    return 0.2126 * r + 0.7152 * g + 0.0722 * b;
}

static double wcag_contrast(uint32_t fg, uint32_t bg) {
    double l1 = wcag_rel_lum(fg);
    double l2 = wcag_rel_lum(bg);
    if (l1 < l2) {
        double tmp = l1;
        l1 = l2;
        l2 = tmp;
    }
    return (l1 + 0.05) / (l2 + 0.05);
}

static int check_wcag_aa(uint32_t fg, uint32_t bg, const char *label) {
    double r = wcag_contrast(fg, bg);
    if (r < 4.5) {
        fprintf(stderr, "WCAG FAIL %s fg=#%06X bg=#%06X ratio=%.2f:1 (< 4.5:1)\n",
                label, fg & 0xFFFFFFU, bg & 0xFFFFFFU, r);
        return 0;
    }
    return 1;
}

static void test_paeonia_sdf_preinit(void) {
    /* Must run BEFORE any rec_intro_render_frame* call to verify standalone lazy init. */
    const uint8_t *p_null = rec_intro_get_icon_sdf_planes(NULL, NULL, NULL, NULL, NULL, NULL, NULL);
    CHECK(p_null != NULL, "rec_intro_get_icon_sdf_planes handles all-NULL out pointers before first render");

    int w = 0, h = 0;
    float spread = 0.0f, x0 = 0.0f, y0 = 0.0f, x1 = 0.0f, y1 = 0.0f;
    const uint8_t *planes = rec_intro_get_icon_sdf_planes(&w, &h, &spread, &x0, &y0, &x1, &y1);
    int dims_ok = (planes != NULL && planes == p_null &&
                   w > 0 && h > 0 && w <= 1024 && h <= 1024 &&
                   spread > 0.0f && x1 > x0 && y1 > y0);
    int ch_ok = 0;
    if (dims_ok) {
        size_t ch_sz = (size_t)w * (size_t)h;
        ch_ok = 1;
        for (size_t c = 0U; c < 3U; ++c) {
            const uint8_t *ch = planes + c * ch_sz;
            int has_lo = 0, has_hi = 0;
            for (size_t i = 0U; i < ch_sz; ++i) {
                if (ch[i] < 128U) has_lo = 1;
                if (ch[i] > 128U) has_hi = 1;
                if (has_lo && has_hi) break;
            }
            if (!has_lo || !has_hi) ch_ok = 0;
        }
    }
    CHECK(dims_ok == 1 && ch_ok == 1,
          "rec_intro_get_icon_sdf_planes returns valid 3-channel SDF planes pre-render");
}

typedef struct {
    rec_intro_pool_t *pool;
    uint32_t *fb;
    const uint32_t *home_ref;
    int ok;
} sdf_race_ctx_t;

static void *sdf_getter_worker(void *arg) {
    sdf_race_ctx_t *ctx = (sdf_race_ctx_t *)arg;
    for (int i = 0; i < 64; ++i) {
        int w = 0, h = 0;
        float sp = 0.0f, x0 = 0.0f, y0 = 0.0f, x1 = 0.0f, y1 = 0.0f;
        const uint8_t *p = rec_intro_get_icon_sdf_planes(&w, &h, &sp, &x0, &y0, &x1, &y1);
        if (!p || w <= 0 || h <= 0 || sp <= 0.0f || x1 <= x0 || y1 <= y0) {
            ctx->ok = 0;
            return NULL;
        }
        size_t total = (size_t)w * (size_t)h * 3U;
        volatile uint8_t s0 = p[0];
        volatile uint8_t sm = p[total / 2U];
        volatile uint8_t se = p[total - 1U];
        (void)s0; (void)sm; (void)se;
    }
    ctx->ok = 1;
    return NULL;
}

static void *sdf_render_worker(void *arg) {
    sdf_race_ctx_t *ctx = (sdf_race_ctx_t *)arg;
    int32_t dy0 = 0, dy1 = -1;
    const uint32_t times[3] = { 1000U, 1280U, 3000U };
    for (int i = 0; i < 3; ++i) {
        rec_intro_render_frame_mt(ctx->pool, ctx->fb, ctx->home_ref, times[i],
                                  0, 3199, &dy0, &dy1);
        if (dy1 < dy0) {
            ctx->ok = 0;
            return NULL;
        }
    }
    ctx->ok = 1;
    return NULL;
}

typedef struct {
    uint32_t last_cmd;
    char last_payload[256];
    size_t last_len;
    int calls;
} hdc_capture_ctx_t;

static int capture_hdc_tx(const rec_hdc_pkt_hdr_t *hdr,
                          const uint8_t *payload, size_t payload_len,
                          void *user_ctx) {
    hdc_capture_ctx_t *cap = (hdc_capture_ctx_t *)user_ctx;
    if (!cap || !hdr) return -1;
    cap->calls++;
    cap->last_cmd = hdr->command;
    size_t n = payload_len < (sizeof(cap->last_payload) - 1U)
               ? payload_len : (sizeof(cap->last_payload) - 1U);
    if (n > 0U && payload) memcpy(cap->last_payload, payload, n);
    cap->last_payload[n] = '\0';
    cap->last_len = n;
    return 0;
}

static void test_paeonia_rebrand_and_wcag(const char *td) {
    /* 1. TSan concurrent stress: rec_intro_get_icon_sdf_planes() alongside render_frame_mt() */
    const size_t n_px = (size_t)1440U * (size_t)3200U;
    uint32_t *home_ref = (uint32_t *)calloc(n_px, sizeof(uint32_t));
    uint32_t *fb = (uint32_t *)calloc(n_px, sizeof(uint32_t));
    rec_intro_pool_t *pool = rec_intro_pool_create(2U);
    CHECK(home_ref && fb && pool, "allocate buffers for concurrent SDF getter TSan check");
    if (home_ref && fb && pool) {
        sdf_race_ctx_t c_get = { pool, fb, home_ref, 0 };
        sdf_race_ctx_t c_ren = { pool, fb, home_ref, 0 };
        pthread_t t1, t2;
        int rc1 = pthread_create(&t1, NULL, sdf_getter_worker, &c_get);
        int rc2 = pthread_create(&t2, NULL, sdf_render_worker, &c_ren);
        if (rc1 == 0) (void)pthread_join(t1, NULL);
        if (rc2 == 0) (void)pthread_join(t2, NULL);
        CHECK(rc1 == 0 && rc2 == 0 && c_get.ok == 1 && c_ren.ok == 1,
              "rec_intro_get_icon_sdf_planes() concurrent with render_frame_mt() race-free");
    }
    rec_intro_pool_destroy(pool);
    free(fb);
    free(home_ref);

    /* 2. Brand copy & banner regressions */
    rec_terminal_t term;
    rec_term_init(&term, td);
    char prompt_buf[384];
    rec_term_format_prompt_line(&term, prompt_buf, sizeof(prompt_buf));
    CHECK(strstr(term.out_buf, "PaeoniaOS Recovery Shell") != NULL &&
          strstr(prompt_buf, "root@paeoniaos:") != NULL,
          "terminal banner & prompt match PaeoniaOS Recovery branding");
    /* P2-1 regression: long command clamp in rec_term_execute stays memory-safe under ASan */
    char long_cmd[250];
    memcpy(long_cmd, "echo ", 5U);
    memset(long_cmd + 5U, 'a', 240U);
    long_cmd[245] = '\0';
    CHECK(rec_term_execute(&term, long_cmd) == 0 && rec_term_wait_done(&term, 3000U) == 0,
          "P2-1: long command execute with clamped prompt_line completes cleanly");
    rec_term_destroy(&term);

    char sl_p[1280];
    snprintf(sl_p, sizeof(sl_p), "%s/paeonia_hdc.bin", td);
    hdc_capture_ctx_t hcap;
    memset(&hcap, 0, sizeof(hcap));
    rec_hdc_sideload_t sl;
    if (rec_hdc_sideload_init(&sl, sl_p, 1, capture_hdc_tx, &hcap) == 0) {
        rec_hdc_pkt_hdr_t cnxn;
        memset(&cnxn, 0, sizeof(cnxn));
        cnxn.command = HDC_WIRE_CMD_CNXN;
        cnxn.magic = cnxn.command ^ 0xFFFFFFFFU;
        cnxn.data_length = 0U;
        CHECK(rec_hdc_sideload_feed_packet(&sl, &cnxn, NULL, 0U) == 0 &&
              hcap.calls == 1 && strstr(hcap.last_payload, "hdcd=paeoniaos") != NULL,
              "HDC sideload CNXN handshake advertises hdcd=paeoniaos");
        rec_hdc_sideload_close(&sl);
    } else {
        CHECK(0, "HDC sideload init for handshake banner test");
    }
    (void)unlink(sl_p);

    rec_sanitize_stats_t sstats;
    memset(&sstats, 0, sizeof(sstats));
    char sum_buf[1024];
    CHECK(rec_log_format_sanitize_summary(&sstats, sum_buf, sizeof(sum_buf)) > 0 &&
          strstr(sum_buf, "PaeoniaOS Local Sanitization Summary") != NULL &&
          strstr(sum_buf, "engine=paeoniaos-c-sanitizer-v1") != NULL,
          "log export sanitization summary carries PaeoniaOS header & engine tag");

    /* Verify rec_storage_box passes PAEONIA_RECOVERY=23 (legacy UNIOHOS_RECOVERY removed) */
    {
        static const char kEnvScript[] =
            "#!/bin/sh\nprintf '%s|%s\\n' \"$PAEONIA_RECOVERY\" \"$UNIOHOS_RECOVERY\" > \"$0.env\"\n";
        size_t slen = strlen(kEnvScript);
        const core_zip_item_t env_items[] = {
            { (const uint8_t *)"paeoniaos-module/", 17U, 0U, 0U, 0x0314U, 0x41ED0000U, 0U, NULL, 0U, 0U },
            { (const uint8_t *)"paeoniaos-module/install.sh", 27U, 0U, 0U, 0x0314U, 0x81ED0000U,
              rec_crc32_ieee((const uint8_t *)kEnvScript, slen),
              (const uint8_t *)kEnvScript, (uint32_t)slen, (uint32_t)slen },
        };
        char zroot[1152], zfile[1280], stage[1280], envf[1320], st_msg[256];
        snprintf(zroot, sizeof(zroot), "%s/paeonia_env_zip", td);
        (void)mkdir(zroot, 0755);
        snprintf(zfile, sizeof(zfile), "%s/env.zip", zroot);
        snprintf(stage, sizeof(stage), "%s/stage", zroot);
        snprintf(envf, sizeof(envf), "%s/paeoniaos-module/install.sh.env", stage);
        int env_ok = 0;
        if (core_write_std_zip(zfile, env_items, 2U, NULL, NULL) == 0 &&
            rec_storage_install_zip_package(zfile, NULL, 0, NULL, stage, st_msg, sizeof(st_msg)) == 0) {
            int efd = open(envf, O_RDONLY | O_CLOEXEC);
            if (efd >= 0) {
                char ebuf[32] = {0};
                ssize_t nr = read(efd, ebuf, sizeof(ebuf) - 1U);
                close(efd);
                if (nr == 4 && strcmp(ebuf, "23|\n") == 0) env_ok = 1;
            }
        }
        CHECK(env_ok == 1, "module install.sh receives PAEONIA_RECOVERY=23 and no legacy env");
        (void)unlink(envf);
        char sf[1320];
        snprintf(sf, sizeof(sf), "%s/paeoniaos-module/install.sh", stage);
        (void)unlink(sf);
        snprintf(sf, sizeof(sf), "%s/paeoniaos-module", stage);
        (void)rmdir(sf);
        (void)rmdir(stage);
        (void)unlink(zfile);
        (void)rmdir(zroot);
    }

    /* 3. Automated WCAG 2.1 AA (>= 4.5:1) contrast regression gate */
    rec_ui_palette_tokens_t dp, lp;
    rec_ui_get_palette_tokens(REC_THEME_OLED_DARK, &dp);
    rec_ui_get_palette_tokens(REC_THEME_HMOS_LIGHT, &lp);

    int dark_ok = 1;
    dark_ok &= (dp.accent == 0x00D62846U && dp.accent_grad == 0x00AD1D38U && dp.danger_btn == 0x00B83412U);
    dark_ok &= check_wcag_aa(dp.text_main, dp.bg, "dark text_main/bg");
    dark_ok &= check_wcag_aa(dp.text_main, dp.sheet_bg, "dark text_main/sheet_bg");
    dark_ok &= check_wcag_aa(dp.text_main, dp.card, "dark text_main/card");
    dark_ok &= check_wcag_aa(dp.text_main, dp.card_inner, "dark text_main/card_inner");
    dark_ok &= check_wcag_aa(dp.text_sub, dp.bg, "dark text_sub/bg");
    dark_ok &= check_wcag_aa(dp.text_sub, dp.sheet_bg, "dark text_sub/sheet_bg");
    dark_ok &= check_wcag_aa(dp.text_sub, dp.card, "dark text_sub/card");
    dark_ok &= check_wcag_aa(dp.text_sub, dp.card_inner, "dark text_sub/card_inner");
    dark_ok &= check_wcag_aa(dp.accent_text, dp.bg, "dark accent_text/bg");
    dark_ok &= check_wcag_aa(dp.accent_text, dp.card, "dark accent_text/card");
    dark_ok &= check_wcag_aa(dp.accent_text, dp.accent_soft, "dark accent_text/accent_soft");
    dark_ok &= check_wcag_aa(dp.danger, dp.bg, "dark danger/bg");
    dark_ok &= check_wcag_aa(dp.danger, dp.card, "dark danger/card");
    dark_ok &= check_wcag_aa(dp.danger, dp.danger_soft, "dark danger/danger_soft");
    dark_ok &= check_wcag_aa(dp.ok, dp.bg, "dark ok/bg");
    dark_ok &= check_wcag_aa(dp.ok, dp.card, "dark ok/card");
    dark_ok &= check_wcag_aa(dp.ok, dp.ok_soft, "dark ok/ok_soft");
    dark_ok &= check_wcag_aa(0xFFFFFFU, dp.danger_btn, "dark white/danger_btn");
    dark_ok &= check_wcag_aa(0xFFFFFFU, dp.accent, "dark white/accent");
    dark_ok &= check_wcag_aa(0xFFFFFFU, dp.accent_grad, "dark white/accent_grad");
    CHECK(dark_ok == 1, "WCAG 2.1 AA (>= 4.5:1) holds for all OLED dark palette & Tile 0/danger_btn tokens");

    int light_ok = 1;
    light_ok &= (lp.accent == 0x00D62846U && lp.accent_grad == 0x00AD1D38U &&
                 lp.danger == 0x00B83412U && lp.danger_btn == 0x00B83412U);
    light_ok &= check_wcag_aa(lp.text_main, lp.bg, "light text_main/bg");
    light_ok &= check_wcag_aa(lp.text_main, lp.sheet_bg, "light text_main/sheet_bg");
    light_ok &= check_wcag_aa(lp.text_main, lp.card, "light text_main/card");
    light_ok &= check_wcag_aa(lp.text_main, lp.card_inner, "light text_main/card_inner");
    light_ok &= check_wcag_aa(lp.text_sub, lp.bg, "light text_sub/bg");
    light_ok &= check_wcag_aa(lp.text_sub, lp.sheet_bg, "light text_sub/sheet_bg");
    light_ok &= check_wcag_aa(lp.text_sub, lp.card, "light text_sub/card");
    light_ok &= check_wcag_aa(lp.text_sub, lp.card_inner, "light text_sub/card_inner");
    light_ok &= check_wcag_aa(lp.accent_text, lp.bg, "light accent_text/bg");
    light_ok &= check_wcag_aa(lp.accent_text, lp.card, "light accent_text/card");
    light_ok &= check_wcag_aa(lp.accent_text, lp.accent_soft, "light accent_text/accent_soft");
    light_ok &= check_wcag_aa(lp.danger, lp.bg, "light danger/bg");
    light_ok &= check_wcag_aa(lp.danger, lp.card, "light danger/card");
    light_ok &= check_wcag_aa(lp.danger, lp.danger_soft, "light danger/danger_soft");
    light_ok &= check_wcag_aa(lp.ok, lp.bg, "light ok/bg");
    light_ok &= check_wcag_aa(lp.ok, lp.card, "light ok/card");
    light_ok &= check_wcag_aa(lp.ok, lp.ok_soft, "light ok/ok_soft");
    light_ok &= check_wcag_aa(0xFFFFFFU, lp.danger_btn, "light white/danger_btn");
    light_ok &= check_wcag_aa(0xFFFFFFU, lp.accent, "light white/accent");
    light_ok &= check_wcag_aa(0xFFFFFFU, lp.accent_grad, "light white/accent_grad");
    CHECK(light_ok == 1, "WCAG 2.1 AA (>= 4.5:1) holds for all Porcelain light palette & danger/Tile 0 tokens");

    int chg_ok = 1;
    chg_ok &= check_wcag_aa(0xFBF8F9U, 0x000000U, "charger pct/black");
    chg_ok &= check_wcag_aa(0xEDE6EAU, 0x000000U, "charger status/black");
    chg_ok &= check_wcag_aa(0xA89CA1U, 0x000000U, "charger telemetry/black");
    chg_ok &= check_wcag_aa(0xFFA63BU, 0x000000U, "charger temp_alert/black");
    chg_ok &= check_wcag_aa(0xFF7849U, 0x000000U, "charger warning/black");
    chg_ok &= check_wcag_aa(0x90848AU, 0x000000U, "charger bottom_hint/black");
    CHECK(chg_ok == 1, "WCAG 2.1 AA (>= 4.5:1) holds for all charger OLED text levels");
}

int main(void) {
    printf("=== PaeoniaOS Recovery Standalone Core Host Test Suite ===\n");
    fflush(stdout);

    int fd_before = count_open_fds();

    const char *tmp_base = getenv("TMPDIR");
    if (!tmp_base || !tmp_base[0] || strlen(tmp_base) > 960U) tmp_base = "/tmp";
    char tmpl[1024];
    snprintf(tmpl, sizeof(tmpl), "%s/paeoniaos_core_test_XXXXXX", tmp_base);
    char *td = mkdtemp(tmpl);
    if (!td) {
        fprintf(stderr, "mkdtemp failed\n");
        return 1;
    }

    test_paeonia_sdf_preinit();
    test_crypto_and_lz4();
    test_boot_ctrl_and_pin(td);
    test_i18n_full_parity();
    test_protocols_storage_and_ota(td);
    test_cross_slot_and_sparse_safety(td);
    test_guard_terminal_icons_wifi(td);
    test_tsan_i18n_and_intro_mt();
    test_lvgl_ui_headless();
    test_charger_core_smoke(td);
    test_rfc1951_inflate_zip_and_term_fail(td);
    test_codex_2p0_8p1_adversarial(td);
    test_paeonia_rebrand_and_wcag(td);

    (void)rmdir(td);

    int fd_after = count_open_fds();
    CHECK(fd_before >= 0 && fd_after >= 0, "procfs fd count succeeded for leak audit");
    int fd_delta = (fd_before >= 0 && fd_after >= 0) ? (fd_after - fd_before) : -1;
    CHECK(fd_delta == 0, "zero file descriptor leak or stray close across standalone core test suite");

    printf("CORE_TEST_SUMMARY passed=%d failed=%d fd_delta=%d\n", g_pass, g_fail, fd_delta);
    return (g_fail == 0 && fd_delta == 0) ? 0 : 1;
}

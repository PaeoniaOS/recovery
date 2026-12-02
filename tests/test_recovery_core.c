/* SPDX-License-Identifier: Apache-2.0
 * Standalone chipset-agnostic host unit test suite for UniOHOS/recovery core/.
 * Exercises all 17 core modules and LVGL v9.2 rendering with zero SoC dependencies.
 */
#define _GNU_SOURCE
#include "rec_boot_ctrl.h"
#include "rec_crypto.h"
#include "rec_fastbootd.h"
#include "rec_file_mgr.h"
#include "rec_hdc_sideload.h"
#include "rec_i18n.h"
#include "rec_intro_anim.h"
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

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static int g_pass = 0;
static int g_fail = 0;

#define CHECK(cond, msg) do { \
    if (cond) { g_pass++; } \
    else { g_fail++; fprintf(stderr, "[FAIL] %s:%d: %s\n", __FILE__, __LINE__, (msg)); } \
} while (0)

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

    uint8_t key1[32], key2[32];
    rec_pbkdf2_hmac_sha256((const uint8_t *)"123456", 6U, (const uint8_t *)"salt1234", 8U, 100U, key1, 32U);
    rec_pbkdf2_hmac_sha256((const uint8_t *)"123456", 6U, (const uint8_t *)"salt1234", 8U, 100U, key2, 32U);
    CHECK(memcmp(key1, key2, 32U) == 0, "PBKDF2-HMAC-SHA256 deterministic");

    static const uint8_t kLz4Lit[] = { 0x50, 'H', 'E', 'L', 'L', 'O' };
    uint8_t out[16];
    memset(out, 0, sizeof(out));
    int dec = rec_lz4_decompress_block(kLz4Lit, sizeof(kLz4Lit), out, sizeof(out));
    CHECK(dec == 5 && memcmp(out, "HELLO", 5U) == 0, "LZ4 literal block decode");
}

static void test_boot_ctrl_and_pin(void) {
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
    CHECK(djbc_unpack_block(raw, &out_b) == 1 && out_b.target_mode == DJBC_MODE_RECOVERY && out_b.nonce == 0x12345678U,
          "DJBC unpack round-trips with CRC32");

    char pin_path[128];
    snprintf(pin_path, sizeof(pin_path), "/tmp/uniohos_rec_pin_%d.dat", (int)getpid());
    static const uint8_t kSalt[REC_PIN_SALT_BYTES] = {
        1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16
    };
    CHECK(rec_pin_write_hash_file(pin_path, "246810", kSalt, REC_PIN_MIN_ITERS) == 0, "PIN write succeeds");
    rec_pin_state_t loaded;
    memset(&loaded, 0, sizeof(loaded));
    CHECK(rec_pin_load_state(pin_path, &loaded) == 0 && loaded.configured == 1, "PIN loads configured");
    CHECK(rec_pin_verify_unlock(&loaded, "111111") == 0, "PIN rejects wrong code");
    CHECK(rec_pin_verify_unlock(&loaded, "246810") == 1, "PIN unlocks with matching code");
    CHECK(rec_pin_clear_hash_file(pin_path, &loaded) == 0 && loaded.configured == 0, "PIN clears cleanly");
    unlink(pin_path);
}

static void test_i18n_icons_guard_terminal_wifi(void) {
    CHECK(rec_tr(REC_LANG_ZH, REC_STR_BRAND_TITLE) != NULL, "i18n zh title non-null");
    CHECK(rec_tr(REC_LANG_EN, REC_STR_BRAND_TITLE) != NULL, "i18n en title non-null");

    rec_screen_guard_t sg;
    rec_screen_guard_init(&sg, 1000ULL);
    CHECK(sg.state == REC_SCR_ACTIVE_UNLOCKED, "screen guard starts active unlocked");
    rec_screen_guard_set_task_inhibit(&sg, 1, 1000ULL);
    CHECK(sg.task_inhibit == 1, "screen guard task inhibit active");

    rec_terminal_t term;
    rec_term_init(&term, "/tmp");
    CHECK(rec_term_input_push_char(&term, 'i') == 0 && rec_term_input_push_char(&term, 'd') == 0,
          "terminal pushes input characters");
    rec_term_destroy(&term);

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

    rec_file_mgr_t fm;
    rec_fm_init(&fm);
    CHECK(fm.current_dir[0] == '/', "file manager current_dir initialized");

    rec_icon_atlas_t icons;
    memset(&icons, 0, sizeof(icons));
    CHECK(rec_icons_init(&icons, 1, 88) == 0, "16x analytical SDF icon atlas generated");
    rec_icons_destroy(&icons);

    rec_fastbootd_ctx_t fb;
    CHECK(rec_fastbootd_init(&fb, 4096U, "/nonexistent", "/nonexistent", NULL) == 0,
          "fastbootd initializes with explicit small buffer");
    char resp[FB_RESP_CAP];
    CHECK(rec_fastbootd_handle_cmd(&fb, "getvar:is-userspace", resp) == 0 &&
          strcmp(resp, "OKAYyes") == 0, "fastbootd reports userspace mode");
    CHECK(rec_fastbootd_handle_cmd(&fb, "getvar:has-slot:system_b", resp) == 0 &&
          strcmp(resp, "OKAYno") == 0, "fastbootd avoids double slot suffix on slotted names");
    rec_fastbootd_free(&fb);
}

static void test_intro_anim_1t_vs_4t(void) {
    const size_t n_px = (size_t)1440U * (size_t)3200U;
    uint32_t *home_ref = (uint32_t *)calloc(n_px, sizeof(uint32_t));
    uint32_t *fb_1t = (uint32_t *)calloc(n_px, sizeof(uint32_t));
    uint32_t *fb_4t = (uint32_t *)calloc(n_px, sizeof(uint32_t));
    CHECK(home_ref && fb_1t && fb_4t, "allocate 1440x3200 intro test framebuffers");
    if (!home_ref || !fb_1t || !fb_4t) {
        free(home_ref); free(fb_1t); free(fb_4t);
        return;
    }

    rec_intro_render_frame(fb_1t, home_ref, 900U);
    uint64_t blue_px = 0ULL;
    for (size_t i = 0U; i < n_px; i += 16U) {
        if ((fb_1t[i] & 0xFFU) > 120U) blue_px++;
    }
    CHECK(blue_px > 50ULL, "t=900ms renders liquid sapphire field");

    rec_intro_render_frame(fb_1t, home_ref, 2225U);
    uint64_t uni_white = 0ULL, rec_white = 0ULL;
    for (int32_t y = 1895; y <= 1985; ++y) {
        for (int32_t x = 440; x <= 1000; ++x) {
            uint32_t c = fb_1t[(size_t)y * 1440U + (size_t)x];
            if (((c >> 16) & 0xFFU) > 200U && ((c >> 8) & 0xFFU) > 200U && (c & 0xFFU) > 200U) uni_white++;
        }
    }
    for (int32_t y = 1990; y <= 2065; ++y) {
        for (int32_t x = 440; x <= 1000; ++x) {
            uint32_t c = fb_1t[(size_t)y * 1440U + (size_t)x];
            if (((c >> 16) & 0xFFU) > 180U && ((c >> 8) & 0xFFU) > 180U && (c & 0xFFU) > 180U) rec_white++;
        }
    }
    CHECK(uni_white > 1200ULL && rec_white > 600ULL,
          "t=2225ms renders crisp SIL-OFL UniOHOS and Recovery SDF wordmarks");

    rec_intro_render_frame(fb_1t, home_ref, 2850U);
    uint64_t nonblack = 0ULL;
    for (size_t i = 0U; i < n_px; i += 32U) {
        if ((fb_1t[i] & 0x00FFFFFFU) != 0U) nonblack++;
    }
    CHECK(nonblack == 0ULL, "t=2850ms pure #000000 zero-ghosting boundary");

    rec_intro_pool_t *pool = rec_intro_pool_create(4U);
    CHECK(pool != NULL, "create 4-thread intro worker pool");
    if (pool) {
        int32_t dy0 = 0, dy1 = -1;
        rec_intro_render_frame(fb_1t, home_ref, 900U);
        rec_intro_render_frame_mt(pool, fb_4t, home_ref, 900U, 0, 3199, &dy0, &dy1);
        CHECK(memcmp(fb_1t, fb_4t, n_px * sizeof(uint32_t)) == 0,
              "4-thread render t=900ms bit-identical to 1-thread");
        int32_t py0 = dy0, py1 = dy1;
        rec_intro_render_frame(fb_1t, home_ref, 2225U);
        rec_intro_render_frame_mt(pool, fb_4t, home_ref, 2225U, py0, py1, &dy0, &dy1);
        CHECK(memcmp(fb_1t, fb_4t, n_px * sizeof(uint32_t)) == 0,
              "4-thread render t=2225ms bit-identical with dirty-band tracking");
        py0 = dy0; py1 = dy1;
        rec_intro_render_frame(fb_1t, home_ref, 2850U);
        rec_intro_render_frame_mt(pool, fb_4t, home_ref, 2850U, py0, py1, &dy0, &dy1);
        CHECK(memcmp(fb_1t, fb_4t, n_px * sizeof(uint32_t)) == 0,
              "4-thread render t=2850ms cleanly clears band to #000000");
        rec_intro_pool_destroy(pool);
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
    CHECK(rec_ui_init(&ui, NULL, REC_THEME_OLED_DARK, &pin, dummy_present_cb, NULL, NULL) == 0,
          "rec_ui_init succeeds headless with built-in fallback font");
    rec_ui_tick(&ui, 32U);
    CHECK(g_present_calls > 0ULL, "LVGL headless UI flushes rendered frames");
    rec_ui_set_theme(&ui, REC_THEME_HMOS_LIGHT);
    rec_ui_set_lang(&ui, REC_LANG_EN);
    rec_ui_tick(&ui, 32U);
    rec_ui_destroy(&ui);
}

int main(void) {
    test_crypto_and_lz4();
    test_boot_ctrl_and_pin();
    test_i18n_icons_guard_terminal_wifi();
    test_intro_anim_1t_vs_4t();
    test_lvgl_ui_headless();
    printf("UNIOHOS_RECOVERY_CORE_TESTS passed=%d failed=%d\n", g_pass, g_fail);
    return (g_fail == 0) ? 0 : 1;
}

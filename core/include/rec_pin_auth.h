/* SPDX-License-Identifier: Apache-2.0
 * rec_pin_auth.h - Tiered Anti-Lockout 6-Digit PIN Debug Lock (PBKDF2-HMAC-SHA256)
 * & HarmonyOS-Style On-Screen `"yes"` Factory-Reset Anti-Misoperation State Machine.
 *
 * Anti-Brick Mathematical Guarantee:
 *   1. Default (when `/data/vendor/dijun/recovery_pin.hash` is absent):
 *      `configured = 0, unlocked = 1` -> 100% passwordless, USB Rescue Shell active at t=0s.
 *   2. When `recovery_pin.hash` IS configured by user:
 *      - `REC_AUTH_DEBUG_SENSITIVE` (USB Root Rescue Shell, OTG/Local Log & Calibration
 *        Export, Boot Partition Restore) requires 6-digit PIN verification.
 *      - `REC_AUTH_FREE_ALWAYS` (Reboot System, Reboot Bootloader, Power Off, Fastbootd,
 *        Next-Boot SELinux Phase-1 Rescue Toggle, Type `"yes"` Factory Reset, Log Viewer)
 *        is PERMANENTLY UNLOCKED even before PIN entry, making self-brick impossible.
 */
#ifndef PAEONIAOS_REC_PIN_AUTH_H
#define PAEONIAOS_REC_PIN_AUTH_H

#include <stddef.h>
#include <stdint.h>

#define REC_PIN_DIGITS          6U
#define REC_PIN_SALT_BYTES      16U
#define REC_PIN_DK_BYTES        32U
#define REC_PIN_DEFAULT_ITERS   10000U
#define REC_PIN_MIN_ITERS       1000U
#define REC_PIN_MAX_ITERS       200000U
#define REC_WIPE_CONFIRM_MAX    15U

typedef enum {
    REC_AUTH_FREE_ALWAYS     = 0,
    REC_AUTH_DEBUG_SENSITIVE = 1
} rec_auth_class_t;

typedef struct {
    int configured;
    int unlocked;
    uint32_t iterations;
    uint8_t salt[REC_PIN_SALT_BYTES];
    uint8_t expected_dk[REC_PIN_DK_BYTES];
    uint32_t failed_attempts;
    char input_buf[REC_PIN_DIGITS + 1U];
    size_t input_len;
} rec_pin_state_t;

typedef struct {
    char buf[REC_WIPE_CONFIRM_MAX + 1U];
    size_t len;
} rec_wipe_yes_sm_t;

/* Format & persist `"v1:<iters>:<32hex_salt>:<64hex_dk>\n"` */
int rec_pin_format_record(const char *pin6, const uint8_t salt[REC_PIN_SALT_BYTES],
                          uint32_t iterations, char *out_line, size_t out_cap);
int rec_pin_write_hash_file(const char *hash_path, const char *pin6,
                            const uint8_t salt[REC_PIN_SALT_BYTES],
                            uint32_t iterations);
int rec_pin_clear_hash_file(const char *hash_path, rec_pin_state_t *io_state);

/* Load optional `/data/vendor/dijun/recovery_pin.hash` */
int rec_pin_load_state(const char *hash_path, rec_pin_state_t *out_state);

/* Verify 6-digit candidate PIN; sets out_state->unlocked = 1 on success (returns 1=ok, 0=mismatch, <0=invalid) */
int rec_pin_verify_unlock(rec_pin_state_t *state, const char *candidate_pin6);

/* Always verify candidate 6-digit PIN against stored hash even when already unlocked (for Modify / Clear) */
int rec_pin_verify_current(rec_pin_state_t *state, const char *candidate_pin6);

/* Re-lock session on cold boot or idle screen-wake Slide-to-Unlock when a 6-digit PIN is configured */
void rec_pin_lock_session(rec_pin_state_t *state);

/* Interactive PIN keypad buffer helpers */
void rec_pin_input_clear(rec_pin_state_t *state);
int rec_pin_input_push_digit(rec_pin_state_t *state, char digit);
void rec_pin_input_backspace(rec_pin_state_t *state);

/* Tiered permission gate */
int rec_pin_is_action_permitted(const rec_pin_state_t *state, rec_auth_class_t cls);

/* On-screen QWERTY `"yes"` anti-misoperation state machine */
void rec_wipe_yes_reset(rec_wipe_yes_sm_t *sm);
int rec_wipe_yes_push_char(rec_wipe_yes_sm_t *sm, char ch);
void rec_wipe_yes_backspace(rec_wipe_yes_sm_t *sm);
int rec_wipe_yes_is_confirmed(const rec_wipe_yes_sm_t *sm);

#endif

/* SPDX-License-Identifier: Apache-2.0
 * rec_pin_auth.c - Tiered 6-Digit PIN (PBKDF2-HMAC-SHA256) & `"yes"` Wipe Confirm SM
 */
#define _GNU_SOURCE
#include "rec_pin_auth.h"
#include "rec_crypto.h"

#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static int is_valid_pin6(const char *pin6) {
    if (!pin6) return 0;
    for (size_t i = 0; i < REC_PIN_DIGITS; ++i) {
        if (pin6[i] < '0' || pin6[i] > '9') return 0;
    }
    return pin6[REC_PIN_DIGITS] == '\0';
}

int rec_pin_format_record(const char *pin6, const uint8_t salt[REC_PIN_SALT_BYTES],
                          uint32_t iterations, char *out_line, size_t out_cap) {
    if (!is_valid_pin6(pin6) || !salt || !out_line || out_cap < 120U) return -1;
    if (iterations < REC_PIN_MIN_ITERS || iterations > REC_PIN_MAX_ITERS) return -2;

    uint8_t dk[REC_PIN_DK_BYTES];
    if (rec_pbkdf2_hmac_sha256((const uint8_t *)pin6, REC_PIN_DIGITS,
                               salt, REC_PIN_SALT_BYTES,
                               iterations, dk, REC_PIN_DK_BYTES) != 0) {
        return -3;
    }

    char salt_hex[REC_PIN_SALT_BYTES * 2U + 1U];
    char dk_hex[REC_PIN_DK_BYTES * 2U + 1U];
    rec_hex_encode(salt, REC_PIN_SALT_BYTES, salt_hex);
    rec_hex_encode(dk, REC_PIN_DK_BYTES, dk_hex);

    int n = snprintf(out_line, out_cap, "v1:%u:%s:%s\n",
                     iterations, salt_hex, dk_hex);
    volatile uint8_t *vp = dk;
    for (size_t i = 0; i < sizeof(dk); ++i) vp[i] = 0;
    return (n > 0 && (size_t)n < out_cap) ? 0 : -4;
}

int rec_pin_write_hash_file(const char *hash_path, const char *pin6,
                            const uint8_t salt[REC_PIN_SALT_BYTES],
                            uint32_t iterations) {
    if (!hash_path || !hash_path[0]) return -1;
    char line[160];
    if (rec_pin_format_record(pin6, salt, iterations, line, sizeof(line)) != 0) {
        return -2;
    }
    int fd = open(hash_path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    if (fd < 0) return -3;
    size_t len = strlen(line);
    ssize_t wr = write(fd, line, len);
    int rc = (wr == (ssize_t)len && fsync(fd) == 0) ? 0 : -4;
    close(fd);
    return rc;
}

int rec_pin_clear_hash_file(const char *hash_path, rec_pin_state_t *io_state) {
    if (hash_path && hash_path[0]) {
        if (unlink(hash_path) != 0 && errno != ENOENT) {
            return -1;
        }
    }
    if (io_state) {
        memset(io_state, 0, sizeof(*io_state));
        io_state->configured = 0;
        io_state->unlocked = 1;
    }
    return 0;
}

int rec_pin_load_state(const char *hash_path, rec_pin_state_t *out_state) {
    if (!out_state) return -1;
    memset(out_state, 0, sizeof(*out_state));

    if (!hash_path || !hash_path[0]) {
        out_state->configured = 0;
        out_state->unlocked = 1;
        return 0;
    }

    int fd = open(hash_path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        if (errno == ENOENT) {
            /* Default unconfigured state: 100% passwordless, USB rescue shell open at t=0s */
            out_state->configured = 0;
            out_state->unlocked = 1;
            return 0;
        }
        /* Fail-closed ONLY for debug-sensitive actions; rescue actions remain free! */
        out_state->configured = 1;
        out_state->unlocked = 0;
        return -2;
    }

    char buf[256] = {0};
    ssize_t r = read(fd, buf, sizeof(buf) - 1U);
    close(fd);
    if (r <= 0) {
        out_state->configured = 1;
        out_state->unlocked = 0;
        return -3;
    }
    buf[r] = '\0';

    /* Parse "v1:<iters>:<32hex_salt>:<64hex_dk>" */
    if (strncmp(buf, "v1:", 3) != 0) {
        out_state->configured = 1;
        out_state->unlocked = 0;
        return -4;
    }
    char *endp = NULL;
    unsigned long iters = strtoul(buf + 3, &endp, 10);
    if (!endp || *endp != ':' || iters < REC_PIN_MIN_ITERS || iters > REC_PIN_MAX_ITERS) {
        out_state->configured = 1;
        out_state->unlocked = 0;
        return -5;
    }
    const char *salt_p = endp + 1;
    if (strlen(salt_p) < (REC_PIN_SALT_BYTES * 2U + 1U + REC_PIN_DK_BYTES * 2U) ||
        salt_p[REC_PIN_SALT_BYTES * 2U] != ':') {
        out_state->configured = 1;
        out_state->unlocked = 0;
        return -6;
    }

    char salt_hex[REC_PIN_SALT_BYTES * 2U + 1U];
    memcpy(salt_hex, salt_p, REC_PIN_SALT_BYTES * 2U);
    salt_hex[REC_PIN_SALT_BYTES * 2U] = '\0';
    const char *dk_p = salt_p + REC_PIN_SALT_BYTES * 2U + 1U;

    if (rec_hex_decode(salt_hex, out_state->salt, REC_PIN_SALT_BYTES) != 0 ||
        rec_hex_decode(dk_p, out_state->expected_dk, REC_PIN_DK_BYTES) != 0) {
        out_state->configured = 1;
        out_state->unlocked = 0;
        return -7;
    }

    out_state->configured = 1;
    out_state->unlocked = 0;
    out_state->iterations = (uint32_t)iters;
    return 0;
}

int rec_pin_verify_current(rec_pin_state_t *state, const char *candidate_pin6) {
    if (!state) return -1;
    if (!state->configured) {
        state->unlocked = 1;
        return 1;
    }
    if (!is_valid_pin6(candidate_pin6) || state->iterations < REC_PIN_MIN_ITERS) {
        state->failed_attempts++;
        return -2;
    }

    uint8_t cand_dk[REC_PIN_DK_BYTES];
    if (rec_pbkdf2_hmac_sha256((const uint8_t *)candidate_pin6, REC_PIN_DIGITS,
                               state->salt, REC_PIN_SALT_BYTES,
                               state->iterations, cand_dk, REC_PIN_DK_BYTES) != 0) {
        state->failed_attempts++;
        return -3;
    }

    int eq = rec_ct_memeq(cand_dk, state->expected_dk, REC_PIN_DK_BYTES);
    volatile uint8_t *vp = cand_dk;
    for (size_t i = 0; i < sizeof(cand_dk); ++i) vp[i] = 0;

    if (eq) {
        state->unlocked = 1;
        rec_pin_input_clear(state);
        return 1;
    }
    state->failed_attempts++;
    return 0;
}

int rec_pin_verify_unlock(rec_pin_state_t *state, const char *candidate_pin6) {
    if (!state) return -1;
    if (!state->configured) {
        state->unlocked = 1;
        return 1;
    }
    return rec_pin_verify_current(state, candidate_pin6);
}

void rec_pin_lock_session(rec_pin_state_t *state) {
    if (!state) return;
    rec_pin_input_clear(state);
    if (state->configured) {
        state->unlocked = 0;
    } else {
        state->unlocked = 1;
    }
}

void rec_pin_input_clear(rec_pin_state_t *state) {
    if (!state) return;
    memset(state->input_buf, 0, sizeof(state->input_buf));
    state->input_len = 0;
}

int rec_pin_input_push_digit(rec_pin_state_t *state, char digit) {
    if (!state || digit < '0' || digit > '9') return -1;
    if (state->input_len >= REC_PIN_DIGITS) return 0;
    state->input_buf[state->input_len++] = digit;
    state->input_buf[state->input_len] = '\0';
    return (int)state->input_len;
}

void rec_pin_input_backspace(rec_pin_state_t *state) {
    if (!state || state->input_len == 0) return;
    state->input_len--;
    state->input_buf[state->input_len] = '\0';
}

int rec_pin_is_action_permitted(const rec_pin_state_t *state, rec_auth_class_t cls) {
    /* Anti-lockout guarantee: Reboot, PowerOff, Fastbootd, SELinux Rescue, and
     * "yes"-confirmed Factory Reset NEVER require PIN! */
    if (cls == REC_AUTH_FREE_ALWAYS) return 1;
    if (!state) return 0;
    if (!state->configured) return 1;
    return state->unlocked ? 1 : 0;
}

void rec_wipe_yes_reset(rec_wipe_yes_sm_t *sm) {
    if (!sm) return;
    memset(sm->buf, 0, sizeof(sm->buf));
    sm->len = 0;
}

int rec_wipe_yes_push_char(rec_wipe_yes_sm_t *sm, char ch) {
    if (!sm) return -1;
    if (!isprint((unsigned char)ch)) return -1;
    if (sm->len >= REC_WIPE_CONFIRM_MAX) return 0;
    sm->buf[sm->len++] = (char)tolower((unsigned char)ch);
    sm->buf[sm->len] = '\0';
    return (int)sm->len;
}

void rec_wipe_yes_backspace(rec_wipe_yes_sm_t *sm) {
    if (!sm || sm->len == 0) return;
    sm->len--;
    sm->buf[sm->len] = '\0';
}

int rec_wipe_yes_is_confirmed(const rec_wipe_yes_sm_t *sm) {
    if (!sm) return 0;
    return (sm->len == 3U && strcmp(sm->buf, "yes") == 0) ? 1 : 0;
}

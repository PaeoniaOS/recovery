/* SPDX-License-Identifier: Apache-2.0
 * rec_terminal.h - Full-Screen Humanized Shell Terminal Engine (`/bin/sh` + `toybox`
 * via non-blocking PTY/pipe with persistent `cwd`, cursor editing, command history
 * `Up/Down`, `TAB` path/command completion, `CTRL+C`/`CTRL+L`/`CTRL+U`, and `ESC`).
 */
#ifndef PAEONIAOS_REC_TERMINAL_H
#define PAEONIAOS_REC_TERMINAL_H

#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

#define REC_TERM_OUT_CAP      4096U
#define REC_TERM_CMD_CAP      256U
#define REC_TERM_CWD_CAP      256U
#define REC_TERM_HIST_MAX     16U

typedef struct {
    char cwd[REC_TERM_CWD_CAP];
    char cmd_buf[REC_TERM_CMD_CAP];
    size_t cmd_len;
    size_t cursor_pos;

    char history[REC_TERM_HIST_MAX][REC_TERM_CMD_CAP];
    uint32_t hist_count;
    int hist_nav_idx; /* -1 when editing fresh line */

    char out_buf[REC_TERM_OUT_CAP];
    size_t out_len;

    pid_t child_pid;
    int out_pipe_fd;
    int shift_armed;
    int ctrl_armed;
    int sym_mode;
    uint32_t cmd_seq;
} rec_terminal_t;

void rec_term_init(rec_terminal_t *term, const char *initial_cwd);
void rec_term_destroy(rec_terminal_t *term);

void rec_term_clear_output(rec_terminal_t *term);
void rec_term_input_clear(rec_terminal_t *term);
void rec_term_input_backspace(rec_terminal_t *term);
int rec_term_input_push_char(rec_terminal_t *term, char ch);
void rec_term_input_set(rec_terminal_t *term, const char *cmd);

void rec_term_cursor_move(rec_terminal_t *term, int delta);
void rec_term_history_step(rec_terminal_t *term, int dir);
int rec_term_tab_complete(rec_terminal_t *term);
void rec_term_handle_ctrl_key(rec_terminal_t *term, char key_lower);
void rec_term_handle_esc(rec_terminal_t *term);

void rec_term_format_prompt_line(const rec_terminal_t *term, char *out, size_t cap);

int rec_term_execute(rec_terminal_t *term, const char *cmd);
int rec_term_poll(rec_terminal_t *term);
int rec_term_wait_done(rec_terminal_t *term, uint32_t timeout_ms);
void rec_term_interrupt(rec_terminal_t *term);

#endif

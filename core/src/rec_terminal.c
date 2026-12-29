/* SPDX-License-Identifier: Apache-2.0
 * rec_terminal.c - Non-Blocking Stateful Shell Terminal with History, Cursor,
 * `TAB` Completion, and `CTRL` Combos (`/bin/sh` + `toybox`, zero `fchmod`).
 */
#define _GNU_SOURCE
#include "rec_terminal.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define CWD_SENTINEL_TAG "__REC_CWD__:"

/* Async-signal-safe post-fork write helper (zero stdio/heap calls). */
static void term_write_all_safe(int fd, const char *buf, size_t len) {
    size_t sent = 0U;
    while (sent < len) {
        ssize_t w = write(fd, buf + sent, len - sent);
        if (w < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (w == 0) break;
        sent += (size_t)w;
    }
}

/* Exported for standalone host unit test of /bin/sh execve failure path. */
_Noreturn void rec_term_exec_sh_or_exit(const char *sh_path, char *const argv[], char *const envp[]);
_Noreturn void rec_term_exec_sh_or_exit(const char *sh_path, char *const argv[], char *const envp[]) {
    if (sh_path && argv && envp) {
        execve(sh_path, argv, envp);
    } else {
        errno = EINVAL;
    }
    int saved_errno = errno;
    static const char kErrPrefix[] = "[ERROR] failed to execute /bin/sh (errno=";
    static const char kErrSuffix[] = ")\n";
    char rev[16];
    char msg[96];
    size_t rlen = 0U;
    size_t mlen = 0U;
    unsigned int uerr = (saved_errno > 0) ? (unsigned int)saved_errno : 0U;
    do {
        rev[rlen++] = (char)('0' + (uerr % 10U));
        uerr /= 10U;
    } while (uerr > 0U && rlen < sizeof(rev));
    memcpy(msg + mlen, kErrPrefix, sizeof(kErrPrefix) - 1U);
    mlen += sizeof(kErrPrefix) - 1U;
    while (rlen > 0U && mlen + sizeof(kErrSuffix) < sizeof(msg)) {
        msg[mlen++] = rev[--rlen];
    }
    memcpy(msg + mlen, kErrSuffix, sizeof(kErrSuffix) - 1U);
    mlen += sizeof(kErrSuffix) - 1U;
    term_write_all_safe(STDERR_FILENO, msg, mlen);
    _exit(127);
}

static void append_output(rec_terminal_t *term, const char *txt, size_t len) {
    if (!term || !txt || len == 0U) return;

    char clean[1024];
    size_t off = 0U;
    while (off < len) {
        size_t chunk = (len - off) < sizeof(clean) ? (len - off) : sizeof(clean);
        size_t clen = 0U;
        for (size_t i = 0; i < chunk; ++i) {
            unsigned char c = (unsigned char)txt[off + i];
            if (c == '\r') continue;
            if (c == '\0') clean[clen++] = ' ';
            else if (c < 0x20U && c != '\n' && c != '\t') clean[clen++] = ' ';
            else clean[clen++] = (char)c;
        }
        off += chunk;

        if (clen == 0U) continue;
        if (REC_TERM_OUT_CAP - 1U <= sizeof(clean) && clen >= REC_TERM_OUT_CAP - 1U) {
            const char *tail = clean + (clen - (REC_TERM_OUT_CAP - 2U));
            size_t keep = REC_TERM_OUT_CAP - 2U;
            memcpy(term->out_buf, tail, keep);
            term->out_len = keep;
            term->out_buf[term->out_len] = '\0';
            continue;
        }

        if (term->out_len + clen >= REC_TERM_OUT_CAP - 1U) {
            size_t drop = (term->out_len + clen) - (REC_TERM_OUT_CAP - 2U);
            while (drop < term->out_len && term->out_buf[drop] != '\n') {
                drop++;
            }
            if (drop < term->out_len && term->out_buf[drop] == '\n') {
                drop++;
            }
            if (drop >= term->out_len) {
                term->out_len = 0U;
            } else {
                memmove(term->out_buf, term->out_buf + drop, term->out_len - drop);
                term->out_len -= drop;
            }
        }
        memcpy(term->out_buf + term->out_len, clean, clen);
        term->out_len += clen;
        term->out_buf[term->out_len] = '\0';
    }
}

static void extract_and_strip_cwd_sentinel(rec_terminal_t *term) {
    if (!term || term->out_len == 0U) return;
    char *pos = strstr(term->out_buf, CWD_SENTINEL_TAG);
    while (pos) {
        char *val = pos + (sizeof(CWD_SENTINEL_TAG) - 1U);
        char *nl = strchr(val, '\n');
        if (!nl) return;
        size_t vlen = (size_t)(nl - val);
        if (vlen > 0U && vlen < sizeof(term->cwd)) {
            memcpy(term->cwd, val, vlen);
            term->cwd[vlen] = '\0';
        }
        size_t tail_bytes = (size_t)((term->out_buf + term->out_len) - (nl + 1));
        memmove(pos, nl + 1, tail_bytes + 1U);
        term->out_len = (size_t)(pos - term->out_buf) + tail_bytes;
        pos = strstr(term->out_buf, CWD_SENTINEL_TAG);
    }
}

void rec_term_init(rec_terminal_t *term, const char *initial_cwd) {
    if (!term) return;
    memset(term, 0, sizeof(*term));
    term->child_pid = -1;
    term->out_pipe_fd = -1;
    term->hist_nav_idx = -1;
    snprintf(term->cwd, sizeof(term->cwd), "%s",
             (initial_cwd && initial_cwd[0]) ? initial_cwd : "/");
    static const char kWelcome[] =
        "PaeoniaOS Recovery Shell (/bin/sh + toybox)\n";
    append_output(term, kWelcome, sizeof(kWelcome) - 1U);
}

void rec_term_interrupt(rec_terminal_t *term) {
    if (!term) return;
    if (term->child_pid > 0) {
        (void)kill(-term->child_pid, SIGKILL);
        (void)kill(term->child_pid, SIGKILL);
        (void)waitpid(term->child_pid, NULL, 0);
        term->child_pid = -1;
    }
    if (term->out_pipe_fd >= 0) {
        close(term->out_pipe_fd);
        term->out_pipe_fd = -1;
    }
}

void rec_term_destroy(rec_terminal_t *term) {
    rec_term_interrupt(term);
}

void rec_term_clear_output(rec_terminal_t *term) {
    if (!term) return;
    term->out_len = 0U;
    term->out_buf[0] = '\0';
}

void rec_term_input_clear(rec_terminal_t *term) {
    if (!term) return;
    term->cmd_len = 0U;
    term->cursor_pos = 0U;
    term->cmd_buf[0] = '\0';
    term->hist_nav_idx = -1;
}

void rec_term_input_backspace(rec_terminal_t *term) {
    if (!term || term->cursor_pos == 0U || term->cmd_len == 0U) return;
    memmove(term->cmd_buf + term->cursor_pos - 1U,
            term->cmd_buf + term->cursor_pos,
            term->cmd_len - term->cursor_pos + 1U);
    term->cursor_pos--;
    term->cmd_len--;
}

int rec_term_input_push_char(rec_terminal_t *term, char ch) {
    if (!term || ch < 0x20 || ch > 0x7E) return -1;
    if (term->ctrl_armed) {
        term->ctrl_armed = 0;
        char lo = (ch >= 'A' && ch <= 'Z') ? (char)(ch + ('a' - 'A')) : ch;
        rec_term_handle_ctrl_key(term, lo);
        return 0;
    }
    if (term->cmd_len + 1U >= sizeof(term->cmd_buf)) return -1;
    memmove(term->cmd_buf + term->cursor_pos + 1U,
            term->cmd_buf + term->cursor_pos,
            term->cmd_len - term->cursor_pos + 1U);
    term->cmd_buf[term->cursor_pos++] = ch;
    term->cmd_len++;
    if (term->shift_armed == 1) {
        term->shift_armed = 0;
    }
    return 0;
}

void rec_term_input_set(rec_terminal_t *term, const char *cmd) {
    if (!term) return;
    if (!cmd) {
        rec_term_input_clear(term);
        return;
    }
    snprintf(term->cmd_buf, sizeof(term->cmd_buf), "%s", cmd);
    term->cmd_len = strlen(term->cmd_buf);
    term->cursor_pos = term->cmd_len;
}

void rec_term_cursor_move(rec_terminal_t *term, int delta) {
    if (!term) return;
    if (delta < 0) {
        size_t step = (size_t)(-delta);
        term->cursor_pos = (term->cursor_pos > step) ? (term->cursor_pos - step) : 0U;
    } else if (delta > 0) {
        size_t next = term->cursor_pos + (size_t)delta;
        term->cursor_pos = (next > term->cmd_len) ? term->cmd_len : next;
    }
}

static void record_history(rec_terminal_t *term, const char *cmd) {
    if (!term || !cmd || !cmd[0]) return;
    if (term->hist_count > 0U &&
        strcmp(term->history[term->hist_count - 1U], cmd) == 0) {
        term->hist_nav_idx = -1;
        return;
    }
    if (term->hist_count < REC_TERM_HIST_MAX) {
        snprintf(term->history[term->hist_count++], REC_TERM_CMD_CAP, "%s", cmd);
    } else {
        for (uint32_t i = 1U; i < REC_TERM_HIST_MAX; ++i) {
            memcpy(term->history[i - 1U], term->history[i], REC_TERM_CMD_CAP);
        }
        snprintf(term->history[REC_TERM_HIST_MAX - 1U], REC_TERM_CMD_CAP, "%s", cmd);
    }
    term->hist_nav_idx = -1;
}

void rec_term_history_step(rec_terminal_t *term, int dir) {
    if (!term || term->hist_count == 0U) return;
    if (dir < 0) {
        /* Up -> older command */
        if (term->hist_nav_idx < 0) {
            term->hist_nav_idx = (int)term->hist_count - 1;
        } else if (term->hist_nav_idx > 0) {
            term->hist_nav_idx--;
        }
        rec_term_input_set(term, term->history[term->hist_nav_idx]);
    } else if (dir > 0) {
        /* Down -> newer command or empty */
        if (term->hist_nav_idx < 0) return;
        if ((uint32_t)(term->hist_nav_idx + 1) < term->hist_count) {
            term->hist_nav_idx++;
            rec_term_input_set(term, term->history[term->hist_nav_idx]);
        } else {
            rec_term_input_clear(term);
        }
    }
}

void rec_term_handle_ctrl_key(rec_terminal_t *term, char key_lower) {
    if (!term) return;
    if (key_lower == 'c') {
        rec_term_interrupt(term);
        append_output(term, "^C\n", 3U);
        rec_term_input_clear(term);
    } else if (key_lower == 'l') {
        rec_term_clear_output(term);
    } else if (key_lower == 'u') {
        rec_term_input_clear(term);
    } else if (key_lower == 'a') {
        term->cursor_pos = 0U;
    } else if (key_lower == 'e') {
        term->cursor_pos = term->cmd_len;
    }
}

void rec_term_handle_esc(rec_terminal_t *term) {
    if (!term) return;
    term->ctrl_armed = 0;
    term->shift_armed = 0;
    term->sym_mode = 0;
}

int rec_term_tab_complete(rec_terminal_t *term) {
    if (!term) return 0;
    /* Find token ending at `cursor_pos` */
    size_t tok_start = term->cursor_pos;
    while (tok_start > 0U && term->cmd_buf[tok_start - 1U] != ' ') {
        tok_start--;
    }
    size_t tok_len = term->cursor_pos - tok_start;
    char tok[192];
    if (tok_len >= sizeof(tok)) return 0;
    memcpy(tok, term->cmd_buf + tok_start, tok_len);
    tok[tok_len] = '\0';

    const char *slash = strrchr(tok, '/');
    char search_dir[320];
    const char *prefix = tok;

    if (slash) {
        size_t dlen = (size_t)(slash - tok);
        prefix = slash + 1;
        if (tok[0] == '/') {
            if (dlen == 0U) snprintf(search_dir, sizeof(search_dir), "/");
            else snprintf(search_dir, sizeof(search_dir), "%.*s", (int)dlen, tok);
        } else {
            snprintf(search_dir, sizeof(search_dir), "%s/%.*s",
                     strcmp(term->cwd, "/") == 0 ? "" : term->cwd, (int)dlen, tok);
        }
    } else if (tok_start == 0U && tok_len > 0U) {
        /* First token without slash -> match common shell commands first */
        static const char *const kBuiltins[] = {
            "lsblk", "pstore", "mount", "umount", "dmesg", "df", "cat",
            "ls", "cd", "pwd", "cp", "mv", "rm", "chmod", "dd", "sha256sum",
            "mkfs.f2fs", "fsck.f2fs", "blkid", "clear"
        };
        const char *matched_cmd = NULL;
        uint32_t mcnt = 0U;
        for (size_t i = 0U; i < sizeof(kBuiltins) / sizeof(kBuiltins[0]); ++i) {
            if (strncmp(kBuiltins[i], prefix, strlen(prefix)) == 0) {
                matched_cmd = kBuiltins[i];
                mcnt++;
            }
        }
        if (mcnt == 1U && matched_cmd) {
            const char *rem = matched_cmd + strlen(prefix);
            while (*rem) (void)rec_term_input_push_char(term, *rem++);
            (void)rec_term_input_push_char(term, ' ');
            return 1;
        }
        snprintf(search_dir, sizeof(search_dir), "%s", term->cwd);
    } else {
        snprintf(search_dir, sizeof(search_dir), "%s", term->cwd);
    }

    DIR *d = opendir(search_dir);
    if (!d) return 0;
    size_t plen = strlen(prefix);
    char best[128] = {0};
    int best_is_dir = 0;
    uint32_t matches = 0U;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) continue;
        if (strncmp(de->d_name, prefix, plen) == 0) {
            char full[480];
            snprintf(full, sizeof(full), "%s/%s",
                     strcmp(search_dir, "/") == 0 ? "" : search_dir, de->d_name);
            struct stat st;
            int is_d = (stat(full, &st) == 0 && S_ISDIR(st.st_mode)) ? 1 : 0;
            if (matches == 0U) {
                snprintf(best, sizeof(best), "%s", de->d_name);
                best_is_dir = is_d;
            } else {
                /* Shrink `best` to longest common prefix */
                size_t j = 0U;
                while (best[j] && de->d_name[j] && best[j] == de->d_name[j]) j++;
                best[j] = '\0';
                best_is_dir = 0;
            }
            matches++;
        }
    }
    closedir(d);

    if (matches == 0U || strlen(best) < plen) return 0;
    const char *add = best + plen;
    while (*add) {
        (void)rec_term_input_push_char(term, *add++);
    }
    if (matches == 1U) {
        (void)rec_term_input_push_char(term, best_is_dir ? '/' : ' ');
    }
    return 1;
}

void rec_term_format_prompt_line(const rec_terminal_t *term, char *out, size_t cap) {
    if (!out || cap == 0U) return;
    if (!term) {
        out[0] = '\0';
        return;
    }
    char left[REC_TERM_CMD_CAP];
    size_t cpos = term->cursor_pos <= term->cmd_len ? term->cursor_pos : term->cmd_len;
    memcpy(left, term->cmd_buf, cpos);
    left[cpos] = '\0';
    const char *right = term->cmd_buf + cpos;
    snprintf(out, cap, "root@paeoniaos:%s# %s_%s", term->cwd, left, right);
}

int rec_term_execute(rec_terminal_t *term, const char *cmd_override) {
    if (!term) return -1;
    const char *raw_cmd = cmd_override ? cmd_override : term->cmd_buf;
    while (*raw_cmd == ' ' || *raw_cmd == '\t') raw_cmd++;
    if (*raw_cmd == '\0') return 0;

    char saved_cmd[REC_TERM_CMD_CAP];
    snprintf(saved_cmd, sizeof(saved_cmd), "%s", raw_cmd);
    record_history(term, saved_cmd);
    if (!cmd_override) {
        rec_term_input_clear(term);
    }

    rec_term_interrupt(term);

    char prompt_line[560];
    int pn = snprintf(prompt_line, sizeof(prompt_line), "\nroot@paeoniaos:%s# %s\n",
                      term->cwd, saved_cmd);
    if (pn > 0) {
        size_t len = (size_t)pn >= sizeof(prompt_line) ? sizeof(prompt_line) - 1U : (size_t)pn;
        append_output(term, prompt_line, len);
    }

    if (strcmp(saved_cmd, "clear") == 0) {
        rec_term_clear_output(term);
        return 0;
    }

    int master_fd = -1;
    int slave_fd = -1;
    int pty_m = open("/dev/ptmx", O_RDWR | O_NOCTTY | O_NONBLOCK | O_CLOEXEC);
    if (pty_m >= 0) {
        int unlock = 0;
        unsigned int ptn = 0;
        if (ioctl(pty_m, TIOCSPTLCK, &unlock) == 0 &&
            ioctl(pty_m, TIOCGPTN, &ptn) == 0) {
            char pts_p[64];
            snprintf(pts_p, sizeof(pts_p), "/dev/pts/%u", ptn);
            slave_fd = open(pts_p, O_RDWR | O_NOCTTY | O_CLOEXEC);
            if (slave_fd >= 0) {
                master_fd = pty_m;
            }
        }
        if (master_fd < 0) close(pty_m);
    }

    if (master_fd < 0) {
        int pfd[2];
        if (pipe2(pfd, O_CLOEXEC) != 0) return -2;
        int fl = fcntl(pfd[0], F_GETFL, 0);
        if (fl >= 0) (void)fcntl(pfd[0], F_SETFL, fl | O_NONBLOCK);
        master_fd = pfd[0];
        slave_fd  = pfd[1];
    }

    char wrapped[1280];
    snprintf(wrapped, sizeof(wrapped),
             "lsblk() { if [ -x /bin/lsblk ] || [ -x /usr/bin/lsblk ]; then command lsblk \"$@\"; "
             "else cat /proc/partitions 2>/dev/null; ls -l /dev/block/by-name 2>/dev/null; fi; }; "
             "pstore() { ls -la /sys/fs/pstore 2>/dev/null; "
             "head -n 32 /sys/fs/pstore/console-ramoops* 2>/dev/null || echo '(pstore clean)'; }; "
             "cd \"%s\" 2>/dev/null || cd /; "
             "%s; "
             "printf '\\n" CWD_SENTINEL_TAG "%%s\\n' \"$(pwd)\"\n",
             term->cwd, saved_cmd);

    pid_t pid = fork();
    if (pid < 0) {
        close(master_fd);
        close(slave_fd);
        return -3;
    }
    if (pid == 0) {
        (void)setsid();
        close(master_fd);
        int devnull = open("/dev/null", O_RDONLY);
        if (devnull >= 0) {
            (void)dup2(devnull, STDIN_FILENO);
            if (devnull > 2) close(devnull);
        }
        (void)dup2(slave_fd, STDOUT_FILENO);
        (void)dup2(slave_fd, STDERR_FILENO);
        if (slave_fd > 2) close(slave_fd);

        char *envp[] = {
            "PATH=/bin:/sbin:/usr/bin:/usr/sbin",
            "LD_LIBRARY_PATH=/lib:/lib64:/lib64/platformsdk:/lib64/chipset-sdk-sp",
            "HOME=/",
            "TERM=dumb",
            NULL
        };
        char *sh_args[] = { "/bin/sh", "-c", wrapped, NULL };
        rec_term_exec_sh_or_exit("/bin/sh", sh_args, envp);
    }

    close(slave_fd);
    term->child_pid = pid;
    term->out_pipe_fd = master_fd;
    term->cmd_seq++;
    return 0;
}

int rec_term_poll(rec_terminal_t *term) {
    if (!term || term->out_pipe_fd < 0) return 0;
    int changed = 0;
    char buf[512];

    for (int iter = 0; iter < 16; ++iter) {
        ssize_t r = read(term->out_pipe_fd, buf, sizeof(buf));
        if (r > 0) {
            append_output(term, buf, (size_t)r);
            changed = 1;
            continue;
        }
        if (r == 0 || (r < 0 && errno == EIO)) {
            close(term->out_pipe_fd);
            term->out_pipe_fd = -1;
            if (term->child_pid > 0) {
                (void)waitpid(term->child_pid, NULL, 0);
                term->child_pid = -1;
            }
            break;
        }
        if (r < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)) {
            break;
        }
        close(term->out_pipe_fd);
        term->out_pipe_fd = -1;
        break;
    }

    if (term->child_pid > 0) {
        int st = 0;
        pid_t wp = waitpid(term->child_pid, &st, WNOHANG);
        if (wp == term->child_pid) {
            term->child_pid = -1;
            while (term->out_pipe_fd >= 0) {
                ssize_t r = read(term->out_pipe_fd, buf, sizeof(buf));
                if (r > 0) {
                    append_output(term, buf, (size_t)r);
                    changed = 1;
                } else {
                    close(term->out_pipe_fd);
                    term->out_pipe_fd = -1;
                }
            }
        }
    }

    if (changed) {
        extract_and_strip_cwd_sentinel(term);
    }
    return changed;
}

int rec_term_wait_done(rec_terminal_t *term, uint32_t timeout_ms) {
    if (!term) return -1;
    uint32_t waited = 0U;
    while (term->child_pid > 0 || term->out_pipe_fd >= 0) {
        if (term->out_pipe_fd >= 0) {
            struct pollfd pfd = { term->out_pipe_fd, POLLIN | POLLHUP, 0 };
            (void)poll(&pfd, 1U, 10);
        } else {
            struct timespec ts = { 0, 10 * 1000 * 1000L };
            nanosleep(&ts, NULL);
        }
        (void)rec_term_poll(term);
        waited += 10U;
        if (waited >= timeout_ms) {
            rec_term_interrupt(term);
            return -1;
        }
    }
    extract_and_strip_cwd_sentinel(term);
    return 0;
}

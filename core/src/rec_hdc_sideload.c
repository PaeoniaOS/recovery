/* SPDX-License-Identifier: Apache-2.0
 * rec_hdc_sideload.c - HarmonyOS Native `HDC Sideload` (`ffs.hdc`) Protocol Engine.
 */
#define _GNU_SOURCE
#include "rec_hdc_sideload.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static uint32_t rd_le32_h(const uint8_t p[4]) {
    return (uint32_t)p[0] |
           ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) |
           ((uint32_t)p[3] << 24);
}

static void wr_le16_h(uint8_t p[2], uint16_t v) {
    p[0] = (uint8_t)(v & 0xFFU);
    p[1] = (uint8_t)((v >> 8) & 0xFFU);
}

static void wr_le32_h(uint8_t p[4], uint32_t v) {
    p[0] = (uint8_t)(v & 0xFFU);
    p[1] = (uint8_t)((v >> 8) & 0xFFU);
    p[2] = (uint8_t)((v >> 16) & 0xFFU);
    p[3] = (uint8_t)((v >> 24) & 0xFFU);
}

uint32_t rec_hdc_payload_checksum(const uint8_t *data, size_t len) {
    uint32_t sum = 0U;
    if (!data) return 0U;
    for (size_t i = 0; i < len; ++i) {
        sum += (uint32_t)data[i];
    }
    return sum;
}

void rec_hdc_pack_header(const rec_hdc_pkt_hdr_t *hdr, uint8_t out_raw[24]) {
    if (!hdr || !out_raw) return;
    wr_le32_h(out_raw +  0, hdr->command);
    wr_le32_h(out_raw +  4, hdr->arg0);
    wr_le32_h(out_raw +  8, hdr->arg1);
    wr_le32_h(out_raw + 12, hdr->data_length);
    wr_le32_h(out_raw + 16, hdr->data_check);
    wr_le32_h(out_raw + 20, hdr->command ^ 0xFFFFFFFFU);
}

int rec_hdc_unpack_header(const uint8_t raw[24], rec_hdc_pkt_hdr_t *out_hdr) {
    if (!raw || !out_hdr) return -1;
    out_hdr->command     = rd_le32_h(raw +  0);
    out_hdr->arg0        = rd_le32_h(raw +  4);
    out_hdr->arg1        = rd_le32_h(raw +  8);
    out_hdr->data_length = rd_le32_h(raw + 12);
    out_hdr->data_check  = rd_le32_h(raw + 16);
    out_hdr->magic       = rd_le32_h(raw + 20);
    if (out_hdr->magic != (out_hdr->command ^ 0xFFFFFFFFU)) {
        return -2;
    }
    if (out_hdr->data_length > 262144U) {
        return -3;
    }
    return 0;
}

void rec_hdc_sideload_append_log(rec_hdc_sideload_t *sl, const char *line) {
    if (!sl || !line || !line[0]) return;
    char fmt_ln[256];
    int n = snprintf(fmt_ln, sizeof(fmt_ln), "%s\n", line);
    if (n <= 0) return;
    size_t add = (size_t)n;
    if (add >= sizeof(fmt_ln)) add = sizeof(fmt_ln) - 1U;

    if (sl->log_len + add >= HDC_LOG_BUF_CAP - 1U) {
        size_t drop = (sl->log_len + add) - (HDC_LOG_BUF_CAP - 2U);
        while (drop < sl->log_len && sl->log_buf[drop] != '\n') drop++;
        if (drop < sl->log_len && sl->log_buf[drop] == '\n') drop++;
        if (drop >= sl->log_len) {
            sl->log_len = 0U;
        } else {
            memmove(sl->log_buf, sl->log_buf + drop, sl->log_len - drop);
            sl->log_len -= drop;
        }
    }
    memcpy(sl->log_buf + sl->log_len, fmt_ln, add);
    sl->log_len += add;
    sl->log_buf[sl->log_len] = '\0';
}

static int send_hdc_pkt(rec_hdc_sideload_t *sl, uint32_t cmd,
                        uint32_t a0, uint32_t a1,
                        const void *payload, size_t len) {
    if (!sl || !sl->tx_cb) return -1;
    const uint8_t *bytes = (const uint8_t *)payload;
    rec_hdc_pkt_hdr_t h;
    h.command     = cmd;
    h.arg0        = a0;
    h.arg1        = a1;
    h.data_length = (uint32_t)len;
    h.data_check  = rec_hdc_payload_checksum(bytes, len);
    h.magic       = cmd ^ 0xFFFFFFFFU;
    return sl->tx_cb(&h, bytes, len, sl->tx_user);
}

static int write_all_fd(int fd, const uint8_t *buf, size_t len) {
    size_t off = 0U;
    while (off < len) {
        ssize_t w = write(fd, buf + off, len - off);
        if (w < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        if (w == 0) return -1;
        off += (size_t)w;
    }
    return 0;
}

static int request_next_hdc_block(rec_hdc_sideload_t *sl) {
    if (sl->current_block >= sl->total_blocks || sl->received_bytes >= sl->total_bytes) {
        if (sl->out_fd >= 0) {
            (void)fsync(sl->out_fd);
            close(sl->out_fd);
            sl->out_fd = -1;
        }
        sl->progress_pct = 100U;
        sl->state = REC_HDC_COMPLETED;
        rec_hdc_sideload_append_log(sl, "[HDC] Stream transfer 100% complete (DONEDONE)");
        (void)send_hdc_pkt(sl, HDC_WIRE_CMD_WRTE, sl->local_id, sl->remote_id, "DONEDONE", 8U);
        return 0;
    }
    char req[16];
    int n = snprintf(req, sizeof(req), "%08u", sl->current_block);
    if (n != 8) return -1;
    return send_hdc_pkt(sl, HDC_WIRE_CMD_WRTE, sl->local_id, sl->remote_id, req, 8U);
}

int rec_hdc_sideload_init(rec_hdc_sideload_t *sl,
                          const char *stage_file_path,
                          int verify_enabled,
                          rec_hdc_tx_cb_t tx_cb,
                          void *tx_user) {
    if (!sl || !stage_file_path || !stage_file_path[0]) return -1;
    memset(sl, 0, sizeof(*sl));
    sl->state = REC_HDC_WAIT_HOST;
    sl->verify_enabled = verify_enabled ? 1 : 0;
    sl->local_id = 1U;
    sl->out_fd = -1;
    sl->tx_cb = tx_cb;
    sl->tx_user = tx_user;
    snprintf(sl->stage_file_path, sizeof(sl->stage_file_path), "%s", stage_file_path);
    rec_hdc_sideload_append_log(sl, "[HDC] ffs.hdc endpoint bound on e1ac0000.dwc3");
    rec_hdc_sideload_append_log(sl, "[HDC] Ready for host: hdc sideload update.zip");
    return 0;
}

void rec_hdc_sideload_close(rec_hdc_sideload_t *sl) {
    if (!sl) return;
    if (sl->out_fd >= 0) {
        close(sl->out_fd);
        sl->out_fd = -1;
    }
    sl->state = REC_HDC_IDLE;
}

int rec_hdc_sideload_feed_packet(rec_hdc_sideload_t *sl,
                                 const rec_hdc_pkt_hdr_t *hdr,
                                 const uint8_t *payload,
                                 size_t payload_len) {
    if (!sl || !hdr) return -1;
    if (hdr->magic != (hdr->command ^ 0xFFFFFFFFU) || hdr->data_length != payload_len) {
        snprintf(sl->last_error, sizeof(sl->last_error), "malformed HDC wire header");
        return -2;
    }
    if (payload_len > 0U && !payload) return -2;

    /* 1. Host Handshake (`CNXN` or native `OHOS` banner) */
    if (hdr->command == HDC_WIRE_CMD_CNXN || hdr->command == HDC_WIRE_CMD_OHOS) {
        static const char kHdcBanner[] = "sideload::ohos=7.0;hdcd=uniohos;features=sideload,update,file\0";
        sl->state = REC_HDC_CONNECTED;
        rec_hdc_sideload_append_log(sl, "[HDC] Host connected (OpenHarmony HDC Sideload handshake OK)");
        return send_hdc_pkt(sl, hdr->command, HDC_PROTO_VERSION,
                            HDC_SIDELOAD_MAXDATA, kHdcBanner, sizeof(kHdcBanner) - 1U);
    }

    /* 2. Open Sideload / Update Channel:
     *    Supports `sideload-host:<sz>:<blk>`, `hdc-sideload:<sz>:<blk>`,
     *    `sideload:<sz>`, `update:<sz>`, and `file:<sz>` */
    if (hdr->command == HDC_WIRE_CMD_OPEN) {
        char svc[160];
        size_t clen = payload_len < (sizeof(svc) - 1U) ? payload_len : (sizeof(svc) - 1U);
        if (clen > 0U) memcpy(svc, payload, clen);
        svc[clen] = '\0';

        unsigned long long total_sz = 0ULL;
        unsigned long blk_sz = 65536UL;
        int is_blk = 0;

        if (strncmp(svc, "sideload-host:", 14) == 0) {
            if (sscanf(svc + 14, "%llu:%lu", &total_sz, &blk_sz) < 1 || total_sz == 0ULL) {
                (void)send_hdc_pkt(sl, HDC_WIRE_CMD_CLSE, 0U, hdr->arg0, NULL, 0U);
                return -3;
            }
            is_blk = 1;
        } else if (strncmp(svc, "hdc-sideload:", 13) == 0) {
            int n = sscanf(svc + 13, "%llu:%lu", &total_sz, &blk_sz);
            if (n < 1 || total_sz == 0ULL) {
                (void)send_hdc_pkt(sl, HDC_WIRE_CMD_CLSE, 0U, hdr->arg0, NULL, 0U);
                return -3;
            }
            is_blk = (n >= 2) ? 1 : 0;
        } else if (strncmp(svc, "sideload:", 9) == 0 ||
                   strncmp(svc, "update:", 7) == 0 ||
                   strncmp(svc, "file:", 5) == 0) {
            const char *colon = strchr(svc, ':');
            if (!colon || sscanf(colon + 1, "%llu", &total_sz) != 1 || total_sz == 0ULL) {
                (void)send_hdc_pkt(sl, HDC_WIRE_CMD_CLSE, 0U, hdr->arg0, NULL, 0U);
                return -3;
            }
            is_blk = 0;
        } else {
            (void)send_hdc_pkt(sl, HDC_WIRE_CMD_CLSE, 0U, hdr->arg0, NULL, 0U);
            return -4;
        }

        if (blk_sz == 0UL || blk_sz > 262144UL) blk_sz = 65536UL;
        if (sl->out_fd >= 0) close(sl->out_fd);
        sl->out_fd = open(sl->stage_file_path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
        if (sl->out_fd < 0) {
            sl->state = REC_HDC_FAILED;
            snprintf(sl->last_error, sizeof(sl->last_error), "cannot open staging file");
            (void)send_hdc_pkt(sl, HDC_WIRE_CMD_CLSE, 0U, hdr->arg0, NULL, 0U);
            return -5;
        }

        sl->remote_id      = hdr->arg0;
        sl->block_mode     = is_blk;
        sl->total_bytes    = (uint64_t)total_sz;
        sl->received_bytes = 0ULL;
        sl->block_size     = (uint32_t)blk_sz;
        sl->total_blocks   = is_blk ? (uint32_t)((total_sz + blk_sz - 1ULL) / blk_sz) : 0U;
        sl->current_block  = 0U;
        sl->progress_pct   = 0U;
        sl->state          = REC_HDC_STREAMING;

        char lmsg[160];
        snprintf(lmsg, sizeof(lmsg), "[HDC] Streaming package (%llu bytes, mode=%s)",
                 (unsigned long long)sl->total_bytes, is_blk ? "block" : "stream");
        rec_hdc_sideload_append_log(sl, lmsg);

        (void)send_hdc_pkt(sl, HDC_WIRE_CMD_OKAY, sl->local_id, sl->remote_id, NULL, 0U);
        if (sl->block_mode) {
            return request_next_hdc_block(sl);
        }
        return 0;
    }

    /* 3. Stream Payload (`WRTE`) */
    if (hdr->command == HDC_WIRE_CMD_WRTE && sl->state == REC_HDC_STREAMING) {
        if (sl->out_fd < 0) return -6;
        uint64_t rem = (sl->total_bytes > sl->received_bytes)
                           ? (sl->total_bytes - sl->received_bytes) : 0ULL;
        size_t to_write = payload_len;
        if ((uint64_t)to_write > rem) to_write = (size_t)rem;

        if (to_write > 0U && write_all_fd(sl->out_fd, payload, to_write) != 0) {
            sl->state = REC_HDC_FAILED;
            snprintf(sl->last_error, sizeof(sl->last_error), "staging write failed");
            (void)send_hdc_pkt(sl, HDC_WIRE_CMD_WRTE, sl->local_id, sl->remote_id, "FAILFAIL", 8U);
            (void)send_hdc_pkt(sl, HDC_WIRE_CMD_CLSE, sl->local_id, sl->remote_id, NULL, 0U);
            return -7;
        }

        uint32_t prev_pct = sl->progress_pct;
        sl->received_bytes += (uint64_t)to_write;
        sl->progress_pct = (uint32_t)((sl->received_bytes * 100ULL) / sl->total_bytes);
        if (sl->progress_pct > 100U) sl->progress_pct = 100U;
        if (sl->progress_pct / 25U > prev_pct / 25U && sl->progress_pct < 100U) {
            char pmsg[96];
            snprintf(pmsg, sizeof(pmsg), "[HDC] Received %u%% (%llu / %llu B)",
                     sl->progress_pct,
                     (unsigned long long)sl->received_bytes,
                     (unsigned long long)sl->total_bytes);
            rec_hdc_sideload_append_log(sl, pmsg);
        }

        (void)send_hdc_pkt(sl, HDC_WIRE_CMD_OKAY, sl->local_id, sl->remote_id, NULL, 0U);

        if (sl->block_mode) {
            sl->current_block++;
            return request_next_hdc_block(sl);
        } else if (sl->received_bytes >= sl->total_bytes) {
            (void)fsync(sl->out_fd);
            close(sl->out_fd);
            sl->out_fd = -1;
            sl->progress_pct = 100U;
            sl->state = REC_HDC_COMPLETED;
            rec_hdc_sideload_append_log(sl, "[HDC] Stream transfer 100% complete (DONEDONE)");
            (void)send_hdc_pkt(sl, HDC_WIRE_CMD_WRTE, sl->local_id, sl->remote_id, "DONEDONE", 8U);
            (void)send_hdc_pkt(sl, HDC_WIRE_CMD_CLSE, sl->local_id, sl->remote_id, NULL, 0U);
        }
        return 0;
    }

    if (hdr->command == HDC_WIRE_CMD_OKAY) return 0;

    if (hdr->command == HDC_WIRE_CMD_CLSE) {
        if (sl->out_fd >= 0) {
            close(sl->out_fd);
            sl->out_fd = -1;
        }
        (void)send_hdc_pkt(sl, HDC_WIRE_CMD_CLSE, sl->local_id, hdr->arg0, NULL, 0U);
        if (sl->state != REC_HDC_COMPLETED) {
            sl->state = REC_HDC_WAIT_HOST;
        }
        return 0;
    }

    return 0;
}

size_t rec_hdc_build_ffs_descriptors(uint8_t *out_buf, size_t cap) {
    const size_t exact_total = 24U + 23U + 23U + 35U;
    if (!out_buf || cap < exact_total) return 0U;
    memset(out_buf, 0, exact_total);

    /* OpenHarmony HDC FunctionFS interface: class=0xFF, subclass=0x50, protocol=0x01 */
    static const uint8_t kFsBlock[23] = {
        9, 0x04, 0, 0, 2, 0xFF, 0x50, 0x01, 1,
        7, 0x05, 0x01, 0x02, 0x40, 0x00, 0,
        7, 0x05, 0x82, 0x02, 0x40, 0x00, 0
    };
    uint8_t hs_block[23];
    memcpy(hs_block, kFsBlock, sizeof(hs_block));
    hs_block[13] = 0x00; hs_block[14] = 0x02;
    hs_block[20] = 0x00; hs_block[21] = 0x02;

    static const uint8_t kSsBlock[35] = {
        9, 0x04, 0, 0, 2, 0xFF, 0x50, 0x01, 1,
        7, 0x05, 0x01, 0x02, 0x00, 0x04, 0,
        6, 0x30, 0x0F, 0x00, 0x00, 0x00,
        7, 0x05, 0x82, 0x02, 0x00, 0x04, 0,
        6, 0x30, 0x0F, 0x00, 0x00, 0x00
    };

    wr_le32_h(out_buf +  0, 3U);
    wr_le32_h(out_buf +  4, (uint32_t)exact_total);
    wr_le32_h(out_buf +  8, 0x07U);
    wr_le32_h(out_buf + 12, 3U);
    wr_le32_h(out_buf + 16, 3U);
    wr_le32_h(out_buf + 20, 5U);
    memcpy(out_buf + 24U, kFsBlock, 23U);
    memcpy(out_buf + 47U, hs_block, 23U);
    memcpy(out_buf + 70U, kSsBlock, 35U);
    return exact_total;
}

size_t rec_hdc_build_ffs_strings(uint8_t *out_buf, size_t cap) {
    static const char kHdcIface[] = "HDC Interface";
    const size_t str_bytes = sizeof(kHdcIface);
    const size_t total = 16U + 2U + str_bytes;
    if (!out_buf || cap < total) return 0U;
    wr_le32_h(out_buf +  0, 2U);
    wr_le32_h(out_buf +  4, (uint32_t)total);
    wr_le32_h(out_buf +  8, 1U);
    wr_le32_h(out_buf + 12, 1U);
    wr_le16_h(out_buf + 16, 0x0409U);
    memcpy(out_buf + 18, kHdcIface, str_bytes);
    return total;
}

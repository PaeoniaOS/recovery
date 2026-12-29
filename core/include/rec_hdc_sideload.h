/* SPDX-License-Identifier: Apache-2.0
 * rec_hdc_sideload.h - HarmonyOS Native `HDC Sideload` (`ffs.hdc` / `hdcd`)
 * Streaming Update Receiver (`hdc sideload <pkg>` / `hdc update <pkg>` /
 * `hdc file send`) with Optional Integrity Verification & Live Log Buffer.
 */
#ifndef PAEONIAOS_REC_HDC_SIDELOAD_H
#define PAEONIAOS_REC_HDC_SIDELOAD_H

#include <stddef.h>
#include <stdint.h>

/* Wire frame commands for HDC Sideload & streaming channel */
#define HDC_WIRE_CMD_CNXN    0x4E584E43U /* Handshake frame */
#define HDC_WIRE_CMD_OPEN    0x4E45504FU /* Open sideload/update channel */
#define HDC_WIRE_CMD_OKAY    0x59414B4FU /* Ready / ACK */
#define HDC_WIRE_CMD_CLSE    0x45534C43U /* Close channel */
#define HDC_WIRE_CMD_WRTE    0x45545257U /* Payload chunk */
#define HDC_WIRE_CMD_OHOS    0x534F484FU /* 'OHOS' native HDC banner magic */

#define HDC_PROTO_VERSION    0x01000000U
#define HDC_SIDELOAD_MAXDATA 65536U
#define HDC_LOG_BUF_CAP      2048U

typedef struct {
    uint32_t command;
    uint32_t arg0;
    uint32_t arg1;
    uint32_t data_length;
    uint32_t data_check;
    uint32_t magic;
} rec_hdc_pkt_hdr_t;

typedef enum {
    REC_HDC_IDLE        = 0,
    REC_HDC_WAIT_HOST   = 1,
    REC_HDC_CONNECTED   = 2,
    REC_HDC_STREAMING   = 3,
    REC_HDC_COMPLETED   = 4,
    REC_HDC_FAILED      = 5
} rec_hdc_state_t;

typedef int (*rec_hdc_tx_cb_t)(const rec_hdc_pkt_hdr_t *hdr,
                               const uint8_t *payload, size_t payload_len,
                               void *user_ctx);

typedef struct {
    rec_hdc_state_t state;
    int verify_enabled;          /* 1 = verify signature/hash (optional toggle), 0 = skip */
    int block_mode;              /* 1 = sideload-host:<sz>:<blk>, 0 = linear stream */
    uint32_t local_id;
    uint32_t remote_id;
    uint64_t total_bytes;
    uint64_t received_bytes;
    uint32_t block_size;
    uint32_t total_blocks;
    uint32_t current_block;
    uint32_t progress_pct;       /* 0..100 */

    int out_fd;
    char stage_file_path[256];
    char last_error[160];
    char log_buf[HDC_LOG_BUF_CAP];
    size_t log_len;

    rec_hdc_tx_cb_t tx_cb;
    void *tx_user;
} rec_hdc_sideload_t;

uint32_t rec_hdc_payload_checksum(const uint8_t *data, size_t len);
void rec_hdc_pack_header(const rec_hdc_pkt_hdr_t *hdr, uint8_t out_raw[24]);
int rec_hdc_unpack_header(const uint8_t raw[24], rec_hdc_pkt_hdr_t *out_hdr);

int rec_hdc_sideload_init(rec_hdc_sideload_t *sl,
                          const char *stage_file_path,
                          int verify_enabled,
                          rec_hdc_tx_cb_t tx_cb,
                          void *tx_user);
void rec_hdc_sideload_close(rec_hdc_sideload_t *sl);
void rec_hdc_sideload_append_log(rec_hdc_sideload_t *sl, const char *line);

/* Process incoming HDC sideload / update frame from USB FunctionFS `ffs.hdc` */
int rec_hdc_sideload_feed_packet(rec_hdc_sideload_t *sl,
                                 const rec_hdc_pkt_hdr_t *hdr,
                                 const uint8_t *payload,
                                 size_t payload_len);

/* Build USB FunctionFS v2 descriptors for OpenHarmony `ffs.hdc` (`0xFF/0x50/0x01`) */
size_t rec_hdc_build_ffs_descriptors(uint8_t *out_buf, size_t cap);
size_t rec_hdc_build_ffs_strings(uint8_t *out_buf, size_t cap);

#endif

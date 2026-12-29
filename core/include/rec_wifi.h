/* SPDX-License-Identifier: Apache-2.0
 * rec_wifi.h - On-Demand Lazy MT6639 Wi-Fi + Zero-Dep RFC 2131 DHCPv4 +
 * Parallel Wireless HDC (`hdcd -t` TCP :5555) Engine for PaeoniaOS Recovery.
 *
 * Design redlines:
 *   1. OFF by default at boot -> 0ms cold-boot overhead, zero rescue risk.
 *   2. Dedicated background worker thread -> NEVER blocks 120fps LVGL UI.
 *   3. RAM-only credentials (`/tmp/rec_wifi/`, 0600) -> NEVER mounts `/data`.
 *   4. Independent `/bin/hdcd -t` with `librec_hdcd_tcp_shim.so` -> NEVER
 *      disconnects or disturbs wired USB `hdcd -u` / ACM rescue console.
 */
#ifndef PAEONIAOS_REC_WIFI_H
#define PAEONIAOS_REC_WIFI_H

#include <pthread.h>
#include <stddef.h>
#include <stdint.h>

#define REC_WIFI_MAX_APS        24
#define REC_WIFI_SSID_MAX       96
#define REC_WIFI_BSSID_MAX      20
#define REC_WIFI_PSK_MAX        96
#define REC_WIFI_TCP_HDC_PORT       5555
#define REC_WIFI_KMOD_DIR           "/rec_modules/wifi"
#define REC_WIFI_KMOD_FALLBACK_DIR  "/lib/modules/wifi"

typedef enum {
    REC_WIFI_SEC_OPEN  = 0,
    REC_WIFI_SEC_WPA2  = 1,
    REC_WIFI_SEC_WPA3  = 2
} rec_wifi_sec_t;

typedef enum {
    REC_WIFI_OFF           = 0,
    REC_WIFI_STARTING      = 1,
    REC_WIFI_SCANNING      = 2,
    REC_WIFI_READY         = 3,
    REC_WIFI_CONNECTING    = 4,
    REC_WIFI_OBTAINING_IP  = 5,
    REC_WIFI_CONNECTED     = 6,
    REC_WIFI_ERROR         = 7
} rec_wifi_state_t;

typedef enum {
    REC_WSTAT_NONE = 0,
    REC_WSTAT_OFF,
    REC_WSTAT_STARTING,
    REC_WSTAT_SCANNING,
    REC_WSTAT_SCANNING_FOUND,
    REC_WSTAT_READY,
    REC_WSTAT_FOUND_APS,
    REC_WSTAT_NONE_FOUND,
    REC_WSTAT_DISCONNECTED,
    REC_WSTAT_CONNECTING,
    REC_WSTAT_RETRYING,
    REC_WSTAT_OBTAINING_IP,
    REC_WSTAT_CONNECTED,
    REC_WSTAT_ERR_PASS_SHORT,
    REC_WSTAT_ERR_PASS_INVALID,
    REC_WSTAT_ERR_AUTH_FAIL,
    REC_WSTAT_ERR_DHCP_FAIL,
    REC_WSTAT_ERR_HW_FAIL,
    REC_WSTAT_ERR_CFG_FAIL,
    REC_WSTAT_ERR_SCAN_FAIL
} rec_wifi_status_code_t;

typedef struct {
    char ssid[REC_WIFI_SSID_MAX];         /* Decoded UTF-8 SSID for display */
    uint8_t raw_ssid[33];                 /* Raw SSID bytes for hex-encoding to wpa_supplicant */
    uint8_t raw_ssid_len;
    char bssid[REC_WIFI_BSSID_MAX];
    int32_t freq_mhz;                     /* e.g. 2412 / 5180 / 6155 */
    int32_t rssi_dbm;                     /* e.g. -52 */
    rec_wifi_sec_t sec;
    uint8_t connected;
} rec_wifi_ap_t;

typedef struct {
    rec_wifi_state_t state;
    int enabled;                          /* Master WLAN switch: 0=OFF, 1=ON */
    int wireless_hdc_enabled;             /* User toggle for TCP hdcd :5555 */
    int wireless_hdc_active;              /* 1 when hdcd -t is actively listening */
    uint16_t wireless_hdc_port;           /* 5555 */
    int pin_allowed;                      /* 1 when PIN unlocked or no PIN set */
    char connected_ssid[REC_WIFI_SSID_MAX];
    char connected_bssid[REC_WIFI_BSSID_MAX];
    char ip_addr[24];
    char gateway[24];
    char dns_addr[24];
    int32_t connected_freq_mhz;
    int32_t connected_rssi_dbm;
    int32_t connected_link_mbps;
    int32_t connected_bw_mhz;
    rec_wifi_status_code_t status_code;
    int32_t status_err;
    char status_msg[128];
    uint32_t ap_count;
    rec_wifi_ap_t aps[REC_WIFI_MAX_APS];
    uint32_t generation;
} rec_wifi_snapshot_t;

typedef enum {
    REC_WCMD_NONE = 0,
    REC_WCMD_ENABLE,
    REC_WCMD_DISABLE,
    REC_WCMD_SCAN,
    REC_WCMD_CONNECT,
    REC_WCMD_DISCONNECT,
    REC_WCMD_SYNC_HDC,
    REC_WCMD_SHUTDOWN
} rec_wifi_cmd_kind_t;

typedef struct {
    rec_wifi_cmd_kind_t kind;
    char ssid[REC_WIFI_SSID_MAX];
    uint8_t raw_ssid[33];
    uint8_t raw_ssid_len;
    char bssid[REC_WIFI_BSSID_MAX];
    char psk[REC_WIFI_PSK_MAX];
    rec_wifi_sec_t sec;
    int32_t freq_mhz;
} rec_wifi_cmd_t;

#define REC_WIFI_CMD_QUEUE_CAP 8

typedef struct {
    int initialized;
    int headless_sim;
    int kmods_loaded;
    int nvram_pushed;
    int precal_done;
    int uart_launcher_pid;
    int wpa_pid;
    int hdcd_tcp_pid;
    uint32_t last_seen_gen;

    pthread_t worker_thr;
    int worker_started;
    pthread_mutex_t mu;
    pthread_cond_t cv;

    rec_wifi_cmd_t q[REC_WIFI_CMD_QUEUE_CAP];
    int q_head;
    int q_tail;
    int q_count;

    rec_wifi_snapshot_t snap;
} rec_wifi_ctx_t;

int rec_wifi_init(rec_wifi_ctx_t *ctx, int headless_sim);
void rec_wifi_destroy(rec_wifi_ctx_t *ctx);

/* Non-blocking requests posted from the 120fps LVGL main loop */
void rec_wifi_request_enable(rec_wifi_ctx_t *ctx, int enable);
void rec_wifi_request_scan(rec_wifi_ctx_t *ctx);
void rec_wifi_request_connect(rec_wifi_ctx_t *ctx,
                              const rec_wifi_ap_t *ap,
                              const char *psk);
void rec_wifi_request_disconnect(rec_wifi_ctx_t *ctx);
void rec_wifi_set_wireless_hdc(rec_wifi_ctx_t *ctx, int enable);
void rec_wifi_set_pin_allowed(rec_wifi_ctx_t *ctx, int allowed);

/* Thread-safe polling snapshot for UI refresh (returns 1 if generation changed) */
int rec_wifi_poll_snapshot(rec_wifi_ctx_t *ctx, rec_wifi_snapshot_t *out);
void rec_wifi_get_snapshot(rec_wifi_ctx_t *ctx, rec_wifi_snapshot_t *out);

/* Pure deterministic helpers exposed for unit testing */
size_t rec_wifi_decode_wpa_ssid(const char *wpa_escaped,
                                uint8_t *out_raw, size_t raw_cap,
                                char *out_utf8, size_t utf8_cap);
void rec_wifi_encode_hex(const uint8_t *raw, size_t len, char *out_hex, size_t cap);
uint32_t rec_wifi_parse_scan_results(const char *raw_text,
                                     const char *connected_ssid,
                                     rec_wifi_ap_t *out_aps,
                                     uint32_t max_aps);
int rec_wifi_is_valid_bssid(const char *bssid);
int rec_wifi_pick_best_bssid(const char *raw_text,
                             const uint8_t *target_raw_ssid,
                             uint8_t target_raw_ssid_len,
                             rec_wifi_ap_t *out_best);
int rec_wifi_resolve_kmod_path(const char *root_prefix,
                               const char *ko_name,
                               char *out_path,
                               size_t out_cap);
int rec_wifi_dhcp4_parse_reply(const uint8_t *dhcp_pkt, size_t pkt_len,
                               uint32_t expected_xid,
                               uint8_t *out_msg_type,
                               uint32_t *out_yiaddr_be,
                               uint32_t *out_mask_be,
                               uint32_t *out_gw_be,
                               uint32_t *out_dns_be,
                               uint32_t *out_server_id_be);

#endif

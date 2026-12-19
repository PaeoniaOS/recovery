/* SPDX-License-Identifier: Apache-2.0
 * rec_wifi.c - On-Demand Lazy MT6639 Wi-Fi + Zero-Dep RFC 2131 DHCPv4 +
 * Parallel Wireless HDC (`hdcd -t` TCP :5555) Engine for PaeoniaOS Recovery.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "rec_wifi.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/if_ether.h>
#include <linux/if_packet.h>
#include <net/if.h>
#include <net/route.h>
#include <netinet/in.h>
#include <netinet/ip.h>
#include <netinet/udp.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mount.h>
#include <sys/socket.h>
#include <linux/genetlink.h>
#include <linux/netlink.h>
#include <linux/nl80211.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/sysmacros.h>
#include <sys/time.h>
#include <sys/types.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define REC_WIFI_RUN_DIR       "/tmp/rec_wifi"
#define REC_WIFI_CTRL_DIR      "/tmp/rec_wifi/ctrl"
#define REC_WIFI_CTRL_SOCK     "/tmp/rec_wifi/ctrl/wlan0"
#define REC_WIFI_WPA_CONF      "/tmp/rec_wifi/wpa.conf"
#define REC_WIFI_NVDATA_MNT    "/tmp/rec_wifi/nvdata_ro"
#ifndef REC_WIFI_KMOD_DIR
#define REC_WIFI_KMOD_DIR      "/rec_modules/wifi"
#endif
#ifndef REC_WIFI_KMOD_FALLBACK_DIR
#define REC_WIFI_KMOD_FALLBACK_DIR "/lib/modules/wifi"
#endif
#define REC_WIFI_FW_PATH       "/lib/firmware/wifi,/lib/firmware,"
#define REC_WIFI_IFACE         "wlan0"

#ifndef NLA_F_NESTED
#define NLA_F_NESTED           (1 << 15)
#endif
#ifndef NL80211_CMD_RELOAD_REGDB
#define NL80211_CMD_RELOAD_REGDB 123
#endif
#define REC_MTK_GOOGLE_OUI     0x001A11U
#define REC_MTK_SUBCMD_SET_CC  6U
#define REC_MTK_ATTR_COUNTRY   8U

static void msleep_u(uint32_t ms) {
    struct timespec ts;
    ts.tv_sec = (time_t)(ms / 1000U);
    ts.tv_nsec = (long)((ms % 1000U) * 1000000UL);
    (void)nanosleep(&ts, NULL);
}

static void ip_be_to_str(uint32_t ip_be, char *out, size_t cap) {
    if (!out || cap < 16U) return;
    struct in_addr a;
    a.s_addr = ip_be;
    if (!inet_ntop(AF_INET, &a, out, (socklen_t)cap)) {
        out[0] = '\0';
    }
}

static int hex_nibble(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return 10 + (c - 'a');
    if (c >= 'A' && c <= 'F') return 10 + (c - 'A');
    return -1;
}

size_t rec_wifi_decode_wpa_ssid(const char *wpa_escaped,
                                uint8_t *out_raw, size_t raw_cap,
                                char *out_utf8, size_t utf8_cap) {
    if (!wpa_escaped) {
        if (out_utf8 && utf8_cap > 0U) out_utf8[0] = '\0';
        return 0U;
    }
    size_t rlen = 0U;
    size_t ulen = 0U;
    const char *p = wpa_escaped;
    while (*p && *p != '\r' && *p != '\n') {
        uint8_t byte = (uint8_t)*p;
        if (*p == '\\' && p[1] != '\0') {
            if (p[1] == 'x' && p[2] && p[3]) {
                int hi = hex_nibble(p[2]);
                int lo = hex_nibble(p[3]);
                if (hi >= 0 && lo >= 0) {
                    byte = (uint8_t)((hi << 4) | lo);
                    p += 4;
                    goto store_byte;
                }
            } else if (p[1] == '\\' || p[1] == '"') {
                byte = (uint8_t)p[1];
                p += 2;
                goto store_byte;
            }
        }
        p++;
    store_byte:
        if (out_raw && rlen < raw_cap) {
            out_raw[rlen] = byte;
        }
        rlen++;
        if (out_utf8 && ulen + 1U < utf8_cap) {
            if (byte >= 0x20U || byte >= 0x80U) {
                out_utf8[ulen++] = (char)byte;
            }
        }
    }
    if (out_utf8 && utf8_cap > 0U) {
        out_utf8[ulen] = '\0';
    }
    return (out_raw && rlen > raw_cap) ? raw_cap : rlen;
}

void rec_wifi_encode_hex(const uint8_t *raw, size_t len, char *out_hex, size_t cap) {
    static const char kHex[] = "0123456789abcdef";
    if (!out_hex || cap == 0U) return;
    size_t pos = 0U;
    for (size_t i = 0; i < len && pos + 2U < cap; ++i) {
        out_hex[pos++] = kHex[(raw[i] >> 4) & 0x0FU];
        out_hex[pos++] = kHex[raw[i] & 0x0FU];
    }
    out_hex[pos] = '\0';
}

static int cmp_ap_rssi_desc(const void *a, const void *b) {
    const rec_wifi_ap_t *pa = (const rec_wifi_ap_t *)a;
    const rec_wifi_ap_t *pb = (const rec_wifi_ap_t *)b;
    if (pa->connected != pb->connected) return pb->connected - pa->connected;
    if (pa->rssi_dbm != pb->rssi_dbm) return (pb->rssi_dbm > pa->rssi_dbm) ? 1 : -1;
    return strcmp(pa->ssid, pb->ssid);
}

int rec_wifi_is_valid_bssid(const char *bssid) {
    if (!bssid || strlen(bssid) != 17U) return 0;
    int all_zero = 1;
    int all_ff = 1;
    for (size_t i = 0U; i < 17U; ++i) {
        if ((i % 3U) == 2U) {
            if (bssid[i] != ':') return 0;
        } else {
            int nib = hex_nibble(bssid[i]);
            if (nib < 0) return 0;
            if (nib != 0) all_zero = 0;
            if (nib != 15) all_ff = 0;
        }
    }
    return (!all_zero && !all_ff) ? 1 : 0;
}

static int32_t ap_band_bonus(int32_t freq_mhz, int32_t rssi_dbm) {
    /* Only grant band bonus when signal is usable (>= -75 dBm);
     * a weak far-away Mesh node must NEVER beat a strong nearby node. */
    if (rssi_dbm < -75) return 0;
    if (freq_mhz >= 5925) return 12; /* +6 over 5GHz, +12 over 2.4GHz */
    if (freq_mhz >= 5000) return 6;  /* +6 over 2.4GHz */
    return 0;
}

static int ap_is_better_bssid(const rec_wifi_ap_t *cand, const rec_wifi_ap_t *cur) {
    int32_t sc_cand = cand->rssi_dbm + ap_band_bonus(cand->freq_mhz, cand->rssi_dbm);
    int32_t sc_cur  = cur->rssi_dbm  + ap_band_bonus(cur->freq_mhz,  cur->rssi_dbm);
    if (sc_cand != sc_cur) return (sc_cand > sc_cur) ? 1 : 0;
    if (cand->freq_mhz != cur->freq_mhz) return (cand->freq_mhz > cur->freq_mhz) ? 1 : 0;
    if (cand->rssi_dbm != cur->rssi_dbm) return (cand->rssi_dbm > cur->rssi_dbm) ? 1 : 0;
    return (strcmp(cand->bssid, cur->bssid) < 0) ? 1 : 0;
}

static int parse_scan_line(const char *p, size_t llen, rec_wifi_ap_t *out_cand) {
    if (!p || !out_cand || llen <= 8U) return 0;
    char line[512];
    if (llen >= sizeof(line)) llen = sizeof(line) - 1U;
    memcpy(line, p, llen);
    line[llen] = '\0';
    while (llen > 0U && (line[llen - 1U] == '\r' || line[llen - 1U] == '\n')) {
        line[--llen] = '\0';
    }

    /* Format: bssid \t frequency \t signal_level \t flags \t ssid */
    char *t1 = strchr(line, '\t');
    char *t2 = t1 ? strchr(t1 + 1, '\t') : NULL;
    char *t3 = t2 ? strchr(t2 + 1, '\t') : NULL;
    char *t4 = t3 ? strchr(t3 + 1, '\t') : NULL;
    if (!t1 || !t2 || !t3 || !t4) return 0;

    *t1 = '\0'; *t2 = '\0'; *t3 = '\0'; *t4 = '\0';
    const char *bssid = line;
    int32_t freq = (int32_t)atoi(t1 + 1);
    int32_t rssi = (int32_t)atoi(t2 + 1);
    const char *flags = t3 + 1;
    const char *ssid_esc = t4 + 1;

    memset(out_cand, 0, sizeof(*out_cand));
    out_cand->raw_ssid_len = (uint8_t)rec_wifi_decode_wpa_ssid(
        ssid_esc, out_cand->raw_ssid, 32U, out_cand->ssid, sizeof(out_cand->ssid));
    if (out_cand->ssid[0] == '\0' || out_cand->raw_ssid_len == 0U) return 0;

    snprintf(out_cand->bssid, sizeof(out_cand->bssid), "%s", bssid);
    out_cand->freq_mhz = freq;
    out_cand->rssi_dbm = rssi;
    if (strstr(flags, "SAE")) {
        out_cand->sec = REC_WIFI_SEC_WPA3;
    } else if (strstr(flags, "WPA") || strstr(flags, "RSN") || strstr(flags, "WEP")) {
        out_cand->sec = REC_WIFI_SEC_WPA2;
    } else {
        out_cand->sec = REC_WIFI_SEC_OPEN;
    }
    return 1;
}

int rec_wifi_pick_best_bssid(const char *raw_text,
                             const uint8_t *target_raw_ssid,
                             uint8_t target_raw_ssid_len,
                             rec_wifi_ap_t *out_best) {
    if (!raw_text || !target_raw_ssid || target_raw_ssid_len == 0U || !out_best) return 0;
    int found = 0;
    rec_wifi_ap_t best;
    memset(&best, 0, sizeof(best));

    const char *p = raw_text;
    int line_no = 0;
    while (*p) {
        const char *nl = strchr(p, '\n');
        size_t llen = nl ? (size_t)(nl - p) : strlen(p);
        if (line_no > 0) {
            rec_wifi_ap_t cand;
            if (parse_scan_line(p, llen, &cand) &&
                cand.raw_ssid_len == target_raw_ssid_len &&
                memcmp(cand.raw_ssid, target_raw_ssid, target_raw_ssid_len) == 0 &&
                rec_wifi_is_valid_bssid(cand.bssid)) {
                if (!found || ap_is_better_bssid(&cand, &best)) {
                    best = cand;
                    found = 1;
                }
            }
        }
        line_no++;
        if (!nl) break;
        p = nl + 1;
    }
    if (found) *out_best = best;
    return found;
}

uint32_t rec_wifi_parse_scan_results(const char *raw_text,
                                     const char *connected_ssid,
                                     rec_wifi_ap_t *out_aps,
                                     uint32_t max_aps) {
    if (!raw_text || !out_aps || max_aps == 0U) return 0U;
    uint32_t count = 0U;
    const char *p = raw_text;
    int line_no = 0;

    while (*p) {
        const char *nl = strchr(p, '\n');
        size_t llen = nl ? (size_t)(nl - p) : strlen(p);
        if (line_no > 0) {
            rec_wifi_ap_t cand;
            if (parse_scan_line(p, llen, &cand)) {
                if (connected_ssid && connected_ssid[0] &&
                    strcmp(cand.ssid, connected_ssid) == 0) {
                    cand.connected = 1U;
                }

                /* Deduplicate by SSID using order-independent strongest-node scoring */
                int existing = -1;
                for (uint32_t i = 0; i < count; ++i) {
                    if (out_aps[i].raw_ssid_len == cand.raw_ssid_len &&
                        memcmp(out_aps[i].raw_ssid, cand.raw_ssid, cand.raw_ssid_len) == 0) {
                        existing = (int)i;
                        break;
                    }
                }
                if (existing >= 0) {
                    if (ap_is_better_bssid(&cand, &out_aps[existing])) {
                        out_aps[existing] = cand;
                    }
                } else if (count < max_aps) {
                    out_aps[count++] = cand;
                } else {
                    /* Replace weakest entry, preferring to preserve 6GHz APs */
                    int weak = -1;
                    for (uint32_t i = 0U; i < count; ++i) {
                        if (out_aps[i].connected) continue;
                        if (cand.freq_mhz >= 5925 && out_aps[i].freq_mhz >= 5925) continue;
                        if (out_aps[i].freq_mhz >= 5925 && cand.freq_mhz < 5925) continue;
                        if (weak < 0 || out_aps[i].rssi_dbm < out_aps[weak].rssi_dbm) {
                            weak = (int)i;
                        }
                    }
                    if (weak >= 0 && (cand.freq_mhz >= 5925 || cand.rssi_dbm > out_aps[weak].rssi_dbm)) {
                        out_aps[weak] = cand;
                    }
                }
            }
        }
        line_no++;
        if (!nl) break;
        p = nl + 1;
    }

    if (count > 1U) {
        qsort(out_aps, count, sizeof(rec_wifi_ap_t), cmp_ap_rssi_desc);
    }
    return count;
}

/* === Minimal RFC 2131 DHCPv4 Packet Builder & Parser (Zero External Dependencies) === */
typedef struct __attribute__((packed)) {
    uint8_t  op;
    uint8_t  htype;
    uint8_t  hlen;
    uint8_t  hops;
    uint32_t xid;
    uint16_t secs;
    uint16_t flags;
    uint32_t ciaddr;
    uint32_t yiaddr;
    uint32_t siaddr;
    uint32_t giaddr;
    uint8_t  chaddr[16];
    uint8_t  sname[64];
    uint8_t  file[128];
    uint32_t magic;
    uint8_t  options[308];
} dhcp4_msg_t;

#define DHCP4_MAGIC_BE 0x63825363U

int rec_wifi_dhcp4_parse_reply(const uint8_t *dhcp_pkt, size_t pkt_len,
                               uint32_t expected_xid,
                               uint8_t *out_msg_type,
                               uint32_t *out_yiaddr_be,
                               uint32_t *out_mask_be,
                               uint32_t *out_gw_be,
                               uint32_t *out_dns_be,
                               uint32_t *out_server_id_be) {
    if (!dhcp_pkt || pkt_len < 244U) return -1;
    const dhcp4_msg_t *m = (const dhcp4_msg_t *)dhcp_pkt;
    if (m->op != 2U) return -1;
    if (ntohl(m->xid) != expected_xid) return -1;
    if (ntohl(m->magic) != DHCP4_MAGIC_BE) return -1;

    uint8_t msg_type = 0U;
    uint32_t mask_be = htonl(0xFFFFFF00U);
    uint32_t gw_be = 0U;
    uint32_t dns_be = 0U;
    uint32_t srv_be = 0U;

    size_t off = offsetof(dhcp4_msg_t, options);
    while (off < pkt_len) {
        uint8_t code = dhcp_pkt[off++];
        if (code == 0U) continue;       /* PAD */
        if (code == 255U) break;        /* END */
        if (off >= pkt_len) break;
        uint8_t olen = dhcp_pkt[off++];
        if (off + olen > pkt_len) break;
        const uint8_t *val = dhcp_pkt + off;
        if (code == 53U && olen >= 1U) {
            msg_type = val[0];
        } else if (code == 1U && olen >= 4U) {
            memcpy(&mask_be, val, 4U);
        } else if (code == 3U && olen >= 4U) {
            memcpy(&gw_be, val, 4U);
        } else if (code == 6U && olen >= 4U) {
            memcpy(&dns_be, val, 4U);
        } else if (code == 54U && olen >= 4U) {
            memcpy(&srv_be, val, 4U);
        }
        off += olen;
    }

    if (msg_type == 0U) return -1;
    if (out_msg_type) *out_msg_type = msg_type;
    if (out_yiaddr_be) *out_yiaddr_be = m->yiaddr;
    if (out_mask_be) *out_mask_be = mask_be;
    if (out_gw_be) *out_gw_be = gw_be;
    if (out_dns_be) *out_dns_be = dns_be ? dns_be : gw_be;
    if (out_server_id_be) *out_server_id_be = srv_be ? srv_be : m->siaddr;
    return 0;
}

static uint16_t ip_checksum(const void *data, size_t len) {
    const uint8_t *b = (const uint8_t *)data;
    uint32_t sum = 0U;
    for (size_t i = 0; i + 1U < len; i += 2U) {
        sum += (uint32_t)(((uint16_t)b[i] << 8) | b[i + 1U]);
    }
    if (len & 1U) {
        sum += (uint32_t)((uint16_t)b[len - 1U] << 8);
    }
    while (sum >> 16) {
        sum = (sum & 0xFFFFU) + (sum >> 16);
    }
    return (uint16_t)(~sum);
}

static int dhcp4_send_raw(int raw_fd, int ifindex, const uint8_t mac[6],
                          uint32_t xid, uint8_t msg_type,
                          uint32_t req_ip_be, uint32_t srv_id_be) {
    uint8_t frame[sizeof(struct iphdr) + sizeof(struct udphdr) + sizeof(dhcp4_msg_t)];
    memset(frame, 0, sizeof(frame));

    struct iphdr *ip = (struct iphdr *)frame;
    struct udphdr *udp = (struct udphdr *)(frame + sizeof(struct iphdr));
    dhcp4_msg_t *d = (dhcp4_msg_t *)(frame + sizeof(struct iphdr) + sizeof(struct udphdr));

    d->op = 1U;
    d->htype = 1U;
    d->hlen = 6U;
    d->xid = htonl(xid);
    d->flags = htons(0x8000U); /* Broadcast reply flag */
    memcpy(d->chaddr, mac, 6U);
    d->magic = htonl(DHCP4_MAGIC_BE);

    size_t oi = 0U;
    d->options[oi++] = 53U; d->options[oi++] = 1U; d->options[oi++] = msg_type;
    d->options[oi++] = 61U; d->options[oi++] = 7U; d->options[oi++] = 1U;
    memcpy(&d->options[oi], mac, 6U); oi += 6U;
    if (msg_type == 3U && req_ip_be != 0U) {
        d->options[oi++] = 50U; d->options[oi++] = 4U;
        memcpy(&d->options[oi], &req_ip_be, 4U); oi += 4U;
    }
    if (msg_type == 3U && srv_id_be != 0U) {
        d->options[oi++] = 54U; d->options[oi++] = 4U;
        memcpy(&d->options[oi], &srv_id_be, 4U); oi += 4U;
    }
    /* Hostname */
    const char *hn = "paeoniaos-rec";
    size_t hlen = strlen(hn);
    d->options[oi++] = 12U; d->options[oi++] = (uint8_t)hlen;
    memcpy(&d->options[oi], hn, hlen); oi += hlen;
    /* Parameter Request List: subnet mask, router, DNS */
    d->options[oi++] = 55U; d->options[oi++] = 3U;
    d->options[oi++] = 1U; d->options[oi++] = 3U; d->options[oi++] = 6U;
    d->options[oi++] = 255U;

    size_t dhcp_len = offsetof(dhcp4_msg_t, options) + oi;
    if (dhcp_len < 300U) dhcp_len = 300U;
    size_t udp_len = sizeof(struct udphdr) + dhcp_len;
    size_t total_len = sizeof(struct iphdr) + udp_len;

    ip->ihl = 5U;
    ip->version = 4U;
    ip->ttl = 64U;
    ip->protocol = IPPROTO_UDP;
    ip->tot_len = htons((uint16_t)total_len);
    ip->saddr = 0U;
    ip->daddr = 0xFFFFFFFFU;
    ip->check = htons(ip_checksum(ip, sizeof(struct iphdr)));

    udp->source = htons(68U);
    udp->dest = htons(67U);
    udp->len = htons((uint16_t)udp_len);
    udp->check = 0U; /* Valid optional checksum in IPv4 UDP */

    struct sockaddr_ll dst;
    memset(&dst, 0, sizeof(dst));
    dst.sll_family = AF_PACKET;
    dst.sll_protocol = htons(ETH_P_IP);
    dst.sll_ifindex = ifindex;
    dst.sll_halen = 6U;
    memset(dst.sll_addr, 0xFF, 6U);

    ssize_t wr = sendto(raw_fd, frame, total_len, 0, (struct sockaddr *)&dst, sizeof(dst));
    return (wr == (ssize_t)total_len) ? 0 : -1;
}

static int apply_ipv4_config(const char *ifname, uint32_t ip_be, uint32_t mask_be,
                             uint32_t gw_be, uint32_t dns_be) {
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0) return -1;

    struct ifreq ifr;
    memset(&ifr, 0, sizeof(ifr));
    snprintf(ifr.ifr_name, IFNAMSIZ, "%s", ifname);
    struct sockaddr_in *sin = (struct sockaddr_in *)&ifr.ifr_addr;
    sin->sin_family = AF_INET;
    sin->sin_addr.s_addr = ip_be;
    int rc = ioctl(fd, SIOCSIFADDR, &ifr);

    if (rc == 0) {
        memset(&ifr, 0, sizeof(ifr));
        snprintf(ifr.ifr_name, IFNAMSIZ, "%s", ifname);
        sin = (struct sockaddr_in *)&ifr.ifr_netmask;
        sin->sin_family = AF_INET;
        sin->sin_addr.s_addr = mask_be;
        (void)ioctl(fd, SIOCSIFNETMASK, &ifr);

        if (gw_be != 0U) {
            struct rtentry rt;
            memset(&rt, 0, sizeof(rt));
            rt.rt_dst.sa_family = AF_INET;
            rt.rt_genmask.sa_family = AF_INET;
            struct sockaddr_in *gw = (struct sockaddr_in *)&rt.rt_gateway;
            gw->sin_family = AF_INET;
            gw->sin_addr.s_addr = gw_be;
            rt.rt_flags = RTF_UP | RTF_GATEWAY;
            rt.rt_dev = (char *)ifname;
            (void)ioctl(fd, SIOCDELRT, &rt);
            (void)ioctl(fd, SIOCADDRT, &rt);
        }
    }
    close(fd);

    if (rc == 0 && dns_be != 0U) {
        char dstr[24];
        ip_be_to_str(dns_be, dstr, sizeof(dstr));
        if (dstr[0]) {
            (void)mkdir("/etc", 0755);
            FILE *f = fopen("/etc/resolv.conf", "w");
            if (f) {
                fprintf(f, "nameserver %s\nnameserver 223.5.5.5\n", dstr);
                fclose(f);
            }
        }
    }
    return rc;
}

static int run_dhcp4_client(const char *ifname,
                            char *out_ip, size_t ip_cap,
                            char *out_gw, size_t gw_cap,
                            char *out_dns, size_t dns_cap) {
    int ifd = socket(AF_INET, SOCK_DGRAM, 0);
    if (ifd < 0) return -1;
    struct ifreq ifr;
    memset(&ifr, 0, sizeof(ifr));
    snprintf(ifr.ifr_name, IFNAMSIZ, "%s", ifname);
    if (ioctl(ifd, SIOCGIFHWADDR, &ifr) != 0) {
        close(ifd);
        return -1;
    }
    uint8_t mac[6];
    memcpy(mac, ifr.ifr_hwaddr.sa_data, 6U);
    if (ioctl(ifd, SIOCGIFINDEX, &ifr) != 0) {
        close(ifd);
        return -1;
    }
    int ifindex = ifr.ifr_ifindex;
    close(ifd);

    int rfd = socket(AF_PACKET, SOCK_DGRAM, htons(ETH_P_IP));
    if (rfd < 0) return -1;
    struct sockaddr_ll bind_ll;
    memset(&bind_ll, 0, sizeof(bind_ll));
    bind_ll.sll_family = AF_PACKET;
    bind_ll.sll_protocol = htons(ETH_P_IP);
    bind_ll.sll_ifindex = ifindex;
    if (bind(rfd, (struct sockaddr *)&bind_ll, sizeof(bind_ll)) != 0) {
        close(rfd);
        return -1;
    }

    uint32_t xid = (uint32_t)time(NULL) ^ ((uint32_t)mac[4] << 16) ^ ((uint32_t)mac[5] << 8) ^ 0x5A17U;
    int ufd = open("/dev/urandom", O_RDONLY);
    if (ufd >= 0) {
        (void)read(ufd, &xid, sizeof(xid));
        close(ufd);
    }

    uint32_t offer_ip = 0U, offer_mask = 0U, offer_gw = 0U, offer_dns = 0U, srv_id = 0U;
    int got_offer = 0;

    for (int attempt = 0; attempt < 3 && !got_offer; ++attempt) {
        if (dhcp4_send_raw(rfd, ifindex, mac, xid, 1U /* DISCOVER */, 0U, 0U) != 0) {
            msleep_u(300U);
            continue;
        }
        struct pollfd pfd = { .fd = rfd, .events = POLLIN, .revents = 0 };
        for (int wait_step = 0; wait_step < 12 && !got_offer; ++wait_step) {
            int pr = poll(&pfd, 1, 200);
            if (pr <= 0) continue;
            uint8_t pkt[1600];
            ssize_t n = recv(rfd, pkt, sizeof(pkt), 0);
            if (n < (ssize_t)(sizeof(struct iphdr) + sizeof(struct udphdr) + 244U)) continue;
            const struct iphdr *ip = (const struct iphdr *)pkt;
            if (ip->version != 4U || ip->protocol != IPPROTO_UDP) continue;
            size_t ip_hl = (size_t)ip->ihl * 4U;
            if (ip_hl < 20U || (size_t)n < ip_hl + sizeof(struct udphdr) + 244U) continue;
            const struct udphdr *udp = (const struct udphdr *)(pkt + ip_hl);
            if (ntohs(udp->dest) != 68U) continue;
            size_t dhcp_off = ip_hl + sizeof(struct udphdr);
            uint8_t mt = 0U;
            if (rec_wifi_dhcp4_parse_reply(pkt + dhcp_off, (size_t)n - dhcp_off, xid,
                                           &mt, &offer_ip, &offer_mask, &offer_gw, &offer_dns, &srv_id) == 0 &&
                mt == 2U /* OFFER */ && offer_ip != 0U) {
                got_offer = 1;
            }
        }
    }

    if (!got_offer) {
        close(rfd);
        return -1;
    }

    int got_ack = 0;
    uint32_t ack_ip = offer_ip, ack_mask = offer_mask, ack_gw = offer_gw, ack_dns = offer_dns;
    for (int attempt = 0; attempt < 3 && !got_ack; ++attempt) {
        if (dhcp4_send_raw(rfd, ifindex, mac, xid, 3U /* REQUEST */, offer_ip, srv_id) != 0) {
            msleep_u(250U);
            continue;
        }
        struct pollfd pfd = { .fd = rfd, .events = POLLIN, .revents = 0 };
        for (int wait_step = 0; wait_step < 12 && !got_ack; ++wait_step) {
            int pr = poll(&pfd, 1, 200);
            if (pr <= 0) continue;
            uint8_t pkt[1600];
            ssize_t n = recv(rfd, pkt, sizeof(pkt), 0);
            if (n < (ssize_t)(sizeof(struct iphdr) + sizeof(struct udphdr) + 244U)) continue;
            const struct iphdr *ip = (const struct iphdr *)pkt;
            if (ip->version != 4U || ip->protocol != IPPROTO_UDP) continue;
            size_t ip_hl = (size_t)ip->ihl * 4U;
            if (ip_hl < 20U || (size_t)n < ip_hl + sizeof(struct udphdr) + 244U) continue;
            const struct udphdr *udp = (const struct udphdr *)(pkt + ip_hl);
            if (ntohs(udp->dest) != 68U) continue;
            size_t dhcp_off = ip_hl + sizeof(struct udphdr);
            uint8_t mt = 0U;
            if (rec_wifi_dhcp4_parse_reply(pkt + dhcp_off, (size_t)n - dhcp_off, xid,
                                           &mt, &ack_ip, &ack_mask, &ack_gw, &ack_dns, NULL) == 0 &&
                mt == 5U /* ACK */ && ack_ip != 0U) {
                got_ack = 1;
            }
        }
    }
    close(rfd);

    if (!got_ack) return -1;
    if (apply_ipv4_config(ifname, ack_ip, ack_mask, ack_gw, ack_dns) != 0) return -1;

    ip_be_to_str(ack_ip, out_ip, ip_cap);
    ip_be_to_str(ack_gw, out_gw, gw_cap);
    ip_be_to_str(ack_dns, out_dns, dns_cap);
    return 0;
}

/* === Low-Level Real-Hardware Helpers (`headless_sim == 0`) === */
static int write_text_file(const char *path, const char *text) {
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (fd < 0) return -1;
    size_t len = strlen(text);
    ssize_t wr = write(fd, text, len);
    close(fd);
    return (wr == (ssize_t)len) ? 0 : -1;
}

static int write_sysfs_str(const char *path, const char *val) {
    int fd = open(path, O_WRONLY);
    if (fd < 0) return -1;
    ssize_t wr = write(fd, val, strlen(val));
    close(fd);
    return (wr > 0) ? 0 : -1;
}

static int ensure_chrdev_from_sysfs(const char *sysfs_dev_file, const char *dev_path) {
    struct stat st;
    if (stat(dev_path, &st) == 0 && S_ISCHR(st.st_mode)) return 0;
    FILE *f = fopen(sysfs_dev_file, "r");
    if (!f) return -1;
    unsigned maj = 0U, min = 0U;
    int ok = (fscanf(f, "%u:%u", &maj, &min) == 2);
    fclose(f);
    if (!ok || maj == 0U) return -1;
    (void)unlink(dev_path);
    if (mknod(dev_path, S_IFCHR | 0660, makedev(maj, min)) != 0) return -1;
    (void)chmod(dev_path, 0660);
    return 0;
}

static int is_mod_loaded(const char *ko_name) {
    char norm[96];
    size_t j = 0U;
    for (size_t i = 0; ko_name[i] && j + 1U < sizeof(norm); ++i) {
        if (strcmp(&ko_name[i], ".ko") == 0) break;
        norm[j++] = (ko_name[i] == '-') ? '_' : ko_name[i];
    }
    norm[j] = '\0';
    char sp[160];
    snprintf(sp, sizeof(sp), "/sys/module/%s", norm);
    struct stat st;
    return (stat(sp, &st) == 0 && S_ISDIR(st.st_mode)) ? 1 : 0;
}

int rec_wifi_resolve_kmod_path(const char *root_prefix,
                               const char *ko_name,
                               char *out_path,
                               size_t out_cap) {
    if (out_path && out_cap > 0U) out_path[0] = '\0';
    if (!ko_name || !ko_name[0] || !out_path || out_cap < 16U) return -1;
    if (strcmp(ko_name, ".") == 0 || strcmp(ko_name, "..") == 0 ||
        strchr(ko_name, '/') != NULL || strstr(ko_name, "..") != NULL) {
        return -1;
    }

    const char *pfx = "";
    size_t pfx_len = 0U;
    if (root_prefix && root_prefix[0] && strcmp(root_prefix, "/") != 0) {
        pfx = root_prefix;
        pfx_len = strlen(root_prefix);
        while (pfx_len > 0U && pfx[pfx_len - 1U] == '/') {
            pfx_len--;
        }
    }

    char primary_dir[384];
    int dn = snprintf(primary_dir, sizeof(primary_dir), "%.*s%s",
                      (int)pfx_len, pfx, REC_WIFI_KMOD_DIR);
    if (dn <= 0 || (size_t)dn >= sizeof(primary_dir)) return -1;

    struct stat st_dir;
    struct stat st_file;
    char cand[384];
    if (stat(primary_dir, &st_dir) == 0 && S_ISDIR(st_dir.st_mode)) {
        int fn = snprintf(cand, sizeof(cand), "%s/%s", primary_dir, ko_name);
        if (fn <= 0 || (size_t)fn >= sizeof(cand) || (size_t)fn >= out_cap) return -1;
        /* Use lstat() so symlinks cannot escape /rec_modules/wifi */
        if (lstat(cand, &st_file) == 0 && S_ISREG(st_file.st_mode)) {
            memcpy(out_path, cand, (size_t)fn + 1U);
            return 0;
        }
        return -1;
    }

    /* Read-only legacy fallback when /rec_modules/wifi does not exist */
    int fn = snprintf(cand, sizeof(cand), "%.*s%s/%s",
                      (int)pfx_len, pfx, REC_WIFI_KMOD_FALLBACK_DIR, ko_name);
    if (fn <= 0 || (size_t)fn >= sizeof(cand) || (size_t)fn >= out_cap) return -1;
    if (lstat(cand, &st_file) == 0 && S_ISREG(st_file.st_mode)) {
        memcpy(out_path, cand, (size_t)fn + 1U);
        return 0;
    }
    return -1;
}

static int insmod_lazy_ko(const char *ko_name, const char *params) {
    if (is_mod_loaded(ko_name)) return 0;
    char path[384];
    if (rec_wifi_resolve_kmod_path(NULL, ko_name, path, sizeof(path)) != 0) {
        return -1;
    }
    int fd = open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0) return -1;
#ifdef __NR_finit_module
    long rc = syscall(__NR_finit_module, fd, params ? params : "", 0);
    int err = (rc == 0) ? 0 : errno;
#else
    long rc = -1;
    int err = ENOSYS;
#endif
    close(fd);
    return (rc == 0 || err == EEXIST) ? 0 : -1;
}

static int iface_set_up(const char *ifname, int up) {
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0) return -1;
    struct ifreq ifr;
    memset(&ifr, 0, sizeof(ifr));
    snprintf(ifr.ifr_name, IFNAMSIZ, "%s", ifname);
    if (ioctl(fd, SIOCGIFFLAGS, &ifr) != 0) {
        close(fd);
        return -1;
    }
    if (up) ifr.ifr_flags |= IFF_UP;
    else    ifr.ifr_flags &= (short)(~IFF_UP);
    int rc = ioctl(fd, SIOCSIFFLAGS, &ifr);
    close(fd);
    return rc;
}

static void nl_put_attr(struct nlmsghdr *h, uint16_t type, const void *val, uint16_t sz) {
    struct nlattr *a = (struct nlattr *)((char *)h + NLMSG_ALIGN(h->nlmsg_len));
    a->nla_type = type;
    a->nla_len = (uint16_t)(NLA_HDRLEN + sz);
    if (sz > 0U && val) {
        memcpy((char *)a + NLA_HDRLEN, val, sz);
    }
    h->nlmsg_len = NLMSG_ALIGN(h->nlmsg_len) + NLA_ALIGN(a->nla_len);
}

static int nl_txn(int fd, struct nlmsghdr *h, uint8_t *rx, size_t rx_cap) {
    struct sockaddr_nl dst;
    memset(&dst, 0, sizeof(dst));
    dst.nl_family = AF_NETLINK;
    if (sendto(fd, h, h->nlmsg_len, 0, (struct sockaddr *)&dst, sizeof(dst)) < 0) {
        return -1;
    }
    ssize_t n = recv(fd, rx, rx_cap, 0);
    return (n > 0) ? (int)n : -1;
}

static void nl80211_apply_regdom_us_and_cam(const char *ifname) {
    uint32_t ifidx = if_nametoindex(ifname);
    if (ifidx == 0U) return;

    int fd = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_GENERIC);
    if (fd < 0) return;

    struct timeval tv = { .tv_sec = 0, .tv_usec = 450000 };
    (void)setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    struct sockaddr_nl sa;
    memset(&sa, 0, sizeof(sa));
    sa.nl_family = AF_NETLINK;
    if (bind(fd, (struct sockaddr *)&sa, sizeof(sa)) != 0) {
        close(fd);
        return;
    }

    uint8_t buf[256], rx[2048];
    memset(buf, 0, sizeof(buf));
    struct nlmsghdr *h = (struct nlmsghdr *)buf;
    struct genlmsghdr *g = (struct genlmsghdr *)(buf + NLMSG_HDRLEN);
    h->nlmsg_len = NLMSG_HDRLEN + GENL_HDRLEN;
    h->nlmsg_type = GENL_ID_CTRL;
    h->nlmsg_flags = NLM_F_REQUEST;
    h->nlmsg_seq = 1U;
    g->cmd = CTRL_CMD_GETFAMILY;
    g->version = 1U;
    nl_put_attr(h, CTRL_ATTR_FAMILY_NAME, "nl80211", 8U);

    int fam = -1;
    int n = nl_txn(fd, h, rx, sizeof(rx));
    if (n >= (int)(NLMSG_HDRLEN + GENL_HDRLEN)) {
        const struct nlmsghdr *rh = (const struct nlmsghdr *)rx;
        size_t off = NLMSG_HDRLEN + GENL_HDRLEN;
        while (off + NLA_HDRLEN <= rh->nlmsg_len && off + NLA_HDRLEN <= (size_t)n) {
            const struct nlattr *ra = (const struct nlattr *)(rx + off);
            if (ra->nla_len < NLA_HDRLEN) break;
            if ((ra->nla_type & NLA_TYPE_MASK) == CTRL_ATTR_FAMILY_ID &&
                ra->nla_len >= NLA_HDRLEN + 2U) {
                uint16_t fid = 0U;
                memcpy(&fid, (const char *)ra + NLA_HDRLEN, sizeof(fid));
                fam = (int)fid;
                break;
            }
            off += NLA_ALIGN(ra->nla_len);
        }
    }
    if (fam < 0) {
        close(fd);
        return;
    }

    /* 1. Ensure kernel cfg80211 global regulatory domain is US */
    memset(buf, 0, sizeof(buf));
    h->nlmsg_len = NLMSG_HDRLEN + GENL_HDRLEN;
    h->nlmsg_type = (uint16_t)fam;
    h->nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK;
    h->nlmsg_seq = 2U;
    g->cmd = NL80211_CMD_REQ_SET_REG;
    g->version = 1U;
    nl_put_attr(h, NL80211_ATTR_REG_ALPHA2, "US", 3U);
    (void)nl_txn(fd, h, rx, sizeof(rx));

    /* 2. MT6639 Google Vendor SET_COUNTRY_CODE ("US") -> wlanoidSetCountryCode +
     *    wlanUpdateChannelTable(): unlocks all 60 6GHz + 25 5GHz channels live! */
    uint8_t vdata[16];
    memset(vdata, 0, sizeof(vdata));
    struct nlattr *va = (struct nlattr *)vdata;
    va->nla_type = REC_MTK_ATTR_COUNTRY;
    va->nla_len = (uint16_t)(NLA_HDRLEN + 2U);
    vdata[NLA_HDRLEN + 0] = (uint8_t)'U';
    vdata[NLA_HDRLEN + 1] = (uint8_t)'S';

    uint32_t oui = REC_MTK_GOOGLE_OUI;
    uint32_t subcmd = REC_MTK_SUBCMD_SET_CC;
    memset(buf, 0, sizeof(buf));
    h->nlmsg_len = NLMSG_HDRLEN + GENL_HDRLEN;
    h->nlmsg_type = (uint16_t)fam;
    h->nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK;
    h->nlmsg_seq = 3U;
    g->cmd = NL80211_CMD_VENDOR;
    g->version = 1U;
    nl_put_attr(h, NL80211_ATTR_IFINDEX, &ifidx, sizeof(ifidx));
    nl_put_attr(h, NL80211_ATTR_VENDOR_ID, &oui, sizeof(oui));
    nl_put_attr(h, NL80211_ATTR_VENDOR_SUBCMD, &subcmd, sizeof(subcmd));
    nl_put_attr(h, (uint16_t)(NL80211_ATTR_VENDOR_DATA | NLA_F_NESTED),
                vdata, (uint16_t)NLA_ALIGN(va->nla_len));
    (void)nl_txn(fd, h, rx, sizeof(rx));

    /* 3. Disable Wi-Fi Power Save (CAM) for full-blood 5GHz/6GHz LAN throughput */
    uint32_t ps_off = NL80211_PS_DISABLED;
    memset(buf, 0, sizeof(buf));
    h->nlmsg_len = NLMSG_HDRLEN + GENL_HDRLEN;
    h->nlmsg_type = (uint16_t)fam;
    h->nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK;
    h->nlmsg_seq = 4U;
    g->cmd = NL80211_CMD_SET_POWER_SAVE;
    g->version = 1U;
    nl_put_attr(h, NL80211_ATTR_IFINDEX, &ifidx, sizeof(ifidx));
    nl_put_attr(h, NL80211_ATTR_PS_STATE, &ps_off, sizeof(ps_off));
    (void)nl_txn(fd, h, rx, sizeof(rx));

    close(fd);
}

static void kill_pid_clean(int *pid_ptr) {
    if (!pid_ptr || *pid_ptr <= 1) return;
    pid_t pid = (pid_t)(*pid_ptr);
    *pid_ptr = 0;
    (void)kill(pid, SIGTERM);
    for (int i = 0; i < 15; ++i) {
        int st = 0;
        pid_t r = waitpid(pid, &st, WNOHANG);
        if (r == pid || (r < 0 && errno == ECHILD)) return;
        msleep_u(30U);
    }
    (void)kill(pid, SIGKILL);
    (void)waitpid(pid, NULL, 0);
}

static int wpa_ctrl_cmd(const char *cmd, char *reply, size_t reply_cap, uint32_t timeout_ms) {
    if (!cmd || !reply || reply_cap < 4U) return -1;
    reply[0] = '\0';
    int fd = socket(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (fd < 0) return -1;

    struct sockaddr_un loc;
    memset(&loc, 0, sizeof(loc));
    loc.sun_family = AF_UNIX;
    static unsigned s_seq = 0U;
    s_seq++;
    snprintf(loc.sun_path, sizeof(loc.sun_path),
             REC_WIFI_RUN_DIR "/cli_%d_%u", (int)getpid(), s_seq);
    (void)unlink(loc.sun_path);
    if (bind(fd, (struct sockaddr *)&loc, sizeof(loc)) != 0) {
        close(fd);
        return -1;
    }

    struct sockaddr_un dst;
    memset(&dst, 0, sizeof(dst));
    dst.sun_family = AF_UNIX;
    snprintf(dst.sun_path, sizeof(dst.sun_path), "%s", REC_WIFI_CTRL_SOCK);
    if (connect(fd, (struct sockaddr *)&dst, sizeof(dst)) != 0) {
        close(fd);
        (void)unlink(loc.sun_path);
        return -1;
    }

    if (send(fd, cmd, strlen(cmd), 0) < 0) {
        close(fd);
        (void)unlink(loc.sun_path);
        return -1;
    }

    struct pollfd pfd = { .fd = fd, .events = POLLIN, .revents = 0 };
    int pr = poll(&pfd, 1, (int)timeout_ms);
    int ret = -1;
    if (pr > 0 && (pfd.revents & POLLIN)) {
        ssize_t n = recv(fd, reply, reply_cap - 1U, 0);
        if (n >= 0) {
            reply[n] = '\0';
            ret = (int)n;
        }
    }
    close(fd);
    (void)unlink(loc.sun_path);
    return ret;
}

static int hw_spawn_hdcd_tcp(rec_wifi_ctx_t *ctx) {
    if (ctx->hdcd_tcp_pid > 1) return 0;
    if (ctx->headless_sim) {
        ctx->hdcd_tcp_pid = 9999;
        return 0;
    }
    pid_t pid = fork();
    if (pid < 0) return -1;
    if (pid == 0) {
        int lfd = open("/tmp/hdcd_tcp.log", O_WRONLY | O_CREAT | O_TRUNC, 0644);
        if (lfd >= 0) {
            (void)dup2(lfd, STDOUT_FILENO);
            (void)dup2(lfd, STDERR_FILENO);
            if (lfd > 2) close(lfd);
        }
        (void)setenv("LD_PRELOAD", "/lib64/librec_hdcd_tcp_shim.so", 1);
        (void)setenv("LD_LIBRARY_PATH",
                     "/lib64:/lib64/platformsdk:/lib64/chipset-sdk:/lib64/chipset-sdk-sp:/lib64/ndk:/lib", 1);
        char *const argv[] = { "/bin/hdcd", "-t", NULL };
        execv("/bin/hdcd", argv);
        _exit(127);
    }
    ctx->hdcd_tcp_pid = (int)pid;
    return 0;
}

static void sync_wireless_hdc_locked_transition(rec_wifi_ctx_t *ctx) {
    pthread_mutex_lock(&ctx->mu);
    int want = (ctx->snap.state == REC_WIFI_CONNECTED &&
                ctx->snap.wireless_hdc_enabled &&
                ctx->snap.pin_allowed) ? 1 : 0;
    int cur = ctx->snap.wireless_hdc_active;
    pthread_mutex_unlock(&ctx->mu);

    if (want && !cur) {
        if (hw_spawn_hdcd_tcp(ctx) == 0) {
            pthread_mutex_lock(&ctx->mu);
            ctx->snap.wireless_hdc_active = 1;
            ctx->snap.wireless_hdc_port = REC_WIFI_TCP_HDC_PORT;
            ctx->snap.generation++;
            pthread_mutex_unlock(&ctx->mu);
        }
    } else if (!want && cur) {
        if (!ctx->headless_sim) {
            kill_pid_clean(&ctx->hdcd_tcp_pid);
        } else {
            ctx->hdcd_tcp_pid = 0;
        }
        pthread_mutex_lock(&ctx->mu);
        ctx->snap.wireless_hdc_active = 0;
        ctx->snap.generation++;
        pthread_mutex_unlock(&ctx->mu);
    }
}

static void set_snap_state(rec_wifi_ctx_t *ctx, rec_wifi_state_t st,
                           rec_wifi_status_code_t code, int32_t err_code,
                           const char *msg) {
    pthread_mutex_lock(&ctx->mu);
    ctx->snap.state = st;
    ctx->snap.status_code = code;
    ctx->snap.status_err = err_code;
    if (msg) snprintf(ctx->snap.status_msg, sizeof(ctx->snap.status_msg), "%s", msg);
    ctx->snap.generation++;
    pthread_mutex_unlock(&ctx->mu);
}

static int hw_bringup_mt6639(rec_wifi_ctx_t *ctx) {
    (void)mkdir(REC_WIFI_RUN_DIR, 0700);
    (void)mkdir(REC_WIFI_CTRL_DIR, 0700);

    if (!ctx->kmods_loaded) {
        (void)write_sysfs_str("/sys/module/firmware_class/parameters/path", REC_WIFI_FW_PATH);

        static const struct {
            const char *ko;
            const char *args;
        } kLazyMods[] = {
            { "dwc_pcie_pmu.ko",           "" },
            { "pcie_xring.ko",             "" },
            { "shub_conn_ipc_if.ko",       "" },
            { "rfkill.ko",                 "default_state=1" },
            { "cfg80211.ko",               "ieee80211_regdom=US" },
            { "bluetooth.ko",              "" },
            { "connfem.ko",                "" },
            { "conninfra.ko",              "" },
            { "btmtk_uart_unify.ko",       "" },
            { "wlan_page_pool.ko",         "" },
            { "wmt_chrdev_wifi_connac3.ko","" },
            { "wlan_drv_gen4m_eap_6639.ko","" }
        };
        for (size_t i = 0; i < sizeof(kLazyMods) / sizeof(kLazyMods[0]); ++i) {
            if (insmod_lazy_ko(kLazyMods[i].ko, kLazyMods[i].args) != 0) {
                return -1;
            }
        }
        ctx->kmods_loaded = 1;
    }

    if (ensure_chrdev_from_sysfs("/sys/class/wmtWifi/wmtWifi/dev", "/dev/wmtWifi") != 0) {
        return -2;
    }
    (void)ensure_chrdev_from_sysfs("/sys/class/tty/ttyXR0/dev", "/dev/ttyXR0");

    /* Start MT6639 UART launcher once per boot so connv3 pre_cal completes cleanly */
    if (ctx->uart_launcher_pid <= 1) {
        pid_t upid = fork();
        if (upid == 0) {
            int lfd = open(REC_WIFI_RUN_DIR "/uart_launcher.log", O_WRONLY | O_CREAT | O_TRUNC, 0644);
            if (lfd >= 0) {
                (void)dup2(lfd, STDOUT_FILENO);
                (void)dup2(lfd, STDERR_FILENO);
                if (lfd > 2) close(lfd);
            }
            char *const argv[] = { "/bin/dijun_uart_launcher", "-f", "3", "-p", "/dev/ttyXR0", NULL };
            execv("/bin/dijun_uart_launcher", argv);
            _exit(127);
        }
        if (upid > 0) ctx->uart_launcher_pid = (int)upid;
        for (int i = 0; i < 20; ++i) {
            struct stat st;
            if (stat("/sys/class/stpbt/stpbt/dev", &st) == 0) break;
            msleep_u(150U);
        }
    }

    /* Push device-specific Wi-Fi calibration NVRAM once via transient RO noload mount */
    if (!ctx->nvram_pushed) {
        (void)mkdir(REC_WIFI_NVDATA_MNT, 0700);
        int mrc = mount("/dev/block/by-name/nvdata", REC_WIFI_NVDATA_MNT, "ext4", MS_RDONLY, "noload");
        if (mrc == 0) {
            pid_t npid = fork();
            if (npid == 0) {
                char *const argv[] = {
                    "/bin/wmt_nvram_push",
                    REC_WIFI_NVDATA_MNT "/APCFG/APRDEB/WIFI",
                    "/dev/wmtWifi",
                    NULL
                };
                execv("/bin/wmt_nvram_push", argv);
                _exit(127);
            }
            if (npid > 0) (void)waitpid(npid, NULL, 0);
            (void)umount(REC_WIFI_NVDATA_MNT);
        }
        ctx->nvram_pushed = 1;
    }

    /* Power on MT6639 WLAN; retry while initial one-time pre_cal finishes (~3s) */
    int wlan_up_ok = 0;
    for (int attempt = 0; attempt < 8; ++attempt) {
        (void)write_sysfs_str("/dev/wmtWifi", "1");
        msleep_u(attempt == 0 && !ctx->precal_done ? 2200U : 450U);
        if (iface_set_up(REC_WIFI_IFACE, 1) == 0) {
            wlan_up_ok = 1;
            ctx->precal_done = 1;
            break;
        }
        msleep_u(600U);
    }
    if (!wlan_up_ok) return -3;

    /* Unlock full US 6GHz (60ch) + 5GHz (25ch) + CAM BEFORE wpa_supplicant caches wiphy bands */
    nl80211_apply_regdom_us_and_cam(REC_WIFI_IFACE);
    msleep_u(150U);

    /* Start standalone static wpa_supplicant */
    if (ctx->wpa_pid <= 1) {
        (void)unlink(REC_WIFI_CTRL_SOCK);
        const char *wcfg =
            "ctrl_interface=" REC_WIFI_CTRL_DIR "\n"
            "country=US\n"
            "sae_pwe=2\n"
            "pmf=1\n"
            "update_config=0\n";
        (void)write_text_file(REC_WIFI_WPA_CONF, wcfg);

        pid_t wpid = fork();
        if (wpid < 0) return -4;
        if (wpid == 0) {
            int lfd = open(REC_WIFI_RUN_DIR "/wpa.log", O_WRONLY | O_CREAT | O_TRUNC, 0644);
            if (lfd >= 0) {
                (void)dup2(lfd, STDOUT_FILENO);
                (void)dup2(lfd, STDERR_FILENO);
                if (lfd > 2) close(lfd);
            }
            char *const argv[] = {
                "/bin/wpa_supplicant", "-i", REC_WIFI_IFACE, "-D", "nl80211",
                "-c", REC_WIFI_WPA_CONF, NULL
            };
            execv("/bin/wpa_supplicant", argv);
            _exit(127);
        }
        ctx->wpa_pid = (int)wpid;

        char rep[64];
        int pong = 0;
        for (int i = 0; i < 20; ++i) {
            if (wpa_ctrl_cmd("PING", rep, sizeof(rep), 200U) > 0 && strstr(rep, "PONG")) {
                pong = 1;
                break;
            }
            msleep_u(150U);
        }
        if (!pong) return -5;
    }
    return 0;
}

static const char kRecWifiSimScan[] =
    "bssid / frequency / signal level / flags / ssid\n"
    "aa:bb:cc:dd:ee:01\t5180\t-46\t[WPA2-PSK+SAE-CCMP][ESS]\tPaeoniaOS-5G\n"
    "aa:bb:cc:dd:ee:99\t6855\t-89\t[WPA2-SAE-CCMP][ESS]\tLab-WiFi7-6G\n"
    "aa:bb:cc:dd:ee:02\t6155\t-54\t[WPA2-SAE-CCMP][ESS]\tLab-WiFi7-6G\n"
    "aa:bb:cc:dd:ee:03\t2437\t-64\t[ESS]\tGuest-Open\n"
    "aa:bb:cc:dd:ee:04\t5745\t-71\t[WPA2-PSK-CCMP][ESS]\t\\xe5\\xb7\\xa5\\xe4\\xbd\\x9c\\xe5\\xae\\xa4WiFi\n";

static void hw_do_scan(rec_wifi_ctx_t *ctx) {
    set_snap_state(ctx, REC_WIFI_SCANNING, REC_WSTAT_SCANNING, 0, "正在搜索可用网络...");
    if (ctx->headless_sim) {
        pthread_mutex_lock(&ctx->mu);
        ctx->snap.ap_count = rec_wifi_parse_scan_results(
            kRecWifiSimScan, ctx->snap.connected_ssid, ctx->snap.aps, REC_WIFI_MAX_APS);
        ctx->snap.state = ctx->snap.connected_ssid[0] ? REC_WIFI_CONNECTED : REC_WIFI_READY;
        ctx->snap.status_code = ctx->snap.ap_count > 0U ? REC_WSTAT_FOUND_APS : REC_WSTAT_NONE_FOUND;
        ctx->snap.status_err = 0;
        if (ctx->snap.ap_count > 0U) {
            snprintf(ctx->snap.status_msg, sizeof(ctx->snap.status_msg),
                     "已发现 %u 个可用网络", ctx->snap.ap_count);
        } else {
            snprintf(ctx->snap.status_msg, sizeof(ctx->snap.status_msg), "未发现可用网络");
        }
        ctx->snap.generation++;
        pthread_mutex_unlock(&ctx->mu);
        return;
    }

    char *rep = (char *)malloc(16384U);
    if (!rep) {
        set_snap_state(ctx, REC_WIFI_READY, REC_WSTAT_ERR_SCAN_FAIL, 0, "搜索失败，请重试");
        return;
    }
    int sc = wpa_ctrl_cmd("SCAN TYPE=ONLY", rep, 16384U, 1000U);
    if (sc <= 0 || !strstr(rep, "OK")) {
        (void)wpa_ctrl_cmd("SCAN", rep, 16384U, 1000U);
    }

    /* Tri-band scan (2.4G + 5G + RNR 6GHz pass-2) takes ~4.5-5.2s on MT6639.
     * Always complete all 3 collection passes so multi-node 6GHz Mesh siblings
     * discovered late in pass-2 are NEVER skipped by an early break. */
    static const uint32_t kDelaysMs[3] = { 2000U, 1800U, 1600U };
    for (int pass = 0; pass < 3; ++pass) {
        msleep_u(kDelaysMs[pass]);
        int n = wpa_ctrl_cmd("SCAN_RESULTS", rep, 16384U, 1500U);
        pthread_mutex_lock(&ctx->mu);
        if (n > 0) {
            ctx->snap.ap_count = rec_wifi_parse_scan_results(
                rep, ctx->snap.connected_ssid, ctx->snap.aps, REC_WIFI_MAX_APS);
        }
        if (pass < 2) {
            ctx->snap.status_code = ctx->snap.ap_count > 0U ? REC_WSTAT_SCANNING_FOUND : REC_WSTAT_SCANNING;
            ctx->snap.status_err = 0;
            if (ctx->snap.ap_count > 0U) {
                snprintf(ctx->snap.status_msg, sizeof(ctx->snap.status_msg),
                         "正在搜索可用网络 (%u)...", ctx->snap.ap_count);
            } else {
                snprintf(ctx->snap.status_msg, sizeof(ctx->snap.status_msg),
                         "正在搜索可用网络...");
            }
            ctx->snap.generation++;
        }
        pthread_mutex_unlock(&ctx->mu);
    }
    free(rep);

    pthread_mutex_lock(&ctx->mu);
    ctx->snap.state = ctx->snap.connected_ssid[0] ? REC_WIFI_CONNECTED : REC_WIFI_READY;
    ctx->snap.status_code = ctx->snap.ap_count > 0U ? REC_WSTAT_FOUND_APS : REC_WSTAT_NONE_FOUND;
    ctx->snap.status_err = 0;
    if (ctx->snap.ap_count > 0U) {
        snprintf(ctx->snap.status_msg, sizeof(ctx->snap.status_msg),
                 "已发现 %u 个可用网络", ctx->snap.ap_count);
    } else {
        snprintf(ctx->snap.status_msg, sizeof(ctx->snap.status_msg), "未发现可用网络");
    }
    ctx->snap.generation++;
    pthread_mutex_unlock(&ctx->mu);
}

static void hw_do_disconnect(rec_wifi_ctx_t *ctx) {
    if (!ctx->headless_sim && ctx->wpa_pid > 1) {
        char rep[128];
        (void)wpa_ctrl_cmd("DISCONNECT", rep, sizeof(rep), 500U);
        (void)wpa_ctrl_cmd("REMOVE_NETWORK all", rep, sizeof(rep), 500U);
    }
    pthread_mutex_lock(&ctx->mu);
    ctx->snap.connected_ssid[0] = '\0';
    ctx->snap.connected_bssid[0] = '\0';
    ctx->snap.ip_addr[0] = '\0';
    ctx->snap.gateway[0] = '\0';
    ctx->snap.dns_addr[0] = '\0';
    ctx->snap.connected_freq_mhz = 0;
    ctx->snap.connected_rssi_dbm = 0;
    ctx->snap.connected_link_mbps = 0;
    ctx->snap.connected_bw_mhz = 0;
    for (uint32_t i = 0; i < ctx->snap.ap_count; ++i) ctx->snap.aps[i].connected = 0U;
    if (ctx->snap.enabled) {
        ctx->snap.state = REC_WIFI_READY;
        ctx->snap.status_code = REC_WSTAT_DISCONNECTED;
        ctx->snap.status_err = 0;
        snprintf(ctx->snap.status_msg, sizeof(ctx->snap.status_msg), "已断开连接");
    }
    ctx->snap.generation++;
    pthread_mutex_unlock(&ctx->mu);
    sync_wireless_hdc_locked_transition(ctx);
}

static void hw_do_disable(rec_wifi_ctx_t *ctx) {
    if (!ctx->headless_sim) {
        kill_pid_clean(&ctx->hdcd_tcp_pid);
        kill_pid_clean(&ctx->wpa_pid);
        (void)unlink(REC_WIFI_CTRL_SOCK);
        (void)unlink(REC_WIFI_WPA_CONF);
        (void)iface_set_up(REC_WIFI_IFACE, 0);
        (void)write_sysfs_str("/dev/wmtWifi", "0");
    } else {
        ctx->hdcd_tcp_pid = 0;
        ctx->wpa_pid = 0;
    }

    pthread_mutex_lock(&ctx->mu);
    ctx->snap.enabled = 0;
    ctx->snap.state = REC_WIFI_OFF;
    ctx->snap.wireless_hdc_active = 0;
    ctx->snap.connected_ssid[0] = '\0';
    ctx->snap.connected_bssid[0] = '\0';
    ctx->snap.ip_addr[0] = '\0';
    ctx->snap.gateway[0] = '\0';
    ctx->snap.dns_addr[0] = '\0';
    ctx->snap.connected_freq_mhz = 0;
    ctx->snap.connected_rssi_dbm = 0;
    ctx->snap.connected_link_mbps = 0;
    ctx->snap.connected_bw_mhz = 0;
    ctx->snap.ap_count = 0U;
    ctx->snap.status_code = REC_WSTAT_OFF;
    ctx->snap.status_err = 0;
    snprintf(ctx->snap.status_msg, sizeof(ctx->snap.status_msg), "WLAN 已关闭");
    ctx->snap.generation++;
    pthread_mutex_unlock(&ctx->mu);
}

static void hw_do_connect(rec_wifi_ctx_t *ctx, const rec_wifi_cmd_t *cmd) {
    set_snap_state(ctx, REC_WIFI_CONNECTING, REC_WSTAT_CONNECTING, 0, "正在连接...");

    if (ctx->headless_sim) {
        if (cmd->sec != REC_WIFI_SEC_OPEN && strlen(cmd->psk) < 8U) {
            set_snap_state(ctx, REC_WIFI_ERROR, REC_WSTAT_ERR_PASS_SHORT, 0, "密码至少需要 8 位字符");
            return;
        }
        rec_wifi_ap_t best_sim;
        int has_best = rec_wifi_pick_best_bssid(
            kRecWifiSimScan, cmd->raw_ssid, cmd->raw_ssid_len, &best_sim);
        pthread_mutex_lock(&ctx->mu);
        snprintf(ctx->snap.connected_ssid, sizeof(ctx->snap.connected_ssid), "%s", cmd->ssid);
        snprintf(ctx->snap.connected_bssid, sizeof(ctx->snap.connected_bssid), "%s",
                 has_best ? best_sim.bssid
                          : (rec_wifi_is_valid_bssid(cmd->bssid) ? cmd->bssid : ""));
        snprintf(ctx->snap.ip_addr, sizeof(ctx->snap.ip_addr), "192.168.1.168");
        snprintf(ctx->snap.gateway, sizeof(ctx->snap.gateway), "192.168.1.1");
        snprintf(ctx->snap.dns_addr, sizeof(ctx->snap.dns_addr), "192.168.1.1");
        int32_t sim_freq = has_best ? best_sim.freq_mhz
                                    : ((cmd->freq_mhz > 0) ? cmd->freq_mhz : 5180);
        ctx->snap.connected_freq_mhz = sim_freq;
        ctx->snap.connected_rssi_dbm = has_best ? best_sim.rssi_dbm
                                                : ((sim_freq >= 5925) ? -42 : -46);
        ctx->snap.connected_bw_mhz = (sim_freq >= 5925) ? 320 : 160;
        ctx->snap.connected_link_mbps = (sim_freq >= 5925) ? 5764 : 2882;
        for (uint32_t i = 0; i < ctx->snap.ap_count; ++i) {
            ctx->snap.aps[i].connected = (strcmp(ctx->snap.aps[i].ssid, cmd->ssid) == 0) ? 1U : 0U;
        }
        ctx->snap.state = REC_WIFI_CONNECTED;
        ctx->snap.status_code = REC_WSTAT_CONNECTED;
        ctx->snap.status_err = 0;
        snprintf(ctx->snap.status_msg, sizeof(ctx->snap.status_msg), "已连接");
        ctx->snap.generation++;
        pthread_mutex_unlock(&ctx->mu);
        sync_wireless_hdc_locked_transition(ctx);
        return;
    }

    if (cmd->sec != REC_WIFI_SEC_OPEN && strlen(cmd->psk) < 8U) {
        set_snap_state(ctx, REC_WIFI_ERROR, REC_WSTAT_ERR_PASS_SHORT, 0, "密码至少需要 8 位字符");
        return;
    }

    /* Pick freshest strongest BSSID for same-SSID multi-node Mesh right before connect */
    char target_bssid[REC_WIFI_BSSID_MAX];
    target_bssid[0] = '\0';
    int32_t target_freq = cmd->freq_mhz;
    rec_wifi_sec_t target_sec = cmd->sec;
    if (rec_wifi_is_valid_bssid(cmd->bssid)) {
        snprintf(target_bssid, sizeof(target_bssid), "%s", cmd->bssid);
    }
    char *scan_buf = (char *)malloc(16384U);
    if (scan_buf) {
        int sn = wpa_ctrl_cmd("SCAN_RESULTS", scan_buf, 16384U, 1000U);
        if (sn > 0) {
            rec_wifi_ap_t best_ap;
            if (rec_wifi_pick_best_bssid(scan_buf, cmd->raw_ssid, cmd->raw_ssid_len, &best_ap)) {
                snprintf(target_bssid, sizeof(target_bssid), "%s", best_ap.bssid);
                target_freq = best_ap.freq_mhz;
                target_sec = best_ap.sec;
            }
        }
        free(scan_buf);
    }

    char rep[512];
    (void)wpa_ctrl_cmd("DISCONNECT", rep, sizeof(rep), 500U);
    (void)wpa_ctrl_cmd("REMOVE_NETWORK all", rep, sizeof(rep), 500U);
    if (wpa_ctrl_cmd("ADD_NETWORK", rep, sizeof(rep), 800U) <= 0) {
        set_snap_state(ctx, REC_WIFI_ERROR, REC_WSTAT_ERR_CFG_FAIL, 0, "网络配置失败");
        return;
    }
    int net_id = atoi(rep);

    char hex_ssid[80];
    rec_wifi_encode_hex(cmd->raw_ssid, cmd->raw_ssid_len, hex_ssid, sizeof(hex_ssid));
    char cbuf[320];
    snprintf(cbuf, sizeof(cbuf), "SET_NETWORK %d ssid %s", net_id, hex_ssid);
    if (wpa_ctrl_cmd(cbuf, rep, sizeof(rep), 800U) <= 0 || !strstr(rep, "OK")) {
        set_snap_state(ctx, REC_WIFI_ERROR, REC_WSTAT_ERR_CFG_FAIL, 0, "网络配置失败");
        return;
    }

    snprintf(cbuf, sizeof(cbuf), "SET_NETWORK %d scan_ssid 1", net_id);
    (void)wpa_ctrl_cmd(cbuf, rep, sizeof(rep), 500U);

    int bssid_locked = 0;
    if (rec_wifi_is_valid_bssid(target_bssid)) {
        snprintf(cbuf, sizeof(cbuf), "SET_NETWORK %d bssid %s", net_id, target_bssid);
        if (wpa_ctrl_cmd(cbuf, rep, sizeof(rep), 500U) > 0 && strstr(rep, "OK")) {
            bssid_locked = 1;
            set_snap_state(ctx, REC_WIFI_CONNECTING, REC_WSTAT_CONNECTING, 0, "正在连接...");
        }
    }

    if (target_sec == REC_WIFI_SEC_OPEN || cmd->psk[0] == '\0') {
        snprintf(cbuf, sizeof(cbuf), "SET_NETWORK %d key_mgmt NONE", net_id);
        (void)wpa_ctrl_cmd(cbuf, rep, sizeof(rep), 500U);
    } else {
        if (target_freq >= 5925) {
            /* Wi-Fi 6E/7 6GHz mandates pure WPA3-SAE + PMF required (ieee80211w=2) */
            snprintf(cbuf, sizeof(cbuf), "SET_NETWORK %d key_mgmt SAE", net_id);
            (void)wpa_ctrl_cmd(cbuf, rep, sizeof(rep), 500U);
            snprintf(cbuf, sizeof(cbuf), "SET_NETWORK %d ieee80211w 2", net_id);
            (void)wpa_ctrl_cmd(cbuf, rep, sizeof(rep), 500U);
        } else if (target_sec == REC_WIFI_SEC_WPA3) {
            snprintf(cbuf, sizeof(cbuf), "SET_NETWORK %d key_mgmt SAE WPA-PSK", net_id);
            (void)wpa_ctrl_cmd(cbuf, rep, sizeof(rep), 500U);
            snprintf(cbuf, sizeof(cbuf), "SET_NETWORK %d ieee80211w 1", net_id);
            (void)wpa_ctrl_cmd(cbuf, rep, sizeof(rep), 500U);
        } else {
            snprintf(cbuf, sizeof(cbuf), "SET_NETWORK %d key_mgmt WPA-PSK", net_id);
            (void)wpa_ctrl_cmd(cbuf, rep, sizeof(rep), 500U);
            snprintf(cbuf, sizeof(cbuf), "SET_NETWORK %d ieee80211w 0", net_id);
            (void)wpa_ctrl_cmd(cbuf, rep, sizeof(rep), 500U);
        }
        /* Escape quotes/backslashes in passphrase */
        char esc_psk[200];
        size_t ep = 0U;
        for (size_t i = 0; cmd->psk[i] && ep + 2U < sizeof(esc_psk); ++i) {
            if (cmd->psk[i] == '"' || cmd->psk[i] == '\\') esc_psk[ep++] = '\\';
            esc_psk[ep++] = cmd->psk[i];
        }
        esc_psk[ep] = '\0';
        snprintf(cbuf, sizeof(cbuf), "SET_NETWORK %d psk \"%s\"", net_id, esc_psk);
        if (wpa_ctrl_cmd(cbuf, rep, sizeof(rep), 800U) <= 0 || !strstr(rep, "OK")) {
            set_snap_state(ctx, REC_WIFI_ERROR, REC_WSTAT_ERR_PASS_INVALID, 0, "密码格式无效");
            return;
        }
    }

    snprintf(cbuf, sizeof(cbuf), "ENABLE_NETWORK %d", net_id);
    (void)wpa_ctrl_cmd(cbuf, rep, sizeof(rep), 800U);
    snprintf(cbuf, sizeof(cbuf), "SELECT_NETWORK %d", net_id);
    (void)wpa_ctrl_cmd(cbuf, rep, sizeof(rep), 800U);

    int assoc_ok = 0;
    int32_t link_freq = target_freq;
    int32_t link_bw = 0;
    char link_bssid[REC_WIFI_BSSID_MAX];
    link_bssid[0] = '\0';

    int locked_phase_iters = bssid_locked ? 25 : 45;
    for (int i = 0; i < 45; ++i) {
        if (bssid_locked && i == locked_phase_iters) {
            /* Locked node unreachable or rejected; release BSSID pin and try sibling nodes */
            bssid_locked = 0;
            set_snap_state(ctx, REC_WIFI_CONNECTING, REC_WSTAT_RETRYING, 0, "正在重新尝试连接...");
            snprintf(cbuf, sizeof(cbuf), "SET_NETWORK %d bssid any", net_id);
            (void)wpa_ctrl_cmd(cbuf, rep, sizeof(rep), 500U);
            (void)wpa_ctrl_cmd("REASSOCIATE", rep, sizeof(rep), 500U);
        }
        msleep_u(300U);
        if (wpa_ctrl_cmd("STATUS", rep, sizeof(rep), 500U) > 0) {
            if (strstr(rep, "wpa_state=COMPLETED")) {
                const char *fp = strstr(rep, "freq=");
                if (fp) link_freq = atoi(fp + 5);
                const char *bp = strstr(rep, "channel_width=");
                if (bp) link_bw = atoi(bp + 14);
                const char *bs = strstr(rep, "bssid=");
                if (bs) {
                    bs += 6;
                    size_t bl = 0U;
                    while (bs[bl] && bs[bl] != '\n' && bs[bl] != '\r' &&
                           bl + 1U < sizeof(link_bssid)) {
                        link_bssid[bl] = bs[bl];
                        bl++;
                    }
                    link_bssid[bl] = '\0';
                }
                assoc_ok = 1;
                break;
            }
        }
    }
    if (!assoc_ok) {
        (void)wpa_ctrl_cmd("DISCONNECT", rep, sizeof(rep), 400U);
        set_snap_state(ctx, REC_WIFI_ERROR, REC_WSTAT_ERR_AUTH_FAIL, 0, "连接失败，请检查密码或网络");
        return;
    }

    set_snap_state(ctx, REC_WIFI_OBTAINING_IP, REC_WSTAT_OBTAINING_IP, 0, "正在获取 IP 地址...");
    char ip_s[24] = {0}, gw_s[24] = {0}, dns_s[24] = {0};
    if (run_dhcp4_client(REC_WIFI_IFACE, ip_s, sizeof(ip_s), gw_s, sizeof(gw_s), dns_s, sizeof(dns_s)) != 0) {
        set_snap_state(ctx, REC_WIFI_ERROR, REC_WSTAT_ERR_DHCP_FAIL, 0, "获取 IP 地址失败");
        return;
    }

    /* Keep CAM (PS=0) active after association and read real PHY link speed + width */
    msleep_u(200U);
    int32_t rssi = -55;
    int32_t link_mbps = 0;
    if (wpa_ctrl_cmd("SIGNAL_POLL", rep, sizeof(rep), 400U) > 0) {
        const char *rp = strstr(rep, "RSSI=");
        if (rp) rssi = atoi(rp + 5);
        const char *lp = strstr(rep, "LINKSPEED=");
        if (lp) link_mbps = atoi(lp + 10);
        const char *fp = strstr(rep, "FREQUENCY=");
        if (fp && atoi(fp + 10) > 0) link_freq = atoi(fp + 10);
    }
    if (link_bw == 0 && wpa_ctrl_cmd("STATUS", rep, sizeof(rep), 400U) > 0) {
        const char *bp = strstr(rep, "channel_width=");
        if (bp) link_bw = atoi(bp + 14);
    }

    pthread_mutex_lock(&ctx->mu);
    snprintf(ctx->snap.connected_ssid, sizeof(ctx->snap.connected_ssid), "%s", cmd->ssid);
    snprintf(ctx->snap.connected_bssid, sizeof(ctx->snap.connected_bssid), "%s",
             link_bssid[0] ? link_bssid : target_bssid);
    snprintf(ctx->snap.ip_addr, sizeof(ctx->snap.ip_addr), "%s", ip_s);
    snprintf(ctx->snap.gateway, sizeof(ctx->snap.gateway), "%s", gw_s);
    snprintf(ctx->snap.dns_addr, sizeof(ctx->snap.dns_addr), "%s", dns_s);
    ctx->snap.connected_freq_mhz = link_freq;
    ctx->snap.connected_rssi_dbm = rssi;
    ctx->snap.connected_link_mbps = link_mbps;
    ctx->snap.connected_bw_mhz = link_bw;
    for (uint32_t i = 0; i < ctx->snap.ap_count; ++i) {
        ctx->snap.aps[i].connected = (strcmp(ctx->snap.aps[i].ssid, cmd->ssid) == 0) ? 1U : 0U;
    }
    ctx->snap.state = REC_WIFI_CONNECTED;
    ctx->snap.status_code = REC_WSTAT_CONNECTED;
    ctx->snap.status_err = 0;
    snprintf(ctx->snap.status_msg, sizeof(ctx->snap.status_msg), "已连接");
    ctx->snap.generation++;
    pthread_mutex_unlock(&ctx->mu);

    sync_wireless_hdc_locked_transition(ctx);
}

static void *wifi_worker_main(void *arg) {
    rec_wifi_ctx_t *ctx = (rec_wifi_ctx_t *)arg;
    for (;;) {
        rec_wifi_cmd_t cmd;
        memset(&cmd, 0, sizeof(cmd));

        pthread_mutex_lock(&ctx->mu);
        while (ctx->q_count == 0) {
            pthread_cond_wait(&ctx->cv, &ctx->mu);
        }
        cmd = ctx->q[ctx->q_head];
        ctx->q_head = (ctx->q_head + 1) % REC_WIFI_CMD_QUEUE_CAP;
        ctx->q_count--;
        pthread_mutex_unlock(&ctx->mu);

        if (cmd.kind == REC_WCMD_SHUTDOWN) {
            hw_do_disable(ctx);
            if (!ctx->headless_sim) {
                kill_pid_clean(&ctx->uart_launcher_pid);
            }
            break;
        } else if (cmd.kind == REC_WCMD_ENABLE) {
            pthread_mutex_lock(&ctx->mu);
            ctx->snap.enabled = 1;
            ctx->snap.state = REC_WIFI_STARTING;
            ctx->snap.status_code = REC_WSTAT_STARTING;
            ctx->snap.status_err = 0;
            snprintf(ctx->snap.status_msg, sizeof(ctx->snap.status_msg), "正在开启 WLAN...");
            ctx->snap.generation++;
            pthread_mutex_unlock(&ctx->mu);

            if (!ctx->headless_sim) {
                int brc = hw_bringup_mt6639(ctx);
                if (brc != 0) {
                    char em[96];
                    snprintf(em, sizeof(em), "WLAN 启动失败 (%d)", brc);
                    pthread_mutex_lock(&ctx->mu);
                    ctx->snap.enabled = 0;
                    ctx->snap.state = REC_WIFI_ERROR;
                    ctx->snap.status_code = REC_WSTAT_ERR_HW_FAIL;
                    ctx->snap.status_err = brc;
                    snprintf(ctx->snap.status_msg, sizeof(ctx->snap.status_msg), "%s", em);
                    ctx->snap.generation++;
                    pthread_mutex_unlock(&ctx->mu);
                    continue;
                }
            }
            hw_do_scan(ctx);
        } else if (cmd.kind == REC_WCMD_DISABLE) {
            hw_do_disable(ctx);
        } else if (cmd.kind == REC_WCMD_SCAN) {
            pthread_mutex_lock(&ctx->mu);
            int en = ctx->snap.enabled;
            pthread_mutex_unlock(&ctx->mu);
            if (en) hw_do_scan(ctx);
        } else if (cmd.kind == REC_WCMD_CONNECT) {
            hw_do_connect(ctx, &cmd);
        } else if (cmd.kind == REC_WCMD_DISCONNECT) {
            hw_do_disconnect(ctx);
        } else if (cmd.kind == REC_WCMD_SYNC_HDC) {
            sync_wireless_hdc_locked_transition(ctx);
        }
    }
    return NULL;
}

static void enqueue_cmd(rec_wifi_ctx_t *ctx, const rec_wifi_cmd_t *cmd) {
    if (!ctx || !ctx->initialized || !cmd) return;
    pthread_mutex_lock(&ctx->mu);
    if (ctx->q_count < REC_WIFI_CMD_QUEUE_CAP) {
        ctx->q[ctx->q_tail] = *cmd;
        ctx->q_tail = (ctx->q_tail + 1) % REC_WIFI_CMD_QUEUE_CAP;
        ctx->q_count++;
        pthread_cond_signal(&ctx->cv);
    }
    pthread_mutex_unlock(&ctx->mu);
}

int rec_wifi_init(rec_wifi_ctx_t *ctx, int headless_sim) {
    if (!ctx) return -1;
    memset(ctx, 0, sizeof(*ctx));
    ctx->headless_sim = headless_sim ? 1 : 0;
    if (pthread_mutex_init(&ctx->mu, NULL) != 0) return -1;
    if (pthread_cond_init(&ctx->cv, NULL) != 0) {
        pthread_mutex_destroy(&ctx->mu);
        return -1;
    }

    ctx->snap.state = REC_WIFI_OFF;
    ctx->snap.enabled = 0;
    ctx->snap.wireless_hdc_enabled = 1; /* Auto-expose TCP :5555 once user connects Wi-Fi */
    ctx->snap.wireless_hdc_active = 0;
    ctx->snap.wireless_hdc_port = REC_WIFI_TCP_HDC_PORT;
    ctx->snap.pin_allowed = 1;
    ctx->snap.status_code = REC_WSTAT_OFF;
    ctx->snap.status_err = 0;
    snprintf(ctx->snap.status_msg, sizeof(ctx->snap.status_msg), "WLAN 已关闭");
    ctx->snap.generation = 1U;
    ctx->last_seen_gen = 0U;
    ctx->initialized = 1;

    if (pthread_create(&ctx->worker_thr, NULL, wifi_worker_main, ctx) != 0) {
        ctx->initialized = 0;
        pthread_cond_destroy(&ctx->cv);
        pthread_mutex_destroy(&ctx->mu);
        return -1;
    }
    ctx->worker_started = 1;
    return 0;
}

void rec_wifi_destroy(rec_wifi_ctx_t *ctx) {
    if (!ctx || !ctx->initialized) return;
    if (ctx->worker_started) {
        rec_wifi_cmd_t stop;
        memset(&stop, 0, sizeof(stop));
        stop.kind = REC_WCMD_SHUTDOWN;
        /* Guarantee room for SHUTDOWN even if queue was full */
        pthread_mutex_lock(&ctx->mu);
        ctx->q_head = 0;
        ctx->q_tail = 1;
        ctx->q_count = 1;
        ctx->q[0] = stop;
        pthread_cond_signal(&ctx->cv);
        pthread_mutex_unlock(&ctx->mu);

        (void)pthread_join(ctx->worker_thr, NULL);
        ctx->worker_started = 0;
    }
    pthread_cond_destroy(&ctx->cv);
    pthread_mutex_destroy(&ctx->mu);
    ctx->initialized = 0;
}

void rec_wifi_request_enable(rec_wifi_ctx_t *ctx, int enable) {
    rec_wifi_cmd_t cmd;
    memset(&cmd, 0, sizeof(cmd));
    cmd.kind = enable ? REC_WCMD_ENABLE : REC_WCMD_DISABLE;
    enqueue_cmd(ctx, &cmd);
}

void rec_wifi_request_scan(rec_wifi_ctx_t *ctx) {
    rec_wifi_cmd_t cmd;
    memset(&cmd, 0, sizeof(cmd));
    cmd.kind = REC_WCMD_SCAN;
    enqueue_cmd(ctx, &cmd);
}

void rec_wifi_request_connect(rec_wifi_ctx_t *ctx,
                              const rec_wifi_ap_t *ap,
                              const char *psk) {
    if (!ctx || !ap || !ap->ssid[0]) return;
    rec_wifi_cmd_t cmd;
    memset(&cmd, 0, sizeof(cmd));
    cmd.kind = REC_WCMD_CONNECT;
    snprintf(cmd.ssid, sizeof(cmd.ssid), "%s", ap->ssid);
    memcpy(cmd.raw_ssid, ap->raw_ssid, sizeof(cmd.raw_ssid));
    cmd.raw_ssid_len = ap->raw_ssid_len;
    if (cmd.raw_ssid_len == 0U) {
        size_t sl = strlen(ap->ssid);
        if (sl > 32U) sl = 32U;
        memcpy(cmd.raw_ssid, ap->ssid, sl);
        cmd.raw_ssid_len = (uint8_t)sl;
    }
    cmd.sec = ap->sec;
    cmd.freq_mhz = ap->freq_mhz;
    if (rec_wifi_is_valid_bssid(ap->bssid)) {
        snprintf(cmd.bssid, sizeof(cmd.bssid), "%s", ap->bssid);
    }
    if (psk) snprintf(cmd.psk, sizeof(cmd.psk), "%s", psk);
    enqueue_cmd(ctx, &cmd);
}

void rec_wifi_request_disconnect(rec_wifi_ctx_t *ctx) {
    rec_wifi_cmd_t cmd;
    memset(&cmd, 0, sizeof(cmd));
    cmd.kind = REC_WCMD_DISCONNECT;
    enqueue_cmd(ctx, &cmd);
}

void rec_wifi_set_wireless_hdc(rec_wifi_ctx_t *ctx, int enable) {
    if (!ctx || !ctx->initialized) return;
    pthread_mutex_lock(&ctx->mu);
    ctx->snap.wireless_hdc_enabled = enable ? 1 : 0;
    ctx->snap.generation++;
    pthread_mutex_unlock(&ctx->mu);
    rec_wifi_cmd_t cmd;
    memset(&cmd, 0, sizeof(cmd));
    cmd.kind = REC_WCMD_SYNC_HDC;
    enqueue_cmd(ctx, &cmd);
}

void rec_wifi_set_pin_allowed(rec_wifi_ctx_t *ctx, int allowed) {
    if (!ctx || !ctx->initialized) return;
    int changed = 0;
    pthread_mutex_lock(&ctx->mu);
    int v = allowed ? 1 : 0;
    if (ctx->snap.pin_allowed != v) {
        ctx->snap.pin_allowed = v;
        ctx->snap.generation++;
        changed = 1;
    }
    pthread_mutex_unlock(&ctx->mu);
    if (changed) {
        rec_wifi_cmd_t cmd;
        memset(&cmd, 0, sizeof(cmd));
        cmd.kind = REC_WCMD_SYNC_HDC;
        enqueue_cmd(ctx, &cmd);
    }
}

int rec_wifi_poll_snapshot(rec_wifi_ctx_t *ctx, rec_wifi_snapshot_t *out) {
    if (!ctx || !ctx->initialized || !out) return 0;
    int changed = 0;
    pthread_mutex_lock(&ctx->mu);
    if (ctx->snap.generation != ctx->last_seen_gen) {
        *out = ctx->snap;
        ctx->last_seen_gen = ctx->snap.generation;
        changed = 1;
    }
    pthread_mutex_unlock(&ctx->mu);
    return changed;
}

void rec_wifi_get_snapshot(rec_wifi_ctx_t *ctx, rec_wifi_snapshot_t *out) {
    if (!ctx || !ctx->initialized || !out) return;
    pthread_mutex_lock(&ctx->mu);
    *out = ctx->snap;
    pthread_mutex_unlock(&ctx->mu);
}

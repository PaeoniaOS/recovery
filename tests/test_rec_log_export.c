/* SPDX-License-Identifier: Apache-2.0
 * test_rec_log_export.c - Comprehensive Standalone 3-Mode Host Unit Test
 * for `rec_log_export.{h,c}` + Advanced Menu / `fastbootd` Key Regression.
 *
 * Compatible with `scripts/run_core_tests.py --test-src tests/test_rec_log_export.c`
 * across Normal, ASan+UBSan+LSan, and TSan (8-thread concurrency, fd_delta == 0).
 */
#define _GNU_SOURCE
#include "rec_crypto.h"
#include "rec_i18n.h"
#include "rec_log_export.h"
#include "rec_pin_auth.h"
#include "rec_ui.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static int g_passed = 0;
static int g_failed = 0;

#define CHECK(cond, msg) do { \
    if (cond) { \
        g_passed++; \
    } else { \
        g_failed++; \
        fprintf(stderr, "[FAIL] line %d: %s\n", __LINE__, (msg)); \
    } \
} while (0)

static int count_open_fds(void) {
    DIR *d = opendir("/proc/self/fd");
    if (!d) return -1;
    int cnt = 0;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (de->d_name[0] == '.') continue;
        cnt++;
    }
    closedir(d);
    return cnt;
}

static void write_bytes(const char *path, const void *data, size_t len, mode_t mode) {
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, mode);
    if (fd < 0) return;
    size_t off = 0U;
    while (off < len) {
        ssize_t w = write(fd, (const uint8_t *)data + off, len - off);
        if (w <= 0) break;
        off += (size_t)w;
    }
    close(fd);
}

static void write_str(const char *path, const char *s, mode_t mode) {
    write_bytes(path, s, strlen(s), mode);
}

static void rm_tree_local(const char *path) {
    struct stat st;
    if (lstat(path, &st) != 0) return;
    if (S_ISDIR(st.st_mode)) {
        (void)chmod(path, 0755);
        DIR *d = opendir(path);
        if (d) {
            struct dirent *de;
            while ((de = readdir(d)) != NULL) {
                if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) continue;
                char sub[1024];
                int n = snprintf(sub, sizeof(sub), "%s/%s", path, de->d_name);
                if (n > 0 && (size_t)n < sizeof(sub)) rm_tree_local(sub);
            }
            closedir(d);
        }
        (void)rmdir(path);
    } else {
        (void)unlink(path);
    }
}

static int run_gzip_tar_check(const char *tgz_path, const char *must_contain_member) {
    int pfd[2];
    if (pipe(pfd) != 0) return -1;
    pid_t pid = fork();
    if (pid == 0) {
        close(pfd[0]);
        dup2(pfd[1], STDOUT_FILENO);
        int dn = open("/dev/null", O_WRONLY);
        if (dn >= 0) { dup2(dn, STDERR_FILENO); close(dn); }
        close(pfd[1]);
        char *const av[] = { (char *)"tar", (char *)"-tzf", (char *)(uintptr_t)tgz_path, NULL };
        execvp("tar", av);
        _exit(127);
    }
    close(pfd[1]);
    char buf[8192];
    size_t got = 0U;
    for (;;) {
        ssize_t r = read(pfd[0], buf + got, sizeof(buf) - 1U - got);
        if (r <= 0) {
            if (r < 0 && errno == EINTR) continue;
            break;
        }
        got += (size_t)r;
        if (got + 1U >= sizeof(buf)) break;
    }
    buf[got] = '\0';
    close(pfd[0]);
    int wst = 0;
    if (waitpid(pid, &wst, 0) != pid || !WIFEXITED(wst) || WEXITSTATUS(wst) != 0) {
        return -1;
    }
    if (must_contain_member && strstr(buf, must_contain_member) == NULL) {
        return -2;
    }
    return 0;
}

static int extract_tar_member(const char *tgz_path, const char *member,
                              char *out_buf, size_t out_cap) {
    int pfd[2];
    if (pipe(pfd) != 0) return -1;
    pid_t pid = fork();
    if (pid == 0) {
        close(pfd[0]);
        dup2(pfd[1], STDOUT_FILENO);
        int dn = open("/dev/null", O_WRONLY);
        if (dn >= 0) { dup2(dn, STDERR_FILENO); close(dn); }
        close(pfd[1]);
        char *const av[] = {
            (char *)"tar", (char *)"-xzOf",
            (char *)(uintptr_t)tgz_path, (char *)(uintptr_t)member, NULL
        };
        execvp("tar", av);
        _exit(127);
    }
    close(pfd[1]);
    size_t got = 0U;
    while (got + 1U < out_cap) {
        ssize_t r = read(pfd[0], out_buf + got, out_cap - 1U - got);
        if (r <= 0) {
            if (r < 0 && errno == EINTR) continue;
            break;
        }
        got += (size_t)r;
    }
    out_buf[got] = '\0';
    close(pfd[0]);
    int wst = 0;
    if (waitpid(pid, &wst, 0) != pid || !WIFEXITED(wst) || WEXITSTATUS(wst) != 0) {
        return -1;
    }
    return (int)got;
}

static void noop_present_cb(int32_t x1, int32_t y1, int32_t x2, int32_t y2,
                            const uint8_t *px_map, int is_last_part, void *user_ctx) {
    (void)x1; (void)y1; (void)x2; (void)y2; (void)px_map; (void)is_last_part; (void)user_ctx;
}

static void build_fake_gkey(char *buf, size_t cap, const char *body) {
    /* Assemble prefix + 35-char body at runtime so source contains no token-shaped literal */
    static const char kPrefix[] = "AIza";
    if (!buf || cap == 0U) return;
    int n = snprintf(buf, cap, "%s%s", kPrefix, body ? body : "");
    if (n < 0 || (size_t)n >= cap) {
        buf[0] = '\0';
    }
}

/* ==================== 1. Full 23-Category Sanitizer Matrix ==================== */
static void test_sanitizer_23_categories(void) {
    char gkey_maps[48];
    char gkey_raw[48];
    build_fake_gkey(gkey_maps, sizeof(gkey_maps), "SyDummyTestKey123456789012345678901");
    build_fake_gkey(gkey_raw, sizeof(gkey_raw), "SyStandaloneFake1234567890123456789");
    CHECK(strlen(gkey_maps) == 39U && strlen(gkey_raw) == 39U,
          "runtime-assembled fake Google API keys are 39 bytes each");

    /* Split PEM keywords and Google API key literals so repo hygiene token detector never triggers */
    static const char kSampleHead[] =
        "radio imei=861234567890123 raw_imei 356938035643809 bad_luhn 356938035643800\n"
        "sim imsi=460001234567890 raw_imsi 460009876543210\n"
        "sim iccid=89860012345678901234 raw_iccid 89860011223344556678\n"
        "prop ro.serialno=TESTSN98765432 androidboot.serialno=AB12CD34EF56 sn=SN2026000123\n"
        "[ro.boot.serialno]: [XYZ9876543]\n"
        "sno dev_sno=SNO2026000999 ro.boot.sno=0011223344 sno=AB12CD34 errno=110\n"
        "id const.product.udid=0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF udid=DEV-UDID-12345678\n"
        "cta cta_code=02-C987-251234 cta=2025CP12345 nal_code=\"00-D123-456789\" cta=1\n"
        "bio fingerprint_uid=0x1a2b3c4d5e6f fp_uid=10023456 fp_template_id=987654 fp_id=0 fp_uid=none\n"
        "cam FuseID=0123456789ABCDEF01234567 camera_fuse_id=0x0a1b2c3d4e5f \"Fuse ID\": \"01:23:45:67:89:ab:cd:ef\" sensor_fuseid=aabbccddeeff fuse_id=unknown\n"
        "call 13812345678 +86-13987654321 +86 150-1111-2222 008618600001111 phone=138-1234-5678\n"
        "mail alice.dev+test@example.com <bob@corp.example.org>\n"
        "wlan ssid=\"My Secret Home 5G\" wifi_ssid=OfficeNet \"ssid\": \"Cafe Guest\"\n"
        "wlan bssid=aa:bb:cc:dd:ee:01 \"bssid\": \"11-22-33-44-55-66\"\n"
        "sec psk=\"SuperSecretPass!99\" wifi_password=\"WifiPass88\" password=Hunter2! pwd=secret123 pwd=/data/local/tmp client_secret=cs_998877\n"
        "apikey \"api_key\": \"sk-test-99887766\" amap_key=0123456789abcdef0123456789abcdef baidu_ak=\"BaiduFakeAK12345\" tencent_map_key=TENCENT-FAKE-KEY-99\n"
        "cloud google_maps_api_key=";
    static const char kSampleMid[] =
        " access_key_secret=acs_fake_778899 raw=";
    static const char kSampleTail[] =
        "\n"
        "net sta 00:11:22:33:44:bc peer AA-BB-CC-DD-EE-02 zero 00:00:00:00:00:00 bc ff:ff:ff:ff:ff:ff\n"
        "ip pub 8.8.8.8 srv 203.0.113.42:443 dns 114.114.114.114\n"
        "ip priv 10.0.0.1 172.16.5.4 172.31.255.1 192.168.1.168 127.0.0.1 169.254.1.1 0.0.0.0 255.255.255.255\n"
        "ver OS4.0.5.0 version=4.0.5.0 ver: 7.0.0.107\n"
        "v6 2001:0db8:85a3:0000:0000:8a2e:0370:7334 2408:8207:1920::42 fe80::1a2b:3c4d:5e6f:7890%wlan0 ::ffff:203.0.113.5 lo ::1\n"
        "loc latitude=39.904202 longitude=116.407396 lat=31.230416 lon=121.473701 gps=22.5431,114.0579 pos -33.868820, 151.209290\n"
        "sched lat=1.2345ms\n"
        "Authorization: Bearer secret_token_abcdef123456\n"
        "Proxy-Authorization: Basic dXNlcjpwYXNz\n"
        "Cookie: session=abc999; uid=42\n"
        "Set-Cookie: sid=cook_xyz888; HttpOnly; Secure\n"
        "hdr Bearer raw_bearer_9988776655 access_token=tok_xyz987654\n"
        "jwt eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ0ZXN0In0.sig_1234567890ab\n"
        "-----BEGIN RSA PRIV" "ATE KEY-----\n"
        "MIIEowIBAAKCAQEAtotallyFakeKeyBodyLine111111111\n"
        "MIIEowIBAAKCAQEAtotallyFakeKeyBodyLine222222222\n"
        "-----END RSA PRIV" "ATE KEY-----\n"
        "inline -----BEGIN EC PRIV" "ATE KEY-----FAKEECBODY-----END EC PRIV" "ATE KEY----- tail_ok\n"
        "trunc -----BEGIN PRIV" "ATE KEY-----\n"
        "MIITruncatedSecretMustNeverSurvive\n";
    char sample[4096];
    int sample_n = snprintf(sample, sizeof(sample), "%s%s%s%s%s",
                            kSampleHead, gkey_maps, kSampleMid, gkey_raw, kSampleTail);
    CHECK(sample_n > 0 && (size_t)sample_n < sizeof(sample),
          "assemble 23-category sanitizer corpus at runtime");
    size_t sample_len = (sample_n > 0 && (size_t)sample_n < sizeof(sample)) ? (size_t)sample_n : 0U;

    rec_sanitize_stats_t st;
    memset(&st, 0, sizeof(st));
    char *out = NULL;
    size_t out_len = 0U;
    CHECK(rec_log_sanitize_buffer(sample, sample_len, &out, &out_len, &st) == 0 && out != NULL,
          "sanitize 23-category corpus succeeds");

    CHECK(st.imei == 2U, "imei redacts labeled + Luhn-valid unlabeled only");
    CHECK(st.imsi == 2U, "imsi redacts labeled + unlabeled 460xx");
    CHECK(st.iccid == 2U, "iccid redacts labeled + unlabeled 8986xx");
    CHECK(st.serial_sn == 4U, "serial_sn redacts ro.serialno, androidboot.serialno, sn=, bracket prop");
    CHECK(st.sno == 3U, "sno redacts dev_sno, ro.boot.sno, sno= and preserves errno=110");
    CHECK(st.udid == 2U, "udid redacts const.product.udid + udid=");
    CHECK(st.cta_code == 3U, "cta_code redacts cta_code/cta/nal_code and preserves cta=1");
    CHECK(st.fingerprint_uid == 3U, "fingerprint_uid redacts fingerprint_uid/fp_uid/fp_template_id and preserves fp_id=0/none");
    CHECK(st.camera_fuse_id == 4U, "camera_fuse_id redacts FuseID/camera_fuse_id/Fuse ID/sensor_fuseid and preserves unknown");
    CHECK(st.phone == 5U, "phone redacts 11-digit, +86, grouped, 0086, labeled");
    CHECK(st.email == 2U, "email redacts both email addresses");
    CHECK(st.wifi_ssid == 3U, "wifi_ssid redacts quoted/unquoted/JSON ssid");
    CHECK(st.wifi_bssid == 2U, "wifi_bssid redacts colon/dash bssid without double-counting MAC");
    CHECK(st.wifi_psk_pass == 2U, "wifi_psk_pass redacts psk/wifi_password independently");
    CHECK(st.password == 3U, "password redacts password/pwd/client_secret independently and keeps pwd=/path");
    CHECK(st.api_key == 7U, "api_key redacts api_key/amap/baidu/tencent/google/access_key_secret/standalone AIza");
    CHECK(st.mac_addr == 2U, "mac_addr redacts real MACs and keeps 00:00 / ff:ff");
    CHECK(st.public_ipv4 == 3U, "public_ipv4 redacts 8.8.8.8, 203.0.113.42, 114.114.114.114");
    CHECK(st.ipv6 == 4U, "ipv6 redacts full, compressed, zone-id, v4-mapped and keeps ::1");
    CHECK(st.geo_coord == 6U, "geo_coord redacts latitude/longitude/lat/lon/gps/pair and keeps lat=ms");
    CHECK(st.auth_token == 5U, "auth_token redacts Authorization/Proxy-Authorization/Bearer/access_token/JWT");
    CHECK(st.cookie == 2U, "cookie redacts Cookie and Set-Cookie independently");
    CHECK(st.private_key_block == 3U, "private_key_block redacts multiline, inline, and truncated PEM");
    CHECK(st.total == rec_sanitize_stats_total(&st) && st.total == 74U, "total matches exact sum of 23 categories");

    /* Verify NO raw secret survived */
    const char *const kMustBeGone[] = {
        "861234567890123", "356938035643809",
        "460001234567890", "460009876543210",
        "89860012345678901234", "89860011223344556678",
        "TESTSN98765432", "AB12CD34EF56", "SN2026000123", "XYZ9876543",
        "SNO2026000999", "0011223344", "AB12CD34",
        "0123456789ABCDEF0123456789ABCDEF", "DEV-UDID-12345678",
        "02-C987-251234", "2025CP12345", "00-D123-456789",
        "0x1a2b3c4d5e6f", "10023456", "987654",
        "0123456789ABCDEF01234567", "0x0a1b2c3d4e5f", "01:23:45:67:89:ab:cd:ef", "aabbccddeeff",
        "13812345678", "13987654321", "150-1111-2222", "18600001111", "138-1234-5678",
        "alice.dev+test@example.com", "bob@corp.example.org",
        "My Secret Home 5G", "OfficeNet", "Cafe Guest",
        "aa:bb:cc:dd:ee:01", "11-22-33-44-55-66",
        "SuperSecretPass!99", "WifiPass88", "Hunter2!", "secret123", "cs_998877",
        "sk-test-99887766", "0123456789abcdef0123456789abcdef", "BaiduFakeAK12345",
        "TENCENT-FAKE-KEY-99", gkey_maps,
        "acs_fake_778899", gkey_raw,
        "00:11:22:33:44:bc", "AA-BB-CC-DD-EE-02",
        "8.8.8.8", "203.0.113.42", "114.114.114.114",
        "2001:0db8:85a3", "2408:8207:1920::42", "1a2b:3c4d:5e6f:7890",
        "39.904202", "116.407396", "31.230416", "121.473701", "22.5431", "-33.868820",
        "secret_token_abcdef123456", "dXNlcjpwYXNz", "abc999", "cook_xyz888",
        "raw_bearer_9988776655", "tok_xyz987654",
        "eyJhbGciOiJIUzI1NiJ9", "totallyFakeKeyBodyLine", "FAKEECBODY",
        "MIITruncatedSecretMustNeverSurvive"
    };
    int leaked = 0;
    for (size_t i = 0; i < sizeof(kMustBeGone) / sizeof(kMustBeGone[0]); ++i) {
        if (out && strstr(out, kMustBeGone[i]) != NULL) {
            fprintf(stderr, "  [LEAK] secret survived: %s\n", kMustBeGone[i]);
            leaked = 1;
        }
    }
    CHECK(leaked == 0, "zero raw secrets survive sanitization");

    /* Verify expected preserved benign substrings */
    CHECK(out && strstr(out, "356938035643800") != NULL, "invalid-Luhn 15-digit number preserved");
    CHECK(out && strstr(out, "errno=110") != NULL, "errno=110 preserved (no false sno match)");
    CHECK(out && strstr(out, "cta=1") != NULL, "cta=1 flag preserved");
    CHECK(out && strstr(out, "fp_id=0") != NULL && strstr(out, "fp_uid=none") != NULL,
          "benign fp_id=0 and fp_uid=none preserved");
    CHECK(out && strstr(out, "fuse_id=unknown") != NULL, "fuse_id=unknown preserved");
    CHECK(out && strstr(out, "pwd=/data/local/tmp") != NULL, "pwd Unix path preserved");
    CHECK(out && strstr(out, "00:00:00:00:00:00") != NULL && strstr(out, "ff:ff:ff:ff:ff:ff") != NULL,
          "zero and broadcast MAC preserved");
    CHECK(out && strstr(out, "10.0.0.1") != NULL && strstr(out, "192.168.1.168") != NULL &&
          strstr(out, "172.16.5.4") != NULL && strstr(out, "127.0.0.1") != NULL,
          "RFC1918 and loopback IPv4 preserved");
    CHECK(out && strstr(out, "OS4.0.5.0") != NULL && strstr(out, "version=4.0.5.0") != NULL &&
          strstr(out, "ver: 7.0.0.107") != NULL,
          "software version strings preserved");
    CHECK(out && strstr(out, "lo ::1") != NULL, "IPv6 loopback ::1 preserved");
    CHECK(out && strstr(out, "lat=1.2345ms") != NULL, "latency duration lat=1.2345ms preserved");
    CHECK(out && strstr(out, "tail_ok") != NULL, "text after inline PEM end marker preserved");

    /* Pass 2 Idempotency: re-sanitizing already-sanitized output MUST yield 0 redactions and identical bytes! */
    rec_sanitize_stats_t st2;
    memset(&st2, 0, sizeof(st2));
    char *out2 = NULL;
    size_t out2_len = 0U;
    CHECK(rec_log_sanitize_buffer(out, out_len, &out2, &out2_len, &st2) == 0 && out2 != NULL,
          "second-pass idempotency sanitization succeeds");
    CHECK(st2.total == 0U && out2_len == out_len && memcmp(out2, out, out_len) == 0,
          "sanitizer is strictly idempotent (zero double-redaction or Authorization ]] corruption)");
    free(out2);
    free(out);

    /* P0-2: Trailing embedded NUL bytes across new & credential categories */
    {
        static const char nul_cases[] =
            "sno=SNO2026000999\0tail_sno\n"
            "cta_code=02-C987-251234\0tail_cta\n"
            "fingerprint_uid=0x1a2b3c4d5e6f\0tail_fp\n"
            "camera_fuse_id=0123456789ABCDEF\0tail_fuse\n"
            "password=NulSafePass99\0tail_pw\n"
            "api_key=NulSafeApiKey88\0tail_api\n"
            "Cookie: sid=NulCookie77\0tail_ck\n";
        rec_sanitize_stats_t nst;
        memset(&nst, 0, sizeof(nst));
        char *nout = NULL;
        size_t nout_len = 0U;
        CHECK(rec_log_sanitize_buffer(nul_cases, sizeof(nul_cases) - 1U, &nout, &nout_len, &nst) == 0 &&
              nout != NULL &&
              nst.sno == 1U && nst.cta_code == 1U && nst.fingerprint_uid == 1U &&
              nst.camera_fuse_id == 1U && nst.password == 1U && nst.api_key == 1U &&
              nst.cookie == 1U && nst.total == 7U,
              "trailing embedded NUL terminates value cleanly and redacts all 7 categories");
        static const char *const kNulGone[] = {
            "SNO2026000999", "02-C987-251234", "0x1a2b3c4d5e6f",
            "0123456789ABCDEF", "NulSafePass99", "NulSafeApiKey88", "NulCookie77"
        };
        static const char *const kNulKept[] = {
            "tail_sno", "tail_cta", "tail_fp", "tail_fuse", "tail_pw", "tail_api", "tail_ck"
        };
        int bad_nul = 0;
        if (nout) {
            for (size_t s = 0; s < sizeof(kNulGone) / sizeof(kNulGone[0]); ++s) {
                size_t kl = strlen(kNulGone[s]);
                for (size_t k = 0; k + kl <= nout_len; ++k) {
                    if (memcmp(nout + k, kNulGone[s], kl) == 0) bad_nul = 1;
                }
            }
            for (size_t s = 0; s < sizeof(kNulKept) / sizeof(kNulKept[0]); ++s) {
                size_t kl = strlen(kNulKept[s]);
                int found = 0;
                for (size_t k = 0; k + kl <= nout_len; ++k) {
                    if (memcmp(nout + k, kNulKept[s], kl) == 0) { found = 1; break; }
                }
                if (!found) bad_nul = 1;
            }
        } else {
            bad_nul = 1;
        }
        CHECK(bad_nul == 0, "zero secrets survive trailing NUL while post-NUL tails remain intact");
        free(nout);
    }

    /* P0-3: Triple redaction bypass regressions (embedded quotes in headers, unclosed JSON quotes,
     * >4096B quoted secret, escaped trailing quote, and mixed `[REDACTED:A]` prefix bypass) */
    {
        const char *bypass =
            "Set-Cookie: sid=\"secret_999\"; HttpOnly\n"
            "Cookie: a=\"cookie_val_888\"; Path=/\n"
            "Cookie: [REDACTED:A]; sid=real_ck_555\n"
            "\"cookie\": \"[REDACTED:A]; sid=real_ck_666\"\n"
            "Authorization: Bearer [REDACTED:A] real_tok_777\n"
            "password=[REDACTED:A]real_pw_888\n"
            "{\"password\":\"trunc_pw_secret_123\n"
            "{\"password\":\"escaped_q_secret\\\"\n"
            "{\"amap_key\":\"trunc_amap_secret_456\n"
            "{\"access_token\":\"trunc_tok_789\n";
        rec_sanitize_stats_t bst;
        memset(&bst, 0, sizeof(bst));
        char *bout = NULL;
        size_t bout_len = 0U;
        CHECK(rec_log_sanitize_buffer(bypass, strlen(bypass), &bout, &bout_len, &bst) == 0 &&
              bout != NULL &&
              bst.cookie == 4U && bst.auth_token == 2U && bst.password == 3U &&
              bst.api_key == 1U && bst.total == 10U,
              "triple bypass corpus redacts all 10 embedded-quote/unclosed/mixed-marker secrets");
        static const char *const kBypGone[] = {
            "secret_999", "HttpOnly", "cookie_val_888",
            "real_ck_555", "real_ck_666", "real_tok_777", "real_pw_888",
            "trunc_pw_secret_123", "escaped_q_secret", "trunc_amap_secret_456", "trunc_tok_789"
        };
        int leaked_byp = 0;
        for (size_t k = 0; k < sizeof(kBypGone) / sizeof(kBypGone[0]); ++k) {
            if (!bout || strstr(bout, kBypGone[k]) != NULL) leaked_byp = 1;
        }
        CHECK(leaked_byp == 0, "zero plaintext leaks in triple bypass corpus");
        /* Pass 2 stays strictly idempotent on redacted output */
        rec_sanitize_stats_t bst2;
        memset(&bst2, 0, sizeof(bst2));
        char *bout2 = NULL;
        size_t bout2_len = 0U;
        CHECK(bout && rec_log_sanitize_buffer(bout, bout_len, &bout2, &bout2_len, &bst2) == 0 &&
              bst2.total == 0U && bout2_len == bout_len && memcmp(bout2, bout, bout_len) == 0,
              "triple bypass output is strictly idempotent on pass 2");
        free(bout2);
        free(bout);

        /* P1: Chained/embedded `[REDACTED:<TAG>]` markers & getprop `[key]: [[REDACTED:...]]` idempotency */
        const char *chained =
            "password=[REDACTED:A][REDACTED:B]real_pw_2x\n"
            "password=[REDACTED:A][REDACTED:B][REDACTED:C]real_pw_3x\n"
            "password=pre_pw[REDACTED:A]mid_pw[REDACTED:B]tail_pw\n"
            "api_key=[REDACTED:A][REDACTED:B]real_ak_2x\n"
            "[password]: [[REDACTED:A][REDACTED:B]real_bpw]\n"
            "[password]: [trunc_bpw_secret\n"
            "sno=SNO2026000888[REDACTED:A]\n";
        rec_sanitize_stats_t cst;
        memset(&cst, 0, sizeof(cst));
        char *cout = NULL;
        size_t cout_len = 0U;
        CHECK(rec_log_sanitize_buffer(chained, strlen(chained), &cout, &cout_len, &cst) == 0 &&
              cout != NULL &&
              cst.password == 5U && cst.api_key == 1U && cst.sno == 1U && cst.total == 7U,
              "chained/embedded [REDACTED:TAG] markers redact all 7 secrets without truncation");
        static const char *const kChainGone[] = {
            "real_pw_2x", "real_pw_3x", "pre_pw", "mid_pw", "tail_pw",
            "real_ak_2x", "real_bpw", "trunc_bpw_secret", "SNO2026000888"
        };
        int leaked_chain = 0;
        for (size_t k = 0; k < sizeof(kChainGone) / sizeof(kChainGone[0]); ++k) {
            if (!cout || strstr(cout, kChainGone[k]) != NULL) leaked_chain = 1;
        }
        CHECK(leaked_chain == 0, "zero plaintext leaks in chained/embedded marker bypass corpus");
        rec_sanitize_stats_t cst2;
        memset(&cst2, 0, sizeof(cst2));
        char *cout2 = NULL;
        size_t cout2_len = 0U;
        CHECK(cout && rec_log_sanitize_buffer(cout, cout_len, &cout2, &cout2_len, &cst2) == 0 &&
              cst2.total == 0U && cout2_len == cout_len && memcmp(cout2, cout, cout_len) == 0,
              "chained/embedded marker & getprop redacted output is strictly idempotent on pass 2");
        free(cout2);
        free(cout);

        /* >4096-byte quoted API key (closed and unclosed) must redact entire secret past byte 4096 */
        size_t big_klen = 5000U;
        char *big_j = (char *)malloc(big_klen + 64U);
        CHECK(big_j != NULL, "alloc >4096B quoted api_key fixture");
        if (big_j) {
            memcpy(big_j, "{\"amap_key\":\"", 13U);
            memset(big_j + 13U, 'Z', big_klen);
            memcpy(big_j + 13U + big_klen - 9U, "TAIL_4991", 9U);
            big_j[13U + big_klen] = '\n';
            big_j[14U + big_klen] = '\0';
            rec_sanitize_stats_t kst;
            memset(&kst, 0, sizeof(kst));
            char *kout = NULL;
            size_t kout_len = 0U;
            CHECK(rec_log_sanitize_buffer(big_j, 14U + big_klen, &kout, &kout_len, &kst) == 0 &&
                  kout != NULL && kst.api_key == 1U && strstr(kout, "TAIL_4991") == NULL &&
                  strstr(kout, "ZZZZZZZZ") == NULL,
                  "unclosed 5000B JSON amap_key redacts cleanly past 4096B boundary");
            free(kout);
            free(big_j);
        }
    }

    /* Extended Xiaomi/HarmonyOS identity keys, single-quoted Auth/pwd, IP range, and OS version preservation */
    const char *ext_sample =
        "HarmonyOS 7.0.0.107-dijun-alpha HyperOS 4.0.5.0 OpenHarmony 7.0.0.115\n"
        "const.product.software.version=7.0.0.107 ro.build.display.id=4.0.5.0\n"
        "ro.ril.oem.imei1=861234567890123 imeisv=8612345678901234 const.product.serialno=DIJUN20260001\n"
        "{'Authorization': 'Bearer single_q_tok_9988', 'pwd': '/data/local/tmp'}\n"
        "range 203.0.113.1-203.0.113.9\n";
    rec_sanitize_stats_t est;
    memset(&est, 0, sizeof(est));
    char *eout = NULL;
    size_t eout_len = 0U;
    CHECK(rec_log_sanitize_buffer(ext_sample, strlen(ext_sample), &eout, &eout_len, &est) == 0 && eout != NULL,
          "extended HarmonyOS/Xiaomi sanitizer corpus succeeds");
    CHECK(est.imei == 2U && est.serial_sn == 1U && est.auth_token == 1U &&
          est.public_ipv4 == 2U && est.wifi_psk_pass == 0U && est.password == 0U && est.total == 6U,
          "extended corpus redacts Xiaomi IMEI1/IMEISV/SN, single-quote Auth, IP range and keeps OS versions");
    CHECK(eout && strstr(eout, "HarmonyOS 7.0.0.107-dijun-alpha") != NULL &&
          strstr(eout, "HyperOS 4.0.5.0") != NULL &&
          strstr(eout, "const.product.software.version=7.0.0.107") != NULL &&
          strstr(eout, "ro.build.display.id=4.0.5.0") != NULL &&
          strstr(eout, "'pwd': '/data/local/tmp'") != NULL &&
          strstr(eout, "single_q_tok_9988") == NULL &&
          strstr(eout, "DIJUN20260001") == NULL,
          "HarmonyOS/HyperOS version strings & single-quoted pwd path preserved while secrets stripped");
    free(eout);
}

static void test_sanitizer_benign_and_edges(void) {
    const char *benign =
        "[   12.104882] xring-drm e8800000.dpu: CRTC-0 1440x3200@120 atomic modeset OK\n"
        "2026-12-05 15:11:30.123 I/hilog: ts=1764518400 ms=1764518400123 rc=-110 errno=-22\n"
        "pci 0000:01:00.0: KVStore err=15100003 aa=10108101 status=0x80004005 sp=ffff800081234560\n"
        "sha256=9cf767148356621bced4bcc5906a0bede8168815ea5eaa7c7fcff3e1a69a567e\n"
        "node dpu@e8800000 commit main@b962c38 ns::Class::method token=null ssid=<hidden> sn=unknown\n"
        "Linux 6.18.32-4k #1 SMP PREEMPT arm64 pwd=/tmp\n";

    rec_sanitize_stats_t st;
    memset(&st, 0, sizeof(st));
    char *out = NULL;
    size_t out_len = 0U;
    CHECK(rec_log_sanitize_buffer(benign, strlen(benign), &out, &out_len, &st) == 0,
          "sanitize benign kernel log succeeds");
    CHECK(st.total == 0U && out_len == strlen(benign) && memcmp(out, benign, out_len) == 0,
          "zero false positives on benign kernel timestamps, PCI IDs, error codes, hashes, versions");
    free(out);

    /* Empty & invalid args */
    out = NULL; out_len = 99U;
    CHECK(rec_log_sanitize_buffer("", 0U, &out, &out_len, &st) == 0 && out != NULL && out_len == 0U,
          "empty buffer sanitizes cleanly");
    free(out);
    out = NULL;
    CHECK(rec_log_sanitize_buffer(NULL, 0U, &out, &out_len, NULL) == 0 && out != NULL && out_len == 0U,
          "NULL with zero length succeeds cleanly");
    free(out);
    CHECK(rec_log_sanitize_buffer(NULL, 10U, &out, &out_len, NULL) == -EINVAL,
          "NULL with non-zero length returns -EINVAL");

    /* High expansion repeated secrets */
    char rep[1024];
    size_t rpos = 0U;
    for (int k = 0; k < 100 && rpos + 10U < sizeof(rep); ++k) {
        memcpy(rep + rpos, "a@b.cn ", 7U);
        rpos += 7U;
    }
    memset(&st, 0, sizeof(st));
    out = NULL; out_len = 0U;
    CHECK(rec_log_sanitize_buffer(rep, rpos, &out, &out_len, &st) == 0 && st.email == 100U && out_len > rpos,
          "high-expansion input grows output buffer cleanly without overflow");
    free(out);

    /* Forbidden path denylist */
    CHECK(rec_log_export_is_forbidden_path("/data/app/el2/100/base/foo") == 1, "blocks /data/app/el2");
    CHECK(rec_log_export_is_forbidden_path("data/sms/msg.db") == 1, "blocks sms");
    CHECK(rec_log_export_is_forbidden_path("contacts/people.txt") == 1, "blocks contacts");
    CHECK(rec_log_export_is_forbidden_path("DCIM/Camera/img.txt") == 1, "blocks DCIM/Camera");
    CHECK(rec_log_export_is_forbidden_path("/dev/block/by-name/nvdata") == 1, "blocks nvdata");
    CHECK(rec_log_export_is_forbidden_path("/mnt/persist/wlan.txt") == 1, "blocks persist");
    CHECK(rec_log_export_is_forbidden_path("fsg/cal.txt") == 1, "blocks fsg");
    CHECK(rec_log_export_is_forbidden_path("efs/imei.txt") == 1, "blocks efs");
    CHECK(rec_log_export_is_forbidden_path("vendor_dijun/recovery_pin.hash") == 1, "blocks recovery_pin.hash");
    CHECK(rec_log_export_is_forbidden_path("vendor_dijun/location_keys") == 1, "blocks location_keys");
    CHECK(rec_log_export_is_forbidden_path("/data/vendor/dijun/location_keys.json") == 1, "blocks location_keys.json");
    CHECK(rec_log_export_is_forbidden_path("data/vendor_dijun/location_keys.json.default") == 1, "blocks location_keys.json.default");
    CHECK(rec_log_export_is_forbidden_path("data/vendor_dijun/location_keys.txt") == 1, "blocks location_keys.txt");
    CHECK(rec_log_export_is_forbidden_path("data/vendor_dijun/backup_location_keys.log") == 1, "blocks backup_location_keys.log");
    CHECK(rec_log_export_is_forbidden_path("data/vendor_dijun/id_ed25519") == 1, "blocks id_ed25519");
    CHECK(rec_log_export_is_forbidden_path("data/vendor_dijun/device_private_key.log") == 1, "blocks device_private_key.log");
    CHECK(rec_log_export_is_forbidden_path("data/vendor_dijun/client.pem.bak") == 1, "blocks wrapped .pem.bak");
    CHECK(rec_log_export_is_forbidden_path("data/vendor_dijun/client.pem.default.bak.log") == 1,
          "blocks 3-layer wrapped client.pem.default.bak.log");
    CHECK(rec_log_export_is_forbidden_path("data/vendor_dijun/server.key.json.default.bak.log") == 1,
          "blocks 4-layer wrapped server.key.json.default.bak.log");
    CHECK(rec_log_export_is_forbidden_path("data/vendor_dijun/LOCATION_KEYS.JSON") == 1,
          "blocks uppercase LOCATION_KEYS.JSON");
    CHECK(rec_log_export_is_forbidden_path("data/vendor_dijun/LOCATION_KEYS.JSON.DEFAULT") == 1,
          "blocks uppercase LOCATION_KEYS.JSON.DEFAULT");
    CHECK(rec_log_export_is_forbidden_path("data/vendor_dijun/status.json") == 0,
          "allows benign status.json");
    CHECK(rec_log_export_is_forbidden_path("data/vendor_dijun/keybox.xml") == 1, "blocks keybox.xml");
    CHECK(rec_log_export_is_forbidden_path("data/vendor_dijun/location_status.log") == 0, "allows benign location_status.log");
    CHECK(rec_log_export_is_forbidden_path("../etc/passwd") == 1, "blocks .. traversal");
    CHECK(rec_log_export_is_forbidden_path("bad\x01name.log") == 1, "blocks control bytes");
    CHECK(rec_log_export_is_forbidden_path("cert/device.pem") == 1, "blocks .pem");
    CHECK(rec_log_export_is_forbidden_path("data/hilog/hilog_boot.log") == 0, "allows normal hilog file");
    CHECK(rec_log_export_is_forbidden_path("pstore/console-ramoops-0") == 0, "allows console-ramoops-0");

    /* SANITIZE-SUMMARY.txt formatter fits in legacy 1024-byte buffer and lists new categories */
    {
        rec_sanitize_stats_t zst;
        memset(&zst, 0, sizeof(zst));
        zst.cookie = 2U;
        zst.password = 3U;
        zst.sno = 1U;
        zst.cta_code = 1U;
        zst.fingerprint_uid = 2U;
        zst.camera_fuse_id = 1U;
        zst.api_key = 4U;
        char sbuf[1024];
        int sn = rec_log_format_sanitize_summary(&zst, sbuf, sizeof(sbuf));
        CHECK(sn > 0 && sn < (int)sizeof(sbuf) &&
              strstr(sbuf, "categories=23") != NULL &&
              strstr(sbuf, "location_keys") != NULL &&
              strstr(sbuf, "cookie=2") != NULL &&
              strstr(sbuf, "password=3") != NULL &&
              strstr(sbuf, "sno=1") != NULL &&
              strstr(sbuf, "cta_code=1") != NULL &&
              strstr(sbuf, "fingerprint_uid=2") != NULL &&
              strstr(sbuf, "camera_fuse_id=1") != NULL &&
              strstr(sbuf, "api_key=4") != NULL &&
              strstr(sbuf, "total_redactions=14") != NULL,
              "SANITIZE-SUMMARY.txt fits 1024B and reports all 23 categories");
    }

    /* P0-1 / P1-2 / R2-P0: Real repeated mismatch O(N^2) stress lines (32 KiB each) */
    {
        static const struct {
            const char *pat;
            const char *tail;
        } kPatCases[] = {
            { "sno=a/",    ""  },
            { "fp_id=a/",  ""  },
            { "[sno]: [",  ""  },
            { "[sno]: [",  "]" },
            { "[lat]: [",  ""  },
            { "[lat]: [",  "]" },
            { "sno=<a/",   " " },
            { "sno=<a/",   ">" },
            { "tel=x ",    ""  },
            { "gps=x ",    ""  },
            { "pwd=/a/b/", ""  }
        };
        const size_t target_len = 32768U;
        char *pbuf = (char *)malloc(target_len + 128U);
        CHECK(pbuf != NULL, "alloc 32KiB O(N) stress buffer");
        if (pbuf) {
            int all_fast_ok = 1;
            for (size_t pi = 0; pi < sizeof(kPatCases) / sizeof(kPatCases[0]); ++pi) {
                const char *pat = kPatCases[pi].pat;
                const char *tail = kPatCases[pi].tail;
                size_t pl = strlen(pat);
                size_t tl = strlen(tail);
                size_t off = 0U;
                while (off + pl < target_len) {
                    memcpy(pbuf + off, pat, pl);
                    off += pl;
                }
                if (tl > 0U) {
                    memcpy(pbuf + off, tail, tl);
                    off += tl;
                }
                pbuf[off++] = '\n';
                pbuf[off] = '\0';

                struct timespec t0, t1;
                clock_gettime(CLOCK_MONOTONIC, &t0);
                rec_sanitize_stats_t pst;
                memset(&pst, 0, sizeof(pst));
                char *pout = NULL;
                size_t pout_len = 0U;
                int rc = rec_log_sanitize_buffer(pbuf, off, &pout, &pout_len, &pst);
                clock_gettime(CLOCK_MONOTONIC, &t1);
                long long ms = (long long)(t1.tv_sec - t0.tv_sec) * 1000LL +
                               (long long)(t1.tv_nsec - t0.tv_nsec) / 1000000LL;
                if (rc != 0 || !pout || pst.total != 0U || ms > 500LL) {
                    fprintf(stderr, "  [SLOW/BAD] pat=%s tail=%s rc=%d total=%llu ms=%lld\n",
                            pat, tail, rc, (unsigned long long)pst.total, ms);
                    all_fast_ok = 0;
                }
                free(pout);
            }
            /* Repeated `password=<a/` + trailing space tests unbounded `scan_lim == len` no_gt memo */
            {
                const char *pat = "password=<a/";
                size_t pl = strlen(pat);
                size_t off = 0U;
                while (off + pl < target_len) {
                    memcpy(pbuf + off, pat, pl);
                    off += pl;
                }
                pbuf[off++] = ' ';
                pbuf[off++] = '\n';
                pbuf[off] = '\0';
                struct timespec t0, t1;
                clock_gettime(CLOCK_MONOTONIC, &t0);
                rec_sanitize_stats_t pst;
                memset(&pst, 0, sizeof(pst));
                char *pout = NULL;
                size_t pout_len = 0U;
                int rc = rec_log_sanitize_buffer(pbuf, off, &pout, &pout_len, &pst);
                clock_gettime(CLOCK_MONOTONIC, &t1);
                long long ms = (long long)(t1.tv_sec - t0.tv_sec) * 1000LL +
                               (long long)(t1.tv_nsec - t0.tv_nsec) / 1000000LL;
                if (rc != 0 || !pout || pst.password != 1U || ms > 500LL) {
                    fprintf(stderr, "  [SLOW/BAD] pat=password=<a/+space rc=%d pw=%llu ms=%lld\n",
                            rc, (unsigned long long)pst.password, ms);
                    all_fast_ok = 0;
                }
                free(pout);
            }
            /* Repeated Cookie idempotent marker line must also complete linearly with 0 new hits */
            {
                const char *pat = "Cookie: [REDACTED:COOKIE] ";
                size_t pl = strlen(pat);
                size_t off = 0U;
                while (off + pl < target_len) {
                    memcpy(pbuf + off, pat, pl);
                    off += pl;
                }
                pbuf[off++] = '\n';
                pbuf[off] = '\0';
                struct timespec t0, t1;
                clock_gettime(CLOCK_MONOTONIC, &t0);
                rec_sanitize_stats_t pst;
                memset(&pst, 0, sizeof(pst));
                char *pout = NULL;
                size_t pout_len = 0U;
                int rc = rec_log_sanitize_buffer(pbuf, off, &pout, &pout_len, &pst);
                clock_gettime(CLOCK_MONOTONIC, &t1);
                long long ms = (long long)(t1.tv_sec - t0.tv_sec) * 1000LL +
                               (long long)(t1.tv_nsec - t0.tv_nsec) / 1000000LL;
                /* First Cookie consumes full line and redacts trailing mixed content; Pass 2 is 0 & fast */
                if (rc != 0 || !pout || pst.cookie != 1U || ms > 500LL) {
                    all_fast_ok = 0;
                }
                if (pout) {
                    rec_sanitize_stats_t pst2;
                    memset(&pst2, 0, sizeof(pst2));
                    char *pout2 = NULL;
                    size_t pout2_len = 0U;
                    if (rec_log_sanitize_buffer(pout, pout_len, &pout2, &pout2_len, &pst2) != 0 ||
                        !pout2 || pst2.total != 0U) {
                        all_fast_ok = 0;
                    }
                    free(pout2);
                }
                free(pout);
            }
            CHECK(all_fast_ok == 1, "all 32KiB pathological mismatch lines finish linearly (<500ms)");
            free(pbuf);
        }
    }

    /* Filename formatter */
    char fn[64];
    CHECK(rec_log_export_make_filename(0ULL, fn, sizeof(fn)) == 0 &&
          strcmp(fn, "dijun_fault_bundle_00000000_000000.tar.gz") == 0,
          "epoch 0 deterministic filename");
    CHECK(rec_log_export_make_filename(1764518400ULL, fn, sizeof(fn)) == 0 &&
          strncmp(fn, "dijun_fault_bundle_2025", 23U) == 0 &&
          strstr(fn, ".tar.gz") != NULL,
          "UTC timestamp filename formatted via gmtime_r");
}

/* ==================== 2. End-to-End Bundle, Security & Degradation ==================== */
static void test_bundle_export_and_security(const char *td) {
    char root[512], pstore[560], tmpd[560], datar[560], out_outside[560], mir_d[560], p[640];
    snprintf(root, sizeof(root), "%s/exp_e2e", td);
    snprintf(pstore, sizeof(pstore), "%s/pstore", root);
    snprintf(tmpd, sizeof(tmpd), "%s/tmp", root);
    snprintf(datar, sizeof(datar), "%s/data", root);
    snprintf(out_outside, sizeof(out_outside), "%s/outside_secret.txt", td);
    snprintf(mir_d, sizeof(mir_d), "%s/Download", root);

    (void)mkdir(root, 0755);
    (void)mkdir(pstore, 0755);
    (void)mkdir(tmpd, 0755);
    (void)mkdir(datar, 0755);
    (void)mkdir(mir_d, 0755);
    snprintf(p, sizeof(p), "%s/log", datar); (void)mkdir(p, 0755);
    snprintf(p, sizeof(p), "%s/log/hilog", datar); (void)mkdir(p, 0755);
    snprintf(p, sizeof(p), "%s/log/faultlog", datar); (void)mkdir(p, 0755);
    snprintf(p, sizeof(p), "%s/log/faultlog/faultlogger", datar); (void)mkdir(p, 0755);
    snprintf(p, sizeof(p), "%s/log/selinux_audit", datar); (void)mkdir(p, 0755);
    snprintf(p, sizeof(p), "%s/vendor", datar); (void)mkdir(p, 0755);
    snprintf(p, sizeof(p), "%s/vendor/dijun", datar); (void)mkdir(p, 0755);
    snprintf(p, sizeof(p), "%s/app", datar); (void)mkdir(p, 0755);
    snprintf(p, sizeof(p), "%s/app/el2", datar); (void)mkdir(p, 0755);
    snprintf(p, sizeof(p), "%s/log/hilog/sms", datar); (void)mkdir(p, 0755);

    write_str(out_outside, "OUTSIDE_SYMLINK_ESCAPE_SECRET\n", 0644);

    /* pstore + symlink escape + trailing NUL padding */
    snprintf(p, sizeof(p), "%s/console-ramoops-0", pstore);
    const char ps_raw[] = "[   1.200000] panic sn=PS99887766 ip=8.8.8.8\n\0\0";
    write_bytes(p, ps_raw, sizeof(ps_raw) - 1U, 0644);
    snprintf(p, sizeof(p), "%s/escape_link", pstore);
    (void)symlink(out_outside, p);

    /* tmp *.log + non-log noise */
    snprintf(p, sizeof(p), "%s/recovery.log", tmpd);
    write_str(p, "[0.100s] boot wifi_ssid=LabNet bssid=aa:bb:cc:dd:ee:01\n", 0644);
    snprintf(p, sizeof(p), "%s/hdcd.log", tmpd);
    write_str(p, "hdcd peer 192.168.1.50 token=tok_hdcd_secret99\n", 0644);
    snprintf(p, sizeof(p), "%s/ignored.txt", tmpd);
    write_str(p, "should not be collected from /tmp\n", 0644);

    /* dmesg override */
    char dmesg_f[560];
    snprintf(dmesg_f, sizeof(dmesg_f), "%s/dmesg.sample", root);
    write_str(dmesg_f, "[   0.000000] androidboot.serialno=KMSG12345678 OK\n", 0644);

    /* /data logs + forbidden + symlink dir + FIFO + binary .gz + binary magic */
    snprintf(p, sizeof(p), "%s/log/hilog/hilog_001.log", datar);
    write_str(p, "I/net: user=tester@example.com phone=13812345678\n", 0644);
    snprintf(p, sizeof(p), "%s/log/hilog/hilog_002.gz", datar);
    const uint8_t gz_fake[] = { 0x1F, 0x8B, 0x08, 0x00, '8','6','1','2','3','4','5','6','7','8','9','0','1','2','3' };
    write_bytes(p, gz_fake, sizeof(gz_fake), 0644);
    snprintf(p, sizeof(p), "%s/log/hilog/sneaky_sql.log", datar);
    const uint8_t sql_fake[] = "SQLite format 3\0imei=861234567890123";
    write_bytes(p, sql_fake, sizeof(sql_fake), 0644);
    snprintf(p, sizeof(p), "%s/log/hilog/dir_escape", datar);
    (void)symlink(td, p);
    snprintf(p, sizeof(p), "%s/log/hilog/pipe_trap", datar);
    (void)mkfifo(p, 0644);
    snprintf(p, sizeof(p), "%s/log/hilog/sms/private.log", datar);
    write_str(p, "PRIVATE_SMS_BODY\n", 0644);
    snprintf(p, sizeof(p), "%s/app/el2/secret.log", datar);
    write_str(p, "PRIVATE_EL2_BODY\n", 0644);

    snprintf(p, sizeof(p), "%s/log/faultlog/faultlogger/cppcrash-100.txt", datar);
    write_str(p, "Process: demo Authorization: Bearer crash_tok_12345678\n", 0644);
    snprintf(p, sizeof(p), "%s/log/selinux_audit/avc.log", datar);
    write_str(p, "type=1400 audit(0.0:1): avc: denied { read }\n", 0644);
    snprintf(p, sizeof(p), "%s/vendor/dijun/boot.log", datar);
    write_str(p, "dijun boot ok mac=00:11:22:33:44:bc\n", 0644);
    snprintf(p, sizeof(p), "%s/vendor/dijun/note.txt", datar);
    write_str(p, "lat=39.904202 lon=116.407396\n", 0644);
    snprintf(p, sizeof(p), "%s/vendor/dijun/recovery_pin.hash", datar);
    write_str(p, "PBKDF2_HASH_MUST_NOT_EXPORT\n", 0644);
    snprintf(p, sizeof(p), "%s/vendor/dijun/location_keys.json", datar);
    write_str(p, "{\"amap_key\":\"FORBIDDEN_LOC_KEY_JSON\"}\n", 0644);
    snprintf(p, sizeof(p), "%s/vendor/dijun/location_keys.json.default", datar);
    write_str(p, "{\"baidu_ak\":\"FORBIDDEN_LOC_KEY_DEFAULT\"}\n", 0644);
    snprintf(p, sizeof(p), "%s/vendor/dijun/location_keys.txt", datar);
    write_str(p, "FORBIDDEN_LOC_KEY_TXT\n", 0644);
    snprintf(p, sizeof(p), "%s/vendor/dijun/device_private_key.log", datar);
    write_str(p, "FORBIDDEN_PRIVKEY_FILE_BODY\n", 0644);
    snprintf(p, sizeof(p), "%s/vendor/dijun/id_ed25519", datar);
    write_str(p, "FORBIDDEN_SSH_KEY_BODY\n", 0644);
    snprintf(p, sizeof(p), "%s/vendor/dijun/client.pem.bak", datar);
    write_str(p, "FORBIDDEN_PEM_BAK_BODY\n", 0644);

    /* Oversized file truncation + incompressible pseudo-random tail test */
    char big_p[640];
    snprintf(big_p, sizeof(big_p), "%s/log/hilog/big_trunc.log", datar);
    size_t big_sz = 12000U;
    char *big_buf = (char *)malloc(big_sz);
    CHECK(big_buf != NULL, "alloc big_trunc fixture");
    if (big_buf) {
        memset(big_buf, 'A', big_sz);
        memcpy(big_buf, "HEAD_DROPPED_MARKER\n", 20U);
        const char *tail_mark = "\nTAIL_KEPT_MARKER imei=861234567890123\n";
        memcpy(big_buf + big_sz - strlen(tail_mark), tail_mark, strlen(tail_mark));
        write_bytes(big_p, big_buf, big_sz, 0644);
        free(big_buf);
    }

    char out_r1[560], out_r2[560];
    snprintf(out_r1, sizeof(out_r1), "%s/bundle_r1.tar.gz", root);
    snprintf(out_r2, sizeof(out_r2), "%s/bundle_r2.tar.gz", root);

    rec_log_export_cfg_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.pstore_dir = pstore;
    cfg.tmp_log_dir = tmpd;
    cfg.recovery_log_path = NULL;
    cfg.data_root = datar;
    cfg.data_mounted = 1;
    cfg.dmesg_override_path = dmesg_f;
    cfg.status_summary = "slot=B battery=85%\n";
    cfg.out_tar_gz_path = out_r1;
    cfg.mirror_copy_dir = mir_d;
    cfg.max_file_bytes = 4096U;
    cfg.max_total_bytes = 2U * 1024U * 1024U;
    cfg.deterministic = 1;
    cfg.mtime_epoch = 0U;

    rec_log_export_result_t r1, r2;
    CHECK(rec_log_export_fault_bundle(&cfg, &r1) == 0 && r1.rc == 0, "e2e fault bundle R1 succeeds");
    CHECK(r1.data_state == REC_LOG_DATA_READABLE, "data_state is READABLE");
    CHECK(r1.dmesg_collected == 1, "dmesg collected");
    CHECK(r1.symlinks_blocked >= 2U, "both file and dir symlinks blocked");
    CHECK(r1.forbidden_blocked >= 6U, "sms dir, recovery_pin.hash, location_keys*, and private key files blocked");
    CHECK(r1.binary_skipped >= 2U, "binary .gz and SQLite magic skipped");
    CHECK(r1.files_truncated == 1U, "oversized log truncated cleanly");
    CHECK(r1.mirror_copied == 1 && access(r1.mirror_path, R_OK) == 0, "mirror copy synced to Download");
    CHECK(r1.sanitize.total >= 10U, "redactions recorded across collected sources");

    /* Clean R1 == R2 deterministic archive check */
    cfg.out_tar_gz_path = out_r2;
    cfg.mirror_copy_dir = NULL;
    CHECK(rec_log_export_fault_bundle(&cfg, &r2) == 0 &&
          r1.archive_bytes == r2.archive_bytes &&
          strcmp(r1.out_sha256_hex, r2.out_sha256_hex) == 0,
          "deterministic fault bundle export achieves R1 == R2 byte-for-byte");

    /* Verify with real `tar -tzf` and inspect extracted content */
    CHECK(run_gzip_tar_check(out_r1, "dijun_fault_bundle/SUMMARY.txt") == 0 &&
          run_gzip_tar_check(out_r1, "dijun_fault_bundle/SANITIZE-SUMMARY.txt") == 0,
          "tar -tzf validates self-contained gzip+ustar archive with SUMMARY.txt");
    char mem_buf[8192];
    CHECK(extract_tar_member(out_r1, "dijun_fault_bundle/SUMMARY.txt", mem_buf, sizeof(mem_buf)) > 0 &&
          strstr(mem_buf, "mode=PaeoniaOS Recovery") != NULL &&
          strstr(mem_buf, "pstore_status=CAPTURED") != NULL &&
          strstr(mem_buf, "pstore_files_collected=1") != NULL &&
          strstr(mem_buf, "pstore_ramoops_files=1") != NULL &&
          strstr(mem_buf, "dmesg_status=CAPTURED") != NULL &&
          strstr(mem_buf, "data_state=READABLE") != NULL &&
          strstr(mem_buf, "files_skipped=") != NULL &&
          strstr(mem_buf, "forbidden_blocked=") != NULL &&
          strstr(mem_buf, "total_redactions=") != NULL &&
          strstr(mem_buf, "cookie=") != NULL &&
          strstr(mem_buf, "password=") != NULL &&
          strstr(mem_buf, "sno=") != NULL &&
          strstr(mem_buf, "cta_code=") != NULL &&
          strstr(mem_buf, "fingerprint_uid=") != NULL &&
          strstr(mem_buf, "camera_fuse_id=") != NULL &&
          strstr(mem_buf, "api_key=") != NULL &&
          strstr(mem_buf, "\xC2\xB7") == NULL,
          "SUMMARY.txt reports brand/mode, pstore, dmesg, data_state, redaction breakdown, and skipped/blocked counts");
    CHECK(extract_tar_member(out_r1, "dijun_fault_bundle/MANIFEST.txt", mem_buf, sizeof(mem_buf)) > 0 &&
          strstr(mem_buf, "SKIP_SYMLINK") != NULL &&
          strstr(mem_buf, "SKIP_FORBIDDEN") != NULL &&
          strstr(mem_buf, "SKIP_NONREG") != NULL &&
          strstr(mem_buf, "SKIP_BINARY_UNSANITIZABLE") != NULL &&
          strstr(mem_buf, "TRUNCATED_FILE_LIMIT") != NULL &&
          strstr(mem_buf, "OUTSIDE_SYMLINK_ESCAPE_SECRET") == NULL &&
          strstr(mem_buf, "PRIVATE_EL2_BODY") == NULL &&
          strstr(mem_buf, "FORBIDDEN_LOC_KEY_JSON") == NULL &&
          strstr(mem_buf, "FORBIDDEN_LOC_KEY_DEFAULT") == NULL &&
          strstr(mem_buf, "FORBIDDEN_LOC_KEY_TXT") == NULL &&
          strstr(mem_buf, "FORBIDDEN_PRIVKEY_FILE_BODY") == NULL &&
          strstr(mem_buf, "FORBIDDEN_SSH_KEY_BODY") == NULL &&
          strstr(mem_buf, "FORBIDDEN_PEM_BAK_BODY") == NULL,
          "MANIFEST records skipped symlinks/forbidden/FIFO/binary/truncation cleanly");
    CHECK(extract_tar_member(out_r1, "dijun_fault_bundle/data/vendor_dijun/location_keys.txt", mem_buf, sizeof(mem_buf)) < 0 &&
          extract_tar_member(out_r1, "dijun_fault_bundle/data/vendor_dijun/location_keys.json", mem_buf, sizeof(mem_buf)) < 0 &&
          extract_tar_member(out_r1, "dijun_fault_bundle/data/vendor_dijun/location_keys.json.default", mem_buf, sizeof(mem_buf)) < 0 &&
          extract_tar_member(out_r1, "dijun_fault_bundle/data/vendor_dijun/device_private_key.log", mem_buf, sizeof(mem_buf)) < 0,
          "location_keys* and private key files are absent from archive");
    CHECK(extract_tar_member(out_r1, "dijun_fault_bundle/data/hilog/big_trunc.log", mem_buf, sizeof(mem_buf)) > 0 &&
          strstr(mem_buf, "TRUNCATED: kept tail") != NULL &&
          strstr(mem_buf, "TAIL_KEPT_MARKER") != NULL &&
          strstr(mem_buf, "HEAD_DROPPED_MARKER") == NULL &&
          strstr(mem_buf, "861234567890123") == NULL &&
          strstr(mem_buf, "[REDACTED:IMEI]") != NULL,
          "truncated log keeps sanitized tail and strips IMEI");
    CHECK(extract_tar_member(out_r1, "dijun_fault_bundle/FEEDBACK-TEMPLATE.txt", mem_buf, sizeof(mem_buf)) > 0 &&
          strstr(mem_buf, "ROM 版本") != NULL &&
          strstr(mem_buf, "必现或偶现") != NULL &&
          strstr(mem_buf, "简短复现步骤") != NULL &&
          strstr(mem_buf, "脱敏日志附件") != NULL &&
          strstr(mem_buf, "是否格机") == NULL &&
          strstr(mem_buf, "问题模块") == NULL &&
          strstr(mem_buf, "GitHub") == NULL &&
          strstr(mem_buf, "\xC2\xB7") == NULL,
          "embedded FEEDBACK-TEMPLATE.txt strictly contains only the 4 approved fields");

    /* Output symlink refusal (-ELOOP) */
    char out_sym[560];
    snprintf(out_sym, sizeof(out_sym), "%s/out_symlink.tar.gz", root);
    (void)symlink(out_outside, out_sym);
    cfg.out_tar_gz_path = out_sym;
    CHECK(rec_log_export_fault_bundle(&cfg, &r2) == -ELOOP, "refuses symlink at output path");

    /* Path traversal refusal (-EINVAL) */
    char out_trav[560];
    snprintf(out_trav, sizeof(out_trav), "%s/../escape.tar.gz", root);
    cfg.out_tar_gz_path = out_trav;
    CHECK(rec_log_export_fault_bundle(&cfg, &r2) == -EINVAL, "refuses .. traversal in output path");

    /* Mirror symlink leaf refusal */
    char mir_sym[640], out_ms[560];
    snprintf(out_ms, sizeof(out_ms), "%s/msym.tar.gz", root);
    snprintf(mir_sym, sizeof(mir_sym), "%s/msym.tar.gz", mir_d);
    (void)symlink(out_outside, mir_sym);
    cfg.out_tar_gz_path = out_ms;
    cfg.mirror_copy_dir = mir_d;
    CHECK(rec_log_export_fault_bundle(&cfg, &r2) == 0 && r2.mirror_copied == 0,
          "primary succeeds while symlink leaf in mirror dir is safely refused");

    /* Unmounted /data + mock /proc/mounts graceful degradation */
    char pm_f[560], out_unm[560];
    snprintf(pm_f, sizeof(pm_f), "%s/proc_mounts", root);
    write_str(pm_f, "tmpfs /tmp tmpfs rw 0 0\n", 0644);
    snprintf(out_unm, sizeof(out_unm), "%s/unmounted.tar.gz", root);
    cfg.out_tar_gz_path = out_unm;
    cfg.data_mounted = -1;
    cfg.proc_mounts_path = pm_f;
    cfg.mirror_copy_dir = mir_d;
    CHECK(rec_log_export_fault_bundle(&cfg, &r2) == 0 &&
          r2.data_state == REC_LOG_DATA_UNMOUNTED &&
          r2.mirror_copied == 0,
          "unmounted /data degrades gracefully without mirroring");
    CHECK(extract_tar_member(out_unm, "dijun_fault_bundle/MANIFEST.txt", mem_buf, sizeof(mem_buf)) > 0 &&
          strstr(mem_buf, "DATA_LOCKED_OR_UNMOUNTED") != NULL,
          "unmounted /data records DATA_LOCKED_OR_UNMOUNTED in MANIFEST");
    CHECK(extract_tar_member(out_unm, "dijun_fault_bundle/SUMMARY.txt", mem_buf, sizeof(mem_buf)) > 0 &&
          strstr(mem_buf, "data_state=DATA_LOCKED_OR_UNMOUNTED") != NULL,
          "unmounted /data SUMMARY.txt reflects DATA_LOCKED_OR_UNMOUNTED");

    /* Partial locked & all-locked (fscrypt-like openable dir with 0 readable files) simulation */
    if (geteuid() != 0) {
        char hl_dir[640], out_lock[560];
        snprintf(hl_dir, sizeof(hl_dir), "%s/log/hilog", datar);
        (void)chmod(hl_dir, 0000);
        snprintf(out_lock, sizeof(out_lock), "%s/partial_locked.tar.gz", root);
        cfg.out_tar_gz_path = out_lock;
        cfg.data_mounted = 1;
        cfg.mirror_copy_dir = mir_d;
        CHECK(rec_log_export_fault_bundle(&cfg, &r2) == 0 &&
              r2.data_state == REC_LOG_DATA_PARTIAL_LOCKED &&
              r2.mirror_copied == 0 &&
              r2.files_collected >= 5U,
              "locked hilog dir yields PARTIAL_LOCKED, still collects readable unencrypted logs");
        CHECK(extract_tar_member(out_lock, "dijun_fault_bundle/MANIFEST.txt", mem_buf, sizeof(mem_buf)) > 0 &&
              strstr(mem_buf, "DATA_LOCKED_OR_UNMOUNTED") != NULL,
              "partial locked /data annotates locked dir as DATA_LOCKED_OR_UNMOUNTED");
        (void)chmod(hl_dir, 0755);

        /* All-locked fscrypt simulation: dir is readable (nokey filenames visible), all files EACCES/ENOKEY */
        char fsc_data[560], fsc_hl[640], fsc_file[700], out_fsc[560];
        snprintf(fsc_data, sizeof(fsc_data), "%s/fsc_data", root);
        snprintf(fsc_hl, sizeof(fsc_hl), "%s/log", fsc_data);
        (void)mkdir(fsc_data, 0755); (void)mkdir(fsc_hl, 0755);
        snprintf(fsc_hl, sizeof(fsc_hl), "%s/log/hilog", fsc_data);
        (void)mkdir(fsc_hl, 0755);
        snprintf(fsc_file, sizeof(fsc_file), "%s/AgAA_nokey_ciphertext_entry", fsc_hl);
        write_str(fsc_file, "encrypted_blob", 0000);
        snprintf(out_fsc, sizeof(out_fsc), "%s/all_locked.tar.gz", root);
        rec_log_export_cfg_t fcfg = cfg;
        fcfg.data_root = fsc_data;
        fcfg.data_mounted = 1;
        fcfg.out_tar_gz_path = out_fsc;
        fcfg.mirror_copy_dir = mir_d;
        CHECK(rec_log_export_fault_bundle(&fcfg, &r2) == 0 &&
              r2.data_state == REC_LOG_DATA_LOCKED_FSCRYPT &&
              strcmp(rec_log_data_state_str(r2.data_state), "DATA_LOCKED_OR_UNMOUNTED") == 0 &&
              r2.mirror_copied == 0,
              "all-locked fscrypt-like dir (openable dir, 0 readable files) yields DATA_LOCKED_OR_UNMOUNTED");
        (void)chmod(fsc_file, 0644);
    }

    /* Long HarmonyOS CppCrash filename (> 100 bytes) must NEVER abort archive export */
    {
        char lf_data[560], lf_dir[640], lf_file[800], out_lf1[560], out_lf2[560];
        snprintf(lf_data, sizeof(lf_data), "%s/long_data", root);
        (void)mkdir(lf_data, 0755);
        snprintf(lf_dir, sizeof(lf_dir), "%s/log", lf_data); (void)mkdir(lf_dir, 0755);
        snprintf(lf_dir, sizeof(lf_dir), "%s/log/faultlog", lf_data); (void)mkdir(lf_dir, 0755);
        snprintf(lf_dir, sizeof(lf_dir), "%s/log/faultlog/faultlogger", lf_data); (void)mkdir(lf_dir, 0755);
        snprintf(lf_file, sizeof(lf_file),
                 "%s/cppcrash-com.huawei.hmos.photos.mediaanalysis.service.extension-20010045-202612051511301234567890.log",
                 lf_dir);
        write_str(lf_file, "Process: longname imei=861234567890123\n", 0644);
        snprintf(out_lf1, sizeof(out_lf1), "%s/long_r1.tar.gz", root);
        snprintf(out_lf2, sizeof(out_lf2), "%s/long_r2.tar.gz", root);
        rec_log_export_cfg_t lcfg = cfg;
        lcfg.data_root = lf_data;
        lcfg.data_mounted = 1;
        lcfg.mirror_copy_dir = NULL;
        lcfg.out_tar_gz_path = out_lf1;
        rec_log_export_result_t lr1, lr2;
        CHECK(rec_log_export_fault_bundle(&lcfg, &lr1) == 0 && lr1.rc == 0 &&
              run_gzip_tar_check(out_lf1, "dijun_fault_bundle/data/faultlogger/cppcrash-") == 0,
              ">100-byte faultlogger filename deterministically shortened and archived cleanly");
        lcfg.out_tar_gz_path = out_lf2;
        CHECK(rec_log_export_fault_bundle(&lcfg, &lr2) == 0 &&
              strcmp(lr1.out_sha256_hex, lr2.out_sha256_hex) == 0,
              ">100-byte filename archive maintains R1 == R2 determinism");
        CHECK(extract_tar_member(out_lf1, "dijun_fault_bundle/MANIFEST.txt", mem_buf, sizeof(mem_buf)) > 0 &&
              strstr(mem_buf, "renamed_from=") != NULL,
              "MANIFEST records original filename when >96-byte leaf is shortened");
    }

    /* Missing / empty sources & disabled live klog + Stored-block fallback test */
    char empty_d[560], rand_d[560], out_empty[560], out_rand[560];
    snprintf(empty_d, sizeof(empty_d), "%s/nonexistent_dir", root);
    snprintf(out_empty, sizeof(out_empty), "%s/empty.tar.gz", root);
    rec_log_export_cfg_t ecfg;
    memset(&ecfg, 0, sizeof(ecfg));
    ecfg.pstore_dir = empty_d;
    ecfg.tmp_log_dir = empty_d;
    ecfg.recovery_log_path = empty_d;
    ecfg.data_root = empty_d;
    ecfg.data_mounted = 0;
    ecfg.disable_live_klog = 1;
    ecfg.out_tar_gz_path = out_empty;
    ecfg.deterministic = 1;
    CHECK(rec_log_export_fault_bundle(&ecfg, &r2) == 0 && r2.files_collected == 0U &&
          run_gzip_tar_check(out_empty, "dijun_fault_bundle/MANIFEST.txt") == 0,
          "all-missing sources still emit valid gzip+ustar archive");
    CHECK(extract_tar_member(out_empty, "dijun_fault_bundle/SUMMARY.txt", mem_buf, sizeof(mem_buf)) > 0 &&
          strstr(mem_buf, "pstore_status=MISSING") != NULL &&
          strstr(mem_buf, "pstore_files_collected=0") != NULL &&
          strstr(mem_buf, "dmesg_status=UNAVAILABLE") != NULL &&
          strstr(mem_buf, "data_state=DATA_LOCKED_OR_UNMOUNTED") != NULL,
          "all-missing SUMMARY.txt accurately records MISSING pstore and UNAVAILABLE dmesg");

    /* High-entropy printable ASCII (> 65535 B) to exercise multi-block & stored-block DEFLATE fallback */
    snprintf(rand_d, sizeof(rand_d), "%s/rand_ps", root);
    (void)mkdir(rand_d, 0755);
    snprintf(p, sizeof(p), "%s/entropy.txt", rand_d);
    size_t rsz = 90000U;
    char *rb = (char *)malloc(rsz);
    if (rb) {
        uint32_t x = 0x12345678U;
        for (size_t k = 0; k < rsz; ++k) {
            x ^= x << 13; x ^= x >> 17; x ^= x << 5;
            rb[k] = (char)('!' + (x % 90U));
            if ((k & 127U) == 127U) rb[k] = '\n';
        }
        write_bytes(p, rb, rsz, 0644);
        free(rb);
    }
    snprintf(out_rand, sizeof(out_rand), "%s/rand.tar.gz", root);
    ecfg.pstore_dir = rand_d;
    ecfg.out_tar_gz_path = out_rand;
    CHECK(rec_log_export_fault_bundle(&ecfg, &r2) == 0 &&
          run_gzip_tar_check(out_rand, "dijun_fault_bundle/pstore/entropy.txt") == 0,
          "high-entropy >64KiB payload exercises multi-block stored DEFLATE fallback cleanly");

    /* Base64 writer check */
    char b64_f[560];
    snprintf(b64_f, sizeof(b64_f), "%s/r1.b64", root);
    int bfd = open(b64_f, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    CHECK(bfd >= 0 && rec_log_export_write_base64_fd(out_r1, bfd) == 0, "base64 stream write succeeds");
    if (bfd >= 0) close(bfd);
    struct stat bst;
    CHECK(stat(b64_f, &bst) == 0 && (uint64_t)bst.st_size >= (r1.archive_bytes * 4ULL) / 3ULL,
          "base64 output size matches RFC 4648 expansion");
}

/* ==================== 3. UI fastbootd Key Index & Advanced Menu ==================== */
static void test_ui_fastbootd_index_and_adv_export(const char *td) {
    rec_pin_state_t pin;
    (void)rec_pin_load_state(NULL, &pin);
    rec_ui_ctx_t ui;
    CHECK(rec_ui_init(&ui, NULL, REC_THEME_OLED_DARK, &pin, noop_present_cb, NULL, NULL) == 0,
          "headless rec_ui_init succeeds");
    CHECK(REC_UI_HOME_ITEMS == 12 && ui.focused_home_idx == 0,
          "Home menu retains exact 12-item count and initial focus index 0");

    /* CRITICAL REGRESSION: VUP x2 + PWR x1 MUST enter Fastbootd (index 10) */
    rec_ui_focus_step(&ui, -1); /* 0 -> 11 (Power Off) */
    CHECK(ui.focused_home_idx == 11, "Home VUP #1 focuses index 11 (Power Off)");
    rec_ui_focus_step(&ui, -1); /* 11 -> 10 (Fastbootd) */
    CHECK(ui.focused_home_idx == 10, "Home VUP #2 focuses index 10 (Fastbootd)");
    rec_ui_activate_focused(&ui);
    CHECK(rec_ui_pop_action(&ui) == REC_ACT_ENTER_FASTBOOTD,
          "Home VUP x2 + PWR x1 dispatches REC_ACT_ENTER_FASTBOOTD (zero drift)");

    /* Navigate via hardware keys from Home (0) -> Advanced (8) -> Export Fault Bundle (3) */
    ui.focused_home_idx = 0;
    for (int i = 0; i < 8; ++i) rec_ui_focus_step(&ui, +1);
    CHECK(ui.focused_home_idx == 8, "Home VDN x8 focuses index 8 (Advanced)");
    rec_ui_activate_focused(&ui);
    CHECK(ui.current_view == REC_VIEW_ADVANCED, "PWR on index 8 opens REC_VIEW_ADVANCED");

    rec_ui_focus_step(&ui, -1); /* 0 -> 3 (Export Fault Bundle) */
    CHECK(ui.focused_adv_idx == 3, "Advanced VUP x1 focuses card 3 (Export Fault Bundle)");
    rec_ui_activate_focused(&ui);
    CHECK(rec_ui_pop_action(&ui) == REC_ACT_EXPORT_FAULT_BUNDLE,
          "Advanced PWR on card 3 dispatches REC_ACT_EXPORT_FAULT_BUNDLE");

    /* Touch tap on card 4 (x=600, y=1296) */
    rec_ui_tick(&ui, 16U);
    rec_ui_set_pointer(&ui, 600, 1296, 1); rec_ui_tick(&ui, 20U);
    rec_ui_set_pointer(&ui, 600, 1296, 0); rec_ui_tick(&ui, 20U);
    CHECK(rec_ui_pop_action(&ui) == REC_ACT_EXPORT_FAULT_BUNDLE,
          "Touch tap on Advanced card 4 dispatches REC_ACT_EXPORT_FAULT_BUNDLE");

    /* Bilingual copy verification */
    CHECK(strcmp(rec_tr(REC_LANG_ZH, REC_STR_ADV_EXPORT_OTG), "导出脱敏故障包") == 0 &&
          strcmp(rec_tr(REC_LANG_EN, REC_STR_ADV_EXPORT_OTG), "Export Fault Bundle") == 0,
          "Advanced card 4 bilingual labels match spec");
    rec_ui_destroy(&ui);

    /* PIN-gated check when 6-digit PIN configured & locked */
    char pin_f[512];
    snprintf(pin_f, sizeof(pin_f), "%s/exp_pin.hash", td);
    uint8_t salt[16] = { 1,2,3,4,5,6,7,8,8,7,6,5,4,3,2,1 };
    (void)rec_pin_write_hash_file(pin_f, "246810", salt, 1000U);
    rec_pin_state_t lpin;
    CHECK(rec_pin_load_state(pin_f, &lpin) == 0 && lpin.configured == 1 && lpin.unlocked == 0,
          "load locked PIN fixture");
    rec_ui_ctx_t lui;
    CHECK(rec_ui_init(&lui, NULL, REC_THEME_OLED_DARK, &lpin, noop_present_cb, NULL, NULL) == 0,
          "init UI with locked PIN");
    lui.pin_gate_locked = 0; /* test per-action sensitive gate directly */
    rec_ui_show_view(&lui, REC_VIEW_ADVANCED);
    rec_ui_focus_step(&lui, -1);
    rec_ui_activate_focused(&lui);
    CHECK(lui.current_view == REC_VIEW_PIN_PAD &&
          lui.deferred_sensitive_action == REC_ACT_EXPORT_FAULT_BUNDLE &&
          rec_ui_pop_action(&lui) == REC_ACT_NONE,
          "fault bundle export honors 6-digit PIN sensitive gate");
    rec_ui_destroy(&lui);
}

/* ==================== 4. 8-Thread TSan Concurrency Stress ==================== */
typedef struct {
    int tid;
    const char *pstore_dir;
    const char *dmesg_file;
    char out_path[560];
    char sha[65];
    int ok;
} thr_arg_t;

static void *tsan_worker(void *arg) {
    thr_arg_t *ta = (thr_arg_t *)arg;
    rec_log_export_cfg_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.pstore_dir = ta->pstore_dir;
    cfg.tmp_log_dir = ta->pstore_dir;
    cfg.recovery_log_path = "/nonexistent_rec_log_tsan_sentinel";
    cfg.data_mounted = 0;
    cfg.dmesg_override_path = ta->dmesg_file;
    cfg.out_tar_gz_path = ta->out_path;
    cfg.deterministic = 1;
    cfg.mtime_epoch = 0U;

    rec_log_export_result_t res;
    int rc = rec_log_export_fault_bundle(&cfg, &res);
    if (rc == 0 && res.sanitize.total == 2U) {
        memcpy(ta->sha, res.out_sha256_hex, 65U);
        ta->ok = 1;
    }
    return NULL;
}

static void test_tsan_8_threads(const char *td) {
    char tdir[512], ps[560], dm[560], f1[600];
    snprintf(tdir, sizeof(tdir), "%s/tsan_exp", td);
    snprintf(ps, sizeof(ps), "%s/ps", tdir);
    snprintf(dm, sizeof(dm), "%s/dm.txt", tdir);
    (void)mkdir(tdir, 0755);
    (void)mkdir(ps, 0755);
    snprintf(f1, sizeof(f1), "%s/console-ramoops-0", ps);
    write_str(f1, "sn=TSAN123456\n", 0644);
    write_str(dm, "ip=203.0.113.9\n", 0644);

    thr_arg_t args[8];
    pthread_t th[8];
    for (int i = 0; i < 8; ++i) {
        memset(&args[i], 0, sizeof(args[i]));
        args[i].tid = i;
        args[i].pstore_dir = ps;
        args[i].dmesg_file = dm;
        snprintf(args[i].out_path, sizeof(args[i].out_path), "%s/t%d.tar.gz", tdir, i);
        CHECK(pthread_create(&th[i], NULL, tsan_worker, &args[i]) == 0, "spawn tsan worker");
    }
    for (int i = 0; i < 8; ++i) (void)pthread_join(th[i], NULL);

    int all_ok = 1;
    int all_eq = 1;
    for (int i = 0; i < 8; ++i) {
        if (!args[i].ok) all_ok = 0;
        if (i > 0 && strcmp(args[i].sha, args[0].sha) != 0) all_eq = 0;
    }
    CHECK(all_ok == 1 && all_eq == 1, "8 concurrent fault-bundle exports succeed with identical SHA-256");
}

int main(void) {
    int fd_before = count_open_fds();
    const char *tmp_base = getenv("TMPDIR");
    if (!tmp_base || !tmp_base[0]) tmp_base = "/tmp";
    char tmpl[512];
    snprintf(tmpl, sizeof(tmpl), "%s/ut_rec_log_exp_XXXXXX", tmp_base);
    char *td = mkdtemp(tmpl);
    CHECK(td != NULL, "mkdtemp test sandbox");
    if (td) {
        test_sanitizer_23_categories();
        test_sanitizer_benign_and_edges();
        test_bundle_export_and_security(td);
        test_ui_fastbootd_index_and_adv_export(td);
        test_tsan_8_threads(td);
        rm_tree_local(td);
    }
    int fd_after = count_open_fds();
    int fd_delta = (fd_before >= 0 && fd_after >= 0) ? (fd_after - fd_before) : 0;
    printf("CORE_TEST_SUMMARY passed=%d failed=%d fd_delta=%d\n", g_passed, g_failed, fd_delta);
    return (g_failed == 0 && fd_delta == 0) ? 0 : 1;
}

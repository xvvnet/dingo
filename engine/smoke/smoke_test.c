/*
 * Nonprivileged end-to-end smoke test for Dingo's embedded meow-rs engine.
 *
 * Links directly against target/engine/libmeow_core.a using
 * target/engine/meow_core.h and target/engine/link-flags.txt to verify:
 *   1. Mihomo YAML dialect validation & patching (anytls, hysteria2, socks5,
 *      fallback group, dialer-proxy chain, fake-ip DNS, loopback-only listeners).
 *   2. Real fake-ip DNS synthesis via meow_engine_test_dns, direct UDP/53
 *      listener queries, and the in-TUN lwIP -> meow-dns pipeline
 *      (meow_tun_start + meow_tun_health_probe + meow_tun_ingest/egress).
 *   3. Real scheduled fallback health-check probes firing on meow_engine_start
 *      and reconciling to updated probe specs on meow_engine_reload, then
 *      stopping cleanly on meow_engine_stop.
 *   4. Real end-to-end TCP request using a synthesized fake IP (28.0.0.0/8) ->
 *      reverse fake-ip hostname lookup -> rule match -> socks5 exit chained via
 *      dialer-proxy through a fallback group (skipping dead primary to live
 *      secondary) -> local HTTP server.
 *   5. Opt-in completed-TCP diagnostics overlay (dingo_enable_diagnostics /
 *      dingo_recent_diagnostics): default OFF, enabled sampling with strict
 *      field sanitization, seen-ID dedup, and opt-out reset with no backfill.
 *
 * Runs completely unprivileged and offline against ephemeral 127.0.0.1 ports.
 */

#include "meow_core.h"

/* Dingo diagnostics & local flow overlay symbols (intentionally excluded from upstream meow_core.h). */
extern void dingo_enable_diagnostics(int enabled);
extern char *dingo_recent_diagnostics(void);
extern char *dingo_recent_flows(void);

#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <unistd.h>

#define FAIL(fmt, ...)                                                         \
    do {                                                                       \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__,         \
                ##__VA_ARGS__);                                                \
        exit(1);                                                               \
    } while (0)

#define CHECK(cond, fmt, ...)                                                  \
    do {                                                                       \
        if (!(cond)) {                                                         \
            FAIL(fmt, ##__VA_ARGS__);                                          \
        }                                                                      \
    } while (0)

static atomic_int g_stop_servers = 0;
static atomic_int g_probe_start_hits = 0;
static atomic_int g_probe_reload_hits = 0;
static atomic_int g_hello_hits = 0;
static atomic_int g_front_socks_connects = 0;
static atomic_int g_exit_socks_connects = 0;

static pthread_mutex_t g_exit_meta_mu = PTHREAD_MUTEX_INITIALIZER;
static uint8_t g_exit_last_atyp = 0;
static char g_exit_last_host[256] = {0};
static uint16_t g_exit_last_port = 0;

static char g_home_dir[256] = {0};

static void cleanup_home_dir(void) {
    if (g_home_dir[0] != '\0') {
        char cmd[512];
        snprintf(cmd, sizeof(cmd), "rm -rf '%s'", g_home_dir);
        (void)system(cmd);
    }
}

/* -------------------------------------------------------------------------- */
/* Socket helpers                                                             */
/* -------------------------------------------------------------------------- */

static int set_recv_timeout(int fd, int timeout_ms) {
    struct timeval tv;
    tv.tv_sec = timeout_ms / 1000;
    tv.tv_usec = (timeout_ms % 1000) * 1000;
    return setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
}

static ssize_t read_exact(int fd, void *buf, size_t n) {
    uint8_t *p = (uint8_t *)buf;
    size_t got = 0;
    while (got < n) {
        ssize_t r = recv(fd, p + got, n - got, 0);
        if (r < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        if (r == 0) return -1;
        got += (size_t)r;
    }
    return (ssize_t)got;
}

static int write_all(int fd, const void *buf, size_t n) {
    const uint8_t *p = (const uint8_t *)buf;
    size_t sent = 0;
    while (sent < n) {
        ssize_t w = send(fd, p + sent, n - sent, 0);
        if (w < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        if (w == 0) return -1;
        sent += (size_t)w;
    }
    return 0;
}

static int listen_loopback_tcp(uint16_t *out_port) {
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    CHECK(fd >= 0, "socket(TCP) failed: %s", strerror(errno));
    int one = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = 0;

    CHECK(bind(fd, (struct sockaddr *)&addr, sizeof(addr)) == 0,
          "bind(TCP 127.0.0.1:0) failed: %s", strerror(errno));
    CHECK(listen(fd, 64) == 0, "listen failed: %s", strerror(errno));

    socklen_t len = sizeof(addr);
    CHECK(getsockname(fd, (struct sockaddr *)&addr, &len) == 0,
          "getsockname failed: %s", strerror(errno));
    *out_port = ntohs(addr.sin_port);
    return fd;
}

static uint16_t pick_free_tcp_port(void) {
    uint16_t port = 0;
    int fd = listen_loopback_tcp(&port);
    close(fd);
    return port;
}

static uint16_t pick_free_udp_port(void) {
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    CHECK(fd >= 0, "socket(UDP) failed: %s", strerror(errno));

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = 0;

    CHECK(bind(fd, (struct sockaddr *)&addr, sizeof(addr)) == 0,
          "bind(UDP 127.0.0.1:0) failed: %s", strerror(errno));
    socklen_t len = sizeof(addr);
    CHECK(getsockname(fd, (struct sockaddr *)&addr, &len) == 0,
          "getsockname(UDP) failed: %s", strerror(errno));
    uint16_t port = ntohs(addr.sin_port);
    close(fd);
    return port;
}

static int bind_loopback_udp(uint16_t *out_port) {
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    CHECK(fd >= 0, "socket(AF_INET, SOCK_DGRAM) failed: %s", strerror(errno));

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = 0;

    CHECK(bind(fd, (struct sockaddr *)&addr, sizeof(addr)) == 0,
          "bind(UDP 127.0.0.1:0) failed: %s", strerror(errno));
    socklen_t len = sizeof(addr);
    CHECK(getsockname(fd, (struct sockaddr *)&addr, &len) == 0,
          "getsockname(UDP) failed: %s", strerror(errno));
    *out_port = ntohs(addr.sin_port);
    return fd;
}

/* Accepts TCP connections and intentionally stalls (never replies) to trigger meow's 5s DIAL_TIMEOUT. */
static void *stall_server_thread(void *arg) {
    int lfd = (int)(intptr_t)arg;
    int held[16];
    int nheld = 0;
    while (!atomic_load(&g_stop_servers)) {
        struct pollfd pfd = {.fd = lfd, .events = POLLIN};
        if (poll(&pfd, 1, 100) <= 0) continue;
        int cfd = accept(lfd, NULL, NULL);
        if (cfd >= 0) {
            if (nheld < 16) {
                held[nheld++] = cfd;
            } else {
                close(cfd);
            }
        }
    }
    for (int i = 0; i < nheld; i++) {
        close(held[i]);
    }
    close(lfd);
    return NULL;
}

/* Local loopback UDP echo server for real SOCKS5 UDP ASSOCIATE end-to-end verification. */
static void *udp_echo_server_thread(void *arg) {
    int ufd = (int)(intptr_t)arg;
    while (!atomic_load(&g_stop_servers)) {
        struct pollfd pfd = {.fd = ufd, .events = POLLIN};
        if (poll(&pfd, 1, 100) <= 0) continue;
        uint8_t buf[2048];
        struct sockaddr_in peer;
        socklen_t plen = sizeof(peer);
        ssize_t n = recvfrom(ufd, buf, sizeof(buf), 0, (struct sockaddr *)&peer, &plen);
        if (n > 0) {
            (void)sendto(ufd, buf, (size_t)n, 0, (struct sockaddr *)&peer, plen);
        }
    }
    close(ufd);
    return NULL;
}

static int connect_ipv4(struct in_addr ip, uint16_t port) {
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return -1;
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr = ip;
    addr.sin_port = htons(port);
    if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        close(fd);
        return -1;
    }
    return fd;
}

static void relay_bidirectional(int a, int b) {
    struct pollfd pfds[2];
    uint8_t buf[4096];
    bool a_open = true;
    bool b_open = true;

    while ((a_open || b_open) && !atomic_load(&g_stop_servers)) {
        pfds[0].fd = a_open ? a : -1;
        pfds[0].events = POLLIN;
        pfds[0].revents = 0;
        pfds[1].fd = b_open ? b : -1;
        pfds[1].events = POLLIN;
        pfds[1].revents = 0;

        int rc = poll(pfds, 2, 200);
        if (rc < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (rc == 0) continue;

        if (a_open && (pfds[0].revents & (POLLIN | POLLHUP | POLLERR))) {
            ssize_t n = recv(a, buf, sizeof(buf), 0);
            if (n <= 0) {
                a_open = false;
                shutdown(b, SHUT_WR);
            } else if (write_all(b, buf, (size_t)n) != 0) {
                break;
            }
        }
        if (b_open && (pfds[1].revents & (POLLIN | POLLHUP | POLLERR))) {
            ssize_t n = recv(b, buf, sizeof(buf), 0);
            if (n <= 0) {
                b_open = false;
                shutdown(a, SHUT_WR);
            } else if (write_all(a, buf, (size_t)n) != 0) {
                break;
            }
        }
    }
}

/* -------------------------------------------------------------------------- */
/* Local HTTP probe & echo server                                             */
/* -------------------------------------------------------------------------- */

static void *http_conn_thread(void *arg) {
    int cfd = (int)(intptr_t)arg;
    set_recv_timeout(cfd, 3000);

    char req[2048];
    size_t used = 0;
    while (used + 1 < sizeof(req)) {
        ssize_t n = recv(cfd, req + used, sizeof(req) - 1 - used, 0);
        if (n <= 0) break;
        used += (size_t)n;
        req[used] = '\0';
        if (strstr(req, "\r\n\r\n") != NULL) break;
    }

    if (strncmp(req, "GET /probe-start ", 17) == 0) {
        atomic_fetch_add(&g_probe_start_hits, 1);
        const char *resp =
            "HTTP/1.1 204 No Content\r\n"
            "Content-Length: 0\r\n"
            "Connection: close\r\n\r\n";
        (void)write_all(cfd, resp, strlen(resp));
    } else if (strncmp(req, "GET /probe-reload ", 18) == 0) {
        atomic_fetch_add(&g_probe_reload_hits, 1);
        const char *resp =
            "HTTP/1.1 204 No Content\r\n"
            "Content-Length: 0\r\n"
            "Connection: close\r\n\r\n";
        (void)write_all(cfd, resp, strlen(resp));
    } else if (strncmp(req, "GET /hello ", 11) == 0) {
        atomic_fetch_add(&g_hello_hits, 1);
        const char *resp =
            "HTTP/1.1 200 OK\r\n"
            "Content-Type: text/plain\r\n"
            "Content-Length: 10\r\n"
            "Connection: close\r\n\r\n"
            "dingo-ok!\n";
        (void)write_all(cfd, resp, strlen(resp));
    } else {
        const char *resp =
            "HTTP/1.1 404 Not Found\r\n"
            "Content-Length: 0\r\n"
            "Connection: close\r\n\r\n";
        (void)write_all(cfd, resp, strlen(resp));
    }
    close(cfd);
    return NULL;
}

static void *http_server_thread(void *arg) {
    int lfd = (int)(intptr_t)arg;
    while (!atomic_load(&g_stop_servers)) {
        struct pollfd pfd = {.fd = lfd, .events = POLLIN, .revents = 0};
        int rc = poll(&pfd, 1, 100);
        if (rc <= 0) continue;
        int cfd = accept(lfd, NULL, NULL);
        if (cfd < 0) continue;
        pthread_t th;
        if (pthread_create(&th, NULL, http_conn_thread, (void *)(intptr_t)cfd) == 0) {
            pthread_detach(th);
        } else {
            close(cfd);
        }
    }
    close(lfd);
    return NULL;
}

/* -------------------------------------------------------------------------- */
/* Minimal RFC 1928 SOCKS5 TCP CONNECT server (used for front & exit hops)    */
/* -------------------------------------------------------------------------- */

typedef struct SocksServerConfig {
    int listen_fd;
    bool is_exit;
} SocksServerConfig;

typedef struct SocksConnArg {
    int cfd;
    bool is_exit;
} SocksConnArg;

static void *socks5_conn_thread(void *arg) {
    SocksConnArg *ca = (SocksConnArg *)arg;
    int cfd = ca->cfd;
    bool is_exit = ca->is_exit;
    free(ca);

    set_recv_timeout(cfd, 5000);

    uint8_t greet[2];
    if (read_exact(cfd, greet, 2) < 0 || greet[0] != 0x05) {
        close(cfd);
        return NULL;
    }
    uint8_t methods[256];
    if (greet[1] > 0 && read_exact(cfd, methods, greet[1]) < 0) {
        close(cfd);
        return NULL;
    }
    uint8_t method_reply[2] = {0x05, 0x00}; /* NO AUTH */
    if (write_all(cfd, method_reply, 2) != 0) {
        close(cfd);
        return NULL;
    }

    uint8_t req_hdr[4];
    if (read_exact(cfd, req_hdr, 4) < 0 || req_hdr[0] != 0x05 || req_hdr[1] != 0x01) {
        uint8_t err_reply[10] = {0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0};
        (void)write_all(cfd, err_reply, sizeof(err_reply));
        close(cfd);
        return NULL;
    }

    uint8_t atyp = req_hdr[3];
    struct in_addr dst_ip;
    memset(&dst_ip, 0, sizeof(dst_ip));
    char host_buf[256] = {0};

    if (atyp == 0x01) {
        uint8_t raw_ip[4];
        if (read_exact(cfd, raw_ip, 4) < 0) {
            close(cfd);
            return NULL;
        }
        memcpy(&dst_ip, raw_ip, 4);
        inet_ntop(AF_INET, &dst_ip, host_buf, sizeof(host_buf));
    } else if (atyp == 0x03) {
        uint8_t dlen = 0;
        if (read_exact(cfd, &dlen, 1) < 0 || read_exact(cfd, host_buf, dlen) < 0) {
            close(cfd);
            return NULL;
        }
        host_buf[dlen] = '\0';
        /* Map synthetic test domains (and localhost) to loopback IPv4. */
        if (strcmp(host_buf, "chain-target.example.test") == 0 ||
            strcmp(host_buf, "diag-enabled.example.test") == 0 ||
            strcmp(host_buf, "diag-disabled.example.test") == 0 ||
            strcmp(host_buf, "active-live.example.test") == 0 ||
            strcmp(host_buf, "localhost") == 0) {
            dst_ip.s_addr = htonl(INADDR_LOOPBACK);
        } else if (inet_pton(AF_INET, host_buf, &dst_ip) != 1) {
            uint8_t err_reply[10] = {0x05, 0x04, 0x00, 0x01, 0, 0, 0, 0, 0, 0};
            (void)write_all(cfd, err_reply, sizeof(err_reply));
            close(cfd);
            return NULL;
        }
    } else {
        uint8_t err_reply[10] = {0x05, 0x08, 0x00, 0x01, 0, 0, 0, 0, 0, 0};
        (void)write_all(cfd, err_reply, sizeof(err_reply));
        close(cfd);
        return NULL;
    }

    uint8_t port_be[2];
    if (read_exact(cfd, port_be, 2) < 0) {
        close(cfd);
        return NULL;
    }
    uint16_t dst_port = (uint16_t)((port_be[0] << 8) | port_be[1]);

    if (is_exit) {
        atomic_fetch_add(&g_exit_socks_connects, 1);
        /* Record user traffic targeting chain-target.example.test (ignore probe IPv4 hits). */
        if (atyp == 0x03) {
            pthread_mutex_lock(&g_exit_meta_mu);
            g_exit_last_atyp = atyp;
            snprintf(g_exit_last_host, sizeof(g_exit_last_host), "%s", host_buf);
            g_exit_last_port = dst_port;
            pthread_mutex_unlock(&g_exit_meta_mu);
        }
    } else {
        atomic_fetch_add(&g_front_socks_connects, 1);
    }

    int ufd = connect_ipv4(dst_ip, dst_port);
    if (ufd < 0) {
        uint8_t err_reply[10] = {0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0};
        (void)write_all(cfd, err_reply, sizeof(err_reply));
        close(cfd);
        return NULL;
    }

    uint8_t ok_reply[10] = {0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0};
    if (write_all(cfd, ok_reply, sizeof(ok_reply)) != 0) {
        close(ufd);
        close(cfd);
        return NULL;
    }

    relay_bidirectional(cfd, ufd);
    close(ufd);
    close(cfd);
    return NULL;
}

static void *socks5_server_thread(void *arg) {
    SocksServerConfig *cfg = (SocksServerConfig *)arg;
    int lfd = cfg->listen_fd;
    bool is_exit = cfg->is_exit;
    free(cfg);

    while (!atomic_load(&g_stop_servers)) {
        struct pollfd pfd = {.fd = lfd, .events = POLLIN, .revents = 0};
        int rc = poll(&pfd, 1, 100);
        if (rc <= 0) continue;
        int cfd = accept(lfd, NULL, NULL);
        if (cfd < 0) continue;

        SocksConnArg *ca = (SocksConnArg *)malloc(sizeof(SocksConnArg));
        if (!ca) {
            close(cfd);
            continue;
        }
        ca->cfd = cfd;
        ca->is_exit = is_exit;

        pthread_t th;
        if (pthread_create(&th, NULL, socks5_conn_thread, ca) == 0) {
            pthread_detach(th);
        } else {
            free(ca);
            close(cfd);
        }
    }
    close(lfd);
    return NULL;
}

/* -------------------------------------------------------------------------- */
/* DNS & raw IPv4/UDP packet helpers                                          */
/* -------------------------------------------------------------------------- */

static size_t build_dns_a_query(uint16_t id, const char *qname, uint8_t *out, size_t cap) {
    CHECK(cap >= 64, "dns query buffer too small");
    size_t pos = 0;
    out[pos++] = (uint8_t)(id >> 8);
    out[pos++] = (uint8_t)(id & 0xff);
    out[pos++] = 0x01; /* RD=1 */
    out[pos++] = 0x00;
    out[pos++] = 0x00;
    out[pos++] = 0x01; /* QDCOUNT=1 */
    memset(out + pos, 0, 6);
    pos += 6;

    const char *p = qname;
    while (*p) {
        const char *dot = strchr(p, '.');
        size_t len = dot ? (size_t)(dot - p) : strlen(p);
        CHECK(len > 0 && len < 64 && pos + 1 + len + 5 < cap, "invalid qname: %s", qname);
        out[pos++] = (uint8_t)len;
        memcpy(out + pos, p, len);
        pos += len;
        if (!dot) break;
        p = dot + 1;
    }
    out[pos++] = 0x00;
    out[pos++] = 0x00;
    out[pos++] = 0x01; /* QTYPE=A */
    out[pos++] = 0x00;
    out[pos++] = 0x01; /* QCLASS=IN */
    return pos;
}

static size_t skip_dns_name(const uint8_t *msg, size_t len, size_t off) {
    size_t steps = 0;
    while (off < len && steps++ < 128) {
        uint8_t b = msg[off];
        if (b == 0) return off + 1;
        if ((b & 0xc0) == 0xc0) {
            if (off + 1 >= len) return 0;
            return off + 2;
        }
        off += 1 + (size_t)b;
    }
    return 0;
}

static bool parse_dns_first_a_record(const uint8_t *msg, size_t len, uint16_t expected_id,
                                     uint8_t out_ip[4]) {
    if (len < 12) return false;
    uint16_t id = (uint16_t)((msg[0] << 8) | msg[1]);
    if (id != expected_id) return false;
    if ((msg[2] & 0x80) == 0) return false; /* must be QR=1 response */
    if ((msg[3] & 0x0f) != 0) return false; /* must be NOERROR */

    uint16_t qdcount = (uint16_t)((msg[4] << 8) | msg[5]);
    uint16_t ancount = (uint16_t)((msg[6] << 8) | msg[7]);
    if (ancount == 0) return false;

    size_t off = 12;
    for (uint16_t i = 0; i < qdcount; i++) {
        off = skip_dns_name(msg, len, off);
        if (off == 0 || off + 4 > len) return false;
        off += 4;
    }
    for (uint16_t i = 0; i < ancount; i++) {
        off = skip_dns_name(msg, len, off);
        if (off == 0 || off + 10 > len) return false;
        uint16_t rtype = (uint16_t)((msg[off] << 8) | msg[off + 1]);
        uint16_t rclass = (uint16_t)((msg[off + 2] << 8) | msg[off + 3]);
        uint16_t rdlen = (uint16_t)((msg[off + 8] << 8) | msg[off + 9]);
        off += 10;
        if (off + rdlen > len) return false;
        if (rtype == 1 && rclass == 1 && rdlen == 4) {
            memcpy(out_ip, msg + off, 4);
            return true;
        }
        off += rdlen;
    }
    return false;
}

static uint16_t ipv4_checksum(const uint8_t *hdr, size_t len) {
    uint32_t sum = 0;
    for (size_t i = 0; i + 1 < len; i += 2) {
        sum += (uint32_t)((hdr[i] << 8) | hdr[i + 1]);
    }
    while (sum >> 16) {
        sum = (sum & 0xffffu) + (sum >> 16);
    }
    return (uint16_t)(~sum);
}

static size_t build_ipv4_udp_packet(const uint8_t src_ip[4], uint16_t src_port,
                                    const uint8_t dst_ip[4], uint16_t dst_port,
                                    const uint8_t *payload, size_t payload_len,
                                    uint8_t *out, size_t cap) {
    size_t total = 20 + 8 + payload_len;
    CHECK(total <= cap, "packet buffer too small");
    memset(out, 0, 28);
    out[0] = 0x45;
    out[2] = (uint8_t)(total >> 8);
    out[3] = (uint8_t)(total & 0xff);
    out[6] = 0x40; /* DF */
    out[8] = 64;   /* TTL */
    out[9] = 17;   /* UDP */
    memcpy(out + 12, src_ip, 4);
    memcpy(out + 16, dst_ip, 4);
    uint16_t csum = ipv4_checksum(out, 20);
    out[10] = (uint8_t)(csum >> 8);
    out[11] = (uint8_t)(csum & 0xff);

    size_t udp_len = 8 + payload_len;
    out[20] = (uint8_t)(src_port >> 8);
    out[21] = (uint8_t)(src_port & 0xff);
    out[22] = (uint8_t)(dst_port >> 8);
    out[23] = (uint8_t)(dst_port & 0xff);
    out[24] = (uint8_t)(udp_len >> 8);
    out[25] = (uint8_t)(udp_len & 0xff);
    out[26] = 0;
    out[27] = 0; /* UDP checksum 0 legal for IPv4 */
    memcpy(out + 28, payload, payload_len);
    return total;
}

typedef struct TunDnsCapture {
    pthread_mutex_t mu;
    pthread_cond_t cv;
    uint16_t expected_dst_port;
    uint16_t expected_dns_id;
    bool got_reply;
    uint8_t resolved_ip[4];
} TunDnsCapture;

static void tun_egress_cb(void *ctx, const uint8_t *data, uintptr_t len) {
    TunDnsCapture *cap = (TunDnsCapture *)ctx;
    if (!cap || !data || len < 28) return;
    if ((data[0] >> 4) != 4) return;
    size_t ihl = (size_t)(data[0] & 0x0f) * 4;
    if (ihl < 20 || len < ihl + 8) return;
    if (data[9] != 17) return; /* UDP */

    uint16_t src_port = (uint16_t)((data[ihl] << 8) | data[ihl + 1]);
    uint16_t dst_port = (uint16_t)((data[ihl + 2] << 8) | data[ihl + 3]);
    if (src_port != 53 || dst_port != cap->expected_dst_port) return;

    const uint8_t *dns_payload = data + ihl + 8;
    size_t dns_len = (size_t)len - (ihl + 8);
    uint8_t ip[4];
    if (parse_dns_first_a_record(dns_payload, dns_len, cap->expected_dns_id, ip)) {
        pthread_mutex_lock(&cap->mu);
        memcpy(cap->resolved_ip, ip, 4);
        cap->got_reply = true;
        pthread_cond_signal(&cap->cv);
        pthread_mutex_unlock(&cap->mu);
    }
}

/* -------------------------------------------------------------------------- */
/* Helpers for config patching, UDP DNS query, SOCKS5 client, waiting         */
/* -------------------------------------------------------------------------- */

static char *patch_yaml_checked(const char *raw_yaml, int mixed_port, int allow_lan, int dns_port) {
    int needed = meow_patch_config(raw_yaml, mixed_port, allow_lan, dns_port, NULL, 0);
    CHECK(needed > 0, "meow_patch_config size query failed: %s", meow_core_last_error());
    char *out = (char *)malloc((size_t)needed + 1);
    CHECK(out != NULL, "malloc failed");
    int written = meow_patch_config(raw_yaml, mixed_port, allow_lan, dns_port, out, needed + 1);
    CHECK(written == needed, "meow_patch_config write failed (%d != %d): %s",
          written, needed, meow_core_last_error());
    return out;
}

static void write_file_str(const char *path, const char *content) {
    FILE *f = fopen(path, "wb");
    CHECK(f != NULL, "fopen(%s) failed: %s", path, strerror(errno));
    size_t n = strlen(content);
    CHECK(fwrite(content, 1, n, f) == n, "fwrite(%s) failed", path);
    CHECK(fclose(f) == 0, "fclose(%s) failed", path);
}

static bool query_udp_dns_fakeip(uint16_t dns_port, const char *qname, uint8_t out_ip[4]) {
    uint8_t qbuf[256];
    const uint16_t dns_id = 0x4242;
    size_t qlen = build_dns_a_query(dns_id, qname, qbuf, sizeof(qbuf));

    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    CHECK(fd >= 0, "socket(UDP) failed");
    set_recv_timeout(fd, 500);

    struct sockaddr_in dst;
    memset(&dst, 0, sizeof(dst));
    dst.sin_family = AF_INET;
    dst.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    dst.sin_port = htons(dns_port);

    /* Retry briefly in case the async DNS listener task is still binding. */
    for (int attempt = 0; attempt < 20; attempt++) {
        (void)sendto(fd, qbuf, qlen, 0, (struct sockaddr *)&dst, sizeof(dst));
        uint8_t rbuf[512];
        ssize_t n = recvfrom(fd, rbuf, sizeof(rbuf), 0, NULL, NULL);
        if (n > 0 && parse_dns_first_a_record(rbuf, (size_t)n, dns_id, out_ip)) {
            close(fd);
            return true;
        }
        usleep(100 * 1000);
    }
    close(fd);
    return false;
}

static bool wait_for_atomic_at_least(atomic_int *counter, int target, int timeout_ms) {
    int waited = 0;
    while (waited < timeout_ms) {
        if (atomic_load(counter) >= target) return true;
        usleep(50 * 1000);
        waited += 50;
    }
    return atomic_load(counter) >= target;
}

static void check_diagnostics_empty(const char *context) {
    char *json = dingo_recent_diagnostics();
    CHECK(json != NULL, "dingo_recent_diagnostics returned NULL (%s)", context);
    CHECK(strcmp(json, "{\"connections\":[]}") == 0,
          "expected empty diagnostics payload (%s), got: %s", context, json);
    meow_string_free(json);
}

static bool poll_diagnostics_nonempty(char *out, size_t cap, int timeout_ms) {
    int waited = 0;
    while (waited < timeout_ms) {
        char *json = dingo_recent_diagnostics();
        CHECK(json != NULL, "dingo_recent_diagnostics returned NULL while polling");
        if (strcmp(json, "{\"connections\":[]}") != 0) {
            snprintf(out, cap, "%s", json);
            meow_string_free(json);
            return true;
        }
        meow_string_free(json);
        usleep(50 * 1000);
        waited += 50;
    }
    return false;
}

static void check_flows_empty(const char *context) {
    char *json = dingo_recent_flows();
    CHECK(json != NULL, "dingo_recent_flows returned NULL (%s)", context);
    CHECK(strcmp(json, "{\"activeTcp\":0,\"flows\":[],\"partial\":false}") == 0,
          "expected empty flows payload (%s), got: %s", context, json);
    meow_string_free(json);
}

static bool extract_json_object_for_domain(const char *json, const char *domain,
                                           char *out, size_t cap) {
    char needle[320];
    snprintf(needle, sizeof(needle), "\"domain\":\"%s\"", domain);
    const char *hit = strstr(json, needle);
    if (!hit) return false;
    const char *start = hit;
    while (start > json && *start != '{') start--;
    const char *end = strchr(hit, '}');
    if (!end || *start != '{') return false;
    size_t len = (size_t)(end - start + 1);
    if (len >= cap) len = cap - 1;
    memcpy(out, start, len);
    out[len] = '\0';
    return true;
}

static bool poll_flows_contains(const char *needle, char *out, size_t cap, int timeout_ms) {
    int waited = 0;
    while (waited < timeout_ms) {
        char *json = dingo_recent_flows();
        CHECK(json != NULL, "dingo_recent_flows returned NULL while polling");
        if (strstr(json, needle) != NULL) {
            snprintf(out, cap, "%s", json);
            meow_string_free(json);
            return true;
        }
        meow_string_free(json);
        usleep(50 * 1000);
        waited += 50;
    }
    return false;
}

static bool poll_diagnostics_contains(const char *needle, char *out, size_t cap, int timeout_ms) {
    int waited = 0;
    while (waited < timeout_ms) {
        char *json = dingo_recent_diagnostics();
        CHECK(json != NULL, "dingo_recent_diagnostics returned NULL while polling");
        if (strstr(json, needle) != NULL) {
            snprintf(out, cap, "%s", json);
            meow_string_free(json);
            return true;
        }
        meow_string_free(json);
        usleep(50 * 1000);
        waited += 50;
    }
    return false;
}

static void socks5_tcp_domain_attempt(uint16_t mixed_port, const char *domain, uint16_t target_port,
                                      int recv_timeout_ms) {
    struct in_addr lo = {.s_addr = htonl(INADDR_LOOPBACK)};
    int fd = connect_ipv4(lo, mixed_port);
    CHECK(fd >= 0, "failed to connect to mixed listener for %s", domain);
    set_recv_timeout(fd, recv_timeout_ms);

    const uint8_t greet[3] = {0x05, 0x01, 0x00};
    CHECK(write_all(fd, greet, sizeof(greet)) == 0, "SOCKS5 greet send failed (%s)", domain);
    uint8_t greply[2];
    CHECK(read_exact(fd, greply, 2) == 2 && greply[0] == 0x05 && greply[1] == 0x00,
          "SOCKS5 greet reply unexpected (%s)", domain);

    size_t dlen = strlen(domain);
    uint8_t creq[300];
    creq[0] = 0x05; creq[1] = 0x01; creq[2] = 0x00; creq[3] = 0x03;
    creq[4] = (uint8_t)dlen;
    memcpy(creq + 5, domain, dlen);
    creq[5 + dlen] = (uint8_t)(target_port >> 8);
    creq[6 + dlen] = (uint8_t)(target_port & 0xff);
    CHECK(write_all(fd, creq, 7 + dlen) == 0, "SOCKS5 CONNECT domain send failed (%s)", domain);

    uint8_t creply[10];
    if (read_exact(fd, creply, 10) == 10 && creply[0] == 0x05 && creply[1] == 0x00) {
        const char *probe = "GET / HTTP/1.1\r\nHost: probe\r\nConnection: close\r\n\r\n";
        (void)write_all(fd, probe, strlen(probe));
        char drain[256];
        while (recv(fd, drain, sizeof(drain), 0) > 0) {
        }
    }
    close(fd);
}

static int socks5_udp_associate_open(uint16_t mixed_port, struct sockaddr_in *relay_out) {
    struct in_addr lo = {.s_addr = htonl(INADDR_LOOPBACK)};
    int ctrl = connect_ipv4(lo, mixed_port);
    CHECK(ctrl >= 0, "failed to connect to mixed listener for UDP ASSOCIATE");
    set_recv_timeout(ctrl, 3000);

    const uint8_t greet[3] = {0x05, 0x01, 0x00};
    CHECK(write_all(ctrl, greet, sizeof(greet)) == 0, "UDP ASSOCIATE greet failed");
    uint8_t greply[2];
    CHECK(read_exact(ctrl, greply, 2) == 2 && greply[0] == 0x05 && greply[1] == 0x00,
          "UDP ASSOCIATE greet reply bad");

    const uint8_t req[10] = {0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0};
    CHECK(write_all(ctrl, req, sizeof(req)) == 0, "UDP ASSOCIATE request send failed");
    uint8_t reply[10];
    CHECK(read_exact(ctrl, reply, 10) == 10 && reply[0] == 0x05 && reply[1] == 0x00 &&
              reply[3] == 0x01,
          "UDP ASSOCIATE reply unexpected: ver=%u rep=%u atyp=%u", reply[0], reply[1], reply[3]);

    memset(relay_out, 0, sizeof(*relay_out));
    relay_out->sin_family = AF_INET;
    memcpy(&relay_out->sin_addr.s_addr, reply + 4, 4);
    memcpy(&relay_out->sin_port, reply + 8, 2);
    return ctrl;
}

static void socks5_udp_send_domain(int ufd, const struct sockaddr_in *relay_addr,
                                   const char *domain, uint16_t dst_port, const char *payload) {
    size_t dlen = strlen(domain);
    size_t plen = strlen(payload);
    uint8_t pkt[512];
    pkt[0] = 0; pkt[1] = 0; pkt[2] = 0; pkt[3] = 0x03;
    pkt[4] = (uint8_t)dlen;
    memcpy(pkt + 5, domain, dlen);
    pkt[5 + dlen] = (uint8_t)(dst_port >> 8);
    pkt[6 + dlen] = (uint8_t)(dst_port & 0xff);
    memcpy(pkt + 7 + dlen, payload, plen);
    ssize_t sent = sendto(ufd, pkt, 7 + dlen + plen, 0,
                          (const struct sockaddr *)relay_addr, sizeof(*relay_addr));
    CHECK(sent == (ssize_t)(7 + dlen + plen), "UDP sendto failed for %s: %s", domain, strerror(errno));
}

static uint64_t parse_json_u64_field(const char *json, const char *key_prefix) {
    const char *p = strstr(json, key_prefix);
    CHECK(p != NULL, "diagnostics JSON missing field %s in: %s", key_prefix, json);
    p += strlen(key_prefix);
    char *end = NULL;
    unsigned long long val = strtoull(p, &end, 10);
    CHECK(end != p, "diagnostics JSON field %s is not numeric in: %s", key_prefix, json);
    return (uint64_t)val;
}

static void socks5_http_get_via_ipv4(uint16_t mixed_port, const uint8_t target_ip[4],
                                     uint16_t target_port, const char *host_header,
                                     char *resp_out, size_t resp_cap) {
    struct in_addr lo = {.s_addr = htonl(INADDR_LOOPBACK)};
    int fd = -1;
    for (int attempt = 0; attempt < 20 && fd < 0; attempt++) {
        fd = connect_ipv4(lo, mixed_port);
        if (fd < 0) usleep(100 * 1000);
    }
    CHECK(fd >= 0, "failed to connect to engine mixed listener 127.0.0.1:%u", mixed_port);
    set_recv_timeout(fd, 5000);

    /* SOCKS5 greeting: version 5, 1 method: NO AUTH */
    const uint8_t greet[3] = {0x05, 0x01, 0x00};
    CHECK(write_all(fd, greet, sizeof(greet)) == 0, "SOCKS5 greet send failed");
    uint8_t greply[2];
    CHECK(read_exact(fd, greply, 2) == 2 && greply[0] == 0x05 && greply[1] == 0x00,
          "SOCKS5 greet reply unexpected: %02x %02x", greply[0], greply[1]);

    /* SOCKS5 CONNECT using literal IPv4 fake-IP (NOT domain name!) */
    uint8_t creq[10] = {
        0x05, 0x01, 0x00, 0x01,
        target_ip[0], target_ip[1], target_ip[2], target_ip[3],
        (uint8_t)(target_port >> 8), (uint8_t)(target_port & 0xff),
    };
    CHECK(write_all(fd, creq, sizeof(creq)) == 0, "SOCKS5 CONNECT send failed");

    uint8_t creply[4];
    CHECK(read_exact(fd, creply, 4) == 4 && creply[0] == 0x05 && creply[1] == 0x00,
          "SOCKS5 CONNECT failed: ver=%u rep=%u", creply[0], creply[1]);
    /* Drain bound address in reply */
    if (creply[3] == 0x01) {
        uint8_t skip[6];
        CHECK(read_exact(fd, skip, 6) == 6, "SOCKS5 reply ipv4 drain failed");
    } else if (creply[3] == 0x04) {
        uint8_t skip[18];
        CHECK(read_exact(fd, skip, 18) == 18, "SOCKS5 reply ipv6 drain failed");
    } else if (creply[3] == 0x03) {
        uint8_t dlen = 0;
        CHECK(read_exact(fd, &dlen, 1) == 1, "SOCKS5 reply domain len failed");
        uint8_t skip[258];
        CHECK(read_exact(fd, skip, (size_t)dlen + 2) == (ssize_t)(dlen + 2),
              "SOCKS5 reply domain drain failed");
    }

    char http_req[512];
    int hlen = snprintf(http_req, sizeof(http_req),
                        "GET /hello HTTP/1.1\r\n"
                        "Host: %s\r\n"
                        "Connection: close\r\n\r\n",
                        host_header);
    CHECK(hlen > 0 && write_all(fd, http_req, (size_t)hlen) == 0, "HTTP GET send failed");

    size_t total = 0;
    while (total + 1 < resp_cap) {
        ssize_t n = recv(fd, resp_out + total, resp_cap - 1 - total, 0);
        if (n <= 0) break;
        total += (size_t)n;
    }
    resp_out[total] = '\0';
    close(fd);
}

static void build_mihomo_yaml(char *buf, size_t cap, uint16_t dead_front_port,
                              uint16_t stall_port, uint16_t front_socks_port,
                              uint16_t exit_socks_port, uint16_t target_http_port,
                              const char *probe_path) {
    int n = snprintf(
        buf, cap,
        "strict: true\n"
        "mode: rule\n"
        "log-level: info\n"
        "hosts:\n"
        "  udp-ok.example.test: 127.0.0.1\n"
        "  udp-blocked.example.test: 127.0.0.1\n"
        "  udp-failed.example.test: 127.0.0.1\n"
        "proxies:\n"
        "  - name: edge-anytls\n"
        "    type: anytls\n"
        "    server: 192.0.2.10\n"
        "    port: 443\n"
        "    password: \"synthetic-anytls-password\"\n"
        "    sni: edge.example.test\n"
        "    alpn:\n"
        "      - h2\n"
        "      - http/1.1\n"
        "    client-fingerprint: chrome\n"
        "    skip-cert-verify: true\n"
        "    udp: true\n"
        "  - name: edge-hy2\n"
        "    type: hysteria2\n"
        "    server: 192.0.2.11\n"
        "    port: 8443\n"
        "    ports: \"20000-20010\"\n"
        "    hop-interval: 30\n"
        "    password: \"synthetic-hy2-password\"\n"
        "    up: \"50 Mbps\"\n"
        "    down: \"100 Mbps\"\n"
        "    obfs: salamander\n"
        "    obfs-password: \"synthetic-obfs\"\n"
        "    sni: hy2.example.test\n"
        "    skip-cert-verify: true\n"
        "    udp: true\n"
        "  - name: front-dead\n"
        "    type: socks5\n"
        "    server: 127.0.0.1\n"
        "    port: %u\n"
        "    udp: true\n"
        "  - name: stall-socks\n"
        "    type: socks5\n"
        "    server: 127.0.0.1\n"
        "    port: %u\n"
        "  - name: front-live\n"
        "    type: socks5\n"
        "    server: 127.0.0.1\n"
        "    port: %u\n"
        "    udp: true\n"
        "  - name: exit-chained\n"
        "    type: socks5\n"
        "    server: 127.0.0.1\n"
        "    port: %u\n"
        "    udp: true\n"
        "    dialer-proxy: front-fallback\n"
        "proxy-groups:\n"
        "  - name: front-fallback\n"
        "    type: fallback\n"
        "    proxies:\n"
        "      - front-dead\n"
        "      - front-live\n"
        "    url: http://127.0.0.1:%u%s\n"
        "    interval: 1\n"
        "    lazy: false\n"
        "  - name: PROXY\n"
        "    type: select\n"
        "    proxies:\n"
        "      - exit-chained\n"
        "      - edge-anytls\n"
        "      - edge-hy2\n"
        "      - front-fallback\n"
        "      - DIRECT\n"
        "rules:\n"
        "  - DOMAIN,blocked-tcp.example.test,REJECT\n"
        "  - DOMAIN,failed-tcp.example.test,front-dead\n"
        "  - DOMAIN,timeout-tcp.example.test,stall-socks\n"
        "  - DOMAIN,udp-ok.example.test,DIRECT\n"
        "  - DOMAIN,udp-blocked.example.test,REJECT\n"
        "  - DOMAIN,udp-failed.example.test,front-dead\n"
        "  - DOMAIN,chain-target.example.test,PROXY\n"
        "  - MATCH,PROXY\n",
        dead_front_port, stall_port, front_socks_port, exit_socks_port, target_http_port,
        probe_path);
    CHECK(n > 0 && (size_t)n < cap, "YAML buffer overflow");
}

int main(void) {
    /* A probe may close while the loopback relay is still writing. Have send()
     * return EPIPE to its caller instead of terminating the whole test. */
    CHECK(signal(SIGPIPE, SIG_IGN) != SIG_ERR, "cannot configure SIGPIPE");
    char tmp_template[] = "/tmp/dingo-engine-smoke.XXXXXX";
    char *home_dir = mkdtemp(tmp_template);
    CHECK(home_dir != NULL, "mkdtemp failed: %s", strerror(errno));
    snprintf(g_home_dir, sizeof(g_home_dir), "%s", home_dir);
    atexit(cleanup_home_dir);

    printf("[1/9] Initializing real meow-rs engine (home=%s)\n", home_dir);
    meow_core_init();
    meow_core_set_home_dir(home_dir);
    CHECK(meow_engine_is_running() == 0, "engine should not be running initially");
    CHECK(meow_resident_bytes() > 0, "meow_resident_bytes must be non-zero on macOS");
    check_diagnostics_empty("before engine start (default off)");
    check_flows_empty("before engine start");

    /* Start local unprivileged HTTP target, front/exit SOCKS5, stall TCP, and UDP echo servers. */
    uint16_t target_http_port = 0;
    uint16_t front_socks_port = 0;
    uint16_t exit_socks_port = 0;
    uint16_t stall_port = 0;
    uint16_t udp_echo_port = 0;
    int http_lfd = listen_loopback_tcp(&target_http_port);
    int front_lfd = listen_loopback_tcp(&front_socks_port);
    int exit_lfd = listen_loopback_tcp(&exit_socks_port);
    int stall_lfd = listen_loopback_tcp(&stall_port);
    int udp_echo_fd = bind_loopback_udp(&udp_echo_port);

    uint16_t dead_front_port = pick_free_tcp_port();
    uint16_t mixed_port = pick_free_tcp_port();
    uint16_t dns_port = pick_free_udp_port();

    pthread_t http_th, front_th, exit_th, stall_th, udp_th;
    CHECK(pthread_create(&http_th, NULL, http_server_thread, (void *)(intptr_t)http_lfd) == 0,
          "http thread create failed");
    CHECK(pthread_create(&stall_th, NULL, stall_server_thread, (void *)(intptr_t)stall_lfd) == 0,
          "stall thread create failed");
    CHECK(pthread_create(&udp_th, NULL, udp_echo_server_thread, (void *)(intptr_t)udp_echo_fd) == 0,
          "udp echo thread create failed");

    SocksServerConfig *front_cfg = (SocksServerConfig *)malloc(sizeof(SocksServerConfig));
    front_cfg->listen_fd = front_lfd;
    front_cfg->is_exit = false;
    CHECK(pthread_create(&front_th, NULL, socks5_server_thread, front_cfg) == 0,
          "front socks thread create failed");

    SocksServerConfig *exit_cfg = (SocksServerConfig *)malloc(sizeof(SocksServerConfig));
    exit_cfg->listen_fd = exit_lfd;
    exit_cfg->is_exit = true;
    CHECK(pthread_create(&exit_th, NULL, socks5_server_thread, exit_cfg) == 0,
          "exit socks thread create failed");

    printf("[2/9] Validating Mihomo dialect (anytls, hysteria2, socks5, fallback + dialer-proxy)\n");
    const char *bad_yaml = "proxies: [unclosed\n";
    CHECK(meow_engine_validate_config(bad_yaml, (int)strlen(bad_yaml)) != 0,
          "malformed YAML unexpectedly passed validation");
    const char *bad_strict_yaml =
        "strict: true\n"
        "proxies:\n"
        "  - name: broken\n"
        "    type: definitely-not-a-protocol\n";
    CHECK(meow_engine_validate_config(bad_strict_yaml, (int)strlen(bad_strict_yaml)) != 0,
          "strict unknown-protocol YAML unexpectedly passed validation");

    char raw_yaml_v1[4096];
    build_mihomo_yaml(raw_yaml_v1, sizeof(raw_yaml_v1), dead_front_port, stall_port,
                      front_socks_port, exit_socks_port, target_http_port, "/probe-start");
    CHECK(meow_engine_validate_config(raw_yaml_v1, (int)strlen(raw_yaml_v1)) == 0,
          "valid Mihomo YAML rejected: %s", meow_core_last_error());

    char *patched_v1 = patch_yaml_checked(raw_yaml_v1, mixed_port, 0, dns_port);
    CHECK(strstr(patched_v1, "enhanced-mode: fake-ip") != NULL, "patched YAML missing fake-ip");
    CHECK(strstr(patched_v1, "fake-ip-range: 28.0.0.0/8") != NULL, "patched YAML missing fake-ip-range");
    CHECK(strstr(patched_v1, "store-fake-ip: true") != NULL, "patched YAML missing store-fake-ip");
    CHECK(strstr(patched_v1, "allow-lan: false") != NULL, "patched YAML missing allow-lan: false");
    CHECK(strstr(patched_v1, "bind-address: 127.0.0.1") != NULL, "patched YAML missing loopback bind");
    CHECK(strstr(patched_v1, "external-controller: 127.0.0.1:") != NULL,
          "patched YAML missing loopback external-controller");
    CHECK(strstr(patched_v1, "secret:") != NULL, "patched YAML missing bearer secret");
    CHECK(strstr(patched_v1, "GLOBAL") != NULL, "patched YAML missing GLOBAL selector");
    CHECK(meow_engine_validate_config(patched_v1, (int)strlen(patched_v1)) == 0,
          "patched YAML rejected: %s", meow_core_last_error());

    char cfg_v1_path[512];
    snprintf(cfg_v1_path, sizeof(cfg_v1_path), "%s/effective-v1.yaml", home_dir);
    write_file_str(cfg_v1_path, patched_v1);
    free(patched_v1);

    printf("[3/9] Starting engine (mixed=127.0.0.1:%u, dns=127.0.0.1:%u)\n", mixed_port, dns_port);
    CHECK(meow_engine_start(cfg_v1_path) == 0, "meow_engine_start failed: %s", meow_core_last_error());
    CHECK(meow_engine_is_running() == 1, "engine reported not running after start");

    printf("[4/9] Verifying scheduled fallback health checks fire automatically on load\n");
    CHECK(wait_for_atomic_at_least(&g_probe_start_hits, 1, 6000),
          "scheduled health-check probe did not fire on meow_engine_start (hits=%d)",
          atomic_load(&g_probe_start_hits));
    printf("      observed %d scheduled start probe hit(s) (front socks connects=%d)\n",
           atomic_load(&g_probe_start_hits), atomic_load(&g_front_socks_connects));

    printf("[5/9] Verifying real fake-ip DNS (FFI API, UDP listener, and in-TUN lwIP path)\n");
    /* 5a: FFI DNS API */
    char api_ip_buf[128] = {0};
    int api_dns_len = meow_engine_test_dns("api-dns.example.test", 3000, api_ip_buf, sizeof(api_ip_buf));
    CHECK(api_dns_len > 0 && strncmp(api_ip_buf, "28.", 3) == 0,
          "meow_engine_test_dns did not synthesize 28.0.0.0/8 fake-ip: rc=%d out='%s' err='%s'",
          api_dns_len, api_ip_buf, meow_core_last_error());
    printf("      meow_engine_test_dns(api-dns.example.test) -> %s\n", api_ip_buf);

    /* 5b: Direct UDP DNS query to local meow-dns listener */
    uint8_t chain_fake_ip[4] = {0};
    CHECK(query_udp_dns_fakeip(dns_port, "chain-target.example.test", chain_fake_ip),
          "UDP DNS query to 127.0.0.1:%u failed", dns_port);
    CHECK(chain_fake_ip[0] == 28, "UDP DNS reply not in 28.0.0.0/8: %u.%u.%u.%u",
          chain_fake_ip[0], chain_fake_ip[1], chain_fake_ip[2], chain_fake_ip[3]);
    printf("      UDP dns.listen(chain-target.example.test) -> %u.%u.%u.%u\n",
           chain_fake_ip[0], chain_fake_ip[1], chain_fake_ip[2], chain_fake_ip[3]);

    /* 5c: Full in-TUN lwIP -> meow-dns fake-IP path */
    TunDnsCapture tun_cap;
    memset(&tun_cap, 0, sizeof(tun_cap));
    pthread_mutex_init(&tun_cap.mu, NULL);
    pthread_cond_init(&tun_cap.cv, NULL);
    tun_cap.expected_dst_port = 44444;
    tun_cap.expected_dns_id = 0x5151;

    CHECK(meow_tun_start(&tun_cap, tun_egress_cb) == 0,
          "meow_tun_start failed: %s", meow_core_last_error());
    CHECK(meow_tun_health_probe("198.18.0.1", "198.18.0.2", 5000) == 0,
          "meow_tun_health_probe failed");

    uint8_t tun_dns_q[128];
    size_t tun_dns_qlen = build_dns_a_query(tun_cap.expected_dns_id, "tun-dns.example.test",
                                            tun_dns_q, sizeof(tun_dns_q));
    uint8_t tun_pkt[256];
    const uint8_t tun_src[4] = {198, 18, 0, 1};
    const uint8_t tun_dst[4] = {198, 18, 0, 2};
    size_t tun_pkt_len = build_ipv4_udp_packet(tun_src, tun_cap.expected_dst_port, tun_dst, 53,
                                               tun_dns_q, tun_dns_qlen, tun_pkt, sizeof(tun_pkt));
    CHECK(meow_tun_ingest(tun_pkt, tun_pkt_len) == 0, "meow_tun_ingest failed");

    pthread_mutex_lock(&tun_cap.mu);
    struct timespec deadline;
    clock_gettime(CLOCK_REALTIME, &deadline);
    deadline.tv_sec += 4;
    while (!tun_cap.got_reply) {
        if (pthread_cond_timedwait(&tun_cap.cv, &tun_cap.mu, &deadline) == ETIMEDOUT) break;
    }
    bool got_tun_dns = tun_cap.got_reply;
    uint8_t tun_ip[4];
    memcpy(tun_ip, tun_cap.resolved_ip, 4);
    pthread_mutex_unlock(&tun_cap.mu);

    CHECK(got_tun_dns && tun_ip[0] == 28,
          "in-TUN lwIP fake-ip DNS reply missing or invalid (got=%d ip=%u.%u.%u.%u)",
          got_tun_dns, tun_ip[0], tun_ip[1], tun_ip[2], tun_ip[3]);
    printf("      in-TUN lwIP DNS(tun-dns.example.test) -> %u.%u.%u.%u\n",
           tun_ip[0], tun_ip[1], tun_ip[2], tun_ip[3]);

    printf("[6/9] Verifying real fake-ip reverse map + dialer-proxy + fallback chain data flow\n");
    int front_before = atomic_load(&g_front_socks_connects);
    int exit_before = atomic_load(&g_exit_socks_connects);
    char http_resp[1024] = {0};
    socks5_http_get_via_ipv4(mixed_port, chain_fake_ip, target_http_port,
                             "chain-target.example.test", http_resp, sizeof(http_resp));
    CHECK(strstr(http_resp, "200 OK") != NULL && strstr(http_resp, "dingo-ok!") != NULL,
          "chained HTTP GET response unexpected: '%s'", http_resp);
    CHECK(atomic_load(&g_hello_hits) >= 1, "target HTTP /hello never hit");
    CHECK(atomic_load(&g_front_socks_connects) > front_before,
          "front-fallback -> front-live SOCKS5 hop was not traversed");
    CHECK(atomic_load(&g_exit_socks_connects) > exit_before,
          "exit-chained SOCKS5 hop was not traversed");

    pthread_mutex_lock(&g_exit_meta_mu);
    uint8_t exit_atyp = g_exit_last_atyp;
    char exit_host[256];
    snprintf(exit_host, sizeof(exit_host), "%s", g_exit_last_host);
    uint16_t exit_port = g_exit_last_port;
    pthread_mutex_unlock(&g_exit_meta_mu);

    CHECK(exit_atyp == 0x03 && strcmp(exit_host, "chain-target.example.test") == 0 &&
              exit_port == target_http_port,
          "fake-ip reverse mapping did not reach exit hop (atyp=%u host='%s' port=%u)",
          exit_atyp, exit_host, exit_port);

    int64_t up_bytes = 0, down_bytes = 0;
    meow_engine_traffic(&up_bytes, &down_bytes);
    CHECK(up_bytes > 0 && down_bytes > 0,
          "expected non-zero engine traffic counters, got up=%lld down=%lld",
          (long long)up_bytes, (long long)down_bytes);
    printf("      chained flow OK (fake-ip reversed to '%s:%u', traffic up=%lld down=%lld)\n",
           exit_host, exit_port, (long long)up_bytes, (long long)down_bytes);

    printf("[7/9] Verifying local flow stats (independent of diagnostics) & opt-in diagnostics overlay\n");
    /* Allow step-6 TCP connection guard to drop cleanly while diagnostics is still OFF. */
    usleep(150 * 1000);
    check_diagnostics_empty("default off after completed TCP flow");

    /* Local flow overlay MUST capture step-6 TCP flow even while diagnostics is OFF. */
    char flow_json[16384] = {0};
    CHECK(poll_flows_contains("\"domain\":\"chain-target.example.test\"", flow_json,
                              sizeof(flow_json), 3000),
          "expected local flows to capture chain-target.example.test while diagnostics OFF");
    CHECK(strstr(flow_json, "\"rule\":\"完整域名\"") != NULL,
          "flow payload missing expected readable DOMAIN rule label: %s", flow_json);
    CHECK(strstr(flow_json, "\"policy\":\"PROXY\"") != NULL,
          "flow payload missing expected outer policy group: %s", flow_json);
    CHECK(strstr(flow_json, "\"outbound\":\"exit-chained\"") != NULL,
          "flow payload missing expected leaf outbound: %s", flow_json);
    CHECK(strstr(flow_json, "\"count\":1") != NULL,
          "flow payload missing count=1: %s", flow_json);
    CHECK(strstr(flow_json, "\"network\":\"tcp\"") != NULL,
          "flow payload missing network=tcp: %s", flow_json);
    CHECK(strstr(flow_json, "\"status\":\"closed\"") != NULL,
          "flow payload missing status=closed: %s", flow_json);
    (void)parse_json_u64_field(flow_json, "\"latencyMs\":");
    CHECK(strstr(flow_json, "\"partial\":false") != NULL,
          "flow payload unexpectedly signaled partial: %s", flow_json);
    uint64_t flow_started = parse_json_u64_field(flow_json, "\"startedAt\":");
    uint64_t flow_ended = parse_json_u64_field(flow_json, "\"endedAt\":");
    uint64_t flow_up = parse_json_u64_field(flow_json, "\"uploaded\":");
    uint64_t flow_down = parse_json_u64_field(flow_json, "\"downloaded\":");
    CHECK(flow_started > 1000000000000ULL && flow_ended >= flow_started,
          "invalid flow timestamps startedAt=%llu endedAt=%llu in: %s",
          (unsigned long long)flow_started, (unsigned long long)flow_ended, flow_json);
    CHECK(flow_up > 0 && flow_down > 0,
          "expected non-zero flow bytes up=%llu down=%llu in: %s",
          (unsigned long long)flow_up, (unsigned long long)flow_down, flow_json);
    CHECK(strstr(flow_json, "\"notes\"") == NULL &&
              strstr(flow_json, "127.0.0.1") == NULL &&
              strstr(flow_json, "/hello") == NULL &&
              strstr(flow_json, "\"28.") == NULL,
          "flow payload leaked sensitive data: %s", flow_json);
    /* Second poll after draining must not re-emit the same closed flow. */
    char *flow_dedup = dingo_recent_flows();
    CHECK(flow_dedup != NULL && strstr(flow_dedup, "chain-target.example.test") == NULL,
          "local flows double-emitted closed connection: %s", flow_dedup ? flow_dedup : "(null)");
    meow_string_free(flow_dedup);
    printf("      local flows OK while diagnostics OFF (domain=chain-target.example.test up=%llu down=%llu)\n",
           (unsigned long long)flow_up, (unsigned long long)flow_down);

    /* Enabling must not backfill connections closed before opt-in. */
    dingo_enable_diagnostics(1);
    check_diagnostics_empty("immediately after enable (no pre-enable backfill)");

    /* Run a real completed TCP flow while diagnostics is enabled. */
    uint8_t diag_on_ip[4] = {0};
    CHECK(query_udp_dns_fakeip(dns_port, "diag-enabled.example.test", diag_on_ip) &&
              diag_on_ip[0] == 28,
          "UDP fake-ip DNS failed for diag-enabled.example.test");
    char diag_http_resp[1024] = {0};
    socks5_http_get_via_ipv4(mixed_port, diag_on_ip, target_http_port,
                             "diag-enabled.example.test", diag_http_resp, sizeof(diag_http_resp));
    CHECK(strstr(diag_http_resp, "200 OK") != NULL &&
              strstr(diag_http_resp, "dingo-ok!") != NULL,
          "enabled-diagnostics HTTP GET response unexpected: '%s'", diag_http_resp);

    char diag_json[8192] = {0};
    CHECK(poll_diagnostics_nonempty(diag_json, sizeof(diag_json), 3000),
          "expected non-empty diagnostics batch after enabled TCP flow");
    CHECK(strstr(diag_json, "\"domain\":\"diag-enabled.example.test\"") != NULL,
          "diagnostics payload missing expected domain: %s", diag_json);
    CHECK(strstr(diag_json, "\"id\":\"") != NULL,
          "diagnostics payload missing id: %s", diag_json);
    CHECK(strstr(diag_json, "\"route\":[") != NULL &&
              strstr(diag_json, "\"exit-chained\"") != NULL &&
              strstr(diag_json, "\"PROXY\"") != NULL,
          "diagnostics payload missing expected route chain: %s", diag_json);
    CHECK(strstr(diag_json, "\"rule\":\"默认\"") != NULL &&
              strstr(diag_json, "\"policy\":\"PROXY\"") != NULL &&
              strstr(diag_json, "\"outbound\":\"exit-chained\"") != NULL &&
              strstr(diag_json, "\"network\":\"tcp\"") != NULL &&
              strstr(diag_json, "\"status\":\"closed\"") != NULL,
          "diagnostics payload missing extended fields: %s", diag_json);
    (void)parse_json_u64_field(diag_json, "\"latencyMs\":");

    uint64_t diag_started = parse_json_u64_field(diag_json, "\"startedAt\":");
    uint64_t diag_ended = parse_json_u64_field(diag_json, "\"endedAt\":");
    uint64_t diag_up = parse_json_u64_field(diag_json, "\"uploaded\":");
    uint64_t diag_down = parse_json_u64_field(diag_json, "\"downloaded\":");
    CHECK(diag_started > 1000000000000ULL && diag_ended >= diag_started,
          "invalid diagnostics timestamps startedAt=%llu endedAt=%llu in: %s",
          (unsigned long long)diag_started, (unsigned long long)diag_ended, diag_json);
    CHECK(diag_up > 0 && diag_down > 0,
          "expected non-zero diagnostics bytes up=%llu down=%llu in: %s",
          (unsigned long long)diag_up, (unsigned long long)diag_down, diag_json);

    /* Ensure no pre-enable flow, raw IP, URL path, or notes field leaks. */
    CHECK(strstr(diag_json, "chain-target.example.test") == NULL,
          "diagnostics leaked pre-enable connection: %s", diag_json);
    CHECK(strstr(diag_json, "\"notes\"") == NULL,
          "diagnostics leaked notes field: %s", diag_json);
    CHECK(strstr(diag_json, "127.0.0.1") == NULL,
          "diagnostics leaked loopback IP: %s", diag_json);
    CHECK(strstr(diag_json, "/hello") == NULL,
          "diagnostics leaked HTTP URL path: %s", diag_json);
    CHECK(strstr(diag_json, "\"28.") == NULL,
          "diagnostics leaked fake-IP literal: %s", diag_json);

    /* Second poll immediately after draining must be empty (deduped). */
    check_diagnostics_empty("second poll after draining enabled sample");
    printf("      enabled diagnostics OK (domain=diag-enabled.example.test up=%llu down=%llu)\n",
           (unsigned long long)diag_up, (unsigned long long)diag_down);

    /* Real blocked, failed, and timed-out TCP events + real active/closed/blocked/failed UDP events! */
    printf("      verifying real TCP blocked/failed/timeout and UDP active/closed/blocked/failed flows + diagnostics\n");

    /* 7b-1: Blocked TCP via REJECT */
    socks5_tcp_domain_attempt(mixed_port, "blocked-tcp.example.test", target_http_port, 2000);
    memset(flow_json, 0, sizeof(flow_json));
    CHECK(poll_flows_contains("\"domain\":\"blocked-tcp.example.test\"", flow_json,
                              sizeof(flow_json), 3000),
          "expected blocked-tcp.example.test in flows");
    CHECK(strstr(flow_json, "\"network\":\"tcp\"") != NULL &&
              strstr(flow_json, "\"status\":\"blocked\"") != NULL &&
              strstr(flow_json, "\"latencyMs\":null") != NULL &&
              strstr(flow_json, "\"outbound\":\"拦截\"") != NULL,
          "blocked TCP flow mismatch: %s", flow_json);
    memset(diag_json, 0, sizeof(diag_json));
    CHECK(poll_diagnostics_contains("\"domain\":\"blocked-tcp.example.test\"", diag_json,
                                    sizeof(diag_json), 3000),
          "expected blocked-tcp.example.test in diagnostics");
    CHECK(strstr(diag_json, "\"network\":\"tcp\"") != NULL &&
              strstr(diag_json, "\"status\":\"blocked\"") != NULL &&
              strstr(diag_json, "\"latencyMs\":null") != NULL &&
              strstr(diag_json, "\"outbound\":\"拦截\"") != NULL &&
              strstr(diag_json, "\"route\":[\"REJECT\"]") != NULL,
          "blocked TCP diagnostic mismatch: %s", diag_json);

    /* 7b-2: Failed TCP dial via closed front-dead port */
    socks5_tcp_domain_attempt(mixed_port, "failed-tcp.example.test", target_http_port, 2000);
    memset(flow_json, 0, sizeof(flow_json));
    CHECK(poll_flows_contains("\"domain\":\"failed-tcp.example.test\"", flow_json,
                              sizeof(flow_json), 3000),
          "expected failed-tcp.example.test in flows");
    CHECK(strstr(flow_json, "\"network\":\"tcp\"") != NULL &&
              strstr(flow_json, "\"status\":\"failed\"") != NULL &&
              strstr(flow_json, "\"latencyMs\":null") != NULL &&
              strstr(flow_json, "\"outbound\":\"front-dead\"") != NULL &&
              strstr(flow_json, "Connection refused") == NULL,
          "failed TCP flow mismatch or error leak: %s", flow_json);
    memset(diag_json, 0, sizeof(diag_json));
    CHECK(poll_diagnostics_contains("\"domain\":\"failed-tcp.example.test\"", diag_json,
                                    sizeof(diag_json), 3000),
          "expected failed-tcp.example.test in diagnostics");
    CHECK(strstr(diag_json, "\"network\":\"tcp\"") != NULL &&
              strstr(diag_json, "\"status\":\"failed\"") != NULL &&
              strstr(diag_json, "\"latencyMs\":null") != NULL &&
              strstr(diag_json, "\"outbound\":\"front-dead\"") != NULL &&
              strstr(diag_json, "Connection refused") == NULL,
          "failed TCP diagnostic mismatch or error leak: %s", diag_json);

    /* 7b-3: Timed-out TCP dial via stalling SOCKS5 server (meow DIAL_TIMEOUT = 5s) */
    socks5_tcp_domain_attempt(mixed_port, "timeout-tcp.example.test", target_http_port, 7000);
    memset(flow_json, 0, sizeof(flow_json));
    CHECK(poll_flows_contains("\"domain\":\"timeout-tcp.example.test\"", flow_json,
                              sizeof(flow_json), 3000),
          "expected timeout-tcp.example.test in flows");
    CHECK(strstr(flow_json, "\"network\":\"tcp\"") != NULL &&
              strstr(flow_json, "\"status\":\"timeout\"") != NULL &&
              strstr(flow_json, "\"latencyMs\":null") != NULL &&
              strstr(flow_json, "\"outbound\":\"stall-socks\"") != NULL &&
              strstr(flow_json, "deadline") == NULL,
          "timeout TCP flow mismatch or error leak: %s", flow_json);
    memset(diag_json, 0, sizeof(diag_json));
    CHECK(poll_diagnostics_contains("\"domain\":\"timeout-tcp.example.test\"", diag_json,
                                    sizeof(diag_json), 3000),
          "expected timeout-tcp.example.test in diagnostics");
    CHECK(strstr(diag_json, "\"network\":\"tcp\"") != NULL &&
              strstr(diag_json, "\"status\":\"timeout\"") != NULL &&
              strstr(diag_json, "\"latencyMs\":null") != NULL &&
              strstr(diag_json, "\"outbound\":\"stall-socks\"") != NULL &&
              strstr(diag_json, "deadline") == NULL,
          "timeout TCP diagnostic mismatch or error leak: %s", diag_json);

    /* 7b-4: Real UDP active -> closed transition + blocked UDP + failed UDP via SOCKS5 UDP ASSOCIATE */
    struct sockaddr_in udp_relay;
    int udp_ctrl = socks5_udp_associate_open(mixed_port, &udp_relay);
    int udp_cli = socket(AF_INET, SOCK_DGRAM, 0);
    CHECK(udp_cli >= 0, "failed creating client UDP socket");
    set_recv_timeout(udp_cli, 3000);

    socks5_udp_send_domain(udp_cli, &udp_relay, "udp-ok.example.test", udp_echo_port, "dingo-udp-echo");
    uint8_t udp_rbuf[512] = {0};
    ssize_t udp_rn = recvfrom(udp_cli, udp_rbuf, sizeof(udp_rbuf), 0, NULL, NULL);
    CHECK(udp_rn > 10 && memcmp(udp_rbuf + udp_rn - 14, "dingo-udp-echo", 14) == 0,
          "expected UDP echo reply through mixed SOCKS5 UDP ASSOCIATE (got=%zd)", udp_rn);

    /* While UDP association is open: flows shows active UDP (activeTcp stays 0!), diagnostics stays empty! */
    memset(flow_json, 0, sizeof(flow_json));
    CHECK(poll_flows_contains("\"domain\":\"udp-ok.example.test\"", flow_json,
                              sizeof(flow_json), 2000),
          "expected active udp-ok.example.test in flows");
    CHECK(parse_json_u64_field(flow_json, "\"activeTcp\":") == 0,
          "activeTcp must NOT count UDP flows: %s", flow_json);
    CHECK(strstr(flow_json, "\"network\":\"udp\"") != NULL &&
              strstr(flow_json, "\"status\":\"active\"") != NULL &&
              strstr(flow_json, "\"endedAt\":0") != NULL &&
              strstr(flow_json, "\"latencyMs\":null") != NULL &&
              strstr(flow_json, "\"outbound\":\"直连\"") != NULL,
          "active UDP flow mismatch: %s", flow_json);
    check_diagnostics_empty("active UDP must not be exported in diagnostics before close");

    /* Trigger blocked UDP and failed UDP on the same association */
    socks5_udp_send_domain(udp_cli, &udp_relay, "udp-blocked.example.test", udp_echo_port, "drop-me");
    socks5_udp_send_domain(udp_cli, &udp_relay, "udp-failed.example.test", udp_echo_port, "fail-me");
    usleep(200 * 1000);

    /* Close UDP association control socket -> active UDP transitions cleanly to closed */
    close(udp_cli);
    close(udp_ctrl);

    bool saw_udp_ok_flow = false, saw_udp_blk_flow = false, saw_udp_fail_flow = false;
    for (int attempt = 0; attempt < 40; attempt++) {
        char *j = dingo_recent_flows();
        CHECK(j != NULL, "dingo_recent_flows NULL polling UDP closes");
        char obj[1024];
        if (extract_json_object_for_domain(j, "udp-ok.example.test", obj, sizeof(obj)) &&
            strstr(obj, "\"status\":\"closed\"") != NULL &&
            strstr(obj, "\"network\":\"udp\"") != NULL &&
            strstr(obj, "\"latencyMs\":null") != NULL &&
            strstr(obj, "\"outbound\":\"直连\"") != NULL &&
            parse_json_u64_field(obj, "\"uploaded\":") > 0 &&
            parse_json_u64_field(obj, "\"downloaded\":") > 0) {
            saw_udp_ok_flow = true;
        }
        if (extract_json_object_for_domain(j, "udp-blocked.example.test", obj, sizeof(obj)) &&
            strstr(obj, "\"status\":\"blocked\"") != NULL &&
            strstr(obj, "\"network\":\"udp\"") != NULL &&
            strstr(obj, "\"latencyMs\":null") != NULL &&
            strstr(obj, "\"outbound\":\"拦截\"") != NULL) {
            saw_udp_blk_flow = true;
        }
        if (extract_json_object_for_domain(j, "udp-failed.example.test", obj, sizeof(obj)) &&
            strstr(obj, "\"status\":\"failed\"") != NULL &&
            strstr(obj, "\"network\":\"udp\"") != NULL &&
            strstr(obj, "\"latencyMs\":null") != NULL &&
            strstr(obj, "\"outbound\":\"front-dead\"") != NULL) {
            saw_udp_fail_flow = true;
        }
        CHECK(strstr(j, "127.0.0.1") == NULL && strstr(j, "\"notes\"") == NULL,
              "UDP flow JSON leaked sensitive data: %s", j);
        meow_string_free(j);
        if (saw_udp_ok_flow && saw_udp_blk_flow && saw_udp_fail_flow) break;
        usleep(50 * 1000);
    }
    CHECK(saw_udp_ok_flow && saw_udp_blk_flow && saw_udp_fail_flow,
          "missing ended UDP flows (ok=%d blocked=%d failed=%d)",
          saw_udp_ok_flow, saw_udp_blk_flow, saw_udp_fail_flow);

    bool saw_udp_ok_diag = false, saw_udp_blk_diag = false, saw_udp_fail_diag = false;
    for (int attempt = 0; attempt < 40; attempt++) {
        char *j = dingo_recent_diagnostics();
        CHECK(j != NULL, "dingo_recent_diagnostics NULL polling UDP diagnostics");
        char obj[1024];
        if (extract_json_object_for_domain(j, "udp-ok.example.test", obj, sizeof(obj)) &&
            strstr(obj, "\"status\":\"closed\"") != NULL &&
            strstr(obj, "\"network\":\"udp\"") != NULL &&
            strstr(obj, "\"latencyMs\":null") != NULL &&
            strstr(obj, "\"route\":[\"DIRECT\"]") != NULL &&
            strstr(obj, "\"outbound\":\"直连\"") != NULL &&
            parse_json_u64_field(obj, "\"uploaded\":") > 0 &&
            parse_json_u64_field(obj, "\"downloaded\":") > 0) {
            saw_udp_ok_diag = true;
        }
        if (extract_json_object_for_domain(j, "udp-blocked.example.test", obj, sizeof(obj)) &&
            strstr(obj, "\"status\":\"blocked\"") != NULL &&
            strstr(obj, "\"network\":\"udp\"") != NULL &&
            strstr(obj, "\"latencyMs\":null") != NULL &&
            strstr(obj, "\"route\":[\"REJECT\"]") != NULL &&
            strstr(obj, "\"outbound\":\"拦截\"") != NULL) {
            saw_udp_blk_diag = true;
        }
        if (extract_json_object_for_domain(j, "udp-failed.example.test", obj, sizeof(obj)) &&
            strstr(obj, "\"status\":\"failed\"") != NULL &&
            strstr(obj, "\"network\":\"udp\"") != NULL &&
            strstr(obj, "\"latencyMs\":null") != NULL &&
            strstr(obj, "\"route\":[\"front-dead\"]") != NULL &&
            strstr(obj, "\"outbound\":\"front-dead\"") != NULL) {
            saw_udp_fail_diag = true;
        }
        CHECK(strstr(j, "127.0.0.1") == NULL && strstr(j, "\"notes\"") == NULL &&
                  strstr(j, "\"status\":\"active\"") == NULL,
              "UDP diagnostics JSON leaked sensitive data or active status: %s", j);
        meow_string_free(j);
        if (saw_udp_ok_diag && saw_udp_blk_diag && saw_udp_fail_diag) break;
        usleep(50 * 1000);
    }
    CHECK(saw_udp_ok_diag && saw_udp_blk_diag && saw_udp_fail_diag,
          "missing ended UDP diagnostics (ok=%d blocked=%d failed=%d)",
          saw_udp_ok_diag, saw_udp_blk_diag, saw_udp_fail_diag);
    printf("      real TCP blocked/failed/timeout + UDP active/closed/blocked/failed verified!\n");

    /* Opt-out must stop sampling and reset state; subsequent re-enable must not backfill. */
    dingo_enable_diagnostics(0);
    uint8_t diag_off_ip[4] = {0};
    CHECK(query_udp_dns_fakeip(dns_port, "diag-disabled.example.test", diag_off_ip) &&
              diag_off_ip[0] == 28,
          "UDP fake-ip DNS failed for diag-disabled.example.test");
    memset(diag_http_resp, 0, sizeof(diag_http_resp));
    socks5_http_get_via_ipv4(mixed_port, diag_off_ip, target_http_port,
                             "diag-disabled.example.test", diag_http_resp, sizeof(diag_http_resp));
    CHECK(strstr(diag_http_resp, "200 OK") != NULL &&
              strstr(diag_http_resp, "dingo-ok!") != NULL,
          "disabled-diagnostics HTTP GET response unexpected: '%s'", diag_http_resp);
    usleep(200 * 1000);
    check_diagnostics_empty("after opt-out and completed TCP flow");

    /* Local flows still capture MATCH flow after diagnostics opt-out (independent of diagnostics). */
    memset(flow_json, 0, sizeof(flow_json));
    CHECK(poll_flows_contains("\"domain\":\"diag-disabled.example.test\"", flow_json,
                              sizeof(flow_json), 3000),
          "expected local flows to capture diag-disabled.example.test after diagnostics opt-out");
    CHECK(strstr(flow_json, "\"rule\":\"默认\"") != NULL &&
              strstr(flow_json, "\"policy\":\"PROXY\"") != NULL &&
              strstr(flow_json, "\"outbound\":\"exit-chained\"") != NULL,
          "local flow payload missing expected MATCH->默认 / PROXY / exit-chained fields: %s",
          flow_json);

    /* Verify live active TCP flow (activeTcp >= 1, endedAt == 0) transitions to closed with same UUID. */
    uint8_t live_ip[4] = {0};
    CHECK(query_udp_dns_fakeip(dns_port, "active-live.example.test", live_ip) && live_ip[0] == 28,
          "UDP fake-ip DNS failed for active-live.example.test");
    struct in_addr lo_addr = {.s_addr = htonl(INADDR_LOOPBACK)};
    int live_fd = connect_ipv4(lo_addr, mixed_port);
    CHECK(live_fd >= 0, "failed to open live SOCKS5 connection to mixed listener");
    set_recv_timeout(live_fd, 5000);
    const uint8_t s5_greet[3] = {0x05, 0x01, 0x00};
    CHECK(write_all(live_fd, s5_greet, sizeof(s5_greet)) == 0, "live SOCKS5 greet failed");
    uint8_t s5_greply[2] = {0};
    CHECK(read_exact(live_fd, s5_greply, 2) == 2 && s5_greply[0] == 0x05 && s5_greply[1] == 0x00,
          "live SOCKS5 greet reply bad");
    uint8_t s5_creq[10] = {
        0x05, 0x01, 0x00, 0x01,
        live_ip[0], live_ip[1], live_ip[2], live_ip[3],
        (uint8_t)(target_http_port >> 8), (uint8_t)(target_http_port & 0xff),
    };
    CHECK(write_all(live_fd, s5_creq, sizeof(s5_creq)) == 0, "live SOCKS5 CONNECT failed");
    uint8_t s5_creply[10] = {0};
    CHECK(read_exact(live_fd, s5_creply, 10) == 10 && s5_creply[0] == 0x05 && s5_creply[1] == 0x00,
          "live SOCKS5 CONNECT reply bad");
    const char *partial_req = "GET /hello HTTP/1.1\r\nHost: active-live.example.test\r\nConnection: close\r\n";
    CHECK(write_all(live_fd, partial_req, strlen(partial_req)) == 0, "live partial HTTP write failed");

    char live_flow_json[16384] = {0};
    CHECK(poll_flows_contains("\"domain\":\"active-live.example.test\"", live_flow_json,
                              sizeof(live_flow_json), 2000),
          "expected active-live.example.test in live flow snapshot");
    CHECK(parse_json_u64_field(live_flow_json, "\"activeTcp\":") >= 1,
          "expected activeTcp >= 1 for live TCP connection: %s", live_flow_json);
    CHECK(strstr(live_flow_json, "\"endedAt\":0") != NULL &&
              strstr(live_flow_json, "\"network\":\"tcp\"") != NULL &&
              strstr(live_flow_json, "\"status\":\"active\"") != NULL,
          "expected endedAt:0 + network:tcp + status:active for live TCP connection: %s",
          live_flow_json);

    /* Extract stable UUID from live flow and confirm same UUID closes cleanly. */
    const char *id_pos = strstr(live_flow_json, "\"id\":\"");
    CHECK(id_pos != NULL, "missing id in live flow JSON: %s", live_flow_json);
    id_pos += 6;
    const char *id_end = strchr(id_pos, '"');
    CHECK(id_end != NULL && (size_t)(id_end - id_pos) < 64, "malformed id in live flow JSON");
    char live_uuid[64] = {0};
    memcpy(live_uuid, id_pos, (size_t)(id_end - id_pos));

    CHECK(write_all(live_fd, "\r\n", 2) == 0, "finish live HTTP write failed");
    char live_http_resp[1024] = {0};
    size_t live_got = 0;
    while (live_got + 1 < sizeof(live_http_resp)) {
        ssize_t nr = recv(live_fd, live_http_resp + live_got, sizeof(live_http_resp) - 1 - live_got, 0);
        if (nr <= 0) break;
        live_got += (size_t)nr;
    }
    live_http_resp[live_got] = '\0';
    close(live_fd);
    CHECK(strstr(live_http_resp, "200 OK") != NULL && strstr(live_http_resp, "dingo-ok!") != NULL,
          "live HTTP response unexpected: '%s'", live_http_resp);

    char closed_needle[128];
    snprintf(closed_needle, sizeof(closed_needle), "\"id\":\"%s\"", live_uuid);
    bool saw_closed_same_uuid = false;
    for (int attempt = 0; attempt < 40; attempt++) {
        char *j = dingo_recent_flows();
        CHECK(j != NULL, "dingo_recent_flows returned NULL waiting for close");
        const char *hit = strstr(j, closed_needle);
        if (hit != NULL && parse_json_u64_field(hit, "\"endedAt\":") > 0) {
            uint64_t up = parse_json_u64_field(hit, "\"uploaded\":");
            uint64_t dn = parse_json_u64_field(hit, "\"downloaded\":");
            CHECK(up > 0 && dn > 0, "expected non-zero cumulative counters on closed live flow: %s", j);
            saw_closed_same_uuid = true;
            meow_string_free(j);
            break;
        }
        meow_string_free(j);
        usleep(50 * 1000);
    }
    CHECK(saw_closed_same_uuid, "live flow UUID %s did not transition to closed flow", live_uuid);
    printf("      live -> closed TCP flow transition OK (uuid=%s)\n", live_uuid);

    dingo_enable_diagnostics(1);
    check_diagnostics_empty("after re-enable (no disabled-period backfill)");
    dingo_enable_diagnostics(0);
    printf("      disabled/opt-out diagnostics OK (no sampling while off, no backfill on re-enable)\n");

    printf("[8/9] Verifying scheduled health-check reconciliation on meow_engine_reload\n");
    char raw_yaml_v2[4096];
    build_mihomo_yaml(raw_yaml_v2, sizeof(raw_yaml_v2), dead_front_port, stall_port,
                      front_socks_port, exit_socks_port, target_http_port, "/probe-reload");
    char *patched_v2 = patch_yaml_checked(raw_yaml_v2, mixed_port, 0, dns_port);
    char cfg_v2_path[512];
    snprintf(cfg_v2_path, sizeof(cfg_v2_path), "%s/effective-v2.yaml", home_dir);
    write_file_str(cfg_v2_path, patched_v2);
    free(patched_v2);

    CHECK(meow_engine_reload(cfg_v2_path) == 0,
          "meow_engine_reload failed: %s", meow_core_last_error());
    CHECK(wait_for_atomic_at_least(&g_probe_reload_hits, 1, 6000),
          "reconciled health-check probe did not fire after meow_engine_reload (hits=%d)",
          atomic_load(&g_probe_reload_hits));
    printf("      observed %d scheduled reload probe hit(s)\n",
           atomic_load(&g_probe_reload_hits));

    /* Negative reload check: broken config must fail without taking down running engine. */
    char bad_path[512];
    snprintf(bad_path, sizeof(bad_path), "%s/bad.yaml", home_dir);
    write_file_str(bad_path, bad_yaml);
    CHECK(meow_engine_reload(bad_path) != 0, "broken YAML reload should fail");
    CHECK(meow_engine_is_running() == 1, "engine stopped after failed reload");

    printf("[9/9] Verifying clean teardown and probe cancellation on meow_engine_stop\n");
    meow_tun_stop_blocking();
    meow_engine_stop();
    CHECK(meow_engine_is_running() == 0, "engine still running after meow_engine_stop");
    dingo_enable_diagnostics(0);
    check_diagnostics_empty("after meow_engine_stop");
    check_flows_empty("after meow_engine_stop");

    int reload_hits_at_stop = atomic_load(&g_probe_reload_hits);
    usleep(1500 * 1000); /* > 1s probe interval */
    CHECK(atomic_load(&g_probe_reload_hits) == reload_hits_at_stop,
          "scheduled health-check probe kept firing after meow_engine_stop (%d -> %d)",
          reload_hits_at_stop, atomic_load(&g_probe_reload_hits));

    atomic_store(&g_stop_servers, 1);
    pthread_join(http_th, NULL);
    pthread_join(front_th, NULL);
    pthread_join(exit_th, NULL);
    pthread_join(stall_th, NULL);
    pthread_join(udp_th, NULL);
    pthread_mutex_destroy(&tun_cap.mu);
    pthread_cond_destroy(&tun_cap.cv);

    printf("ALL ENGINE SMOKE CHECKS PASSED\n");
    return 0;
}

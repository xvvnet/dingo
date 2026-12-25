/*
 * Real-kernel regression test for HTTP remote `rule-providers` with `format: mrs`
 * on Dingo's embedded meow-rs v0.32.0 + pinned meow-ios Apple FFI.
 *
 * Links directly against target/engine/libmeow_core.a using
 * target/engine/meow_core.h and target/engine/link-flags.txt to verify:
 *   1. Real upstream MetaCubeX/mihomo binary `.mrs` encoding (zstd frame ->
 *      "MRS\x01" header + succinct domain trie / IPv6-mapped IPv4 + IPv6 ranges).
 *   2. Apple FFI `meow_patch_config` and `meow_engine_validate_config` handling
 *      of HTTP `format: mrs` rule-providers (including Dingo's exact YAML shape:
 *      no `path:` and no `proxy:`).
 *   3. Real loopback HTTP loading of `behavior: domain` and `behavior: ipcidr`
 *      binary `.mrs` payloads:
 *      - downloads that never use `proxies[0]`, with and without `proxy: DIRECT`
 *      - HTTP `302 Found` redirect and `Transfer-Encoding: chunked` framing
 *      - non-ASCII / CJK + space provider name with implicit cache path
 *      - REST API `/providers/rules` metadata (`format: "MrsRule"`,
 *        `vehicleType: "HTTP"`, `ruleCount`) and on-disk binary cache persistence.
 *   4. Real mixed-listener TCP routing matches & misses:
 *      - Domain MRS: exact, case-insensitive, `+.` apex/subdomain/deep-subdomain,
 *        `.` subdomain-only (apex miss), `*.` single-level wildcard (apex &
 *        multi-level miss), and fake-IP reverse-map match + miss.
 *      - IPCIDR MRS: literal IPv4 `/24`, non-power-of-2 merged IPv4 range,
 *        literal IPv6 `/48`, DNS/hosts-resolved domain match (without
 *        `no-resolve`), and `no-resolve` domain skip vs literal IP match.
 *      - Local flow stats (`dingo_recent_flows`) recording the `RULE-SET` label.
 *   5. Error / invalid data resilience over loopback HTTP:
 *      - Plaintext garbage, valid YAML text served under `format: mrs`,
 *        valid zstd with bad inner magic, corrupt zstd stream, truncated
 *        upstream MRS body, behavior mismatch (domain vs ipcidr), HTTP 404,
 *        HTTP 500, and empty 0-byte body.
 *      - Engine starts cleanly, registers failed providers empty (`ruleCount:0`),
 *        never writes invalid bytes to cache, and falls through to `MATCH`.
 *      - Live `PUT /providers/rules/{name}` refresh preserves last-good rules on
 *        corrupt update (HTTP 503) and heals an initially-failed provider once
 *        valid MRS is served (HTTP 204).
 *   6. Automatic `interval: 1` background refresh via `RefreshSupervisor`
 *      updating a live MRS ruleset and stopping cleanly on `meow_engine_stop`.
 *   7. Hot-reload (`meow_engine_reload`) switching MRS rule-sets, cache-first
 *      restart when origin returns 500, and a dead `proxies[0]` that must not
 *      affect downloads.
 *
 * Runs completely unprivileged and offline against ephemeral 127.0.0.1 ports.
 */

#include "meow_core.h"

/* Dingo local flow overlay symbol (excluded from upstream meow_core.h). */
extern char *dingo_recent_flows(void);
extern int dingo_set_resource_source(const char *source, const char *server_url, const char *token);
extern void dingo_clear_resource_source(void);

/* Standard libzstd C API already bundled inside libmeow_core.a via zstd-sys. */
extern size_t ZSTD_compress(void *dst, size_t dstCapacity, const void *src,
                            size_t srcSize, int compressionLevel);
extern size_t ZSTD_decompress(void *dst, size_t dstCapacity, const void *src,
                              size_t compressedSize);
extern size_t ZSTD_compressBound(size_t srcSize);
extern unsigned ZSTD_isError(size_t code);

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

/* -------------------------------------------------------------------------- */
/* Byte buffer & binary MRS encoder (upstream MetaCubeX/mihomo format)        */
/* -------------------------------------------------------------------------- */

typedef struct ByteBuf {
    uint8_t *data;
    size_t len;
    size_t cap;
} ByteBuf;

static void buf_init(ByteBuf *b) {
    b->data = NULL;
    b->len = 0;
    b->cap = 0;
}

static void buf_free(ByteBuf *b) {
    free(b->data);
    b->data = NULL;
    b->len = 0;
    b->cap = 0;
}

static void buf_reserve(ByteBuf *b, size_t extra) {
    if (b->len + extra <= b->cap) return;
    size_t ncap = b->cap ? b->cap * 2 : 256;
    while (ncap < b->len + extra) ncap *= 2;
    uint8_t *nd = (uint8_t *)realloc(b->data, ncap);
    CHECK(nd != NULL, "oom growing ByteBuf to %zu", ncap);
    b->data = nd;
    b->cap = ncap;
}

static void buf_push_u8(ByteBuf *b, uint8_t v) {
    buf_reserve(b, 1);
    b->data[b->len++] = v;
}

static void buf_push_bytes(ByteBuf *b, const void *src, size_t n) {
    if (n == 0) return;
    buf_reserve(b, n);
    memcpy(b->data + b->len, src, n);
    b->len += n;
}

static void buf_push_u64_be(ByteBuf *b, uint64_t v) {
    uint8_t out[8];
    for (int i = 7; i >= 0; i--) {
        out[i] = (uint8_t)(v & 0xFFU);
        v >>= 8;
    }
    buf_push_bytes(b, out, 8);
}

static void buf_push_i64_be(ByteBuf *b, int64_t v) {
    buf_push_u64_be(b, (uint64_t)v);
}

typedef struct BitVec {
    uint64_t *words;
    size_t len;
    size_t cap;
} BitVec;

static void bv_free(BitVec *bv) {
    free(bv->words);
    bv->words = NULL;
    bv->len = 0;
    bv->cap = 0;
}

static void bv_set(BitVec *bv, size_t idx, bool val) {
    size_t word = idx / 64;
    if (word >= bv->len) {
        if (word >= bv->cap) {
            size_t ncap = bv->cap ? bv->cap * 2 : 8;
            while (ncap <= word) ncap *= 2;
            uint64_t *nw = (uint64_t *)realloc(bv->words, ncap * sizeof(uint64_t));
            CHECK(nw != NULL, "oom growing BitVec");
            bv->words = nw;
            bv->cap = ncap;
        }
        memset(bv->words + bv->len, 0, (word + 1 - bv->len) * sizeof(uint64_t));
        bv->len = word + 1;
    }
    if (val) {
        bv->words[word] |= (UINT64_C(1) << (idx % 64));
    }
}

typedef struct KeyBytes {
    uint8_t *bytes;
    size_t len;
} KeyBytes;

static int cmp_key_bytes(const void *a, const void *b) {
    const KeyBytes *ka = (const KeyBytes *)a;
    const KeyBytes *kb = (const KeyBytes *)b;
    size_t m = ka->len < kb->len ? ka->len : kb->len;
    int c = memcmp(ka->bytes, kb->bytes, m);
    if (c != 0) return c;
    if (ka->len < kb->len) return -1;
    if (ka->len > kb->len) return 1;
    return 0;
}

/* Reverse ASCII bytes into a newly allocated KeyBytes. */
static KeyBytes rev_ascii_key(const char *s) {
    size_t n = strlen(s);
    uint8_t *p = (uint8_t *)malloc(n ? n : 1);
    CHECK(p != NULL, "oom allocating reversed key");
    for (size_t i = 0; i < n; i++) {
        p[i] = (uint8_t)s[n - 1 - i];
    }
    KeyBytes k = {.bytes = p, .len = n};
    return k;
}

static void zstd_compress_buf(const uint8_t *src, size_t src_len, ByteBuf *out) {
    size_t bound = ZSTD_compressBound(src_len);
    uint8_t *dst = (uint8_t *)malloc(bound);
    CHECK(dst != NULL, "oom allocating zstd buffer");
    size_t n = ZSTD_compress(dst, bound, src, src_len, 3);
    CHECK(!ZSTD_isError(n), "ZSTD_compress failed (code=%zu)", n);
    CHECK(n >= 4 && dst[0] == 0x28 && dst[1] == 0xB5 && dst[2] == 0x2F && dst[3] == 0xFD,
          "ZSTD_compress did not emit standard zstd magic");
    buf_init(out);
    buf_push_bytes(out, dst, n);
    free(dst);
}

/*
 * Encode an upstream MetaCubeX/mihomo `behavior: domain` binary `.mrs` payload.
 *
 * Follows mihomo's `DomainSetBuilder.Insert` rules:
 *   - `+.foo.com` emits TWO reversed keys: `moc.oof` (apex) and `moc.oof.+` (subdomains)
 *   - `.foo.com`  emits ONE reversed key:  `moc.oof.+` (subdomains only)
 *   - `*.foo.com` emits ONE reversed key:  `moc.oof.*` (single-level wildcard)
 *   - `foo.com`   emits ONE reversed key:  `moc.oof`   (exact domain)
 */
static void encode_upstream_domain_mrs(const char *const *rules, size_t rule_count,
                                       ByteBuf *out_mrs) {
    KeyBytes *keys = (KeyBytes *)calloc(rule_count * 2 + 1, sizeof(KeyBytes));
    CHECK(keys != NULL, "oom allocating keys");
    size_t key_count = 0;

    for (size_t i = 0; i < rule_count; i++) {
        const char *r = rules[i];
        if (strncmp(r, "+.", 2) == 0) {
            keys[key_count++] = rev_ascii_key(r + 2); /* apex */
            keys[key_count++] = rev_ascii_key(r);     /* +. -> reversed ends with ".+" */
        } else if (r[0] == '.') {
            char tmp[256];
            int wn = snprintf(tmp, sizeof(tmp), "+%s", r);
            CHECK(wn > 0 && (size_t)wn < sizeof(tmp), "domain too long: %s", r);
            keys[key_count++] = rev_ascii_key(tmp); /* reversed ends with ".+" */
        } else {
            keys[key_count++] = rev_ascii_key(r);
        }
    }

    qsort(keys, key_count, sizeof(KeyBytes), cmp_key_bytes);

    /* Deduplicate identical keys in place. */
    size_t unique = 0;
    for (size_t i = 0; i < key_count; i++) {
        if (unique > 0 && cmp_key_bytes(&keys[unique - 1], &keys[i]) == 0) {
            free(keys[i].bytes);
        } else {
            keys[unique++] = keys[i];
        }
    }
    key_count = unique;
    CHECK(key_count > 0, "domain mrs requires at least one key");

    typedef struct QueueItem {
        size_t start;
        size_t end;
        size_t col;
    } QueueItem;

    size_t q_cap = 256;
    size_t q_len = 0;
    QueueItem *q = (QueueItem *)malloc(q_cap * sizeof(QueueItem));
    CHECK(q != NULL, "oom allocating BFS queue");
    q[q_len++] = (QueueItem){.start = 0, .end = key_count, .col = 0};

    BitVec leaves = {0};
    BitVec label_bitmap = {0};
    ByteBuf labels;
    buf_init(&labels);
    size_t label_idx = 0;

    for (size_t idx = 0; idx < q_len; idx++) {
        size_t start = q[idx].start;
        size_t end = q[idx].end;
        size_t col = q[idx].col;

        if (col == keys[start].len) {
            start++;
            bv_set(&leaves, idx, true);
        }
        size_t j = start;
        while (j < end) {
            size_t from = j;
            uint8_t ch = keys[from].bytes[col];
            while (j < end && keys[j].bytes[col] == ch) {
                j++;
            }
            if (q_len == q_cap) {
                q_cap *= 2;
                QueueItem *nq = (QueueItem *)realloc(q, q_cap * sizeof(QueueItem));
                CHECK(nq != NULL, "oom growing BFS queue");
                q = nq;
            }
            q[q_len++] = (QueueItem){.start = from, .end = j, .col = col + 1};
            buf_push_u8(&labels, ch);
            bv_set(&label_bitmap, label_idx++, false);
        }
        bv_set(&label_bitmap, label_idx++, true);
    }

    ByteBuf inner;
    buf_init(&inner);
    buf_push_bytes(&inner, "MRS\x01", 4);
    buf_push_u8(&inner, 0); /* behavior = domain */
    buf_push_i64_be(&inner, (int64_t)rule_count);
    buf_push_i64_be(&inner, 0); /* extraLen */
    buf_push_u8(&inner, 1);     /* domain_set version */

    buf_push_i64_be(&inner, (int64_t)leaves.len);
    for (size_t i = 0; i < leaves.len; i++) buf_push_u64_be(&inner, leaves.words[i]);

    buf_push_i64_be(&inner, (int64_t)label_bitmap.len);
    for (size_t i = 0; i < label_bitmap.len; i++) buf_push_u64_be(&inner, label_bitmap.words[i]);

    buf_push_i64_be(&inner, (int64_t)labels.len);
    buf_push_bytes(&inner, labels.data, labels.len);

    zstd_compress_buf(inner.data, inner.len, out_mrs);

    /* Sanity round-trip check via libzstd decompress to confirm exact framing. */
    uint8_t *check_buf = (uint8_t *)malloc(inner.len);
    CHECK(check_buf != NULL, "oom");
    size_t dn = ZSTD_decompress(check_buf, inner.len, out_mrs->data, out_mrs->len);
    CHECK(!ZSTD_isError(dn) && dn == inner.len && memcmp(check_buf, inner.data, inner.len) == 0,
          "zstd round-trip mismatch on domain MRS");
    free(check_buf);

    buf_free(&inner);
    buf_free(&labels);
    bv_free(&leaves);
    bv_free(&label_bitmap);
    free(q);
    for (size_t i = 0; i < key_count; i++) free(keys[i].bytes);
    free(keys);
}

typedef struct IpRange16 {
    uint8_t from[16];
    uint8_t to[16];
} IpRange16;

static IpRange16 make_ipv4_range(const char *from_v4, const char *to_v4) {
    IpRange16 r;
    memset(&r, 0, sizeof(r));
    r.from[10] = 0xFF;
    r.from[11] = 0xFF;
    r.to[10] = 0xFF;
    r.to[11] = 0xFF;
    CHECK(inet_pton(AF_INET, from_v4, r.from + 12) == 1, "bad IPv4 from: %s", from_v4);
    CHECK(inet_pton(AF_INET, to_v4, r.to + 12) == 1, "bad IPv4 to: %s", to_v4);
    return r;
}

static IpRange16 make_ipv6_range(const char *from_v6, const char *to_v6) {
    IpRange16 r;
    CHECK(inet_pton(AF_INET6, from_v6, r.from) == 1, "bad IPv6 from: %s", from_v6);
    CHECK(inet_pton(AF_INET6, to_v6, r.to) == 1, "bad IPv6 to: %s", to_v6);
    return r;
}

static void encode_upstream_ipcidr_mrs(const IpRange16 *ranges, size_t range_count,
                                       ByteBuf *out_mrs) {
    ByteBuf inner;
    buf_init(&inner);
    buf_push_bytes(&inner, "MRS\x01", 4);
    buf_push_u8(&inner, 1); /* behavior = ipcidr */
    buf_push_i64_be(&inner, (int64_t)range_count);
    buf_push_i64_be(&inner, 0); /* extraLen */
    buf_push_u8(&inner, 1);     /* ipcidr_set version */
    buf_push_i64_be(&inner, (int64_t)range_count);
    for (size_t i = 0; i < range_count; i++) {
        buf_push_bytes(&inner, ranges[i].from, 16);
        buf_push_bytes(&inner, ranges[i].to, 16);
    }
    zstd_compress_buf(inner.data, inner.len, out_mrs);
    buf_free(&inner);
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
    CHECK(fd >= 0, "socket() failed: %s", strerror(errno));
    int one = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = 0;
    CHECK(bind(fd, (struct sockaddr *)&addr, sizeof(addr)) == 0,
          "bind() failed: %s", strerror(errno));
    CHECK(listen(fd, 64) == 0, "listen() failed: %s", strerror(errno));
    socklen_t alen = sizeof(addr);
    CHECK(getsockname(fd, (struct sockaddr *)&addr, &alen) == 0, "getsockname() failed");
    *out_port = ntohs(addr.sin_port);
    return fd;
}

static uint16_t pick_free_tcp_port(void) {
    uint16_t p = 0;
    int fd = listen_loopback_tcp(&p);
    close(fd);
    return p;
}

static uint16_t pick_free_udp_port(void) {
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    CHECK(fd >= 0, "udp socket() failed");
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = 0;
    CHECK(bind(fd, (struct sockaddr *)&addr, sizeof(addr)) == 0, "udp bind() failed");
    socklen_t alen = sizeof(addr);
    CHECK(getsockname(fd, (struct sockaddr *)&addr, &alen) == 0, "udp getsockname() failed");
    uint16_t p = ntohs(addr.sin_port);
    close(fd);
    return p;
}

static int connect_loopback_tcp(uint16_t port) {
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return -1;
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = htons(port);
    if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        close(fd);
        return -1;
    }
    return fd;
}

static void relay_bidirectional(int a, int b) {
    uint8_t buf[8192];
    bool a_open = true;
    bool b_open = true;
    while (a_open || b_open) {
        struct pollfd pfds[2];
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
/* Global test state & loopback HTTP MRS server                               */
/* -------------------------------------------------------------------------- */

static atomic_int g_stop_servers = 0;
static atomic_int g_http_domain_hits = 0;
static atomic_int g_http_ipcidr_hits = 0;
static atomic_int g_http_redirect_hits = 0;
static atomic_int g_http_chunked_hits = 0;
static atomic_int g_http_interval_hits = 0;
static atomic_int g_http_v2_hits = 0;
static atomic_int g_http_total_hits = 0;

static atomic_int g_flaky_valid = 0;       /* 0 = HTTP 500, 1 = valid domain MRS */
static atomic_int g_resilient_corrupt = 0; /* 0 = valid domain MRS, 1 = garbage */
static atomic_int g_interval_v2 = 0;       /* 0 = tick-v1.mrs.test, 1 = tick-v2.mrs.test */
static atomic_int g_v2_fail_500 = 0;       /* 0 = valid v2 MRS, 1 = HTTP 500 */

static atomic_int g_fetch_proxy_connects = 0;
static atomic_int g_hit_proxy_connects = 0;
static atomic_int g_miss_proxy_connects = 0;

static ByteBuf g_mrs_domain_v1;
static ByteBuf g_mrs_domain_v2;
static ByteBuf g_mrs_ipcidr_v1;
static ByteBuf g_mrs_cjk;
static ByteBuf g_mrs_resilient;
static ByteBuf g_mrs_flaky;
static ByteBuf g_mrs_tick_v1;
static ByteBuf g_mrs_tick_v2;
static ByteBuf g_mrs_bad_zstd_magic;
static ByteBuf g_mrs_bad_truncated;
static ByteBuf g_mrs_bad_classical;
static uint8_t g_mrs_bad_zstd_corrupt[16] = {
    0x28, 0xB5, 0x2F, 0xFD, 0xFF, 0xFE, 0x00, 0x11,
    0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99
};

static char g_home_dir[256] = {0};

static void cleanup_home_dir(void) {
    if (g_home_dir[0] != '\0') {
        char cmd[512];
        snprintf(cmd, sizeof(cmd), "rm -rf '%s'", g_home_dir);
        (void)system(cmd);
    }
}

static void send_http_bytes(int cfd, int status, const char *reason,
                            const uint8_t *body, size_t body_len) {
    char hdr[256];
    int n = snprintf(hdr, sizeof(hdr),
                     "HTTP/1.1 %d %s\r\n"
                     "Content-Type: application/octet-stream\r\n"
                     "Content-Length: %zu\r\n"
                     "Connection: close\r\n\r\n",
                     status, reason, body_len);
    if (n > 0) {
        (void)write_all(cfd, hdr, (size_t)n);
        if (body_len > 0 && body != NULL) {
            (void)write_all(cfd, body, body_len);
        }
    }
}

static void send_http_chunked(int cfd, const uint8_t *body, size_t body_len) {
    const char *hdr =
        "HTTP/1.1 200 OK\r\n"
        "Content-Type: application/octet-stream\r\n"
        "Transfer-Encoding: chunked\r\n"
        "Connection: close\r\n\r\n";
    (void)write_all(cfd, hdr, strlen(hdr));
    /* Split into small chunks (17 bytes each) to exercise chunked binary reassembly. */
    size_t off = 0;
    while (off < body_len) {
        size_t chunk = body_len - off;
        if (chunk > 17) chunk = 17;
        char sz_line[32];
        int sn = snprintf(sz_line, sizeof(sz_line), "%zx\r\n", chunk);
        (void)write_all(cfd, sz_line, (size_t)sn);
        (void)write_all(cfd, body + off, chunk);
        (void)write_all(cfd, "\r\n", 2);
        off += chunk;
    }
    (void)write_all(cfd, "0\r\n\r\n", 5);
}

static void *mrs_http_conn_thread(void *arg) {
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

    atomic_fetch_add(&g_http_total_hits, 1);

    if (strncmp(req, "GET /domain.mrs ", 16) == 0) {
        atomic_fetch_add(&g_http_domain_hits, 1);
        send_http_bytes(cfd, 200, "OK", g_mrs_domain_v1.data, g_mrs_domain_v1.len);
    } else if (strncmp(req, "GET /redirect-domain.mrs ", 25) == 0) {
        atomic_fetch_add(&g_http_redirect_hits, 1);
        const char *redir =
            "HTTP/1.1 302 Found\r\n"
            "Location: /domain.mrs\r\n"
            "Content-Length: 0\r\n"
            "Connection: close\r\n\r\n";
        (void)write_all(cfd, redir, strlen(redir));
    } else if (strncmp(req, "GET /ipcidr.mrs ", 16) == 0) {
        atomic_fetch_add(&g_http_ipcidr_hits, 1);
        send_http_bytes(cfd, 200, "OK", g_mrs_ipcidr_v1.data, g_mrs_ipcidr_v1.len);
    } else if (strncmp(req, "GET /chunked-ipcidr.mrs ", 24) == 0) {
        atomic_fetch_add(&g_http_chunked_hits, 1);
        send_http_chunked(cfd, g_mrs_ipcidr_v1.data, g_mrs_ipcidr_v1.len);
    } else if (strncmp(req, "GET /cjk.mrs ", 13) == 0) {
        send_http_bytes(cfd, 200, "OK", g_mrs_cjk.data, g_mrs_cjk.len);
    } else if (strncmp(req, "GET /interval.mrs ", 18) == 0) {
        atomic_fetch_add(&g_http_interval_hits, 1);
        if (atomic_load(&g_interval_v2)) {
            send_http_bytes(cfd, 200, "OK", g_mrs_tick_v2.data, g_mrs_tick_v2.len);
        } else {
            send_http_bytes(cfd, 200, "OK", g_mrs_tick_v1.data, g_mrs_tick_v1.len);
        }
    } else if (strncmp(req, "GET /domain-v2.mrs ", 19) == 0) {
        atomic_fetch_add(&g_http_v2_hits, 1);
        if (atomic_load(&g_v2_fail_500)) {
            send_http_bytes(cfd, 500, "Internal Server Error", NULL, 0);
        } else {
            send_http_bytes(cfd, 200, "OK", g_mrs_domain_v2.data, g_mrs_domain_v2.len);
        }
    } else if (strncmp(req, "GET /resilient.mrs ", 19) == 0) {
        if (atomic_load(&g_resilient_corrupt)) {
            const char *junk = "corrupt-not-mrs-payload\n";
            send_http_bytes(cfd, 200, "OK", (const uint8_t *)junk, strlen(junk));
        } else {
            send_http_bytes(cfd, 200, "OK", g_mrs_resilient.data, g_mrs_resilient.len);
        }
    } else if (strncmp(req, "GET /flaky.mrs ", 15) == 0) {
        if (atomic_load(&g_flaky_valid)) {
            send_http_bytes(cfd, 200, "OK", g_mrs_flaky.data, g_mrs_flaky.len);
        } else {
            send_http_bytes(cfd, 500, "Internal Server Error", NULL, 0);
        }
    } else if (strncmp(req, "GET /bad-garbage.mrs ", 21) == 0) {
        const char *junk = "this is not an mrs file at all\n";
        send_http_bytes(cfd, 200, "OK", (const uint8_t *)junk, strlen(junk));
    } else if (strncmp(req, "GET /bad-yaml-as-mrs.mrs ", 25) == 0) {
        const char *yaml_body = "payload:\n  - 'yaml-sneak.mrs.test'\n";
        send_http_bytes(cfd, 200, "OK", (const uint8_t *)yaml_body, strlen(yaml_body));
    } else if (strncmp(req, "GET /bad-zstd-magic.mrs ", 24) == 0) {
        send_http_bytes(cfd, 200, "OK", g_mrs_bad_zstd_magic.data, g_mrs_bad_zstd_magic.len);
    } else if (strncmp(req, "GET /bad-zstd-corrupt.mrs ", 26) == 0) {
        send_http_bytes(cfd, 200, "OK", g_mrs_bad_zstd_corrupt, sizeof(g_mrs_bad_zstd_corrupt));
    } else if (strncmp(req, "GET /bad-truncated.mrs ", 23) == 0) {
        send_http_bytes(cfd, 200, "OK", g_mrs_bad_truncated.data, g_mrs_bad_truncated.len);
    } else if (strncmp(req, "GET /bad-classical.mrs ", 23) == 0) {
        send_http_bytes(cfd, 200, "OK", g_mrs_bad_classical.data, g_mrs_bad_classical.len);
    } else if (strncmp(req, "GET /http-500.mrs ", 18) == 0) {
        send_http_bytes(cfd, 500, "Internal Server Error", NULL, 0);
    } else if (strncmp(req, "GET /http-404.mrs ", 18) == 0) {
        send_http_bytes(cfd, 404, "Not Found", NULL, 0);
    } else if (strncmp(req, "GET /empty.mrs ", 15) == 0) {
        send_http_bytes(cfd, 200, "OK", NULL, 0);
    } else {
        send_http_bytes(cfd, 404, "Not Found", NULL, 0);
    }
    close(cfd);
    return NULL;
}

static void *mrs_http_server_thread(void *arg) {
    int lfd = (int)(intptr_t)arg;
    while (!atomic_load(&g_stop_servers)) {
        struct pollfd pfd = {.fd = lfd, .events = POLLIN, .revents = 0};
        if (poll(&pfd, 1, 100) <= 0) continue;
        int cfd = accept(lfd, NULL, NULL);
        if (cfd < 0) continue;
        pthread_t th;
        if (pthread_create(&th, NULL, mrs_http_conn_thread, (void *)(intptr_t)cfd) == 0) {
            pthread_detach(th);
        } else {
            close(cfd);
        }
    }
    close(lfd);
    return NULL;
}

/* -------------------------------------------------------------------------- */
/* Local SOCKS5 servers: FETCH_PROXY (real loopback relay), HIT/MISS responders */
/* -------------------------------------------------------------------------- */

typedef enum SocksRole {
    SOCKS_ROLE_RELAY_LOOPBACK = 0,
    SOCKS_ROLE_RESPOND_HIT = 1,
    SOCKS_ROLE_RESPOND_MISS = 2,
} SocksRole;

typedef struct SocksSrvArg {
    int lfd;
    SocksRole role;
} SocksSrvArg;

typedef struct SocksConnArg {
    int cfd;
    SocksRole role;
} SocksConnArg;

static void *socks5_conn_thread(void *arg) {
    SocksConnArg *ca = (SocksConnArg *)arg;
    int cfd = ca->cfd;
    SocksRole role = ca->role;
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
    uint8_t mreply[2] = {0x05, 0x00};
    if (write_all(cfd, mreply, 2) != 0) {
        close(cfd);
        return NULL;
    }

    uint8_t hdr[4];
    if (read_exact(cfd, hdr, 4) < 0 || hdr[0] != 0x05 || hdr[1] != 0x01) {
        close(cfd);
        return NULL;
    }
    uint8_t atyp = hdr[3];
    char host_buf[256] = {0};
    if (atyp == 0x01) {
        uint8_t ip4[4];
        if (read_exact(cfd, ip4, 4) < 0) {
            close(cfd);
            return NULL;
        }
        inet_ntop(AF_INET, ip4, host_buf, sizeof(host_buf));
    } else if (atyp == 0x03) {
        uint8_t dlen = 0;
        if (read_exact(cfd, &dlen, 1) < 0 || read_exact(cfd, host_buf, dlen) < 0) {
            close(cfd);
            return NULL;
        }
        host_buf[dlen] = '\0';
    } else if (atyp == 0x04) {
        uint8_t ip6[16];
        if (read_exact(cfd, ip6, 16) < 0) {
            close(cfd);
            return NULL;
        }
        inet_ntop(AF_INET6, ip6, host_buf, sizeof(host_buf));
    } else {
        close(cfd);
        return NULL;
    }
    uint8_t port_be[2];
    if (read_exact(cfd, port_be, 2) < 0) {
        close(cfd);
        return NULL;
    }
    uint16_t dst_port = (uint16_t)((port_be[0] << 8) | port_be[1]);

    if (role == SOCKS_ROLE_RELAY_LOOPBACK) {
        atomic_fetch_add(&g_fetch_proxy_connects, 1);
        /* Only allow relaying to 127.0.0.1 in this offline test harness. */
        if (strcmp(host_buf, "127.0.0.1") != 0 && strcmp(host_buf, "localhost") != 0) {
            uint8_t err_reply[10] = {0x05, 0x02, 0x00, 0x01, 0, 0, 0, 0, 0, 0};
            (void)write_all(cfd, err_reply, sizeof(err_reply));
            close(cfd);
            return NULL;
        }
        int ufd = connect_loopback_tcp(dst_port);
        if (ufd < 0) {
            uint8_t err_reply[10] = {0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0};
            (void)write_all(cfd, err_reply, sizeof(err_reply));
            close(cfd);
            return NULL;
        }
        uint8_t ok[10] = {0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0};
        if (write_all(cfd, ok, sizeof(ok)) == 0) {
            relay_bidirectional(cfd, ufd);
        }
        close(ufd);
        close(cfd);
        return NULL;
    }

    if (role == SOCKS_ROLE_RESPOND_HIT) {
        atomic_fetch_add(&g_hit_proxy_connects, 1);
    } else {
        atomic_fetch_add(&g_miss_proxy_connects, 1);
    }

    uint8_t ok[10] = {0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0};
    if (write_all(cfd, ok, sizeof(ok)) != 0) {
        close(cfd);
        return NULL;
    }

    char req[512];
    size_t used = 0;
    while (used + 1 < sizeof(req)) {
        ssize_t n = recv(cfd, req + used, sizeof(req) - 1 - used, 0);
        if (n <= 0) break;
        used += (size_t)n;
        req[used] = '\0';
        if (strstr(req, "\r\n\r\n") != NULL) break;
    }

    const char *resp = (role == SOCKS_ROLE_RESPOND_HIT)
                           ? "HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\nHIT\n"
                           : "HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nMISS\n";
    (void)write_all(cfd, resp, strlen(resp));
    close(cfd);
    return NULL;
}

static void *socks5_server_thread(void *arg) {
    SocksSrvArg *sa = (SocksSrvArg *)arg;
    int lfd = sa->lfd;
    SocksRole role = sa->role;
    free(sa);
    while (!atomic_load(&g_stop_servers)) {
        struct pollfd pfd = {.fd = lfd, .events = POLLIN, .revents = 0};
        if (poll(&pfd, 1, 100) <= 0) continue;
        int cfd = accept(lfd, NULL, NULL);
        if (cfd < 0) continue;
        SocksConnArg *ca = (SocksConnArg *)malloc(sizeof(SocksConnArg));
        if (!ca) {
            close(cfd);
            continue;
        }
        ca->cfd = cfd;
        ca->role = role;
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
/* SOCKS5 client helpers (domain, IPv4 literal, IPv6 literal)                 */
/* -------------------------------------------------------------------------- */

static void socks5_probe_http(uint16_t mixed_port, uint8_t atyp, const void *addr_data,
                              size_t addr_len, uint16_t dst_port, const char *host_hdr,
                              char *resp_out, size_t resp_cap) {
    int fd = connect_loopback_tcp(mixed_port);
    CHECK(fd >= 0, "connect to mixed-port %u failed: %s", mixed_port, strerror(errno));
    set_recv_timeout(fd, 5000);

    uint8_t greet[3] = {0x05, 0x01, 0x00};
    CHECK(write_all(fd, greet, 3) == 0, "socks5 greet failed");
    uint8_t greply[2];
    CHECK(read_exact(fd, greply, 2) == 2 && greply[0] == 0x05 && greply[1] == 0x00,
          "socks5 greet reply invalid");

    uint8_t req[300];
    size_t rlen = 0;
    req[rlen++] = 0x05;
    req[rlen++] = 0x01;
    req[rlen++] = 0x00;
    req[rlen++] = atyp;
    if (atyp == 0x03) {
        CHECK(addr_len <= 255, "domain too long");
        req[rlen++] = (uint8_t)addr_len;
    }
    memcpy(req + rlen, addr_data, addr_len);
    rlen += addr_len;
    req[rlen++] = (uint8_t)(dst_port >> 8);
    req[rlen++] = (uint8_t)(dst_port & 0xFF);

    CHECK(write_all(fd, req, rlen) == 0, "socks5 connect write failed");
    uint8_t rep[4];
    CHECK(read_exact(fd, rep, 4) == 4 && rep[0] == 0x05 && rep[1] == 0x00,
          "socks5 connect failed for %s (rep=%u)", host_hdr, rep[1]);

    if (rep[3] == 0x01) {
        uint8_t skip[6];
        CHECK(read_exact(fd, skip, 6) == 6, "socks5 skip ipv4 reply failed");
    } else if (rep[3] == 0x04) {
        uint8_t skip[18];
        CHECK(read_exact(fd, skip, 18) == 18, "socks5 skip ipv6 reply failed");
    } else if (rep[3] == 0x03) {
        uint8_t dl = 0;
        CHECK(read_exact(fd, &dl, 1) == 1, "socks5 skip dlen failed");
        uint8_t skip[260];
        CHECK(read_exact(fd, skip, (size_t)dl + 2) == (ssize_t)dl + 2, "socks5 skip domain failed");
    }

    char http_req[512];
    int hn = snprintf(http_req, sizeof(http_req),
                      "GET / HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", host_hdr);
    CHECK(hn > 0 && (size_t)hn < sizeof(http_req), "http req overflow");
    CHECK(write_all(fd, http_req, (size_t)hn) == 0, "http req write failed");

    size_t total = 0;
    while (total + 1 < resp_cap) {
        ssize_t n = recv(fd, resp_out + total, resp_cap - 1 - total, 0);
        if (n <= 0) break;
        total += (size_t)n;
    }
    resp_out[total] = '\0';
    close(fd);
}

static bool domain_routes_hit(uint16_t mixed_port, const char *domain) {
    char resp[512];
    socks5_probe_http(mixed_port, 0x03, domain, strlen(domain), 80, domain, resp, sizeof(resp));
    if (strstr(resp, "\r\n\r\nHIT\n") != NULL) return true;
    CHECK(strstr(resp, "\r\n\r\nMISS\n") != NULL,
          "domain '%s' returned unexpected response: '%s'", domain, resp);
    return false;
}

static void expect_domain_route(uint16_t mixed_port, const char *domain, bool expect_hit) {
    bool got = domain_routes_hit(mixed_port, domain);
    CHECK(got == expect_hit,
          "domain '%s' expected %s, got %s",
          domain, expect_hit ? "HIT" : "MISS", got ? "HIT" : "MISS");
}

static void expect_ipv4_route(uint16_t mixed_port, const char *ip_str, bool expect_hit) {
    struct in_addr ip4;
    CHECK(inet_pton(AF_INET, ip_str, &ip4) == 1, "bad ipv4: %s", ip_str);
    char resp[512];
    socks5_probe_http(mixed_port, 0x01, &ip4, 4, 80, ip_str, resp, sizeof(resp));
    const char *want = expect_hit ? "\r\n\r\nHIT\n" : "\r\n\r\nMISS\n";
    CHECK(strstr(resp, want) != NULL,
          "ipv4 '%s' expected %s, got: '%s'", ip_str, expect_hit ? "HIT" : "MISS", resp);
}

static void expect_ipv6_route(uint16_t mixed_port, const char *ip_str, bool expect_hit) {
    struct in6_addr ip6;
    CHECK(inet_pton(AF_INET6, ip_str, &ip6) == 1, "bad ipv6: %s", ip_str);
    char resp[512];
    socks5_probe_http(mixed_port, 0x04, &ip6, 16, 80, ip_str, resp, sizeof(resp));
    const char *want = expect_hit ? "\r\n\r\nHIT\n" : "\r\n\r\nMISS\n";
    CHECK(strstr(resp, want) != NULL,
          "ipv6 '%s' expected %s, got: '%s'", ip_str, expect_hit ? "HIT" : "MISS", resp);
}

/* -------------------------------------------------------------------------- */
/* REST API & file helpers                                                    */
/* -------------------------------------------------------------------------- */

static void write_file_str(const char *path, const char *text) {
    FILE *fp = fopen(path, "wb");
    CHECK(fp != NULL, "fopen(%s) failed: %s", path, strerror(errno));
    size_t len = strlen(text);
    CHECK(fwrite(text, 1, len, fp) == len, "fwrite(%s) failed", path);
    fclose(fp);
}

static char *read_file_all(const char *path, size_t *out_len) {
    FILE *fp = fopen(path, "rb");
    if (!fp) return NULL;
    fseek(fp, 0, SEEK_END);
    long sz = ftell(fp);
    if (sz < 0) {
        fclose(fp);
        return NULL;
    }
    rewind(fp);
    char *buf = (char *)malloc((size_t)sz + 1);
    CHECK(buf != NULL, "oom reading %s", path);
    size_t n = fread(buf, 1, (size_t)sz, fp);
    fclose(fp);
    buf[n] = '\0';
    if (out_len) *out_len = n;
    return buf;
}

static bool file_exists(const char *path) {
    struct stat st;
    return stat(path, &st) == 0;
}

// meow 0.32 publishes providers before its background cache writes finish.
static char *read_initial_cache(const char *path, size_t *out_len) {
    for (int attempt = 0; attempt < 100 && !file_exists(path); ++attempt) {
        usleep(20 * 1000);
    }
    return read_file_all(path, out_len);
}

static char *patch_yaml_checked(const char *raw_yaml, uint16_t mixed_port, uint16_t dns_port) {
    int needed = meow_patch_config(raw_yaml, (int)mixed_port, 0, (int)dns_port, NULL, 0);
    CHECK(needed > 0, "meow_patch_config size query failed: %s", meow_core_last_error());
    char *buf = (char *)malloc((size_t)needed + 1);
    CHECK(buf != NULL, "oom");
    int written = meow_patch_config(raw_yaml, (int)mixed_port, 0, (int)dns_port, buf, needed + 1);
    CHECK(written == needed, "meow_patch_config write failed: %s", meow_core_last_error());
    buf[needed] = '\0';
    return buf;
}

static void read_api_credentials(const char *home_dir, uint16_t *out_port,
                                 char *secret_out, size_t secret_cap) {
    char cred_path[512];
    snprintf(cred_path, sizeof(cred_path), "%s/api-credentials.json", home_dir);
    char *json = read_file_all(cred_path, NULL);
    CHECK(json != NULL, "api-credentials.json missing at %s", cred_path);
    const char *p = strstr(json, "\"port\"");
    CHECK(p != NULL, "port missing in api-credentials.json: %s", json);
    p = strchr(p, ':');
    CHECK(p != NULL, "malformed port in api-credentials.json");
    *out_port = (uint16_t)strtoul(p + 1, NULL, 10);
    const char *s = strstr(json, "\"secret\"");
    CHECK(s != NULL, "secret missing in api-credentials.json: %s", json);
    s = strchr(s, ':');
    CHECK(s != NULL, "malformed secret in api-credentials.json");
    s = strchr(s, '"');
    CHECK(s != NULL, "missing quote in secret");
    s++;
    const char *e = strchr(s, '"');
    CHECK(e != NULL && (size_t)(e - s) < secret_cap, "bad secret quote");
    memcpy(secret_out, s, (size_t)(e - s));
    secret_out[e - s] = '\0';
    free(json);
}

static int api_request(uint16_t api_port, const char *secret, const char *method,
                       const char *path, char *body_out, size_t body_cap) {
    int fd = -1;
    for (int attempt = 0; attempt < 30; attempt++) {
        fd = connect_loopback_tcp(api_port);
        if (fd >= 0) break;
        usleep(50 * 1000);
    }
    CHECK(fd >= 0, "cannot connect to REST API 127.0.0.1:%u", api_port);
    set_recv_timeout(fd, 5000);

    char req[1024];
    int n = snprintf(req, sizeof(req),
                     "%s %s HTTP/1.1\r\n"
                     "Host: 127.0.0.1:%u\r\n"
                     "Authorization: Bearer %s\r\n"
                     "Content-Length: 0\r\n"
                     "Connection: close\r\n\r\n",
                     method, path, api_port, secret);
    CHECK(n > 0 && (size_t)n < sizeof(req), "api req overflow");
    CHECK(write_all(fd, req, (size_t)n) == 0, "api write failed");

    char raw[32768];
    size_t got = 0;
    while (got + 1 < sizeof(raw)) {
        ssize_t r = recv(fd, raw + got, sizeof(raw) - 1 - got, 0);
        if (r <= 0) break;
        got += (size_t)r;
    }
    raw[got] = '\0';
    close(fd);

    int status = 0;
    CHECK(sscanf(raw, "HTTP/1.%*d %d", &status) == 1, "bad HTTP status from API: '%s'", raw);
    const char *sep = strstr(raw, "\r\n\r\n");
    if (body_out && body_cap > 0) {
        if (sep) {
            snprintf(body_out, body_cap, "%s", sep + 4);
        } else {
            body_out[0] = '\0';
        }
    }
    return status;
}

static void check_provider_api(uint16_t api_port, const char *secret, const char *name,
                               const char *expect_behavior, const char *expect_format,
                               int expect_exact_count) {
    char path[128];
    snprintf(path, sizeof(path), "/providers/rules/%s", name);
    char body[4096];
    int st = api_request(api_port, secret, "GET", path, body, sizeof(body));
    CHECK(st == 200, "GET %s returned HTTP %d (body=%s)", path, st, body);

    CHECK(strstr(body, "\"vehicleType\":\"HTTP\"") != NULL,
          "provider %s missing vehicleType HTTP: %s", name, body);

    char needle[128];
    snprintf(needle, sizeof(needle), "\"behavior\":\"%s\"", expect_behavior);
    CHECK(strstr(body, needle) != NULL, "provider %s expected behavior %s: %s",
          name, expect_behavior, body);

    snprintf(needle, sizeof(needle), "\"format\":\"%s\"", expect_format);
    CHECK(strstr(body, needle) != NULL, "provider %s expected format %s: %s",
          name, expect_format, body);

    const char *rc = strstr(body, "\"ruleCount\":");
    CHECK(rc != NULL, "provider %s missing ruleCount: %s", name, body);
    int count = (int)strtol(rc + strlen("\"ruleCount\":"), NULL, 10);
    CHECK(count == expect_exact_count,
          "provider %s expected ruleCount=%d, got %d (body=%s)",
          name, expect_exact_count, count, body);
}

/* -------------------------------------------------------------------------- */
/* Main                                                                       */
/* -------------------------------------------------------------------------- */

int main(void) {
    CHECK(signal(SIGPIPE, SIG_IGN) != SIG_ERR, "SIGPIPE ignore failed");

    char tmp_template[] = "/tmp/dingo-mrs-test.XXXXXX";
    char *home_dir = mkdtemp(tmp_template);
    CHECK(home_dir != NULL, "mkdtemp failed: %s", strerror(errno));
    snprintf(g_home_dir, sizeof(g_home_dir), "%s", home_dir);
    atexit(cleanup_home_dir);

    printf("[1/9] Building real upstream MetaCubeX/mihomo binary .mrs fixtures (domain & ipcidr)\n");
    const char *domain_v1_rules[] = {
        "exact-hit.mrs.test",
        "+.wild.mrs.test",
        ".subonly.mrs.test",
        "*.onelevel.mrs.test",
    };
    encode_upstream_domain_mrs(domain_v1_rules, 4, &g_mrs_domain_v1);

    const char *domain_v2_rules[] = {
        "reloaded-hit.mrs.test",
        "+.reloaded-wild.mrs.test",
    };
    encode_upstream_domain_mrs(domain_v2_rules, 2, &g_mrs_domain_v2);

    const char *cjk_rules[] = {"cjk-named-hit.mrs.test"};
    encode_upstream_domain_mrs(cjk_rules, 1, &g_mrs_cjk);

    const char *resilient_rules[] = {"resilient-hit.mrs.test"};
    encode_upstream_domain_mrs(resilient_rules, 1, &g_mrs_resilient);

    const char *flaky_rules[] = {"healed-hit.mrs.test"};
    encode_upstream_domain_mrs(flaky_rules, 1, &g_mrs_flaky);

    const char *tick_v1_rules[] = {"tick-v1.mrs.test"};
    encode_upstream_domain_mrs(tick_v1_rules, 1, &g_mrs_tick_v1);

    const char *tick_v2_rules[] = {"tick-v2.mrs.test"};
    encode_upstream_domain_mrs(tick_v2_rules, 1, &g_mrs_tick_v2);

    IpRange16 ip_ranges[3];
    ip_ranges[0] = make_ipv4_range("198.51.100.0", "198.51.100.255");   /* /24 */
    ip_ranges[1] = make_ipv4_range("203.0.113.10", "203.0.113.15");     /* non-power-of-2: /31 + /30 */
    ip_ranges[2] = make_ipv6_range("2001:db8:42::", "2001:db8:42:ffff:ffff:ffff:ffff:ffff"); /* /48 */
    encode_upstream_ipcidr_mrs(ip_ranges, 3, &g_mrs_ipcidr_v1);

    /* Error fixtures: valid zstd with wrong inner magic, and truncated upstream MRS body. */
    const uint8_t bad_magic_inner[] = {'B', 'A', 'D', '!', 0, 0, 0, 0, 0, 0, 0, 0};
    zstd_compress_buf(bad_magic_inner, sizeof(bad_magic_inner), &g_mrs_bad_zstd_magic);

    ByteBuf trunc_inner;
    buf_init(&trunc_inner);
    buf_push_bytes(&trunc_inner, "MRS\x01", 4);
    buf_push_u8(&trunc_inner, 0);
    buf_push_i64_be(&trunc_inner, 1);
    buf_push_i64_be(&trunc_inner, 0);
    buf_push_u8(&trunc_inner, 1);
    buf_push_i64_be(&trunc_inner, 4); /* claims 4 u64 words, provides none */
    zstd_compress_buf(trunc_inner.data, trunc_inner.len, &g_mrs_bad_truncated);
    buf_free(&trunc_inner);

    ByteBuf classical_inner;
    buf_init(&classical_inner);
    buf_push_bytes(&classical_inner, "MRS\x01", 4);
    buf_push_u8(&classical_inner, 2); /* behavior = classical (unsupported in upstream MRS) */
    buf_push_i64_be(&classical_inner, 0);
    buf_push_i64_be(&classical_inner, 0);
    zstd_compress_buf(classical_inner.data, classical_inner.len, &g_mrs_bad_classical);
    buf_free(&classical_inner);

    printf("      domain-v1.mrs=%zuB, ipcidr-v1.mrs=%zuB, domain-v2.mrs=%zuB (zstd magic=28b52ffd)\n",
           g_mrs_domain_v1.len, g_mrs_ipcidr_v1.len, g_mrs_domain_v2.len);

    /* Start loopback HTTP MRS server and 3 loopback SOCKS5 servers. */
    uint16_t http_port = 0, fetch_proxy_port = 0, hit_proxy_port = 0, miss_proxy_port = 0;
    int http_lfd = listen_loopback_tcp(&http_port);
    int fetch_lfd = listen_loopback_tcp(&fetch_proxy_port);
    int hit_lfd = listen_loopback_tcp(&hit_proxy_port);
    int miss_lfd = listen_loopback_tcp(&miss_proxy_port);
    uint16_t dead_proxy_port = pick_free_tcp_port();
    uint16_t mixed_port = pick_free_tcp_port();
    uint16_t dns_port = pick_free_udp_port();

    pthread_t http_th, fetch_th, hit_th, miss_th;
    CHECK(pthread_create(&http_th, NULL, mrs_http_server_thread, (void *)(intptr_t)http_lfd) == 0,
          "http server thread failed");

    SocksSrvArg *a_fetch = (SocksSrvArg *)malloc(sizeof(SocksSrvArg));
    *a_fetch = (SocksSrvArg){.lfd = fetch_lfd, .role = SOCKS_ROLE_RELAY_LOOPBACK};
    CHECK(pthread_create(&fetch_th, NULL, socks5_server_thread, a_fetch) == 0, "fetch proxy failed");

    SocksSrvArg *a_hit = (SocksSrvArg *)malloc(sizeof(SocksSrvArg));
    *a_hit = (SocksSrvArg){.lfd = hit_lfd, .role = SOCKS_ROLE_RESPOND_HIT};
    CHECK(pthread_create(&hit_th, NULL, socks5_server_thread, a_hit) == 0, "hit proxy failed");

    SocksSrvArg *a_miss = (SocksSrvArg *)malloc(sizeof(SocksSrvArg));
    *a_miss = (SocksSrvArg){.lfd = miss_lfd, .role = SOCKS_ROLE_RESPOND_MISS};
    CHECK(pthread_create(&miss_th, NULL, socks5_server_thread, a_miss) == 0, "miss proxy failed");

    printf("[2/9] Initializing Apple FFI and validating/patching Dingo-shaped HTTP MRS YAML\n");
    meow_core_init();
    meow_core_set_home_dir(home_dir);

    /*
     * Build YAML matching Dingo's config_compiler.rs shape:
     *   - mode: rule, ipv6: true (no `strict: true`)
     *   - proxies[0] is FETCH_PROXY (live loopback relay). Downloads follow the
     *     host's resource source, so none of them may go through it.
     *   - rule-providers omit `path:` to test implicit cache containment.
     *   - Also include `proxy: DIRECT`, 302 redirect, chunked encoding,
     *     CJK + space name, `interval: 1` auto-refresh, and all error providers.
     */
    char raw_yaml_v1[24576];
    int yn = snprintf(
        raw_yaml_v1, sizeof(raw_yaml_v1),
        "mode: rule\n"
        "ipv6: true\n"
        "log-level: info\n"
        "hosts:\n"
        "  ip-resolved-hit.mrs.test: 198.51.100.88\n"
        "  ip-resolved-miss.mrs.test: 198.51.101.88\n"
        "  ip-noresolve-check.mrs.test: 203.0.113.11\n"
        "proxies:\n"
        "  - name: FETCH_PROXY\n"
        "    type: socks5\n"
        "    server: 127.0.0.1\n"
        "    port: %u\n"
        "  - name: HIT_PROXY\n"
        "    type: socks5\n"
        "    server: 127.0.0.1\n"
        "    port: %u\n"
        "  - name: MISS_PROXY\n"
        "    type: socks5\n"
        "    server: 127.0.0.1\n"
        "    port: %u\n"
        "rule-providers:\n"
        "  mrs_domain_default:\n"
        "    type: http\n"
        "    behavior: domain\n"
        "    format: mrs\n"
        "    url: \"http://127.0.0.1:%u/domain.mrs\"\n"
        "    interval: 86400\n"
        "  mrs_domain_redirect:\n"
        "    type: http\n"
        "    behavior: domain\n"
        "    format: mrs\n"
        "    proxy: DIRECT\n"
        "    url: \"http://127.0.0.1:%u/redirect-domain.mrs\"\n"
        "    interval: 86400\n"
        "  mrs_ipcidr_default:\n"
        "    type: http\n"
        "    behavior: ipcidr\n"
        "    format: mrs\n"
        "    url: \"http://127.0.0.1:%u/ipcidr.mrs\"\n"
        "    interval: 86400\n"
        "  mrs_ipcidr_chunked:\n"
        "    type: http\n"
        "    behavior: ipcidr\n"
        "    format: mrs\n"
        "    proxy: DIRECT\n"
        "    url: \"http://127.0.0.1:%u/chunked-ipcidr.mrs\"\n"
        "    interval: 86400\n"
        "  \"国内规则 MRS\":\n"
        "    type: http\n"
        "    behavior: domain\n"
        "    format: mrs\n"
        "    proxy: DIRECT\n"
        "    url: \"http://127.0.0.1:%u/cjk.mrs\"\n"
        "    interval: 86400\n"
        "  mrs_interval:\n"
        "    type: http\n"
        "    behavior: domain\n"
        "    format: mrs\n"
        "    proxy: DIRECT\n"
        "    url: \"http://127.0.0.1:%u/interval.mrs\"\n"
        "    interval: 1\n"
        "  mrs_resilient:\n"
        "    type: http\n"
        "    behavior: domain\n"
        "    format: mrs\n"
        "    proxy: DIRECT\n"
        "    url: \"http://127.0.0.1:%u/resilient.mrs\"\n"
        "    interval: 86400\n"
        "  mrs_flaky:\n"
        "    type: http\n"
        "    behavior: domain\n"
        "    format: mrs\n"
        "    proxy: DIRECT\n"
        "    url: \"http://127.0.0.1:%u/flaky.mrs\"\n"
        "    interval: 86400\n"
        "  mrs_garbage:\n"
        "    type: http\n"
        "    behavior: domain\n"
        "    format: mrs\n"
        "    proxy: DIRECT\n"
        "    url: \"http://127.0.0.1:%u/bad-garbage.mrs\"\n"
        "  mrs_yaml_as_mrs:\n"
        "    type: http\n"
        "    behavior: domain\n"
        "    format: mrs\n"
        "    proxy: DIRECT\n"
        "    url: \"http://127.0.0.1:%u/bad-yaml-as-mrs.mrs\"\n"
        "  mrs_bad_magic:\n"
        "    type: http\n"
        "    behavior: domain\n"
        "    format: mrs\n"
        "    proxy: DIRECT\n"
        "    url: \"http://127.0.0.1:%u/bad-zstd-magic.mrs\"\n"
        "  mrs_zstd_corrupt:\n"
        "    type: http\n"
        "    behavior: domain\n"
        "    format: mrs\n"
        "    proxy: DIRECT\n"
        "    url: \"http://127.0.0.1:%u/bad-zstd-corrupt.mrs\"\n"
        "  mrs_truncated:\n"
        "    type: http\n"
        "    behavior: domain\n"
        "    format: mrs\n"
        "    proxy: DIRECT\n"
        "    url: \"http://127.0.0.1:%u/bad-truncated.mrs\"\n"
        "  mrs_classical_upstream:\n"
        "    type: http\n"
        "    behavior: classical\n"
        "    format: mrs\n"
        "    proxy: DIRECT\n"
        "    url: \"http://127.0.0.1:%u/bad-classical.mrs\"\n"
        "  mrs_mismatch_dom_got_ip:\n"
        "    type: http\n"
        "    behavior: domain\n"
        "    format: mrs\n"
        "    proxy: DIRECT\n"
        "    url: \"http://127.0.0.1:%u/ipcidr.mrs\"\n"
        "  mrs_mismatch_ip_got_dom:\n"
        "    type: http\n"
        "    behavior: ipcidr\n"
        "    format: mrs\n"
        "    proxy: DIRECT\n"
        "    url: \"http://127.0.0.1:%u/domain.mrs\"\n"
        "  mrs_404:\n"
        "    type: http\n"
        "    behavior: domain\n"
        "    format: mrs\n"
        "    proxy: DIRECT\n"
        "    url: \"http://127.0.0.1:%u/http-404.mrs\"\n"
        "  mrs_500:\n"
        "    type: http\n"
        "    behavior: ipcidr\n"
        "    format: mrs\n"
        "    proxy: DIRECT\n"
        "    url: \"http://127.0.0.1:%u/http-500.mrs\"\n"
        "  mrs_empty:\n"
        "    type: http\n"
        "    behavior: domain\n"
        "    format: mrs\n"
        "    proxy: DIRECT\n"
        "    url: \"http://127.0.0.1:%u/empty.mrs\"\n"
        "rules:\n"
        "  - RULE-SET,mrs_garbage,HIT_PROXY\n"
        "  - RULE-SET,mrs_yaml_as_mrs,HIT_PROXY\n"
        "  - RULE-SET,mrs_bad_magic,HIT_PROXY\n"
        "  - RULE-SET,mrs_zstd_corrupt,HIT_PROXY\n"
        "  - RULE-SET,mrs_truncated,HIT_PROXY\n"
        "  - RULE-SET,mrs_classical_upstream,HIT_PROXY\n"
        "  - RULE-SET,mrs_mismatch_dom_got_ip,HIT_PROXY\n"
        "  - RULE-SET,mrs_mismatch_ip_got_dom,HIT_PROXY,no-resolve\n"
        "  - RULE-SET,mrs_404,HIT_PROXY\n"
        "  - RULE-SET,mrs_500,HIT_PROXY,no-resolve\n"
        "  - RULE-SET,mrs_empty,HIT_PROXY\n"
        "  - RULE-SET,mrs_domain_default,HIT_PROXY\n"
        "  - RULE-SET,国内规则 MRS,HIT_PROXY\n"
        "  - RULE-SET,mrs_interval,HIT_PROXY\n"
        "  - RULE-SET,mrs_resilient,HIT_PROXY\n"
        "  - RULE-SET,mrs_flaky,HIT_PROXY\n"
        "  - RULE-SET,mrs_ipcidr_default,HIT_PROXY,no-resolve\n"
        "  - DOMAIN,ip-noresolve-check.mrs.test,MISS_PROXY\n"
        "  - RULE-SET,mrs_ipcidr_chunked,HIT_PROXY\n"
        "  - MATCH,MISS_PROXY\n",
        fetch_proxy_port, hit_proxy_port, miss_proxy_port,
        http_port, http_port, http_port, http_port, http_port, http_port,
        http_port, http_port, http_port, http_port, http_port, http_port,
        http_port, http_port, http_port, http_port, http_port, http_port,
        http_port);
    CHECK(yn > 0 && (size_t)yn < sizeof(raw_yaml_v1), "raw_yaml_v1 overflow");

    /* Check meow_engine_validate_config does NOT hit HTTP server and succeeds on Dingo-style YAML. */
    CHECK(meow_engine_validate_config(raw_yaml_v1, (int)strlen(raw_yaml_v1)) == 0,
          "meow_engine_validate_config failed on Dingo-style HTTP MRS YAML: %s",
          meow_core_last_error());
    CHECK(atomic_load(&g_http_total_hits) == 0,
          "meow_engine_validate_config unexpectedly made HTTP requests (%d)",
          atomic_load(&g_http_total_hits));

    /* Validation substitutes offline providers and retains RULE-SET references, so
     * strict configs still validate without starting provider runtimes. */
    const char *strict_with_ruleset =
        "strict: true\n"
        "mode: rule\n"
        "rule-providers:\n"
        "  s:\n"
        "    type: http\n"
        "    behavior: domain\n"
        "    format: mrs\n"
        "    url: \"http://127.0.0.1:1/s.mrs\"\n"
        "rules:\n"
        "  - RULE-SET,s,DIRECT\n"
        "  - MATCH,DIRECT\n";
    int strict_rc = meow_engine_validate_config(strict_with_ruleset,
                                                (int)strlen(strict_with_ruleset));
    CHECK(strict_rc == 0,
          "strict:true + RULE-SET should validate with offline providers: %s",
          meow_core_last_error());
    printf("      validate(Dingo mode:rule)=0 (0 HTTP hits), validate(strict:true + RULE-SET)=0 (offline providers)\n");

    const char *missing_set = "strict: true\nrules: [\"RULE-SET,missing,DIRECT\", \"MATCH,DIRECT\"]\n";
    CHECK(meow_engine_validate_config(missing_set, (int)strlen(missing_set)) != 0,
          "validation accepted an undeclared RULE-SET");

    char *patched_v1 = patch_yaml_checked(raw_yaml_v1, mixed_port, dns_port);
    CHECK(strstr(patched_v1, "rule-providers:") != NULL &&
              strstr(patched_v1, "format: mrs") != NULL &&
              strstr(patched_v1, "RULE-SET,mrs_domain_default,HIT_PROXY") != NULL,
          "meow_patch_config dropped rule-providers/mrs fields:\n%s", patched_v1);
    CHECK(meow_engine_validate_config(patched_v1, (int)strlen(patched_v1)) == 0,
          "patched HTTP MRS YAML failed validation: %s", meow_core_last_error());

    char cfg_v1_path[512];
    snprintf(cfg_v1_path, sizeof(cfg_v1_path), "%s/effective-v1.yaml", home_dir);
    write_file_str(cfg_v1_path, patched_v1);
    free(patched_v1);

    uint16_t api_port = 0;
    char api_secret[128] = {0};
    read_api_credentials(home_dir, &api_port, api_secret, sizeof(api_secret));

    printf("[3/9] Starting real engine (mixed=127.0.0.1:%u, dns=127.0.0.1:%u, api=127.0.0.1:%u)\n",
           mixed_port, dns_port, api_port);
    /* A geodata file that cannot be downloaded: the error says what, how and why,
     * and contains neither the token nor a full URL. */
    const char *geo_yaml = "mode: rule\nproxies: []\nrules:\n  - GEOIP,CN,DIRECT\n  - MATCH,DIRECT\n";
    CHECK(dingo_set_resource_source("dingo", "http://127.0.0.1:1", "smoke-token") == 0,
          "dingo source rejected: %s", meow_core_last_error());
    CHECK(meow_engine_validate_config(geo_yaml, (int)strlen(geo_yaml)) != 0,
          "GEOIP config validated without its database");
    const char *geo_err = meow_core_last_error();
    printf("      geodata failure: %s\n", geo_err);
    CHECK(strstr(geo_err, "resource=geoip") && strstr(geo_err, "reason=network") &&
              !strstr(geo_err, "smoke-token") && !strstr(geo_err, "://"),
          "unhelpful or unsafe geodata error: %s", geo_err);
    CHECK(dingo_set_resource_source("dingo", "http://example.com", "smoke-token") != 0 &&
              !strstr(meow_core_last_error(), "smoke-token"),
          "a plain HTTP server must be rejected without echoing the token");

    /* Neither the last error nor the on-disk logbook may hold the token or a URL. */
    char leak_path[512];
    snprintf(leak_path, sizeof(leak_path), "%s/effective-leak.yaml", home_dir);
    const char *leak_yaml[] = {
        "mode: rule\nproxies: []\nrules:\n  - GEOIP,CN,DIRECT\n  - MATCH,DIRECT\n",
        "mode: rule\nproxies: []\nrule-providers:\n  leaky:\n    type: http\n    behavior: domain\n"
        "    format: text\n    url: \"https://rules.example/secret-path?key=query-secret\"\n"
        "rules:\n  - RULE-SET,leaky,DIRECT\n  - MATCH,DIRECT\n",
    };
    for (int i = 0; i < 2; i++) {
        CHECK(dingo_set_resource_source("dingo", "http://127.0.0.1:1", "smoke-token") == 0,
              "dingo source rejected: %s", meow_core_last_error());
        write_file_str(leak_path, leak_yaml[i]);
        int rc = meow_engine_start(leak_path);
        CHECK(i == 1 ? rc == 0 : rc != 0, "unexpected start result %d for case %d", rc, i);
        if (rc == 0) {
            usleep(300000);
            meow_engine_stop();
        }
    }
    char engine_home[512];
    snprintf(engine_home, sizeof(engine_home), "%s/meow", home_dir);
    char *logbook = meow_logbook_read(engine_home, 0, 0, 100, NULL, NULL);
    printf("      logbook: %s\n", logbook);
    CHECK(strstr(logbook, "stage=start resource=geoip reason=network") && strstr(logbook, "leaky"),
          "logbook lacks the redacted failures");
    CHECK(!strstr(logbook, "smoke-token") && !strstr(logbook, "query-secret") &&
              !strstr(logbook, "secret-path") && !strstr(logbook, "://"),
          "logbook leaks a URL or token");
    meow_string_free(logbook);

    CHECK(dingo_set_resource_source("direct", NULL, NULL) == 0,
          "direct source rejected: %s", meow_core_last_error());
    CHECK(meow_engine_start(cfg_v1_path) == 0,
          "meow_engine_start failed with HTTP MRS + error providers: %s", meow_core_last_error());
    CHECK(meow_engine_is_running() == 1, "engine not running after start");

    CHECK(atomic_load(&g_http_domain_hits) >= 2,
          "expected loopback HTTP fetches for /domain.mrs, got %d",
          atomic_load(&g_http_domain_hits));
    CHECK(atomic_load(&g_http_redirect_hits) >= 1,
          "expected 302 redirect fetch for /redirect-domain.mrs");
    CHECK(atomic_load(&g_http_chunked_hits) >= 1,
          "expected chunked fetch for /chunked-ipcidr.mrs");
    CHECK(atomic_load(&g_http_ipcidr_hits) >= 2,
          "expected loopback HTTP fetches for /ipcidr.mrs, got %d",
          atomic_load(&g_http_ipcidr_hits));
    CHECK(atomic_load(&g_fetch_proxy_connects) == 0,
          "rule-provider downloads must not use proxies[0]=FETCH_PROXY, got %d",
          atomic_load(&g_fetch_proxy_connects));
    printf("      loopback HTTP fetched OK (total=%d, domain=%d, ipcidr=%d, redir=%d, chunked=%d, via proxies[0]=%d)\n",
           atomic_load(&g_http_total_hits), atomic_load(&g_http_domain_hits),
           atomic_load(&g_http_ipcidr_hits), atomic_load(&g_http_redirect_hits),
           atomic_load(&g_http_chunked_hits), atomic_load(&g_fetch_proxy_connects));

    /* Verify REST API /providers/rules metadata for every valid and invalid provider. */
    check_provider_api(api_port, api_secret, "mrs_domain_default", "Domain", "MrsRule", 5);
    check_provider_api(api_port, api_secret, "mrs_domain_redirect", "Domain", "MrsRule", 5);
    check_provider_api(api_port, api_secret, "mrs_ipcidr_default", "IPCIDR", "MrsRule", 4);
    check_provider_api(api_port, api_secret, "mrs_ipcidr_chunked", "IPCIDR", "MrsRule", 4);
    check_provider_api(api_port, api_secret, "mrs_interval", "Domain", "MrsRule", 1);
    check_provider_api(api_port, api_secret, "mrs_resilient", "Domain", "MrsRule", 1);

    check_provider_api(api_port, api_secret, "mrs_flaky", "Domain", "MrsRule", 0);
    check_provider_api(api_port, api_secret, "mrs_garbage", "Domain", "MrsRule", 0);
    check_provider_api(api_port, api_secret, "mrs_yaml_as_mrs", "Domain", "MrsRule", 0);
    check_provider_api(api_port, api_secret, "mrs_bad_magic", "Domain", "MrsRule", 0);
    check_provider_api(api_port, api_secret, "mrs_zstd_corrupt", "Domain", "MrsRule", 0);
    check_provider_api(api_port, api_secret, "mrs_truncated", "Domain", "MrsRule", 0);
    check_provider_api(api_port, api_secret, "mrs_classical_upstream", "Classical", "MrsRule", 0);
    check_provider_api(api_port, api_secret, "mrs_mismatch_dom_got_ip", "Domain", "MrsRule", 0);
    check_provider_api(api_port, api_secret, "mrs_mismatch_ip_got_dom", "IPCIDR", "MrsRule", 0);
    check_provider_api(api_port, api_secret, "mrs_404", "Domain", "MrsRule", 0);
    check_provider_api(api_port, api_secret, "mrs_500", "IPCIDR", "MrsRule", 0);
    check_provider_api(api_port, api_secret, "mrs_empty", "Domain", "MrsRule", 0);

    /* Verify binary MRS cache files persisted ONLY for valid providers, never for bad data. */
    char cache_path[512];
    snprintf(cache_path, sizeof(cache_path), "%s/rule-providers/mrs_domain_default.yaml", home_dir);
    size_t cached_len = 0;
    char *cached_bytes = read_initial_cache(cache_path, &cached_len);
    CHECK(cached_bytes != NULL && cached_len == g_mrs_domain_v1.len &&
              memcmp(cached_bytes, g_mrs_domain_v1.data, cached_len) == 0,
          "valid domain MRS cache missing or altered at %s", cache_path);
    free(cached_bytes);

    snprintf(cache_path, sizeof(cache_path), "%s/rule-providers/mrs_ipcidr_default.yaml", home_dir);
    cached_bytes = read_initial_cache(cache_path, &cached_len);
    CHECK(cached_bytes != NULL && cached_len == g_mrs_ipcidr_v1.len &&
              memcmp(cached_bytes, g_mrs_ipcidr_v1.data, cached_len) == 0,
          "valid ipcidr MRS cache missing or altered at %s", cache_path);
    free(cached_bytes);

    snprintf(cache_path, sizeof(cache_path), "%s/rule-providers/国内规则 MRS.yaml", home_dir);
    cached_bytes = read_initial_cache(cache_path, &cached_len);
    CHECK(cached_bytes != NULL && cached_len == g_mrs_cjk.len &&
              memcmp(cached_bytes, g_mrs_cjk.data, cached_len) == 0,
          "CJK-named MRS cache missing or altered at %s", cache_path);
    free(cached_bytes);

    const char *bad_names[] = {
        "mrs_flaky", "mrs_garbage", "mrs_yaml_as_mrs", "mrs_bad_magic",
        "mrs_zstd_corrupt", "mrs_truncated", "mrs_classical_upstream",
        "mrs_mismatch_dom_got_ip", "mrs_mismatch_ip_got_dom",
        "mrs_404", "mrs_500", "mrs_empty",
    };
    for (size_t i = 0; i < sizeof(bad_names) / sizeof(bad_names[0]); i++) {
        snprintf(cache_path, sizeof(cache_path), "%s/rule-providers/%s.yaml", home_dir, bad_names[i]);
        CHECK(!file_exists(cache_path),
              "invalid provider %s unexpectedly persisted cache at %s", bad_names[i], cache_path);
    }
    printf("      REST API /providers/rules & on-disk cache invariants verified (valid+CJK cached, invalid uncached)\n");

    printf("[4/9] Verifying real data-path Domain MRS matching, misses, CJK name, fake-IP & flow stats\n");
    expect_domain_route(mixed_port, "exact-hit.mrs.test", true);
    expect_domain_route(mixed_port, "EXACT-HIT.MRS.TEST", true);
    expect_domain_route(mixed_port, "wild.mrs.test", true);
    expect_domain_route(mixed_port, "sub.wild.mrs.test", true);
    expect_domain_route(mixed_port, "a.b.wild.mrs.test", true);
    expect_domain_route(mixed_port, "a.subonly.mrs.test", true);
    expect_domain_route(mixed_port, "a.b.subonly.mrs.test", true);
    expect_domain_route(mixed_port, "a.onelevel.mrs.test", true);
    expect_domain_route(mixed_port, "cjk-named-hit.mrs.test", true);

    expect_domain_route(mixed_port, "miss.mrs.test", false);
    expect_domain_route(mixed_port, "not-exact-hit.mrs.test", false);
    expect_domain_route(mixed_port, "evilwild.mrs.test", false);
    expect_domain_route(mixed_port, "subonly.mrs.test", false);
    expect_domain_route(mixed_port, "onelevel.mrs.test", false);
    expect_domain_route(mixed_port, "a.b.onelevel.mrs.test", false);
    /* Valid YAML payload served under format: mrs must NEVER match! */
    expect_domain_route(mixed_port, "yaml-sneak.mrs.test", false);

    /* Fake-IP reverse mapping -> Domain MRS match & miss. */
    char fake_hit[64] = {0}, fake_miss[64] = {0};
    CHECK(meow_engine_test_dns("sub.wild.mrs.test", 3000, fake_hit, (int)sizeof(fake_hit)) > 0 &&
              strncmp(fake_hit, "28.", 3) == 0,
          "fake-IP synthesis failed for sub.wild.mrs.test: %s", fake_hit);
    CHECK(meow_engine_test_dns("miss-fakeip.mrs.test", 3000, fake_miss, (int)sizeof(fake_miss)) > 0 &&
              strncmp(fake_miss, "28.", 3) == 0,
          "fake-IP synthesis failed for miss-fakeip.mrs.test: %s", fake_miss);
    expect_ipv4_route(mixed_port, fake_hit, true);
    expect_ipv4_route(mixed_port, fake_miss, false);

    /* Confirm Dingo flow stats see both ASCII and CJK RULE-SET labels from MRS. */
    bool saw_ascii_flow = false, saw_cjk_flow = false;
    for (int attempt = 0; attempt < 30; attempt++) {
        char *flows = dingo_recent_flows();
        if (flows) {
            if (strstr(flows, "exact-hit.mrs.test") != NULL &&
                strstr(flows, "mrs_domain_default") != NULL) {
                saw_ascii_flow = true;
            }
            if (strstr(flows, "cjk-named-hit.mrs.test") != NULL &&
                strstr(flows, "国内规则 MRS") != NULL) {
                saw_cjk_flow = true;
            }
            meow_string_free(flows);
        }
        if (saw_ascii_flow && saw_cjk_flow) break;
        usleep(50 * 1000);
    }
    CHECK(saw_ascii_flow && saw_cjk_flow,
          "dingo_recent_flows missing RULE-SET MRS flows (ascii=%d, cjk=%d)",
          saw_ascii_flow, saw_cjk_flow);
    printf("      domain MRS hits/misses, CJK provider, fake-IP (%s->HIT, %s->MISS) & flow stats OK\n",
           fake_hit, fake_miss);

    printf("[5/9] Verifying real data-path IPCIDR MRS matching & misses (IPv4, range, IPv6, DNS resolve)\n");
    expect_ipv4_route(mixed_port, "198.51.100.1", true);
    expect_ipv4_route(mixed_port, "198.51.100.254", true);
    expect_ipv4_route(mixed_port, "203.0.113.10", true);
    expect_ipv4_route(mixed_port, "203.0.113.12", true);
    expect_ipv4_route(mixed_port, "203.0.113.15", true);

    expect_ipv4_route(mixed_port, "198.51.101.1", false);
    expect_ipv4_route(mixed_port, "203.0.113.9", false);
    expect_ipv4_route(mixed_port, "203.0.113.16", false);

    expect_ipv6_route(mixed_port, "2001:db8:42::1", true);
    expect_ipv6_route(mixed_port, "2001:db8:42:ffff::abcd", true);
    expect_ipv6_route(mixed_port, "2001:db8:43::1", false);

    /* Domain resolved via hosts: matches chunked IPCIDR MRS when `no-resolve` is absent. */
    expect_domain_route(mixed_port, "ip-resolved-hit.mrs.test", true);
    expect_domain_route(mixed_port, "ip-resolved-miss.mrs.test", false);
    /* With `no-resolve` on mrs_ipcidr_default, domain skips it and hits DOMAIN,...,MISS_PROXY. */
    expect_domain_route(mixed_port, "ip-noresolve-check.mrs.test", false);
    expect_ipv4_route(mixed_port, "203.0.113.11", true);
    printf("      IPCIDR MRS (incl. chunked) IPv4/range/IPv6/hosts-resolve/no-resolve hits & misses OK\n");

    printf("[6/9] Verifying live PUT /providers/rules refresh (heal on recovery & preserve on corrupt)\n");
    expect_domain_route(mixed_port, "healed-hit.mrs.test", false);
    atomic_store(&g_flaky_valid, 1);
    int st_heal = api_request(api_port, api_secret, "PUT", "/providers/rules/mrs_flaky", NULL, 0);
    CHECK(st_heal == 204, "PUT /providers/rules/mrs_flaky expected 204, got %d", st_heal);
    check_provider_api(api_port, api_secret, "mrs_flaky", "Domain", "MrsRule", 1);
    expect_domain_route(mixed_port, "healed-hit.mrs.test", true);

    expect_domain_route(mixed_port, "resilient-hit.mrs.test", true);
    atomic_store(&g_resilient_corrupt, 1);
    int st_bad = api_request(api_port, api_secret, "PUT", "/providers/rules/mrs_resilient", NULL, 0);
    CHECK(st_bad == 503, "PUT /providers/rules/mrs_resilient on corrupt MRS expected 503, got %d", st_bad);
    check_provider_api(api_port, api_secret, "mrs_resilient", "Domain", "MrsRule", 1);
    expect_domain_route(mixed_port, "resilient-hit.mrs.test", true);

    snprintf(cache_path, sizeof(cache_path), "%s/rule-providers/mrs_resilient.yaml", home_dir);
    cached_bytes = read_file_all(cache_path, &cached_len);
    CHECK(cached_bytes != NULL && cached_len == g_mrs_resilient.len &&
              memcmp(cached_bytes, g_mrs_resilient.data, cached_len) == 0,
          "corrupt refresh overwrote last-good MRS cache at %s", cache_path);
    free(cached_bytes);
    printf("      live refresh recovery (500->204->HIT) & corruption guard (200->503->HIT kept) OK\n");

    printf("[7/9] Verifying automatic interval:1 background refresh for HTTP MRS\n");
    expect_domain_route(mixed_port, "tick-v1.mrs.test", true);
    expect_domain_route(mixed_port, "tick-v2.mrs.test", false);
    atomic_store(&g_interval_v2, 1);
    bool auto_refreshed = false;
    for (int attempt = 0; attempt < 40; attempt++) {
        if (domain_routes_hit(mixed_port, "tick-v2.mrs.test")) {
            auto_refreshed = true;
            break;
        }
        usleep(100 * 1000);
    }
    CHECK(auto_refreshed, "interval:1 HTTP MRS provider did not auto-refresh within 4s (hits=%d)",
          atomic_load(&g_http_interval_hits));
    expect_domain_route(mixed_port, "tick-v1.mrs.test", false);
    printf("      automatic interval:1 MRS refresh swapped tick-v1 -> tick-v2 (hits=%d)\n",
           atomic_load(&g_http_interval_hits));

    printf("[8/9] Verifying meow_engine_reload with new HTTP MRS + cache-first restart + refresh stop\n");
    char raw_yaml_v2[4096];
    yn = snprintf(
        raw_yaml_v2, sizeof(raw_yaml_v2),
        "mode: rule\n"
        "ipv6: true\n"
        "proxies:\n"
        "  - name: HIT_PROXY\n"
        "    type: socks5\n"
        "    server: 127.0.0.1\n"
        "    port: %u\n"
        "  - name: MISS_PROXY\n"
        "    type: socks5\n"
        "    server: 127.0.0.1\n"
        "    port: %u\n"
        "rule-providers:\n"
        "  mrs_reloaded:\n"
        "    type: http\n"
        "    behavior: domain\n"
        "    format: mrs\n"
        "    proxy: DIRECT\n"
        "    url: \"http://127.0.0.1:%u/domain-v2.mrs\"\n"
        "    interval: 86400\n"
        "rules:\n"
        "  - RULE-SET,mrs_reloaded,HIT_PROXY\n"
        "  - MATCH,MISS_PROXY\n",
        hit_proxy_port, miss_proxy_port, http_port);
    CHECK(yn > 0 && (size_t)yn < sizeof(raw_yaml_v2), "raw_yaml_v2 overflow");

    char *patched_v2 = patch_yaml_checked(raw_yaml_v2, mixed_port, dns_port);
    char cfg_v2_path[512];
    snprintf(cfg_v2_path, sizeof(cfg_v2_path), "%s/effective-v2.yaml", home_dir);
    write_file_str(cfg_v2_path, patched_v2);
    free(patched_v2);

    CHECK(meow_engine_reload(cfg_v2_path) == 0,
          "meow_engine_reload failed: %s", meow_core_last_error());
    check_provider_api(api_port, api_secret, "mrs_reloaded", "Domain", "MrsRule", 3);
    expect_domain_route(mixed_port, "reloaded-hit.mrs.test", true);
    expect_domain_route(mixed_port, "sub.reloaded-wild.mrs.test", true);
    expect_domain_route(mixed_port, "exact-hit.mrs.test", false);

    /* Confirm removed interval:1 provider stopped polling after reload. */
    usleep(100 * 1000);
    int interval_hits_after_reload = atomic_load(&g_http_interval_hits);
    usleep(1500 * 1000);
    CHECK(atomic_load(&g_http_interval_hits) == interval_hits_after_reload,
          "removed interval:1 provider kept polling after reload (%d -> %d)",
          interval_hits_after_reload, atomic_load(&g_http_interval_hits));

    /* Stop engine, make /domain-v2.mrs fail with 500, restart -> must serve from binary MRS cache! */
    meow_engine_stop();
    CHECK(meow_engine_is_running() == 0, "engine still running after stop");
    atomic_store(&g_v2_fail_500, 1);

    CHECK(meow_engine_start(cfg_v2_path) == 0,
          "cache-first restart failed: %s", meow_core_last_error());
    check_provider_api(api_port, api_secret, "mrs_reloaded", "Domain", "MrsRule", 3);
    expect_domain_route(mixed_port, "reloaded-hit.mrs.test", true);
    expect_domain_route(mixed_port, "sub.reloaded-wild.mrs.test", true);
    printf("      reload -> new MRS active, old interval aborted & cache-first restart (origin=500) OK\n");

    printf("[9/9] Verifying a dead proxies[0] does not affect downloads\n");
    meow_engine_stop();
    char raw_yaml_v3[4096];
    yn = snprintf(
        raw_yaml_v3, sizeof(raw_yaml_v3),
        "mode: rule\n"
        "ipv6: true\n"
        "proxies:\n"
        "  - name: DEAD_FIRST\n"
        "    type: socks5\n"
        "    server: 127.0.0.1\n"
        "    port: %u\n"
        "  - name: HIT_PROXY\n"
        "    type: socks5\n"
        "    server: 127.0.0.1\n"
        "    port: %u\n"
        "  - name: MISS_PROXY\n"
        "    type: socks5\n"
        "    server: 127.0.0.1\n"
        "    port: %u\n"
        "rule-providers:\n"
        "  mrs_no_proxy_dead_first:\n"
        "    type: http\n"
        "    behavior: domain\n"
        "    format: mrs\n"
        "    url: \"http://127.0.0.1:%u/domain.mrs\"\n"
        "  mrs_explicit_direct:\n"
        "    type: http\n"
        "    behavior: domain\n"
        "    format: mrs\n"
        "    proxy: DIRECT\n"
        "    url: \"http://127.0.0.1:%u/domain.mrs\"\n"
        "rules:\n"
        "  - RULE-SET,mrs_explicit_direct,HIT_PROXY\n"
        "  - MATCH,MISS_PROXY\n",
        dead_proxy_port, hit_proxy_port, miss_proxy_port, http_port, http_port);
    CHECK(yn > 0 && (size_t)yn < sizeof(raw_yaml_v3), "raw_yaml_v3 overflow");

    char *patched_v3 = patch_yaml_checked(raw_yaml_v3, mixed_port, dns_port);
    char cfg_v3_path[512];
    snprintf(cfg_v3_path, sizeof(cfg_v3_path), "%s/effective-v3.yaml", home_dir);
    write_file_str(cfg_v3_path, patched_v3);
    free(patched_v3);

    CHECK(meow_engine_start(cfg_v3_path) == 0,
          "start with dead proxies[0] failed: %s", meow_core_last_error());
    /* Downloads follow the resource source, with or without `proxy:`. */
    check_provider_api(api_port, api_secret, "mrs_no_proxy_dead_first", "Domain", "MrsRule", 5);
    check_provider_api(api_port, api_secret, "mrs_explicit_direct", "Domain", "MrsRule", 5);
    expect_domain_route(mixed_port, "exact-hit.mrs.test", true);
    printf("      both providers loaded without proxies[0]\n");

    meow_engine_stop();
    CHECK(meow_engine_is_running() == 0, "engine still running at teardown");

    atomic_store(&g_stop_servers, 1);
    pthread_join(http_th, NULL);
    pthread_join(fetch_th, NULL);
    pthread_join(hit_th, NULL);
    pthread_join(miss_th, NULL);

    buf_free(&g_mrs_domain_v1);
    buf_free(&g_mrs_domain_v2);
    buf_free(&g_mrs_ipcidr_v1);
    buf_free(&g_mrs_cjk);
    buf_free(&g_mrs_resilient);
    buf_free(&g_mrs_flaky);
    buf_free(&g_mrs_tick_v1);
    buf_free(&g_mrs_tick_v2);
    buf_free(&g_mrs_bad_zstd_magic);
    buf_free(&g_mrs_bad_truncated);
    buf_free(&g_mrs_bad_classical);

    printf("ALL HTTP MRS RULE-PROVIDER CHECKS PASSED (hit_proxy=%d, miss_proxy=%d, fetch_proxy=%d)\n",
           atomic_load(&g_hit_proxy_connects), atomic_load(&g_miss_proxy_connects),
           atomic_load(&g_fetch_proxy_connects));
    return 0;
}

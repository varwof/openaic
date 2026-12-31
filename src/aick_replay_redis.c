/*
 * SPDX-FileCopyrightText: 2026 Jijie Wei (varwof)
 * SPDX-License-Identifier: Apache-2.0
 */
#include "aick_replay_redis.h"

#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <openssl/ssl.h>
#include <openssl/x509v3.h>

#ifdef _WIN32
# ifndef WIN32_LEAN_AND_MEAN
#  define WIN32_LEAN_AND_MEAN
# endif
# include <winsock2.h>
# include <ws2tcpip.h>
# include <windows.h>
# define AICK_SOCKET SOCKET
# define AICK_INVALID_SOCKET INVALID_SOCKET
# define AICK_CLOSE_SOCKET closesocket
typedef int aick_socklen_t;
typedef CRITICAL_SECTION aick_mutex_t;
static void mutex_init(aick_mutex_t *m) { InitializeCriticalSection(m); }
static void mutex_lock(aick_mutex_t *m) { EnterCriticalSection(m); }
static void mutex_unlock(aick_mutex_t *m) { LeaveCriticalSection(m); }
static void mutex_destroy(aick_mutex_t *m) { DeleteCriticalSection(m); }
#else
# include <errno.h>
# include <fcntl.h>
# include <netdb.h>
# include <poll.h>
# include <pthread.h>
# include <sys/socket.h>
# include <sys/time.h>
# include <unistd.h>
# define AICK_SOCKET int
# define AICK_INVALID_SOCKET (-1)
# define AICK_CLOSE_SOCKET close
typedef socklen_t aick_socklen_t;
typedef pthread_mutex_t aick_mutex_t;
static void mutex_init(aick_mutex_t *m) { (void)pthread_mutex_init(m, NULL); }
static void mutex_lock(aick_mutex_t *m) { (void)pthread_mutex_lock(m); }
static void mutex_unlock(aick_mutex_t *m) { (void)pthread_mutex_unlock(m); }
static void mutex_destroy(aick_mutex_t *m) { (void)pthread_mutex_destroy(m); }
#endif

#define AICK_REDIS_DEFAULT_POOL_SIZE 4
#define AICK_REDIS_MAX_POOL_SIZE 64
#define AICK_REDIS_DEFAULT_TIMEOUT_MS 5000

typedef struct {
    AICK_SOCKET fd;
    SSL *ssl;
} redis_conn;

struct aick_replay_redis_st {
    char *host;
    char *port;
    char *key_prefix;
    char *password;
    uint32_t default_ttl_seconds;
    uint32_t io_timeout_ms;
    int use_tls;
    int verify_peer;
    char *ca_file;
    char *client_cert;
    char *client_key;
    SSL_CTX *ssl_ctx;
    aick_mutex_t lock;
    redis_conn *pool;
    size_t pool_size;
    size_t npool;
};

static char *dup_string(const char *s)
{
    size_t n = strlen(s);
    char *d = malloc(n + 1);
    if (d != NULL)
        memcpy(d, s, n + 1);
    return d;
}

static int copy_opt(const char *src, char **dst)
{
    *dst = NULL;
    if (src == NULL || src[0] == '\0')
        return 0;
    *dst = dup_string(src);
    return *dst != NULL ? 0 : -1;
}

static void conn_close(redis_conn *c)
{
    if (c == NULL)
        return;
    if (c->ssl != NULL) {
        SSL_shutdown(c->ssl);
        SSL_free(c->ssl);
        c->ssl = NULL;
    }
    if (c->fd != AICK_INVALID_SOCKET) {
        AICK_CLOSE_SOCKET(c->fd);
        c->fd = AICK_INVALID_SOCKET;
    }
}

static int conn_write(redis_conn *c, const char *buf, size_t len)
{
    if (c->ssl != NULL) {
        while (len > 0) {
            int chunk = len > (size_t)INT_MAX ? INT_MAX : (int)len;
            int n = SSL_write(c->ssl, buf, chunk);
            if (n <= 0)
                return -1;
            buf += n;
            len -= (size_t)n;
        }
        return 0;
    }
    while (len > 0) {
#ifdef _WIN32
        int n = send(c->fd, buf, (int)len, 0);
#else
        int flags = 0;
# ifdef MSG_NOSIGNAL
        flags = MSG_NOSIGNAL;
# endif
        ssize_t n = send(c->fd, buf, len, flags);
#endif
        if (n <= 0)
            return -1;
        buf += n;
        len -= (size_t)n;
    }
    return 0;
}

static int conn_read_line(redis_conn *c, char *buf, size_t cap)
{
    size_t n = 0;

    while (n + 1 < cap) {
        char ch;
        int got;
        if (c->ssl != NULL)
            got = SSL_read(c->ssl, &ch, 1);
        else
            got = (int)recv(c->fd, &ch, 1, 0);
        if (got <= 0)
            return -1;
        if (ch == '\n')
            break;
        buf[n++] = ch;
    }
    if (n + 1 >= cap)
        return -1;
    if (n > 0 && buf[n - 1] == '\r')
        n--;
    buf[n] = '\0';
    return 0;
}

static int redis_send_command(redis_conn *c, const char *const *args,
                              size_t nargs)
{
    char *buf;
    size_t cap = 32, off = 0, i;
    int rc;

    for (i = 0; i < nargs; i++)
        cap += strlen(args[i]) + 32;
    buf = malloc(cap);
    if (buf == NULL)
        return -1;
    off += (size_t)snprintf(buf + off, cap - off, "*%zu\r\n", nargs);
    for (i = 0; i < nargs; i++) {
        size_t len = strlen(args[i]);
        off += (size_t)snprintf(buf + off, cap - off, "$%zu\r\n", len);
        memcpy(buf + off, args[i], len);
        off += len;
        memcpy(buf + off, "\r\n", 2);
        off += 2;
    }
    rc = conn_write(c, buf, off);
    free(buf);
    return rc;
}

static int set_socket_nonblocking(AICK_SOCKET fd, int nonblocking)
{
#ifdef _WIN32
    u_long mode = nonblocking ? 1UL : 0UL;
    return ioctlsocket(fd, FIONBIO, &mode) == 0 ? 0 : -1;
#else
    int flags = fcntl(fd, F_GETFL, 0);
    if (flags < 0)
        return -1;
    if (nonblocking)
        flags |= O_NONBLOCK;
    else
        flags &= ~O_NONBLOCK;
    return fcntl(fd, F_SETFL, flags) == 0 ? 0 : -1;
#endif
}

static int connect_with_timeout(AICK_SOCKET fd, const struct sockaddr *addr,
                                aick_socklen_t addrlen, uint32_t timeout_ms)
{
    int in_progress = 0;
    int soerr = 0;
    int rc;

    if (set_socket_nonblocking(fd, 1) != 0)
        return -1;
    rc = connect(fd, addr, addrlen);
    if (rc != 0) {
#ifdef _WIN32
        int werr = WSAGetLastError();
        in_progress = werr == WSAEWOULDBLOCK || werr == WSAEINPROGRESS;
#else
        in_progress = errno == EINPROGRESS || errno == EWOULDBLOCK;
#endif
        if (!in_progress) {
            (void)set_socket_nonblocking(fd, 0);
            return -1;
        }
    }
    if (rc != 0) {
#ifdef _WIN32
        fd_set wfds, efds;
        struct timeval tv;
        int sel;
        int slen = (int)sizeof(soerr);

        FD_ZERO(&wfds);
        FD_ZERO(&efds);
        FD_SET(fd, &wfds);
        FD_SET(fd, &efds);
        tv.tv_sec = (long)(timeout_ms / 1000u);
        tv.tv_usec = (long)((timeout_ms % 1000u) * 1000u);
        sel = select(0, NULL, &wfds, &efds, &tv);
        if (sel <= 0
            || getsockopt(fd, SOL_SOCKET, SO_ERROR, (char *)&soerr,
                          &slen) != 0
            || soerr != 0) {
            (void)set_socket_nonblocking(fd, 0);
            return -1;
        }
#else
        struct pollfd pfd;
        socklen_t slen = (socklen_t)sizeof(soerr);
        int pret;

        pfd.fd = fd;
        pfd.events = POLLOUT;
        pfd.revents = 0;
        do {
            pret = poll(&pfd, 1, (int)timeout_ms);
        } while (pret < 0 && errno == EINTR);
        if (pret <= 0
            || getsockopt(fd, SOL_SOCKET, SO_ERROR, &soerr, &slen) != 0
            || soerr != 0) {
            (void)set_socket_nonblocking(fd, 0);
            return -1;
        }
#endif
    }
    if (set_socket_nonblocking(fd, 0) != 0)
        return -1;
    return 0;
}

static AICK_SOCKET connect_tcp(const char *host, const char *port,
                               uint32_t timeout_ms)
{
    struct addrinfo hints, *res = NULL, *rp;
    AICK_SOCKET fd = AICK_INVALID_SOCKET;

    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    if (getaddrinfo(host, port, &hints, &res) != 0)
        return AICK_INVALID_SOCKET;
    for (rp = res; rp != NULL; rp = rp->ai_next) {
        fd = socket(rp->ai_family, rp->ai_socktype, rp->ai_protocol);
        if (fd == AICK_INVALID_SOCKET)
            continue;
#ifdef _WIN32
        {
            DWORD tv_ms = (DWORD)timeout_ms;
            setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO,
                       (const char *)&tv_ms, sizeof(tv_ms));
            setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO,
                       (const char *)&tv_ms, sizeof(tv_ms));
        }
#else
        {
            struct timeval tv;
            tv.tv_sec = (time_t)(timeout_ms / 1000u);
            tv.tv_usec = (suseconds_t)((timeout_ms % 1000u) * 1000u);
            setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
            setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
        }
# ifdef SO_NOSIGPIPE
        {
            int one = 1;
            setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof(one));
        }
# endif
#endif
        if (connect_with_timeout(fd, rp->ai_addr, (aick_socklen_t)rp->ai_addrlen,
                                 timeout_ms) == 0)
            break;
        AICK_CLOSE_SOCKET(fd);
        fd = AICK_INVALID_SOCKET;
    }
    freeaddrinfo(res);
    return fd;
}

static SSL_CTX *make_ssl_ctx(const AICK_REPLAY_REDIS_OPTS *opts)
{
    SSL_CTX *ctx = SSL_CTX_new(TLS_client_method());

    if (ctx == NULL)
        return NULL;
    if (SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION) != 1)
        goto err;
    if (opts->ca_file != NULL) {
        if (SSL_CTX_load_verify_locations(ctx, opts->ca_file, NULL) != 1)
            goto err;
    } else if (opts->verify_peer) {
        if (SSL_CTX_set_default_verify_paths(ctx) != 1)
            goto err;
    }
    SSL_CTX_set_verify(ctx, opts->verify_peer ? SSL_VERIFY_PEER
                                              : SSL_VERIFY_NONE, NULL);
    if (opts->client_cert != NULL || opts->client_key != NULL) {
        if (opts->client_cert == NULL || opts->client_key == NULL)
            goto err;
        if (SSL_CTX_use_certificate_file(ctx, opts->client_cert,
                                         SSL_FILETYPE_PEM) != 1
            || SSL_CTX_use_PrivateKey_file(ctx, opts->client_key,
                                           SSL_FILETYPE_PEM) != 1
            || SSL_CTX_check_private_key(ctx) != 1)
            goto err;
    }
    return ctx;
err:
    SSL_CTX_free(ctx);
    return NULL;
}

AICK_REPLAY_REDIS_STORE *aick_replay_redis_new_ex(
    const AICK_REPLAY_REDIS_OPTS *opts)
{
    AICK_REPLAY_REDIS_STORE *s;
    size_t i;

    if (opts == NULL || opts->host == NULL || opts->host[0] == '\0'
        || opts->port == NULL || opts->port[0] == '\0'
        || opts->key_prefix == NULL || opts->key_prefix[0] == '\0'
        || opts->default_ttl_seconds == 0)
        return NULL;
    if (opts->use_tls && (opts->client_cert != NULL) != (opts->client_key != NULL))
        return NULL;
    {
        uint32_t pool_size = opts->pool_size != 0 ? opts->pool_size
                                                  : AICK_REDIS_DEFAULT_POOL_SIZE;
        if (pool_size > AICK_REDIS_MAX_POOL_SIZE)
            return NULL;
        s = calloc(1, sizeof(*s));
        if (s == NULL)
            return NULL;
        s->pool = calloc(pool_size, sizeof(*s->pool));
        if (s->pool == NULL) {
            free(s);
            return NULL;
        }
        s->pool_size = pool_size;
        for (i = 0; i < s->pool_size; i++) {
            s->pool[i].fd = AICK_INVALID_SOCKET;
            s->pool[i].ssl = NULL;
        }
    }
    mutex_init(&s->lock);
    s->host = dup_string(opts->host);
    s->io_timeout_ms = opts->io_timeout_ms != 0 ? opts->io_timeout_ms
                                                : AICK_REDIS_DEFAULT_TIMEOUT_MS;
    s->port = dup_string(opts->port);
    s->key_prefix = dup_string(opts->key_prefix);
    s->default_ttl_seconds = opts->default_ttl_seconds;
    s->use_tls = opts->use_tls ? 1 : 0;
    s->verify_peer = opts->verify_peer ? 1 : 0;
    if (s->host == NULL || s->port == NULL || s->key_prefix == NULL
        || copy_opt(opts->password, &s->password) != 0
        || copy_opt(opts->ca_file, &s->ca_file) != 0
        || copy_opt(opts->client_cert, &s->client_cert) != 0
        || copy_opt(opts->client_key, &s->client_key) != 0) {
        aick_replay_redis_free(s);
        return NULL;
    }
    if (s->use_tls) {
        s->ssl_ctx = make_ssl_ctx(opts);
        if (s->ssl_ctx == NULL) {
            aick_replay_redis_free(s);
            return NULL;
        }
    }
    return s;
}

AICK_REPLAY_REDIS_STORE *aick_replay_redis_new(const char *host,
                                               const char *port,
                                               const char *key_prefix,
                                               const char *password,
                                               uint32_t default_ttl_seconds)
{
    AICK_REPLAY_REDIS_OPTS opts;

    memset(&opts, 0, sizeof(opts));
    opts.host = host;
    opts.port = port;
    opts.key_prefix = key_prefix;
    opts.password = password;
    opts.default_ttl_seconds = default_ttl_seconds;
    return aick_replay_redis_new_ex(&opts);
}

void aick_replay_redis_free(AICK_REPLAY_REDIS_STORE *store)
{
    size_t i;

    if (store == NULL)
        return;
    for (i = 0; i < store->npool; i++)
        conn_close(&store->pool[i]);
    store->npool = 0;
    free(store->pool);
    store->pool = NULL;
    if (store->ssl_ctx != NULL)
        SSL_CTX_free(store->ssl_ctx);
    mutex_destroy(&store->lock);
    free(store->host);
    free(store->port);
    free(store->key_prefix);
    free(store->password);
    free(store->ca_file);
    free(store->client_cert);
    free(store->client_key);
    free(store);
}

static redis_conn conn_acquire(AICK_REPLAY_REDIS_STORE *s)
{
    redis_conn c;

    c.fd = AICK_INVALID_SOCKET;
    c.ssl = NULL;
    mutex_lock(&s->lock);
    if (s->npool > 0) {
        c = s->pool[--s->npool];
        s->pool[s->npool].fd = AICK_INVALID_SOCKET;
        s->pool[s->npool].ssl = NULL;
    }
    mutex_unlock(&s->lock);
    return c;
}

static void conn_release(AICK_REPLAY_REDIS_STORE *s, redis_conn c)
{
    int stored = 0;

    if (c.fd == AICK_INVALID_SOCKET)
        return;
    mutex_lock(&s->lock);
    if (s->npool < s->pool_size) {
        s->pool[s->npool++] = c;
        stored = 1;
    }
    mutex_unlock(&s->lock);
    if (!stored)
        conn_close(&c);
}

static redis_conn conn_open(AICK_REPLAY_REDIS_STORE *s)
{
    redis_conn c;
    char line[256];

    c.fd = AICK_INVALID_SOCKET;
    c.ssl = NULL;
    c.fd = connect_tcp(s->host, s->port, s->io_timeout_ms);
    if (c.fd == AICK_INVALID_SOCKET)
        return c;
    if (s->use_tls) {
        c.ssl = SSL_new(s->ssl_ctx);
        if (c.ssl == NULL)
            goto fail;
        SSL_set_fd(c.ssl, (int)c.fd);
        if (s->verify_peer) {
            if (SSL_set_tlsext_host_name(c.ssl, s->host) != 1
                || SSL_set1_host(c.ssl, s->host) != 1)
                goto fail;
        }
        if (SSL_connect(c.ssl) != 1)
            goto fail;
    }
    if (s->password != NULL) {
        const char *auth_args[2];
        auth_args[0] = "AUTH";
        auth_args[1] = s->password;
        if (redis_send_command(&c, auth_args, 2) != 0
            || conn_read_line(&c, line, sizeof(line)) != 0
            || strcmp(line, "+OK") != 0)
            goto fail;
    }
    return c;
fail:
    conn_close(&c);
    return c;
}

int aick_replay_redis_check(const unsigned char *nonce, size_t nonce_len,
                            uint32_t ttl_seconds, void *arg)
{
    static const char hex[] = "0123456789abcdef";
    AICK_REPLAY_REDIS_STORE *s = arg;
    char *key = NULL;
    char msbuf[32];
    char line[256];
    uint32_t ttl;
    uint64_t ttl_ms;
    size_t i, klen;
    int ret = 0;
    int attempt;
#ifdef _WIN32
    WSADATA wsa;
    int wsa_started = 0;
#endif

    if (s == NULL || nonce == NULL || nonce_len == 0 || nonce_len > 128)
        return 0;
    ttl = ttl_seconds != 0 ? ttl_seconds : s->default_ttl_seconds;
    if (ttl == 0)
        return 0;
    ttl_ms = (uint64_t)ttl * 1000u;
    klen = strlen(s->key_prefix) + nonce_len * 2;
    key = malloc(klen + 1);
    if (key == NULL)
        return 0;
    memcpy(key, s->key_prefix, strlen(s->key_prefix));
    {
        size_t off = strlen(s->key_prefix);
        for (i = 0; i < nonce_len; i++) {
            key[off + i * 2] = hex[nonce[i] >> 4];
            key[off + i * 2 + 1] = hex[nonce[i] & 0x0f];
        }
    }
    key[klen] = '\0';
    snprintf(msbuf, sizeof(msbuf), "%llu", (unsigned long long)ttl_ms);

#ifdef _WIN32
    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) {
        free(key);
        return 0;
    }
    wsa_started = 1;
#endif
    for (attempt = 0; attempt < 2; attempt++) {
        redis_conn c = conn_acquire(s);
        int fresh = 0;
        const char *set_args[6];

        if (c.fd == AICK_INVALID_SOCKET) {
            c = conn_open(s);
            if (c.fd == AICK_INVALID_SOCKET)
                break;
            fresh = 1;
        }
        set_args[0] = "SET";
        set_args[1] = key;
        set_args[2] = "1";
        set_args[3] = "NX";
        set_args[4] = "PX";
        set_args[5] = msbuf;
        if (redis_send_command(&c, set_args, 6) == 0
            && conn_read_line(&c, line, sizeof(line)) == 0) {
            ret = strcmp(line, "+OK") == 0 ? 1 : 0;
            conn_release(s, c);
            break;
        }
        /* Stale pooled connection or network error: retry once fresh. */
        conn_close(&c);
        if (fresh)
            break;
    }

#ifdef _WIN32
    if (wsa_started)
        WSACleanup();
#endif
    free(key);
    return ret;
}

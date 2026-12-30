/*
 * SPDX-FileCopyrightText: 2026 Jijie Wei (varwof)
 * SPDX-License-Identifier: Apache-2.0
 */
#include "aick_replay_redis.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
# ifndef WIN32_LEAN_AND_MEAN
#  define WIN32_LEAN_AND_MEAN
# endif
# include <winsock2.h>
# include <ws2tcpip.h>
# define AICK_SOCKET SOCKET
# define AICK_INVALID_SOCKET INVALID_SOCKET
# define AICK_CLOSE_SOCKET closesocket
typedef int aick_socklen_t;
#else
# include <netdb.h>
# include <sys/socket.h>
# include <sys/time.h>
# include <unistd.h>
# define AICK_SOCKET int
# define AICK_INVALID_SOCKET (-1)
# define AICK_CLOSE_SOCKET close
typedef socklen_t aick_socklen_t;
#endif

struct aick_replay_redis_st {
    char *host;
    char *port;
    char *key_prefix;
    char *password;
    uint32_t default_ttl_seconds;
};

static char *dup_string(const char *s)
{
    size_t n = strlen(s);
    char *d = malloc(n + 1);
    if (d != NULL)
        memcpy(d, s, n + 1);
    return d;
}

AICK_REPLAY_REDIS_STORE *aick_replay_redis_new(const char *host,
                                               const char *port,
                                               const char *key_prefix,
                                               const char *password,
                                               uint32_t default_ttl_seconds)
{
    AICK_REPLAY_REDIS_STORE *s;

    if (host == NULL || host[0] == '\0' || port == NULL || port[0] == '\0'
        || key_prefix == NULL || key_prefix[0] == '\0'
        || default_ttl_seconds == 0)
        return NULL;
    s = calloc(1, sizeof(*s));
    if (s == NULL)
        return NULL;
    s->host = dup_string(host);
    s->port = dup_string(port);
    s->key_prefix = dup_string(key_prefix);
    s->password = (password != NULL && password[0] != '\0')
                      ? dup_string(password) : NULL;
    s->default_ttl_seconds = default_ttl_seconds;
    if (s->host == NULL || s->port == NULL || s->key_prefix == NULL
        || (password != NULL && password[0] != '\0' && s->password == NULL)) {
        aick_replay_redis_free(s);
        return NULL;
    }
    return s;
}

void aick_replay_redis_free(AICK_REPLAY_REDIS_STORE *store)
{
    if (store == NULL)
        return;
    free(store->host);
    free(store->port);
    free(store->key_prefix);
    free(store->password);
    free(store);
}

static int send_all(AICK_SOCKET fd, const char *buf, size_t len)
{
    while (len > 0) {
#ifdef _WIN32
        int n = send(fd, buf, (int)len, 0);
#else
        int flags = 0;
# ifdef MSG_NOSIGNAL
        flags = MSG_NOSIGNAL;
# endif
        ssize_t n = send(fd, buf, len, flags);
#endif
        if (n <= 0)
            return -1;
        buf += n;
        len -= (size_t)n;
    }
    return 0;
}

static int redis_send_command(AICK_SOCKET fd, const char *const *args,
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
    rc = send_all(fd, buf, off);
    free(buf);
    return rc;
}

static int redis_read_line(AICK_SOCKET fd, char *buf, size_t cap)
{
    size_t n = 0;

    while (n + 1 < cap) {
        char c;
        int got = recv(fd, &c, 1, 0);
        if (got <= 0)
            return -1;
        if (c == '\n')
            break;
        buf[n++] = c;
    }
    if (n + 1 >= cap)
        return -1;
    if (n > 0 && buf[n - 1] == '\r')
        n--;
    buf[n] = '\0';
    return 0;
}

static AICK_SOCKET connect_redis(const char *host, const char *port)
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
            DWORD timeout_ms = 5000;
            setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO,
                       (const char *)&timeout_ms, sizeof(timeout_ms));
            setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO,
                       (const char *)&timeout_ms, sizeof(timeout_ms));
        }
#else
        {
            struct timeval tv;
            tv.tv_sec = 5;
            tv.tv_usec = 0;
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
        if (connect(fd, rp->ai_addr, (aick_socklen_t)rp->ai_addrlen) == 0)
            break;
        AICK_CLOSE_SOCKET(fd);
        fd = AICK_INVALID_SOCKET;
    }
    freeaddrinfo(res);
    return fd;
}

int aick_replay_redis_check(const unsigned char *nonce, size_t nonce_len,
                            uint32_t ttl_seconds, void *arg)
{
    static const char hex[] = "0123456789abcdef";
    AICK_REPLAY_REDIS_STORE *s = arg;
    AICK_SOCKET fd = AICK_INVALID_SOCKET;
    char *key = NULL;
    char msbuf[32];
    char line[256];
    uint32_t ttl;
    uint64_t ttl_ms;
    size_t i, klen;
    int ret = 0;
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
    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0)
        goto done;
    wsa_started = 1;
#endif
    fd = connect_redis(s->host, s->port);
    if (fd == AICK_INVALID_SOCKET)
        goto done;
    if (s->password != NULL) {
        const char *auth_args[2];
        auth_args[0] = "AUTH";
        auth_args[1] = s->password;
        if (redis_send_command(fd, auth_args, 2) != 0
            || redis_read_line(fd, line, sizeof(line)) != 0
            || strcmp(line, "+OK") != 0)
            goto done;
    }
    {
        const char *set_args[6];
        set_args[0] = "SET";
        set_args[1] = key;
        set_args[2] = "1";
        set_args[3] = "NX";
        set_args[4] = "PX";
        set_args[5] = msbuf;
        if (redis_send_command(fd, set_args, 6) != 0)
            goto done;
    }
    if (redis_read_line(fd, line, sizeof(line)) != 0)
        goto done;
    /* +OK: fresh and recorded. Nil (-1/_-1) or error: replay/failure. */
    ret = strcmp(line, "+OK") == 0 ? 1 : 0;

done:
    if (fd != AICK_INVALID_SOCKET)
        AICK_CLOSE_SOCKET(fd);
#ifdef _WIN32
    if (wsa_started)
        WSACleanup();
#endif
    free(key);
    return ret;
}

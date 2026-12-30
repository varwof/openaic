/*
 * SPDX-FileCopyrightText: 2026 Jijie Wei (varwof)
 * SPDX-License-Identifier: Apache-2.0
 *
 * Minimal patched-OpenSSL TLS 1.3 peer for cross-language interop tests
 * (ci/tls-interop-smoke.sh). Verifies a peer certificate carrying AIC.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#ifdef _WIN32
# ifndef WIN32_LEAN_AND_MEAN
#  define WIN32_LEAN_AND_MEAN
# endif
# include <winsock2.h>
# include <ws2tcpip.h>
# include <stdint.h>
typedef SOCKET aick_sock_t;
typedef int aick_socklen_t;
# define AICK_SOCK_INVALID INVALID_SOCKET
# define AICK_SOCK_CLOSE closesocket
#else
# include <unistd.h>
# include <signal.h>
# include <sys/socket.h>
# include <netinet/in.h>
# include <arpa/inet.h>
typedef int aick_sock_t;
typedef socklen_t aick_socklen_t;
# define AICK_SOCK_INVALID (-1)
# define AICK_SOCK_CLOSE close
#endif
#include <openssl/ssl.h>
#include <openssl/err.h>
#include <openssl/x509.h>
#include <openssl/aic.h>

static X509 *g_principal = NULL;

static int allow_tls12(void)
{
    const char *v = getenv("TLS_INTEROP_ALLOW_TLS12");
    return v != NULL && v[0] == '1';
}

static X509 *load_cert(const char *path)
{
    FILE *f = fopen(path, "rb");
    X509 *x = f != NULL ? PEM_read_X509(f, NULL, NULL, NULL) : NULL;
    if (f != NULL) fclose(f);
    return x;
}

static EVP_PKEY *load_key(const char *path)
{
    FILE *f = fopen(path, "rb");
    EVP_PKEY *k = f != NULL ? PEM_read_PrivateKey(f, NULL, NULL, NULL) : NULL;
    if (f != NULL) fclose(f);
    return k;
}

static X509 *principal_cb(X509_STORE_CTX *ctx, const AIC_PRINCIPALUID *uid,
                          void *arg)
{
    (void)ctx; (void)uid; (void)arg;
    return g_principal;
}

static aick_sock_t connect_tcp(int port)
{
    aick_sock_t fd = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in sa;
    if (fd == AICK_SOCK_INVALID) return AICK_SOCK_INVALID;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_port = htons((unsigned short)port);
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (connect(fd, (struct sockaddr *)&sa, sizeof(sa)) != 0) {
        AICK_SOCK_CLOSE(fd);
        return AICK_SOCK_INVALID;
    }
    return fd;
}

static int do_client(int port, const char *ca_file, const char *principal_file)
{
    SSL_CTX *ctx = SSL_CTX_new(TLS_client_method());
    SSL *ssl = NULL;
    X509 *ca = load_cert(ca_file);
    aick_sock_t fd = AICK_SOCK_INVALID;
    int ok = 0;

    g_principal = load_cert(principal_file);
    if (ctx == NULL || ca == NULL || g_principal == NULL) goto end;
    SSL_CTX_set_min_proto_version(ctx, allow_tls12() ? TLS1_2_VERSION
                                                     : TLS1_3_VERSION);
    SSL_CTX_set_max_proto_version(ctx, TLS1_3_VERSION);
    X509_STORE_add_cert(SSL_CTX_get_cert_store(ctx), ca);
    SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, NULL);
    X509_VERIFY_PARAM_set1_host(SSL_CTX_get0_param(ctx), "localhost", 0);
    X509_STORE_set_aic_principal_cb(SSL_CTX_get_cert_store(ctx), principal_cb, NULL);
    SSL_CTX_set_aic_verify(ctx, AIC_VERIFY_DEFAULT);
    fd = connect_tcp(port);
    if (fd == AICK_SOCK_INVALID) goto end;
    ssl = SSL_new(ctx);
    SSL_set_fd(ssl, (int)fd);
    if (SSL_connect(ssl) != 1) {
        ERR_print_errors_fp(stderr);
        goto end;
    }
    printf("C_CLIENT_OK verify=%ld group=%s\n",
           SSL_get_verify_result(ssl),
           SSL_get0_group_name(ssl) ? SSL_get0_group_name(ssl) : "(null)");
    ok = SSL_get_verify_result(ssl) == X509_V_OK;
end:
    if (ssl != NULL) SSL_free(ssl);
    if (fd != AICK_SOCK_INVALID) AICK_SOCK_CLOSE(fd);
    X509_free(ca);
    X509_free(g_principal);
    g_principal = NULL;
    SSL_CTX_free(ctx);
    return ok ? 0 : 1;
}

static int do_server(const char *cert_file, const char *key_file,
                     const char *ca_file, const char *principal_file)
{
    aick_sock_t lfd = AICK_SOCK_INVALID, cfd = AICK_SOCK_INVALID;
    int ok = 0;
    struct sockaddr_in sa;
    aick_socklen_t slen = (aick_socklen_t)sizeof(sa);
    int port;
    SSL_CTX *ctx = NULL;
    SSL *ssl = NULL;
    X509 *cert = load_cert(cert_file);
    X509 *ca = load_cert(ca_file);
    EVP_PKEY *key = load_key(key_file);

    g_principal = load_cert(principal_file);
    lfd = socket(AF_INET, SOCK_STREAM, 0);
    if (lfd == AICK_SOCK_INVALID || cert == NULL || ca == NULL || key == NULL
        || g_principal == NULL)
        goto end;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sa.sin_port = 0;
    if (bind(lfd, (struct sockaddr *)&sa, sizeof(sa)) != 0 || listen(lfd, 1) != 0)
        goto end;
    if (getsockname(lfd, (struct sockaddr *)&sa, &slen) != 0) goto end;
    port = ntohs(sa.sin_port);
    printf("PORT %d\n", port);
    fflush(stdout);
    cfd = accept(lfd, NULL, NULL);
    if (cfd == AICK_SOCK_INVALID) goto end;

    ctx = SSL_CTX_new(TLS_server_method());
    if (ctx == NULL) goto end;
    SSL_CTX_set_min_proto_version(ctx, allow_tls12() ? TLS1_2_VERSION
                                                     : TLS1_3_VERSION);
    SSL_CTX_set_max_proto_version(ctx, TLS1_3_VERSION);
    if (SSL_CTX_use_certificate(ctx, cert) != 1
        || SSL_CTX_use_PrivateKey(ctx, key) != 1)
        goto end;
    X509_STORE_add_cert(SSL_CTX_get_cert_store(ctx), ca);
    SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT, NULL);
    X509_STORE_set_aic_principal_cb(SSL_CTX_get_cert_store(ctx), principal_cb, NULL);
    SSL_CTX_set_aic_verify(ctx, AIC_VERIFY_DEFAULT);
    ssl = SSL_new(ctx);
    SSL_set_fd(ssl, (int)cfd);
    if (SSL_accept(ssl) != 1) {
        ERR_print_errors_fp(stderr);
        goto end;
    }
    printf("C_SERVER_OK verify=%ld group=%s\n",
           SSL_get_verify_result(ssl),
           SSL_get0_group_name(ssl) ? SSL_get0_group_name(ssl) : "(null)");
    ok = SSL_get_verify_result(ssl) == X509_V_OK;
    fflush(stdout);
end:
    if (ssl != NULL) SSL_free(ssl);
    if (cfd != AICK_SOCK_INVALID) AICK_SOCK_CLOSE(cfd);
    if (lfd != AICK_SOCK_INVALID) AICK_SOCK_CLOSE(lfd);
    SSL_CTX_free(ctx);
    X509_free(cert);
    X509_free(ca);
    EVP_PKEY_free(key);
    X509_free(g_principal);
    g_principal = NULL;
    return ok ? 0 : 1;
}

int main(int argc, char **argv)
{
    int rc;
#ifdef _WIN32
    WSADATA wsa;
    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) {
        fprintf(stderr, "WSAStartup failed\n");
        return 2;
    }
#else
    signal(SIGPIPE, SIG_IGN);
#endif
    if (argc >= 5 && strcmp(argv[1], "client") == 0)
        rc = do_client(atoi(argv[2]), argv[3], argv[4]);
    else if (argc >= 6 && strcmp(argv[1], "server") == 0)
        rc = do_server(argv[2], argv[3], argv[4], argv[5]);
    else {
        fprintf(stderr, "usage: %s client <port> <ca> <principal> | "
                "server <cert> <key> <ca> <principal>\n", argv[0]);
        rc = 2;
    }
#ifdef _WIN32
    WSACleanup();
#endif
    return rc;
}

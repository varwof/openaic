/*
 * SPDX-FileCopyrightText: 2026 Jijie Wei (varwof)
 * SPDX-License-Identifier: Apache-2.0
 */
#include <stdio.h>
#include <string.h>
#include <openssl/ssl.h>
#include <openssl/err.h>
#include <openssl/pem.h>
#include <openssl/x509.h>

#include "aic_verify.h"

static int failures = 0;
#define CHECK(c,m) do{ if(c){printf("ok:   %s\n",m);} else {printf("FAIL: %s\n",m); failures++; ERR_print_errors_fp(stdout);} }while(0)

static int make_cert(X509 **cert, EVP_PKEY **pkey){
    EVP_PKEY_CTX *kctx = EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, NULL);
    EVP_PKEY *pk = NULL; X509 *x = NULL; int ok=0;
    if(!kctx) return 0;
    if(EVP_PKEY_keygen_init(kctx) <= 0) goto end;
    if(EVP_PKEY_CTX_set_rsa_keygen_bits(kctx, 2048) <= 0) goto end;
    if(EVP_PKEY_keygen(kctx, &pk) <= 0) goto end;
    x = X509_new();
    ASN1_INTEGER_set(X509_get_serialNumber(x), 1);
    X509_gmtime_adj(X509_get_notBefore(x), 0);
    X509_gmtime_adj(X509_get_notAfter(x), 3600);
    X509_set_pubkey(x, pk);
    X509_NAME *n = X509_get_subject_name(x);
    X509_NAME_add_entry_by_txt(n, "CN", MBSTRING_ASC, (unsigned char*)"localhost", -1, -1, 0);
    X509_set_issuer_name(x, n);
    X509_sign(x, pk, EVP_sha256());
    *cert=x; *pkey=pk; ok=1; pk=NULL; x=NULL;
end:
    EVP_PKEY_CTX_free(kctx); EVP_PKEY_free(pk); X509_free(x); return ok;
}

static int do_handshake_ex(SSL_CTX *sctx, SSL_CTX *cctx, long *c_verify, long *s_verify){
    SSL *ss=SSL_new(sctx), *cs=SSL_new(cctx); BIO *sio=NULL,*cio=NULL; int rc=0;
    if(c_verify) *c_verify = -1;
    if(s_verify) *s_verify = -1;
    BIO_new_bio_pair(&sio,0,&cio,0); SSL_set_bio(ss,sio,sio); SSL_set_bio(cs,cio,cio);
    SSL_set_connect_state(cs); SSL_set_accept_state(ss);
    for(int i=0;i<30;i++){
        int r1=SSL_do_handshake(cs); int r2=SSL_do_handshake(ss);
        if(SSL_is_init_finished(cs) && SSL_is_init_finished(ss)){ rc=1; break; }
        if(r1<0){ int e=SSL_get_error(cs,r1); if(e!=SSL_ERROR_WANT_READ && e!=SSL_ERROR_WANT_WRITE) break; }
        if(r2<0){ int e=SSL_get_error(ss,r2); if(e!=SSL_ERROR_WANT_READ && e!=SSL_ERROR_WANT_WRITE) break; }
    }
    if(c_verify) *c_verify = SSL_get_verify_result(cs);
    if(s_verify) *s_verify = SSL_get_verify_result(ss);
    SSL_free(ss); SSL_free(cs); return rc;
}

int main(void){
    X509 *cert=NULL; EVP_PKEY *key=NULL;
    long cvr=-1, svr=-1;
    CHECK(make_cert(&cert,&key)==1, "make self-signed cert");

    SSL_CTX *sctx = SSL_CTX_new(TLS_server_method());
    SSL_CTX *cctx = SSL_CTX_new(TLS_client_method());
    CHECK(SSL_CTX_use_certificate(sctx,cert)==1, "server cert");
    CHECK(SSL_CTX_use_PrivateKey(sctx,key)==1, "server key");
    CHECK(SSL_CTX_check_private_key(sctx)==1, "server key matches");
    SSL_CTX_set_verify(sctx, SSL_VERIFY_NONE, NULL);
    X509_STORE *store = SSL_CTX_get_cert_store(cctx);
    X509_STORE_add_cert(store, cert);
    SSL_CTX_set_verify(cctx, SSL_VERIFY_PEER, NULL);

    CHECK(do_handshake_ex(sctx,cctx,&cvr,&svr)==1, "baseline TLS handshake succeeds");
    CHECK(cvr == X509_V_OK, "baseline verify result ok");

    SSL_CTX_set_aic_verify(cctx, AIC_VERIFY_REQUIRE | AIC_VERIFY_DEFAULT);
    CHECK(do_handshake_ex(sctx,cctx,&cvr,&svr)==0, "handshake fails when AIC required but missing");
    CHECK(cvr == X509_V_ERR_AIC_MISSING, "verify result is AIC_MISSING");

    /* clear non-critical opt-in and handshake succeeds again */
    SSL_CTX_set_aic_verify(cctx, 0);
    CHECK(do_handshake_ex(sctx,cctx,&cvr,&svr)==1, "handshake succeeds after clearing AIC flags");
    SSL_CTX_free(sctx); SSL_CTX_free(cctx);

    X509_free(cert); EVP_PKEY_free(key);
    printf("%s: %d failure(s)\n", failures==0?"PASS":"FAIL", failures);
    return failures==0?0:1;
}

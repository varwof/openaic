/*
 * SPDX-FileCopyrightText: 2026 Jijie Wei (varwof)
 * SPDX-License-Identifier: Apache-2.0
 */
#include <stdio.h>
#include <stdlib.h>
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

static X509 *load_cert(const char *p){ FILE*f=fopen(p,"rb"); X509*x=f?PEM_read_X509(f,NULL,NULL,NULL):NULL; if(f)fclose(f); return x; }
static EVP_PKEY *load_key(const char *p){ FILE*f=fopen(p,"rb"); EVP_PKEY*k=f?PEM_read_PrivateKey(f,NULL,NULL,NULL):NULL; if(f)fclose(f); return k; }
static unsigned char *load_der(const char *path, long *len){
    FILE *f=fopen(path,"rb"); unsigned char *buf=NULL; if(!f) return NULL;
    fseek(f,0,SEEK_END); *len=ftell(f); fseek(f,0,SEEK_SET);
    buf=malloc((size_t)*len); if(buf) { if (fread(buf,1,(size_t)*len,f) != (size_t)*len) { free(buf); buf=NULL; } } fclose(f); return buf;
}

static int make_cert_with_aic_der(X509 **cert, EVP_PKEY **pkey, int critical, const unsigned char *der, int derlen){
    EVP_PKEY_CTX *kctx = EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, NULL);
    EVP_PKEY *pk=NULL; X509 *x=NULL; X509_EXTENSION *ext=NULL; ASN1_OCTET_STRING *os=NULL; int ok=0;
    if(!kctx) return 0;
    if(EVP_PKEY_keygen_init(kctx)<=0) goto end;
    if(EVP_PKEY_CTX_set_rsa_keygen_bits(kctx,2048)<=0) goto end;
    if(EVP_PKEY_keygen(kctx,&pk)<=0) goto end;
    x=X509_new();
    ASN1_INTEGER_set(X509_get_serialNumber(x),3);
    X509_gmtime_adj(X509_get_notBefore(x),0); X509_gmtime_adj(X509_get_notAfter(x),3600);
    X509_set_pubkey(x,pk);
    { X509_NAME *n=X509_get_subject_name(x); X509_NAME_add_entry_by_txt(n,"CN",MBSTRING_ASC,(unsigned char*)"aic-real",-1,-1,0); X509_set_issuer_name(x,n);} 
    os=ASN1_OCTET_STRING_new(); ASN1_OCTET_STRING_set(os,der,derlen);
    ext=X509_EXTENSION_create_by_NID(NULL,NID_AIC,critical,os);
    X509_add_ext(x,ext,-1);
    X509_sign(x,pk,EVP_sha256());
    *cert=x; *pkey=pk; ok=1; pk=NULL; x=NULL;
end:
    ASN1_OCTET_STRING_free(os); X509_EXTENSION_free(ext); X509_free(x); EVP_PKEY_free(pk); EVP_PKEY_CTX_free(kctx); return ok;
}

static X509 *g_cb_cert = NULL;
static int g_cb_calls = 0;
static X509 *principal_cb(X509_STORE_CTX *ctx, const AIC_PRINCIPALUID *uid, void *arg){ (void)ctx;(void)uid;(void)arg; g_cb_calls++; return g_cb_cert; }

static int make_cert_with_bad_aic(X509 **cert, EVP_PKEY **pkey, int critical){
    static const unsigned char bad[] = {0x30,0x03,0x02,0x01,0x2A};
    EVP_PKEY_CTX *kctx = EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, NULL);
    EVP_PKEY *pk=NULL; X509 *x=NULL; X509_EXTENSION *ext=NULL; ASN1_OCTET_STRING *os=NULL; int ok=0;
    if(!kctx) return 0;
    if(EVP_PKEY_keygen_init(kctx)<=0) goto end;
    if(EVP_PKEY_CTX_set_rsa_keygen_bits(kctx,2048)<=0) goto end;
    if(EVP_PKEY_keygen(kctx,&pk)<=0) goto end;
    x=X509_new();
    ASN1_INTEGER_set(X509_get_serialNumber(x),2);
    X509_gmtime_adj(X509_get_notBefore(x),0); X509_gmtime_adj(X509_get_notAfter(x),3600);
    X509_set_pubkey(x,pk);
    { X509_NAME *n=X509_get_subject_name(x); X509_NAME_add_entry_by_txt(n,"CN",MBSTRING_ASC,(unsigned char*)"aic-bad",-1,-1,0); X509_set_issuer_name(x,n);} 
    os=ASN1_OCTET_STRING_new(); ASN1_OCTET_STRING_set(os,bad,sizeof(bad));
    ext=X509_EXTENSION_create_by_NID(NULL,NID_AIC,critical,os);
    X509_add_ext(x,ext,-1);
    X509_sign(x,pk,EVP_sha256());
    *cert=x; *pkey=pk; ok=1; pk=NULL; x=NULL;
end:
    ASN1_OCTET_STRING_free(os); X509_EXTENSION_free(ext); X509_free(x); EVP_PKEY_free(pk); EVP_PKEY_CTX_free(kctx); return ok;
}

static void pump_post_handshake(SSL *ss, SSL *cs){
    /* Drive TLS 1.3 post-handshake NewSessionTicket delivery. */
    char c = 'x', r = 0;
    (void)SSL_new_session_ticket(ss);
    for (int i = 0; i < 10; i++) {
        SSL_do_handshake(ss); SSL_do_handshake(cs);
        SSL_write(ss, &c, 1);
        SSL_read(cs, &r, 1);
        SSL_read(cs, NULL, 0);
        SSL_read(ss, NULL, 0);
    }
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

int main(int argc,char**argv){
    const char *vd = argc>1?argv[1]:"test/vectors/out";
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

    /* critical invalid AIC should fail TLS automatically */
    {
        X509 *bc=NULL; EVP_PKEY *bk=NULL;
        CHECK(make_cert_with_bad_aic(&bc,&bk,1)==1, "make critical invalid AIC cert");
        SSL_CTX *s2 = SSL_CTX_new(TLS_server_method());
        SSL_CTX *c2 = SSL_CTX_new(TLS_client_method());
        SSL_CTX_use_certificate(s2,bc); SSL_CTX_use_PrivateKey(s2,bk); SSL_CTX_check_private_key(s2);
        SSL_CTX_set_verify(s2, SSL_VERIFY_NONE, NULL);
        X509_STORE_add_cert(SSL_CTX_get_cert_store(c2), bc);
        SSL_CTX_set_verify(c2, SSL_VERIFY_PEER, NULL);
        /* no AIC flags set: critical must still be enforced */
        CHECK(do_handshake_ex(s2,c2,&cvr,&svr)==0, "TLS fails on critical invalid AIC without flags");
        CHECK(cvr == X509_V_ERR_AIC_EXTENSION_INVALID, "TLS verify result is AIC_EXTENSION_INVALID");
        SSL_CTX_free(s2); SSL_CTX_free(c2); X509_free(bc); EVP_PKEY_free(bk);
    }

    /* non-critical invalid AIC: no flags => compat pass */
    {
        X509 *bc=NULL; EVP_PKEY *bk=NULL;
        CHECK(make_cert_with_bad_aic(&bc,&bk,0)==1, "make non-critical invalid AIC cert");
        SSL_CTX *s2 = SSL_CTX_new(TLS_server_method());
        SSL_CTX *c2 = SSL_CTX_new(TLS_client_method());
        SSL_CTX_use_certificate(s2,bc); SSL_CTX_use_PrivateKey(s2,bk); SSL_CTX_check_private_key(s2);
        SSL_CTX_set_verify(s2, SSL_VERIFY_NONE, NULL);
        X509_STORE_add_cert(SSL_CTX_get_cert_store(c2), bc);
        SSL_CTX_set_verify(c2, SSL_VERIFY_PEER, NULL);
        CHECK(do_handshake_ex(s2,c2,&cvr,&svr)==1, "TLS passes on non-critical invalid AIC without flags");
        SSL_CTX_set_aic_verify(c2, AIC_VERIFY_DEFAULT);
        CHECK(do_handshake_ex(s2,c2,&cvr,&svr)==0, "TLS fails on non-critical invalid AIC with flags");
        CHECK(cvr == X509_V_ERR_AIC_EXTENSION_INVALID, "non-critical invalid AIC TLS result");
        SSL_CTX_free(s2); SSL_CTX_free(c2); X509_free(bc); EVP_PKEY_free(bk);
    }

    X509_free(cert); EVP_PKEY_free(key);
    /* critical AIC with real DER but unverifiable principal => TLS fails */
    {
        char p[1024]; long dlen=0; unsigned char *der; X509 *bc=NULL; EVP_PKEY *bk=NULL;
        snprintf(p,sizeof(p),"%s/aic.der",vd);
        der=load_der(p,&dlen);
        CHECK(der!=NULL && dlen>0, "load aic.der");
        if (der) {
            CHECK(make_cert_with_aic_der(&bc,&bk,1,der,(int)dlen)==1, "make critical AIC cert from DER");
            SSL_CTX *s2=SSL_CTX_new(TLS_server_method());
            SSL_CTX *c2=SSL_CTX_new(TLS_client_method());
            SSL_CTX_use_certificate(s2,bc); SSL_CTX_use_PrivateKey(s2,bk); SSL_CTX_check_private_key(s2);
            SSL_CTX_set_verify(s2, SSL_VERIFY_NONE, NULL);
            X509_STORE_add_cert(SSL_CTX_get_cert_store(c2), bc);
            SSL_CTX_set_verify(c2, SSL_VERIFY_PEER, NULL);
            CHECK(do_handshake_ex(s2,c2,&cvr,&svr)==0, "TLS fails on critical unverifiable AIC");
            CHECK(cvr == X509_V_ERR_AIC_PRINCIPAL_NOT_FOUND || cvr == X509_V_ERR_AIC_DELEGATION_SIGNATURE_INVALID,
                  "critical unverifiable AIC verify result");

            /* same cert, principal callback invoked */
            SSL_CTX_free(s2); SSL_CTX_free(c2);
            g_cb_calls = 0; g_cb_cert = NULL;
            s2=SSL_CTX_new(TLS_server_method());
            c2=SSL_CTX_new(TLS_client_method());
            SSL_CTX_use_certificate(s2,bc); SSL_CTX_use_PrivateKey(s2,bk); SSL_CTX_check_private_key(s2);
            SSL_CTX_set_verify(s2, SSL_VERIFY_NONE, NULL);
            X509_STORE_add_cert(SSL_CTX_get_cert_store(c2), bc);
            X509_STORE_set_aic_principal_cb(SSL_CTX_get_cert_store(c2), principal_cb, NULL);
            SSL_CTX_set_verify(c2, SSL_VERIFY_PEER, NULL);
            CHECK(do_handshake_ex(s2,c2,&cvr,&svr)==0, "TLS fails when principal callback returns NULL");
            CHECK(g_cb_calls > 0, "principal callback invoked in TLS");
            CHECK(cvr == X509_V_ERR_AIC_PRINCIPAL_NOT_FOUND || cvr == X509_V_ERR_AIC_PRINCIPAL_MISMATCH,
                  "TLS principal callback NULL gives principal error");
            SSL_CTX_free(s2); SSL_CTX_free(c2); X509_free(bc); EVP_PKEY_free(bk);
        }
        free(der);
    }

    /* real AIC cert in TLS (self-signed, principal via callback) */
    {
        char p1[1024],p2[1024],p3[1024];
        snprintf(p1,sizeof(p1),"%s/aic-good.pem",vd);
        snprintf(p2,sizeof(p2),"%s/aic-good-key.pem",vd);
        snprintf(p3,sizeof(p3),"%s/user-principal.pem",vd);
        X509 *ac=load_cert(p1); EVP_PKEY *ak=load_key(p2); X509 *pu=load_cert(p3);
        CHECK(ac&&ak&&pu, "load real AIC TLS certs");
        if (ac&&ak&&pu) {
            SSL_CTX *s2=SSL_CTX_new(TLS_server_method());
            SSL_CTX *c2=SSL_CTX_new(TLS_client_method());
            CHECK(SSL_CTX_use_certificate(s2,ac)==1, "AIC server cert");
            CHECK(SSL_CTX_use_PrivateKey(s2,ak)==1, "AIC server key");
            SSL_CTX_set_verify(s2, SSL_VERIFY_NONE, NULL);
            X509_STORE_add_cert(SSL_CTX_get_cert_store(c2), ac);
            SSL_CTX_set_verify(c2, SSL_VERIFY_PEER, NULL);
            X509_VERIFY_PARAM_set1_host(SSL_CTX_get0_param(c2), "localhost", 0);
            g_cb_calls=0; g_cb_cert=pu;
            X509_STORE_set_aic_principal_cb(SSL_CTX_get_cert_store(c2), principal_cb, NULL);
            SSL_CTX_set_aic_verify(c2, AIC_VERIFY_DEFAULT);
            long cvr2=-1,svr2=-1;
            CHECK(do_handshake_ex(s2,c2,&cvr2,&svr2)==1, "TLS succeeds with valid AIC cert");
            CHECK(cvr2==X509_V_OK, "valid AIC TLS verify result ok");
            CHECK(g_cb_calls>0, "principal callback used for valid AIC TLS");
            SSL_CTX_free(s2); SSL_CTX_free(c2);
        }
        X509_free(ac); EVP_PKEY_free(ak); X509_free(pu);
        g_cb_cert=NULL; g_cb_calls=0;
    }

    /* mTLS: client presents valid AIC cert */
    {
        char p1[1024],p2[1024],p3[1024];
        snprintf(p1,sizeof(p1),"%s/aic-good.pem",vd);
        snprintf(p2,sizeof(p2),"%s/aic-good-key.pem",vd);
        snprintf(p3,sizeof(p3),"%s/user-principal.pem",vd);
        X509 *ac=load_cert(p1); EVP_PKEY *ak=load_key(p2); X509 *pu=load_cert(p3);
        X509 *sc=NULL; EVP_PKEY *sk=NULL;
        CHECK(ac&&ak&&pu && make_cert(&sc,&sk)==1, "load AIC mTLS certs");
        if (ac&&ak&&pu&&sc&&sk) {
            SSL_CTX *s2=SSL_CTX_new(TLS_server_method());
            SSL_CTX *c2=SSL_CTX_new(TLS_client_method());
            CHECK(SSL_CTX_use_certificate(s2,sc)==1, "mTLS server cert");
            CHECK(SSL_CTX_use_PrivateKey(s2,sk)==1, "mTLS server key");
            X509_STORE_add_cert(SSL_CTX_get_cert_store(s2), ac);
            SSL_CTX_set_verify(s2, SSL_VERIFY_PEER|SSL_VERIFY_FAIL_IF_NO_PEER_CERT, NULL);
            g_cb_calls=0; g_cb_cert=pu;
            X509_STORE_set_aic_principal_cb(SSL_CTX_get_cert_store(s2), principal_cb, NULL);
            SSL_CTX_set_aic_verify(s2, AIC_VERIFY_DEFAULT);
            SSL_CTX_use_certificate(c2,ac); SSL_CTX_use_PrivateKey(c2,ak);
            X509_STORE_add_cert(SSL_CTX_get_cert_store(c2), sc);
            SSL_CTX_set_verify(c2, SSL_VERIFY_PEER, NULL);
            X509_VERIFY_PARAM_set1_host(SSL_CTX_get0_param(c2), "localhost", 0);
            long cvr2=-1,svr2=-1;
            CHECK(do_handshake_ex(s2,c2,&cvr2,&svr2)==1, "mTLS succeeds with valid AIC client cert");
            CHECK(svr2==X509_V_OK, "mTLS server verify result ok");
            CHECK(g_cb_calls>0, "principal callback used for mTLS AIC client");
            SSL_CTX_free(s2); SSL_CTX_free(c2);
        }
        /* tampered AIC client cert */
        {
            char pt[1024]; snprintf(pt,sizeof(pt),"%s/aic-tampered.pem",vd);
            X509 *tc=load_cert(pt);
            if (tc) {
                X509 *sc2=NULL; EVP_PKEY *sk2=NULL; make_cert(&sc2,&sk2);
                SSL_CTX *s2=SSL_CTX_new(TLS_server_method());
                SSL_CTX *c2=SSL_CTX_new(TLS_client_method());
                SSL_CTX_use_certificate(s2,sc2); SSL_CTX_use_PrivateKey(s2,sk2);
                X509_STORE_add_cert(SSL_CTX_get_cert_store(s2), tc);
                SSL_CTX_set_verify(s2, SSL_VERIFY_PEER|SSL_VERIFY_FAIL_IF_NO_PEER_CERT, NULL);
                g_cb_calls=0; g_cb_cert=pu;
                X509_STORE_set_aic_principal_cb(SSL_CTX_get_cert_store(s2), principal_cb, NULL);
                SSL_CTX_set_aic_verify(s2, AIC_VERIFY_DEFAULT);
                SSL_CTX_use_certificate(c2,tc); SSL_CTX_use_PrivateKey(c2,ak);
                X509_STORE_add_cert(SSL_CTX_get_cert_store(c2), sc2);
                SSL_CTX_set_verify(c2, SSL_VERIFY_PEER, NULL);
                X509_VERIFY_PARAM_set1_host(SSL_CTX_get0_param(c2), "localhost", 0);
                long cvr2=-1,svr2=-1;
                CHECK(do_handshake_ex(s2,c2,&cvr2,&svr2)==0, "mTLS rejects tampered AIC client cert");
                CHECK(svr2 == X509_V_ERR_AIC_DELEGATION_SIGNATURE_INVALID, "mTLS tampered AIC server verify result");
                SSL_CTX_free(s2); SSL_CTX_free(c2); X509_free(tc); X509_free(sc2); EVP_PKEY_free(sk2);
            }
        }
        X509_free(ac); EVP_PKEY_free(ak); X509_free(pu); X509_free(sc); EVP_PKEY_free(sk);
        g_cb_cert=NULL; g_cb_calls=0;
    }

    /* SSL_set_aic_verify on SSL object */
    {
        X509 *cert2=NULL; EVP_PKEY *key2=NULL;
        CHECK(make_cert(&cert2,&key2)==1, "make cert for SSL_set_aic_verify");
        SSL_CTX *s2=SSL_CTX_new(TLS_server_method());
        SSL_CTX *c2=SSL_CTX_new(TLS_client_method());
        SSL_CTX_use_certificate(s2,cert2); SSL_CTX_use_PrivateKey(s2,key2); SSL_CTX_check_private_key(s2);
        SSL_CTX_set_verify(s2, SSL_VERIFY_NONE, NULL);
        X509_STORE_add_cert(SSL_CTX_get_cert_store(c2), cert2);
        SSL_CTX_set_verify(c2, SSL_VERIFY_PEER, NULL);
        SSL *ss=SSL_new(s2), *cs=SSL_new(c2); BIO *sio=NULL,*cio=NULL;
        SSL_set_aic_verify(cs, AIC_VERIFY_REQUIRE | AIC_VERIFY_DEFAULT);
        BIO_new_bio_pair(&sio,0,&cio,0); SSL_set_bio(ss,sio,sio); SSL_set_bio(cs,cio,cio);
        SSL_set_connect_state(cs); SSL_set_accept_state(ss);
        for(int i=0;i<30;i++){ int r1=SSL_do_handshake(cs); int r2=SSL_do_handshake(ss); if(SSL_is_init_finished(cs)&&SSL_is_init_finished(ss)) break; if(r1<0){int e=SSL_get_error(cs,r1); if(e!=SSL_ERROR_WANT_READ&&e!=SSL_ERROR_WANT_WRITE) break;} if(r2<0){int e=SSL_get_error(ss,r2); if(e!=SSL_ERROR_WANT_READ&&e!=SSL_ERROR_WANT_WRITE) break;} }
        CHECK(!SSL_is_init_finished(cs), "SSL_set_aic_verify causes handshake failure");
        CHECK(SSL_get_verify_result(cs) == X509_V_ERR_AIC_MISSING, "SSL_set_aic_verify gives AIC_MISSING");
        SSL_shutdown(ss); SSL_shutdown(cs); SSL_free(ss); SSL_free(cs); SSL_CTX_free(s2); SSL_CTX_free(c2); X509_free(cert2); EVP_PKEY_free(key2);
    }

    /* session resumption smoke (behavior unchanged) */
    {
        X509 *cert=NULL; EVP_PKEY *key=NULL;
        CHECK(make_cert(&cert,&key)==1, "make cert for resumption");
        SSL_CTX *s2=SSL_CTX_new(TLS_server_method());
        SSL_CTX *c2=SSL_CTX_new(TLS_client_method());
        SSL_CTX_use_certificate(s2,cert); SSL_CTX_use_PrivateKey(s2,key); SSL_CTX_check_private_key(s2);
        SSL_CTX_set_verify(s2, SSL_VERIFY_NONE, NULL);
        X509_STORE_add_cert(SSL_CTX_get_cert_store(c2), cert);
        SSL_CTX_set_verify(c2, SSL_VERIFY_PEER, NULL);
        SSL_CTX_set_session_cache_mode(c2, SSL_SESS_CACHE_CLIENT);
        SSL_CTX_set_session_cache_mode(s2, SSL_SESS_CACHE_SERVER);
        SSL *ss=SSL_new(s2), *cs=SSL_new(c2); BIO *sio=NULL,*cio=NULL;
        BIO_new_bio_pair(&sio,0,&cio,0); SSL_set_bio(ss,sio,sio); SSL_set_bio(cs,cio,cio);
        SSL_set_connect_state(cs); SSL_set_accept_state(ss);
        for(int i=0;i<40;i++){ SSL_do_handshake(cs); SSL_do_handshake(ss); if(SSL_is_init_finished(cs)&&SSL_is_init_finished(ss)) break; }
        SSL_SESSION *sess = SSL_get1_session(cs);
        CHECK(sess!=NULL, "obtained session for resumption");
        SSL_shutdown(ss); SSL_shutdown(cs); SSL_free(ss); SSL_free(cs);
        if (sess) {
            ss=SSL_new(s2); cs=SSL_new(c2); BIO_new_bio_pair(&sio,0,&cio,0); SSL_set_bio(ss,sio,sio); SSL_set_bio(cs,cio,cio);
            SSL_set_session(cs,sess);
            SSL_set_connect_state(cs); SSL_set_accept_state(ss);
            for(int i=0;i<40;i++){ SSL_do_handshake(cs); SSL_do_handshake(ss); if(SSL_is_init_finished(cs)&&SSL_is_init_finished(ss)) break; }
            CHECK(SSL_is_init_finished(cs)&&SSL_is_init_finished(ss), "resumed TLS handshake succeeds");
            SSL_SESSION_free(sess);
            SSL_shutdown(ss); SSL_shutdown(cs); SSL_free(ss); SSL_free(cs);
        }
        SSL_CTX_free(s2); SSL_CTX_free(c2); X509_free(cert); EVP_PKEY_free(key);
    }

    /* resumption policy: AIC_RESUMPTION_DISABLE forces a full handshake */
    {
        X509 *cert=NULL; EVP_PKEY *key=NULL;
        SSL_CTX *s2 = SSL_CTX_new(TLS_server_method());
        SSL_CTX *c2 = SSL_CTX_new(TLS_client_method());
        SSL_SESSION *sess = NULL;
        SSL *ss = NULL, *cs = NULL;
        BIO *sio = NULL, *cio = NULL;
        CHECK(make_cert(&cert,&key)==1, "make cert for resumption policy");
        CHECK(SSL_CTX_set_aic_resumption_policy(NULL, AIC_RESUMPTION_DISABLE) == 0,
              "resumption policy rejects NULL ctx");
        CHECK(SSL_CTX_set_aic_resumption_policy(s2, 0x80) == 0,
              "resumption policy rejects unknown bits");
        CHECK(SSL_CTX_set_aic_resumption_policy(s2, AIC_RESUMPTION_ALLOW) == 1,
              "resumption policy allow");
        CHECK(SSL_CTX_set_aic_resumption_policy(s2, AIC_RESUMPTION_DISABLE) == 1,
              "resumption policy disable on server");
        CHECK(SSL_CTX_set_aic_resumption_policy(c2, AIC_RESUMPTION_DISABLE) == 1,
              "resumption policy disable on client");
        SSL_CTX_use_certificate(s2,cert); SSL_CTX_use_PrivateKey(s2,key);
        SSL_CTX_set_verify(s2, SSL_VERIFY_NONE, NULL);
        X509_STORE_add_cert(SSL_CTX_get_cert_store(c2), cert);
        SSL_CTX_set_verify(c2, SSL_VERIFY_PEER, NULL);
        SSL_CTX_set_session_cache_mode(c2, SSL_SESS_CACHE_CLIENT);
        SSL_CTX_set_session_cache_mode(s2, SSL_SESS_CACHE_SERVER);
        ss=SSL_new(s2); cs=SSL_new(c2); BIO_new_bio_pair(&sio,0,&cio,0);
        SSL_set_bio(ss,sio,sio); SSL_set_bio(cs,cio,cio);
        SSL_set_connect_state(cs); SSL_set_accept_state(ss);
        for(int i=0;i<40;i++){ SSL_do_handshake(cs); SSL_do_handshake(ss); if(SSL_is_init_finished(cs)&&SSL_is_init_finished(ss)) break; }
        CHECK(SSL_is_init_finished(cs)&&SSL_is_init_finished(ss) && SSL_session_reused(cs)==0,
              "first handshake is not reused");
        pump_post_handshake(ss, cs);
        sess = SSL_get1_session(cs);
        CHECK(sess != NULL, "obtain session with resumption disabled");
        SSL_shutdown(ss); SSL_shutdown(cs); SSL_free(ss); SSL_free(cs);
        if (sess) {
            ss=SSL_new(s2); cs=SSL_new(c2); BIO_new_bio_pair(&sio,0,&cio,0);
            SSL_set_bio(ss,sio,sio); SSL_set_bio(cs,cio,cio);
            SSL_set_session(cs,sess);
            SSL_set_connect_state(cs); SSL_set_accept_state(ss);
            for(int i=0;i<40;i++){ SSL_do_handshake(cs); SSL_do_handshake(ss); if(SSL_is_init_finished(cs)&&SSL_is_init_finished(ss)) break; }
            CHECK(SSL_is_init_finished(cs)&&SSL_is_init_finished(ss),
                  "handshake succeeds with resumption disabled");
            CHECK(SSL_session_reused(cs)==0,
                  "resumption policy forces a fresh handshake");
            SSL_SESSION_free(sess);
            SSL_shutdown(ss); SSL_shutdown(cs); SSL_free(ss); SSL_free(cs);
        }
        SSL_CTX_free(s2); SSL_CTX_free(c2); X509_free(cert); EVP_PKEY_free(key);
    }

    /* AIC verification disables resumption/early data by default */
    {
        X509 *cert=NULL; EVP_PKEY *key=NULL;
        SSL_CTX *s2=SSL_CTX_new(TLS_server_method());
        SSL_CTX *c2=SSL_CTX_new(TLS_client_method());
        SSL_SESSION *sess=NULL;
        SSL *ss=NULL, *cs=NULL;
        BIO *sio=NULL, *cio=NULL;
        CHECK(make_cert(&cert,&key)==1, "make cert for AIC resumption default");
        CHECK(SSL_CTX_set_max_early_data(c2, 16384)==1, "set early data before AIC");
        CHECK(SSL_CTX_set_aic_verify(c2, AIC_VERIFY_DEFAULT)==1, "enable AIC verify on client");
        CHECK(SSL_CTX_get_max_early_data(c2)==0, "AIC verify disables early data");
        SSL_CTX_use_certificate(s2,cert); SSL_CTX_use_PrivateKey(s2,key);
        SSL_CTX_set_verify(s2, SSL_VERIFY_NONE, NULL);
        X509_STORE_add_cert(SSL_CTX_get_cert_store(c2), cert);
        SSL_CTX_set_verify(c2, SSL_VERIFY_PEER, NULL);
        SSL_CTX_set_session_cache_mode(c2, SSL_SESS_CACHE_CLIENT);
        SSL_CTX_set_session_cache_mode(s2, SSL_SESS_CACHE_SERVER);
        ss=SSL_new(s2); cs=SSL_new(c2); BIO_new_bio_pair(&sio,0,&cio,0);
        SSL_set_bio(ss,sio,sio); SSL_set_bio(cs,cio,cio);
        SSL_set_connect_state(cs); SSL_set_accept_state(ss);
        for(int i=0;i<40;i++){ SSL_do_handshake(cs); SSL_do_handshake(ss); if(SSL_is_init_finished(cs)&&SSL_is_init_finished(ss)) break; }
        CHECK(SSL_is_init_finished(cs)&&SSL_is_init_finished(ss), "first handshake with AIC flags");
        pump_post_handshake(ss, cs);
        sess = SSL_get1_session(cs);
        CHECK(sess != NULL, "obtain session under AIC default policy");
        SSL_shutdown(ss); SSL_shutdown(cs); SSL_free(ss); SSL_free(cs);
        if (sess) {
            ss=SSL_new(s2); cs=SSL_new(c2); BIO_new_bio_pair(&sio,0,&cio,0);
            SSL_set_bio(ss,sio,sio); SSL_set_bio(cs,cio,cio);
            SSL_set_session(cs,sess);
            SSL_set_connect_state(cs); SSL_set_accept_state(ss);
            for(int i=0;i<40;i++){ SSL_do_handshake(cs); SSL_do_handshake(ss); if(SSL_is_init_finished(cs)&&SSL_is_init_finished(ss)) break; }
            CHECK(SSL_is_init_finished(cs)&&SSL_is_init_finished(ss),
                  "handshake succeeds under AIC default resumption policy");
            CHECK(SSL_session_reused(cs)==0,
                  "AIC verify refuses resumption by default");
            SSL_SESSION_free(sess);
            SSL_shutdown(ss); SSL_shutdown(cs); SSL_free(ss); SSL_free(cs);
        }
        SSL_CTX_free(s2); SSL_CTX_free(c2); X509_free(cert); EVP_PKEY_free(key);
    }

    /* explicit ALLOW before AIC flags preserves resumption */
    {
        X509 *cert=NULL; EVP_PKEY *key=NULL;
        SSL_CTX *s2=SSL_CTX_new(TLS_server_method());
        SSL_CTX *c2=SSL_CTX_new(TLS_client_method());
        SSL_SESSION *sess=NULL;
        SSL *ss=NULL, *cs=NULL;
        BIO *sio=NULL, *cio=NULL;
        CHECK(make_cert(&cert,&key)==1, "make cert for AIC resumption allow");
        CHECK(SSL_CTX_set_aic_resumption_policy(s2, AIC_RESUMPTION_ALLOW)==1,
              "set resumption allow on server");
        CHECK(SSL_CTX_set_aic_resumption_policy(c2, AIC_RESUMPTION_ALLOW)==1,
              "set resumption allow on client");
        CHECK(SSL_CTX_set_aic_verify(c2, AIC_VERIFY_DEFAULT)==1,
              "enable AIC verify after explicit allow");
        SSL_CTX_use_certificate(s2,cert); SSL_CTX_use_PrivateKey(s2,key);
        SSL_CTX_set_verify(s2, SSL_VERIFY_NONE, NULL);
        X509_STORE_add_cert(SSL_CTX_get_cert_store(c2), cert);
        SSL_CTX_set_verify(c2, SSL_VERIFY_PEER, NULL);
        SSL_CTX_set_session_cache_mode(c2, SSL_SESS_CACHE_CLIENT);
        SSL_CTX_set_session_cache_mode(s2, SSL_SESS_CACHE_SERVER);
        ss=SSL_new(s2); cs=SSL_new(c2); BIO_new_bio_pair(&sio,0,&cio,0);
        SSL_set_bio(ss,sio,sio); SSL_set_bio(cs,cio,cio);
        SSL_set_connect_state(cs); SSL_set_accept_state(ss);
        for(int i=0;i<40;i++){ SSL_do_handshake(cs); SSL_do_handshake(ss); if(SSL_is_init_finished(cs)&&SSL_is_init_finished(ss)) break; }
        CHECK(SSL_is_init_finished(cs)&&SSL_is_init_finished(ss), "first handshake with explicit allow");
        pump_post_handshake(ss, cs);
        sess = SSL_get1_session(cs);
        SSL_shutdown(ss); SSL_shutdown(cs); SSL_free(ss); SSL_free(cs);
        if (sess) {
            ss=SSL_new(s2); cs=SSL_new(c2); BIO_new_bio_pair(&sio,0,&cio,0);
            SSL_set_bio(ss,sio,sio); SSL_set_bio(cs,cio,cio);
            CHECK(SSL_SESSION_is_resumable(sess), "allow session resumable");
            CHECK(SSL_set_session(cs,sess)==1, "allow SSL_set_session");
            SSL_set_connect_state(cs); SSL_set_accept_state(ss);
            for(int i=0;i<40;i++){ SSL_do_handshake(cs); SSL_do_handshake(ss); if(SSL_is_init_finished(cs)&&SSL_is_init_finished(ss)) break; }
            CHECK(SSL_is_init_finished(cs)&&SSL_is_init_finished(ss),
                  "resumed handshake with explicit allow");
            CHECK(SSL_session_reused(cs)==1,
                  "explicit AIC_RESUMPTION_ALLOW permits resumption");
            SSL_SESSION_free(sess);
            SSL_shutdown(ss); SSL_shutdown(cs); SSL_free(ss); SSL_free(cs);
        }
        SSL_CTX_free(s2); SSL_CTX_free(c2); X509_free(cert); EVP_PKEY_free(key);
    }

    printf("%s: %d failure(s)\n", failures==0?"PASS":"FAIL", failures);
    return failures==0?0:1;
}

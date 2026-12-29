#include <stdio.h>
#include <string.h>
#include <openssl/ssl.h>
#include <openssl/pem.h>
#include <openssl/x509.h>
#include "aic_verify.h"

static X509 *load_cert(const char *p){ FILE*f=fopen(p,"rb"); X509*x=f?PEM_read_X509(f,NULL,NULL,NULL):NULL; if(f)fclose(f); return x; }
static EVP_PKEY *load_key(const char *p){ FILE*f=fopen(p,"rb"); EVP_PKEY*k=f?PEM_read_PrivateKey(f,NULL,NULL,NULL):NULL; if(f)fclose(f); return k; }
static X509 *g_principal=NULL;
static X509 *principal_cb(X509_STORE_CTX *ctx, const AIC_PRINCIPALUID *uid, void *arg){ (void)ctx;(void)uid;(void)arg; return g_principal; }

int main(int argc,char**argv){
    if(argc < 4){ fprintf(stderr,"usage: %s <server-cert.pem> <server-key.pem> <principal.pem>\n", argv[0]); return 2; }
    X509 *cert=load_cert(argv[1]); EVP_PKEY *key=load_key(argv[2]); X509 *pu=load_cert(argv[3]);
    if(!cert||!key||!pu){ fprintf(stderr,"load failed\n"); return 2; }
    SSL_CTX *sctx=SSL_CTX_new(TLS_server_method());
    SSL_CTX *cctx=SSL_CTX_new(TLS_client_method());
    SSL_CTX_use_certificate(sctx,cert); SSL_CTX_use_PrivateKey(sctx,key);
    SSL_CTX_set_verify(sctx, SSL_VERIFY_NONE, NULL);
    X509_STORE_add_cert(SSL_CTX_get_cert_store(cctx), cert);
    SSL_CTX_set_verify(cctx, SSL_VERIFY_PEER, NULL);
    X509_VERIFY_PARAM_set1_host(SSL_CTX_get0_param(cctx), "localhost", 0);
    g_principal = pu;
    X509_STORE_set_aic_principal_cb(SSL_CTX_get_cert_store(cctx), principal_cb, NULL);
    SSL_CTX_set_aic_verify(cctx, AIC_VERIFY_DEFAULT);

    SSL *ss=SSL_new(sctx), *cs=SSL_new(cctx); BIO *sio=NULL,*cio=NULL;
    BIO_new_bio_pair(&sio,0,&cio,0); SSL_set_bio(ss,sio,sio); SSL_set_bio(cs,cio,cio);
    SSL_set_connect_state(cs); SSL_set_accept_state(ss);
    for(int i=0;i<30;i++){
        int r1=SSL_do_handshake(cs); int r2=SSL_do_handshake(ss);
        if(SSL_is_init_finished(cs)&&SSL_is_init_finished(ss)) break;
        if(r1<0){int e=SSL_get_error(cs,r1); if(e!=SSL_ERROR_WANT_READ&&e!=SSL_ERROR_WANT_WRITE) break;}
        if(r2<0){int e=SSL_get_error(ss,r2); if(e!=SSL_ERROR_WANT_READ&&e!=SSL_ERROR_WANT_WRITE) break;}
    }
    int ok = SSL_is_init_finished(cs) && SSL_is_init_finished(ss);
    printf("handshake=%s verify=%s\n", ok?"ok":"fail", X509_verify_cert_error_string(SSL_get_verify_result(cs)));
    SSL_free(ss); SSL_free(cs); SSL_CTX_free(sctx); SSL_CTX_free(cctx);
    X509_free(cert); EVP_PKEY_free(key); X509_free(pu);
    return ok?0:1;
}

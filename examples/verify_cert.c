#include <stdio.h>
#include <openssl/pem.h>
#include <openssl/x509.h>
#include "aic_verify.h"

static X509 *load(const char *p){ FILE*f=fopen(p,"rb"); X509*x=f?PEM_read_X509(f,NULL,NULL,NULL):NULL; if(f)fclose(f); return x; }

int main(int argc, char **argv){
    if(argc < 3){ fprintf(stderr,"usage: %s <aic-cert.pem> <principal.pem>\n", argv[0]); return 2; }
    X509 *cert=load(argv[1]); X509 *user=load(argv[2]);
    STACK_OF(X509) *untrusted = sk_X509_new_null();
    if(!cert||!user){ fprintf(stderr,"load failed\n"); return 2; }
    sk_X509_push(untrusted, user);
    AIC_VERIFY_OPTS opts = { .flags = AIC_VERIFY_DEFAULT, .replay = NULL };
    int rc = AIC_verify_cert(cert, untrusted, &opts);
    printf("AIC_verify_cert rc=%d (%s)\n", rc, rc==1?"ok":rc==0?"fail":"no-aic");
    sk_X509_free(untrusted); X509_free(cert); X509_free(user);
    return rc==1?0:1;
}

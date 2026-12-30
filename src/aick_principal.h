/*
 * SPDX-FileCopyrightText: 2026 Jijie Wei (varwof)
 * SPDX-License-Identifier: Apache-2.0
 *
 * Reference principal certificate lookup helper for AIC verification.
 * Validates candidate principals against a trust store (chain, validity,
 * CRL and optional single OCSP response) before returning them to the
 * AIC layer. Integrators with an external PKI should replace this with their
 * own callback if they need dynamic lookup.
 */
#ifndef AICK_PRINCIPAL_H
#define AICK_PRINCIPAL_H

#include <stddef.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>
#include <openssl/ocsp.h>
#include <openssl/aic.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct aick_principal_store_st AICK_PRINCIPAL_STORE;

AICK_PRINCIPAL_STORE *aick_principal_store_new(void);
void aick_principal_store_free(AICK_PRINCIPAL_STORE *store);

int aick_principal_store_add_trust(AICK_PRINCIPAL_STORE *store, X509 *cert);
int aick_principal_store_add_cert(AICK_PRINCIPAL_STORE *store, X509 *cert);
int aick_principal_store_add_crl(AICK_PRINCIPAL_STORE *store, X509_CRL *crl);
int aick_principal_store_set_flags(AICK_PRINCIPAL_STORE *store,
                                   unsigned long flags);
int aick_principal_store_set_ocsp_der(AICK_PRINCIPAL_STORE *store,
                                      const unsigned char *der, long len);

/* AIC_principal_lookup_cb-compatible callback; arg is AICK_PRINCIPAL_STORE*. */
X509 *aick_principal_lookup(X509_STORE_CTX *ctx, const AIC_PRINCIPALUID *uid,
                            void *arg);

#ifdef __cplusplus
}
#endif

#endif

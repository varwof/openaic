/*
 * SPDX-FileCopyrightText: 2026 Jijie Wei (varwof)
 * SPDX-License-Identifier: Apache-2.0
 *
 * Internal AIC verification declarations. Public API is in <openssl/aic.h>.
 */
#ifndef OSSL_CRYPTO_X509V3_V3_AIC_VERIFY_H
# define OSSL_CRYPTO_X509V3_V3_AIC_VERIFY_H

# include <openssl/aic.h>
# include "v3_aic.h"

# ifdef __cplusplus
extern "C" {
# endif

/* Internal: not part of public SDK ABI contract. */
int AIC_cert_has_composite_spki(X509 *cert);
int AIC_check_composite_sig_alg_match(X509 *issuer, const X509 *subject);

/* Internal chain-integration entry point used by x509_vfy.c. */
int AIC_verify_chain_ctx(X509_STORE_CTX *ctx, X509 *cert, int critical,
                         unsigned int flags);

# ifdef __cplusplus
}
# endif

#endif

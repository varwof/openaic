/*
 * SPDX-FileCopyrightText: 2026 Jijie Wei (varwof)
 * SPDX-License-Identifier: Apache-2.0
 *
 * libFuzzer harness: parse arbitrary DER as X.509 and exercise AIC verify.
 */
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include <openssl/aic.h>
#include <openssl/x509.h>

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    const unsigned char *p = data;
    X509 *cert;
    AIC_VERIFY_OPTS opts;

    if (size == 0 || size > 16384)
        return 0;
    cert = d2i_X509(NULL, &p, (long)size);
    if (cert != NULL) {
        if (p == data + size) {
            memset(&opts, 0, sizeof(opts));
            opts.flags = AIC_VERIFY_DEFAULT;
            (void)AIC_verify_cert(cert, NULL, &opts);
            opts.flags = AIC_VERIFY_DEFAULT | AIC_VERIFY_REQUIRE
                         | AIC_VERIFY_REQUIRE_PQC;
            (void)AIC_verify_cert(cert, NULL, &opts);
        }
        X509_free(cert);
    }
    return 0;
}

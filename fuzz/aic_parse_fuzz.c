/*
 * SPDX-FileCopyrightText: 2026 Jijie Wei (varwof)
 * SPDX-License-Identifier: Apache-2.0
 *
 * libFuzzer harness for AIC DER parsing / validation.
 */
#include <stddef.h>
#include <stdint.h>

#include <openssl/aic.h>
#include <openssl/x509.h>

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    const unsigned char *p = data;
    AIC *aic;

    if (size == 0 || size > 65536)
        return 0;
    aic = d2i_AIC(NULL, &p, (long)size);
    if (aic != NULL) {
        const char *err = NULL;
        if (p == data + size)
            (void)AIC_validate(aic, &err);
        AIC_free(aic);
    }
    /* Also exercise parsing as a raw DER extnValue inside an X.509 extension:
     * d2i_X509_EXTENSION expects SEQUENCE { OID, [critical], OCTET STRING }. */
    p = data;
    {
        X509_EXTENSION *ext = d2i_X509_EXTENSION(NULL, &p, (long)size);
        if (ext != NULL) {
            if (p == data + size) {
                (void)X509_EXTENSION_get_critical(ext);
                (void)X509_EXTENSION_get_data(ext);
            }
            X509_EXTENSION_free(ext);
        }
    }
    return 0;
}

/*
 * SPDX-FileCopyrightText: 2026 Jijie Wei (varwof)
 * SPDX-License-Identifier: Apache-2.0
 *
 * libFuzzer harness for the AIC config-file (v2i) parser.
 */
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include <openssl/aic.h>
#include <openssl/conf.h>
#include <openssl/x509v3.h>

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    char *buf, *line, *save = NULL;
    STACK_OF(CONF_VALUE) *nval = NULL;
    void *ext;

    if (size == 0 || size > 16384)
        return 0;
    buf = malloc(size + 1);
    if (buf == NULL)
        return 0;
    memcpy(buf, data, size);
    buf[size] = '\0';
    nval = sk_CONF_VALUE_new_null();
    if (nval == NULL) {
        free(buf);
        return 0;
    }
    line = strtok_r(buf, "\n", &save);
    while (line != NULL) {
        char *eq = strchr(line, '=');
        if (eq != NULL && eq != line && sk_CONF_VALUE_num(nval) < 32) {
            CONF_VALUE *cv = OPENSSL_zalloc(sizeof(CONF_VALUE));
            if (cv != NULL) {
                *eq = '\0';
                cv->name = OPENSSL_strdup(line);
                cv->value = OPENSSL_strdup(eq + 1);
                if (cv->name == NULL || cv->value == NULL
                    || !sk_CONF_VALUE_push(nval, cv)) {
                    OPENSSL_free(cv->name);
                    OPENSSL_free(cv->value);
                    OPENSSL_free(cv);
                }
            }
        }
        line = strtok_r(NULL, "\n", &save);
    }
    ext = v2i_AIC(&ossl_v3_aic, NULL, nval);
    if (ext != NULL)
        AIC_free(ext);
    sk_CONF_VALUE_pop_free(nval, X509V3_conf_free);
    free(buf);
    return 0;
}

/*
 * SPDX-FileCopyrightText: 2026 Jijie Wei (varwof)
 * SPDX-License-Identifier: Apache-2.0
 */
#include <stdio.h>
#include <openssl/aic.h>
#include "openaic.h"
#include "clc.h"

int main(void)
{
    printf("%s\n%s\n",
           X509_verify_cert_error_string(X509_V_ERR_AIC_MISSING),
           CLC_REVISION_STRING);
    return 0;
}

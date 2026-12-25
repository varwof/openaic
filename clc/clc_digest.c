/*
 * SPDX-FileCopyrightText: 2026 Jijie Wei (varwof)
 * SPDX-License-Identifier: Apache-2.0
 *
 * clc_digest.c — the CLC profile Digest value: SHA-256 over JCS canonical
 * JSON, carried as {"alg":"sha-256","value":"<base64>"}.
 */

#include "clc_profile_internal.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "aick_digest.h"

void clc_digest_init(clc_digest_t *d) { memset(d, 0, sizeof *d); }

int clc_digest_usable(const clc_digest_t *d) {
    return d != NULL && d->alg[0] != '\0' && d->vlen > 0;
}

int clc_digest_equal(const clc_digest_t *a, const clc_digest_t *b) {
    if (a == NULL || b == NULL || strcmp(a->alg, b->alg) != 0 ||
        a->vlen != b->vlen) {
        return 0;
    }
    return memcmp(a->value, b->value, a->vlen) == 0;
}

int clc_digest_of(const cJSON *v, clc_digest_t *out, char *reason, size_t rn) {
    char *canon = NULL;
    size_t len = 0;
    int rc = clc_jcs(v, &canon, &len);
    if (rc != CLC_OK) {
        return clc_reason_set_detail(reason, rn,
                                     clc_reason_string(rc), "not canonicalizable");
    }
    unsigned char sum[32];
    aick_sha256((const unsigned char *)canon, len, sum);
    free(canon);
    clc_digest_init(out);
    snprintf(out->alg, sizeof out->alg, "%s", CLC_DIGEST_ALG_SHA256);
    memcpy(out->value, sum, sizeof sum);
    out->vlen = sizeof sum;
    return 0;
}

cJSON *clc_digest_to_json(const clc_digest_t *d) {
    if (d == NULL) {
        return NULL;
    }
    cJSON *o = cJSON_CreateObject();
    if (o == NULL) {
        return NULL;
    }
    cJSON_AddStringToObject(o, "alg", d->alg);
    char *b64 = NULL;
    if (aick_b64std_encode(d->value, d->vlen, &b64) != 0) {
        cJSON_Delete(o);
        return NULL;
    }
    cJSON_AddStringToObject(o, "value", b64);
    free(b64);
    return o;
}

int clc_digest_from_json(const cJSON *v, clc_digest_t *out) {
    clc_digest_init(out);
    if (v == NULL || !cJSON_IsObject(v)) {
        return -1;
    }
    if (clc_json_has_duplicate_keys(v)) {
        return -1;
    }
    const cJSON *alg = cJSON_GetObjectItemCaseSensitive(v, "alg");
    const cJSON *val = cJSON_GetObjectItemCaseSensitive(v, "value");
    if (!cJSON_IsString(alg) || !cJSON_IsString(val)) {
        return -1;
    }
    snprintf(out->alg, sizeof out->alg, "%s", alg->valuestring);
    unsigned char *raw = NULL;
    size_t rlen = 0;
    if (aick_b64std_decode(val->valuestring, strlen(val->valuestring), &raw,
                           &rlen) != 0) {
        return -1;
    }
    if (rlen > CLC_DIGEST_MAX_BYTES) {
        free(raw);
        return -1;
    }
    memcpy(out->value, raw, rlen);
    out->vlen = rlen;
    free(raw);
    return 0;
}

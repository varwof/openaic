/* SPDX-License-Identifier: Apache-2.0
 * SPDX-FileCopyrightText: 2026 Jijie Wei (varwof) */

#include "aick_spiffe.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <openssl/x509v3.h>

static char *xstrdup(const char *s) {
    if (s == NULL) s = "";
    size_t n = strlen(s);
    char *d = malloc(n + 1);
    if (d) memcpy(d, s, n + 1);
    return d;
}

char *aick_spiffe_canonical(const char *id) {
    if (id == NULL) return xstrdup("");
    const char *prefix = "spiffe://";
    if (strncmp(id, prefix, 9) != 0) return xstrdup(id);
    const char *rest = id + 9;
    const char *slash = strchr(rest, '/');
    size_t hlen = slash ? (size_t)(slash - rest) : strlen(rest);
    size_t plen = slash ? strlen(slash) : 0;
    char *out = malloc(9 + hlen + plen + 1);
    if (out == NULL) return NULL;
    memcpy(out, prefix, 9);
    for (size_t i = 0; i < hlen; i++)
        out[9 + i] = (char)tolower((unsigned char)rest[i]);
    if (slash) memcpy(out + 9 + hlen, slash, plen);
    out[9 + hlen + plen] = '\0';
    return out;
}

int aick_spiffe_parse(const char *id, char **trust_domain, char **path,
                      char *reason, size_t rn) {
    if (trust_domain) *trust_domain = NULL;
    if (path) *path = NULL;
    if (id == NULL || strncmp(id, "spiffe://", 9) != 0) {
        if (reason && rn) snprintf(reason, rn, "not a SPIFFE ID");
        return -1;
    }
    const char *rest = id + 9;
    const char *slash = strchr(rest, '/');
    size_t hlen = slash ? (size_t)(slash - rest) : strlen(rest);
    if (hlen == 0) {
        if (reason && rn) snprintf(reason, rn, "empty trust domain");
        return -1;
    }
    char *td = malloc(hlen + 1);
    if (td == NULL) {
        if (reason && rn) snprintf(reason, rn, "out of memory");
        return -1;
    }
    int has_dot = 0;
    size_t seglen = 0;
    if (hlen > 255) {
        free(td);
        if (reason && rn) snprintf(reason, rn, "trust domain too long");
        return -1;
    }
    for (size_t i = 0; i < hlen; i++) {
        unsigned char c = (unsigned char)rest[i];
        if (c == ':') { free(td); if (reason && rn) snprintf(reason, rn, "not a SPIFFE ID"); return -1; }
        char lc = (char)tolower(c);
        if (!((lc >= 'a' && lc <= 'z') || (lc >= '0' && lc <= '9') ||
              lc == '-' || lc == '_' || lc == '.')) {
            free(td);
            if (reason && rn) snprintf(reason, rn, "trust domain contains invalid characters");
            return -1;
        }
        if (lc == '.') {
            if (seglen == 0 || seglen > 63) {
                free(td);
                if (reason && rn) snprintf(reason, rn, "trust domain contains an invalid label");
                return -1;
            }
            seglen = 0;
            has_dot = 1;
        } else {
            seglen++;
            if (seglen > 63) {
                free(td);
                if (reason && rn) snprintf(reason, rn, "trust domain contains an invalid label");
                return -1;
            }
        }
        td[i] = lc;
    }
    td[hlen] = '\0';
    if (!has_dot || seglen == 0) {
        free(td);
        if (reason && rn) snprintf(reason, rn, "trust domain must contain at least one dot");
        return -1;
    }
    const char *p = slash ? slash : "/";
    size_t plen = strlen(p);
    if (plen > 2048) {
        free(td);
        if (reason && rn) snprintf(reason, rn, "path too long");
        return -1;
    }
    for (size_t i = 0; i < plen; i++) {
        unsigned char c = (unsigned char)p[i];
        if (c <= 0x20 || c == 0x7f || c == '\\' || c == '?' || c == '#') {
            free(td);
            if (reason && rn) snprintf(reason, rn, "path contains invalid characters");
            return -1;
        }
    }
    char *pc = xstrdup(p);
    if (pc == NULL) { free(td); if (reason && rn) snprintf(reason, rn, "out of memory"); return -1; }
    if (trust_domain) *trust_domain = td; else free(td);
    if (path) *path = pc; else free(pc);
    return 0;
}

int aick_spiffe_equal(const char *a, const char *b) {
    char *ca = aick_spiffe_canonical(a);
    char *cb = aick_spiffe_canonical(b);
    int eq = ca != NULL && cb != NULL && strcmp(ca, cb) == 0;
    free(ca); free(cb);
    return eq;
}

int aick_spiffe_extract_cert(X509 *cert, char **out) {
    if (out) *out = NULL;
    if (cert == NULL || out == NULL) return -1;
    GENERAL_NAMES *gens = X509_get_ext_d2i(cert, NID_subject_alt_name, NULL, NULL);
    if (gens == NULL) return -1;
    int rc = -1;
    for (int i = 0; i < sk_GENERAL_NAME_num(gens); i++) {
        GENERAL_NAME *gn = sk_GENERAL_NAME_value(gens, i);
        if (gn != NULL && gn->type == GEN_URI &&
            gn->d.uniformResourceIdentifier != NULL) {
            const ASN1_IA5STRING *uri = gn->d.uniformResourceIdentifier;
            int len = ASN1_STRING_length(uri);
            const unsigned char *data = ASN1_STRING_get0_data(uri);
            if (len > 0 && data != NULL && len >= 9 &&
                memcmp(data, "spiffe://", 9) == 0) {
                if (memchr(data, '\0', (size_t)len) != NULL)
                    break;
                char *s = malloc((size_t)len + 1);
                if (s != NULL) {
                    memcpy(s, data, (size_t)len);
                    s[len] = '\0';
                    *out = s;
                    rc = 0;
                    break;
                }
            }
        }
    }
    GENERAL_NAMES_free(gens);
    return rc;
}

int aick_spiffe_verify_san(X509 *cert, const char *expected) {
    char *got = NULL;
    char *td = NULL, *path = NULL, *etd = NULL, *epath = NULL;
    if (aick_spiffe_extract_cert(cert, &got) != 0 || expected == NULL)
        return 0;
    int ok = aick_spiffe_parse(got, &td, &path, NULL, 0) == 0 &&
             aick_spiffe_parse(expected, &etd, &epath, NULL, 0) == 0;
    if (ok) {
        char *cg = aick_spiffe_canonical(got);
        char *ce = aick_spiffe_canonical(expected);
        ok = cg != NULL && ce != NULL && strcmp(cg, ce) == 0;
        free(cg); free(ce);
    }
    free(got); free(td); free(path); free(etd); free(epath);
    return ok;
}

/*
 * SPDX-FileCopyrightText: 2026 Jijie Wei (varwof)
 * SPDX-License-Identifier: Apache-2.0
 *
 * clc_time.c — RFC 3339 instants for the CLC profile layer.
 *
 * Mirrors Go's time.Parse(time.RFC3339Nano) closely enough for the language
 * surfaces: UTC vs fixed-offset is preserved (a "+00:00" instant is not the
 * UTC location), sub-second precision is kept, and out-of-range fields are
 * refused rather than normalized.
 */

#include "clc_profile_internal.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Days since 1970-01-01 for a proleptic Gregorian date (Hinnant). */
static long long days_from_civil(long long y, int m, int d) {
    y -= m <= 2;
    long long era = (y >= 0 ? y : y - 399) / 400;
    unsigned yoe = (unsigned)(y - era * 400);
    unsigned doy = (unsigned)((153 * (m + (m > 2 ? -3 : 9)) + 2) / 5 + d - 1);
    unsigned doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    return era * 146097 + (long long)doe - 719468;
}

static void civil_from_days(long long z, long long *y, int *m, int *d) {
    z += 719468;
    long long era = (z >= 0 ? z : z - 146096) / 146097;
    unsigned doe = (unsigned)(z - era * 146097);
    unsigned yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    long long yy = (long long)yoe + era * 400;
    unsigned doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    unsigned mp = (5 * doy + 2) / 153;
    unsigned dd = doy - (153 * mp + 2) / 5 + 1;
    unsigned mm = mp + (mp < 10 ? 3 : -9);
    *y = yy + (mm <= 2);
    *m = (int)mm;
    *d = (int)dd;
}

static int is_leap(long long y) {
    return (y % 4 == 0 && y % 100 != 0) || y % 400 == 0;
}

static int days_in_month(long long y, int m) {
    static const int dm[12] = {31, 28, 31, 30, 31, 30,
                              31, 31, 30, 31, 30, 31};
    if (m == 2 && is_leap(y)) {
        return 29;
    }
    return dm[m - 1];
}

static int digits(const char *s, size_t n, size_t off, size_t cnt, int *out) {
    if (off + cnt > n) {
        return -1;
    }
    int v = 0;
    for (size_t i = 0; i < cnt; i++) {
        char c = s[off + i];
        if (c < '0' || c > '9') {
            return -1;
        }
        v = v * 10 + (c - '0');
    }
    *out = v;
    return 0;
}

int clc_time_parse_rfc3339(const char *s, clc_time_t *out) {
    if (s == NULL || out == NULL) {
        return -1;
    }
    size_t n = strlen(s);
    int year, mon, day, hour, min, sec;
    if (digits(s, n, 0, 4, &year) != 0 || n < 20 || s[4] != '-' ||
        digits(s, n, 5, 2, &mon) != 0 || s[7] != '-' ||
        digits(s, n, 8, 2, &day) != 0 || s[10] != 'T' ||
        digits(s, n, 11, 2, &hour) != 0 || s[13] != ':' ||
        digits(s, n, 14, 2, &min) != 0 || s[16] != ':' ||
        digits(s, n, 17, 2, &sec) != 0) {
        return -1;
    }
    size_t pos = 19;
    long long nsec = 0;
    if (pos < n && s[pos] == '.') {
        pos++;
        size_t start = pos;
        while (pos < n && s[pos] >= '0' && s[pos] <= '9') {
            pos++;
        }
        size_t nd = pos - start;
        if (nd == 0) {
            return -1;
        }
        /* Nanosecond precision: keep the first 9 fractional digits and
         * truncate any further digits, matching Go's time.Parse RFC3339Nano. */
        size_t take = nd > 9 ? 9 : nd;
        for (size_t i = 0; i < take; i++) {
            nsec = nsec * 10 + (s[start + i] - '0');
        }
        for (size_t i = take; i < 9; i++) {
            nsec *= 10;
        }
    }
    int offset = 0;
    int utc_z = 0;
    if (pos < n && s[pos] == 'Z') {
        utc_z = 1;
        pos++;
    } else if (pos + 6 == n && (s[pos] == '+' || s[pos] == '-')) {
        int oh, om;
        if (digits(s, n, pos + 1, 2, &oh) != 0 || s[pos + 3] != ':' ||
            digits(s, n, pos + 4, 2, &om) != 0 || oh > 23 || om > 59) {
            return -1;
        }
        offset = (oh * 3600 + om * 60) * (s[pos] == '-' ? -1 : 1);
        pos += 6;
    } else {
        return -1;
    }
    if (pos != n) {
        return -1;
    }
    if (mon < 1 || mon > 12 || day < 1 || day > days_in_month(year, mon) ||
        hour > 23 || min > 59 || sec > 59) {
        return -1;
    }
    long long days = days_from_civil(year, mon, day);
    long long secs = days * 86400 + hour * 3600 + min * 60 + sec - offset;
    out->valid = 1;
    out->sec = secs;
    out->nsec = (int)nsec;
    out->utc_z = utc_z;
    return 0;
}

int clc_time_cmp(const clc_time_t *a, const clc_time_t *b) {
    if (a->sec != b->sec) {
        return a->sec < b->sec ? -1 : 1;
    }
    if (a->nsec != b->nsec) {
        return a->nsec < b->nsec ? -1 : 1;
    }
    return 0;
}

int clc_time_is_zero(const clc_time_t *t) {
    /* Go's time.Time zero value: 0001-01-01T00:00:00Z. */
    return t != NULL && t->valid && t->sec == -62135596800LL && t->nsec == 0;
}

char *clc_time_format_rfc3339nano(const clc_time_t *t) {
    if (t == NULL || !t->valid) {
        return NULL;
    }
    long long days = t->sec / 86400;
    long long sod = t->sec % 86400;
    if (sod < 0) {
        sod += 86400;
        days--;
    }
    long long y;
    int m, d;
    civil_from_days(days, &y, &m, &d);
    int hh = (int)(sod / 3600);
    int mm = (int)((sod % 3600) / 60);
    int ss = (int)(sod % 60);
    char frac[32] = "";
    if (t->nsec != 0) {
        char buf[16];
        snprintf(buf, sizeof buf, "%09d", t->nsec);
        int len = 9;
        while (len > 1 && buf[len - 1] == '0') {
            len--;
        }
        buf[len] = '\0';
        snprintf(frac, sizeof frac, ".%s", buf);
    }
    char *out = malloc(128);
    if (out == NULL) {
        return NULL;
    }
    snprintf(out, 128, "%04lld-%02d-%02dT%02d:%02d:%02d%sZ", y, m, d, hh, mm,
             ss, frac);
    return out;
}

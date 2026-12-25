/* SPDX-License-Identifier: Apache-2.0 */
/* SPDX-FileCopyrightText: 2026 Jijie Wei (varwof) */

/* Simple file-backed one-time nonce store for AIC-JWT replay protection.
 * Each nonce is a single line; first use appends it, later reuse fails. */
#ifndef OPENAI_SRC_AICK_NONCE_FILE_H
#define OPENAI_SRC_AICK_NONCE_FILE_H

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Returns 0 on first use (appended), non-zero on replay/IO error (reason set). */
int aick_nonce_file_check_add(const char *path, const char *nonce,
                              char *reason, size_t rn);

/* Adapter for aick_bearer_opts_t.nonce_check; ud is the file path. */
int aick_nonce_file_cb(const char *nonce, char *reason, size_t rn, void *ud);

#ifdef __cplusplus
}
#endif

#endif

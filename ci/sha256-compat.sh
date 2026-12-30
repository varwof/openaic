# SPDX-FileCopyrightText: 2026 Jijie Wei (varwof)
# SPDX-License-Identifier: Apache-2.0
#
# Portable sha256 helpers: GNU coreutils sha256sum on Linux, shasum on macOS.
if command -v sha256sum >/dev/null 2>&1; then
    sha256_file() { sha256sum "$1" | awk '{print $1}'; }
    sha256_stdin() { sha256sum | awk '{print $1}'; }
    sha256_check() { sha256sum -c "$1" >/dev/null; }
else
    sha256_file() { shasum -a 256 "$1" | awk '{print $1}'; }
    sha256_stdin() { shasum -a 256 | awk '{print $1}'; }
    sha256_check() { shasum -a 256 -c "$1" >/dev/null; }
fi

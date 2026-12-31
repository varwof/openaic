#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Jijie Wei (varwof)
# SPDX-License-Identifier: Apache-2.0
"""Create a deterministic .tar.gz from a directory tree.

Usage: make-tar.py <source-dir> <output.tar.gz>

Normalizes mtimes to SOURCE_DATE_EPOCH (default 0), owner/group IDs to 0,
and sorts entries so repeated builds of identical files produce identical
archives. Symlinks and permission bits are preserved.
"""
import gzip
import os
import sys
import tarfile


def normalized_info(tar, path, arcname, epoch):
    ti = tar.gettarinfo(path, arcname)
    ti.uid = 0
    ti.gid = 0
    ti.uname = ""
    ti.gname = ""
    ti.mtime = epoch
    ti.pax_headers = {}
    return ti


def add_tree(tar, source, arcname, epoch):
    ti = normalized_info(tar, source, arcname, epoch)
    if ti.isdir():
        tar.addfile(ti)
        for name in sorted(os.listdir(source)):
            add_tree(tar, os.path.join(source, name),
                     f"{arcname}/{name}" if arcname != "." else name, epoch)
    elif ti.isfile():
        with open(source, "rb") as src:
            tar.addfile(ti, src)
    else:
        # Symlinks and special entries have no file data.
        tar.addfile(ti)


def main(argv):
    if len(argv) != 3:
        sys.stderr.write("usage: make-tar.py <source-dir> <output.tar.gz>\n")
        return 2
    source, output = argv[1], argv[2]
    if not os.path.isdir(source):
        sys.stderr.write(f"ERROR: source directory not found: {source}\n")
        return 1
    try:
        epoch = int(os.environ.get("SOURCE_DATE_EPOCH", "0"))
    except ValueError:
        sys.stderr.write("ERROR: SOURCE_DATE_EPOCH must be an integer\n")
        return 1
    tmp = output + ".tmp"
    try:
        with open(tmp, "wb") as raw:
            with gzip.GzipFile(filename="", mode="wb", fileobj=raw,
                               mtime=epoch) as gz:
                with tarfile.open(fileobj=gz, mode="w",
                                  format=tarfile.GNU_FORMAT) as tar:
                    add_tree(tar, source, ".", epoch)
        os.replace(tmp, output)
    except Exception:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))

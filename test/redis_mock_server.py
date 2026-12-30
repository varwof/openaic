#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Jijie Wei (varwof)
# SPDX-License-Identifier: Apache-2.0
"""Minimal RESP server for Redis replay-store tests (plain or TLS)."""
import argparse
import socket
import ssl
import threading
import time

store = {}
lock = threading.Lock()
password = None


def handle(conn):
    rfile = conn.makefile("rb")
    try:
        while True:
            line = rfile.readline()
            if not line:
                return
            if not line.startswith(b"*"):
                return
            n = int(line[1:].strip())
            args = []
            for _ in range(n):
                hdr = rfile.readline()
                ln = int(hdr[1:].strip())
                args.append(rfile.read(ln))
                rfile.read(2)
            cmd = args[0].upper()
            now = time.time()
            if cmd == b"AUTH":
                if password is None or args[1].decode(errors="replace") == password:
                    conn.sendall(b"+OK\r\n")
                else:
                    conn.sendall(b"-WRONGPASS invalid username-password pair\r\n")
            elif cmd == b"SET":
                key = args[1]
                nx = any(a.upper() == b"NX" for a in args[3:])
                ttl_ms = 0
                for i, a in enumerate(args):
                    if a.upper() == b"PX":
                        ttl_ms = int(args[i + 1])
                with lock:
                    exp = store.get(key)
                    if nx and exp is not None and exp > now:
                        conn.sendall(b"$-1\r\n")
                    else:
                        store[key] = now + ttl_ms / 1000.0
                        conn.sendall(b"+OK\r\n")
            else:
                conn.sendall(b"-ERR unknown\r\n")
    except OSError:
        pass
    finally:
        rfile.close()
        conn.close()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, default=6379)
    ap.add_argument("--tls", action="store_true")
    ap.add_argument("--cert")
    ap.add_argument("--key")
    ap.add_argument("--ready-file")
    ap.add_argument("--password")
    args = ap.parse_args()
    global password
    password = args.password
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", args.port))
    srv.listen(16)
    if args.tls:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(args.cert, args.key)
        srv = ctx.wrap_socket(srv, server_side=True)
    if args.ready_file:
        with open(args.ready_file, "w", encoding="ascii") as f:
            f.write(str(args.port))
    while True:
        conn, _ = srv.accept()
        threading.Thread(target=handle, args=(conn,), daemon=True).start()


if __name__ == "__main__":
    main()

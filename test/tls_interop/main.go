// SPDX-FileCopyrightText: 2026 Jijie Wei (varwof)
// SPDX-License-Identifier: Apache-2.0

// Cross-language TLS interop helper: a minimal TLS 1.3 peer used by
// ci/tls-interop-smoke.sh to test C (patched OpenSSL) <-> Go handshakes.
package main

import (
	"crypto/tls"
	"crypto/x509"
	"flag"
	"fmt"
	"net"
	"os"
)

func fatal(err error) {
	fmt.Fprintln(os.Stderr, err)
	os.Exit(1)
}

func main() {
	mode := flag.String("mode", "", "server or client")
	certFile := flag.String("cert", "", "certificate PEM")
	keyFile := flag.String("key", "", "private key PEM")
	caFile := flag.String("ca", "", "root CA PEM (client mode)")
	addr := flag.String("addr", "", "server address (client mode)")
	flag.Parse()

	if *mode != "server" && *mode != "client" {
		fatal(fmt.Errorf("mode must be server or client"))
	}
	cert, err := tls.LoadX509KeyPair(*certFile, *keyFile)
	if err != nil {
		fatal(err)
	}
	cfg := &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS13,
		MaxVersion:   tls.VersionTLS13,
	}
	if *mode == "server" {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			fatal(err)
		}
		defer ln.Close()
		fmt.Printf("PORT %d\n", ln.Addr().(*net.TCPAddr).Port)
		conn, err := ln.Accept()
		if err != nil {
			fatal(err)
		}
		tconn := tls.Server(conn, cfg)
		if err := tconn.Handshake(); err != nil {
			fatal(err)
		}
		st := tconn.ConnectionState()
		fmt.Printf("GO_SERVER_OK version=0x%x cipher=0x%x curve=%d\n",
			st.Version, st.CipherSuite, st.CurveID)
		tconn.Close()
		return
	}

	roots := x509.NewCertPool()
	pem, err := os.ReadFile(*caFile)
	if err != nil {
		fatal(err)
	}
	if !roots.AppendCertsFromPEM(pem) {
		fatal(fmt.Errorf("no certificates in %s", *caFile))
	}
	cfg.RootCAs = roots
	cfg.ServerName = "localhost"
	conn, err := tls.Dial("tcp", *addr, cfg)
	if err != nil {
		fatal(err)
	}
	defer conn.Close()
	st := conn.ConnectionState()
	fmt.Printf("GO_CLIENT_OK version=0x%x cipher=0x%x curve=%d\n",
		st.Version, st.CipherSuite, st.CurveID)
}

// SPDX-FileCopyrightText: 2026 Jijie Wei (varwof)
// SPDX-License-Identifier: Apache-2.0
//
// Minimal Java TLS 1.3 peer for cross-language interop tests
// (ci/tls-interop-smoke.sh). Uses only the JDK standard library.

import java.io.FileInputStream;
import java.io.InputStream;
import java.net.InetAddress;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyFactory;
import java.security.KeyStore;
import java.security.PrivateKey;
import java.security.cert.Certificate;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.security.spec.PKCS8EncodedKeySpec;
import java.util.Base64;
import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLServerSocket;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.TrustManagerFactory;

public class TlsInterop {
    private static final char[] PASS = "changeit".toCharArray();

    private static X509Certificate loadCert(String path) throws Exception {
        try (InputStream in = new FileInputStream(path)) {
            CertificateFactory cf = CertificateFactory.getInstance("X.509");
            return (X509Certificate) cf.generateCertificate(in);
        }
    }

    private static PrivateKey loadKey(String path) throws Exception {
        String pem = Files.readString(Path.of(path));
        String b64 = pem.replaceAll("-----BEGIN [^-]+-----", "")
                        .replaceAll("-----END [^-]+-----", "")
                        .replaceAll("\\s", "");
        byte[] der = Base64.getDecoder().decode(b64);
        return KeyFactory.getInstance("EC").generatePrivate(new PKCS8EncodedKeySpec(der));
    }

    private static SSLContext makeContext(String certFile, String keyFile,
                                          String caFile, boolean withKey)
            throws Exception {
        KeyManagerFactory kmf = null;
        if (withKey) {
            KeyStore ks = KeyStore.getInstance("PKCS12");
            ks.load(null, null);
            ks.setKeyEntry("key", loadKey(keyFile), PASS,
                           new Certificate[] { loadCert(certFile) });
            kmf = KeyManagerFactory.getInstance(
                KeyManagerFactory.getDefaultAlgorithm());
            kmf.init(ks, PASS);
        }
        TrustManagerFactory tmf = null;
        if (caFile != null) {
            KeyStore ts = KeyStore.getInstance("PKCS12");
            ts.load(null, null);
            ts.setCertificateEntry("ca", loadCert(caFile));
            tmf = TrustManagerFactory.getInstance(
                TrustManagerFactory.getDefaultAlgorithm());
            tmf.init(ts);
        }
        SSLContext ctx = SSLContext.getInstance("TLSv1.3");
        ctx.init(kmf != null ? kmf.getKeyManagers() : null,
                 tmf != null ? tmf.getTrustManagers() : null, null);
        return ctx;
    }

    public static void main(String[] args) throws Exception {
        if (args.length < 3) {
            System.err.println("usage: TlsInterop server <cert> <key> | "
                + "client <host> <port> <cert> <key> <ca>");
            System.exit(2);
        }
        String mode = args[0];
        if (mode.equals("server")) {
            SSLContext ctx = makeContext(args[1], args[2], null, true);
            SSLServerSocket ss = (SSLServerSocket) ctx.getServerSocketFactory()
                .createServerSocket(0, 1, InetAddress.getByName("127.0.0.1"));
            ss.setEnabledProtocols(new String[] { "TLSv1.3" });
            ss.setNeedClientAuth(false);
            System.out.println("PORT " + ss.getLocalPort());
            System.out.flush();
            try (SSLSocket s = (SSLSocket) ss.accept()) {
                s.setEnabledProtocols(new String[] { "TLSv1.3" });
                s.startHandshake();
                System.out.println("JAVA_SERVER_OK protocol=" + s.getSession().getProtocol()
                    + " cipher=" + s.getSession().getCipherSuite());
            }
            ss.close();
        } else if (mode.equals("client")) {
            if (args.length < 6) {
                System.err.println("client needs host port cert key ca");
                System.exit(2);
            }
            SSLContext ctx = makeContext(args[3], args[4], args[5], true);
            try (SSLSocket s = (SSLSocket) ctx.getSocketFactory()
                    .createSocket(args[1], Integer.parseInt(args[2]))) {
                s.setEnabledProtocols(new String[] { "TLSv1.3" });
                SSLParameters p = s.getSSLParameters();
                p.setEndpointIdentificationAlgorithm("HTTPS");
                s.setSSLParameters(p);
                s.startHandshake();
                System.out.println("JAVA_CLIENT_OK protocol=" + s.getSession().getProtocol()
                    + " cipher=" + s.getSession().getCipherSuite());
            }
        } else {
            System.err.println("unknown mode " + mode);
            System.exit(2);
        }
    }
}

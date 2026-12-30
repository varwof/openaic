// SPDX-FileCopyrightText: 2026 Jijie Wei (varwof)
// SPDX-License-Identifier: Apache-2.0
//
// Real SDK interop: validate openaic/Go-generated AIC certificate/DA vectors
// and cross-language PQC/Composite corpora using varwof/aic-lib-java.

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.varwof.aic.Aic;
import com.varwof.aic.AicException;
import com.varwof.aic.AicValidator;
import com.varwof.aic.DelegationAuthCrypto;
import com.varwof.aic.Oids;
import com.varwof.aic.cert.AicCertificates;
import com.varwof.aic.cert.CertificateRequests;
import com.varwof.aic.jwt.CertJwk;
import com.varwof.aic.jwt.KeyHash;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.openssl.PEMParser;
import org.bouncycastle.pkcs.PKCS10CertificationRequest;

import java.io.ByteArrayInputStream;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyFactory;
import java.security.PublicKey;
import java.security.Security;
import java.security.Signature;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.security.spec.X509EncodedKeySpec;
import java.time.Instant;
import java.util.Base64;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

public final class AicSdkInterop {
    private static int failures = 0;

    private static void check(String msg, boolean ok) {
        if (ok) {
            System.out.println("ok:   " + msg);
        } else {
            System.out.println("FAIL: " + msg);
            failures++;
        }
    }

    private static X509CertificateHolder loadPemCert(Path p) throws Exception {
        try (PEMParser parser = new PEMParser(Files.newBufferedReader(p, StandardCharsets.UTF_8))) {
            Object o = parser.readObject();
            if (o instanceof X509CertificateHolder holder) {
                return holder;
            }
            throw new IllegalStateException("unexpected PEM object in " + p + ": " + o);
        }
    }

    private static byte[] b64(JsonNode doc, String key) {
        return Base64.getDecoder().decode(doc.get(key).asText());
    }

    private static void testAicVectors(Path vectors) throws Exception {
        Path goodPath = vectors.resolve("aic-good.pem");
        Path principalPath = vectors.resolve("user-principal.pem");
        X509CertificateHolder good = loadPemCert(goodPath);
        X509CertificateHolder principal = loadPemCert(principalPath);
        PublicKey principalKey = AicCertificates.certificatePublicKey(principal);

        Aic aic = AicCertificates.parseAndValidateAic(good);
        check("aic-good agentId", "agent-7".equals(aic.agentId()));
        check("aic-good version 1", aic.version() == 1);
        check("aic-good capability", aic.capabilities().size() == 1
                && "tt".equals(aic.capabilities().get(0).schemeId())
                && "smart-device".equals(aic.capabilities().get(0).capabilityId()));
        check("aic-good DA verifies",
                DelegationAuthCrypto.verifyAic(aic, principalKey, AicCertificates.spkiDer(good)));

        X509CertificateHolder tampered = loadPemCert(vectors.resolve("aic-tampered.pem"));
        Aic tamperedAic = AicCertificates.parseAndValidateAic(tampered);
        check("aic-tampered DA rejected",
                !DelegationAuthCrypto.verifyAic(tamperedAic, principalKey,
                        AicCertificates.spkiDer(tampered)));

        X509CertificateHolder v2 = loadPemCert(vectors.resolve("aic-v2-good.pem"));
        Aic aicV2 = AicCertificates.parseAndValidateAic(v2);
        check("aic-v2 version 2", aicV2.version() == 2);
        check("aic-v2 DA verifies with agent SPKI",
                DelegationAuthCrypto.verifyAic(aicV2, principalKey, AicCertificates.spkiDer(v2)));
        check("aic-v2 DA rejected without agent SPKI",
                !DelegationAuthCrypto.verifyAic(aicV2, principalKey));
        X509CertificateHolder v2Tampered = loadPemCert(vectors.resolve("aic-v2-tampered.pem"));
        Aic aicV2T = AicCertificates.parseAndValidateAic(v2Tampered);
        check("aic-v2 tampered DA rejected",
                !DelegationAuthCrypto.verifyAic(aicV2T, principalKey,
                        AicCertificates.spkiDer(v2Tampered)));

        X509CertificateHolder crit = loadPemCert(vectors.resolve("aic-critical-good.pem"));
        Aic aicCrit = AicCertificates.parseAndValidateAic(crit);
        check("aic-critical DA verifies",
                DelegationAuthCrypto.verifyAic(aicCrit, principalKey,
                        AicCertificates.spkiDer(crit)));

        Aic raw = Aic.parse(Files.readAllBytes(vectors.resolve("aic.der")));
        AicValidator.validate(raw);
        check("raw aic.der parses/validates", "agent-7".equals(raw.agentId()));

        X509CertificateHolder pqc = loadPemCert(vectors.resolve("aic-mldsa.pem"));
        Aic pqcAic = AicCertificates.parseAndValidateAic(pqc);
        check("aic-mldsa AIC parses", "agent-mldsa".equals(pqcAic.agentId()) || pqcAic.agentId().length() > 0);
    }

    private static void testPqcCorpus(Path cross) throws Exception {
        ObjectMapper mapper = new ObjectMapper();
        JsonNode doc = mapper.readTree(cross.resolve("pqc-interop.json").toFile());
        check("pqc producer go", "go".equals(doc.get("producer").asText()));
        check("pqc alg ML-DSA-65", "ML-DSA-65".equals(doc.get("alg").asText()));
        byte[] caDer = b64(doc, "ca_cert_b64");
        byte[] leafDer = b64(doc, "leaf_cert_b64");
        byte[] csrDer = b64(doc, "csr_b64");
        byte[] caSpki = b64(doc, "ca_spki_b64");
        byte[] leafSpki = b64(doc, "leaf_spki_b64");

        X509CertificateHolder ca = new X509CertificateHolder(caDer);
        X509CertificateHolder leaf = new X509CertificateHolder(leafDer);
        check("pqc CA signature is ML-DSA-65",
                Oids.MLDSA65.equals(AicCertificates.certificateSignatureOid(ca)));
        check("pqc leaf signature is ML-DSA-65",
                Oids.MLDSA65.equals(AicCertificates.certificateSignatureOid(leaf)));
        check("pqc CA SPKI matches", java.util.Arrays.equals(caSpki, AicCertificates.spkiDer(ca)));
        check("pqc leaf SPKI matches", java.util.Arrays.equals(leafSpki, AicCertificates.spkiDer(leaf)));
        AicCertificates.checkSignatureFrom(leaf, ca);
        check("pqc ML-DSA-65 chain signature verifies", true);
        List<List<X509CertificateHolder>> chains = AicCertificates.verifyCertificateChain(
                leaf, List.of(), List.of(ca), Instant.parse(doc.get("now").asText()));
        check("pqc ML-DSA-65 chain verifies", chains.size() == 1 && chains.get(0).size() == 2);
        PKCS10CertificationRequest csr = CertificateRequests.parseAndVerify(csrDer);
        check("pqc ML-DSA-65 CSR verifies",
                java.util.Arrays.equals(leafSpki, csr.getSubjectPublicKeyInfo().getEncoded()));
    }

    private static void testCompositeCorpus(Path cross) throws Exception {
        ObjectMapper mapper = new ObjectMapper();
        JsonNode doc = mapper.readTree(cross.resolve("composite-interop.json").toFile());
        byte[] msg = Base64.getDecoder().decode(doc.get("message_b64").asText());
        int count = 0;
        Set<String> producers = new HashSet<>();
        for (JsonNode v : doc.get("vectors")) {
            count++;
            String producer = v.get("producer").asText();
            producers.add(producer);
            String alg = v.get("alg").asText();
            String oid = v.get("oid").asText();
            String bcAlg = alg.startsWith("id-") ? alg.substring(3) : alg;
            byte[] spki = Base64.getDecoder().decode(v.get("spki_b64").asText());
            byte[] sig = Base64.getDecoder().decode(v.get("sig_b64").asText());
            byte[] certDer = Base64.getDecoder().decode(v.get("cert_b64").asText());

            PublicKey pub = KeyFactory.getInstance(bcAlg, "BC")
                    .generatePublic(new X509EncodedKeySpec(spki));
            Signature verifier = Signature.getInstance(bcAlg, "BC");
            verifier.initVerify(pub);
            verifier.update(msg);
            check(producer + " " + alg + " signature verifies", verifier.verify(sig));

            byte[] bad = sig.clone();
            bad[bad.length - 1] ^= 1;
            Signature badVerifier = Signature.getInstance(bcAlg, "BC");
            badVerifier.initVerify(pub);
            badVerifier.update(msg);
            check(producer + " " + alg + " tampered rejected", !badVerifier.verify(bad));

            X509Certificate cert = (X509Certificate) CertificateFactory.getInstance("X.509", "BC")
                    .generateCertificate(new ByteArrayInputStream(certDer));
            check(producer + " " + alg + " cert OID",
                    oid.equals(cert.getSigAlgOID()));
            cert.verify(pub, "BC");
            check(producer + " " + alg + " cert signature verifies", true);
            check(producer + " " + alg + " cert SPKI",
                    java.util.Arrays.equals(spki, cert.getPublicKey().getEncoded()));
            KeyHash.Jwk jwk = KeyHash.publicKeyToJwk(spki);
            check(producer + " " + alg + " JWK AKP", "AKP".equals(jwk.kty) && bcAlg.equals(jwk.alg)
                    && java.util.Arrays.equals(spki, KeyHash.jwkToPublic(jwk).getEncoded()));
            check(producer + " " + alg + " cert JWK alg",
                    bcAlg.equals(CertJwk.algForPublicKey(pub)));
        }
        check("composite corpus has vectors", count > 0);
        check("composite corpus has go producer", producers.contains("go"));
        check("composite corpus has dotnet producer", producers.contains("dotnet"));
    }

    public static void main(String[] args) throws Exception {
        if (args.length < 2) {
            System.err.println("usage: AicSdkInterop <vectors-dir> <cross-language-dir>");
            System.exit(2);
        }
        if (Security.getProvider("BC") == null) {
            Security.addProvider(new BouncyCastleProvider());
        }
        testAicVectors(Path.of(args[0]));
        testPqcCorpus(Path.of(args[1]));
        testCompositeCorpus(Path.of(args[1]));
        System.out.println("AicSdkInterop: " + failures + " failure(s)");
        if (failures != 0) {
            System.exit(1);
        }
    }
}

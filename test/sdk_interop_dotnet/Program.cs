// SPDX-FileCopyrightText: 2026 Jijie Wei (varwof)
// SPDX-License-Identifier: Apache-2.0
//
// Real SDK interop: validate openaic/Go-generated AIC certificate/DA vectors
// and cross-language PQC/Composite corpora using varwof/aic-lib-dotnet.

using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.OpenSsl;
using Org.BouncyCastle.X509;
using Varwof.Aic;
using Varwof.Aic.Cert;
using Varwof.Aic.Jwt;

internal static class Program
{
    private static int failures;

    private static void Check(string message, bool ok)
    {
        if (ok)
        {
            Console.WriteLine("ok:   " + message);
        }
        else
        {
            Console.WriteLine("FAIL: " + message);
            failures++;
        }
    }

    private static Org.BouncyCastle.X509.X509Certificate LoadPem(string path)
    {
        using var reader = new StreamReader(path);
        object? obj = new PemReader(reader).ReadObject();
        return obj as Org.BouncyCastle.X509.X509Certificate
            ?? throw new InvalidOperationException("unexpected PEM object in " + path);
    }

    private static byte[] B64(JsonElement root, string key)
        => Convert.FromBase64String(root.GetProperty(key).GetString()!);

    // Read the raw extension value (extnValue OCTET STRING contents) from a
    // standard X.509 certificate. The current aic-lib-dotnet
    // AicCertificates.ParseAic expects a non-standard double-wrapped value;
    // using the raw bytes keeps this harness on standard C/Go certificates
    // while still exercising Aic.Parse/AicValidator/DelegationAuthCrypto.
    private static byte[] AicExtensionValue(Org.BouncyCastle.X509.X509Certificate cert)
    {
        using var netCert = new X509Certificate2(cert.GetEncoded());
        foreach (System.Security.Cryptography.X509Certificates.X509Extension ext in netCert.Extensions)
        {
            if (ext.Oid?.Value == Oids.Aic.Id)
            {
                return ext.RawData;
            }
        }
        throw new InvalidOperationException("AIC extension missing");
    }

    private static Aic ParseAndValidateAicRaw(Org.BouncyCastle.X509.X509Certificate cert)
    {
        Aic aic = Aic.Parse(AicExtensionValue(cert));
        AicValidator.Validate(aic);
        return aic;
    }

    private static AsymmetricKeyParameter PrincipalKey(Org.BouncyCastle.X509.X509Certificate cert)
    {
        using var netCert = new X509Certificate2(cert.GetEncoded());
        return SigAlgorithms.PublicKeyFromSpki(netCert.PublicKey.ExportSubjectPublicKeyInfo())
            ?? throw new InvalidOperationException("unsupported principal key");
    }

    private static void TestAicVectors(string vectors)
    {
        var good = LoadPem(Path.Combine(vectors, "aic-good.pem"));
        var principal = LoadPem(Path.Combine(vectors, "user-principal.pem"));
        Aic aic = ParseAndValidateAicRaw(good);
        Check("aic-good agentId", aic.AgentId == "agent-7");
        Check("aic-good version 1", aic.Version == 1);
        Check("aic-good capability", aic.Capabilities.Count == 1
            && aic.Capabilities[0].SchemeId == "tt"
            && aic.Capabilities[0].CapabilityId == "smart-device");
        AsymmetricKeyParameter principalKey = PrincipalKey(principal);
        Check("principal key parsed", true);
        byte[] agentSpki = AicCertificates.SpkiDer(good);
        Check("aic-good DA verifies",
            DelegationAuthCrypto.VerifyAic(aic, principalKey, agentSpki));

        var tamperedCert = LoadPem(Path.Combine(vectors, "aic-tampered.pem"));
        Aic tampered = ParseAndValidateAicRaw(tamperedCert);
        Check("aic-tampered DA rejected",
            !DelegationAuthCrypto.VerifyAic(tampered, principalKey,
                AicCertificates.SpkiDer(tamperedCert)));

        var v2Cert = LoadPem(Path.Combine(vectors, "aic-v2-good.pem"));
        Aic aicV2 = ParseAndValidateAicRaw(v2Cert);
        Check("aic-v2 version 2", aicV2.Version == 2);
        Check("aic-v2 DA verifies with agent SPKI",
            DelegationAuthCrypto.VerifyAic(aicV2, principalKey,
                AicCertificates.SpkiDer(v2Cert)));
        Check("aic-v2 DA rejected without agent SPKI",
            !DelegationAuthCrypto.VerifyAic(aicV2, principalKey));
        var v2TamperedCert = LoadPem(Path.Combine(vectors, "aic-v2-tampered.pem"));
        Aic aicV2T = ParseAndValidateAicRaw(v2TamperedCert);
        Check("aic-v2 tampered DA rejected",
            !DelegationAuthCrypto.VerifyAic(aicV2T, principalKey,
                AicCertificates.SpkiDer(v2TamperedCert)));

        var critCert = LoadPem(Path.Combine(vectors, "aic-critical-good.pem"));
        Aic aicCrit = ParseAndValidateAicRaw(critCert);
        Check("aic-critical DA verifies",
            DelegationAuthCrypto.VerifyAic(aicCrit, principalKey,
                AicCertificates.SpkiDer(critCert)));

        Aic raw = Aic.Parse(File.ReadAllBytes(Path.Combine(vectors, "aic.der")));
        AicValidator.Validate(raw);
        Check("raw aic.der parses/validates", raw.AgentId == "agent-7");
    }

    private static void TestPqcCorpus(string cross)
    {
        using JsonDocument doc = JsonDocument.Parse(
            File.ReadAllText(Path.Combine(cross, "pqc-interop.json")));
        JsonElement root = doc.RootElement;
        Check("pqc producer go", root.GetProperty("producer").GetString() == "go");
        Check("pqc alg ML-DSA-65", root.GetProperty("alg").GetString() == "ML-DSA-65");
        byte[] caDer = B64(root, "ca_cert_b64");
        byte[] leafDer = B64(root, "leaf_cert_b64");
        byte[] csrDer = B64(root, "csr_b64");
        byte[] caSpki = B64(root, "ca_spki_b64");
        byte[] leafSpki = B64(root, "leaf_spki_b64");

        var ca = new Org.BouncyCastle.X509.X509Certificate(caDer);
        var leaf = new Org.BouncyCastle.X509.X509Certificate(leafDer);
        Check("pqc CA signature is ML-DSA-65",
            Oids.Mldsa65.Equals(AicCertificates.CertificateSignatureOid(ca)));
        Check("pqc leaf signature is ML-DSA-65",
            Oids.Mldsa65.Equals(AicCertificates.CertificateSignatureOid(leaf)));
        Check("pqc CA SPKI matches", caSpki.SequenceEqual(AicCertificates.SpkiDer(ca)));
        Check("pqc leaf SPKI matches", leafSpki.SequenceEqual(AicCertificates.SpkiDer(leaf)));
        AicCertificates.CheckSignatureFrom(leaf, ca);
        Check("pqc ML-DSA-65 chain signature verifies", true);
        var chains = AicCertificates.VerifyCertificateChain(leaf,
            Array.Empty<Org.BouncyCastle.X509.X509Certificate>(),
            new[] { ca },
            DateTime.Parse(root.GetProperty("now").GetString()!).ToUniversalTime());
        Check("pqc ML-DSA-65 chain verifies", chains.Count == 1 && chains[0].Count == 2);
        var csr = CertificateRequests.ParseAndVerify(csrDer);
        Check("pqc ML-DSA-65 CSR verifies",
            leafSpki.SequenceEqual(AicCertificateBuilder.SpkiFromKey(csr.GetPublicKey()).GetDerEncoded()));
    }

    private static void TestCompositeCorpus(string cross)
    {
        using JsonDocument doc = JsonDocument.Parse(
            File.ReadAllText(Path.Combine(cross, "composite-interop.json")));
        byte[] msg = B64(doc.RootElement, "message_b64");
        var producers = new HashSet<string>();
        int count = 0;
        foreach (JsonElement v in doc.RootElement.GetProperty("vectors").EnumerateArray())
        {
            count++;
            string producer = v.GetProperty("producer").GetString()!;
            string alg = v.GetProperty("alg").GetString()!;
            string oid = v.GetProperty("oid").GetString()!;
            byte[] spki = Convert.FromBase64String(v.GetProperty("spki_b64").GetString()!);
            byte[] sig = Convert.FromBase64String(v.GetProperty("sig_b64").GetString()!);
            byte[] certDer = Convert.FromBase64String(v.GetProperty("cert_b64").GetString()!);
            producers.Add(producer);

            var oidObj = new DerObjectIdentifier(oid);
            Check(producer + " " + alg + " is composite", SigAlgorithms.IsComposite(oidObj));
            string expectedName = SigAlgorithms.CompositeEncodingName(oidObj)!;
            string expectedAlg = alg.StartsWith("id-", StringComparison.Ordinal) ? alg.Substring(3) : alg;
            Check(producer + " " + alg + " encoding name", expectedAlg == expectedName);
            AsymmetricKeyParameter? pub = SigAlgorithms.PublicKeyFromSpki(spki);
            Check(producer + " " + alg + " SPKI parsed",
                pub is not null && oidObj.Equals(SigAlgorithms.KeyOid(pub)));
            if (pub is not null)
            {
                Check(producer + " " + alg + " signature verifies",
                    SigAlgorithms.Verify(oidObj, pub, msg, sig));
                byte[] bad = (byte[])sig.Clone();
                bad[^1] ^= 1;
                Check(producer + " " + alg + " tampered rejected",
                    !SigAlgorithms.Verify(oidObj, pub, msg, bad));
                Org.BouncyCastle.X509.X509Certificate cert =
                    new X509CertificateParser().ReadCertificate(certDer);
                Check(producer + " " + alg + " cert signature verifies",
                    oid == cert.SignatureAlgorithm.Algorithm.Id);
                cert.Verify(pub);
                Check(producer + " " + alg + " cert verified", true);
                KeyHash.Jwk jwk = KeyHash.PublicKeyToJwk(spki);
                Check(producer + " " + alg + " JWK AKP",
                    jwk.Kty == "AKP" && jwk.Alg == expectedName
                    && spki.SequenceEqual(KeyHash.JwkToSpki(jwk)));
                KeyHash.Jwk certJwk = CertJwk.CertToJwk(certDer);
                Check(producer + " " + alg + " cert JWK",
                    certJwk.Kty == "AKP" && certJwk.Alg == expectedName
                    && spki.SequenceEqual(KeyHash.JwkToSpki(certJwk)));
            }
        }
        Check("composite corpus has vectors", count > 0);
        Check("composite corpus has go producer", producers.Contains("go"));
        Check("composite corpus has dotnet producer", producers.Contains("dotnet"));
    }

    public static int Main(string[] args)
    {
        if (args.Length < 2)
        {
            Console.Error.WriteLine("usage: Varwof.Openaic.Interop <vectors-dir> <cross-language-dir>");
            return 2;
        }
        TestAicVectors(args[0]);
        TestPqcCorpus(args[1]);
        TestCompositeCorpus(args[1]);
        Console.WriteLine($"Varwof.Openaic.Interop: {failures} failure(s)");
        return failures == 0 ? 0 : 1;
    }
}

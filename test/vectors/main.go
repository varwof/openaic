// SPDX-FileCopyrightText: 2026 Jijie Wei (varwof)
// SPDX-License-Identifier: Apache-2.0

// Command vectors generates the shared cross-consistency test vectors for
// openaic using github.com/varwof/types (pure stdlib, the normative AIC type
// definitions used by both the Go and C implementations):
//
//   out/user-principal.pem      principal cert (SPKI matches keyHash)
//   out/aic-good.pem            agent cert (self-signed) with valid AIC
//   out/aic-tampered.pem        same cert, DA signature corrupted
//   out/aic-spki-mismatch.pem   cert with keyHash mismatch vs user SPKI
//   out/aic.der                 raw AIC extension DER (the SEQUENCE value)
//
// The C side (test/aic_ext_test.c against the patched OpenSSL) must parse the
// same DER and reconstruct identical field values; the reverse direction is
// exercised by OpenSSL-emitted DER parsed back through types.ParseAIC.
package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"flag"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"time"

	pki "github.com/varwof/types"
)

func writePEM(path string, typ string, der []byte) error {
	return os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: der}), 0o600)
}

func selfSigned(key *ecdsa.PrivateKey, cn, realm string, extra []pkix.Extension) (*x509.Certificate, error) {
	tmpl := &x509.Certificate{
		SerialNumber:    big.NewInt(time.Now().UnixNano() % 1e9),
		Subject:         pkix.Name{CommonName: cn, Organization: []string{realm}},
		NotBefore:       time.Now().Add(-time.Hour),
		NotAfter:        time.Now().Add(30 * 24 * time.Hour),
		KeyUsage:        x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:     []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth},
		DNSNames:        []string{"localhost"},
		ExtraExtensions: extra,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, err
	}
	return x509.ParseCertificate(der)
}

// ── PQC certificate helpers (Go crypto/x509 has no ML-DSA support) ─────────

type certValidity struct {
	NotBefore time.Time
	NotAfter  time.Time
}

type tbsCertificate struct {
	Version              int `asn1:"optional,explicit,default:0,tag:0"`
	SerialNumber         *big.Int
	SignatureAlgorithm   pkix.AlgorithmIdentifier
	Issuer               asn1.RawValue
	Validity             certValidity
	Subject              asn1.RawValue
	SubjectPublicKeyInfo asn1.RawValue
	Extensions           []pkix.Extension `asn1:"optional,explicit,tag:3"`
}

type x509CertificateASN1 struct {
	TBSCertificate     asn1.RawValue
	SignatureAlgorithm pkix.AlgorithmIdentifier
	SignatureValue     asn1.BitString
}

func nameRaw(cn string) asn1.RawValue {
	rdn := pkix.RDNSequence{[]pkix.AttributeTypeAndValue{
		{Type: asn1.ObjectIdentifier{2, 5, 4, 3}, Value: cn},
	}}
	der, err := asn1.Marshal(rdn)
	if err != nil {
		fatal(err)
	}
	return asn1.RawValue{FullBytes: der}
}

// buildCert builds a minimal X.509 certificate with a raw
// SubjectPublicKeyInfo and a custom signature algorithm (ML-DSA or
// Composite ML-DSA). Go's crypto/x509 cannot marshal these public keys or
// sign with them, so the DER is assembled with encoding/asn1.
func buildCert(spkiDER []byte, issuerCN, subjectCN string,
	sigOID asn1.ObjectIdentifier, sign func([]byte) ([]byte, error),
	extensions []pkix.Extension) ([]byte, error) {
	now := time.Now().UTC().Round(time.Second)
	tbs := tbsCertificate{
		Version:              2,
		SerialNumber:         big.NewInt(time.Now().UnixNano()%1e9 + 1),
		SignatureAlgorithm:   pkix.AlgorithmIdentifier{Algorithm: sigOID},
		Issuer:               nameRaw(issuerCN),
		Validity:             certValidity{NotBefore: now.Add(-time.Hour), NotAfter: now.Add(30 * 24 * time.Hour)},
		Subject:              nameRaw(subjectCN),
		SubjectPublicKeyInfo: asn1.RawValue{FullBytes: spkiDER},
		Extensions:           extensions,
	}
	tbsDER, err := asn1.Marshal(tbs)
	if err != nil {
		return nil, err
	}
	sig, err := sign(tbsDER)
	if err != nil {
		return nil, err
	}
	outer := x509CertificateASN1{
		TBSCertificate:     asn1.RawValue{FullBytes: tbsDER},
		SignatureAlgorithm: pkix.AlgorithmIdentifier{Algorithm: sigOID},
		SignatureValue:     asn1.BitString{Bytes: sig, BitLength: len(sig) * 8},
	}
	return asn1.Marshal(outer)
}

func buildSelfSignedCert(spkiDER []byte, cn string, sigOID asn1.ObjectIdentifier,
	sign func([]byte) ([]byte, error)) ([]byte, error) {
	return buildCert(spkiDER, cn, cn, sigOID, sign, nil)
}

// delegationTBS mirrors the exact TBS the CA verifies (types.DelegationAuthTBS
// field order + tags), so signatures produced here verify on both sides.
// daVersion is 1 (legacy, no binding) or 2 (with AgentKeyBinding over the
// agent SPKI, types v0.6.0).
func delegationTBS(cfg pki.AIC, da *pki.DelegationAuthorization, daVersion int, agentSPKI []byte) ([]byte, error) {
	pu := cfg.PrincipalUid
	tbs := pki.DelegationAuthTBS{
		Version: daVersion,
		AgentId:  cfg.AgentId,
		PrincipalUid: pki.PrincipalUid{
			Version:    pu.Version,
			Realm:      pu.Realm,
			Identifier: pu.Identifier,
			KeyHash:    pu.KeyHash,
			HashAlgo:   pki.AlgorithmIdentifier{Algorithm: pu.HashAlgo.Algorithm},
		},
		Reason:                   pki.Reason{ReasonCode: da.Reason.ReasonCode, Description: da.Reason.Description},
		Capabilities:             cfg.Capabilities,
		DelegationMode:           pki.DelegationMode(cfg.DelegationMode),
		AuthorizationConstraints: cfg.AuthorizationConstraints,
		RequestedLifetime:        da.RequestedLifetime,
		Timestamp:                da.Timestamp,
		Nonce:                    da.Nonce,
	}
	if daVersion == pki.DAVersion2 {
		akb, err := pki.MakeAgentKeyBinding(nil, agentSPKI)
		if err != nil {
			return nil, err
		}
		tbs.AgentKeyBinding = akb
	}
	return asn1.Marshal(tbs)
}

func fatal(err error) {
	fmt.Fprintln(os.Stderr, err)
	os.Exit(1)
}

func main() {
	outDir := flag.String("out", "out/", "output directory for vectors")
	flag.Parse()
	if err := os.MkdirAll(*outDir, 0o700); err != nil {
		fatal(err)
	}

	userKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		fatal(err)
	}
	userCert, err := selfSigned(userKey, "alice", "acme", nil)
	if err != nil {
		fatal(err)
	}
	if err := writePEM(filepath.Join(*outDir, "user-principal.pem"), "CERTIFICATE", userCert.Raw); err != nil {
		fatal(err)
	}

	pu := pki.MakePrincipalUidFromCert("acme", "alice", userCert)

	agentKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		fatal(err)
	}

	nonce := make([]byte, 32)
	if _, err := rand.Read(nonce); err != nil {
		fatal(err)
	}
	now := time.Now().UTC().Round(time.Second)

	mkAIC := func() (pki.AIC, *pki.DelegationAuthorization) {
		da := &pki.DelegationAuthorization{
			Reason:             pki.Reason{ReasonCode: "maintenance", Description: "scheduled maintenance window"},
			RequestedLifetime:  3600,
			Timestamp:          now,
			Nonce:              nonce,
			SignatureAlgorithm: pki.AlgorithmIdentifier{Algorithm: pki.OIDSigECDSAWithSHA256},
		}
		cfg := pki.AIC{
			Version:        1,
			AgentId:        "agent-7",
			PrincipalUid:   pu,
			DelegationMode: pki.DelegationMode(0), /* authorized */
			Capabilities: []pki.Capability{
				{SchemeId: "tt", CapabilityId: "smart-device", Parameters: []byte(`{"level":2}`)},
			},
			AuthorizationConstraints: []pki.Capability{
				{SchemeId: "constraint", CapabilityId: "max-concurrent", Parameters: []byte(`{"max":3}`)},
			},
			DelegationAuthorization: *da,
		}
		return cfg, da
	}

	buildCertWithAICEx := func(cfg pki.AIC, da *pki.DelegationAuthorization, corruptSig bool, key *ecdsa.PrivateKey, daVersion int, critical bool) (*x509.Certificate, []byte) {
		var agentSPKI []byte
		if daVersion == pki.DAVersion2 {
			// DA v2 binds the delegation to the certified agent key's SPKI.
			s, err := x509.MarshalPKIXPublicKey(key.Public())
			if err != nil {
				fatal(err)
			}
			agentSPKI = s
		}
		tbs, err := delegationTBS(cfg, da, daVersion, agentSPKI)
		if err != nil {
			fatal(err)
		}
		digest := sha256.Sum256(tbs)
		sig, err := ecdsa.SignASN1(rand.Reader, userKey, digest[:])
		if err != nil {
			fatal(err)
		}
		if corruptSig {
			sig[len(sig)-1] ^= 0x01
		}
		da.SignatureValue = sig
		cfg.DelegationAuthorization.SignatureValue = sig

		// Validate before emitting (spec constraints).
		if err := pki.ValidateAIC(&cfg); err != nil {
			fatal(fmt.Errorf("validate AIC: %w", err))
		}
		aicDER, err := asn1.Marshal(cfg)
		if err != nil {
			fatal(err)
		}
		cert, err := selfSigned(key, "agent-7", "acme",
			[]pkix.Extension{{Id: pki.OIDAIC, Critical: critical, Value: aicDER}})
		if err != nil {
			fatal(err)
		}
		return cert, aicDER
	}
	buildCertWithAIC := func(cfg pki.AIC, da *pki.DelegationAuthorization, corruptSig bool, key *ecdsa.PrivateKey, daVersion int) (*x509.Certificate, []byte) {
		return buildCertWithAICEx(cfg, da, corruptSig, key, daVersion, false)
	}

	cfgGood, daGood := mkAIC()
	certGood, aicDER := buildCertWithAIC(cfgGood, daGood, false, agentKey, pki.DAVersion1)
	if err := writePEM(filepath.Join(*outDir, "aic-good.pem"), "CERTIFICATE", certGood.Raw); err != nil {
		fatal(err)
	}
	agentKeyDER, err := x509.MarshalPKCS8PrivateKey(agentKey)
	if err != nil {
		fatal(err)
	}
	if err := writePEM(filepath.Join(*outDir, "aic-good-key.pem"), "PRIVATE KEY", agentKeyDER); err != nil {
		fatal(err)
	}
	if err := os.WriteFile(filepath.Join(*outDir, "aic.der"), aicDER, 0o600); err != nil {
		fatal(err)
	}

	cfgT, daT := mkAIC()
	certT, _ := buildCertWithAIC(cfgT, daT, true, agentKey, pki.DAVersion1)
	if err := writePEM(filepath.Join(*outDir, "aic-tampered.pem"), "CERTIFICATE", certT.Raw); err != nil {
		fatal(err)
	}

	mismatchKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		fatal(err)
	}
	mismatchCert, err := selfSigned(mismatchKey, "mallory", "acme", nil)
	if err != nil {
		fatal(err)
	}
	cfgBad, daBad := mkAIC()
	cfgBad.PrincipalUid = pki.MakePrincipalUidFromCert("acme", "mallory", mismatchCert)
	certBad, _ := buildCertWithAIC(cfgBad, daBad, false, agentKey, pki.DAVersion1)
	if err := writePEM(filepath.Join(*outDir, "aic-spki-mismatch.pem"), "CERTIFICATE", certBad.Raw); err != nil {
		fatal(err)
	}

	/* ── DA version 2 (types v0.6.0 AgentKeyBinding) ─────────────────────── */

	// v2 good: AIC version 2, DA signed over the v2 TBS with the
	// AgentKeyBinding of the certified agent key. Must verify.
	cfgV2, daV2 := mkAIC()
	cfgV2.Version = pki.DAVersion2
	certV2, _ := buildCertWithAIC(cfgV2, daV2, false, agentKey, pki.DAVersion2)
	if err := writePEM(filepath.Join(*outDir, "aic-v2-good.pem"), "CERTIFICATE", certV2.Raw); err != nil {
		fatal(err)
	}

	// v2 tampered: same, DA signature corrupted. Must be rejected.
	cfgV2T, daV2T := mkAIC()
	cfgV2T.Version = pki.DAVersion2
	certV2T, _ := buildCertWithAIC(cfgV2T, daV2T, true, agentKey, pki.DAVersion2)
	if err := writePEM(filepath.Join(*outDir, "aic-v2-tampered.pem"), "CERTIFICATE", certV2T.Raw); err != nil {
		fatal(err)
	}

	// v2 agent-key-swap: the DA is bound to agentKey's SPKI but the
	// certificate carries a *different* agent key (swapKey). The binding must
	// catch the swap and the C side must reject it (fail-closed).
	swapKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		fatal(err)
	}
	cfgV2S, daV2S := mkAIC()
	cfgV2S.Version = pki.DAVersion2
	spkiBound, err := x509.MarshalPKIXPublicKey(agentKey.Public())
	if err != nil {
		fatal(err)
	}
	tbsS, err := delegationTBS(cfgV2S, daV2S, pki.DAVersion2, spkiBound)
	if err != nil {
		fatal(err)
	}
	digestS := sha256.Sum256(tbsS)
	sigS, err := ecdsa.SignASN1(rand.Reader, userKey, digestS[:])
	if err != nil {
		fatal(err)
	}
	daV2S.SignatureValue = sigS
	cfgV2S.DelegationAuthorization.SignatureValue = sigS
	if err := pki.ValidateAIC(&cfgV2S); err != nil {
		fatal(fmt.Errorf("validate AIC (swap): %w", err))
	}
	aicDERs, err := asn1.Marshal(cfgV2S)
	if err != nil {
		fatal(err)
	}
	certSwap, err := selfSigned(swapKey, "agent-7", "acme",
		[]pkix.Extension{{Id: pki.OIDAIC, Critical: false, Value: aicDERs}})
	if err != nil {
		fatal(err)
	}
	if err := writePEM(filepath.Join(*outDir, "aic-v2-swap.pem"), "CERTIFICATE", certSwap.Raw); err != nil {
		fatal(err)
	}

	// critical AIC (verification path must accept valid critical AIC).
	cfgCrit, daCrit := mkAIC()
	certCrit, _ := buildCertWithAICEx(cfgCrit, daCrit, false, agentKey, pki.DAVersion1, true)
	if err := writePEM(filepath.Join(*outDir, "aic-critical-good.pem"), "CERTIFICATE", certCrit.Raw); err != nil {
		fatal(err)
	}
	cfgCritBad, daCritBad := mkAIC()
	certCritBad, _ := buildCertWithAICEx(cfgCritBad, daCritBad, true, agentKey, pki.DAVersion1, true)
	if err := writePEM(filepath.Join(*outDir, "aic-critical-tampered.pem"), "CERTIFICATE", certCritBad.Raw); err != nil {
		fatal(err)
	}



	/* ── PQC vectors: pure ML-DSA and Composite ML-DSA ───────────────────── */

	noncePQC := make([]byte, 32)
	if _, err := rand.Read(noncePQC); err != nil {
		fatal(err)
	}
	nowPQC := time.Now().UTC().Round(time.Second)
	agentPQC, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		fatal(err)
	}

	mkPQCAIC := func(pu pki.PrincipalUid, sigAlg pki.AlgorithmIdentifier) (pki.AIC, *pki.DelegationAuthorization) {
		da := &pki.DelegationAuthorization{
			Reason:             pki.Reason{ReasonCode: "maintenance", Description: "scheduled maintenance window"},
			RequestedLifetime:  3600,
			Timestamp:          nowPQC,
			Nonce:              noncePQC,
			SignatureAlgorithm: sigAlg,
		}
		cfg := pki.AIC{
			Version:        1,
			AgentId:        "agent-pqc",
			PrincipalUid:   pu,
			DelegationMode: pki.DelegationMode(0),
			Capabilities: []pki.Capability{
				{SchemeId: "tt", CapabilityId: "smart-device", Parameters: []byte(`{"level":2}`)},
			},
			AuthorizationConstraints: []pki.Capability{
				{SchemeId: "constraint", CapabilityId: "max-concurrent", Parameters: []byte(`{"max":3}`)},
			},
			DelegationAuthorization: *da,
		}
		return cfg, da
	}

	writeAgentCert := func(cfg pki.AIC, filename string) {
		aicDER, err := asn1.Marshal(cfg)
		if err != nil {
			fatal(err)
		}
		cert, err := selfSigned(agentPQC, "agent-pqc", "acme",
			[]pkix.Extension{{Id: pki.OIDAIC, Critical: false, Value: aicDER}})
		if err != nil {
			fatal(err)
		}
		if err := writePEM(filepath.Join(*outDir, filename), "CERTIFICATE", cert.Raw); err != nil {
			fatal(err)
		}
	}

	writePQCCase := func(label string, spkiDER []byte, sigAlg asn1.ObjectIdentifier,
		sign func([]byte) ([]byte, error), paramsPresent bool, wrongAlg bool) {
		certDER, err := buildSelfSignedCert(spkiDER, "alice-"+label, sigAlg, sign)
		if err != nil {
			fatal(fmt.Errorf("build principal cert %s: %w", label, err))
		}
		if err := writePEM(filepath.Join(*outDir, "user-principal-"+label+".pem"), "CERTIFICATE", certDER); err != nil {
			fatal(err)
		}
		h := sha256.Sum256(spkiDER)
		pu := pki.PrincipalUid{
			Version:    1,
			Realm:      "acme",
			Identifier: "alice",
			KeyHash:    h[:],
			HashAlgo:   pki.AlgorithmIdentifier{Algorithm: pki.OIDSHA256},
		}
		alg := pki.AlgorithmIdentifier{Algorithm: sigAlg}
		if paramsPresent {
			alg.Parameters = asn1.NullRawValue
		}
		if wrongAlg {
			// DA declares ML-DSA-44 while the principal key/signature is ML-DSA-65.
			alg.Algorithm = pki.OIDSigMLDSA44
		}
		cfg, da := mkPQCAIC(pu, alg)
		tbs, err := delegationTBS(cfg, da, pki.DAVersion1, nil)
		if err != nil {
			fatal(err)
		}
		sig, err := sign(tbs)
		if err != nil {
			fatal(fmt.Errorf("sign DA %s: %w", label, err))
		}
		da.SignatureValue = sig
		cfg.DelegationAuthorization.SignatureValue = sig
		if !paramsPresent && !wrongAlg {
			if err := pki.ValidateAIC(&cfg); err != nil {
				fatal(fmt.Errorf("validate AIC %s: %w", label, err))
			}
		}
		writeAgentCert(cfg, "aic-"+label+".pem")

		if !paramsPresent && !wrongAlg {
			tampered := append([]byte(nil), sig...)
			tampered[len(tampered)-1] ^= 0x01
			daT := *da
			daT.SignatureValue = tampered
			cfgT := cfg
			cfgT.DelegationAuthorization = daT
			writeAgentCert(cfgT, "aic-"+label+"-tampered.pem")
		}
	}

	// Pure ML-DSA-44/65/87 principals.
	mldsaCases := []struct {
		alg, label string
		oid        asn1.ObjectIdentifier
		seedByte   byte
	}{
		{"ML-DSA-44", "mldsa44", pki.OIDSigMLDSA44, 0x41},
		{"ML-DSA-65", "mldsa", pki.OIDSigMLDSA65, 0x42},
		{"ML-DSA-87", "mldsa87", pki.OIDSigMLDSA87, 0x43},
	}
	for _, mc := range mldsaCases {
		seed := make([]byte, 32)
		for i := range seed {
			seed[i] = mc.seedByte
		}
		signer, err := pki.MLDSANewKeyFromSeed(mc.alg, seed)
		if err != nil {
			fatal(err)
		}
		spki, err := pki.MarshalMLDSAPublicKeySPKI(signer.Public())
		if err != nil {
			fatal(err)
		}
		writePQCCase(mc.label, spki, mc.oid,
			func(msg []byte) ([]byte, error) {
				return pki.MLDSASign(mc.alg, signer, msg)
			}, false, false)
		if mc.alg == "ML-DSA-65" {
			signFn := func(msg []byte) ([]byte, error) {
				return pki.MLDSASign(mc.alg, signer, msg)
			}
			writePQCCase("mldsa-params", spki, mc.oid, signFn, true, false)
			writePQCCase("mldsa-wrongalg", spki, mc.oid, signFn, false, true)
			caExtensions := []pkix.Extension{{
				Id:       asn1.ObjectIdentifier{2, 5, 29, 19},
				Critical: true,
				Value:    []byte{0x30, 0x03, 0x01, 0x01, 0xff},
			}}
			caDER, err := buildCert(spki, "PQC-MLDSA-CA", "PQC-MLDSA-CA", mc.oid, signFn, caExtensions)
			if err != nil {
				fatal(err)
			}
			if err := writePEM(filepath.Join(*outDir, "ca-mldsa.pem"), "CERTIFICATE", caDER); err != nil {
				fatal(err)
			}
			leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
			if err != nil {
				fatal(err)
			}
			leafSPKI, err := x509.MarshalPKIXPublicKey(leafKey.Public())
			if err != nil {
				fatal(err)
			}
			leafDER, err := buildCert(leafSPKI, "PQC-MLDSA-CA", "leaf-mldsa", mc.oid, signFn, nil)
			if err != nil {
				fatal(err)
			}
			if err := writePEM(filepath.Join(*outDir, "leaf-mldsa.pem"), "CERTIFICATE", leafDER); err != nil {
				fatal(err)
			}
			leafBad := append([]byte(nil), leafDER...)
			leafBad[len(leafBad)-1] ^= 0x01
			if err := writePEM(filepath.Join(*outDir, "leaf-mldsa-tampered.pem"), "CERTIFICATE", leafBad); err != nil {
				fatal(err)
			}

			// AIC -03 RequirePQC positive vector: ML-DSA principal cert,
			// ML-DSA agent key, ML-DSA-signed agent cert, ML-DSA DA.
			agentSeed := make([]byte, 32)
			for i := range agentSeed {
				agentSeed[i] = 0x44
			}
			agentSigner, err := pki.MLDSANewKeyFromSeed("ML-DSA-65", agentSeed)
			if err != nil {
				fatal(err)
			}
			agentSPKI, err := pki.MarshalMLDSAPublicKeySPKI(agentSigner.Public())
			if err != nil {
				fatal(err)
			}
			h := sha256.Sum256(spki)
			puPQC := pki.PrincipalUid{
				Version:    1,
				Realm:      "acme",
				Identifier: "alice",
				KeyHash:    h[:],
				HashAlgo:   pki.AlgorithmIdentifier{Algorithm: pki.OIDSHA256},
			}
			cfgPQC, daPQC := mkPQCAIC(puPQC, pki.AlgorithmIdentifier{Algorithm: pki.OIDSigMLDSA65})
			tbsPQC, err := delegationTBS(cfgPQC, daPQC, pki.DAVersion1, nil)
			if err != nil {
				fatal(err)
			}
			sigPQC, err := signFn(tbsPQC)
			if err != nil {
				fatal(err)
			}
			daPQC.SignatureValue = sigPQC
			cfgPQC.DelegationAuthorization.SignatureValue = sigPQC
			if err := pki.ValidateAIC(&cfgPQC); err != nil {
				fatal(fmt.Errorf("validate RequirePQC AIC: %w", err))
			}
			aicPQCDER, err := asn1.Marshal(cfgPQC)
			if err != nil {
				fatal(err)
			}
			certPQCDER, err := buildCert(agentSPKI, "PQC-MLDSA-CA", "agent-pqc-requirepqc",
				pki.OIDSigMLDSA65, signFn,
				[]pkix.Extension{{Id: pki.OIDAIC, Critical: false, Value: aicPQCDER}})
			if err != nil {
				fatal(err)
			}
			if err := writePEM(filepath.Join(*outDir, "aic-mldsa-requirepqc.pem"), "CERTIFICATE", certPQCDER); err != nil {
				fatal(err)
			}
		}
	}

	// Composite ML-DSA principal vectors covering each traditional component.
	compositeCases := []string{
		"id-MLDSA44-Ed25519-SHA512",
		"id-MLDSA65-Ed25519-SHA512",
		"id-MLDSA44-ECDSA-P256-SHA256",
		"id-MLDSA65-ECDSA-P256-SHA512",
		"id-MLDSA65-ECDSA-P384-SHA512",
		"id-MLDSA87-ECDSA-P384-SHA512",
		"id-MLDSA87-ECDSA-P521-SHA512",
		"id-MLDSA87-Ed448-SHAKE256",
		"id-MLDSA44-RSA2048-PSS-SHA256",
		"id-MLDSA65-RSA3072-PSS-SHA512",
		"id-MLDSA65-RSA4096-PSS-SHA512",
		"id-MLDSA87-RSA3072-PSS-SHA512",
		"id-MLDSA87-RSA4096-PSS-SHA512",
		"id-MLDSA44-RSA2048-PKCS15-SHA256",
		"id-MLDSA65-RSA3072-PKCS15-SHA512",
		"id-MLDSA65-RSA4096-PKCS15-SHA512",
	}
	for _, name := range compositeCases {
		key, err := pki.GenerateCompositeMLDSAKey(name)
		if err != nil {
			fatal(err)
		}
		oid, ok := pki.CompositeMLDSAOIDFromName(name)
		if !ok {
			fatal(fmt.Errorf("unknown composite algorithm %s", name))
		}
		spki, err := pki.MarshalCompositeMLDSAPublicKeySPKI(key.Public())
		if err != nil {
			fatal(err)
		}
		label := strings.ReplaceAll(name, "id-", "comp-")
		signFn := func(msg []byte) ([]byte, error) {
			return pki.CompositeMLDSASign(key, msg)
		}
		writePQCCase(label, spki, oid, signFn, false, false)
		if name == "id-MLDSA44-Ed25519-SHA512" {
			writePQCCase(label+"-params", spki, oid, signFn, true, false)
			// CA + leaf chain signed by the composite CA key (tests OpenSSL
			// X509_verify_cert support for Composite ML-DSA signatures).
			caExtensions := []pkix.Extension{{
				Id:       asn1.ObjectIdentifier{2, 5, 29, 19},
				Critical: true,
				Value:    []byte{0x30, 0x03, 0x01, 0x01, 0xff}, // BasicConstraints CA:TRUE
			}}
			caDER, err := buildCert(spki, "PQC-CA", "PQC-CA", oid, signFn, caExtensions)
			if err != nil {
				fatal(err)
			}
			if err := writePEM(filepath.Join(*outDir, "ca-comp-MLDSA44-Ed25519-SHA512.pem"), "CERTIFICATE", caDER); err != nil {
				fatal(err)
			}
			leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
			if err != nil {
				fatal(err)
			}
			leafSPKI, err := x509.MarshalPKIXPublicKey(leafKey.Public())
			if err != nil {
				fatal(err)
			}
			leafDER, err := buildCert(leafSPKI, "PQC-CA", "leaf-comp", oid, signFn, nil)
			if err != nil {
				fatal(err)
			}
			if err := writePEM(filepath.Join(*outDir, "leaf-comp-MLDSA44-Ed25519-SHA512.pem"), "CERTIFICATE", leafDER); err != nil {
				fatal(err)
			}
			// Tampered leaf signature must be rejected by chain verification.
			leafBad := append([]byte(nil), leafDER...)
			leafBad[len(leafBad)-1] ^= 0x01
			if err := writePEM(filepath.Join(*outDir, "leaf-comp-MLDSA44-Ed25519-SHA512-tampered.pem"), "CERTIFICATE", leafBad); err != nil {
				fatal(err)
			}
		}
	}

	// Copy static fixtures (the two brainpool Composite ML-DSA vectors,
	// generated with BouncyCastle because Go/CIRCL lacks brainpool, and the
	// Go-core-generated ML-DSA TSA response for the PKCS7/TS regression test).
	if matches, err := filepath.Glob("fixtures/*.pem"); err == nil {
		for _, src := range matches {
			data, err := os.ReadFile(src)
			if err != nil {
				fatal(err)
			}
			dst := filepath.Join(*outDir, filepath.Base(src))
			if err := os.WriteFile(dst, data, 0o600); err != nil {
				fatal(err)
			}
		}
	}
	if tsaFiles, err := filepath.Glob("fixtures/pqc-ts/*"); err == nil && len(tsaFiles) > 0 {
		tsaOut := filepath.Join(*outDir, "pqc-ts")
		if err := os.MkdirAll(tsaOut, 0o700); err != nil {
			fatal(err)
		}
		for _, src := range tsaFiles {
			data, err := os.ReadFile(src)
			if err != nil {
				fatal(err)
			}
			if err := os.WriteFile(filepath.Join(tsaOut, filepath.Base(src)), data, 0o600); err != nil {
				fatal(err)
			}
		}
	}

	fmt.Printf("vectors written to %s (good/tampered/spki-mismatch/user + v2 + PQC)\n", *outDir)
}

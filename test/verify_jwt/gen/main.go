// Mints AIC-JWT test tokens with Go's crypto packages for the C verifier
// (openaic-tool verify-jwt) to check against.  Emits, per case:
//
//	out/<name>.jwt, out/<name>.pub.pem
//
// Tokens carry the full outer-claim shape the reference (aicjwt) requires:
// typical aic+jwt JOSE header, iss/sub/aud/iat/nbf/exp/jti/cnf.jkt and the
// aic claim (ver=1, principal, capabilities).
package main

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	pki "github.com/varwof/types"
)

func b64u(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

type header struct {
	Typ string `json:"typ"`
	Alg string `json:"alg"`
	Kid string `json:"kid"`
}

type principal struct {
	Realm   string `json:"realm"`
	ID      string `json:"id"`
	KeyHash string `json:"key_hash"`
	HashAlg string `json:"hash_alg"`
}

type aicClaim struct {
	Ver            int               `json:"ver"`
	Principal      principal         `json:"principal"`
	DelegationMode string            `json:"delegation_mode"`
	Capabilities   []json.RawMessage `json:"capabilities"`
	Constraints    []json.RawMessage `json:"constraints"`
	ChainDepth     int               `json:"chain_depth,omitempty"`
	MaxDepth       int               `json:"max_depth,omitempty"`
}

type statusClaim struct {
	Idx int    `json:"idx"`
	URI string `json:"uri"`
}

type cnfClaim struct {
	Jkt string `json:"jkt"`
}

type payload struct {
	Iss string   `json:"iss"`
	Sub string   `json:"sub"`
	Aud string   `json:"aud"`
	Iat int64    `json:"iat"`
	Nbf int64    `json:"nbf"`
	Exp int64    `json:"exp"`
	Jti string   `json:"jti"`
	Cnf    cnfClaim     `json:"cnf"`
	Aic    aicClaim     `json:"aic"`
	Status *statusClaim `json:"status,omitempty"`
}

type pair struct {
	name   string
	signer crypto.Signer
	pub    any
	alg    string
}

func mint(dir, name, iss, aud string, key crypto.Signer, pub any, alg string,
	iatOffset, nbfOffset, expOffset time.Duration) error {
	return mintWithHeader(dir, name, iss, aud, key, pub, alg, alg,
		iatOffset, nbfOffset, expOffset)
}

func mintWithHeader(dir, name, iss, aud string, key crypto.Signer, pub any,
	headerAlg, signAlg string, iatOffset, nbfOffset, expOffset time.Duration) error {
	pkix, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return err
	}
	pubPEM := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pkix})
	if err := os.WriteFile(filepath.Join(dir, name+".pub.pem"), pubPEM, 0o600); err != nil {
		return err
	}

	now := time.Now().Unix()
	jkt := sha256.Sum256(pkix)
	cap := json.RawMessage(`{"scheme":"std/database-v1","id":"documents:select:*"}`)
	p := payload{
		Iss: iss, Sub: "agent-1", Aud: aud,
		Iat: now + int64(iatOffset.Seconds()), Nbf: now + int64(nbfOffset.Seconds()),
		Exp: now + int64(expOffset.Seconds()), Jti: "jti-" + name,
		Cnf: cnfClaim{Jkt: b64u(jkt[:])},
		Aic: aicClaim{
			Ver: 1, Principal: principal{Realm: "acme", ID: "alice", KeyHash: b64u(jkt[:]), HashAlg: "sha-256"},
			DelegationMode: "authorized",
			Capabilities:   []json.RawMessage{cap},
			Constraints:    []json.RawMessage{},
		},
	}
	hb, _ := json.Marshal(header{Typ: "aic+jwt", Alg: headerAlg, Kid: "k-" + name})
	pb, _ := json.Marshal(p)
	input := b64u(hb) + "." + b64u(pb)

	var sig []byte
	switch signAlg {
	case "ES256":
		sk := key.(*ecdsa.PrivateKey)
		digest := sha256.Sum256([]byte(input))
		r, s, err := ecdsa.Sign(rand.Reader, sk, digest[:])
		if err != nil {
			return err
		}
		sig = make([]byte, 64)
		r.FillBytes(sig[:32])
		s.FillBytes(sig[32:])
	case "EdDSA", "Ed25519":
		v, _ := key.(ed25519.PrivateKey).Sign(rand.Reader, []byte(input), crypto.Hash(0))
		sig = v
	case "PS256":
		sk := key.(*rsa.PrivateKey)
		digest := sha256.Sum256([]byte(input))
		sig, err = rsa.SignPSS(rand.Reader, sk, crypto.SHA256, digest[:],
			&rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash})
		if err != nil {
			return err
		}
	default:
		return fmt.Errorf("unhandled alg %s", signAlg)
	}

	token := input + "." + b64u(sig)
	return os.WriteFile(filepath.Join(dir, name+".jwt"), []byte(token+"\n"), 0o600)
}

func main() {
	out := flag.String("out", "out", "output directory")
	flag.Parse()
	if err := os.MkdirAll(*out, 0o755); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}

	pairs := []pair{}
	es, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	for _, n := range []string{"good", "expired", "badiss"} {
		pairs = append(pairs, pair{n, es, &es.PublicKey, "ES256"})
	}

	edPub, edPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	pairs = append(pairs, pair{"ed", edPriv, edPub, "EdDSA"})
	pairs = append(pairs, pair{"ed25519", edPriv, edPub, "Ed25519"})

	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	pairs = append(pairs, pair{"rsa", rsaKey, &rsaKey.PublicKey, "PS256"})

	// Regression tokens: EC keys/signatures must not be accepted under RSA
	// JWS algorithm names (algorithm confusion).
	for _, headerAlg := range []string{"RS256", "PS256", "PS384", "PS512"} {
		name := "ec-" + strings.ToLower(headerAlg)
		if err := mintWithHeader(*out, name, "https://issuer.example", "service-a",
			es, &es.PublicKey, headerAlg, "ES256",
			-60*time.Second, -30*time.Second, 3600*time.Second); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
	}

	for _, p := range pairs {
		iss := "https://issuer.example"
		aud := "service-a"
		iat, nbf, exp := -60*time.Second, -30*time.Second, 3600*time.Second
		switch p.name {
		case "expired":
			iat, nbf, exp = -10*time.Minute, -9*time.Minute, -30*time.Second
		case "badiss":
			iss = "https://other.example"
		}
		if err := mint(*out, p.name, iss, aud, p.signer, p.pub, p.alg, iat, nbf, exp); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
	}

	// A token whose nbf lies in the future (a "not yet valid" window).
	nbPub, nbPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	if err := mintWithNbf(*out, "notyet", "https://issuer.example", "service-a",
		nbPriv, nbPub, "EdDSA", 3600*time.Second, 7200*time.Second); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}

	if err := mintDuplicateKey(*out, "dupkey", es); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}

	for _, alg := range []string{"ML-DSA-44", "ML-DSA-65", "ML-DSA-87"} {
		name := "mldsa" + strings.TrimPrefix(alg, "ML-DSA-")
		if err := mintMLDSA(*out, name, "https://issuer.example", "service-a", alg); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
	}
	extras := []struct {
		name  string
		build func(*payload)
	}{
		{"constraint-ok", func(p *payload) {
			p.Aic.Constraints = []json.RawMessage{json.RawMessage(`{"scheme":"varwof/constraint-v1","id":"max-concurrent","params":{"max":2}}`)}
		}},
		{"constraint-unknown", func(p *payload) {
			p.Aic.Constraints = []json.RawMessage{json.RawMessage(`{"scheme":"varwof/constraint-v1","id":"mystery","params":{}}`)}
		}},
		{"constraint-cidr", func(p *payload) {
			p.Aic.Constraints = []json.RawMessage{json.RawMessage(`{"scheme":"varwof/constraint-v1","id":"allowed-cidr","params":["192.0.2.0/24"]}`)}
		}},
		{"depth", func(p *payload) { p.Aic.MaxDepth = 2 }},
		{"chain-depth", func(p *payload) { p.Aic.ChainDepth = 1 }},
		{"status", func(p *payload) {
			p.Status = &statusClaim{Idx: 1, URI: "https://status.example/list"}
		}},
	}
	for _, e := range extras {
		p := baseExtraPayload(e.name, es)
		e.build(&p)
		if err := mintESPayload(*out, e.name, es, p); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
	}
	fmt.Println("minted: good, expired, badiss, ed, ed25519, rsa, notyet, mldsa44/65/87, constraints/depth/status")
}

func mintESPayload(dir, name string, key *ecdsa.PrivateKey, p payload) error {
	pkix, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		return err
	}
	pubPEM := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pkix})
	if err := os.WriteFile(filepath.Join(dir, name+".pub.pem"), pubPEM, 0o600); err != nil {
		return err
	}
	hb, _ := json.Marshal(header{Typ: "aic+jwt", Alg: "ES256", Kid: "k-" + name})
	pb, _ := json.Marshal(p)
	input := b64u(hb) + "." + b64u(pb)
	digest := sha256.Sum256([]byte(input))
	r, s, err := ecdsa.Sign(rand.Reader, key, digest[:])
	if err != nil {
		return err
	}
	sig := make([]byte, 64)
	r.FillBytes(sig[:32])
	s.FillBytes(sig[32:])
	return os.WriteFile(filepath.Join(dir, name+".jwt"),
		[]byte(input+"."+b64u(sig)+"\n"), 0o600)
}

func baseExtraPayload(name string, key *ecdsa.PrivateKey) payload {
	pkix, _ := x509.MarshalPKIXPublicKey(&key.PublicKey)
	jkt := sha256.Sum256(pkix)
	now := time.Now().Unix()
	cap := json.RawMessage(`{"scheme":"std/database-v1","id":"documents:select:*"}`)
	return payload{
		Iss: "https://issuer.example", Sub: "agent-1", Aud: "service-a",
		Iat: now - 60, Nbf: now - 30, Exp: now + 3600, Jti: "jti-" + name,
		Cnf: cnfClaim{Jkt: b64u(jkt[:])},
		Aic: aicClaim{
			Ver: 1, Principal: principal{Realm: "acme", ID: "alice", KeyHash: b64u(jkt[:]), HashAlg: "sha-256"},
			DelegationMode: "authorized",
			Capabilities:   []json.RawMessage{cap},
			Constraints:    []json.RawMessage{},
		},
	}
}

func mintDuplicateKey(dir, name string, key *ecdsa.PrivateKey) error {
	pkix, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		return err
	}
	pubPEM := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pkix})
	if err := os.WriteFile(filepath.Join(dir, name+".pub.pem"), pubPEM, 0o600); err != nil {
		return err
	}
	hb, _ := json.Marshal(header{Typ: "aic+jwt", Alg: "ES256", Kid: "k-" + name})
	pb := []byte(`{"iss":"https://issuer.example","iss":"https://other.example","sub":"agent-1"}`)
	input := b64u(hb) + "." + b64u(pb)
	digest := sha256.Sum256([]byte(input))
	r, s, err := ecdsa.Sign(rand.Reader, key, digest[:])
	if err != nil {
		return err
	}
	sig := make([]byte, 64)
	r.FillBytes(sig[:32])
	s.FillBytes(sig[32:])
	return os.WriteFile(filepath.Join(dir, name+".jwt"),
		[]byte(input+"."+b64u(sig)+"\n"), 0o600)
}

func mintMLDSA(dir, name, iss, aud, alg string) error {
	signer, err := pki.MLDSAGenerateKey(alg)
	if err != nil {
		return err
	}
	spki, err := pki.MarshalMLDSAPublicKeySPKI(signer.Public())
	if err != nil {
		return err
	}
	pubPEM := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: spki})
	if err := os.WriteFile(filepath.Join(dir, name+".pub.pem"), pubPEM, 0o600); err != nil {
		return err
	}
	now := time.Now().Unix()
	jkt := sha256.Sum256(spki)
	cap := json.RawMessage(`{"scheme":"std/database-v1","id":"documents:select:*"}`)
	p := payload{
		Iss: iss, Sub: "agent-1", Aud: aud,
		Iat: now - 60, Nbf: now - 30, Exp: now + 3600,
		Jti: "jti-" + name,
		Cnf: cnfClaim{Jkt: b64u(jkt[:])},
		Aic: aicClaim{
			Ver: 1, Principal: principal{Realm: "acme", ID: "alice", KeyHash: b64u(jkt[:]), HashAlg: "sha-256"},
			DelegationMode: "authorized",
			Capabilities:   []json.RawMessage{cap},
			Constraints:    []json.RawMessage{},
		},
	}
	hb, _ := json.Marshal(header{Typ: "aic+jwt", Alg: alg, Kid: "k-" + name})
	pb, _ := json.Marshal(p)
	input := b64u(hb) + "." + b64u(pb)
	sig, err := pki.MLDSASign(alg, signer, []byte(input))
	if err != nil {
		return err
	}
	token := input + "." + b64u(sig)
	return os.WriteFile(filepath.Join(dir, name+".jwt"), []byte(token+"\n"), 0o600)
}

func mintWithNbf(dir, name, iss, aud string, key crypto.Signer, pub any,
	alg string, nbfOffset, expOffset time.Duration) error {
	pkix, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return err
	}
	pubPEM := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pkix})
	if err := os.WriteFile(filepath.Join(dir, name+".pub.pem"), pubPEM, 0o600); err != nil {
		return err
	}
	now := time.Now().Unix()
	jkt := sha256.Sum256(pkix)
	cap := json.RawMessage(`{"scheme":"std/database-v1","id":"documents:select:*"}`)
	p := payload{
		Iss: iss, Sub: "agent-1", Aud: aud,
		Iat: now - 60, Nbf: now + int64(nbfOffset.Seconds()),
		Exp: now + int64(expOffset.Seconds()), Jti: "jti-" + name,
		Cnf: cnfClaim{Jkt: b64u(jkt[:])},
		Aic: aicClaim{
			Ver: 1, Principal: principal{Realm: "acme", ID: "alice", KeyHash: b64u(jkt[:]), HashAlg: "sha-256"},
			DelegationMode: "authorized",
			Capabilities:   []json.RawMessage{cap},
			Constraints:    []json.RawMessage{},
		},
	}
	hb, _ := json.Marshal(header{Typ: "aic+jwt", Alg: alg, Kid: "k-" + name})
	pb, _ := json.Marshal(p)
	input := b64u(hb) + "." + b64u(pb)
	v, _ := key.(ed25519.PrivateKey).Sign(rand.Reader, []byte(input), crypto.Hash(0))
	token := input + "." + b64u(v)
	return os.WriteFile(filepath.Join(dir, name+".jwt"), []byte(token+"\n"), 0o600)
}

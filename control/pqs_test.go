// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Netflow UAB (Surfshark)

package control

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// pqsTestKit issues test certificates, the same way the crypto module's
// certificate tests do.
type pqsTestKit struct {
	t      *testing.T
	serial int64
}

func (k *pqsTestKit) mldsa87Key(seedByte byte) *mldsa.PrivateKey {
	k.t.Helper()

	key, err := mldsa.NewPrivateKey(mldsa.MLDSA87(), bytes.Repeat([]byte{seedByte}, 32))
	if err != nil {
		k.t.Fatalf("new ml-dsa-87 key: %v", err)
	}

	return key
}

func (k *pqsTestKit) mldsa65Key(seedByte byte) *mldsa.PrivateKey {
	k.t.Helper()

	key, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), bytes.Repeat([]byte{seedByte}, 32))
	if err != nil {
		k.t.Fatalf("new ml-dsa-65 key: %v", err)
	}

	return key
}

func (k *pqsTestKit) ecdsaKey() *ecdsa.PrivateKey {
	k.t.Helper()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		k.t.Fatalf("generate ecdsa key: %v", err)
	}

	return key
}

func (k *pqsTestKit) caTemplate(commonName string) *x509.Certificate {
	k.serial++

	return &x509.Certificate{
		SerialNumber:          big.NewInt(k.serial),
		Subject:               pkix.Name{CommonName: commonName},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
}

func (k *pqsTestKit) leafTemplate(hostname string) *x509.Certificate {
	k.serial++

	return &x509.Certificate{
		SerialNumber: big.NewInt(k.serial),
		Subject:      pkix.Name{CommonName: hostname},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		DNSNames:     []string{hostname},
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}
}

// cert issues tmpl for pub, signed by signer as parent.
func (k *pqsTestKit) cert(
	tmpl *x509.Certificate,
	parent *x509.Certificate,
	pub crypto.PublicKey,
	signer crypto.Signer,
) *x509.Certificate {
	k.t.Helper()

	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, pub, signer)
	if err != nil {
		k.t.Fatalf("create certificate: %v", err)
	}

	cert, err := x509.ParseCertificate(der)
	if err != nil {
		k.t.Fatalf("parse certificate: %v", err)
	}

	return cert
}

// root issues a self-signed ML-DSA-87 root.
func (k *pqsTestKit) root(commonName string, seedByte byte) (*x509.Certificate, *mldsa.PrivateKey) {
	k.t.Helper()

	key := k.mldsa87Key(seedByte)
	tmpl := k.caTemplate(commonName)

	return k.cert(tmpl, tmpl, key.PublicKey(), key), key
}

func certPEM(cert *x509.Certificate) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw})
}

func TestPQSRootAcceptsMLDSA87(t *testing.T) {
	t.Parallel()

	kit := &pqsTestKit{t: t}
	root, rootKey := kit.root("test root", 0x01)
	rootPEM := certPEM(root)

	var r PQSRootRegistry

	if err := r.SetPEM(rootPEM); err != nil {
		t.Fatalf("SetPEM: %v", err)
	}

	got, err := r.PEM()
	if err != nil {
		t.Fatalf("PEM: %v", err)
	}

	if got != string(rootPEM) {
		t.Fatal("PEM does not return the root that was set")
	}

	pool, err := r.pool()
	if err != nil {
		t.Fatalf("pool: %v", err)
	}

	// The pool trusts what the root issued, and nothing else.
	leafKey := kit.mldsa87Key(0x02)
	leaf := kit.cert(kit.leafTemplate("vpn.example.com"), root, leafKey.PublicKey(), rootKey)

	verify := x509.VerifyOptions{
		Roots:     pool,
		DNSName:   "vpn.example.com",
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
	}

	if _, err = leaf.Verify(verify); err != nil {
		t.Fatalf("a leaf issued by the root does not verify: %v", err)
	}

	otherRoot, otherKey := kit.root("other root", 0x03)
	strangerKey := kit.mldsa87Key(0x04)
	stranger := kit.cert(kit.leafTemplate("vpn.example.com"), otherRoot, strangerKey.PublicKey(), otherKey)

	if _, err = stranger.Verify(verify); err == nil {
		t.Fatal("a leaf issued by another root verifies")
	}
}

func TestPQSRootSetFile(t *testing.T) {
	t.Parallel()

	kit := &pqsTestKit{t: t}
	root, _ := kit.root("test root", 0x01)
	rootPEM := certPEM(root)

	path := filepath.Join(t.TempDir(), "root.pem")
	if err := os.WriteFile(path, rootPEM, 0o600); err != nil {
		t.Fatalf("write root: %v", err)
	}

	var r PQSRootRegistry

	if err := r.SetFile(filepath.Join(t.TempDir(), "missing.pem")); err == nil {
		t.Fatal("SetFile accepted a missing file")
	}

	if err := r.SetFile(path); err != nil {
		t.Fatalf("SetFile: %v", err)
	}

	if got, err := r.PEM(); err != nil || got != string(rootPEM) {
		t.Fatalf("PEM after SetFile: %v", err)
	}
}

// With several roots set, a leaf issued by any of them verifies.
func TestPQSRootSeveral(t *testing.T) {
	t.Parallel()

	kit := &pqsTestKit{t: t}
	first, firstKey := kit.root("first root", 0x01)
	second, secondKey := kit.root("second root", 0x02)

	var r PQSRootRegistry

	if err := r.SetPEM(append(certPEM(first), certPEM(second)...)); err != nil {
		t.Fatalf("SetPEM: %v", err)
	}

	pool, err := r.pool()
	if err != nil {
		t.Fatalf("pool: %v", err)
	}

	verify := x509.VerifyOptions{
		Roots:     pool,
		DNSName:   "vpn.example.com",
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
	}

	for _, issuer := range []struct {
		root *x509.Certificate
		key  *mldsa.PrivateKey
	}{
		{first, firstKey},
		{second, secondKey},
	} {
		leafKey := kit.mldsa87Key(0x03)
		leaf := kit.cert(kit.leafTemplate("vpn.example.com"), issuer.root, leafKey.PublicKey(), issuer.key)

		if _, err = leaf.Verify(verify); err != nil {
			t.Fatalf("a leaf issued by %s does not verify: %v", issuer.root.Subject.CommonName, err)
		}
	}
}

// A root that is refused must not replace the one already trusted.
func TestPQSRootFailedSetKeepsPrevious(t *testing.T) {
	t.Parallel()

	kit := &pqsTestKit{t: t}
	root, _ := kit.root("test root", 0x01)
	rootPEM := certPEM(root)

	ecKey := kit.ecdsaKey()
	ecTmpl := kit.caTemplate("ecdsa root")
	ecRoot := kit.cert(ecTmpl, ecTmpl, &ecKey.PublicKey, ecKey)

	weakKey := kit.mldsa65Key(0x05)
	weakTmpl := kit.caTemplate("ml-dsa-65 root")
	weakRoot := kit.cert(weakTmpl, weakTmpl, weakKey.PublicKey(), weakKey)

	var r PQSRootRegistry

	if err := r.SetPEM(rootPEM); err != nil {
		t.Fatalf("SetPEM: %v", err)
	}

	for _, tc := range []struct {
		name string
		pem  []byte
	}{
		{"ecdsa root", certPEM(ecRoot)},
		{"ml-dsa-65 root", certPEM(weakRoot)},
		{"not pem", []byte("not a certificate")},
		{"ml-dsa-87 root with an ecdsa root", append(certPEM(root), certPEM(ecRoot)...)},
	} {
		if err := r.SetPEM(tc.pem); err == nil {
			t.Errorf("%s: SetPEM accepted the root", tc.name)
		}

		if got, err := r.PEM(); err != nil || got != string(rootPEM) {
			t.Fatalf("%s: the trusted root changed after a refused SetPEM (err %v)", tc.name, err)
		}
	}

	// A good root does replace it.
	replacement, _ := kit.root("replacement root", 0x06)

	if err := r.SetPEM(certPEM(replacement)); err != nil {
		t.Fatalf("SetPEM replacement: %v", err)
	}

	if got, _ := r.PEM(); got != string(certPEM(replacement)) {
		t.Fatal("a valid root did not replace the previous one")
	}
}

// Every certificate of every chain must be ML-DSA-87, whoever signed it.
func TestHTTPSVerifyPeerCertificate(t *testing.T) {
	t.Parallel()

	kit := &pqsTestKit{t: t}

	root, rootKey := kit.root("test root", 0x01)

	intermediateKey := kit.mldsa87Key(0x02)
	intermediate := kit.cert(kit.caTemplate("test intermediate"), root, intermediateKey.PublicKey(), rootKey)

	leafKey := kit.mldsa87Key(0x03)
	leaf := kit.cert(kit.leafTemplate("vpn.example.com"), intermediate, leafKey.PublicKey(), intermediateKey)

	ecKey := kit.ecdsaKey()
	ecLeaf := kit.cert(kit.leafTemplate("vpn.example.com"), intermediate, &ecKey.PublicKey, intermediateKey)

	ecCAKey := kit.ecdsaKey()
	ecIntermediate := kit.cert(kit.caTemplate("ecdsa intermediate"), root, &ecCAKey.PublicKey, rootKey)
	leafUnderEC := kit.cert(kit.leafTemplate("vpn.example.com"), ecIntermediate, leafKey.PublicKey(), ecCAKey)

	weakKey := kit.mldsa65Key(0x05)
	weakLeaf := kit.cert(kit.leafTemplate("vpn.example.com"), intermediate, weakKey.PublicKey(), intermediateKey)

	verify := (&HTTPSTransport{}).tlsConfig("vpn.example.com", x509.NewCertPool()).VerifyPeerCertificate
	good := []*x509.Certificate{leaf, intermediate, root}

	for _, tc := range []struct {
		name   string
		chains [][]*x509.Certificate
		ok     bool
	}{
		{"ml-dsa-87 chain", [][]*x509.Certificate{good}, true},
		{"no chains", nil, true}, // nothing to object to; the TLS stack has already required one
		{"ecdsa leaf under the ml-dsa-87 chain", [][]*x509.Certificate{{ecLeaf, intermediate, root}}, false},
		{"ecdsa intermediate", [][]*x509.Certificate{{leafUnderEC, ecIntermediate, root}}, false},
		{"ml-dsa-65 leaf", [][]*x509.Certificate{{weakLeaf, intermediate, root}}, false},
		{"second chain is classical", [][]*x509.Certificate{good, {ecLeaf, intermediate, root}}, false},
	} {
		err := verify(nil, tc.chains)

		if tc.ok && err != nil {
			t.Errorf("%s: refused: %v", tc.name, err)
		}

		if !tc.ok && err == nil {
			t.Errorf("%s: accepted", tc.name)
		}
	}
}

// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Netflow UAB (Surfshark)

package control

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/surfshark/dausos-core/models"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// statusClient returns an HTTPS client whose server answers every request
// with status and an empty JSON object.
func statusClient(status int) *httpsClient {
	return &httpsClient{
		client: &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			return &http.Response{
				StatusCode: status,
				Body:       io.NopCloser(strings.NewReader("{}")),
				Request:    r,
			}, nil
		})},
		baseURL: "https://vpn.example.com",
		host:    "vpn.example.com",
	}
}

// classicalRoot returns a self-signed ECDSA root: a certificate any ordinary
// CA could issue, and one this client must never trust.
func classicalRoot(t *testing.T) (*x509.Certificate, []byte) {
	t.Helper()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}

	template := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "classical test root"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}

	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create certificate: %v", err)
	}

	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse certificate: %v", err)
	}

	return cert, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func TestHTTPSTransportName(t *testing.T) {
	t.Parallel()

	if got := (&HTTPSTransport{}).Name(); got != "https:443" {
		t.Errorf("default name %q, want https:443", got)
	}

	if got := (&HTTPSTransport{Port: 8443}).Name(); got != "https:8443" {
		t.Errorf("name %q, want https:8443", got)
	}
}

// Without a configured root there is nothing to verify the server against.
func TestHTTPSClientRequiresRoot(t *testing.T) {
	if _, err := PQSRoot.PEM(); err == nil {
		t.Skip("a PQS root is configured in this test binary")
	}

	if _, err := (&HTTPSTransport{}).NewClient(&Config{Hostname: "vpn.example.com", Address: "192.0.2.1"}); !errors.Is(err, errPQSRootNotConfigured) {
		t.Fatalf("NewClient without a root returned %v, want %v", err, errPQSRootNotConfigured)
	}
}

func TestPQSRootRejectsClassicalRoot(t *testing.T) {
	t.Parallel()

	_, classicalPEM := classicalRoot(t)

	for _, tc := range []struct {
		name string
		pem  []byte
	}{
		{"ecdsa root", classicalPEM},
		{"not pem", []byte("not a certificate")},
		{"wrong pem type", pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: []byte{1, 2, 3}})},
		{"empty", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			var r PQSRootRegistry

			if err := r.SetPEM(tc.pem); err == nil {
				t.Fatal("SetPEM accepted the root")
			}

			if _, err := r.PEM(); !errors.Is(err, errPQSRootNotConfigured) {
				t.Fatalf("a rejected root was stored: PEM returned %v", err)
			}

			if _, err := r.pool(); !errors.Is(err, errPQSRootNotConfigured) {
				t.Fatalf("a rejected root was stored: pool returned %v", err)
			}
		})
	}
}

// The control connection is post-quantum only: TLS 1.3, a hybrid ML-KEM key
// exchange and nothing else, and ML-DSA-87 for every certificate in the chain.
func TestHTTPSTLSConfig(t *testing.T) {
	t.Parallel()

	roots := x509.NewCertPool()
	cfg := (&HTTPSTransport{ALPN: []string{"custom"}}).tlsConfig("vpn.example.com", roots)

	if cfg.MinVersion != tls.VersionTLS13 {
		t.Errorf("min TLS version %#x, want TLS 1.3", cfg.MinVersion)
	}

	if !slices.Equal(cfg.CurvePreferences, []tls.CurveID{tls.SecP384r1MLKEM1024}) {
		t.Errorf("key exchanges %v, want only SecP384r1MLKEM1024", cfg.CurvePreferences)
	}

	if cfg.ServerName != "vpn.example.com" {
		t.Errorf("server name %q", cfg.ServerName)
	}

	if cfg.RootCAs != roots {
		t.Error("the config does not use the PQS root pool")
	}

	if cfg.InsecureSkipVerify {
		t.Error("certificate verification is off")
	}

	if !slices.Equal(cfg.NextProtos, []string{"http/1.1", "custom"}) {
		t.Errorf("ALPN %v", cfg.NextProtos)
	}

	if got := (&HTTPSTransport{}).tlsConfig("vpn.example.com", roots).NextProtos; !slices.Equal(got, []string{"http/1.1"}) {
		t.Errorf("default ALPN %v", got)
	}

	// A chain that verified against the pool is still refused if any
	// certificate in it is not ML-DSA-87.
	classical, _ := classicalRoot(t)

	if cfg.VerifyPeerCertificate == nil {
		t.Fatal("no check of the chain's algorithms")
	}

	if err := cfg.VerifyPeerCertificate(nil, [][]*x509.Certificate{{classical}}); err == nil {
		t.Fatal("a chain with an ECDSA certificate was accepted")
	}
}

// A rekey answered 404 or 401 cannot succeed later: the server no longer has
// the session, or no longer accepts its control key or credentials.
func TestHTTPSRekeySessionLost(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		status int
		lost   bool
	}{
		{http.StatusNotFound, true},
		{http.StatusUnauthorized, true},
		{http.StatusBadRequest, false},
		{http.StatusTooManyRequests, false},
		{http.StatusInternalServerError, false},
	} {
		t.Run(http.StatusText(tc.status), func(t *testing.T) {
			t.Parallel()

			_, err := statusClient(tc.status).Rekey(context.Background(), &models.RekeyClientMessage{})
			if err == nil {
				t.Fatal("Rekey succeeded, want an error")
			}

			if got := errors.Is(err, ErrSessionLost); got != tc.lost {
				t.Fatalf("Rekey returned %v; session lost = %v, want %v", err, got, tc.lost)
			}
		})
	}

	t.Run("answered", func(t *testing.T) {
		t.Parallel()

		if _, err := statusClient(http.StatusOK).Rekey(context.Background(), &models.RekeyClientMessage{}); err != nil {
			t.Fatalf("Rekey: %v", err)
		}
	})

	// Only a rekey loses a session: a refused connect never had one.
	t.Run("connect refused", func(t *testing.T) {
		t.Parallel()

		_, err := statusClient(http.StatusUnauthorized).Connect(context.Background(), &models.ConnectClientMessage{})
		if err == nil || errors.Is(err, ErrSessionLost) {
			t.Fatalf("Connect returned %v", err)
		}
	})
}

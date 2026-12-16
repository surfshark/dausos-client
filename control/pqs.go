// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Netflow UAB (Surfshark)

package control

import (
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"sync/atomic"

	"github.com/surfshark/dausos-crypto/certificate"
)

var errPQSRootNotConfigured = errors.New("pqs root certificate is not configured")

// PQSRoot holds the ML-DSA-87 roots HTTPSTransport trusts for the TLS
// connection. Nothing else is trusted: the system roots are never consulted.
// It has no default; HTTPSTransport.NewClient fails until it is set.
var PQSRoot = &PQSRootRegistry{}

// pqsRoot is one configured set of roots. The PEM and pool come from the same SetPEM call.
type pqsRoot struct {
	pem  string
	pool *x509.CertPool
}

// PQSRootRegistry holds the PEM roots and the pool built from them.
type PQSRootRegistry struct {
	current atomic.Pointer[pqsRoot]
}

// SetPEM parses one or more PEM-encoded roots and stores them. It fails
// unless every root is ML-DSA-87. It applies to clients opened after the call.
// A failed call leaves the previous roots in place.
func (r *PQSRootRegistry) SetPEM(data []byte) error {
	pool := x509.NewCertPool()
	empty := true

	for block, rest := pem.Decode(data); block != nil; block, rest = pem.Decode(rest) {
		root, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return fmt.Errorf("load: %w", err)
		}

		if err = certificate.RequireMLDSA87(root); err != nil {
			return err
		}

		pool.AddCert(root)

		empty = false
	}

	if empty {
		return errors.New("load: no PEM block found")
	}

	r.current.Store(&pqsRoot{
		pem:  string(data),
		pool: pool,
	})

	return nil
}

// SetFile reads a PEM file and stores its roots.
// A relative path is resolved against the process working directory.
func (r *PQSRootRegistry) SetFile(path string) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("read pqs root %s: %w", path, err)
	}

	if err = r.SetPEM(data); err != nil {
		return fmt.Errorf("load pqs root %s: %w", path, err)
	}

	return nil
}

// PEM returns the configured roots. The string is a copy made by SetPEM.
func (r *PQSRootRegistry) PEM() (string, error) {
	current := r.current.Load()
	if current == nil {
		return "", errPQSRootNotConfigured
	}

	return current.pem, nil
}

func (r *PQSRootRegistry) pool() (*x509.CertPool, error) {
	current := r.current.Load()
	if current == nil {
		return nil, errPQSRootNotConfigured
	}

	return current.pool, nil
}

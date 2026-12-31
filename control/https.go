// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Netflow UAB (Surfshark)

package control

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"slices"
	"syscall"
	"time"

	"github.com/surfshark/dausos-core/log"
	"github.com/surfshark/dausos-core/models"
	"github.com/surfshark/dausos-crypto/certificate"
)

const (
	endpointConnect    = "/connect"
	endpointRekey      = "/rekey"
	endpointDisconnect = "/disconnect"
	endpointCheck      = "/check"

	// maxResponseBodyBytes caps a control response body.
	maxResponseBodyBytes = 16 << 10
)

// HTTPSTransport speaks the control plane over HTTPS. The server must
// authenticate the TLS handshake with an ML-DSA-87 certificate chain that
// ends at control.PQSRoot; NewClient fails until that root is set. Port 0
// means 443.
//
// ALPN is offered in the TLS handshake exactly as given, in that order. An
// empty list sends no ALPN extension at all. The requests are HTTP/1.1
// whatever protocol the server selects, so do not offer "h2" to a server
// that might select it.
type HTTPSTransport struct {
	Port int
	ALPN []string
}

func (t *HTTPSTransport) Name() string {
	return fmt.Sprintf("https:%d", t.port())
}

func (t *HTTPSTransport) NewClient(cfg *Config) (Client, error) {
	roots, err := PQSRoot.pool()
	if err != nil {
		return nil, err
	}

	return t.newClient(cfg, roots)
}

func (t *HTTPSTransport) newClient(cfg *Config, roots *x509.CertPool) (Client, error) {
	for _, proto := range t.ALPN {
		if len(proto) == 0 || len(proto) > 255 {
			return nil, fmt.Errorf("ALPN protocol %q must be 1 to 255 bytes long", proto)
		}
	}

	transport := &http.Transport{
		Proxy: nil,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			d := &net.Dialer{Control: dialControl(cfg.ConnCallback)}
			return d.DialContext(ctx, network, addr)
		},
		TLSClientConfig: t.tlsConfig(cfg.Hostname, roots),
	}

	timeout := cfg.Timeout
	if timeout == 0 {
		timeout = time.Minute
	}

	return &httpsClient{
		client: &http.Client{
			Transport: transport,
			Timeout:   timeout,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
		baseURL: "https://" + net.JoinHostPort(cfg.Address, fmt.Sprintf("%d", t.port())),
		host:    cfg.Hostname,
	}, nil
}

func (t *HTTPSTransport) port() int {
	if t.Port > 0 {
		return t.Port
	}

	return 443
}

func (t *HTTPSTransport) tlsConfig(hostname string, roots *x509.CertPool) *tls.Config {
	return &tls.Config{
		ServerName:       hostname,
		RootCAs:          roots,
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.SecP384r1MLKEM1024},
		NextProtos:       slices.Clone(t.ALPN),
		VerifyPeerCertificate: func(_ [][]byte, chains [][]*x509.Certificate) error {
			for _, chain := range chains {
				for _, cert := range chain {
					if err := certificate.RequireMLDSA87(cert); err != nil {
						return err
					}
				}
			}

			return nil
		},
	}
}

func dialControl(cb func(fd int) bool) func(network, address string, c syscall.RawConn) error {
	if cb == nil {
		return nil
	}

	return func(_, _ string, c syscall.RawConn) error {
		return c.Control(func(fd uintptr) {
			cb(int(fd))
		})
	}
}

// httpsClient implements Client over HTTPS.
type httpsClient struct {
	client  *http.Client
	baseURL string
	host    string
}

func (c *httpsClient) Connect(
	ctx context.Context,
	msg *models.ConnectClientMessage,
) (*models.SessionServerMessage, error) {
	resp, err := c.post(ctx, endpointConnect, msg)
	if err != nil {
		return nil, err
	}

	return c.decodeSession(resp)
}

func (c *httpsClient) Rekey(
	ctx context.Context,
	msg *models.RekeyClientMessage,
) (*models.SessionServerMessage, error) {
	resp, err := c.post(ctx, endpointRekey, msg)
	if err != nil {
		return nil, err
	}

	session, err := c.decodeSession(resp)
	if err != nil && (resp.StatusCode == http.StatusNotFound || resp.StatusCode == http.StatusUnauthorized) {
		return nil, fmt.Errorf("%w: %w", ErrSessionLost, err)
	}

	return session, err
}

func (c *httpsClient) Disconnect(ctx context.Context, msg *models.DisconnectClientMessage) error {
	resp, err := c.post(ctx, endpointDisconnect, msg)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	log.Info(fmt.Sprintf("Status code from %q: %d", endpointDisconnect, resp.StatusCode))

	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("unexpected status code %d", resp.StatusCode)
	}

	return nil
}

func (c *httpsClient) Check(ctx context.Context) error {
	resp, err := c.send(ctx, http.MethodGet, endpointCheck, nil)
	if err != nil {
		return fmt.Errorf("send: %w", err)
	}
	defer resp.Body.Close()

	log.Info(fmt.Sprintf("Status code from %q: %d", endpointCheck, resp.StatusCode))

	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("unexpected status code %d", resp.StatusCode)
	}

	return nil
}

func (c *httpsClient) Close() error {
	c.client.CloseIdleConnections()

	return nil
}

func (c *httpsClient) post(ctx context.Context, path string, msg any) (*http.Response, error) {
	body, err := json.Marshal(msg)
	if err != nil {
		return nil, fmt.Errorf("marshal: %w", err)
	}

	resp, err := c.send(ctx, http.MethodPost, path, body)
	if err != nil {
		return nil, fmt.Errorf("send: %w", err)
	}

	return resp, nil
}

func (c *httpsClient) send(ctx context.Context, method, path string, body []byte) (*http.Response, error) {
	var reader io.Reader
	if body != nil {
		reader = bytes.NewReader(body)
	}

	req, err := http.NewRequestWithContext(ctx, method, c.baseURL+path, reader)
	if err != nil {
		return nil, err
	}

	req.Host = c.host
	req.Header.Set("Content-Type", "application/json")
	req.Close = true

	return c.client.Do(req)
}

func (c *httpsClient) decodeSession(resp *http.Response) (*models.SessionServerMessage, error) {
	defer resp.Body.Close()

	log.Info(fmt.Sprintf("Status code from %q: %d", resp.Request.URL.Path, resp.StatusCode))

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("unexpected status code %d", resp.StatusCode)
	}

	body, err := io.ReadAll(http.MaxBytesReader(nil, resp.Body, maxResponseBodyBytes))
	if err != nil {
		return nil, fmt.Errorf("read: %w", err)
	}

	var result models.SessionServerMessage
	if err = json.Unmarshal(body, &result); err != nil {
		return nil, fmt.Errorf("unmarshal: %w", err)
	}

	return &result, nil
}

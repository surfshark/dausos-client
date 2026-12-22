// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Netflow UAB (Surfshark)

//go:build !windows

package vpn

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/surfshark/dausos-client/control"
	"github.com/surfshark/dausos-core"
	"github.com/surfshark/dausos-core/models"
)

func TestSessionOpen(t *testing.T) {
	fc := newFakeControl(testResponse("session-1", 7001, 7002))
	ft := &fakeTransport{name: "fake:1", client: fc}
	useTransports(t, ft)

	opts := testOptions()
	opts.WorkerCount = 3
	opts.StreamCount = 2
	opts.LinkMTU = 1400
	opts.ServerTimeout = 7

	s := &sessionManager{}

	if s.Started() {
		t.Fatal("session reports started before Open")
	}

	before := time.Now().Unix()

	secret, err := s.Open(context.Background(), opts)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}

	after := time.Now().Unix()

	t.Run("both sides derive the same secret", func(t *testing.T) {
		if len(secret) != 32 || !bytes.Equal(secret, fc.lastSecret(t)) {
			t.Fatalf("client secret %x, server secret %x", secret, fc.lastSecret(t))
		}
	})

	t.Run("connect message", func(t *testing.T) {
		msg := fc.connects[0]

		want := models.ConnectClientMessage{
			Username:              "user",
			Password:              "pass",
			CurvePublic:           msg.CurvePublic,
			KemPublic:             msg.KemPublic,
			LinkMTU:               core.MaxTunnelMTU(1400, opts.EncryptionAlgorithm),
			EncryptionAlgorithm:   int(opts.EncryptionAlgorithm),
			EncryptTransportCount: 3,
			DecryptTransportCount: 3,
			TUNReaderCount:        1,
			UDPReaderCount:        1,
			ExpectedMultistream:   2,
			ProtocolVersion:       ProtocolVersionLatest,
		}

		if len(msg.CurvePublic) == 0 || len(msg.KemPublic) == 0 {
			t.Fatal("connect message carries no public keys")
		}

		if msg.Username != want.Username || msg.Password != want.Password ||
			msg.LinkMTU != want.LinkMTU || msg.EncryptionAlgorithm != want.EncryptionAlgorithm ||
			msg.EncryptTransportCount != want.EncryptTransportCount ||
			msg.DecryptTransportCount != want.DecryptTransportCount ||
			msg.TUNReaderCount != want.TUNReaderCount || msg.UDPReaderCount != want.UDPReaderCount ||
			msg.ExpectedMultistream != want.ExpectedMultistream || msg.ProtocolVersion != want.ProtocolVersion {
			t.Fatalf("connect message\n got %+v\nwant %+v", *msg, want)
		}
	})

	t.Run("control client config", func(t *testing.T) {
		cfg := ft.used()[0]

		if cfg.Hostname != "vpn.example.com" || cfg.Address != "192.0.2.1" || cfg.Timeout != 7*time.Second {
			t.Fatalf("config %+v", cfg)
		}

		if cfg.ConnCallback == nil {
			t.Fatal("config carries no conn callback")
		}
	})

	t.Run("session data", func(t *testing.T) {
		got := s.Current()

		want := Session{
			Username:         "user",
			Password:         "pass",
			CurrentSessionID: "session-1",
			WorkerCount:      3,
			TunData: TunData{
				InternalAddress: "10.0.0.2/31",
				ServerAddress:   "10.0.0.3/31",
				ServerPorts:     []uint32{7001, 7002},
				TunMTU:          1400,
			},
		}

		if got == nil || got.Username != want.Username || got.Password != want.Password ||
			got.CurrentSessionID != want.CurrentSessionID || got.WorkerCount != want.WorkerCount ||
			got.InternalAddress != want.InternalAddress || got.ServerAddress != want.ServerAddress ||
			got.TunMTU != want.TunMTU || !slices.Equal(got.ServerPorts, want.ServerPorts) {
			t.Fatalf("session\n got %+v\nwant %+v", got, want)
		}

		if !s.Started() {
			t.Fatal("session does not report started")
		}

		if s.AvailableTransport() != control.Transport(ft) {
			t.Fatal("available transport is not the one that connected")
		}

		if s.InternalAddress() != "10.0.0.2/31" {
			t.Fatalf("internal address %q", s.InternalAddress())
		}
	})

	t.Run("rekey schedule", func(t *testing.T) {
		next := s.NextRekeyTime()
		if next < before+3600 || next > after+3600 {
			t.Fatalf("next rekey at %d, want %d..%d", next, before+3600, after+3600)
		}

		if got := s.RekeyDeadline(); got != next+300 {
			t.Fatalf("rekey deadline %d, want next rekey + grace = %d", got, next+300)
		}
	})
}

func TestSessionOpenTransportOrder(t *testing.T) {
	errDown := errors.New("transport down")

	type transport struct {
		name       string
		newErr     error // NewClient fails
		connectErr error // Connect fails
	}

	for _, tc := range []struct {
		name       string
		transports []transport
		preferred  string
		fallback   *bool
		wantTried  []string
		wantWinner string // "" means Open fails
	}{
		{
			name:       "first transport by default",
			transports: []transport{{name: "a"}, {name: "b"}},
			wantTried:  []string{"a"},
			wantWinner: "a",
		},
		{
			name:       "preferred transport goes first",
			transports: []transport{{name: "a"}, {name: "b"}, {name: "c"}},
			preferred:  "b",
			wantTried:  []string{"b"},
			wantWinner: "b",
		},
		{
			name:       "no fallback unless enabled",
			transports: []transport{{name: "a", connectErr: errDown}, {name: "b"}},
			wantTried:  []string{"a"},
		},
		{
			name:       "fallback explicitly off",
			transports: []transport{{name: "a", connectErr: errDown}, {name: "b"}},
			fallback:   ptr(false),
			wantTried:  []string{"a"},
		},
		{
			name:       "fallback after a failed connect",
			transports: []transport{{name: "a"}, {name: "b", connectErr: errDown}, {name: "c"}},
			preferred:  "b",
			fallback:   ptr(true),
			wantTried:  []string{"b", "a"},
			wantWinner: "a",
		},
		{
			name:       "fallback after a client that cannot be created",
			transports: []transport{{name: "a", newErr: errDown}, {name: "b"}},
			fallback:   ptr(true),
			wantTried:  []string{"a", "b"},
			wantWinner: "b",
		},
		{
			name:       "every transport fails",
			transports: []transport{{name: "a", connectErr: errDown}, {name: "b", newErr: errDown}},
			fallback:   ptr(true),
			wantTried:  []string{"a", "b"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var (
				fakes []*fakeTransport
				list  []control.Transport
			)

			for _, tr := range tc.transports {
				fc := newFakeControl(testResponse("session-"+tr.name, 7001))
				fc.connectErr = tr.connectErr

				ft := &fakeTransport{name: tr.name, client: fc, err: tr.newErr}
				fakes = append(fakes, ft)
				list = append(list, ft)
			}

			useTransports(t, list...)

			opts := testOptions()
			opts.Transport = tc.preferred
			opts.EnableControlTransportFallback = tc.fallback

			s := &sessionManager{}
			_, err := s.Open(context.Background(), opts)

			// Transports are tried one at a time, so the order they were
			// used in is the order of wantTried.
			for _, ft := range fakes {
				tried := slices.Contains(tc.wantTried, ft.name)

				if got := len(ft.used()) > 0; got != tried {
					t.Errorf("transport %s tried: %v, want %v", ft.name, got, tried)
				}
			}

			if tc.wantWinner == "" {
				if err == nil {
					t.Fatal("Open succeeded, want an error")
				}

				for _, name := range tc.wantTried {
					if !strings.Contains(err.Error(), name+": ") {
						t.Errorf("error %q does not name transport %s", err, name)
					}
				}

				if s.Started() {
					t.Fatal("session reports started after a failed Open")
				}
			} else {
				if err != nil {
					t.Fatalf("Open: %v", err)
				}

				if got := s.AvailableTransport().Name(); got != tc.wantWinner {
					t.Fatalf("winner %s, want %s", got, tc.wantWinner)
				}

				if got := s.Current().CurrentSessionID; got != "session-"+tc.wantWinner {
					t.Fatalf("session id %s, want the winner's", got)
				}
			}

			// A client that failed to connect is closed; the winner stays open.
			for _, ft := range fakes {
				if ft.err != nil || len(ft.used()) == 0 {
					continue
				}

				wantCloses := 1
				if ft.name == tc.wantWinner {
					wantCloses = 0
				}

				if got := ft.client.closeCount(); got != wantCloses {
					t.Errorf("transport %s client closed %d times, want %d", ft.name, got, wantCloses)
				}
			}
		})
	}
}

// The client must not start a session on an answer it cannot work with.
func TestSessionOpenRejectsBadResponse(t *testing.T) {
	for _, tc := range []struct {
		name   string
		mutate func(*models.SessionServerMessage)
	}{
		{"protocol version too new", func(r *models.SessionServerMessage) { r.ProtocolVersion = ProtocolVersionLatest + 1 }},
		{"protocol version negative", func(r *models.SessionServerMessage) { r.ProtocolVersion = -1 }},
		{"no key confirmation", func(r *models.SessionServerMessage) { r.ConfirmationTag = nil }},
		{"wrong key confirmation", func(r *models.SessionServerMessage) { r.ConfirmationTag[0] ^= 0x01 }},
		{"rekey interval too short", func(r *models.SessionServerMessage) { r.RekeyIntervalSeconds = minRekeyIntervalSeconds - 1 }},
		{"rekey interval too long", func(r *models.SessionServerMessage) { r.RekeyIntervalSeconds = maxRekeyIntervalSeconds + 1 }},
		{"no ports", func(r *models.SessionServerMessage) { r.Ports = nil }},
		{"more ports than asked for", func(r *models.SessionServerMessage) { r.Ports = []uint32{7001, 7002} }},
		{"rekey grace too short", func(r *models.SessionServerMessage) { r.RekeyGracePeriod = minRekeyGraceSeconds - 1 }},
		{"rekey grace too long", func(r *models.SessionServerMessage) { r.RekeyGracePeriod = maxRekeyGraceSeconds + 1 }},
		{"curve key missing", func(r *models.SessionServerMessage) { r.CurvePublic = nil }},
		{"kem ciphertext truncated", func(r *models.SessionServerMessage) { r.CipherText = r.CipherText[:10] }},
		{"internal address wider than a /31", func(r *models.SessionServerMessage) { r.InternalAddress = "192.168.1.77/25" }},
		{"internal address without a prefix", func(r *models.SessionServerMessage) { r.InternalAddress = "10.0.0.2" }},
		{"internal address not ipv4", func(r *models.SessionServerMessage) { r.InternalAddress = "fd00::2/31" }},
		{"peer address wider than a /31", func(r *models.SessionServerMessage) { r.ServerAddress = "192.168.1.78/25" }},
		{"peer address without a prefix", func(r *models.SessionServerMessage) { r.ServerAddress = "10.0.0.3" }},
		{"peer address not ipv4", func(r *models.SessionServerMessage) { r.ServerAddress = "fd00::3/31" }},
		{"peer address not an address", func(r *models.SessionServerMessage) { r.ServerAddress = "delete" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fc := newFakeControl(testResponse("session-1", 7001))
			fc.mutate = tc.mutate
			useTransports(t, &fakeTransport{name: "fake:1", client: fc})

			s := &sessionManager{}

			if _, err := s.Open(context.Background(), testOptions()); err == nil {
				t.Fatal("Open succeeded, want an error")
			}

			if s.Started() || s.Current() != nil {
				t.Fatal("a session was stored after a rejected answer")
			}

			if got := fc.closeCount(); got != 1 {
				t.Fatalf("control client closed %d times, want 1", got)
			}
		})
	}

	t.Run("oldest protocol version is accepted", func(t *testing.T) {
		fc := newFakeControl(testResponse("session-1", 7001))
		fc.mutate = func(r *models.SessionServerMessage) { r.ProtocolVersion = ProtocolVersion0 }
		useTransports(t, &fakeTransport{name: "fake:1", client: fc})

		if _, err := (&sessionManager{}).Open(context.Background(), testOptions()); err != nil {
			t.Fatalf("Open: %v", err)
		}
	})
}

func TestSessionRekey(t *testing.T) {
	fc := newFakeControl(testResponse("session-1", 7001))
	useTransports(t, &fakeTransport{name: "fake:1", client: fc})

	s := &sessionManager{}

	firstSecret, err := s.Open(context.Background(), testOptions())
	if err != nil {
		t.Fatalf("Open: %v", err)
	}

	s.nextRekeyTime.Store(0)
	s.rekeyDeadline.Store(0)
	fc.response.SessionID = "session-1-rekeyed"

	before := time.Now().Unix()

	secret, err := s.Rekey(context.Background(), testLabel)
	if err != nil {
		t.Fatalf("Rekey: %v", err)
	}

	if !bytes.Equal(secret, fc.lastSecret(t)) {
		t.Fatal("client and server derived different secrets on rekey")
	}

	if bytes.Equal(secret, firstSecret) {
		t.Fatal("rekey returned the secret of the first exchange")
	}

	msg := fc.rekeys[0]
	if msg.SessionID != "session-1" || msg.Username != "user" || msg.Password != "pass" {
		t.Fatalf("rekey message identifies %q %q %q", msg.SessionID, msg.Username, msg.Password)
	}

	// A rekey carries the control key of the secret it replaces, and its
	// answer brings the next one.
	if !bytes.Equal(msg.ControlKey, testControlKey(t, firstSecret)) {
		t.Fatal("rekey message does not carry the control key of the first exchange")
	}

	if !bytes.Equal(s.Current().ControlKey, testControlKey(t, secret)) {
		t.Fatal("rekey did not replace the control key with the one of the new secret")
	}

	if bytes.Equal(msg.CurvePublic, fc.connects[0].CurvePublic) || bytes.Equal(msg.KemPublic, fc.connects[0].KemPublic) {
		t.Fatal("rekey reused the public keys of the first exchange")
	}

	if got := s.Current().CurrentSessionID; got != "session-1-rekeyed" {
		t.Fatalf("session id %q, want the one from the rekey answer", got)
	}

	if next := s.NextRekeyTime(); next < before+3600 || s.RekeyDeadline() != next+300 {
		t.Fatalf("rekey schedule not moved: next %d, deadline %d", next, s.RekeyDeadline())
	}

	t.Run("server refuses", func(t *testing.T) {
		fc.rekeyErr = errors.New("unexpected status code 500")
		defer func() { fc.rekeyErr = nil }()

		if _, err := s.Rekey(context.Background(), testLabel); err == nil {
			t.Fatal("Rekey succeeded, want an error")
		}

		if got := fc.rekeys[len(fc.rekeys)-1]; !bytes.Equal(got.ControlKey, testControlKey(t, secret)) {
			t.Fatal("the next rekey does not carry the control key of the last one")
		}

		if !bytes.Equal(s.Current().ControlKey, testControlKey(t, secret)) {
			t.Fatal("a refused rekey changed the control key")
		}
	})

	t.Run("bad answer", func(t *testing.T) {
		fc.mutate = func(r *models.SessionServerMessage) { r.RekeyIntervalSeconds = 1 }
		defer func() { fc.mutate = nil }()

		if _, err := s.Rekey(context.Background(), testLabel); err == nil {
			t.Fatal("Rekey succeeded, want an error")
		}

		if !bytes.Equal(s.Current().ControlKey, testControlKey(t, secret)) {
			t.Fatal("a rekey with a bad answer changed the control key")
		}
	})

	for _, tc := range []struct {
		name   string
		mutate func(*models.SessionServerMessage)
	}{
		{"no key confirmation", func(r *models.SessionServerMessage) { r.ConfirmationTag = nil }},
		{"wrong key confirmation", func(r *models.SessionServerMessage) { r.ConfirmationTag[0] ^= 0x01 }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fc.mutate = tc.mutate
			defer func() { fc.mutate = nil }()

			if _, err := s.Rekey(context.Background(), testLabel); err == nil {
				t.Fatal("Rekey succeeded, want an error")
			}

			if !bytes.Equal(s.Current().ControlKey, testControlKey(t, secret)) {
				t.Fatal("a rekey without a valid key confirmation changed the control key")
			}
		})
	}

	t.Run("no session", func(t *testing.T) {
		if _, err := (&sessionManager{}).Rekey(context.Background(), testLabel); err == nil {
			t.Fatal("Rekey without a session succeeded")
		}
	})
}

// Once the server has answered a rekey it has switched keys, so an answer the
// client cannot use loses the session. A request that fails has changed nothing.
func TestSessionRekeyLost(t *testing.T) {
	for _, tc := range []struct {
		name   string
		err    error                              // what the control client returns
		mutate func(*models.SessionServerMessage) // or a change to its answer
		lost   bool
	}{
		{name: "request fails", err: errors.New("unexpected status code 500")},
		{name: "server lost the session", err: fmt.Errorf("%w: unexpected status code 404", control.ErrSessionLost), lost: true},
		{name: "bad answer", mutate: func(r *models.SessionServerMessage) { r.RekeyIntervalSeconds = 1 }, lost: true},
		{name: "curve key missing", mutate: func(r *models.SessionServerMessage) { r.CurvePublic = nil }, lost: true},
		{name: "no key confirmation", mutate: func(r *models.SessionServerMessage) { r.ConfirmationTag = nil }, lost: true},
		{name: "wrong key confirmation", mutate: func(r *models.SessionServerMessage) { r.ConfirmationTag[0] ^= 0x01 }, lost: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fc := newFakeControl(testResponse("session-1", 7001))
			useTransports(t, &fakeTransport{name: "fake:1", client: fc})

			s := &sessionManager{}

			if _, err := s.Open(context.Background(), testOptions()); err != nil {
				t.Fatalf("Open: %v", err)
			}

			fc.rekeyErr, fc.mutate = tc.err, tc.mutate

			_, err := s.Rekey(context.Background(), testLabel)
			if err == nil {
				t.Fatal("Rekey succeeded, want an error")
			}

			if got := errors.Is(err, control.ErrSessionLost); got != tc.lost {
				t.Fatalf("Rekey returned %v; session lost = %v, want %v", err, got, tc.lost)
			}
		})
	}

	t.Run("no session", func(t *testing.T) {
		if _, err := (&sessionManager{}).Rekey(context.Background(), testLabel); err == nil || errors.Is(err, control.ErrSessionLost) {
			t.Fatalf("Rekey without a session returned %v", err)
		}
	})
}

func TestSessionDisconnect(t *testing.T) {
	// Without a session there is nobody to tell, and nothing to wait for.
	<-(&sessionManager{}).Disconnect()

	fc := newFakeControl(testResponse("session-1", 7001))
	useTransports(t, &fakeTransport{name: "fake:1", client: fc})

	s := &sessionManager{}

	secret, err := s.Open(context.Background(), testOptions())
	if err != nil {
		t.Fatalf("Open: %v", err)
	}

	done := s.Disconnect()

	if now := time.Now().Unix(); s.NextRekeyTime() > now || s.RekeyDeadline() > now {
		t.Fatal("a disconnected session is not expired")
	}

	msg := fc.nextDisconnect(t)
	if msg.SessionID != "session-1" || msg.Username != "user" {
		t.Fatalf("disconnect message identifies %q %q", msg.SessionID, msg.Username)
	}

	if !bytes.Equal(msg.ControlKey, testControlKey(t, secret)) {
		t.Fatal("disconnect message does not carry the control key of the session")
	}

	select {
	case <-done:
	case <-time.After(testTimeout):
		t.Fatal("Disconnect did not report that the request was over")
	}

	if got := fc.closeCount(); got != 1 {
		t.Fatalf("control client closed %d times when the disconnect was over, want 1", got)
	}
}

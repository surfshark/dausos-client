// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Netflow UAB (Surfshark)

package vpn

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/surfshark/dausos-client/control"
	"github.com/surfshark/dausos-core"
	"github.com/surfshark/dausos-core/log"
	"github.com/surfshark/dausos-core/models"
	"github.com/surfshark/dausos-crypto/encryption"
	"github.com/surfshark/dausos-crypto/exchange"
)

const (
	minRekeyIntervalSeconds = 60
	maxRekeyIntervalSeconds = 60 * 60
	minRekeyGraceSeconds    = 60
	maxRekeyGraceSeconds    = 30 * 60
)

type sessionManager struct {
	controlClient      control.Client
	availableTransport control.Transport

	nextRekeyTime atomic.Int64
	rekeyDeadline atomic.Int64

	sessionData *Session

	mux sync.Mutex
}

// Open tries the preferred transport first, then the rest of control.Transports
// when EnableControlTransportFallback is set, until one completes the
// encrypted-session handshake. On success, the control client and available
// transport reflect the winner.
func (s *sessionManager) Open(ctx context.Context, opts *Options) ([]byte, error) {
	var errs []error

	transports := control.TransportOrder(opts.Transport)
	if opts.EnableControlTransportFallback == nil || !*opts.EnableControlTransportFallback {
		transports = transports[:1]
	}

	cfg := &control.Config{
		Hostname:     opts.ServerHostname,
		Address:      opts.ServerAddress,
		Timeout:      time.Duration(opts.getServerTimeout()) * time.Second,
		ConnCallback: opts.ServerConnCallback,
	}

	for _, kind := range transports {
		apiClient, err := kind.NewClient(cfg)
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", kind.Name(), err))
			continue
		}

		session, secret, err := s.startEncryptedSession(ctx, apiClient, opts)
		if err != nil {
			_ = apiClient.Close()
			errs = append(errs, fmt.Errorf("%s: %w", kind.Name(), err))
			continue
		}

		s.mux.Lock()
		s.controlClient = apiClient
		s.availableTransport = kind
		s.sessionData = session
		s.mux.Unlock()

		log.Info(fmt.Sprintf("Successfully started %s session; Ports: %v...", kind.Name(), session.ServerPorts))

		return secret, nil
	}

	return nil, errors.Join(errs...)
}

func (s *sessionManager) Disconnect() <-chan struct{} {
	s.Expire()

	done := make(chan struct{})

	client, session, ok := s.snapshot()
	if !ok {
		close(done)
		return done
	}

	go func() {
		defer close(done)

		_ = client.Disconnect(context.Background(), &models.DisconnectClientMessage{
			SessionID:  session.CurrentSessionID,
			Username:   session.Username,
			ControlKey: session.ControlKey,
		})
		_ = client.Close()
	}()

	return done
}

func (s *sessionManager) Rekey(ctx context.Context, aeadLabel string) ([]byte, error) {
	client, session, ok := s.snapshot()
	if !ok {
		return nil, errors.New("no session")
	}

	ex, err := exchange.NewExchangeSender(aeadLabel)
	if err != nil {
		return nil, fmt.Errorf("new exchange: %w", err)
	}

	curve, kem, err := ex.StartExchange()
	if err != nil {
		return nil, fmt.Errorf("start exchange: %w", err)
	}

	resp, err := client.Rekey(ctx, &models.RekeyClientMessage{
		Username:    session.Username,
		Password:    session.Password,
		SessionID:   session.CurrentSessionID,
		CurvePublic: curve,
		KemPublic:   kem,
		ControlKey:  session.ControlKey,
	})
	if err != nil {
		return nil, fmt.Errorf("rekey: %w", err)
	}

	secret, controlKey, err := s.acceptRekey(ex, &session, resp)
	if err != nil {
		return nil, fmt.Errorf("rekey: %w: %w", control.ErrSessionLost, err)
	}

	s.rememberRekey(resp)

	s.mux.Lock()
	defer s.mux.Unlock()

	s.sessionData.CurrentSessionID = resp.SessionID
	s.sessionData.ControlKey = controlKey

	return secret, nil
}

func (s *sessionManager) Current() *Session {
	s.mux.Lock()
	defer s.mux.Unlock()

	return s.sessionData
}

func (s *sessionManager) Started() bool {
	s.mux.Lock()
	defer s.mux.Unlock()

	return s.controlClient != nil && s.sessionData != nil
}

func (s *sessionManager) NextRekeyTime() int64 {
	return s.nextRekeyTime.Load()
}

func (s *sessionManager) RekeyDeadline() int64 {
	return s.rekeyDeadline.Load()
}

func (s *sessionManager) InternalAddress() string {
	s.mux.Lock()
	defer s.mux.Unlock()

	if s.sessionData == nil {
		return ""
	}

	return s.sessionData.InternalAddress
}

func (s *sessionManager) AvailableTransport() control.Transport {
	s.mux.Lock()
	defer s.mux.Unlock()

	return s.availableTransport
}

func (s *sessionManager) Expire() {
	now := time.Now().Unix()

	s.rekeyDeadline.Store(now)
	s.nextRekeyTime.Store(now)
}

func (s *sessionManager) startEncryptedSession(
	ctx context.Context,
	client control.Client,
	opts *Options,
) (*Session, []byte, error) {
	ex, err := exchange.NewExchangeSender(opts.SharedAEADLabel)
	if err != nil {
		return nil, nil, fmt.Errorf("new exchange: %w", err)
	}

	curve, kem, err := ex.StartExchange()
	if err != nil {
		return nil, nil, fmt.Errorf("start exchange: %w", err)
	}

	tunMtu := core.MaxTunnelMTU(opts.getLinkMTU(), opts.EncryptionAlgorithm)

	resp, err := client.Connect(ctx, &models.ConnectClientMessage{
		Username:              opts.Username,
		Password:              opts.Password,
		CurvePublic:           curve,
		KemPublic:             kem,
		LinkMTU:               tunMtu,
		EncryptTransportCount: opts.getWorkerCount(),
		DecryptTransportCount: opts.getWorkerCount(),
		ExpectedMultistream:   opts.getStreamCount(),
		TUNReaderCount:        1,
		UDPReaderCount:        1,
		EncryptionAlgorithm:   int(opts.EncryptionAlgorithm),
		ProtocolVersion:       ProtocolVersionLatest,
	})
	if err != nil {
		return nil, nil, fmt.Errorf("connect: %w", err)
	}

	if err = s.validateSessionResponse(resp); err != nil {
		return nil, nil, fmt.Errorf("connect: %w", err)
	}

	if n := len(resp.Ports); n == 0 || n > opts.getStreamCount() {
		return nil, nil, fmt.Errorf("connect: got %d ports, asked for %d", n, opts.getStreamCount())
	}

	s.rememberRekey(resp)

	secret, err := ex.FinishExchange(resp.CurvePublic, resp.CipherText)
	if err != nil {
		return nil, nil, fmt.Errorf("finish exchange: %w", err)
	}

	algorithm := opts.EncryptionAlgorithm

	if err = encryption.VerifyConfirmation(
		secret, resp.ConfirmationTag, algorithm, resp.CurvePublic, resp.CipherText,
	); err != nil {
		return nil, nil, fmt.Errorf("connect: %w", err)
	}

	controlKey, err := encryption.ControlKey(secret, algorithm)
	if err != nil {
		return nil, nil, fmt.Errorf("control key: %w", err)
	}

	session := &Session{
		Username:         opts.Username,
		Password:         opts.Password,
		CurrentSessionID: resp.SessionID,
		Algorithm:        algorithm,
		ControlKey:       controlKey,
		WorkerCount:      opts.getWorkerCount(),
		TunData: TunData{
			InternalAddress: resp.InternalAddress,
			ServerAddress:   resp.ServerAddress,
			ServerPorts:     resp.Ports,
			TunMTU:          resp.TunnelMTU,
		},
	}

	return session, secret, nil
}

func (s *sessionManager) validateSessionResponse(resp *models.SessionServerMessage) error {
	if err := validateProtocolVersion(resp.ProtocolVersion); err != nil {
		return err
	}

	addr, err := netip.ParsePrefix(resp.InternalAddress)
	if err != nil || !addr.Addr().Is4() || addr.Bits() != 31 {
		return fmt.Errorf("internal address %q is not an IPv4 /31", resp.InternalAddress)
	}

	peer, err := netip.ParsePrefix(resp.ServerAddress)
	if err != nil || !peer.Addr().Is4() || peer.Bits() != 31 {
		return fmt.Errorf("peer address %q is not an IPv4 /31", resp.ServerAddress)
	}

	if resp.RekeyIntervalSeconds < minRekeyIntervalSeconds {
		return fmt.Errorf("rekey interval %d is below the minimum of %d seconds", resp.RekeyIntervalSeconds, minRekeyIntervalSeconds)
	}

	if resp.RekeyIntervalSeconds > maxRekeyIntervalSeconds {
		return fmt.Errorf("rekey interval %d is above the maximum of %d seconds", resp.RekeyIntervalSeconds, maxRekeyIntervalSeconds)
	}

	if resp.RekeyGracePeriod < minRekeyGraceSeconds {
		return fmt.Errorf("rekey grace period %d is below the minimum of %d seconds", resp.RekeyGracePeriod, minRekeyGraceSeconds)
	}

	if resp.RekeyGracePeriod > maxRekeyGraceSeconds {
		return fmt.Errorf("rekey grace period %d is above the maximum of %d seconds", resp.RekeyGracePeriod, maxRekeyGraceSeconds)
	}

	return nil
}

func (s *sessionManager) acceptRekey(
	ex *exchange.ExchangeSender,
	session *Session,
	resp *models.SessionServerMessage,
) (secret, controlKey []byte, err error) {
	if err = s.validateSessionResponse(resp); err != nil {
		return nil, nil, err
	}

	secret, err = ex.FinishExchange(resp.CurvePublic, resp.CipherText)
	if err != nil {
		return nil, nil, fmt.Errorf("finish exchange: %w", err)
	}

	if err = encryption.VerifyConfirmation(
		secret, resp.ConfirmationTag, session.Algorithm, resp.CurvePublic, resp.CipherText,
	); err != nil {
		return nil, nil, err
	}

	controlKey, err = encryption.ControlKey(secret, session.Algorithm)
	if err != nil {
		return nil, nil, fmt.Errorf("control key: %w", err)
	}

	return secret, controlKey, nil
}

func (s *sessionManager) rememberRekey(resp *models.SessionServerMessage) {
	log.Debug(fmt.Sprintf(
		"Session server response received; Got rekey interval: %d, rekey grace period: %d",
		resp.RekeyIntervalSeconds,
		resp.RekeyGracePeriod,
	))

	nextRekeyTime := time.Now().Unix() + int64(resp.RekeyIntervalSeconds)
	s.nextRekeyTime.Store(nextRekeyTime)

	rekeyDeadline := nextRekeyTime + int64(resp.RekeyGracePeriod)
	s.rekeyDeadline.Store(rekeyDeadline)

	log.Debug(fmt.Sprintf(
		"Next rekey expected at: %s (%d), rekey deadline: %s (%d)",
		time.Unix(nextRekeyTime, 0).String(),
		nextRekeyTime,
		time.Unix(rekeyDeadline, 0).String(),
		rekeyDeadline,
	))
}

func (s *sessionManager) snapshot() (control.Client, Session, bool) {
	s.mux.Lock()
	defer s.mux.Unlock()

	if s.controlClient == nil || s.sessionData == nil {
		return nil, Session{}, false
	}

	return s.controlClient, *s.sessionData, true
}

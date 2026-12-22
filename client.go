// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Netflow UAB (Surfshark)

package vpn

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"time"

	"github.com/surfshark/dausos-client/control"
	"github.com/surfshark/dausos-client/event"
	"github.com/surfshark/dausos-core"
	"github.com/surfshark/dausos-core/log"
)

const (
	// reconnect instead of rekeying once this close to the deadline.
	rekeyDeadlineBuffer = 15 * time.Second

	// how often we check for a due rekey, and the retry cadence on failure.
	rekeyPollInterval = 30 * time.Second
)

type Client struct {
	session *sessionManager
	device  *deviceManager

	rekey *rekey

	ctx    context.Context
	cancel context.CancelFunc

	operationMux     sync.Mutex // operation mutex, ensures no simultaneous connects/reconnects
	sessionUpdateMux sync.Mutex // serializes rekey vs reconnect session updates

	state atomic.Int32

	opts atomic.Pointer[Options]
}

type rekey struct {
	cancel context.CancelFunc
	done   chan struct{}
}

func NewClient() *Client {
	ctx, cancel := context.WithCancel(context.Background())

	return &Client{
		session: &sessionManager{},
		device:  &deviceManager{},
		ctx:     ctx,
		cancel:  cancel,
	}
}

func (c *Client) State() State { return State(c.state.Load()) }

func (c *Client) Stats() (core.Stats, error) { return c.device.Stats() }

func (c *Client) GetInternalAddressAndTunName() (string, string) {
	session := c.session.Current()
	opts := c.opts.Load()

	if session == nil || opts == nil {
		return "", ""
	}

	return session.InternalAddress, opts.getTUNName()
}

// AvailableTransport returns the control-plane transport that successfully
// opened the current session, or nil if none is open.
func (c *Client) AvailableTransport() control.Transport {
	return c.session.AvailableTransport()
}

func (c *Client) Connect(opts *Options) (_ *TunData, err error) {
	if opts == nil {
		return nil, errors.New("missing options")
	}

	c.operationMux.Lock()
	defer c.operationMux.Unlock()

	if c.ctx.Err() != nil {
		return nil, c.ctx.Err()
	}

	if c.State() != StateDisconnected {
		return nil, errors.New("already connected or connecting")
	}

	c.setState(StateConnecting)
	defer func() {
		if err != nil {
			c.setState(StateDisconnected)
		} else {
			c.setState(StateConnected)
		}
	}()

	if err := opts.Valid(); err != nil {
		return nil, fmt.Errorf("opts: %w", err)
	}

	c.opts.Store(opts)

	c.stopRekey()

	select {
	case <-c.session.Disconnect():
	case <-c.ctx.Done():
	}

	secret, err := c.session.Open(c.ctx, opts)
	if err != nil {
		return nil, fmt.Errorf("open session: %w", err)
	}

	session := c.session.Current()

	c.device.Stop()

	tunHandle, err := GetTunnelHandle(opts.TunnelOptions, session.TunData)
	if err != nil {
		c.session.Disconnect()

		return nil, err
	}

	if err = c.device.Start(opts, session, tunHandle, secret); err != nil {
		c.session.Disconnect()

		return nil, err
	}

	c.startRekey()

	return &session.TunData, nil
}

func (c *Client) Disconnect() error {
	c.cancel()
	c.operationMux.Lock()
	defer c.operationMux.Unlock()

	c.stopRekey()
	c.device.Stop()
	c.session.Disconnect()

	c.setState(StateDisconnected)

	return nil
}

// SetInterceptor installs a packet interceptor on the running device.
// It stays installed across Reconnect and UpdateTunnel; Disconnect removes it.
func (c *Client) SetInterceptor(i core.Interceptor) error {
	return c.device.SetInterceptor(i)
}

// RemoveInterceptor detaches and closes the running interceptor.
func (c *Client) RemoveInterceptor() error {
	return c.device.RemoveInterceptor()
}

// Reconnect makes stale or changed user session get back up again.
// First case is when user network change: recreate UDP connections and return all nil - meaning that no routing should be changed.
// Second case is when user was asleep and wakes up when server already destroyed stale connection. Full reconnect and return new routing.
// forceFull forces the full reconnect path. To replace only the tunnel, use UpdateTunnel.
// Client should call this on specific events depending on OS: wake up from sleep, network change (network is UP)
func (c *Client) Reconnect(opts *DynamicOptions, forceFull bool) (_ *TunData, err error) {
	if opts == nil {
		opts = &DynamicOptions{}
	}

	c.operationMux.Lock()
	defer c.operationMux.Unlock()

	if c.ctx.Err() != nil {
		return nil, c.ctx.Err()
	}

	if !c.session.Started() {
		return nil, errors.New("control client and/or session data never started")
	}

	currentOpts := c.opts.Load()
	needFullReconnect := forceFull || c.needFullReconnect(currentOpts, opts)
	updatedOpts := currentOpts.Update(opts)

	if err := updatedOpts.Valid(); err != nil {
		return nil, fmt.Errorf("opts: %w", err)
	}

	c.opts.Store(updatedOpts)

	c.setState(StateReconnecting)
	defer func() {
		if err != nil {
			c.setState(StateDisconnected)
		} else {
			c.setState(StateConnected)
		}
	}()

	if needFullReconnect {
		c.stopRekey()

		td, err := c.fullReconnect(updatedOpts)
		if err != nil {
			return nil, err
		}

		c.startRekey()

		return td, nil
	}

	return nil, c.reconnect()
}

// UpdateTunnel replaces the tunnel and keeps the session.
// It is for platforms where a tunnel's settings cannot change once it exists:
// TunCreateCallback is asked for a new tunnel and the running device moves onto it.
func (c *Client) UpdateTunnel() (err error) {
	c.operationMux.Lock()
	defer c.operationMux.Unlock()

	if c.ctx.Err() != nil {
		return c.ctx.Err()
	}

	if !c.session.Started() {
		return errors.New("control client and/or session data never started")
	}

	opts := c.opts.Load()
	if !opts.tunFromCallback() {
		return errors.New("tunnel is not created by a callback")
	}

	defer func() {
		if err != nil {
			c.setState(StateDisconnected)
		} else {
			c.setState(StateConnected)
		}
	}()

	return c.updateTun(opts, c.session.Current())
}

func (c *Client) reconnect() error {
	c.sessionUpdateMux.Lock()
	defer c.sessionUpdateMux.Unlock()

	if err := c.device.UpdateConn(&core.DeviceDynamicConnConfig{}); err != nil {
		return fmt.Errorf("reconnect server: %w", err)
	}

	return nil
}

func (c *Client) fullReconnect(opts *Options) (*TunData, error) {
	log.Debug("Disconnecting previous session...")

	// Wait for the old session to end
	select {
	case <-c.session.Disconnect():
	case <-c.ctx.Done():
	}

	secret, err := c.session.Open(c.ctx, opts)
	if err != nil {
		return nil, fmt.Errorf("open session: %w", err)
	}

	if err := c.updateDevice(opts, secret); err != nil {
		c.session.Disconnect()

		return nil, err
	}

	session := c.session.Current()

	return &session.TunData, nil
}

func (c *Client) updateDevice(opts *Options, secret []byte) error {
	session := c.session.Current()

	if err := c.device.UpdateEncryption(opts.EncryptionAlgorithm, secret); err != nil {
		return fmt.Errorf("update encryption: %w", err)
	}

	if err := c.device.UpdateConn(&core.DeviceDynamicConnConfig{
		ServerAddr: opts.ServerAddress,
		Ports:      session.ServerPorts,
	}); err != nil {
		return fmt.Errorf("update conn: %w", err)
	}

	if !opts.tunFromCallback() {
		return nil
	}

	return c.updateTun(opts, session)
}

func (c *Client) updateTun(opts *Options, session *Session) error {
	tunHandle, err := NewTunnelHandle(opts.TunnelOptions, session.TunData)
	if err != nil {
		return err
	}

	if err := c.device.UpdateTun(opts, session, tunHandle); err != nil {
		return fmt.Errorf("update tun: %w", err)
	}

	return nil
}

func (c *Client) rekeyExpired() bool {
	return time.Now().Unix() >= c.session.RekeyDeadline()-int64(rekeyDeadlineBuffer.Seconds())
}

func (c *Client) needFullReconnect(
	current *Options,
	update *DynamicOptions,
) (needFullReconnect bool) {
	if c.rekeyExpired() {
		log.Debug("Full reconnect required; session has already expired")
		return true
	}

	addrChanged := update.ServerAddress != "" && current.ServerAddress != update.ServerAddress
	transportChanged := update.Transport != "" && current.Transport != update.Transport
	mtuChanged := update.LinkMTU != 0 && current.getLinkMTU() != update.LinkMTU
	labelChanged := update.SharedAEADLabel != "" && current.SharedAEADLabel != update.SharedAEADLabel
	userChanged := update.Username != "" && current.Username != update.Username
	passwordChanged := update.Password != "" && current.Password != update.Password

	if addrChanged || transportChanged || mtuChanged || labelChanged || userChanged || passwordChanged {
		log.Debug("Full reconnect required")
		return true
	}

	return false
}

func (c *Client) startRekey() {
	ctx, cancel := context.WithCancel(c.ctx)
	rl := &rekey{cancel: cancel, done: make(chan struct{})}
	c.rekey = rl

	go c.rekeyWorker(ctx, rl.done)
}

func (c *Client) stopRekey() {
	if c.rekey == nil {
		return
	}

	c.rekey.cancel()
	<-c.rekey.done
	c.rekey = nil
}

func (c *Client) rekeyWorker(ctx context.Context, done chan struct{}) {
	defer close(done)
	defer log.Info("Rekey worker has been stopped")
	defer event.Notify(event.RekeyProcessFinished, "")
	event.Notify(event.RekeyProcessStarted, "")

	ticker := time.NewTicker(rekeyPollInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if ctx.Err() != nil {
				return
			}

			if err := c.rekeySession(ctx); err != nil {
				log.Warn(fmt.Sprintf("rekey session: %v", err))
				continue
			}
		}
	}
}

func (c *Client) rekeySession(ctx context.Context) (err error) {
	c.sessionUpdateMux.Lock()
	defer c.sessionUpdateMux.Unlock()

	next := c.session.NextRekeyTime()
	if next == 0 || time.Now().Unix() < next {
		return nil
	}

	if c.rekeyExpired() {
		event.Notify(event.SessionExpiredNeedReconnect, "")
		return nil
	}

	c.setStateAndNotify(StateRekeying, event.RekeyStarted, "")
	defer func() {
		c.setState(StateConnected)

		if err != nil {
			event.Notify(event.RekeyFailure, err.Error())
		} else {
			event.Notify(event.RekeySuccess, "")
		}

		if errors.Is(err, control.ErrSessionLost) {
			c.session.Expire()
			event.Notify(event.SessionExpiredNeedReconnect, "")
		}
	}()

	secret, err := c.session.Rekey(ctx, c.opts.Load().SharedAEADLabel)
	if err != nil {
		return err
	}

	if err = c.device.UpdateEncryption(c.opts.Load().EncryptionAlgorithm, secret); err != nil {
		return fmt.Errorf("%w: %w", control.ErrSessionLost, err)
	}

	return nil
}

// use setState for events which are initiated by client (e.g. Connect, Reconnect)
func (c *Client) setState(s State) { c.state.Store(int32(s)) }

// use setStateAndNotify for events which are not initiated by client (e.g. rekey)
func (c *Client) setStateAndNotify(s State, e event.Code, data string) {
	c.setState(s)
	event.Notify(e, data)
}

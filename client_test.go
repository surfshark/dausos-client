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
	"testing"
	"time"

	"github.com/surfshark/dausos-client/control"
	"github.com/surfshark/dausos-client/event"
	"github.com/surfshark/dausos-core"
)

// makeRekeyDue puts the session past its rekey time, deadlineIn before its deadline.
func makeRekeyDue(c *Client, deadlineIn time.Duration) {
	now := time.Now().Unix()

	c.session.nextRekeyTime.Store(now - 1)
	c.session.rekeyDeadline.Store(now + int64(deadlineIn.Seconds()))
}

func TestRekeyNotDue(t *testing.T) {
	events := captureEvents(t)

	fc := newFakeControl(testResponse("session-1", 7001))
	dev := &fakeDevice{}
	c := newTestClient(t, fc, dev)

	for _, next := range []int64{0, time.Now().Unix() + 60} {
		c.session.nextRekeyTime.Store(next)

		if err := c.rekeySession(context.Background()); err != nil {
			t.Fatalf("rekeySession: %v", err)
		}
	}

	if fc.rekeyCount() != 0 || len(dev.recorded()) != 0 {
		t.Fatalf("rekeyed before it was due: %d rekeys, device calls %v", fc.rekeyCount(), dev.names())
	}

	if c.State() != StateConnected {
		t.Fatalf("state %d, want connected", c.State())
	}

	events.expect(t)
}

func TestRekeyDue(t *testing.T) {
	events := captureEvents(t)

	fc := newFakeControl(testResponse("session-1", 7001))
	dev := &fakeDevice{}
	c := newTestClient(t, fc, dev)

	var stateDuring State

	fc.onRekey = func() { stateDuring = c.State() }

	makeRekeyDue(c, time.Hour)

	if err := c.rekeySession(context.Background()); err != nil {
		t.Fatalf("rekeySession: %v", err)
	}

	if stateDuring != StateRekeying {
		t.Errorf("state while rekeying %d, want rekeying", stateDuring)
	}

	if c.State() != StateConnected {
		t.Errorf("state after rekey %d, want connected", c.State())
	}

	calls := dev.recorded()
	if len(calls) != 1 || calls[0].name != "UpdateEncryption" {
		t.Fatalf("device calls %v, want one UpdateEncryption", dev.names())
	}

	if !bytes.Equal(calls[0].enc.Secret, fc.lastSecret(t)) {
		t.Error("the device got a secret the server does not have")
	}

	if calls[0].enc.Algorithm != testOptions().EncryptionAlgorithm {
		t.Errorf("the device got algorithm %d", calls[0].enc.Algorithm)
	}

	// The answer schedules the next rekey, so this one does not repeat.
	if err := c.rekeySession(context.Background()); err != nil {
		t.Fatalf("second rekeySession: %v", err)
	}

	if fc.rekeyCount() != 1 {
		t.Fatalf("%d rekeys, want 1", fc.rekeyCount())
	}

	events.expect(t, event.RekeyStarted, event.RekeySuccess)
}

// Too close to the deadline the server may already have dropped the session.
// The client must not rekey; it tells the app to reconnect.
func TestRekeyPastDeadline(t *testing.T) {
	events := captureEvents(t)

	fc := newFakeControl(testResponse("session-1", 7001))
	dev := &fakeDevice{}
	c := newTestClient(t, fc, dev)

	makeRekeyDue(c, rekeyDeadlineBuffer-5*time.Second)

	if err := c.rekeySession(context.Background()); err != nil {
		t.Fatalf("rekeySession: %v", err)
	}

	if fc.rekeyCount() != 0 || len(dev.recorded()) != 0 {
		t.Fatalf("rekeyed past the deadline: %d rekeys, device calls %v", fc.rekeyCount(), dev.names())
	}

	events.expect(t, event.SessionExpiredNeedReconnect)
}

func TestRekeyFailure(t *testing.T) {
	t.Run("server refuses", func(t *testing.T) {
		events := captureEvents(t)

		fc := newFakeControl(testResponse("session-1", 7001))
		fc.rekeyErr = errors.New("unexpected status code 500")
		dev := &fakeDevice{}
		c := newTestClient(t, fc, dev)

		makeRekeyDue(c, time.Hour)

		err := c.rekeySession(context.Background())
		if !errors.Is(err, fc.rekeyErr) {
			t.Fatalf("rekeySession returned %v, want %v", err, fc.rekeyErr)
		}

		// The old key stays in use.
		if len(dev.recorded()) != 0 {
			t.Fatalf("device calls %v after a refused rekey", dev.names())
		}

		if c.State() != StateConnected {
			t.Errorf("state %d, want connected", c.State())
		}

		data := events.expect(t, event.RekeyStarted, event.RekeyFailure)
		if data[1] != err.Error() {
			t.Errorf("failure event carries %q, want %q", data[1], err)
		}

		// The session stays, so the next tick tries again.
		if c.rekeyExpired() {
			t.Fatal("a refused rekey expired the session")
		}

		if err := c.rekeySession(context.Background()); !errors.Is(err, fc.rekeyErr) {
			t.Fatalf("second rekeySession returned %v, want %v", err, fc.rekeyErr)
		}

		if fc.rekeyCount() != 2 {
			t.Fatalf("%d rekeys, want 2", fc.rekeyCount())
		}

		events.expect(t, event.RekeyStarted, event.RekeyFailure)
	})

	// The server has already switched keys, so a key the device will not take
	// loses the session.
	t.Run("device refuses the key", func(t *testing.T) {
		events := captureEvents(t)

		fc := newFakeControl(testResponse("session-1", 7001))
		dev := &fakeDevice{updateEncryptionErr: errors.New("secret is already installed")}
		c := newTestClient(t, fc, dev)

		makeRekeyDue(c, time.Hour)

		err := c.rekeySession(context.Background())
		if !errors.Is(err, dev.updateEncryptionErr) || !errors.Is(err, control.ErrSessionLost) {
			t.Fatalf("rekeySession returned %v, want %v as a lost session", err, dev.updateEncryptionErr)
		}

		if c.State() != StateConnected {
			t.Errorf("state %d, want connected", c.State())
		}

		if !c.needFullReconnect(testOptions(), &DynamicOptions{}) {
			t.Fatal("a reconnect would keep the lost session")
		}

		events.expect(t, event.RekeyStarted, event.RekeyFailure, event.SessionExpiredNeedReconnect)

		// The answer had scheduled the next rekey an hour out. The next tick
		// still asks for the reconnect, and sends no second rekey.
		if err := c.rekeySession(context.Background()); err != nil {
			t.Fatalf("second rekeySession: %v", err)
		}

		if fc.rekeyCount() != 1 {
			t.Fatalf("%d rekeys, want 1", fc.rekeyCount())
		}

		events.expect(t, event.SessionExpiredNeedReconnect)
	})
}

// A session the server will not rekey again is not retried: the client marks
// it expired and tells the app to reconnect.
func TestRekeySessionLost(t *testing.T) {
	events := captureEvents(t)

	fc := newFakeControl(testResponse("session-1", 7001))
	fc.rekeyErr = fmt.Errorf("%w: unexpected status code 404", control.ErrSessionLost)
	dev := &fakeDevice{}
	c := newTestClient(t, fc, dev)

	makeRekeyDue(c, time.Hour)

	if c.needFullReconnect(testOptions(), &DynamicOptions{}) {
		t.Fatal("a full reconnect is needed before the rekey")
	}

	err := c.rekeySession(context.Background())
	if !errors.Is(err, control.ErrSessionLost) {
		t.Fatalf("rekeySession returned %v, want %v", err, control.ErrSessionLost)
	}

	if len(dev.recorded()) != 0 {
		t.Fatalf("device calls %v after a lost session", dev.names())
	}

	if c.State() != StateConnected {
		t.Errorf("state %d, want connected", c.State())
	}

	// The app's reconnect now opens a new session.
	if !c.needFullReconnect(testOptions(), &DynamicOptions{}) {
		t.Fatal("a reconnect would keep the lost session")
	}

	data := events.expect(t, event.RekeyStarted, event.RekeyFailure, event.SessionExpiredNeedReconnect)
	if data[1] != err.Error() {
		t.Errorf("failure event carries %q, want %q", data[1], err)
	}

	// The next tick asks for the reconnect again. It does not send another rekey.
	if err := c.rekeySession(context.Background()); err != nil {
		t.Fatalf("second rekeySession: %v", err)
	}

	if fc.rekeyCount() != 1 {
		t.Fatalf("%d rekeys, want 1", fc.rekeyCount())
	}

	events.expect(t, event.SessionExpiredNeedReconnect)
}

func TestNeedFullReconnect(t *testing.T) {
	current := testOptions()
	current.Transport = "https:443"

	for _, tc := range []struct {
		name       string
		update     DynamicOptions
		deadlineIn time.Duration
		want       bool
	}{
		{name: "empty update", deadlineIn: time.Hour},
		{name: "same server", update: DynamicOptions{ServerAddress: "192.0.2.1"}, deadlineIn: time.Hour},
		{name: "same transport", update: DynamicOptions{Transport: "https:443"}, deadlineIn: time.Hour},
		{name: "default link MTU spelled out", update: DynamicOptions{LinkMTU: OptionsDefaultLinkMTU}, deadlineIn: time.Hour},
		{name: "same credentials", update: DynamicOptions{Username: "user", Password: "pass"}, deadlineIn: time.Hour},
		{name: "new username", update: DynamicOptions{Username: "other"}, deadlineIn: time.Hour, want: true},
		{name: "new password", update: DynamicOptions{Password: "other"}, deadlineIn: time.Hour, want: true},
		{name: "new server", update: DynamicOptions{ServerAddress: "192.0.2.99"}, deadlineIn: time.Hour, want: true},
		{name: "new transport", update: DynamicOptions{Transport: "https:8443"}, deadlineIn: time.Hour, want: true},
		{name: "new link MTU", update: DynamicOptions{LinkMTU: 1400}, deadlineIn: time.Hour, want: true},
		{name: "same label", update: DynamicOptions{SharedAEADLabel: testLabel}, deadlineIn: time.Hour},
		{name: "new label", update: DynamicOptions{SharedAEADLabel: "other-label"}, deadlineIn: time.Hour, want: true},
		{name: "session past its deadline", deadlineIn: -time.Minute, want: true},
		{name: "session close to its deadline", deadlineIn: rekeyDeadlineBuffer - 5*time.Second, want: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := NewClient()
			c.session.rekeyDeadline.Store(time.Now().Unix() + int64(tc.deadlineIn.Seconds()))

			if got := c.needFullReconnect(current, &tc.update); got != tc.want {
				t.Fatalf("needFullReconnect = %v, want %v", got, tc.want)
			}
		})
	}
}

// A network change with nothing else new only rebuilds the sockets: the
// session, the key and the routing stay.
func TestReconnectLight(t *testing.T) {
	fc := newFakeControl(testResponse("session-1", 7001))
	dev := &fakeDevice{}
	c := newTestClient(t, fc, dev)

	td, err := c.Reconnect(&DynamicOptions{}, false)
	if err != nil {
		t.Fatalf("Reconnect: %v", err)
	}

	if td != nil {
		t.Fatalf("light reconnect returned tunnel data %+v, want nil", td)
	}

	calls := dev.recorded()
	if len(calls) != 1 || calls[0].name != "UpdateConn" {
		t.Fatalf("device calls %v, want one UpdateConn", dev.names())
	}

	if calls[0].conn.ServerAddr != "" || len(calls[0].conn.Ports) != 0 {
		t.Fatalf("UpdateConn got %+v, want an empty config", calls[0].conn)
	}

	if fc.connectCount() != 0 || fc.rekeyCount() != 0 {
		t.Fatal("light reconnect talked to the control plane")
	}

	if c.State() != StateConnected {
		t.Fatalf("state %d, want connected", c.State())
	}

	t.Run("device fails", func(t *testing.T) {
		dev.updateConnErr = errors.New("dial: network is unreachable")
		defer func() { dev.updateConnErr = nil }()

		if _, err := c.Reconnect(&DynamicOptions{}, false); !errors.Is(err, dev.updateConnErr) {
			t.Fatalf("Reconnect returned %v, want %v", err, dev.updateConnErr)
		}

		if c.State() != StateDisconnected {
			t.Fatalf("state %d, want disconnected", c.State())
		}
	})
}

// A change of tunnel settings gets a new tunnel from the callback and moves
// the device onto it. The session is not touched: no handshake, no rekey, no
// new sockets, and the state stays connected.
func TestUpdateTunnel(t *testing.T) {
	fc := newFakeControl(testResponse("session-1", 7001))
	dev := &fakeDevice{}
	c := newTestClient(t, fc, dev)

	var (
		asked []TunData
		fd    = 7
	)

	opts := testOptions()
	opts.TunnelOptions = TunnelOptions{TunCreateCallback: func(td TunData) int {
		asked = append(asked, td)

		return fd
	}}
	c.opts.Store(opts)

	if err := c.UpdateTunnel(); err != nil {
		t.Fatalf("UpdateTunnel: %v", err)
	}

	if len(asked) != 1 || asked[0].InternalAddress != "10.0.0.2/31" || asked[0].TunMTU != 1400 {
		t.Fatalf("callback got %+v, want the tunnel data of the running session", asked)
	}

	calls := dev.recorded()
	if len(calls) != 1 || calls[0].name != "UpdateTun" {
		t.Fatalf("device calls %v, want one UpdateTun", dev.names())
	}

	// The device gets the tunnel config it was started with, on the new handle.
	tun := calls[0].tun
	if tun.TunHandle == nil || tun.AddrCIDR != "10.0.0.2/31" || tun.MTU != 1400 || tun.Count != OptionsDefaultStreamCount {
		t.Fatalf("UpdateTun got %+v, want the session's address and MTU on a new handle", tun)
	}

	if fc.connectCount() != 0 || fc.rekeyCount() != 0 {
		t.Fatal("a tunnel update talked to the control plane")
	}

	if c.session.Current().CurrentSessionID != "session-1" || c.State() != StateConnected {
		t.Fatalf("session %q in state %d, want the same session, connected",
			c.session.Current().CurrentSessionID, c.State())
	}

	t.Run("callback fails", func(t *testing.T) {
		fd = -1
		defer func() { fd = 7 }()

		if err := c.UpdateTunnel(); err == nil {
			t.Fatal("a callback that returned no descriptor was accepted")
		}

		if len(dev.recorded()) != 1 {
			t.Fatalf("device calls %v, want none after a failed callback", dev.names())
		}

		if c.State() != StateDisconnected {
			t.Fatalf("state %d, want disconnected", c.State())
		}
	})

	t.Run("device fails", func(t *testing.T) {
		dev.updateTunErr = errors.New("dup tun fd: bad file descriptor")
		defer func() { dev.updateTunErr = nil }()

		if err := c.UpdateTunnel(); !errors.Is(err, dev.updateTunErr) {
			t.Fatalf("UpdateTunnel returned %v, want %v", err, dev.updateTunErr)
		}

		// The same as a failed light reconnect: the caller reconnects.
		if c.State() != StateDisconnected {
			t.Fatalf("state %d, want disconnected", c.State())
		}
	})

	t.Run("succeeds again", func(t *testing.T) {
		if err := c.UpdateTunnel(); err != nil {
			t.Fatalf("UpdateTunnel: %v", err)
		}

		if c.State() != StateConnected {
			t.Fatalf("state %d, want connected", c.State())
		}
	})

	t.Run("caller owns the descriptor", func(t *testing.T) {
		c.opts.Store(testOptions())
		defer c.opts.Store(opts)

		before := len(dev.recorded())

		if err := c.UpdateTunnel(); err == nil {
			t.Fatal("a tunnel given as a descriptor was replaced without a callback to make one")
		}

		if len(dev.recorded()) != before {
			t.Fatalf("device calls %v, want none", dev.names())
		}

		// Refused before anything was tried, so the state is not touched.
		if c.State() != StateConnected {
			t.Fatalf("state %d, want connected", c.State())
		}
	})

	t.Run("after disconnect", func(t *testing.T) {
		_ = c.Disconnect()

		if err := c.UpdateTunnel(); err == nil {
			t.Fatal("a disconnected client updated its tunnel")
		}
	})
}

// A new server means a new session: the old one is closed, a new one opened
// on the new address, and the device gets the new key and the new ports.
func TestReconnectFull(t *testing.T) {
	for _, tc := range []struct {
		name      string
		update    DynamicOptions
		forceFull bool
		wantAddr  string
	}{
		{name: "new server", update: DynamicOptions{ServerAddress: "192.0.2.99"}, wantAddr: "192.0.2.99"},
		{name: "forced", forceFull: true, wantAddr: "192.0.2.1"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			oldControl := newFakeControl(testResponse("session-1", 7001))
			newControl := newFakeControl(testResponse("session-2", 8001))
			newControl.response.InternalAddress = "10.0.0.8/31"

			ft := &fakeTransport{name: "fake:1", client: newControl}
			useTransports(t, ft)

			dev := &fakeDevice{}
			c := newTestClient(t, oldControl, dev)

			td, err := c.Reconnect(&tc.update, tc.forceFull)
			if err != nil {
				t.Fatalf("Reconnect: %v", err)
			}

			if td == nil || td.InternalAddress != "10.0.0.8/31" || !slices.Equal(td.ServerPorts, []uint32{8001}) {
				t.Fatalf("tunnel data %+v, want the new session's", td)
			}

			if len(oldControl.disconnects) != 1 {
				t.Fatal("Reconnect returned before the old session was disconnected")
			}

			if msg := oldControl.nextDisconnect(t); msg.SessionID != "session-1" {
				t.Fatalf("disconnected session %q, want the old one", msg.SessionID)
			}

			if cfg := ft.used()[0]; cfg.Address != tc.wantAddr || cfg.Hostname != "vpn.example.com" {
				t.Fatalf("new session opened against %+v, want address %s", cfg, tc.wantAddr)
			}

			if got := c.session.Current().CurrentSessionID; got != "session-2" {
				t.Fatalf("current session %q, want session-2", got)
			}

			calls := dev.recorded()
			if !slices.Equal(dev.names(), []string{"UpdateEncryption", "UpdateConn"}) {
				t.Fatalf("device calls %v, want UpdateEncryption then UpdateConn", dev.names())
			}

			if !bytes.Equal(calls[0].enc.Secret, newControl.lastSecret(t)) {
				t.Error("the device got a secret the new session does not have")
			}

			wantConn := core.DeviceDynamicConnConfig{ServerAddr: tc.wantAddr, Ports: []uint32{8001}}
			if calls[1].conn.ServerAddr != wantConn.ServerAddr || !slices.Equal(calls[1].conn.Ports, wantConn.Ports) {
				t.Errorf("UpdateConn got %+v, want %+v", calls[1].conn, wantConn)
			}

			if c.State() != StateConnected {
				t.Errorf("state %d, want connected", c.State())
			}
		})
	}

	t.Run("tunnel from a callback", func(t *testing.T) {
		oldControl := newFakeControl(testResponse("session-1", 7001))
		newControl := newFakeControl(testResponse("session-2", 8001))
		newControl.response.InternalAddress = "10.0.0.8/31"
		useTransports(t, &fakeTransport{name: "fake:1", client: newControl})

		dev := &fakeDevice{}
		c := newTestClient(t, oldControl, dev)

		var (
			asked []TunData
			fd    = 7
		)

		opts := testOptions()
		opts.TunnelOptions = TunnelOptions{TunCreateCallback: func(td TunData) int {
			asked = append(asked, td)

			return fd
		}}
		c.opts.Store(opts)

		if _, err := c.Reconnect(&DynamicOptions{}, true); err != nil {
			t.Fatalf("Reconnect: %v", err)
		}

		if len(asked) != 1 || asked[0].InternalAddress != "10.0.0.8/31" {
			t.Fatalf("callback got %+v, want the new session's tunnel data", asked)
		}

		if !slices.Equal(dev.names(), []string{"UpdateEncryption", "UpdateConn", "UpdateTun"}) {
			t.Fatalf("device calls %v, want UpdateEncryption, UpdateConn, UpdateTun", dev.names())
		}

		if tun := dev.recorded()[2].tun; tun.TunHandle == nil || tun.AddrCIDR != "10.0.0.8/31" {
			t.Fatalf("UpdateTun got %+v, want the new address on a new handle", tun)
		}

		fd = -1

		if _, err := c.Reconnect(&DynamicOptions{}, true); err == nil {
			t.Fatal("Reconnect succeeded without a tunnel")
		}

		if names := dev.names(); len(names) != 5 || slices.Contains(names, "Stop") {
			t.Fatalf("device calls %v, want the device updated and left running", names)
		}

		if c.State() != StateDisconnected || !c.rekeyExpired() {
			t.Fatalf("state %d, expired %v; want disconnected and expired", c.State(), c.rekeyExpired())
		}
	})

	t.Run("new session cannot be opened", func(t *testing.T) {
		newControl := newFakeControl(testResponse("session-2", 8001))
		newControl.connectErr = errors.New("unexpected status code 401")
		useTransports(t, &fakeTransport{name: "fake:1", client: newControl})

		dev := &fakeDevice{}
		c := newTestClient(t, newFakeControl(testResponse("session-1", 7001)), dev)

		if _, err := c.Reconnect(&DynamicOptions{}, true); !errors.Is(err, newControl.connectErr) {
			t.Fatalf("Reconnect returned %v, want %v", err, newControl.connectErr)
		}

		if len(dev.recorded()) != 0 {
			t.Fatalf("device calls %v after a failed reconnect", dev.names())
		}

		if c.State() != StateDisconnected {
			t.Fatalf("state %d, want disconnected", c.State())
		}
	})

	// The old session is gone once a full reconnect has started, so the
	// next attempt opens a new one whatever it is asked for.
	t.Run("retry after a failed attempt", func(t *testing.T) {
		newControl := newFakeControl(testResponse("session-2", 8001))
		newControl.connectErr = errors.New("unexpected status code 401")
		useTransports(t, &fakeTransport{name: "fake:1", client: newControl})

		dev := &fakeDevice{}
		c := newTestClient(t, newFakeControl(testResponse("session-1", 7001)), dev)

		update := &DynamicOptions{ServerAddress: "192.0.2.99"}
		if _, err := c.Reconnect(update, false); err == nil {
			t.Fatal("Reconnect succeeded")
		}

		newControl.connectErr = nil

		if td, err := c.Reconnect(update, false); err != nil || td == nil {
			t.Fatalf("Reconnect returned %v, %v; want the new session", td, err)
		}

		if !slices.Equal(dev.names(), []string{"UpdateEncryption", "UpdateConn"}) {
			t.Fatalf("device calls %v, want UpdateEncryption then UpdateConn", dev.names())
		}

		if id := c.session.Current().CurrentSessionID; id != "session-2" {
			t.Fatalf("session %q, want session-2", id)
		}
	})
}

func TestConnectRefused(t *testing.T) {
	for _, tc := range []struct {
		name  string
		state State
	}{
		{"connecting", StateConnecting},
		{"connected", StateConnected},
		{"reconnecting", StateReconnecting},
		{"rekeying", StateRekeying},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ft := &fakeTransport{name: "fake:1", client: newFakeControl(testResponse("session-2", 8001))}
			useTransports(t, ft)

			dev := &fakeDevice{}
			c := newTestClient(t, newFakeControl(testResponse("session-1", 7001)), dev)
			c.setState(tc.state)

			if _, err := c.Connect(testOptions()); err == nil {
				t.Fatal("Connect succeeded")
			}

			if len(ft.used()) != 0 {
				t.Fatal("Connect opened a new session")
			}

			if len(dev.recorded()) != 0 {
				t.Fatalf("device calls %v", dev.names())
			}

			if c.State() != tc.state {
				t.Fatalf("state %d, want %d", c.State(), tc.state)
			}

			if id := c.session.Current().CurrentSessionID; id != "session-1" {
				t.Fatalf("session %q, want session-1", id)
			}
		})
	}
}

func TestConnectAfterFailure(t *testing.T) {
	ft := &fakeTransport{name: "fake:1", err: errors.New("unreachable")}
	useTransports(t, ft)

	c := NewClient()

	for range 2 {
		if _, err := c.Connect(testOptions()); err == nil {
			t.Fatal("Connect succeeded without a server")
		}
	}

	if tries := len(ft.used()); tries != 2 {
		t.Fatalf("server tried %d times, want 2", tries)
	}
}

// A device left running by a failed reconnect is stopped before Connect
// takes a tunnel for the new session.
func TestConnectStopsLeftoverDevice(t *testing.T) {
	useTransports(t, &fakeTransport{name: "fake:1", client: newFakeControl(testResponse("session-2", 8001))})

	dev := &fakeDevice{}
	oldControl := newFakeControl(testResponse("session-1", 7001))
	c := newTestClient(t, oldControl, dev)
	c.setState(StateDisconnected)

	c.startRekey()
	worker := c.rekey

	opts := testOptions()
	opts.TunnelOptions = TunnelOptions{TunCreateCallback: func(TunData) int {
		if !slices.Equal(dev.names(), []string{"Stop"}) {
			t.Errorf("device calls %v before the tunnel is created, want Stop", dev.names())
		}

		return -1
	}}

	if _, err := c.Connect(opts); err == nil {
		t.Fatal("Connect succeeded without a tunnel")
	}

	select {
	case <-worker.done:
	default:
		t.Fatal("the previous rekey worker is still running")
	}

	if id := oldControl.nextDisconnect(t).SessionID; id != "session-1" {
		t.Fatalf("disconnected session %q, want session-1", id)
	}

	if got := oldControl.closeCount(); got != 1 {
		t.Fatalf("previous control client closed %d times, want 1", got)
	}
}

func TestConnectRejectsHostname(t *testing.T) {
	ft := &fakeTransport{name: "fake:1", client: newFakeControl(testResponse("session-1", 7001))}
	useTransports(t, ft)

	opts := testOptions()
	opts.ServerAddress = "vpn.example.com"

	if _, err := NewClient().Connect(opts); err == nil {
		t.Fatal("Connect with a hostname as the server address succeeded")
	}

	if len(ft.used()) != 0 {
		t.Fatal("Connect reached the server")
	}
}

func TestNilOptions(t *testing.T) {
	if _, err := NewClient().Connect(nil); err == nil {
		t.Fatal("Connect without options succeeded")
	}

	dev := &fakeDevice{}
	c := newTestClient(t, newFakeControl(testResponse("session-1", 7001)), dev)

	if _, err := c.Reconnect(nil, false); err != nil {
		t.Fatalf("Reconnect without options: %v", err)
	}

	if !slices.Equal(dev.names(), []string{"UpdateConn"}) {
		t.Fatalf("device calls %v, want UpdateConn", dev.names())
	}
}

func TestReconnectRefused(t *testing.T) {
	t.Run("never connected", func(t *testing.T) {
		if _, err := NewClient().Reconnect(&DynamicOptions{}, false); err == nil {
			t.Fatal("Reconnect on a client that never connected succeeded")
		}
	})

	t.Run("invalid update", func(t *testing.T) {
		dev := &fakeDevice{}
		c := newTestClient(t, newFakeControl(testResponse("session-1", 7001)), dev)

		if _, err := c.Reconnect(&DynamicOptions{Transport: "no-such-transport"}, false); err == nil {
			t.Fatal("Reconnect with an unknown transport succeeded")
		}

		if len(dev.recorded()) != 0 {
			t.Fatalf("device calls %v after a rejected update", dev.names())
		}
	})

	t.Run("after disconnect", func(t *testing.T) {
		fc := newFakeControl(testResponse("session-1", 7001))
		dev := &fakeDevice{}
		c := newTestClient(t, fc, dev)

		if err := c.Disconnect(); err != nil {
			t.Fatalf("Disconnect: %v", err)
		}

		if !slices.Equal(dev.names(), []string{"Stop"}) {
			t.Fatalf("device calls %v, want Stop", dev.names())
		}

		if msg := fc.nextDisconnect(t); msg.SessionID != "session-1" {
			t.Fatalf("disconnect message for session %q", msg.SessionID)
		}

		if c.State() != StateDisconnected {
			t.Fatalf("state %d, want disconnected", c.State())
		}

		if _, err := c.Reconnect(&DynamicOptions{}, false); !errors.Is(err, context.Canceled) {
			t.Fatalf("Reconnect after Disconnect returned %v, want context.Canceled", err)
		}

		if _, err := c.Connect(testOptions()); !errors.Is(err, context.Canceled) {
			t.Fatalf("Connect after Disconnect returned %v, want context.Canceled", err)
		}
	})
}

// An update only changes the fields it sets.
func TestOptionsUpdate(t *testing.T) {
	base := testOptions()
	base.ServerTimeout = 5
	base.LinkMTU = 1400
	base.Transport = "https:443"
	base.EnableControlTransportFallback = ptr(true)

	t.Run("empty update keeps everything", func(t *testing.T) {
		got := base.Update(&DynamicOptions{})

		if got.Username != "user" || got.Password != "pass" || got.ServerHostname != "vpn.example.com" ||
			got.ServerAddress != "192.0.2.1" || got.ServerTimeout != 5 || got.LinkMTU != 1400 ||
			got.Transport != "https:443" || got.SharedAEADLabel != testLabel {
			t.Fatalf("empty update changed the options: %+v", got.DynamicOptions)
		}

		if got.EnableControlTransportFallback == nil || !*got.EnableControlTransportFallback {
			t.Fatal("empty update turned transport fallback off")
		}

		if got.ServerConnCallback == nil || got.TunFd == nil {
			t.Fatal("empty update dropped the static options")
		}
	})

	t.Run("set fields replace", func(t *testing.T) {
		fallback := false

		got := base.Update(&DynamicOptions{
			Username:                       "user2",
			Password:                       "pass2",
			SharedAEADLabel:                "label2",
			ServerHostname:                 "vpn2.example.com",
			ServerAddress:                  "192.0.2.2",
			ServerTimeout:                  9,
			LinkMTU:                        1300,
			Transport:                      "https:8443",
			EnableControlTransportFallback: &fallback,
		})

		if got.Username != "user2" || got.Password != "pass2" || got.ServerHostname != "vpn2.example.com" ||
			got.ServerAddress != "192.0.2.2" || got.ServerTimeout != 9 || got.LinkMTU != 1300 ||
			got.Transport != "https:8443" || got.SharedAEADLabel != "label2" {
			t.Fatalf("update not applied: %+v", got.DynamicOptions)
		}

		if got.EnableControlTransportFallback == nil || *got.EnableControlTransportFallback {
			t.Fatal("update did not turn transport fallback off")
		}

		// The caller's variable must not stay wired into the stored options.
		fallback = true

		if *got.EnableControlTransportFallback {
			t.Fatal("stored options share the caller's fallback variable")
		}

		if base.Username != "user" || !*base.EnableControlTransportFallback {
			t.Fatal("Update changed the options it was called on")
		}
	})
}

// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Netflow UAB (Surfshark)

//go:build !windows

package vpn

import (
	"bytes"
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/surfshark/dausos-client/control"
	"github.com/surfshark/dausos-client/event"
	"github.com/surfshark/dausos-core"
	"github.com/surfshark/dausos-core/models"
	"github.com/surfshark/dausos-crypto/encryption"
	"github.com/surfshark/dausos-crypto/exchange"
)

const (
	testLabel   = "test-label"
	testTimeout = 5 * time.Second
)

func ptr[T any](v T) *T { return &v }

// waitFor polls cond until it holds, failing the test if it never does.
func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()

	deadline := time.Now().Add(testTimeout)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}

		time.Sleep(time.Millisecond)
	}
}

// testOptions returns options that pass Valid. The TUN fd is never used:
// tests that reach the device run against a fakeDevice.
func testOptions() *Options {
	return &Options{
		TunnelOptions: TunnelOptions{TunFd: ptr(3)},
		DynamicOptions: DynamicOptions{
			Username:        "user",
			Password:        "pass",
			SharedAEADLabel: testLabel,
			ServerHostname:  "vpn.example.com",
			ServerAddress:   "192.0.2.1",
		},
		ServerConnCallback:  func(int) bool { return true },
		EncryptionAlgorithm: encryption.AlgorithmAES256GCM,
	}
}

// testControlKey returns the control key both ends derive from secret.
func testControlKey(t *testing.T, secret []byte) []byte {
	t.Helper()

	key, err := encryption.ControlKey(secret, testOptions().EncryptionAlgorithm)
	if err != nil {
		t.Fatalf("ControlKey: %v", err)
	}

	return key
}

// testResponse is what a healthy server answers on connect and rekey.
func testResponse(sessionID string, ports ...uint32) models.SessionServerMessage {
	return models.SessionServerMessage{
		Ports:                ports,
		InternalAddress:      "10.0.0.2/31",
		ServerAddress:        "10.0.0.3/31",
		SessionID:            sessionID,
		TunnelMTU:            1400,
		RekeyIntervalSeconds: 3600,
		RekeyGracePeriod:     300,
		ExitIP:               "198.51.100.1",
		ProtocolVersion:      ProtocolVersionLatest,
	}
}

// fakeControl is a control.Client that plays the server: it answers connect
// and rekey with a real key exchange and records what the client sent.
type fakeControl struct {
	response models.SessionServerMessage
	mutate   func(*models.SessionServerMessage) // changes one answer before it is sent

	connectErr error
	rekeyErr   error
	onRekey    func()

	mux      sync.Mutex
	connects []*models.ConnectClientMessage
	rekeys   []*models.RekeyClientMessage
	secrets  [][]byte // one per answered exchange, as the server derived it
	closes   int

	disconnects chan *models.DisconnectClientMessage
}

func newFakeControl(response models.SessionServerMessage) *fakeControl {
	return &fakeControl{
		response:    response,
		disconnects: make(chan *models.DisconnectClientMessage, 8),
	}
}

func (f *fakeControl) answer(curve, kem []byte) (*models.SessionServerMessage, error) {
	receiver, err := exchange.NewExchangeReceiver(testLabel)
	if err != nil {
		return nil, err
	}

	results, err := receiver.AcceptExchange(curve, kem)
	if err != nil {
		return nil, err
	}

	resp := f.response
	resp.CurvePublic = results.CurvePublic
	resp.CipherText = results.KemCT

	resp.ConfirmationTag, err = encryption.Confirmation(
		results.Secret, testOptions().EncryptionAlgorithm, results.CurvePublic, results.KemCT,
	)
	if err != nil {
		return nil, err
	}

	if f.mutate != nil {
		f.mutate(&resp)
	}

	f.secrets = append(f.secrets, results.Secret)

	return &resp, nil
}

func (f *fakeControl) Connect(_ context.Context, msg *models.ConnectClientMessage) (*models.SessionServerMessage, error) {
	f.mux.Lock()
	defer f.mux.Unlock()

	f.connects = append(f.connects, msg)

	if f.connectErr != nil {
		return nil, f.connectErr
	}

	return f.answer(msg.CurvePublic, msg.KemPublic)
}

func (f *fakeControl) Rekey(_ context.Context, msg *models.RekeyClientMessage) (*models.SessionServerMessage, error) {
	if f.onRekey != nil {
		f.onRekey()
	}

	f.mux.Lock()
	defer f.mux.Unlock()

	f.rekeys = append(f.rekeys, msg)

	if f.rekeyErr != nil {
		return nil, f.rekeyErr
	}

	return f.answer(msg.CurvePublic, msg.KemPublic)
}

func (f *fakeControl) Disconnect(_ context.Context, msg *models.DisconnectClientMessage) error {
	f.disconnects <- msg

	return nil
}

func (f *fakeControl) Check(context.Context) error { return nil }

func (f *fakeControl) Close() error {
	f.mux.Lock()
	defer f.mux.Unlock()

	f.closes++

	return nil
}

func (f *fakeControl) closeCount() int {
	f.mux.Lock()
	defer f.mux.Unlock()

	return f.closes
}

func (f *fakeControl) connectCount() int {
	f.mux.Lock()
	defer f.mux.Unlock()

	return len(f.connects)
}

func (f *fakeControl) rekeyCount() int {
	f.mux.Lock()
	defer f.mux.Unlock()

	return len(f.rekeys)
}

// lastSecret is the secret the server side derived in the latest exchange.
func (f *fakeControl) lastSecret(t *testing.T) []byte {
	t.Helper()

	f.mux.Lock()
	defer f.mux.Unlock()

	if len(f.secrets) == 0 {
		t.Fatal("the fake server has not answered an exchange")
	}

	return f.secrets[len(f.secrets)-1]
}

// nextDisconnect returns the next disconnect message, failing the test if none arrives.
func (f *fakeControl) nextDisconnect(t *testing.T) *models.DisconnectClientMessage {
	t.Helper()

	select {
	case msg := <-f.disconnects:
		return msg
	case <-time.After(testTimeout):
		t.Fatal("timed out waiting for a disconnect message")

		return nil
	}
}

// fakeTransport is a control.Transport that hands out one fakeControl, or fails.
type fakeTransport struct {
	name   string
	client *fakeControl
	err    error

	mux     sync.Mutex
	configs []*control.Config
}

func (f *fakeTransport) Name() string { return f.name }

func (f *fakeTransport) NewClient(cfg *control.Config) (control.Client, error) {
	f.mux.Lock()
	defer f.mux.Unlock()

	f.configs = append(f.configs, cfg)

	if f.err != nil {
		return nil, f.err
	}

	return f.client, nil
}

func (f *fakeTransport) used() []*control.Config {
	f.mux.Lock()
	defer f.mux.Unlock()

	return append([]*control.Config(nil), f.configs...)
}

// useTransports installs the control transports for one test.
func useTransports(t *testing.T, list ...control.Transport) {
	t.Helper()

	control.Transports.Set(list)
	t.Cleanup(func() { control.Transports.Set(nil) })
}

// deviceCall is one call the client made on a fakeDevice.
type deviceCall struct {
	name string
	conn core.DeviceDynamicConnConfig // UpdateConn
	enc  core.DeviceEncryptionConfig  // UpdateEncryption
	tun  core.DeviceTUNConfig         // UpdateTun
}

// fakeDevice is a core.Device that records what the client asks of it.
type fakeDevice struct {
	updateConnErr       error
	updateEncryptionErr error
	updateTunErr        error

	mux   sync.Mutex
	calls []deviceCall
}

func (d *fakeDevice) record(c deviceCall) {
	d.mux.Lock()
	defer d.mux.Unlock()

	d.calls = append(d.calls, c)
}

func (d *fakeDevice) recorded() []deviceCall {
	d.mux.Lock()
	defer d.mux.Unlock()

	return append([]deviceCall(nil), d.calls...)
}

func (d *fakeDevice) names() []string {
	var names []string
	for _, c := range d.recorded() {
		names = append(names, c.name)
	}

	return names
}

func (d *fakeDevice) Start() error { d.record(deviceCall{name: "Start"}); return nil }
func (d *fakeDevice) Stop() error  { d.record(deviceCall{name: "Stop"}); return nil }

func (d *fakeDevice) UpdateConn(c *core.DeviceDynamicConnConfig) error {
	d.record(deviceCall{name: "UpdateConn", conn: *c})

	return d.updateConnErr
}

func (d *fakeDevice) UpdateEncryption(c *core.DeviceEncryptionConfig) error {
	call := deviceCall{name: "UpdateEncryption", enc: *c}
	call.enc.Secret = bytes.Clone(c.Secret)
	d.record(call)

	return d.updateEncryptionErr
}

func (d *fakeDevice) UpdateTun(c *core.DeviceTUNConfig) error {
	d.record(deviceCall{name: "UpdateTun", tun: *c})

	return d.updateTunErr
}

func (d *fakeDevice) SetInterceptor(core.Interceptor) error { return errors.New("not supported") }
func (d *fakeDevice) RemoveInterceptor() error              { return errors.New("not supported") }
func (d *fakeDevice) Stats() (core.Stats, error)            { return core.Stats{}, nil }

// newTestClient returns a client in the state Connect leaves it in, with the
// control client and the device replaced by fakes. The session is not due for
// a rekey and not close to its deadline.
func newTestClient(t *testing.T, fc *fakeControl, dev *fakeDevice) *Client {
	t.Helper()

	c := NewClient()

	c.session.controlClient = fc
	c.session.sessionData = &Session{
		Username:         "user",
		Password:         "pass",
		CurrentSessionID: "session-1",
		WorkerCount:      1,
		Algorithm:        testOptions().EncryptionAlgorithm,
		TunData: TunData{
			InternalAddress: "10.0.0.2/31",
			ServerAddress:   "10.0.0.3/31",
			ServerPorts:     []uint32{7001},
			TunMTU:          1400,
		},
	}

	now := time.Now().Unix()
	c.session.nextRekeyTime.Store(now + 3600)
	c.session.rekeyDeadline.Store(now + 3900)

	c.device.device = dev
	c.opts.Store(testOptions())
	c.setState(StateConnected)

	t.Cleanup(func() { _ = c.Disconnect() })

	return c
}

const sentinelEvent event.Code = "test_sentinel"

// eventLog collects the events the client emits. The hook is global, so
// tests that use it must not run in parallel.
type eventLog struct {
	mux    sync.Mutex
	events []event.Code
	data   []string
}

// captureEvents starts a log that holds only events sent after this call.
func captureEvents(t *testing.T) *eventLog {
	t.Helper()

	l := &eventLog{}

	event.SetHook(func(code event.Code, data string) {
		l.mux.Lock()
		defer l.mux.Unlock()

		l.events = append(l.events, code)
		l.data = append(l.data, data)
	})

	t.Cleanup(func() { event.SetHook(func(event.Code, string) {}) })

	// Events are delivered in order by one goroutine. Whatever earlier tests
	// left in the queue arrives before this sentinel; drop it.
	l.drain(t)

	return l
}

// drain waits until everything sent so far was delivered and returns it.
func (l *eventLog) drain(t *testing.T) (codes []event.Code, data []string) {
	t.Helper()

	if err := event.Send(sentinelEvent, ""); err != nil {
		t.Fatalf("send sentinel event: %v", err)
	}

	waitFor(t, "events to be delivered", func() bool {
		l.mux.Lock()
		defer l.mux.Unlock()

		return len(l.events) > 0 && l.events[len(l.events)-1] == sentinelEvent
	})

	l.mux.Lock()
	defer l.mux.Unlock()

	codes, data = l.events[:len(l.events)-1], l.data[:len(l.data)-1]
	l.events, l.data = nil, nil

	return codes, data
}

// expect checks that exactly these events were sent since the last call.
func (l *eventLog) expect(t *testing.T, want ...event.Code) []string {
	t.Helper()

	got, data := l.drain(t)

	if len(got) != len(want) {
		t.Fatalf("events %v, want %v", got, want)
	}

	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("events %v, want %v", got, want)
		}
	}

	return data
}

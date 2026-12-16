// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Netflow UAB (Surfshark)

package control

import (
	"sync/atomic"
	"time"
)

// Config is the per-connection data Transport needs to open a Client.
type Config struct {
	Hostname string // SNI, and the Host header for HTTP transports
	Address  string // IP or host to dial
	Timeout  time.Duration

	// ConnCallback is invoked with the socket fd before connect, so the caller
	// can keep the control connection outside the tunnel. The return value is
	// ignored.
	ConnCallback func(fd int) bool
}

// Transport opens control-plane clients. Name is the identity used to prefer
// and compare transports, for example "https:443".
type Transport interface {
	Name() string
	NewClient(cfg *Config) (Client, error)
}

// DefaultTransports is the list used when Transports has not been set.
func DefaultTransports() []Transport {
	return []Transport{&HTTPSTransport{}}
}

// Transports is the priority-ordered control-plane list used when opening a
// session and by CheckTransportAvailability. An empty list means DefaultTransports.
var Transports = &TransportRegistry{}

// TransportRegistry holds the priority-ordered control-plane transports.
type TransportRegistry struct {
	list atomic.Pointer[[]Transport]
}

// Set replaces the transport list. The slice is copied.
func (r *TransportRegistry) Set(list []Transport) {
	cp := make([]Transport, len(list))
	copy(cp, list)
	r.list.Store(&cp)
}

// List returns the configured transports, or DefaultTransports when none are set.
func (r *TransportRegistry) List() []Transport {
	p := r.list.Load()
	if p == nil || len(*p) == 0 {
		return DefaultTransports()
	}

	return *p
}

// Find returns the transport whose Name matches, from List().
func (r *TransportRegistry) Find(name string) (Transport, bool) {
	for _, t := range r.List() {
		if t.Name() == name {
			return t, true
		}
	}

	return nil, false
}

// TransportOrder returns control.Transports with the named transport first.
// An empty name, or a name that is not in the list, returns the list as is.
func TransportOrder(preferred string) []Transport {
	list := Transports.List()
	if preferred == "" {
		return list
	}

	var chosen Transport

	rest := make([]Transport, 0, len(list))
	for _, kind := range list {
		if chosen == nil && kind.Name() == preferred {
			chosen = kind
			continue
		}

		rest = append(rest, kind)
	}

	if chosen == nil {
		return list
	}

	out := make([]Transport, 0, len(list))
	out = append(out, chosen)
	out = append(out, rest...)

	return out
}

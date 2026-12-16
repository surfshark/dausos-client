// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Netflow UAB (Surfshark)

package control

import (
	"slices"
	"testing"
)

type namedTransport string

func (n namedTransport) Name() string                      { return string(n) }
func (n namedTransport) NewClient(*Config) (Client, error) { return nil, nil }

func names(list []Transport) []string {
	out := make([]string, len(list))
	for i, t := range list {
		out[i] = t.Name()
	}

	return out
}

// Transports is global, so these tests do not run in parallel.
func TestTransportOrder(t *testing.T) {
	t.Cleanup(func() { Transports.Set(nil) })

	Transports.Set([]Transport{namedTransport("a"), namedTransport("b"), namedTransport("c"), namedTransport("b")})

	for _, tc := range []struct {
		preferred string
		want      []string
	}{
		{"", []string{"a", "b", "c", "b"}},
		{"a", []string{"a", "b", "c", "b"}},
		{"b", []string{"b", "a", "c", "b"}},
		{"c", []string{"c", "a", "b", "b"}},
		{"unknown", []string{"a", "b", "c", "b"}},
	} {
		if got := names(TransportOrder(tc.preferred)); !slices.Equal(got, tc.want) {
			t.Errorf("TransportOrder(%q) = %v, want %v", tc.preferred, got, tc.want)
		}
	}

	// Ordering must not disturb the configured list.
	if got := names(Transports.List()); !slices.Equal(got, []string{"a", "b", "c", "b"}) {
		t.Fatalf("configured list is now %v", got)
	}
}

func TestTransportRegistry(t *testing.T) {
	var r TransportRegistry

	if got := names(r.List()); !slices.Equal(got, []string{"https:443"}) {
		t.Fatalf("default transports %v, want https:443", got)
	}

	if _, ok := r.Find("https:443"); !ok {
		t.Fatal("default transport not found by name")
	}

	list := []Transport{namedTransport("a"), namedTransport("b")}
	r.Set(list)

	// The registry keeps its own copy.
	list[0] = namedTransport("changed")

	if got := names(r.List()); !slices.Equal(got, []string{"a", "b"}) {
		t.Fatalf("transports %v, want a b", got)
	}

	if found, ok := r.Find("b"); !ok || found.Name() != "b" {
		t.Fatal("transport b not found by name")
	}

	if _, ok := r.Find("https:443"); ok {
		t.Fatal("default transport still found after Set")
	}

	r.Set(nil)

	if got := names(r.List()); !slices.Equal(got, []string{"https:443"}) {
		t.Fatalf("transports after Set(nil) %v, want the default", got)
	}
}

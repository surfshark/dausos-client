// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Netflow UAB (Surfshark)

package vpn

import (
	"errors"
	"fmt"
	"net"

	"github.com/surfshark/dausos-client/control"
	"github.com/surfshark/dausos-crypto/encryption"
)

const (
	OptionsDefaultServerTimeout  = 10
	OptionsDefaultWorkerCount    = 1
	OptionsDefaultStreamCount    = 1
	OptionsDefaultTunReaderCount = 1
	OptionsDefaultLinkMTU        = 1500
)

type Options struct {
	TunnelOptions
	DynamicOptions

	ServerConnCallback func(fd int) bool // called before dial

	EncryptionAlgorithm encryption.Algorithm

	WorkerCount    int
	StreamCount    int
	TunReaderCount int

	KeepaliveSeconds int
}

type DynamicOptions struct {
	Username string
	Password string

	SharedAEADLabel string

	ServerHostname string
	ServerAddress  string
	ServerTimeout  int

	LinkMTU int

	Transport                      string
	EnableControlTransportFallback *bool
}

func (o *Options) Valid() error {
	if err := o.TunnelOptions.Valid(); err != nil {
		return err
	}

	if o.Username == "" || o.Password == "" {
		return errors.New("missing credentials")
	}

	if o.ServerConnCallback == nil {
		return errors.New("missing callback")
	}

	if o.ServerHostname == "" || o.ServerAddress == "" {
		return errors.New("missing server data")
	}

	if net.ParseIP(o.ServerAddress) == nil {
		return fmt.Errorf("server address %q is not an IP address", o.ServerAddress)
	}

	if o.Transport != "" {
		if _, ok := control.Transports.Find(o.Transport); !ok {
			names := make([]string, 0)
			for _, t := range control.Transports.List() {
				names = append(names, t.Name())
			}

			return fmt.Errorf("unknown transport %q: must be one of %v", o.Transport, names)
		}
	}

	return nil
}

func (o *Options) Update(opts *DynamicOptions) *Options {
	updated := *o

	if opts.Username != "" {
		updated.Username = opts.Username
	}

	if opts.Password != "" {
		updated.Password = opts.Password
	}

	if opts.SharedAEADLabel != "" {
		updated.SharedAEADLabel = opts.SharedAEADLabel
	}

	if opts.ServerHostname != "" {
		updated.ServerHostname = opts.ServerHostname
	}

	if opts.ServerAddress != "" {
		updated.ServerAddress = opts.ServerAddress
	}

	if opts.ServerTimeout != 0 {
		updated.ServerTimeout = opts.ServerTimeout
	}

	if opts.Transport != "" {
		updated.Transport = opts.Transport
	}

	if opts.LinkMTU != 0 {
		updated.LinkMTU = opts.LinkMTU
	}

	if opts.EnableControlTransportFallback != nil {
		updated.EnableControlTransportFallback = new(*opts.EnableControlTransportFallback)
	}

	return &updated
}

func (o *Options) getServerTimeout() int {
	if o.ServerTimeout > 0 {
		return o.ServerTimeout
	}

	return OptionsDefaultServerTimeout
}

func (o *Options) getWorkerCount() int {
	if o.WorkerCount > 0 {
		return o.WorkerCount
	}

	return OptionsDefaultWorkerCount
}

func (o *Options) getStreamCount() int {
	if o.StreamCount > 0 {
		return o.StreamCount
	}

	return OptionsDefaultStreamCount
}

func (o *Options) getTunReaderCount() int {
	if o.TunReaderCount > 0 {
		return o.TunReaderCount
	}

	return OptionsDefaultTunReaderCount
}

func (o *Options) getLinkMTU() int {
	if o.LinkMTU > 0 {
		return o.LinkMTU
	}

	return OptionsDefaultLinkMTU
}

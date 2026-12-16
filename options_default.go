// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Netflow UAB (Surfshark)

//go:build !windows

package vpn

import (
	"errors"

	"github.com/surfshark/dausos-core"
)

const OptionsDefaultTUNName = "utun15"

func NewTunnelHandle(opts TunnelOptions, tunData TunData) (core.TunHandle, error) {
	tunFd := opts.TunCreateCallback(tunData)
	if tunFd < 0 {
		return nil, errors.New("failed to create tun")
	}

	return core.NewTunHandle(opts.getTUNName(), tunFd), nil
}

func GetTunnelHandle(opts TunnelOptions, tunData TunData) (core.TunHandle, error) {
	if opts.TunFd == nil {
		return NewTunnelHandle(opts, tunData)
	}

	return core.NewTunHandle(opts.getTUNName(), *opts.TunFd), nil
}

type TunnelOptions struct {
	TunName           string
	TunFd             *int
	TunCreateCallback func(TunData) int
}

func (o *TunnelOptions) Valid() error {
	if o.TunFd == nil && o.TunCreateCallback == nil {
		return errors.New("missing tun fd or tun create callback")
	}

	return nil
}

func (o *TunnelOptions) getTUNName() string {
	if o.TunName != "" {
		return o.TunName
	}

	return OptionsDefaultTUNName
}

func (o *TunnelOptions) shouldRecreateTun() bool {
	return o.TunCreateCallback != nil
}

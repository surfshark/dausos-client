// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Netflow UAB (Surfshark)

package vpn

import (
	"errors"

	"github.com/surfshark/dausos-core"
)

const OptionsDefaultTUNName = "Dausos"

func NewTunnelHandle(opts TunnelOptions, _ TunData) (core.TunHandle, error) {
	return opts.Tunnel, nil
}

func GetTunnelHandle(opts TunnelOptions, tunData TunData) (core.TunHandle, error) {
	return NewTunnelHandle(opts, tunData)
}

type TunnelOptions struct {
	Tunnel      core.TunHandle
	AdapterName string
}

func (o *TunnelOptions) Valid() error {
	if o.Tunnel == nil {
		return errors.New("missing tunnel")
	}

	return nil
}

func (o *TunnelOptions) getTUNName() string {
	if o.AdapterName != "" {
		return o.AdapterName
	}

	return OptionsDefaultTUNName
}

func (o *TunnelOptions) shouldRecreateTun() bool {
	return false
}

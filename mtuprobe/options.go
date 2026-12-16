// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Netflow UAB (Surfshark)

package mtuprobe

import (
	"fmt"
	"time"

	"github.com/surfshark/dausos-core/utils"
)

const (
	defaultMinMtu                 = 1280
	defaultMaxMtu                 = 1500
	defaultTimeout                = 2 * time.Second
	defaultTimeoutAfterFirstReply = 500 * time.Millisecond
	defaultSendInterval           = 5 * time.Millisecond
	defaultAlignment              = 1
)

type Options struct {
	Min                    int
	Max                    int
	Timeout                time.Duration
	TimeoutAfterFirstReply time.Duration
	SendInterval           time.Duration
	Alignment              int
	ConnCB                 func(fd int) bool
}

func (o *Options) applyDefaults() {
	if o.Min <= 0 {
		o.Min = defaultMinMtu
	}
	if o.Max <= 0 {
		o.Max = defaultMaxMtu
	}
	if o.Timeout <= 0 {
		o.Timeout = defaultTimeout
	}
	if o.TimeoutAfterFirstReply <= 0 {
		o.TimeoutAfterFirstReply = defaultTimeoutAfterFirstReply
	}
	if o.SendInterval <= 0 {
		o.SendInterval = defaultSendInterval
	}
	if o.Alignment <= 0 {
		o.Alignment = defaultAlignment
	}
}

func (o *Options) validate() error {
	if o.Min > o.Max {
		return fmt.Errorf("mtuprobe: Min (%d) must be <= Max (%d)", o.Min, o.Max)
	}

	if o.Min < utils.MinMTU {
		return fmt.Errorf("mtuprobe: Min (%d) must be >= %d", o.Min, utils.MinMTU)
	}

	if o.Max > utils.MaxMTU {
		return fmt.Errorf("mtuprobe: Max (%d) must be <= %d", o.Max, utils.MaxMTU)
	}

	return nil
}

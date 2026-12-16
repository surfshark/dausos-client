// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Netflow UAB (Surfshark)

//go:build darwin

package mtuprobe

import (
	"time"

	"golang.org/x/sys/unix"
)

func setDontFragment(fd int) error {
	return unix.SetsockoptInt(fd, unix.IPPROTO_IP, unix.IP_DONTFRAG, 1)
}

// warmPMTUCache sends one max-size DF packet to prime the route PMTU cache.
func (p *probe) warmPMTUCache() {
	b, err := echoRequest(cacheWarmSeq, defaultMaxMtu-icmpv4Overhead, p.runID)
	if err != nil {
		return
	}

	_, _ = p.conn.WriteTo(b, p.dst)

	select {
	case <-p.finished:
		return
	case <-time.After(defaultSendInterval):
	}
}

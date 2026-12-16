// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Netflow UAB (Surfshark)

//go:build linux

package mtuprobe

import "golang.org/x/sys/unix"

func setDontFragment(fd int) error {
	return unix.SetsockoptInt(fd, unix.IPPROTO_IP, unix.IP_MTU_DISCOVER, unix.IP_PMTUDISC_PROBE)
}

// warmPMTUCache is a no-op on Linux. setDontFragment uses IP_PMTUDISC_PROBE,
// which tells the kernel not to use or update path MTU cache for this socket.
func (p *probe) warmPMTUCache() {}

// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Netflow UAB (Surfshark)

//go:build windows

package mtuprobe

import "golang.org/x/sys/windows"

func setDontFragment(fd int) error {
	return windows.SetsockoptInt(windows.Handle(fd), windows.IPPROTO_IP, 14, 1)
}

// warmPMTUCache is a no-op on Windows. The DF bit is enforced per-packet,
// so there is no route PMTU cache to prime.
func (p *probe) warmPMTUCache() {}

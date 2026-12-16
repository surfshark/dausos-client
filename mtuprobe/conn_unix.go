// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Netflow UAB (Surfshark)

//go:build linux || darwin

package mtuprobe

import (
	"errors"
	"net"
	"os"

	"golang.org/x/sys/unix"
)

// newICMPConn creates a datagram ICMP socket with the dont-fragment bit set so oversized probes fail.
func newICMPConn(_ net.IP, connCB func(fd int) bool) (net.PacketConn, error) {
	// On Linux an unprivileged ICMP socket needs the process group inside
	// net.ipv4.ping_group_range; the reference client runs as root.
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM, unix.IPPROTO_ICMP)
	if err != nil {
		return nil, err
	}

	if err := setDontFragment(fd); err != nil {
		_ = unix.Close(fd)
		return nil, err
	}

	if connCB != nil && !connCB(fd) {
		_ = unix.Close(fd)
		return nil, errors.New("socket callback failed")
	}

	f := os.NewFile(uintptr(fd), "icmp-datagram")

	defer func() {
		_ = f.Close()
	}()

	return net.FilePacketConn(f)
}

// newProbeAddr returns the destination address type a datagram-oriented ICMP
// socket expects on Unix (*net.UDPAddr).
func newProbeAddr(ip net.IP) net.Addr {
	return &net.UDPAddr{IP: ip}
}

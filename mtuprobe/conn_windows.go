// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Netflow UAB (Surfshark)

//go:build windows

package mtuprobe

import (
	"errors"
	"net"
	"os"
	"syscall"

	"golang.org/x/sys/windows"
)

// newICMPConn creates a raw ICMP socket with the dont-fragment bit set so oversized probes fail.
func newICMPConn(dst net.IP, connCB func(fd int) bool) (net.PacketConn, error) {
	fd, err := windows.Socket(windows.AF_INET, windows.SOCK_RAW, windows.IPPROTO_ICMP)
	if err != nil {
		return nil, err
	}

	if err := setDontFragment(int(fd)); err != nil {
		_ = windows.Closesocket(fd)
		return nil, err
	}

	if connCB != nil && !connCB(int(fd)) {
		_ = windows.Closesocket(fd)
		return nil, errors.New("socket callback failed")
	}

	if err := windows.Bind(fd, bindAddr(dst, connCB)); err != nil {
		_ = windows.Closesocket(fd)
		return nil, err
	}

	f := os.NewFile(uintptr(fd), "icmp-raw")

	defer func() {
		_ = f.Close()
	}()

	return net.FilePacketConn(f)
}

func bindAddr(dst net.IP, connCB func(fd int) bool) *windows.SockaddrInet4 {
	sa := &windows.SockaddrInet4{}

	dialer := net.Dialer{}

	if connCB != nil {
		dialer.Control = func(_, _ string, rc syscall.RawConn) error {
			return tuneRawConn(rc, connCB)
		}
	}

	// dialing UDP sends nothing — it only resolves the route; port 9 (discard) is arbitrary
	c, err := dialer.Dial("udp4", net.JoinHostPort(dst.String(), "9"))
	if err != nil {
		return sa
	}

	defer func() {
		_ = c.Close()
	}()

	local, ok := c.LocalAddr().(*net.UDPAddr)
	if !ok {
		return sa
	}

	if ip4 := local.IP.To4(); ip4 != nil {
		copy(sa.Addr[:], ip4)
	}

	return sa
}

// newProbeAddr returns the destination address type a raw ICMP
// socket expects on Windows (*net.IPAddr).
func newProbeAddr(ip net.IP) net.Addr {
	return &net.IPAddr{IP: ip}
}

func tuneRawConn(rc syscall.RawConn, connCB func(fd int) bool) error {
	var tuneErr error

	if err := rc.Control(func(fd uintptr) {
		if !connCB(int(fd)) {
			tuneErr = errors.New("socket callback failed")
		}
	}); err != nil {
		return err
	}

	return tuneErr
}

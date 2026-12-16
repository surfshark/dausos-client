// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Netflow UAB (Surfshark)

package mtuprobe

import "net"

// sourceIP extracts the IPv4 source address of a reply, handling both
// datagram-oriented (*net.UDPAddr, Unix) and raw (*net.IPAddr, Windows) ICMP sockets.
func sourceIP(addr net.Addr) net.IP {
	switch a := addr.(type) {
	case *net.UDPAddr:
		return a.IP
	case *net.IPAddr:
		return a.IP
	default:
		return nil
	}
}

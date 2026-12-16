// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Netflow UAB (Surfshark)

package vpn

import "github.com/surfshark/dausos-crypto/encryption"

type TunData struct {
	InternalAddress string
	ServerAddress   string
	ServerPorts     []uint32
	TunMTU          int
}

type Session struct {
	Username, Password string
	CurrentSessionID   string
	Algorithm          encryption.Algorithm
	ControlKey         []byte

	WorkerCount int

	TunData
}

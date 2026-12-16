// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Netflow UAB (Surfshark)

package vpn

import "fmt"

// Protocol versions, oldest first. The client offers ProtocolVersionLatest
// on /connect and checks the version the server answers with. Add a new
// version above protocolVersionCount.
const (
	ProtocolVersion0 = iota
	ProtocolVersion1

	protocolVersionCount // keep last
)

// ProtocolVersionLatest is the newest version this client speaks.
const ProtocolVersionLatest = protocolVersionCount - 1

// validateProtocolVersion checks the version the server answered with. A
// server that sends none answers 0; anything below ProtocolVersion0 or above
// ProtocolVersionLatest is an error.
func validateProtocolVersion(version int) error {
	if version < ProtocolVersion0 || version > ProtocolVersionLatest {
		return fmt.Errorf(
			"unsupported protocol version %d, supported %d to %d",
			version,
			ProtocolVersion0,
			ProtocolVersionLatest,
		)
	}

	return nil
}

// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Netflow UAB (Surfshark)

package control

import (
	"context"
	"errors"

	"github.com/surfshark/dausos-core/models"
)

var ErrSessionLost = errors.New("session lost")

// Client is the control-plane session API. Implementations speak whatever
// protocol they like; the messages are the core models.
type Client interface {
	Connect(ctx context.Context, msg *models.ConnectClientMessage) (*models.SessionServerMessage, error)
	Rekey(ctx context.Context, msg *models.RekeyClientMessage) (*models.SessionServerMessage, error)
	Disconnect(ctx context.Context, msg *models.DisconnectClientMessage) error
	Check(ctx context.Context) error
	Close() error
}

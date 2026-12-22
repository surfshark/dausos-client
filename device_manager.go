// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Netflow UAB (Surfshark)

package vpn

import (
	"errors"
	"fmt"
	"sync"

	"github.com/surfshark/dausos-core"
	"github.com/surfshark/dausos-core/log"
	"github.com/surfshark/dausos-crypto/encryption"
)

const (
	DeviceConnReadWorkerCount = 1
	DeviceConnReadCSize       = 4096
	DeviceTUNReadCSize        = 4096
)

type deviceManager struct {
	device core.Device

	mux sync.Mutex
}

func (d *deviceManager) Start(
	opts *Options,
	session *Session,
	tunHandle core.TunHandle,
	secret []byte,
) error {
	device, err := core.NewClientDevice(
		&core.DeviceTUNConfig{
			Count:       opts.getStreamCount(),
			MTU:         session.TunMTU,
			AddrCIDR:    session.InternalAddress,
			ReadCSize:   DeviceTUNReadCSize,
			ReaderCount: opts.getTunReaderCount(),
			TunHandle:   tunHandle,
		},
		&core.ClientConnConfig{
			CallbackFn:       opts.ServerConnCallback,
			ReadCSize:        DeviceConnReadCSize,
			ReaderCount:      DeviceConnReadWorkerCount,
			KeepaliveSeconds: opts.KeepaliveSeconds,
			DeviceDynamicConnConfig: core.DeviceDynamicConnConfig{
				ServerAddr: opts.ServerAddress,
				Ports:      session.ServerPorts,
			},
		},
		&core.DeviceEncryptionConfig{
			Algorithm:               opts.EncryptionAlgorithm,
			Secret:                  secret,
			EncryptTransporterCount: session.WorkerCount,
		},
	)
	if err != nil {
		return fmt.Errorf("new device: %w", err)
	}

	d.mux.Lock()
	defer d.mux.Unlock()

	if err = device.Start(); err != nil {
		return fmt.Errorf("start device: %w", err)
	}

	d.device = device

	log.Info("Successfully started device...")

	return nil
}

func (d *deviceManager) Stop() {
	d.mux.Lock()
	defer d.mux.Unlock()

	if d.device != nil {
		log.Debug("Stopping device...")

		_ = d.device.Stop()
		d.device = nil
	}
}

func (d *deviceManager) UpdateConn(cfg *core.DeviceDynamicConnConfig) error {
	d.mux.Lock()
	defer d.mux.Unlock()

	if d.device == nil {
		return errors.New("device is not initialized")
	}

	return d.device.UpdateConn(cfg)
}

func (d *deviceManager) UpdateEncryption(algorithm encryption.Algorithm, secret []byte) error {
	d.mux.Lock()
	defer d.mux.Unlock()

	if d.device == nil {
		return errors.New("device is not initialized")
	}

	return d.device.UpdateEncryption(&core.DeviceEncryptionConfig{
		Algorithm: algorithm,
		Secret:    secret,
	})
}

func (d *deviceManager) UpdateTun(opts *Options, session *Session, tunHandle core.TunHandle) error {
	d.mux.Lock()
	defer d.mux.Unlock()

	if d.device == nil {
		return errors.New("device is not initialized")
	}

	return d.device.UpdateTun(&core.DeviceTUNConfig{
		Count:       opts.getStreamCount(),
		MTU:         session.TunMTU,
		AddrCIDR:    session.InternalAddress,
		ReadCSize:   DeviceTUNReadCSize,
		ReaderCount: opts.getTunReaderCount(),
		TunHandle:   tunHandle,
	})
}

func (d *deviceManager) SetInterceptor(i core.Interceptor) error {
	d.mux.Lock()
	defer d.mux.Unlock()

	if d.device == nil {
		return errors.New("device is not initialized")
	}

	return d.device.SetInterceptor(i)
}

func (d *deviceManager) RemoveInterceptor() error {
	d.mux.Lock()
	defer d.mux.Unlock()

	if d.device == nil {
		return errors.New("device is not initialized")
	}

	return d.device.RemoveInterceptor()
}

func (d *deviceManager) Stats() (core.Stats, error) {
	d.mux.Lock()
	defer d.mux.Unlock()

	if d.device == nil {
		return core.Stats{}, errors.New("device is not initialized")
	}

	return d.device.Stats()
}

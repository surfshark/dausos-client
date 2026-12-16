// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Netflow UAB (Surfshark)

package vpn

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/surfshark/dausos-client/control"
)

const checkTransportTimeoutSeconds = 5 // make timeout shorter than default

// CheckTransportAvailability probes control.Transports and returns the ones that
// answered /check, in the configured order. Can be used to speed up connection time.
func CheckTransportAvailability(
	hostname, address string,
	callback func(fd int) bool,
) ([]control.Transport, error) {
	list := control.Transports.List()

	var mu sync.Mutex

	var errs []error

	answered := make([]bool, len(list))

	var wg sync.WaitGroup

	for i, kind := range list {
		wg.Add(1)

		go func() {
			defer wg.Done()

			apiClient, err := kind.NewClient(&control.Config{
				Hostname:     hostname,
				Address:      address,
				Timeout:      checkTransportTimeoutSeconds * time.Second,
				ConnCallback: callback,
			})
			if err != nil {
				mu.Lock()
				errs = append(errs, fmt.Errorf("%s: %w", kind.Name(), err))
				mu.Unlock()
				return
			}

			defer apiClient.Close()

			if err = apiClient.Check(context.Background()); err != nil {
				mu.Lock()
				errs = append(errs, fmt.Errorf("%s: %w", kind.Name(), err))
				mu.Unlock()
				return
			}

			mu.Lock()
			answered[i] = true
			mu.Unlock()
		}()
	}

	wg.Wait()

	result := make([]control.Transport, 0, len(list))
	for i, kind := range list {
		if answered[i] {
			result = append(result, kind)
		}
	}

	return result, errors.Join(errs...)
}

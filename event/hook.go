// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Netflow UAB (Surfshark)

package event

import (
	"errors"
	"sync"
	"sync/atomic"
)

const (
	UnknownCode Code = ""

	RekeyProcessStarted         Code = "rekey_process_started"
	RekeyProcessFinished        Code = "rekey_process_finished"
	RekeyStarted                Code = "rekey_started"
	RekeySuccess                Code = "rekey_success"
	RekeyFailure                Code = "rekey_failure"
	SessionExpiredNeedReconnect Code = "session_expired_need_reconnect"
)

// Code identifies an event passed to a Hook.
//
// Embedding clients define their own codes as event.Code string constants in
// their own package and pass them to Notify or Send.
// Prefix those names so they do not collide with codes defined here.
type Code string

type Hook func(Code, string)

type queuedEvent struct {
	code Code
	data string
}

const eventQueueSize = 256

var (
	globalHookRef atomic.Pointer[Hook]
	eventChan     = make(chan queuedEvent, eventQueueSize)
	startOnce     sync.Once
)

func SetHook(hook Hook) {
	if hook == nil {
		globalHookRef.Store(nil)

		return
	}

	globalHookRef.Store(&hook)

	startOnce.Do(func() {
		go func() {
			for e := range eventChan {
				if hook := globalHookRef.Load(); hook != nil {
					(*hook)(e.code, e.data)
				}
			}
		}()
	})
}

func Notify(code Code, data string) {
	_ = Send(code, data)
}

func Send(code Code, data string) error {
	if globalHookRef.Load() == nil {
		return errors.New("hook not set up")
	}

	select {
	case eventChan <- queuedEvent{code: code, data: data}:
	default:
		return errors.New("event queue is full")
	}

	return nil
}

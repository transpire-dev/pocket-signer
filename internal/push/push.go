// Copyright 2027 Gavin Carothers
// SPDX-License-Identifier: Apache-2.0

package push

import (
	"context"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/transpire-dev/pocket-signer/internal/state"
)

const (
	defaultHTTPTimeout = 10 * time.Second
	maxErrorBodyBytes  = 256
	wakeTitle          = "Pocket Signer"
	wakeBody           = "Signature request waiting"
)

// Notifier sends a dumb wake-up notification containing only an opaque request ID.
// Implementations must never include SSH challenges, hostnames, keys, or signatures.
type Notifier interface {
	Wake(ctx context.Context, reqID string) error
}

// NoneNotifier is a no-op notifier used when push wake-ups are disabled.
type NoneNotifier struct{}

// Wake does nothing and returns nil.
func (NoneNotifier) Wake(context.Context, string) error { return nil }

// ForDevice constructs the configured push notifier for dev.
func ForDevice(cfg state.Config, dev state.Device) (Notifier, error) {
	switch dev.Push.Mode {
	case "", state.PushNone:
		return NoneNotifier{}, nil
	case state.PushNtfy:
		if dev.Push.NtfyURL == "" {
			return nil, errors.New("push: ntfy mode requires ntfy_url")
		}
		return NewNtfy(dev.Push.NtfyURL, dev.Push.NtfyToken, nil), nil
	case state.PushAPNs:
		return NewAPNs(cfg.APNs, dev.Push.APNsDeviceToken, nil)
	case state.PushWebhook:
		if dev.Push.WebhookURL == "" {
			return nil, errors.New("push: webhook mode requires webhook_url")
		}
		return NewWebhook(dev.Push.WebhookURL, dev.Push.WebhookToken, nil), nil
	default:
		return nil, fmt.Errorf("push: unsupported push mode %q", dev.Push.Mode)
	}
}

func readBoundedErrorBody(r io.Reader) string {
	b, _ := io.ReadAll(io.LimitReader(r, maxErrorBodyBytes))
	_, _ = io.Copy(io.Discard, r)
	return string(b)
}

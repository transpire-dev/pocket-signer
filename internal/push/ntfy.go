// Copyright 2027 Gavin Carothers
// SPDX-License-Identifier: Apache-2.0

package push

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
)

// NtfyNotifier sends a dumb wake-up ping via an ntfy HTTP endpoint.
type NtfyNotifier struct {
	endpoint string
	token    string
	client   *http.Client
}

// NewNtfy returns a Notifier that POSTs wake-up alerts to endpoint.
func NewNtfy(endpoint, token string, client *http.Client) Notifier {
	if client == nil {
		client = &http.Client{Timeout: defaultHTTPTimeout}
	}
	return &NtfyNotifier{
		endpoint: endpoint,
		token:    token,
		client:   client,
	}
}

// Wake sends a minimal wake-up ping to the configured ntfy topic.
func (n *NtfyNotifier) Wake(ctx context.Context, reqID string) error {
	if reqID == "" {
		return errors.New("push: ntfy reqID must not be empty")
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, n.endpoint, strings.NewReader(wakeBody))
	if err != nil {
		return fmt.Errorf("push: build ntfy request: %w", err)
	}
	req.Header.Set("Title", wakeTitle)
	req.Header.Set("Click", "pocketsigner://approve?req="+url.QueryEscape(reqID))
	req.Header.Set("Tags", "key")
	if n.token != "" {
		req.Header.Set("Authorization", "Bearer "+n.token)
	}

	resp, err := n.client.Do(req)
	if err != nil {
		return fmt.Errorf("push: send ntfy request: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		body := strings.TrimSpace(readBoundedErrorBody(resp.Body))
		if body != "" {
			return fmt.Errorf("push: ntfy returned HTTP %d: %s", resp.StatusCode, body)
		}
		return fmt.Errorf("push: ntfy returned HTTP %d", resp.StatusCode)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	return nil
}

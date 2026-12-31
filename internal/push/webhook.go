// Copyright 2027 Gavin Carothers
// SPDX-License-Identifier: Apache-2.0

package push

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
)

// WebhookNotifier sends a dumb JSON wake-up ping to an HTTP endpoint.
type WebhookNotifier struct {
	endpoint string
	token    string
	client   *http.Client
}

type webhookPayload struct {
	Event     string `json:"event"`
	RequestID string `json:"request_id"`
}

// NewWebhook returns a Notifier that POSTs JSON wake-up events to endpoint.
func NewWebhook(endpoint, token string, client *http.Client) Notifier {
	if client == nil {
		client = &http.Client{Timeout: defaultHTTPTimeout}
	}
	return &WebhookNotifier{
		endpoint: endpoint,
		token:    token,
		client:   client,
	}
}

// Wake sends {"event":"sign_request","request_id":"<reqID>"} to the webhook URL.
func (w *WebhookNotifier) Wake(ctx context.Context, reqID string) error {
	if reqID == "" {
		return errors.New("push: webhook reqID must not be empty")
	}

	payload, err := json.Marshal(webhookPayload{
		Event:     "sign_request",
		RequestID: reqID,
	})
	if err != nil {
		return fmt.Errorf("push: encode webhook payload: %w", err)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, w.endpoint, bytes.NewReader(payload))
	if err != nil {
		return fmt.Errorf("push: build webhook request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	if w.token != "" {
		req.Header.Set("Authorization", "Bearer "+w.token)
	}

	resp, err := w.client.Do(req)
	if err != nil {
		return fmt.Errorf("push: send webhook request: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		body := strings.TrimSpace(readBoundedErrorBody(resp.Body))
		if body != "" {
			return fmt.Errorf("push: webhook returned HTTP %d: %s", resp.StatusCode, body)
		}
		return fmt.Errorf("push: webhook returned HTTP %d", resp.StatusCode)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	return nil
}

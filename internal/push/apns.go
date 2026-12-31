// Copyright 2027 Gavin Carothers
// SPDX-License-Identifier: Apache-2.0

package push

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/transpire-dev/pocket-signer/internal/state"
)

const (
	apnsProdBaseURL    = "https://api.push.apple.com"
	apnsSandboxBaseURL = "https://api.sandbox.push.apple.com"
	// Apple requires provider tokens to be refreshed within 60 minutes.
	apnsJWTRefreshInterval = 45 * time.Minute
	maxAPNsKeyBytes        = 64 * 1024
)

// APNsNotifier delivers dumb wake-up alerts directly via Apple Push Notification service
// using ES256 provider JWTs signed with a .p8 ECDSA P-256 key.
type APNsNotifier struct {
	teamID      string
	keyID       string
	bundleID    string
	deviceToken string
	key         *ecdsa.PrivateKey
	baseURL     string
	client      *http.Client
	now         func() time.Time

	mu        sync.Mutex
	cachedJWT string
	cachedAt  time.Time
}

type apnsPayload struct {
	APS   apnsAPS `json:"aps"`
	ReqID string  `json:"req_id"`
}

type apnsAPS struct {
	Alert apnsAlert `json:"alert"`
	Sound string    `json:"sound"`
}

type apnsAlert struct {
	Title string `json:"title"`
	Body  string `json:"body"`
}

// NewAPNs loads the PKCS#8 .p8 key specified by cfg.KeyPath and returns an APNs Notifier.
func NewAPNs(cfg state.APNsConfig, deviceToken string, client *http.Client) (Notifier, error) {
	if cfg.TeamID == "" {
		return nil, errors.New("push: APNs team_id must not be empty")
	}
	if cfg.KeyID == "" {
		return nil, errors.New("push: APNs key_id must not be empty")
	}
	if cfg.KeyPath == "" {
		return nil, errors.New("push: APNs key_path must not be empty")
	}
	if cfg.BundleID == "" {
		return nil, errors.New("push: APNs bundle_id must not be empty")
	}
	if deviceToken == "" {
		return nil, errors.New("push: APNs device token must not be empty")
	}

	priv, err := loadAPNsPrivateKey(cfg.KeyPath)
	if err != nil {
		return nil, err
	}

	if client == nil {
		client = &http.Client{Timeout: defaultHTTPTimeout}
	}
	baseURL := apnsProdBaseURL
	if cfg.Sandbox {
		baseURL = apnsSandboxBaseURL
	}

	return &APNsNotifier{
		teamID:      cfg.TeamID,
		keyID:       cfg.KeyID,
		bundleID:    cfg.BundleID,
		deviceToken: deviceToken,
		key:         priv,
		baseURL:     baseURL,
		client:      client,
		now:         time.Now,
	}, nil
}

func loadAPNsPrivateKey(path string) (*ecdsa.PrivateKey, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, fmt.Errorf("push: open APNs key %s: %w", path, err)
	}
	defer f.Close()

	// Stat the open descriptor to avoid a TOCTOU race between permission check and read.
	info, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("push: stat APNs key %s: %w", path, err)
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("push: APNs key %s is not a regular file", path)
	}
	if perm := info.Mode().Perm(); perm&0o077 != 0 {
		return nil, fmt.Errorf("push: %w: %04o on %s (want 0600)", state.ErrInsecurePermissions, perm, path)
	}

	pemData, err := io.ReadAll(io.LimitReader(f, maxAPNsKeyBytes+1))
	if err != nil {
		return nil, fmt.Errorf("push: read APNs key %s: %w", path, err)
	}
	if len(pemData) > maxAPNsKeyBytes {
		return nil, fmt.Errorf("push: APNs key %s exceeds %d bytes", path, maxAPNsKeyBytes)
	}
	block, _ := pem.Decode(pemData)
	if block == nil {
		return nil, errors.New("push: APNs key file contains no PEM block")
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("push: parse APNs PKCS#8 key: %w", err)
	}
	priv, ok := parsed.(*ecdsa.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("push: APNs key must be ECDSA, got %T", parsed)
	}
	if priv.Curve != elliptic.P256() {
		return nil, fmt.Errorf("push: APNs key must use P-256 curve, got %s", priv.Curve.Params().Name)
	}
	return priv, nil
}

func (a *APNsNotifier) providerToken() (string, error) {
	a.mu.Lock()
	defer a.mu.Unlock()

	now := a.now()
	if a.cachedJWT != "" && now.Sub(a.cachedAt) < apnsJWTRefreshInterval {
		return a.cachedJWT, nil
	}

	headerBytes, err := json.Marshal(struct {
		Alg string `json:"alg"`
		Kid string `json:"kid"`
	}{
		Alg: "ES256",
		Kid: a.keyID,
	})
	if err != nil {
		return "", fmt.Errorf("push: encode APNs JWT header: %w", err)
	}
	claimsBytes, err := json.Marshal(struct {
		Iss string `json:"iss"`
		Iat int64  `json:"iat"`
	}{
		Iss: a.teamID,
		Iat: now.Unix(),
	})
	if err != nil {
		return "", fmt.Errorf("push: encode APNs JWT claims: %w", err)
	}

	signingInput := base64.RawURLEncoding.EncodeToString(headerBytes) + "." + base64.RawURLEncoding.EncodeToString(claimsBytes)
	digest := sha256.Sum256([]byte(signingInput))
	r, s, err := ecdsa.Sign(rand.Reader, a.key, digest[:])
	if err != nil {
		return "", fmt.Errorf("push: sign APNs JWT: %w", err)
	}

	// RFC 7515 / 7518 requires fixed 64-byte raw r||s, not ASN.1 DER.
	sig := make([]byte, 64)
	r.FillBytes(sig[:32])
	s.FillBytes(sig[32:])

	jwt := signingInput + "." + base64.RawURLEncoding.EncodeToString(sig)
	a.cachedJWT = jwt
	a.cachedAt = now
	return jwt, nil
}

// Wake sends a minimal alert notification to the device over HTTP/2.
func (a *APNsNotifier) Wake(ctx context.Context, reqID string) error {
	if reqID == "" {
		return errors.New("push: APNs reqID must not be empty")
	}

	token, err := a.providerToken()
	if err != nil {
		return err
	}

	body, err := json.Marshal(apnsPayload{
		APS: apnsAPS{
			Alert: apnsAlert{
				Title: wakeTitle,
				Body:  wakeBody,
			},
			Sound: "default",
		},
		ReqID: reqID,
	})
	if err != nil {
		return fmt.Errorf("push: encode APNs payload: %w", err)
	}

	endpoint := strings.TrimRight(a.baseURL, "/") + "/3/device/" + url.PathEscape(a.deviceToken)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("push: build APNs request: %w", err)
	}
	req.Header.Set("authorization", "bearer "+token)
	req.Header.Set("apns-topic", a.bundleID)
	req.Header.Set("apns-push-type", "alert")
	req.Header.Set("apns-priority", "10")
	req.Header.Set("content-type", "application/json")

	resp, err := a.client.Do(req)
	if err != nil {
		return fmt.Errorf("push: send APNs request: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		errBody := strings.TrimSpace(readBoundedErrorBody(resp.Body))
		if errBody != "" {
			return fmt.Errorf("push: APNs returned HTTP %d: %s", resp.StatusCode, errBody)
		}
		return fmt.Errorf("push: APNs returned HTTP %d", resp.StatusCode)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	return nil
}

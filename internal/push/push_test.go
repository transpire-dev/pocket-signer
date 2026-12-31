// Copyright 2027 Gavin Carothers
// SPDX-License-Identifier: Apache-2.0

package push

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/transpire-dev/pocket-signer/internal/state"
)

func generateTestP8Key(t *testing.T) (string, *ecdsa.PrivateKey) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate P-256 key: %v", err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		t.Fatalf("marshal PKCS8 key: %v", err)
	}
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
	path := filepath.Join(t.TempDir(), "AuthKey_TESTKEY123.p8")
	if err := os.WriteFile(path, pemBytes, 0o600); err != nil {
		t.Fatalf("write p8 key: %v", err)
	}
	return path, priv
}

func verifyES256JWT(t *testing.T, authHeader string, pub *ecdsa.PublicKey, wantKeyID, wantTeamID string) string {
	t.Helper()
	if !strings.HasPrefix(authHeader, "bearer ") {
		t.Fatalf("authorization header = %q, want 'bearer <jwt>'", authHeader)
	}
	jwt := strings.TrimPrefix(authHeader, "bearer ")
	parts := strings.Split(jwt, ".")
	if len(parts) != 3 {
		t.Fatalf("JWT has %d parts, want 3", len(parts))
	}

	headerJSON, err := base64.RawURLEncoding.Strict().DecodeString(parts[0])
	if err != nil {
		t.Fatalf("decode JWT header: %v", err)
	}
	var header struct {
		Alg string `json:"alg"`
		Kid string `json:"kid"`
	}
	if err := json.Unmarshal(headerJSON, &header); err != nil {
		t.Fatalf("unmarshal JWT header: %v", err)
	}
	if header.Alg != "ES256" {
		t.Fatalf("JWT alg = %q, want ES256", header.Alg)
	}
	if header.Kid != wantKeyID {
		t.Fatalf("JWT kid = %q, want %q", header.Kid, wantKeyID)
	}

	claimsJSON, err := base64.RawURLEncoding.Strict().DecodeString(parts[1])
	if err != nil {
		t.Fatalf("decode JWT claims: %v", err)
	}
	var claims struct {
		Iss string `json:"iss"`
		Iat int64  `json:"iat"`
	}
	if err := json.Unmarshal(claimsJSON, &claims); err != nil {
		t.Fatalf("unmarshal JWT claims: %v", err)
	}
	if claims.Iss != wantTeamID {
		t.Fatalf("JWT iss = %q, want %q", claims.Iss, wantTeamID)
	}
	if claims.Iat <= 0 {
		t.Fatalf("JWT iat = %d, want > 0", claims.Iat)
	}

	sig, err := base64.RawURLEncoding.Strict().DecodeString(parts[2])
	if err != nil {
		t.Fatalf("decode JWT sig: %v", err)
	}
	if len(sig) != 64 {
		t.Fatalf("ES256 raw signature length = %d, want 64 (r||s)", len(sig))
	}
	r := new(big.Int).SetBytes(sig[:32])
	s := new(big.Int).SetBytes(sig[32:])
	digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if !ecdsa.Verify(pub, digest[:], r, s) {
		t.Fatal("ES256 JWT signature verification failed")
	}
	return jwt
}

func TestNoneNotifierAndForDevice(t *testing.T) {
	var cfg state.Config
	n, err := ForDevice(cfg, state.Device{})
	if err != nil {
		t.Fatalf("ForDevice empty mode: %v", err)
	}
	if err := n.Wake(context.Background(), "req-123"); err != nil {
		t.Fatalf("NoneNotifier.Wake: %v", err)
	}

	n, err = ForDevice(cfg, state.Device{Push: state.DevicePushConfig{Mode: state.PushNone}})
	if err != nil {
		t.Fatalf("ForDevice none: %v", err)
	}
	if err := n.Wake(context.Background(), "req-456"); err != nil {
		t.Fatalf("NoneNotifier.Wake: %v", err)
	}

	if _, err := ForDevice(cfg, state.Device{Push: state.DevicePushConfig{Mode: state.PushNtfy}}); err == nil {
		t.Fatal("ForDevice ntfy without URL succeeded, want error")
	}
	if _, err := ForDevice(cfg, state.Device{Push: state.DevicePushConfig{Mode: state.PushWebhook}}); err == nil {
		t.Fatal("ForDevice webhook without URL succeeded, want error")
	}
	if _, err := ForDevice(cfg, state.Device{Push: state.DevicePushConfig{Mode: state.PushAPNs}}); err == nil {
		t.Fatal("ForDevice apns without config/token succeeded, want error")
	}
	if _, err := ForDevice(cfg, state.Device{Push: state.DevicePushConfig{Mode: "bogus"}}); err == nil {
		t.Fatal("ForDevice bogus mode succeeded, want error")
	}
}

func TestNtfyNotifier(t *testing.T) {
	reqID := "req_abc+123/456"
	var gotMethod, gotTitle, gotClick, gotTags, gotAuth, gotBody string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotMethod = r.Method
		gotTitle = r.Header.Get("Title")
		gotClick = r.Header.Get("Click")
		gotTags = r.Header.Get("Tags")
		gotAuth = r.Header.Get("Authorization")
		b, _ := io.ReadAll(r.Body)
		gotBody = string(b)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	n := NewNtfy(srv.URL+"/pocket-topic", "tk_test_token", srv.Client())
	if err := n.Wake(context.Background(), reqID); err != nil {
		t.Fatalf("Wake: %v", err)
	}

	if gotMethod != http.MethodPost {
		t.Errorf("method = %q, want POST", gotMethod)
	}
	if gotTitle != "Pocket Signer" {
		t.Errorf("Title = %q, want Pocket Signer", gotTitle)
	}
	wantClick := "pocketsigner://approve?req=" + url.QueryEscape(reqID)
	if gotClick != wantClick {
		t.Errorf("Click = %q, want %q", gotClick, wantClick)
	}
	if gotTags != "key" {
		t.Errorf("Tags = %q, want key", gotTags)
	}
	if gotAuth != "Bearer tk_test_token" {
		t.Errorf("Authorization = %q, want Bearer tk_test_token", gotAuth)
	}
	if gotBody != "Signature request waiting" {
		t.Errorf("body = %q, want dumb wake-up message", gotBody)
	}
	for _, forbidden := range []string{"ssh-ed25519", "SHA256:", "hostname", "challenge", reqID} {
		if strings.Contains(gotBody, forbidden) {
			t.Errorf("ntfy body unexpectedly contains %q: %q", forbidden, gotBody)
		}
	}
}

func TestNtfyNotifierNon2xx(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
	}))
	defer srv.Close()

	n := NewNtfy(srv.URL, "secret-token-value", srv.Client())
	err := n.Wake(context.Background(), "req-1")
	if err == nil {
		t.Fatal("expected error for 401 response")
	}
	if strings.Contains(err.Error(), "secret-token-value") {
		t.Fatalf("error leaked bearer token: %v", err)
	}
}

func TestWebhookNotifier(t *testing.T) {
	reqID := "req-webhook-42"
	var gotMethod, gotCT, gotAuth string
	var gotPayload map[string]string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotMethod = r.Method
		gotCT = r.Header.Get("Content-Type")
		gotAuth = r.Header.Get("Authorization")
		if err := json.NewDecoder(r.Body).Decode(&gotPayload); err != nil {
			t.Errorf("decode webhook body: %v", err)
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()

	n := NewWebhook(srv.URL, "wh_secret", srv.Client())
	if err := n.Wake(context.Background(), reqID); err != nil {
		t.Fatalf("Wake: %v", err)
	}

	if gotMethod != http.MethodPost {
		t.Errorf("method = %q, want POST", gotMethod)
	}
	if gotCT != "application/json" {
		t.Errorf("Content-Type = %q, want application/json", gotCT)
	}
	if gotAuth != "Bearer wh_secret" {
		t.Errorf("Authorization = %q, want Bearer wh_secret", gotAuth)
	}
	if len(gotPayload) != 2 || gotPayload["event"] != "sign_request" || gotPayload["request_id"] != reqID {
		t.Fatalf("unexpected webhook payload: %+v", gotPayload)
	}
}

func TestAPNsNotifierES256AndCaching(t *testing.T) {
	keyPath, priv := generateTestP8Key(t)
	deviceToken := "00112233445566778899aabbccddeeff"
	cfg := state.APNsConfig{
		TeamID:   "TEAM999999",
		KeyID:    "KEYID12345",
		KeyPath:  keyPath,
		BundleID: "org.pocketsigner.app",
		Sandbox:  true,
	}

	var gotProto, gotPath, gotTopic, gotPushType, gotPriority string
	var gotJWTs []string
	var gotBody map[string]any

	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotProto = r.Proto
		gotPath = r.URL.Path
		gotTopic = r.Header.Get("apns-topic")
		gotPushType = r.Header.Get("apns-push-type")
		gotPriority = r.Header.Get("apns-priority")
		jwt := verifyES256JWT(t, r.Header.Get("authorization"), &priv.PublicKey, cfg.KeyID, cfg.TeamID)
		gotJWTs = append(gotJWTs, jwt)
		if err := json.NewDecoder(r.Body).Decode(&gotBody); err != nil {
			t.Errorf("decode APNs body: %v", err)
		}
		w.WriteHeader(http.StatusOK)
	}))
	srv.EnableHTTP2 = true
	srv.StartTLS()
	defer srv.Close()

	n, err := NewAPNs(cfg, deviceToken, srv.Client())
	if err != nil {
		t.Fatalf("NewAPNs: %v", err)
	}
	apns := n.(*APNsNotifier)
	if apns.baseURL != "https://api.sandbox.push.apple.com" {
		t.Fatalf("sandbox baseURL = %q", apns.baseURL)
	}
	apns.baseURL = srv.URL

	curTime := time.Unix(1_700_000_000, 0)
	apns.now = func() time.Time { return curTime }

	if err := apns.Wake(context.Background(), "req-apns-1"); err != nil {
		t.Fatalf("Wake 1: %v", err)
	}

	if gotProto != "HTTP/2.0" {
		t.Errorf("proto = %q, want HTTP/2.0", gotProto)
	}
	if gotPath != "/3/device/"+deviceToken {
		t.Errorf("path = %q, want /3/device/%s", gotPath, deviceToken)
	}
	if gotTopic != cfg.BundleID {
		t.Errorf("apns-topic = %q, want %q", gotTopic, cfg.BundleID)
	}
	if gotPushType != "alert" {
		t.Errorf("apns-push-type = %q, want alert", gotPushType)
	}
	if gotPriority != "10" {
		t.Errorf("apns-priority = %q, want 10", gotPriority)
	}
	if gotBody["req_id"] != "req-apns-1" {
		t.Errorf("req_id = %v, want req-apns-1", gotBody["req_id"])
	}
	aps, ok := gotBody["aps"].(map[string]any)
	if !ok {
		t.Fatalf("missing aps object in body: %+v", gotBody)
	}
	if aps["sound"] != "default" {
		t.Errorf("aps.sound = %v, want default", aps["sound"])
	}
	alert, ok := aps["alert"].(map[string]any)
	if !ok || alert["title"] != "Pocket Signer" || alert["body"] != "Signature request waiting" {
		t.Fatalf("unexpected aps.alert: %+v", aps["alert"])
	}

	// Within 45 minutes: cached JWT must be reused.
	curTime = curTime.Add(44 * time.Minute)
	if err := apns.Wake(context.Background(), "req-apns-2"); err != nil {
		t.Fatalf("Wake 2: %v", err)
	}
	if len(gotJWTs) != 2 || gotJWTs[1] != gotJWTs[0] {
		t.Fatalf("expected JWT cache reuse within 45m, got %d tokens", len(gotJWTs))
	}

	// After 45 minutes: JWT must refresh.
	curTime = curTime.Add(2 * time.Minute)
	if err := apns.Wake(context.Background(), "req-apns-3"); err != nil {
		t.Fatalf("Wake 3: %v", err)
	}
	if len(gotJWTs) != 3 || gotJWTs[2] == gotJWTs[0] {
		t.Fatalf("expected JWT refresh after 45m")
	}

	// Verify production base URL when Sandbox is false.
	prodCfg := cfg
	prodCfg.Sandbox = false
	prodN, err := NewAPNs(prodCfg, deviceToken, nil)
	if err != nil {
		t.Fatalf("NewAPNs prod: %v", err)
	}
	if got := prodN.(*APNsNotifier).baseURL; got != "https://api.push.apple.com" {
		t.Fatalf("prod baseURL = %q, want https://api.push.apple.com", got)
	}
}

func TestAPNsValidationAndRejection(t *testing.T) {
	keyPath, _ := generateTestP8Key(t)
	badKeyPath := filepath.Join(t.TempDir(), "bad.p8")
	if err := os.WriteFile(badKeyPath, []byte("not a pem"), 0o600); err != nil {
		t.Fatal(err)
	}

	if _, err := NewAPNs(state.APNsConfig{TeamID: "T", KeyID: "K", KeyPath: badKeyPath, BundleID: "B"}, "tok", nil); err == nil {
		t.Fatal("NewAPNs accepted invalid PEM")
	}

	cfg := state.APNsConfig{TeamID: "T", KeyID: "K", KeyPath: keyPath, BundleID: "B"}
	if _, err := NewAPNs(cfg, "", nil); err == nil {
		t.Fatal("NewAPNs accepted empty device token")
	}

	// Reject 0644 .p8 key file.
	looseKeyPath, _ := generateTestP8Key(t)
	if err := os.Chmod(looseKeyPath, 0o644); err != nil {
		t.Fatal(err)
	}
	looseCfg := cfg
	looseCfg.KeyPath = looseKeyPath
	if _, err := NewAPNs(looseCfg, "tok", nil); err == nil {
		t.Fatal("NewAPNs accepted 0644 .p8 key file, want error")
	} else if !strings.Contains(err.Error(), "0644") {
		t.Fatalf("expected error mentioning 0644 permissions, got %v", err)
	}

	// Reject symlinked .p8 key file.
	linkPath := filepath.Join(t.TempDir(), "link.p8")
	if err := os.Symlink(keyPath, linkPath); err != nil {
		t.Fatal(err)
	}
	linkCfg := cfg
	linkCfg.KeyPath = linkPath
	if _, err := NewAPNs(linkCfg, "tok", nil); err == nil {
		t.Fatal("NewAPNs accepted symlinked .p8 key file, want error")
	}

	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`{"reason":"BadDeviceToken"}`))
	}))
	srv.EnableHTTP2 = true
	srv.StartTLS()
	defer srv.Close()

	n, err := NewAPNs(cfg, "deadbeef", srv.Client())
	if err != nil {
		t.Fatal(err)
	}
	apns := n.(*APNsNotifier)
	apns.baseURL = srv.URL
	if err := apns.Wake(context.Background(), "req-err"); err == nil || !strings.Contains(err.Error(), "BadDeviceToken") {
		t.Fatalf("expected error containing BadDeviceToken, got %v", err)
	}
}

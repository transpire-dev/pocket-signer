// Copyright 2027 Gavin Carothers
// SPDX-License-Identifier: Apache-2.0

package agent_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"io"
	"net"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	sshagent "golang.org/x/crypto/ssh/agent"
	"tailscale.com/types/key"

	"github.com/transpire-dev/pocket-signer/internal/agent"
	"github.com/transpire-dev/pocket-signer/internal/crypto"
	"github.com/transpire-dev/pocket-signer/internal/protocol"
	"github.com/transpire-dev/pocket-signer/internal/state"
	"github.com/transpire-dev/pocket-signer/internal/transport"
)

func pairPhoneOverMem(
	t *testing.T,
	memNet *transport.MemNetwork,
	phonePriv key.NodePrivate,
	pairingURI string,
	deviceID, deviceName string,
	keys []protocol.PublicKeyInfo,
) protocol.PairResponse {
	t.Helper()
	parsed, err := protocol.ParsePairingURI(pairingURI)
	if err != nil {
		t.Fatalf("ParsePairingURI: %v", err)
	}
	conn, err := memNet.Dialer(phonePriv).Dial(context.Background(), parsed.Addr, protocol.PairingPort)
	if err != nil {
		t.Fatalf("dial pairing listener: %v", err)
	}
	defer conn.Close()

	if err := protocol.WriteFrame(conn, protocol.PairRequest{
		V:          protocol.Version,
		Type:       protocol.TypePairRequest,
		Token:      parsed.Token,
		DeviceName: deviceName,
		DeviceID:   deviceID,
		Keys:       keys,
	}); err != nil {
		t.Fatalf("write pair_request: %v", err)
	}
	var resp protocol.PairResponse
	if err := protocol.ReadFrame(conn, &resp); err != nil {
		t.Fatalf("read pair_response: %v", err)
	}
	if resp.Type != protocol.TypePairResponse {
		t.Fatalf("unexpected pair response type %q", resp.Type)
	}
	return resp
}

func TestControlSocketPermissionsAndFreshStatus(t *testing.T) {
	h := newTestHarness(t, nil, 5*time.Second, nil)

	info, err := os.Stat(h.daemon.ControlSocketPath())
	if err != nil {
		t.Fatalf("stat control socket: %v", err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Fatalf("control.sock perm = %04o, want 0600", perm)
	}

	if h.listenSigningCnt.Load() != 0 {
		t.Fatalf("fresh daemon started signing listener %d times, want 0", h.listenSigningCnt.Load())
	}
	if got := h.daemon.SigningAddr(); got != "" {
		t.Fatalf("fresh daemon SigningAddr = %q, want empty", got)
	}

	ctrl := agent.NewControlClient(h.daemon.ControlSocketPath())
	st, err := ctrl.Status()
	if err != nil {
		t.Fatalf("Status: %v", err)
	}
	if st.SigningActive || st.SigningAddr != "" {
		t.Fatalf("expected SigningActive=false on fresh daemon, got %+v", st)
	}
	if st.ActiveDeviceCount != 0 || st.TotalDeviceCount != 0 {
		t.Fatalf("expected 0 devices, got %+v", st)
	}
}

func TestControlPairingFlowSingleUseAndIsolation(t *testing.T) {
	h := newTestHarness(t, nil, 5*time.Second, nil)
	ctrl := agent.NewControlClient(h.daemon.ControlSocketPath())

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	sess, err := ctrl.StartPair(ctx, "Gavin-MacBook", 5*time.Second)
	if err != nil {
		t.Fatalf("StartPair: %v", err)
	}
	if sess.SessionID == "" {
		t.Fatal("expected non-empty SessionID")
	}
	parsed, err := protocol.ParsePairingURI(sess.PairingURI)
	if err != nil {
		t.Fatalf("ParsePairingURI(%q): %v", sess.PairingURI, err)
	}
	if parsed.Name != "Gavin-MacBook" {
		t.Fatalf("URI name = %q, want Gavin-MacBook", parsed.Name)
	}

	phonePriv := key.NewNode()
	dialer := h.memNet.Dialer(phonePriv)

	// 1. Pairing listener MUST reject signing RPCs (poll_pending, submit_decision, sync_keys).
	for _, msg := range []any{
		protocol.PollPendingRequest{V: protocol.Version, Type: protocol.TypePollPendingRequest, WaitSeconds: 0},
		protocol.SubmitDecisionRequest{V: protocol.Version, Type: protocol.TypeSubmitDecisionRequest, RequestID: "r1"},
		protocol.SyncKeysRequest{V: protocol.Version, Type: protocol.TypeSyncKeysRequest},
	} {
		c, err := dialer.Dial(ctx, parsed.Addr, protocol.PairingPort)
		if err != nil {
			t.Fatalf("dial pairing for disallowed RPC: %v", err)
		}
		if err := protocol.WriteFrame(c, msg); err != nil {
			t.Fatalf("write disallowed RPC: %v", err)
		}
		var errResp protocol.ErrorResponse
		if err := protocol.ReadFrame(c, &errResp); err != nil {
			t.Fatalf("read error response: %v", err)
		}
		_ = c.Close()
		if errResp.Type != protocol.TypeError {
			t.Fatalf("expected TypeError for signing RPC on pairing listener, got %+v", errResp)
		}
	}

	// 2. Wrong token MUST be rejected while keeping pairing listener open for legitimate phone.
	wrongToken := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{0xab}, 32))
	cWrong, err := dialer.Dial(ctx, parsed.Addr, protocol.PairingPort)
	if err != nil {
		t.Fatalf("dial pairing with wrong token: %v", err)
	}
	if err := protocol.WriteFrame(cWrong, protocol.PairRequest{
		V:          protocol.Version,
		Type:       protocol.TypePairRequest,
		Token:      wrongToken,
		DeviceID:   "evil-phone",
		DeviceName: "Evil",
	}); err != nil {
		t.Fatalf("write wrong token pair_request: %v", err)
	}
	var wrongResp protocol.ErrorResponse
	if err := protocol.ReadFrame(cWrong, &wrongResp); err != nil {
		t.Fatalf("read wrong token error: %v", err)
	}
	_ = cWrong.Close()
	if wrongResp.Type != protocol.TypeError || wrongResp.Code != "invalid_token" {
		t.Fatalf("expected invalid_token error, got %+v", wrongResp)
	}

	// 3. Right token succeeds ONCE, starts signing listener, returns real SigningAddr, and closes pairing listener.
	waitCh := make(chan struct {
		dev *state.Device
		err error
	}, 1)
	go func() {
		dev, err := ctrl.WaitPair(ctx, sess.SessionID)
		waitCh <- struct {
			dev *state.Device
			err error
		}{dev: dev, err: err}
	}()

	kp := mustGenKey(t, crypto.AlgoP384)
	pairResp := pairPhoneOverMem(t, h.memNet, phonePriv, sess.PairingURI, "iphone-main", "Gavin's iPhone", []protocol.PublicKeyInfo{
		{
			ID:            "k1",
			Label:         "main-key",
			Algorithm:     kp.Algorithm,
			PublicKeyBlob: kp.PublicBlob,
			Fingerprint:   kp.Fingerprint,
		},
	})
	if pairResp.HostID == "" || pairResp.HostName != "Gavin-MacBook" {
		t.Fatalf("unexpected pairResp metadata: %+v", pairResp)
	}
	if pairResp.SigningAddr == "" || pairResp.SigningAddr != h.daemon.SigningAddr() {
		t.Fatalf("pairResp.SigningAddr = %q, daemon SigningAddr = %q", pairResp.SigningAddr, h.daemon.SigningAddr())
	}

	waitRes := <-waitCh
	if waitRes.err != nil {
		t.Fatalf("WaitPair: %v", waitRes.err)
	}
	if waitRes.dev.ID != "iphone-main" || waitRes.dev.NodePublic != phonePriv.Public() {
		t.Fatalf("unexpected paired device: %+v", waitRes.dev)
	}

	// 4. Pairing listener MUST be closed automatically (single-use).
	if _, err := dialer.Dial(ctx, parsed.Addr, protocol.PairingPort); err == nil {
		t.Fatal("expected pairing listener to be closed after single successful pairing")
	}

	// 5. Phone can now connect to SigningAddr and poll_pending, while pair_request is rejected on SigningAddr.
	signConn, err := dialer.Dial(ctx, pairResp.SigningAddr, protocol.SigningPort)
	if err != nil {
		t.Fatalf("dial SigningAddr after pairing: %v", err)
	}
	defer signConn.Close()
	if err := protocol.WriteFrame(signConn, protocol.PairRequest{
		V:     protocol.Version,
		Type:  protocol.TypePairRequest,
		Token: parsed.Token,
	}); err != nil {
		t.Fatalf("write pair_request on signing listener: %v", err)
	}
	var signErrResp protocol.ErrorResponse
	if err := protocol.ReadFrame(signConn, &signErrResp); err != nil {
		t.Fatalf("read pair_request rejection on signing listener: %v", err)
	}
	if signErrResp.Type != protocol.TypeError || signErrResp.Code != "unsupported_type" {
		t.Fatalf("expected unsupported_type for pair_request on signing listener, got %+v", signErrResp)
	}
	if err := protocol.WriteFrame(signConn, protocol.PollPendingRequest{
		V:           protocol.Version,
		Type:        protocol.TypePollPendingRequest,
		WaitSeconds: 0,
	}); err != nil {
		t.Fatalf("write poll_pending: %v", err)
	}
	var pollResp protocol.PollPendingResponse
	if err := protocol.ReadFrame(signConn, &pollResp); err != nil {
		t.Fatalf("read poll_pending_response: %v", err)
	}
	if pollResp.Type != protocol.TypePollPendingResponse || len(pollResp.Requests) != 0 {
		t.Fatalf("unexpected poll response: %+v", pollResp)
	}
}

func TestControlPairingTimeoutAutoCloses(t *testing.T) {
	h := newTestHarness(t, nil, 5*time.Second, nil)
	ctrl := agent.NewControlClient(h.daemon.ControlSocketPath())

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	sess, err := ctrl.StartPair(ctx, "Mac", 80*time.Millisecond)
	if err != nil {
		t.Fatalf("StartPair: %v", err)
	}
	parsed, err := protocol.ParsePairingURI(sess.PairingURI)
	if err != nil {
		t.Fatalf("ParsePairingURI: %v", err)
	}

	if _, err := ctrl.WaitPair(ctx, sess.SessionID); err == nil {
		t.Fatal("expected WaitPair to return timeout error")
	}

	// Pairing listener must be closed after timeout.
	dialer := h.memNet.Dialer(key.NewNode())
	if _, err := dialer.Dial(ctx, parsed.Addr, protocol.PairingPort); err == nil {
		t.Fatal("expected pairing listener to be closed after timeout")
	}
}

// Review Focus #4: revoking the last device stops the signing listener; re-pairing restarts it.
func TestControlRevokeLastDeviceStopsSigningListenerAndRepairRestarts(t *testing.T) {
	stdLogs := captureStdLog(t)

	h := newTestHarness(t, nil, 5*time.Second, nil)
	ctrl := agent.NewControlClient(h.daemon.ControlSocketPath())
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// 1. Pair device 1 -> signing listener starts.
	sess1, err := ctrl.StartPair(ctx, "Mac", 5*time.Second)
	if err != nil {
		t.Fatalf("StartPair 1: %v", err)
	}
	phone1Priv := key.NewNode()
	kp1 := mustGenKey(t, crypto.AlgoP384)
	pair1 := pairPhoneOverMem(t, h.memNet, phone1Priv, sess1.PairingURI, "dev-1", "iPhone 1", []protocol.PublicKeyInfo{
		{
			ID:            "k1",
			Label:         "key-1",
			Algorithm:     kp1.Algorithm,
			PublicKeyBlob: kp1.PublicBlob,
			Fingerprint:   kp1.Fingerprint,
		},
	})
	if _, err := ctrl.WaitPair(ctx, sess1.SessionID); err != nil {
		t.Fatalf("WaitPair 1: %v", err)
	}
	if pair1.SigningAddr == "" || h.daemon.SigningAddr() != pair1.SigningAddr {
		t.Fatalf("expected active signing listener after pairing, got %q", h.daemon.SigningAddr())
	}

	agentClient := dialSSHAgent(t, h.daemon.AgentSocketPath())
	keys, err := agentClient.List()
	if err != nil || len(keys) != 1 {
		t.Fatalf("List() after pair = (%d keys, %v), want 1 key", len(keys), err)
	}

	// Start an in-flight sign request targeting dev-1 to verify revocation cancels it immediately.
	signErrCh := make(chan error, 1)
	go func() {
		_, err := agentClient.SignWithFlags(rawPublicKey{format: kp1.Algorithm, blob: kp1.PublicBlob}, []byte("in-flight"), 0)
		signErrCh <- err
	}()
	// Wait until the pending request is registered.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		st, err := ctrl.Status()
		if err == nil && st.PendingRequestCount == 1 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}

	// 2. Revoke dev-1 (the last active device) -> signing listener MUST stop!
	if err := ctrl.RevokeDevice("dev-1"); err != nil {
		t.Fatalf("RevokeDevice: %v", err)
	}

	select {
	case err := <-signErrCh:
		if err == nil {
			t.Fatal("expected in-flight sign request to fail when device is revoked")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("in-flight sign request was not canceled upon device revocation")
	}
	if !strings.Contains(stdLogs.String(), "revoked") {
		t.Fatalf("expected revoked error in agent logs, got %q", stdLogs.String())
	}

	st, err := ctrl.Status()
	if err != nil {
		t.Fatalf("Status after revoke: %v", err)
	}
	if st.SigningActive || st.SigningAddr != "" || h.daemon.SigningAddr() != "" {
		t.Fatalf("expected signing listener stopped after revoking last device, got status=%+v addr=%q", st, h.daemon.SigningAddr())
	}
	if st.ActiveDeviceCount != 0 {
		t.Fatalf("ActiveDeviceCount = %d, want 0", st.ActiveDeviceCount)
	}
	// Dialing the old signing address MUST fail.
	if _, err := h.memNet.Dialer(phone1Priv).Dial(ctx, pair1.SigningAddr, protocol.SigningPort); err == nil {
		t.Fatal("expected old signing listener address to be closed after revoking last device")
	}
	// List() MUST no longer return dev-1's keys.
	keysAfterRevoke, err := agentClient.List()
	if err != nil {
		t.Fatalf("List() after revoke: %v", err)
	}
	if len(keysAfterRevoke) != 0 {
		t.Fatalf("expected 0 keys after revoking last device, got %d", len(keysAfterRevoke))
	}

	// 3. Re-pairing restarts the signing listener cleanly.
	sess2, err := ctrl.StartPair(ctx, "Mac", 5*time.Second)
	if err != nil {
		t.Fatalf("StartPair 2: %v", err)
	}
	phone2Priv := key.NewNode()
	kp2 := mustGenKey(t, crypto.AlgoEd25519)
	pair2 := pairPhoneOverMem(t, h.memNet, phone2Priv, sess2.PairingURI, "dev-2", "iPhone 2", []protocol.PublicKeyInfo{
		{
			ID:            "k2",
			Label:         "key-2",
			Algorithm:     kp2.Algorithm,
			PublicKeyBlob: kp2.PublicBlob,
			Fingerprint:   kp2.Fingerprint,
		},
	})
	if _, err := ctrl.WaitPair(ctx, sess2.SessionID); err != nil {
		t.Fatalf("WaitPair 2: %v", err)
	}
	if pair2.SigningAddr == "" || h.daemon.SigningAddr() != pair2.SigningAddr {
		t.Fatalf("expected restarted signing listener, got %q", h.daemon.SigningAddr())
	}
	if h.listenSigningCnt.Load() != 2 {
		t.Fatalf("listenSigningCnt = %d, want 2 (initial + restart)", h.listenSigningCnt.Load())
	}

	// Verify phone 2 can dial the restarted listener and phone 1 cannot.
	conn2, err := h.memNet.Dialer(phone2Priv).Dial(ctx, pair2.SigningAddr, protocol.SigningPort)
	if err != nil {
		t.Fatalf("phone 2 dial restarted listener: %v", err)
	}
	_ = conn2.Close()
	if _, err := h.memNet.Dialer(phone1Priv).Dial(ctx, pair2.SigningAddr, protocol.SigningPort); err == nil {
		t.Fatal("revoked phone 1 was allowed to dial restarted signing listener")
	}
}

func TestControlRevokeOneOfTwoDevicesKeepsSigningListenerActive(t *testing.T) {
	p1Priv := key.NewNode()
	p2Priv := key.NewNode()
	kp1 := mustGenKey(t, crypto.AlgoP384)
	kp2 := mustGenKey(t, crypto.AlgoEd25519)

	dev1 := makeDevice("dev-1", "iPhone 1", p1Priv.Public(), protocol.PublicKeyInfo{
		ID: "k1", Label: "k1", Algorithm: kp1.Algorithm, PublicKeyBlob: kp1.PublicBlob, Fingerprint: kp1.Fingerprint,
	})
	dev2 := makeDevice("dev-2", "iPhone 2", p2Priv.Public(), protocol.PublicKeyInfo{
		ID: "k2", Label: "k2", Algorithm: kp2.Algorithm, PublicKeyBlob: kp2.PublicBlob, Fingerprint: kp2.Fingerprint,
	})
	h := newTestHarness(t, []state.Device{dev1, dev2}, 5*time.Second, nil)

	// Open an active connection for dev-1 BEFORE revoking it to verify live connection enforcement.
	liveConn1, err := h.memNet.Dialer(p1Priv).Dial(context.Background(), h.daemon.SigningAddr(), protocol.SigningPort)
	if err != nil {
		t.Fatalf("dev-1 initial dial: %v", err)
	}
	defer liveConn1.Close()

	ctrl := agent.NewControlClient(h.daemon.ControlSocketPath())
	if err := ctrl.RevokeDevice("dev-1"); err != nil {
		t.Fatalf("RevokeDevice(dev-1): %v", err)
	}

	st, err := ctrl.Status()
	if err != nil {
		t.Fatalf("Status: %v", err)
	}
	if !st.SigningActive || st.ActiveDeviceCount != 1 {
		t.Fatalf("expected signing listener still active with 1 device, got %+v", st)
	}

	// Revoked dev-1 cannot dial anew.
	if _, err := h.memNet.Dialer(p1Priv).Dial(context.Background(), st.SigningAddr, protocol.SigningPort); err == nil {
		t.Fatal("revoked dev-1 was allowed to dial signing listener")
	}

	// Revoked dev-1's already-open connection MUST be rejected on next RPC.
	_ = protocol.WriteFrame(liveConn1, protocol.PollPendingRequest{
		V:           protocol.Version,
		Type:        protocol.TypePollPendingRequest,
		WaitSeconds: 0,
	})
	var errResp protocol.ErrorResponse
	if err := protocol.ReadFrame(liveConn1, &errResp); err == nil && errResp.Type != protocol.TypeError {
		t.Fatalf("expected error response on revoked live connection, got %+v", errResp)
	}

	// Active dev-2 can still dial and poll.
	conn2, err := h.memNet.Dialer(p2Priv).Dial(context.Background(), st.SigningAddr, protocol.SigningPort)
	if err != nil {
		t.Fatalf("dev-2 dial: %v", err)
	}
	defer conn2.Close()
	if err := protocol.WriteFrame(conn2, protocol.PollPendingRequest{
		V:           protocol.Version,
		Type:        protocol.TypePollPendingRequest,
		WaitSeconds: 0,
	}); err != nil {
		t.Fatalf("dev-2 write poll: %v", err)
	}
	var poll2 protocol.PollPendingResponse
	if err := protocol.ReadFrame(conn2, &poll2); err != nil {
		t.Fatalf("dev-2 read poll: %v", err)
	}
	if poll2.Type != protocol.TypePollPendingResponse {
		t.Fatalf("unexpected dev-2 poll response: %+v", poll2)
	}
}

func TestControlUpdateDevicePushAndListKeys(t *testing.T) {
	phonePriv := key.NewNode()
	kp := mustGenKey(t, crypto.AlgoP384)
	subKP := mustGenKey(t, crypto.AlgoEd25519)

	dev := makeDevice("iphone-1", "Gavin's iPhone", phonePriv.Public(), protocol.PublicKeyInfo{
		ID:            "k1",
		Label:         "ca-key",
		Algorithm:     kp.Algorithm,
		PublicKeyBlob: kp.PublicBlob,
		Fingerprint:   kp.Fingerprint,
	})
	h := newTestHarness(t, []state.Device{dev}, 5*time.Second, nil)
	ctrl := agent.NewControlClient(h.daemon.ControlSocketPath())

	wantPush := state.DevicePushConfig{
		Mode:      state.PushNtfy,
		NtfyURL:   "https://ntfy.example/topic",
		NtfyToken: "tk_secret",
	}
	if err := ctrl.UpdateDevicePush("iphone-1", wantPush); err != nil {
		t.Fatalf("UpdateDevicePush: %v", err)
	}
	devs, err := ctrl.ListDevices()
	if err != nil {
		t.Fatalf("ListDevices: %v", err)
	}
	if len(devs) != 1 || devs[0].Push != wantPush {
		t.Fatalf("unexpected devices after push update: %+v", devs)
	}

	// Register an ephemeral cert and verify ListKeys returns both cached phone key and ephemeral cert.
	now := h.clock.Now()
	validBefore := now.Add(30 * time.Second)
	toSign, unsigned, err := crypto.BuildCertToSign(crypto.CertParams{
		SubjectPubBlob:  subKP.PublicBlob,
		CertType:        ssh.UserCert,
		Serial:          7,
		KeyID:           "daily",
		ValidPrincipals: []string{"gavin"},
		ValidAfter:      now.Add(-time.Second),
		ValidBefore:     validBefore,
		CAPubBlob:       kp.PublicBlob,
	})
	if err != nil {
		t.Fatalf("BuildCertToSign: %v", err)
	}
	sig, err := crypto.SignWithEnvelope(kp.Algorithm, kp.PrivateEnvelope, toSign)
	if err != nil {
		t.Fatalf("SignWithEnvelope: %v", err)
	}
	certBlob, err := crypto.FinalizeCert(unsigned, sig)
	if err != nil {
		t.Fatalf("FinalizeCert: %v", err)
	}
	if err := ctrl.RegisterEphemeralCert(subKP.Algorithm, subKP.PrivateEnvelope, certBlob, validBefore, "ephemeral-daily"); err != nil {
		t.Fatalf("RegisterEphemeralCert: %v", err)
	}

	keys, err := ctrl.ListKeys()
	if err != nil {
		t.Fatalf("ListKeys: %v", err)
	}
	if len(keys) != 2 {
		t.Fatalf("len(ListKeys) = %d, want 2", len(keys))
	}
	var sawPhone, sawEphemeral bool
	for _, k := range keys {
		if k.Ephemeral {
			sawEphemeral = true
			if k.Label != "ephemeral-daily" || k.ValidBefore == nil || !k.ValidBefore.Equal(validBefore) {
				t.Fatalf("unexpected ephemeral key summary: %+v", k)
			}
		} else {
			sawPhone = true
			if k.DeviceID != "iphone-1" || k.Fingerprint != kp.Fingerprint {
				t.Fatalf("unexpected phone key summary: %+v", k)
			}
		}
	}
	if !sawPhone || !sawEphemeral {
		t.Fatalf("ListKeys missing expected entries: sawPhone=%v sawEphemeral=%v", sawPhone, sawEphemeral)
	}
}

func TestControlStartupWithOnlyRevokedDevicesSkipsSigningListener(t *testing.T) {
	revokedAt := time.Date(2026, 12, 29, 0, 0, 0, 0, time.UTC)
	dev := makeDevice("old-phone", "Old iPhone", key.NewNode().Public())
	dev.RevokedAt = &revokedAt

	h := newTestHarness(t, []state.Device{dev}, 5*time.Second, nil)
	if h.listenSigningCnt.Load() != 0 {
		t.Fatalf("signing listener started %d times with only revoked devices, want 0", h.listenSigningCnt.Load())
	}
	if h.daemon.SigningAddr() != "" {
		t.Fatalf("SigningAddr = %q, want empty", h.daemon.SigningAddr())
	}

	ctrl := agent.NewControlClient(h.daemon.ControlSocketPath())
	st, err := ctrl.Status()
	if err != nil {
		t.Fatalf("Status: %v", err)
	}
	if st.SigningActive || st.ActiveDeviceCount != 0 || st.TotalDeviceCount != 1 {
		t.Fatalf("unexpected status: %+v", st)
	}
}

func TestControlRevokeUnblocksActive30sLongPoll(t *testing.T) {
	p1Priv := key.NewNode()
	p2Priv := key.NewNode()
	kp1 := mustGenKey(t, crypto.AlgoP384)
	kp2 := mustGenKey(t, crypto.AlgoEd25519)

	dev1 := makeDevice("dev-1", "iPhone 1", p1Priv.Public(), protocol.PublicKeyInfo{
		ID: "k1", Label: "k1", Algorithm: kp1.Algorithm, PublicKeyBlob: kp1.PublicBlob, Fingerprint: kp1.Fingerprint,
	})
	dev2 := makeDevice("dev-2", "iPhone 2", p2Priv.Public(), protocol.PublicKeyInfo{
		ID: "k2", Label: "k2", Algorithm: kp2.Algorithm, PublicKeyBlob: kp2.PublicBlob, Fingerprint: kp2.Fingerprint,
	})
	h := newTestHarness(t, []state.Device{dev1, dev2}, 5*time.Second, nil)

	conn1, err := h.memNet.Dialer(p1Priv).Dial(context.Background(), h.daemon.SigningAddr(), protocol.SigningPort)
	if err != nil {
		t.Fatalf("dev-1 dial: %v", err)
	}
	defer conn1.Close()

	pollSent := make(chan struct{})
	pollDone := make(chan error, 1)
	go func() {
		if err := protocol.WriteFrame(conn1, protocol.PollPendingRequest{
			V:           protocol.Version,
			Type:        protocol.TypePollPendingRequest,
			WaitSeconds: 30,
		}); err != nil {
			pollDone <- err
			return
		}
		close(pollSent)
		var resp protocol.PollPendingResponse
		pollDone <- protocol.ReadFrame(conn1, &resp)
	}()

	<-pollSent
	// Allow handleSigningConn to enter Broker.Poll(connCtx, ..., 30s).
	time.Sleep(40 * time.Millisecond)

	ctrl := agent.NewControlClient(h.daemon.ControlSocketPath())
	start := time.Now()
	if err := ctrl.RevokeDevice("dev-1"); err != nil {
		t.Fatalf("RevokeDevice(dev-1): %v", err)
	}

	select {
	case err := <-pollDone:
		if err == nil {
			t.Fatal("expected active 30s long-poll to fail/close when device is revoked")
		}
	case <-time.After(time.Second):
		t.Fatal("revoking device did not unblock active 30s long-poll within 1s")
	}
	if elapsed := time.Since(start); elapsed >= time.Second {
		t.Fatalf("revoking device took %v to unblock long-poll, want < 1s", elapsed)
	}
}

func TestControlPairingClaimStopsTimeoutExpiry(t *testing.T) {
	dir, err := os.MkdirTemp("/tmp", "ps-*")
	if err != nil {
		t.Fatalf("MkdirTemp: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatalf("chmod: %v", err)
	}
	store, err := state.Open(dir)
	if err != nil {
		t.Fatalf("state.Open: %v", err)
	}

	memNet := transport.NewMemNetwork()
	inListenSigning := make(chan struct{})
	releaseListenSigning := make(chan struct{})

	d, err := agent.NewDaemon(agent.DaemonConfig{
		Store: store,
		ListenSigning: func(_ context.Context, allowed []key.NodePublic, onConn func(*transport.PeerConn)) (transport.Listener, error) {
			close(inListenSigning)
			<-releaseListenSigning
			return memNet.Listen(allowed, onConn)
		},
		ListenPairing: func(_ context.Context, onConn func(*transport.PeerConn)) (transport.Listener, error) {
			return memNet.ListenPairing(onConn)
		},
		HostName: "Test-Host",
	})
	if err != nil {
		t.Fatalf("NewDaemon: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	if err := d.Start(ctx); err != nil {
		cancel()
		t.Fatalf("Start: %v", err)
	}
	t.Cleanup(func() {
		cancel()
		_ = d.Close()
	})

	ctrl := agent.NewControlClient(d.ControlSocketPath())
	sess, err := ctrl.StartPair(ctx, "Test-Mac", 60*time.Millisecond)
	if err != nil {
		t.Fatalf("StartPair: %v", err)
	}

	phonePriv := key.NewNode()
	kp := mustGenKey(t, crypto.AlgoEd25519)
	pairRespCh := make(chan protocol.PairResponse, 1)
	go func() {
		pairRespCh <- pairPhoneOverMem(t, memNet, phonePriv, sess.PairingURI, "dev-claim", "Claimed iPhone", []protocol.PublicKeyInfo{
			{ID: "k1", Label: "k1", Algorithm: kp.Algorithm, PublicKeyBlob: kp.PublicBlob, Fingerprint: kp.Fingerprint},
		})
	}()

	// Wait until handlePairingConn has claimed the session, persisted the device,
	// and entered ListenSigning; then sleep well past the 60ms pairing timeout.
	select {
	case <-inListenSigning:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for ListenSigning during pairing")
	}
	time.Sleep(120 * time.Millisecond)
	close(releaseListenSigning)

	var resp protocol.PairResponse
	select {
	case resp = <-pairRespCh:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for PairResponse")
	}
	if resp.SigningAddr == "" {
		t.Fatal("expected non-empty SigningAddr in PairResponse")
	}

	dev, err := ctrl.WaitPair(ctx, sess.SessionID)
	if err != nil {
		t.Fatalf("WaitPair failed despite session being claimed before timeout: %v", err)
	}
	if dev.ID != "dev-claim" {
		t.Fatalf("paired device ID = %q, want dev-claim", dev.ID)
	}
}

type trackingListener struct {
	transport.Listener
	closed atomic.Bool
}

func (l *trackingListener) Close() error {
	l.closed.Store(true)
	return l.Listener.Close()
}

func TestControlStartPairRacingWithDaemonCloseDoesNotLeakListener(t *testing.T) {
	dir, err := os.MkdirTemp("/tmp", "ps-*")
	if err != nil {
		t.Fatalf("MkdirTemp: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatalf("chmod: %v", err)
	}
	store, err := state.Open(dir)
	if err != nil {
		t.Fatalf("state.Open: %v", err)
	}

	memNet := transport.NewMemNetwork()
	inListenPairing := make(chan struct{})
	releaseListenPairing := make(chan struct{})
	var createdListener atomic.Pointer[trackingListener]

	d, err := agent.NewDaemon(agent.DaemonConfig{
		Store: store,
		ListenSigning: func(_ context.Context, allowed []key.NodePublic, onConn func(*transport.PeerConn)) (transport.Listener, error) {
			return memNet.Listen(allowed, onConn)
		},
		ListenPairing: func(_ context.Context, onConn func(*transport.PeerConn)) (transport.Listener, error) {
			l, err := memNet.ListenPairing(onConn)
			if err != nil {
				return nil, err
			}
			tl := &trackingListener{Listener: l}
			createdListener.Store(tl)
			close(inListenPairing)
			<-releaseListenPairing
			return tl, nil
		},
		HostName: "Test-Host",
	})
	if err != nil {
		t.Fatalf("NewDaemon: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := d.Start(ctx); err != nil {
		t.Fatalf("Start: %v", err)
	}

	ctrl := agent.NewControlClient(d.ControlSocketPath())
	startPairErrCh := make(chan error, 1)
	go func() {
		_, err := ctrl.StartPair(context.Background(), "Test-Mac", 5*time.Second)
		startPairErrCh <- err
	}()

	select {
	case <-inListenPairing:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for ListenPairing")
	}

	closeDone := make(chan error, 1)
	go func() {
		closeDone <- d.Close()
	}()
	// Wait briefly for Close() to set pairClosed and reach wg.Wait().
	time.Sleep(30 * time.Millisecond)
	close(releaseListenPairing)

	select {
	case err := <-closeDone:
		if err != nil {
			t.Fatalf("Daemon.Close: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Daemon.Close hung while racing with StartPair")
	}

	select {
	case err := <-startPairErrCh:
		if err == nil {
			t.Fatal("expected StartPair to fail when daemon is closing")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("StartPair did not return after Daemon.Close")
	}

	tl := createdListener.Load()
	if tl == nil {
		t.Fatal("expected ListenPairing to have created a listener")
	}
	if !tl.closed.Load() {
		t.Fatal("pairing listener leaked: Close() was not called when StartPair raced with Daemon.Close")
	}
}

func TestDaemonConcurrentStartCloseAndIncomingConnections(t *testing.T) {
	kp := mustGenKey(t, crypto.AlgoEd25519)

	for i := 0; i < 10; i++ {
		dir, err := os.MkdirTemp("/tmp", "ps-*")
		if err != nil {
			t.Fatalf("MkdirTemp: %v", err)
		}
		if err := os.Chmod(dir, 0o700); err != nil {
			_ = os.RemoveAll(dir)
			t.Fatalf("chmod: %v", err)
		}
		store, err := state.Open(dir)
		if err != nil {
			_ = os.RemoveAll(dir)
			t.Fatalf("state.Open: %v", err)
		}
		phonePriv := key.NewNode()
		if err := store.UpsertDevice(makeDevice("dev-1", "iPhone", phonePriv.Public(), protocol.PublicKeyInfo{
			ID: "k1", Label: "k1", Algorithm: kp.Algorithm, PublicKeyBlob: kp.PublicBlob, Fingerprint: kp.Fingerprint,
		})); err != nil {
			_ = os.RemoveAll(dir)
			t.Fatalf("UpsertDevice: %v", err)
		}

		memNet := transport.NewMemNetwork()
		d, err := agent.NewDaemon(agent.DaemonConfig{
			Store: store,
			ListenSigning: func(_ context.Context, allowed []key.NodePublic, onConn func(*transport.PeerConn)) (transport.Listener, error) {
				return memNet.Listen(allowed, onConn)
			},
			ListenPairing: func(_ context.Context, onConn func(*transport.PeerConn)) (transport.Listener, error) {
				return memNet.ListenPairing(onConn)
			},
			HostName: "Race-Host",
		})
		if err != nil {
			_ = os.RemoveAll(dir)
			t.Fatalf("NewDaemon: %v", err)
		}

		ctx, cancel := context.WithCancel(context.Background())
		if err := d.Start(ctx); err != nil {
			cancel()
			_ = os.RemoveAll(dir)
			t.Fatalf("Start: %v", err)
		}

		signingAddr := d.SigningAddr()
		ctrl := agent.NewControlClient(d.ControlSocketPath())
		var wg sync.WaitGroup

		// Concurrent agent.sock clients.
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 5; j++ {
				if c, err := net.Dial("unix", d.AgentSocketPath()); err == nil {
					_, _ = sshagent.NewClient(c).List()
					_ = c.Close()
				}
			}
		}()

		// Concurrent control.sock clients (Status + StartPair).
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, _ = ctrl.Status()
			_, _ = ctrl.StartPair(ctx, "Race-Mac", time.Second)
		}()

		// Concurrent signing listener connections.
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 5; j++ {
				if c, err := memNet.Dialer(phonePriv).Dial(ctx, signingAddr, protocol.SigningPort); err == nil {
					_ = protocol.WriteFrame(c, protocol.PollPendingRequest{
						V:           protocol.Version,
						Type:        protocol.TypePollPendingRequest,
						WaitSeconds: 1,
					})
					_ = c.Close()
				}
			}
		}()

		// Cancel context and call Close() concurrently with incoming connections.
		time.Sleep(time.Duration(i%4) * time.Millisecond)
		cancel()
		if err := d.Close(); err != nil {
			t.Fatalf("iter %d Close: %v", i, err)
		}
		wg.Wait()
		_ = os.RemoveAll(dir)
	}
}

func TestControlPairingRollsBackDeviceWhenListenSigningFails(t *testing.T) {
	dir, err := os.MkdirTemp("/tmp", "ps-*")
	if err != nil {
		t.Fatalf("MkdirTemp: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatalf("chmod: %v", err)
	}
	store, err := state.Open(dir)
	if err != nil {
		t.Fatalf("state.Open: %v", err)
	}

	memNet := transport.NewMemNetwork()
	listenErr := errors.New("simulated signing listener startup failure")
	d, err := agent.NewDaemon(agent.DaemonConfig{
		Store: store,
		ListenSigning: func(_ context.Context, _ []key.NodePublic, _ func(*transport.PeerConn)) (transport.Listener, error) {
			return nil, listenErr
		},
		ListenPairing: func(_ context.Context, onConn func(*transport.PeerConn)) (transport.Listener, error) {
			return memNet.ListenPairing(onConn)
		},
		HostName: "Test-Host",
	})
	if err != nil {
		t.Fatalf("NewDaemon: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	if err := d.Start(ctx); err != nil {
		cancel()
		t.Fatalf("Start: %v", err)
	}
	t.Cleanup(func() {
		cancel()
		_ = d.Close()
	})

	ctrl := agent.NewControlClient(d.ControlSocketPath())
	sess, err := ctrl.StartPair(ctx, "Test-Mac", 5*time.Second)
	if err != nil {
		t.Fatalf("StartPair: %v", err)
	}
	parsed, err := protocol.ParsePairingURI(sess.PairingURI)
	if err != nil {
		t.Fatalf("ParsePairingURI: %v", err)
	}

	waitErrCh := make(chan error, 1)
	go func() {
		_, err := ctrl.WaitPair(ctx, sess.SessionID)
		waitErrCh <- err
	}()

	phonePriv := key.NewNode()
	kp := mustGenKey(t, crypto.AlgoEd25519)
	conn, err := memNet.Dialer(phonePriv).Dial(ctx, parsed.Addr, protocol.PairingPort)
	if err != nil {
		t.Fatalf("dial pairing: %v", err)
	}
	defer conn.Close()

	if err := protocol.WriteFrame(conn, protocol.PairRequest{
		V:          protocol.Version,
		Type:       protocol.TypePairRequest,
		Token:      parsed.Token,
		DeviceID:   "dev-rollback",
		DeviceName: "Rollback iPhone",
		Keys: []protocol.PublicKeyInfo{
			{
				ID:            "k1",
				Label:         "k1",
				Algorithm:     kp.Algorithm,
				PublicKeyBlob: kp.PublicBlob,
				Fingerprint:   kp.Fingerprint,
			},
		},
	}); err != nil {
		t.Fatalf("write pair_request: %v", err)
	}

	msgType, _, err := protocol.ReadEnvelope(conn)
	if err != nil {
		t.Fatalf("read response envelope: %v", err)
	}
	_ = conn.Close()
	if msgType == protocol.TypePairResponse {
		t.Fatal("received PairResponse when ListenSigning failed; expected TypeError")
	}
	if msgType != protocol.TypeError {
		t.Fatalf("response type = %q, want %q", msgType, protocol.TypeError)
	}

	select {
	case err := <-waitErrCh:
		if err == nil {
			t.Fatal("WaitPair succeeded despite ListenSigning failure")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for WaitPair error")
	}

	devs, err := store.ListDevices()
	if err != nil {
		t.Fatalf("store.ListDevices: %v", err)
	}
	if len(devs) != 0 {
		t.Fatalf("device was left persisted after ListenSigning failure: %+v", devs)
	}
}

// asyncPairingListener models a userspace TCP transport (like tailcat/gVisor):
// server writes return immediately into an in-memory send buffer, and calling
// Listener.Close() tears down the underlying transport immediately, discarding
// any unread server-to-client bytes still in flight.
type asyncPairingListener struct {
	addr   string
	onConn func(*transport.PeerConn)

	mu     sync.Mutex
	closed bool
	conns  []*asyncStreamPair
}

func newAsyncPairingListener(addr string, onConn func(*transport.PeerConn)) *asyncPairingListener {
	return &asyncPairingListener{addr: addr, onConn: onConn}
}

func (l *asyncPairingListener) Addr() string                      { return l.addr }
func (l *asyncPairingListener) AllowClient(key.NodePublic)        {}
func (l *asyncPairingListener) SetAllowedClients([]key.NodePublic) {}

func (l *asyncPairingListener) Dial(peerKey key.NodePublic) (net.Conn, error) {
	l.mu.Lock()
	if l.closed {
		l.mu.Unlock()
		return nil, errors.New("pairing listener closed")
	}
	pair := newAsyncStreamPair()
	l.conns = append(l.conns, pair)
	l.mu.Unlock()

	go l.onConn(&transport.PeerConn{Conn: pair.server, PeerKey: peerKey})
	return pair.client, nil
}

func (l *asyncPairingListener) Close() error {
	l.mu.Lock()
	if l.closed {
		l.mu.Unlock()
		return nil
	}
	l.closed = true
	conns := l.conns
	l.conns = nil
	l.mu.Unlock()

	for _, p := range conns {
		p.abortTransport()
	}
	return nil
}

func (l *asyncPairingListener) IsClosed() bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.closed
}

type asyncPipe struct {
	mu      sync.Mutex
	cond    *sync.Cond
	buf     bytes.Buffer
	eof     bool
	aborted bool
}

func newAsyncPipe() *asyncPipe {
	p := &asyncPipe{}
	p.cond = sync.NewCond(&p.mu)
	return p
}

func (p *asyncPipe) Write(b []byte) (int, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.aborted || p.eof {
		return 0, net.ErrClosed
	}
	n, _ := p.buf.Write(b)
	p.cond.Broadcast()
	return n, nil
}

func (p *asyncPipe) Read(b []byte, deadline time.Time) (int, error) {
	p.mu.Lock()
	defer p.mu.Unlock()

	var timer *time.Timer
	timedOut := false
	if !deadline.IsZero() {
		d := time.Until(deadline)
		if d <= 0 {
			if p.buf.Len() == 0 && !p.aborted && !p.eof {
				return 0, os.ErrDeadlineExceeded
			}
		} else {
			timer = time.AfterFunc(d, func() {
				p.mu.Lock()
				timedOut = true
				p.cond.Broadcast()
				p.mu.Unlock()
			})
			defer timer.Stop()
		}
	}

	for p.buf.Len() == 0 {
		if p.aborted {
			return 0, errors.New("transport torn down before delivery")
		}
		if p.eof {
			return 0, io.EOF
		}
		if timedOut {
			return 0, os.ErrDeadlineExceeded
		}
		p.cond.Wait()
	}
	if p.aborted {
		return 0, errors.New("transport torn down before delivery")
	}
	return p.buf.Read(b)
}

func (p *asyncPipe) CloseWrite() {
	p.mu.Lock()
	p.eof = true
	p.cond.Broadcast()
	p.mu.Unlock()
}

func (p *asyncPipe) Abort() {
	p.mu.Lock()
	p.aborted = true
	p.buf.Reset()
	p.cond.Broadcast()
	p.mu.Unlock()
}

type asyncStreamPair struct {
	s2c    *asyncPipe
	c2s    *asyncPipe
	server *asyncEnd
	client *asyncEnd
}

func newAsyncStreamPair() *asyncStreamPair {
	s2c := newAsyncPipe()
	c2s := newAsyncPipe()
	return &asyncStreamPair{
		s2c:    s2c,
		c2s:    c2s,
		server: &asyncEnd{r: c2s, w: s2c},
		client: &asyncEnd{r: s2c, w: c2s},
	}
}

func (p *asyncStreamPair) abortTransport() {
	p.s2c.Abort()
	p.c2s.Abort()
}

type asyncEnd struct {
	r *asyncPipe
	w *asyncPipe

	mu           sync.Mutex
	readDeadline time.Time
}

func (e *asyncEnd) Read(b []byte) (int, error) {
	e.mu.Lock()
	dl := e.readDeadline
	e.mu.Unlock()
	return e.r.Read(b, dl)
}

func (e *asyncEnd) Write(b []byte) (int, error) { return e.w.Write(b) }
func (e *asyncEnd) CloseWrite() error            { e.w.CloseWrite(); return nil }
func (e *asyncEnd) Close() error {
	e.w.CloseWrite()
	e.r.CloseWrite()
	return nil
}
func (e *asyncEnd) LocalAddr() net.Addr  { return dummyAddr("async-local") }
func (e *asyncEnd) RemoteAddr() net.Addr { return dummyAddr("async-remote") }
func (e *asyncEnd) SetDeadline(t time.Time) error {
	return e.SetReadDeadline(t)
}
func (e *asyncEnd) SetReadDeadline(t time.Time) error {
	e.mu.Lock()
	e.readDeadline = t
	e.mu.Unlock()
	return nil
}
func (e *asyncEnd) SetWriteDeadline(time.Time) error { return nil }

type dummyAddr string

func (a dummyAddr) Network() string { return "async" }
func (a dummyAddr) String() string  { return string(a) }

func TestControlPairingWaitsForClientToReceiveResponseBeforeClosingListener(t *testing.T) {
	dir, err := os.MkdirTemp("/tmp", "ps-*")
	if err != nil {
		t.Fatalf("MkdirTemp: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatalf("chmod: %v", err)
	}
	store, err := state.Open(dir)
	if err != nil {
		t.Fatalf("state.Open: %v", err)
	}

	memNet := transport.NewMemNetwork()
	var pairingLn *asyncPairingListener
	d, err := agent.NewDaemon(agent.DaemonConfig{
		Store: store,
		ListenSigning: func(_ context.Context, allowed []key.NodePublic, onConn func(*transport.PeerConn)) (transport.Listener, error) {
			return memNet.Listen(allowed, onConn)
		},
		ListenPairing: func(_ context.Context, onConn func(*transport.PeerConn)) (transport.Listener, error) {
			pairingLn = newAsyncPairingListener("async-pair-addr", onConn)
			return pairingLn, nil
		},
		HostName: "Test-Host",
	})
	if err != nil {
		t.Fatalf("NewDaemon: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	if err := d.Start(ctx); err != nil {
		cancel()
		t.Fatalf("Start: %v", err)
	}
	t.Cleanup(func() {
		cancel()
		_ = d.Close()
	})

	ctrl := agent.NewControlClient(d.ControlSocketPath())
	sess, err := ctrl.StartPair(ctx, "Test-Mac", 5*time.Second)
	if err != nil {
		t.Fatalf("StartPair: %v", err)
	}
	parsed, err := protocol.ParsePairingURI(sess.PairingURI)
	if err != nil {
		t.Fatalf("ParsePairingURI: %v", err)
	}

	waitCh := make(chan error, 1)
	go func() {
		_, err := ctrl.WaitPair(ctx, sess.SessionID)
		waitCh <- err
	}()

	phonePriv := key.NewNode()
	kp := mustGenKey(t, crypto.AlgoEd25519)
	conn, err := pairingLn.Dial(phonePriv.Public())
	if err != nil {
		t.Fatalf("Dial pairing: %v", err)
	}

	if err := protocol.WriteFrame(conn, protocol.PairRequest{
		V:          protocol.Version,
		Type:       protocol.TypePairRequest,
		Token:      parsed.Token,
		DeviceID:   "dev-async",
		DeviceName: "iPhone Air",
		Keys: []protocol.PublicKeyInfo{
			{ID: "k1", Label: "k1", Algorithm: kp.Algorithm, PublicKeyBlob: kp.PublicBlob, Fingerprint: kp.Fingerprint},
		},
	}); err != nil {
		t.Fatalf("WriteFrame pair_request: %v", err)
	}

	// Simulate real DERP/UDP network transit delay before the phone reads PairResponse.
	time.Sleep(60 * time.Millisecond)

	var resp protocol.PairResponse
	if err := protocol.ReadFrame(conn, &resp); err != nil {
		_ = conn.Close()
		t.Fatalf("ReadFrame pair_response failed (listener closed too early): %v", err)
	}
	if resp.Type != protocol.TypePairResponse || resp.SigningAddr == "" || resp.HostID == "" {
		_ = conn.Close()
		t.Fatalf("unexpected pair_response: %+v", resp)
	}
	_ = conn.Close()

	select {
	case err := <-waitCh:
		if err != nil {
			t.Fatalf("WaitPair: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for WaitPair")
	}
	if !pairingLn.IsClosed() {
		t.Fatal("expected pairing listener to close after client read PairResponse and closed connection")
	}
}

func TestControlPairingDrainTimeoutBoundsStalledClient(t *testing.T) {
	dir, err := os.MkdirTemp("/tmp", "ps-*")
	if err != nil {
		t.Fatalf("MkdirTemp: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatalf("chmod: %v", err)
	}
	store, err := state.Open(dir)
	if err != nil {
		t.Fatalf("state.Open: %v", err)
	}

	memNet := transport.NewMemNetwork()
	var pairingLn *asyncPairingListener
	d, err := agent.NewDaemon(agent.DaemonConfig{
		Store: store,
		ListenSigning: func(_ context.Context, allowed []key.NodePublic, onConn func(*transport.PeerConn)) (transport.Listener, error) {
			return memNet.Listen(allowed, onConn)
		},
		ListenPairing: func(_ context.Context, onConn func(*transport.PeerConn)) (transport.Listener, error) {
			pairingLn = newAsyncPairingListener("async-pair-stalled", onConn)
			return pairingLn, nil
		},
		PairingDrainTimeout: 80 * time.Millisecond,
		HostName:            "Test-Host",
	})
	if err != nil {
		t.Fatalf("NewDaemon: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	if err := d.Start(ctx); err != nil {
		cancel()
		t.Fatalf("Start: %v", err)
	}
	t.Cleanup(func() {
		cancel()
		_ = d.Close()
	})

	ctrl := agent.NewControlClient(d.ControlSocketPath())
	sess, err := ctrl.StartPair(ctx, "Test-Mac", 5*time.Second)
	if err != nil {
		t.Fatalf("StartPair: %v", err)
	}
	parsed, err := protocol.ParsePairingURI(sess.PairingURI)
	if err != nil {
		t.Fatalf("ParsePairingURI: %v", err)
	}

	waitCh := make(chan error, 1)
	go func() {
		_, err := ctrl.WaitPair(ctx, sess.SessionID)
		waitCh <- err
	}()

	phonePriv := key.NewNode()
	conn, err := pairingLn.Dial(phonePriv.Public())
	if err != nil {
		t.Fatalf("Dial pairing: %v", err)
	}
	defer conn.Close()

	if err := protocol.WriteFrame(conn, protocol.PairRequest{
		V:          protocol.Version,
		Type:       protocol.TypePairRequest,
		Token:      parsed.Token,
		DeviceID:   "dev-stalled",
		DeviceName: "Stalled iPhone",
	}); err != nil {
		t.Fatalf("WriteFrame pair_request: %v", err)
	}

	var resp protocol.PairResponse
	if err := protocol.ReadFrame(conn, &resp); err != nil {
		t.Fatalf("ReadFrame pair_response: %v", err)
	}
	// Deliberately keep conn open to simulate a dropped FIN or stalled peer.
	select {
	case err := <-waitCh:
		if err != nil {
			t.Fatalf("WaitPair: %v", err)
		}
	case <-time.After(1 * time.Second):
		t.Fatal("WaitPair hung despite PairingDrainTimeout")
	}
	if !pairingLn.IsClosed() {
		t.Fatal("expected pairing listener to close after PairingDrainTimeout elapsed")
	}
}

func TestControlPairingErrorResponseWaitsForClientReadBeforeClosingListener(t *testing.T) {
	dir, err := os.MkdirTemp("/tmp", "ps-*")
	if err != nil {
		t.Fatalf("MkdirTemp: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatalf("chmod: %v", err)
	}
	store, err := state.Open(dir)
	if err != nil {
		t.Fatalf("state.Open: %v", err)
	}

	var pairingLn *asyncPairingListener
	d, err := agent.NewDaemon(agent.DaemonConfig{
		Store: store,
		ListenSigning: func(_ context.Context, _ []key.NodePublic, _ func(*transport.PeerConn)) (transport.Listener, error) {
			return nil, errors.New("simulated signing failure")
		},
		ListenPairing: func(_ context.Context, onConn func(*transport.PeerConn)) (transport.Listener, error) {
			pairingLn = newAsyncPairingListener("async-pair-err", onConn)
			return pairingLn, nil
		},
		HostName: "Test-Host",
	})
	if err != nil {
		t.Fatalf("NewDaemon: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	if err := d.Start(ctx); err != nil {
		cancel()
		t.Fatalf("Start: %v", err)
	}
	t.Cleanup(func() {
		cancel()
		_ = d.Close()
	})

	ctrl := agent.NewControlClient(d.ControlSocketPath())
	sess, err := ctrl.StartPair(ctx, "Test-Mac", 5*time.Second)
	if err != nil {
		t.Fatalf("StartPair: %v", err)
	}
	parsed, err := protocol.ParsePairingURI(sess.PairingURI)
	if err != nil {
		t.Fatalf("ParsePairingURI: %v", err)
	}

	waitErrCh := make(chan error, 1)
	go func() {
		_, err := ctrl.WaitPair(ctx, sess.SessionID)
		waitErrCh <- err
	}()

	phonePriv := key.NewNode()
	conn, err := pairingLn.Dial(phonePriv.Public())
	if err != nil {
		t.Fatalf("Dial pairing: %v", err)
	}

	if err := protocol.WriteFrame(conn, protocol.PairRequest{
		V:          protocol.Version,
		Type:       protocol.TypePairRequest,
		Token:      parsed.Token,
		DeviceID:   "dev-err-async",
		DeviceName: "iPhone Air",
	}); err != nil {
		t.Fatalf("WriteFrame pair_request: %v", err)
	}

	time.Sleep(60 * time.Millisecond)

	msgType, _, err := protocol.ReadEnvelope(conn)
	_ = conn.Close()
	if err != nil {
		t.Fatalf("ReadEnvelope failed (listener closed too early): %v", err)
	}
	if msgType != protocol.TypeError {
		t.Fatalf("response type = %q, want %q", msgType, protocol.TypeError)
	}

	select {
	case err := <-waitErrCh:
		if err == nil {
			t.Fatal("WaitPair succeeded despite signing listener failure")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for WaitPair error")
	}
}

func TestControlDaemonCloseUnblocksPairingDrain(t *testing.T) {
	dir, err := os.MkdirTemp("/tmp", "ps-*")
	if err != nil {
		t.Fatalf("MkdirTemp: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatalf("chmod: %v", err)
	}
	store, err := state.Open(dir)
	if err != nil {
		t.Fatalf("state.Open: %v", err)
	}

	memNet := transport.NewMemNetwork()
	var pairingLn *asyncPairingListener
	d, err := agent.NewDaemon(agent.DaemonConfig{
		Store: store,
		ListenSigning: func(_ context.Context, allowed []key.NodePublic, onConn func(*transport.PeerConn)) (transport.Listener, error) {
			return memNet.Listen(allowed, onConn)
		},
		ListenPairing: func(_ context.Context, onConn func(*transport.PeerConn)) (transport.Listener, error) {
			pairingLn = newAsyncPairingListener("async-pair-shutdown", onConn)
			return pairingLn, nil
		},
		PairingDrainTimeout: 5 * time.Second,
		HostName:            "Test-Host",
	})
	if err != nil {
		t.Fatalf("NewDaemon: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := d.Start(ctx); err != nil {
		t.Fatalf("Start: %v", err)
	}

	ctrl := agent.NewControlClient(d.ControlSocketPath())
	sess, err := ctrl.StartPair(ctx, "Test-Mac", 5*time.Second)
	if err != nil {
		_ = d.Close()
		t.Fatalf("StartPair: %v", err)
	}
	parsed, err := protocol.ParsePairingURI(sess.PairingURI)
	if err != nil {
		_ = d.Close()
		t.Fatalf("ParsePairingURI: %v", err)
	}

	phonePriv := key.NewNode()
	conn, err := pairingLn.Dial(phonePriv.Public())
	if err != nil {
		_ = d.Close()
		t.Fatalf("Dial pairing: %v", err)
	}
	defer conn.Close()

	if err := protocol.WriteFrame(conn, protocol.PairRequest{
		V:          protocol.Version,
		Type:       protocol.TypePairRequest,
		Token:      parsed.Token,
		DeviceID:   "dev-shutdown",
		DeviceName: "Shutdown iPhone",
	}); err != nil {
		_ = d.Close()
		t.Fatalf("WriteFrame pair_request: %v", err)
	}

	var resp protocol.PairResponse
	if err := protocol.ReadFrame(conn, &resp); err != nil {
		_ = d.Close()
		t.Fatalf("ReadFrame pair_response: %v", err)
	}

	// Keep conn open so handlePairingConn is blocked inside waitPeerClose (5s timeout),
	// then verify Daemon.Close() unblocks it immediately instead of waiting 5s.
	closeDone := make(chan error, 1)
	go func() {
		closeDone <- d.Close()
	}()

	select {
	case err := <-closeDone:
		if err != nil {
			t.Fatalf("Daemon.Close: %v", err)
		}
	case <-time.After(1 * time.Second):
		t.Fatal("Daemon.Close blocked on waitPeerClose instead of unblocking promptly")
	}
}

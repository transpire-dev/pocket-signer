// Copyright 2027 Gavin Carothers
// SPDX-License-Identifier: Apache-2.0

package agent_test

import (
	"bytes"
	"context"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	"tailscale.com/types/key"

	"github.com/transpire-dev/pocket-signer/internal/agent"
	"github.com/transpire-dev/pocket-signer/internal/crypto"
	"github.com/transpire-dev/pocket-signer/internal/protocol"
	"github.com/transpire-dev/pocket-signer/internal/state"
)

func approveNextCertificate(t *testing.T, h *testHarness, phonePriv key.NodePrivate, caKP *crypto.KeyPair) {
	t.Helper()
	conn, err := h.memNet.Dialer(phonePriv).Dial(context.Background(), h.daemon.SigningAddr(), protocol.SigningPort)
	if err != nil {
		t.Fatalf("phone dial signing addr: %v", err)
	}
	defer conn.Close()

	if err := protocol.WriteFrame(conn, protocol.PollPendingRequest{
		V:           protocol.Version,
		Type:        protocol.TypePollPendingRequest,
		WaitSeconds: 5,
	}); err != nil {
		t.Fatalf("write poll: %v", err)
	}
	var pollResp protocol.PollPendingResponse
	if err := protocol.ReadFrame(conn, &pollResp); err != nil {
		t.Fatalf("read poll: %v", err)
	}
	if len(pollResp.Requests) != 1 {
		t.Fatalf("pending requests = %d, want 1", len(pollResp.Requests))
	}
	ch := pollResp.Requests[0]
	if ch.KeyFingerprint != caKP.Fingerprint || ch.Algorithm != caKP.Algorithm {
		t.Fatalf("challenge key = %s/%s, want %s/%s", ch.Algorithm, ch.KeyFingerprint, caKP.Algorithm, caKP.Fingerprint)
	}
	if _, err := crypto.ParseCertForSigning(ch.ToSign); err != nil {
		t.Fatalf("challenge is not a certificate TBS: %v", err)
	}
	sig, err := crypto.SignWithEnvelope(caKP.Algorithm, caKP.PrivateEnvelope, ch.ToSign)
	if err != nil {
		t.Fatalf("sign challenge: %v", err)
	}
	if err := protocol.WriteFrame(conn, protocol.SubmitDecisionRequest{
		V:               protocol.Version,
		Type:            protocol.TypeSubmitDecisionRequest,
		RequestID:       ch.RequestID,
		Approved:        true,
		SignatureFormat: sig.Format,
		SignatureBlob:   sig.Blob,
	}); err != nil {
		t.Fatalf("write decision: %v", err)
	}
	var decResp protocol.SubmitDecisionResponse
	if err := protocol.ReadFrame(conn, &decResp); err != nil {
		t.Fatalf("read decision response: %v", err)
	}
	if !decResp.Accepted {
		t.Fatalf("decision rejected: %s", decResp.Error)
	}
}

func TestControlProvisionCertReusesValidThenRenewsAfterExpiry(t *testing.T) {
	phonePriv := key.NewNode()
	caKP := mustGenKey(t, crypto.AlgoP384)
	spy := newSpyNotifier(nil)
	dev := makeDevice("iphone-1", "iPhone", phonePriv.Public(), protocol.PublicKeyInfo{
		ID:            "ca1",
		Label:         "ca-key",
		Algorithm:     caKP.Algorithm,
		PublicKeyBlob: caKP.PublicBlob,
		Fingerprint:   caKP.Fingerprint,
	})
	h := newTestHarness(t, []state.Device{dev}, 5*time.Second, map[string]*spyNotifier{"iphone-1": spy})
	ctrl := agent.NewControlClient(h.daemon.ControlSocketPath())

	opts := agent.ProvisionCertOptions{
		CAFingerprint:  caKP.Fingerprint,
		SubjectAlgo:    "ed25519",
		KeyID:          "daily-cert",
		Principals:     []string{"gavin", "builder"},
		ValidFor:       10 * time.Second,
		IncludePrivate: true,
	}

	approveDone := make(chan struct{})
	go func() {
		approveNextCertificate(t, h, phonePriv, caKP)
		close(approveDone)
	}()

	first, err := ctrl.ProvisionCert(opts)
	if err != nil {
		t.Fatalf("ProvisionCert(first): %v", err)
	}
	<-approveDone
	if first.Reused {
		t.Fatal("first provision unexpectedly marked reused")
	}
	if first.SubjectAlgo != crypto.AlgoEd25519 || first.KeyID != "daily-cert" {
		t.Fatalf("unexpected provisioned cert metadata: %+v", first)
	}
	if _, err := crypto.VerifyCert(first.CertBlob, caKP.PublicBlob, h.clock.Now()); err != nil {
		t.Fatalf("VerifyCert: %v", err)
	}
	if len(first.PrivateEnvelope) == 0 {
		t.Fatal("expected private envelope in provisioning result")
	}

	client := dialSSHAgent(t, h.daemon.AgentSocketPath())
	sig, err := client.SignWithFlags(rawPublicKey{format: ssh.CertAlgoED25519v01, blob: first.CertBlob}, []byte("payload"), 0)
	if err != nil {
		t.Fatalf("sign with provisioned cert: %v", err)
	}
	if err := crypto.VerifySignature(first.PublicBlob, []byte("payload"), sig); err != nil {
		t.Fatalf("verify provisioned cert signature: %v", err)
	}

	wakesBefore := spy.Count()
	second, err := ctrl.ProvisionCert(opts)
	if err != nil {
		t.Fatalf("ProvisionCert(second): %v", err)
	}
	if !second.Reused || !bytes.Equal(second.CertBlob, first.CertBlob) {
		t.Fatalf("second provision did not reuse valid cert: reused=%v", second.Reused)
	}
	if got := spy.Count(); got != wakesBefore {
		t.Fatalf("reuse triggered %d extra phone wakes", got-wakesBefore)
	}
	st, err := ctrl.Status()
	if err != nil {
		t.Fatalf("Status: %v", err)
	}
	if st.PendingRequestCount != 0 {
		t.Fatalf("PendingRequestCount = %d, want 0", st.PendingRequestCount)
	}

	// Expire the cached certificate: the next request must wake the phone and provision a new one.
	h.clock.Advance(11 * time.Second)
	approveDone2 := make(chan struct{})
	go func() {
		approveNextCertificate(t, h, phonePriv, caKP)
		close(approveDone2)
	}()
	third, err := ctrl.ProvisionCert(opts)
	if err != nil {
		t.Fatalf("ProvisionCert(after expiry): %v", err)
	}
	<-approveDone2
	if third.Reused {
		t.Fatal("post-expiry provision unexpectedly reused expired cert")
	}
	if bytes.Equal(third.CertBlob, first.CertBlob) {
		t.Fatal("post-expiry provision returned expired cert blob")
	}
	if _, err := crypto.VerifyCert(third.CertBlob, caKP.PublicBlob, h.clock.Now()); err != nil {
		t.Fatalf("VerifyCert(new): %v", err)
	}
}

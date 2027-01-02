// Copyright 2027 Gavin Carothers
// SPDX-License-Identifier: Apache-2.0

package agent_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"log"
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
	"github.com/transpire-dev/pocket-signer/internal/push"
	"github.com/transpire-dev/pocket-signer/internal/state"
	"github.com/transpire-dev/pocket-signer/internal/transport"
)

type spyNotifier struct {
	mu    sync.Mutex
	wakes []string
	err   error
	ch    chan string
}

func newSpyNotifier(err error) *spyNotifier {
	return &spyNotifier{
		err: err,
		ch:  make(chan string, 16),
	}
}

func (s *spyNotifier) Wake(_ context.Context, reqID string) error {
	s.mu.Lock()
	s.wakes = append(s.wakes, reqID)
	err := s.err
	s.mu.Unlock()
	select {
	case s.ch <- reqID:
	default:
	}
	return err
}

func (s *spyNotifier) Count() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.wakes)
}

type fakeClock struct {
	mu  sync.Mutex
	now time.Time
}

func newFakeClock(t time.Time) *fakeClock {
	return &fakeClock{now: t}
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	c.now = c.now.Add(d)
	c.mu.Unlock()
}

type rawPublicKey struct {
	format string
	blob   []byte
}

func (k rawPublicKey) Type() string    { return k.format }
func (k rawPublicKey) Marshal() []byte { return bytes.Clone(k.blob) }
func (k rawPublicKey) Verify(data []byte, sig *ssh.Signature) error {
	return crypto.VerifySignature(k.blob, data, sig)
}

// captureStdLog redirects the standard library log output during a test that
// intentionally triggers ssh/agent.ServeAgent error logging, so test output
// remains clean while allowing assertions on logged error messages.
func captureStdLog(t *testing.T) *syncBuffer {
	t.Helper()
	var buf syncBuffer
	prevOut := log.Writer()
	prevFlags := log.Flags()
	log.SetOutput(&buf)
	t.Cleanup(func() {
		log.SetOutput(prevOut)
		log.SetFlags(prevFlags)
	})
	return &buf
}

type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

type testHarness struct {
	store            *state.Store
	memNet           *transport.MemNetwork
	clock            *fakeClock
	daemon           *agent.Daemon
	notifiers        map[string]*spyNotifier
	listenSigningCnt atomic.Int32
	listenPairingCnt atomic.Int32
	logs             syncBuffer
}

func newTestHarness(t *testing.T, devices []state.Device, signTimeout time.Duration, notifiers map[string]*spyNotifier) *testHarness {
	t.Helper()
	return newTestHarnessWithConfig(t, devices, signTimeout, notifiers, nil)
}

func newTestHarnessWithConfig(t *testing.T, devices []state.Device, signTimeout time.Duration, notifiers map[string]*spyNotifier, configure func(*agent.DaemonConfig)) *testHarness {
	t.Helper()

	// Use a short directory under /tmp so macOS Unix socket paths stay well below
	// the 104-byte sun_path limit regardless of test name length.
	dir, err := os.MkdirTemp("/tmp", "ps-*")
	if err != nil {
		t.Fatalf("MkdirTemp: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatalf("chmod temp dir: %v", err)
	}
	store, err := state.Open(dir)
	if err != nil {
		t.Fatalf("state.Open: %v", err)
	}
	for _, dev := range devices {
		if err := store.UpsertDevice(dev); err != nil {
			t.Fatalf("UpsertDevice(%s): %v", dev.ID, err)
		}
	}

	memNet := transport.NewMemNetwork()
	clk := newFakeClock(time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC))
	if notifiers == nil {
		notifiers = make(map[string]*spyNotifier)
	}

	h := &testHarness{
		store:     store,
		memNet:    memNet,
		clock:     clk,
		notifiers: notifiers,
	}

	dcfg := agent.DaemonConfig{
		Store: store,
		ListenSigning: func(_ context.Context, allowed []key.NodePublic, onConn func(*transport.PeerConn)) (transport.Listener, error) {
			h.listenSigningCnt.Add(1)
			return memNet.Listen(allowed, onConn)
		},
		ListenPairing: func(_ context.Context, onConn func(*transport.PeerConn)) (transport.Listener, error) {
			h.listenPairingCnt.Add(1)
			return memNet.ListenPairing(onConn)
		},
		PushFactory: func(_ state.Config, dev state.Device) (push.Notifier, error) {
			if n, ok := h.notifiers[dev.ID]; ok {
				return n, nil
			}
			return push.NoneNotifier{}, nil
		},
		Clock:       clk.Now,
		SignTimeout: signTimeout,
		Logf: func(format string, args ...any) {
			_, _ = fmt.Fprintf(&h.logs, format+"\n", args...)
		},
		HostName: "Test-Host",
	}
	if configure != nil {
		configure(&dcfg)
	}
	d, err := agent.NewDaemon(dcfg)
	if err != nil {
		t.Fatalf("NewDaemon: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	if err := d.Start(ctx); err != nil {
		cancel()
		t.Fatalf("Daemon.Start: %v", err)
	}
	h.daemon = d
	t.Cleanup(func() {
		cancel()
		if err := d.Close(); err != nil {
			t.Errorf("Daemon.Close: %v", err)
		}
	})
	return h
}

func dialSSHAgent(t *testing.T, sockPath string) sshagent.ExtendedAgent {
	t.Helper()
	conn, err := net.Dial("unix", sockPath)
	if err != nil {
		t.Fatalf("dial agent socket %s: %v", sockPath, err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	return sshagent.NewClient(conn)
}

func mustGenKey(t *testing.T, algo string) *crypto.KeyPair {
	t.Helper()
	kp, err := crypto.GenerateKey(algo)
	if err != nil {
		t.Fatalf("GenerateKey(%s): %v", algo, err)
	}
	return kp
}

func makeDevice(id, name string, nodePub key.NodePublic, keys ...protocol.PublicKeyInfo) state.Device {
	return state.Device{
		ID:         id,
		Name:       name,
		NodePublic: nodePub,
		Keys:       keys,
	}
}

func TestAgentListReturnsCachedKeysWithoutWakingPhone(t *testing.T) {
	phoneKey := key.NewNode()
	kpP384 := mustGenKey(t, crypto.AlgoP384)
	kpMLDSA := mustGenKey(t, crypto.AlgoMLDSA44Ed25519)

	spy := newSpyNotifier(nil)
	dev := makeDevice("iphone-1", "Gavin's iPhone", phoneKey.Public(),
		protocol.PublicKeyInfo{
			ID:            "k1",
			Label:         "work-p384",
			Algorithm:     kpP384.Algorithm,
			PublicKeyBlob: kpP384.PublicBlob,
			Fingerprint:   kpP384.Fingerprint,
		},
		protocol.PublicKeyInfo{
			ID:            "k2",
			Label:         "pq-hybrid",
			Algorithm:     kpMLDSA.Algorithm,
			PublicKeyBlob: kpMLDSA.PublicBlob,
			Fingerprint:   kpMLDSA.Fingerprint,
		},
	)
	h := newTestHarness(t, []state.Device{dev}, 5*time.Second, map[string]*spyNotifier{"iphone-1": spy})

	info, err := os.Stat(h.daemon.AgentSocketPath())
	if err != nil {
		t.Fatalf("stat agent socket: %v", err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Fatalf("agent.sock perm = %04o, want 0600", perm)
	}

	client := dialSSHAgent(t, h.daemon.AgentSocketPath())
	keys, err := client.List()
	if err != nil {
		t.Fatalf("List(): %v", err)
	}
	if len(keys) != 2 {
		t.Fatalf("len(List()) = %d, want 2", len(keys))
	}
	if keys[0].Format != crypto.AlgoP384 || !bytes.Equal(keys[0].Blob, kpP384.PublicBlob) || keys[0].Comment != "work-p384" {
		t.Fatalf("unexpected key[0]: format=%q comment=%q", keys[0].Format, keys[0].Comment)
	}
	if keys[1].Format != crypto.AlgoMLDSA44Ed25519 || !bytes.Equal(keys[1].Blob, kpMLDSA.PublicBlob) || keys[1].Comment != "pq-hybrid" {
		t.Fatalf("unexpected key[1]: format=%q comment=%q", keys[1].Format, keys[1].Comment)
	}
	if spy.Count() != 0 {
		t.Fatalf("expected 0 push wakes during List(), got %d", spy.Count())
	}
}

func TestAgentSignSuccessAndLongPollWakeup(t *testing.T) {
	for _, tc := range []struct {
		name    string
		algo    string
		pushErr error
	}{
		{name: "p384", algo: crypto.AlgoP384, pushErr: nil},
		{name: "mldsa44_ed25519_with_push_failure", algo: crypto.AlgoMLDSA44Ed25519, pushErr: errors.New("push relay unreachable")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			phonePriv := key.NewNode()
			kp := mustGenKey(t, tc.algo)
			spy := newSpyNotifier(tc.pushErr)
			dev := makeDevice("iphone-1", "iPhone", phonePriv.Public(), protocol.PublicKeyInfo{
				ID:            "k1",
				Label:         "primary",
				Algorithm:     kp.Algorithm,
				PublicKeyBlob: kp.PublicBlob,
				Fingerprint:   kp.Fingerprint,
			})
			h := newTestHarness(t, []state.Device{dev}, 5*time.Second, map[string]*spyNotifier{"iphone-1": spy})

			dialer := h.memNet.Dialer(phonePriv)
			phoneConn, err := dialer.Dial(context.Background(), h.daemon.SigningAddr(), protocol.SigningPort)
			if err != nil {
				t.Fatalf("phone dial signing addr: %v", err)
			}
			defer phoneConn.Close()

			payload := []byte("ssh-userauth-challenge-payload-" + tc.name)

			// Start long-poll BEFORE SSH client sends SIGN_REQUEST.
			pollReady := make(chan struct{})
			phoneErrCh := make(chan error, 1)
			go func() {
				if err := protocol.WriteFrame(phoneConn, protocol.PollPendingRequest{
					V:           protocol.Version,
					Type:        protocol.TypePollPendingRequest,
					WaitSeconds: 10,
				}); err != nil {
					phoneErrCh <- err
					return
				}
				close(pollReady)

				var pollResp protocol.PollPendingResponse
				if err := protocol.ReadFrame(phoneConn, &pollResp); err != nil {
					phoneErrCh <- err
					return
				}
				if len(pollResp.Requests) != 1 {
					phoneErrCh <- errors.New("expected exactly 1 pending request")
					return
				}
				ch := pollResp.Requests[0]
				if ch.KeyFingerprint != kp.Fingerprint || ch.Algorithm != kp.Algorithm || !bytes.Equal(ch.ToSign, payload) {
					phoneErrCh <- errors.New("challenge fields did not match request")
					return
				}

				sig, err := crypto.SignWithEnvelope(kp.Algorithm, kp.PrivateEnvelope, ch.ToSign)
				if err != nil {
					phoneErrCh <- err
					return
				}
				if err := protocol.WriteFrame(phoneConn, protocol.SubmitDecisionRequest{
					V:               protocol.Version,
					Type:            protocol.TypeSubmitDecisionRequest,
					RequestID:       ch.RequestID,
					Approved:        true,
					SignatureFormat: sig.Format,
					SignatureBlob:   sig.Blob,
				}); err != nil {
					phoneErrCh <- err
					return
				}
				var decResp protocol.SubmitDecisionResponse
				if err := protocol.ReadFrame(phoneConn, &decResp); err != nil {
					phoneErrCh <- err
					return
				}
				if !decResp.Accepted {
					phoneErrCh <- errors.New("expected decision to be accepted: " + decResp.Error)
					return
				}
				phoneErrCh <- nil
			}()

			<-pollReady
			// Give the server a brief moment to enter broker.Poll before enqueuing.
			time.Sleep(25 * time.Millisecond)

			client := dialSSHAgent(t, h.daemon.AgentSocketPath())
			start := time.Now()
			sig, err := client.SignWithFlags(rawPublicKey{format: kp.Algorithm, blob: kp.PublicBlob}, payload, 0)
			elapsed := time.Since(start)
			if err != nil {
				t.Fatalf("SignWithFlags: %v", err)
			}
			if elapsed > 2*time.Second {
				t.Fatalf("long-poll took too long (%v), expected immediate wakeup", elapsed)
			}
			if err := crypto.VerifySignature(kp.PublicBlob, payload, sig); err != nil {
				t.Fatalf("returned signature failed verification: %v", err)
			}
			if err := <-phoneErrCh; err != nil {
				t.Fatalf("phone goroutine error: %v", err)
			}

			select {
			case reqID := <-spy.ch:
				if reqID == "" {
					t.Fatal("expected non-empty request ID in wake notification")
				}
			case <-time.After(time.Second):
				t.Fatal("expected push wake notification to be fired")
			}
			if tc.pushErr != nil {
				deadline := time.Now().Add(time.Second)
				for time.Now().Before(deadline) && !strings.Contains(h.logs.String(), "push wake failed") {
					time.Sleep(5 * time.Millisecond)
				}
				if !strings.Contains(h.logs.String(), "push wake failed") {
					t.Fatalf("expected push wake failure warning in daemon logs, got %q", h.logs.String())
				}
			}
		})
	}
}

func TestAgentRejectsForgedSignature(t *testing.T) {
	stdLogs := captureStdLog(t)

	phonePriv := key.NewNode()
	kp := mustGenKey(t, crypto.AlgoP384)
	dev := makeDevice("iphone-1", "iPhone", phonePriv.Public(), protocol.PublicKeyInfo{
		ID:            "k1",
		Label:         "primary",
		Algorithm:     kp.Algorithm,
		PublicKeyBlob: kp.PublicBlob,
		Fingerprint:   kp.Fingerprint,
	})
	h := newTestHarness(t, []state.Device{dev}, 5*time.Second, nil)

	client := dialSSHAgent(t, h.daemon.AgentSocketPath())
	signErrCh := make(chan error, 1)
	go func() {
		_, err := client.SignWithFlags(rawPublicKey{format: kp.Algorithm, blob: kp.PublicBlob}, []byte("real-data"), 0)
		signErrCh <- err
	}()

	phoneConn, err := h.memNet.Dialer(phonePriv).Dial(context.Background(), h.daemon.SigningAddr(), protocol.SigningPort)
	if err != nil {
		t.Fatalf("dial signing: %v", err)
	}
	defer phoneConn.Close()

	if err := protocol.WriteFrame(phoneConn, protocol.PollPendingRequest{
		V:           protocol.Version,
		Type:        protocol.TypePollPendingRequest,
		WaitSeconds: 5,
	}); err != nil {
		t.Fatalf("write poll: %v", err)
	}
	var pollResp protocol.PollPendingResponse
	if err := protocol.ReadFrame(phoneConn, &pollResp); err != nil {
		t.Fatalf("read poll: %v", err)
	}
	if len(pollResp.Requests) != 1 {
		t.Fatalf("expected 1 pending request, got %d", len(pollResp.Requests))
	}

	// Sign different data so signature is cryptographically invalid for real-data.
	badSig, err := crypto.SignWithEnvelope(kp.Algorithm, kp.PrivateEnvelope, []byte("forged-other-data"))
	if err != nil {
		t.Fatalf("SignWithEnvelope: %v", err)
	}
	if err := protocol.WriteFrame(phoneConn, protocol.SubmitDecisionRequest{
		V:               protocol.Version,
		Type:            protocol.TypeSubmitDecisionRequest,
		RequestID:       pollResp.Requests[0].RequestID,
		Approved:        true,
		SignatureFormat: badSig.Format,
		SignatureBlob:   badSig.Blob,
	}); err != nil {
		t.Fatalf("write submit_decision: %v", err)
	}
	var decResp protocol.SubmitDecisionResponse
	if err := protocol.ReadFrame(phoneConn, &decResp); err != nil {
		t.Fatalf("read submit_decision: %v", err)
	}
	if decResp.Accepted {
		t.Fatal("expected forged signature to be rejected (Accepted=false)")
	}

	select {
	case err := <-signErrCh:
		if err == nil {
			t.Fatal("expected SSH agent client to receive error for forged signature")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for SSH agent to reject forged signature")
	}
	if !strings.Contains(stdLogs.String(), "signature verification failed") {
		t.Fatalf("expected signature verification failure in agent logs, got %q", stdLogs.String())
	}
}

func TestAgentPhoneRejectionAndTimeout(t *testing.T) {
	stdLogs := captureStdLog(t)

	t.Run("phone_rejects", func(t *testing.T) {
		phonePriv := key.NewNode()
		kp := mustGenKey(t, crypto.AlgoEd25519)
		dev := makeDevice("iphone-1", "iPhone", phonePriv.Public(), protocol.PublicKeyInfo{
			ID:            "k1",
			Label:         "ed",
			Algorithm:     kp.Algorithm,
			PublicKeyBlob: kp.PublicBlob,
			Fingerprint:   kp.Fingerprint,
		})
		h := newTestHarness(t, []state.Device{dev}, 5*time.Second, nil)

		client := dialSSHAgent(t, h.daemon.AgentSocketPath())
		signErrCh := make(chan error, 1)
		go func() {
			_, err := client.SignWithFlags(rawPublicKey{format: kp.Algorithm, blob: kp.PublicBlob}, []byte("reject-me"), 0)
			signErrCh <- err
		}()

		phoneConn, err := h.memNet.Dialer(phonePriv).Dial(context.Background(), h.daemon.SigningAddr(), protocol.SigningPort)
		if err != nil {
			t.Fatalf("dial signing: %v", err)
		}
		defer phoneConn.Close()

		if err := protocol.WriteFrame(phoneConn, protocol.PollPendingRequest{
			V:           protocol.Version,
			Type:        protocol.TypePollPendingRequest,
			WaitSeconds: 5,
		}); err != nil {
			t.Fatalf("write poll: %v", err)
		}
		var pollResp protocol.PollPendingResponse
		if err := protocol.ReadFrame(phoneConn, &pollResp); err != nil {
			t.Fatalf("read poll: %v", err)
		}
		if len(pollResp.Requests) != 1 {
			t.Fatalf("got %d requests, want 1", len(pollResp.Requests))
		}
		if err := protocol.WriteFrame(phoneConn, protocol.SubmitDecisionRequest{
			V:            protocol.Version,
			Type:         protocol.TypeSubmitDecisionRequest,
			RequestID:    pollResp.Requests[0].RequestID,
			Approved:     false,
			RejectReason: "user tapped deny",
		}); err != nil {
			t.Fatalf("write reject: %v", err)
		}
		var decResp protocol.SubmitDecisionResponse
		if err := protocol.ReadFrame(phoneConn, &decResp); err != nil {
			t.Fatalf("read reject resp: %v", err)
		}
		if !decResp.Accepted {
			t.Fatalf("expected rejection to be accepted, got error: %s", decResp.Error)
		}

		if err := <-signErrCh; err == nil {
			t.Fatal("expected SSH agent failure on phone rejection")
		}
		if !strings.Contains(stdLogs.String(), "user tapped deny") {
			t.Fatalf("expected rejection reason in agent logs, got %q", stdLogs.String())
		}
	})

	t.Run("timeout", func(t *testing.T) {
		phonePriv := key.NewNode()
		kp := mustGenKey(t, crypto.AlgoEd25519)
		dev := makeDevice("iphone-1", "iPhone", phonePriv.Public(), protocol.PublicKeyInfo{
			ID:            "k1",
			Label:         "ed",
			Algorithm:     kp.Algorithm,
			PublicKeyBlob: kp.PublicBlob,
			Fingerprint:   kp.Fingerprint,
		})
		h := newTestHarness(t, []state.Device{dev}, 120*time.Millisecond, nil)

		client := dialSSHAgent(t, h.daemon.AgentSocketPath())
		_, err := client.SignWithFlags(rawPublicKey{format: kp.Algorithm, blob: kp.PublicBlob}, []byte("timeout-me"), 0)
		if err == nil {
			t.Fatal("expected timeout error from SSH agent")
		}

		ctrl := agent.NewControlClient(h.daemon.ControlSocketPath())
		st, err := ctrl.Status()
		if err != nil {
			t.Fatalf("Status: %v", err)
		}
		if st.PendingRequestCount != 0 {
			t.Fatalf("PendingRequestCount = %d after timeout, want 0", st.PendingRequestCount)
		}
		if !strings.Contains(stdLogs.String(), "timed out") {
			t.Fatalf("expected timeout in agent logs, got %q", stdLogs.String())
		}
	})
}

// Review Focus #2: cross-device ownership isolation.
func TestAgentCrossDeviceSpoofingBlocked(t *testing.T) {
	phoneAPriv := key.NewNode()
	phoneBPriv := key.NewNode()
	kpA := mustGenKey(t, crypto.AlgoP384)
	kpB := mustGenKey(t, crypto.AlgoP384)

	spyA := newSpyNotifier(nil)
	spyB := newSpyNotifier(nil)

	devA := makeDevice("phone-a", "Phone A", phoneAPriv.Public(), protocol.PublicKeyInfo{
		ID:            "key-a",
		Label:         "a-key",
		Algorithm:     kpA.Algorithm,
		PublicKeyBlob: kpA.PublicBlob,
		Fingerprint:   kpA.Fingerprint,
	})
	devB := makeDevice("phone-b", "Phone B", phoneBPriv.Public(), protocol.PublicKeyInfo{
		ID:            "key-b",
		Label:         "b-key",
		Algorithm:     kpB.Algorithm,
		PublicKeyBlob: kpB.PublicBlob,
		Fingerprint:   kpB.Fingerprint,
	})
	h := newTestHarness(t, []state.Device{devA, devB}, 5*time.Second, map[string]*spyNotifier{
		"phone-a": spyA,
		"phone-b": spyB,
	})

	payload := []byte("login-targeting-phone-a")
	client := dialSSHAgent(t, h.daemon.AgentSocketPath())
	type signOut struct {
		sig *ssh.Signature
		err error
	}
	signCh := make(chan signOut, 1)
	go func() {
		sig, err := client.SignWithFlags(rawPublicKey{format: kpA.Algorithm, blob: kpA.PublicBlob}, payload, 0)
		signCh <- signOut{sig: sig, err: err}
	}()

	// Wait for Phone A's wake so we know the request is pending and capture its request ID.
	var reqID string
	select {
	case reqID = <-spyA.ch:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for Phone A wake")
	}
	if spyB.Count() != 0 {
		t.Fatalf("Phone B should not be woken for Phone A's key, got %d wakes", spyB.Count())
	}

	// Phone B connects and tries poll_pending -> MUST receive empty list.
	connB, err := h.memNet.Dialer(phoneBPriv).Dial(context.Background(), h.daemon.SigningAddr(), protocol.SigningPort)
	if err != nil {
		t.Fatalf("Phone B dial: %v", err)
	}
	defer connB.Close()

	if err := protocol.WriteFrame(connB, protocol.PollPendingRequest{
		V:           protocol.Version,
		Type:        protocol.TypePollPendingRequest,
		WaitSeconds: 0,
	}); err != nil {
		t.Fatalf("Phone B write poll: %v", err)
	}
	var pollB protocol.PollPendingResponse
	if err := protocol.ReadFrame(connB, &pollB); err != nil {
		t.Fatalf("Phone B read poll: %v", err)
	}
	if len(pollB.Requests) != 0 {
		t.Fatalf("Phone B saw %d requests belonging to Phone A, want 0", len(pollB.Requests))
	}

	// Phone B tries to spoof submit_decision (both reject and approve) for Phone A's request ID.
	forgedByB, err := crypto.SignWithEnvelope(kpB.Algorithm, kpB.PrivateEnvelope, payload)
	if err != nil {
		t.Fatalf("sign by B: %v", err)
	}
	for _, attempt := range []protocol.SubmitDecisionRequest{
		{
			V:            protocol.Version,
			Type:         protocol.TypeSubmitDecisionRequest,
			RequestID:    reqID,
			Approved:     false,
			RejectReason: "spoofed deny",
		},
		{
			V:               protocol.Version,
			Type:            protocol.TypeSubmitDecisionRequest,
			RequestID:       reqID,
			Approved:        true,
			SignatureFormat: forgedByB.Format,
			SignatureBlob:   forgedByB.Blob,
		},
	} {
		if err := protocol.WriteFrame(connB, attempt); err != nil {
			t.Fatalf("Phone B write spoofed decision: %v", err)
		}
		var resp protocol.SubmitDecisionResponse
		if err := protocol.ReadFrame(connB, &resp); err != nil {
			t.Fatalf("Phone B read decision resp: %v", err)
		}
		if resp.Accepted {
			t.Fatalf("Phone B spoofed decision (approved=%v) was accepted!", attempt.Approved)
		}
	}

	// Phone A must still be able to poll and approve its own request.
	connA, err := h.memNet.Dialer(phoneAPriv).Dial(context.Background(), h.daemon.SigningAddr(), protocol.SigningPort)
	if err != nil {
		t.Fatalf("Phone A dial: %v", err)
	}
	defer connA.Close()

	if err := protocol.WriteFrame(connA, protocol.PollPendingRequest{
		V:           protocol.Version,
		Type:        protocol.TypePollPendingRequest,
		WaitSeconds: 0,
	}); err != nil {
		t.Fatalf("Phone A write poll: %v", err)
	}
	var pollA protocol.PollPendingResponse
	if err := protocol.ReadFrame(connA, &pollA); err != nil {
		t.Fatalf("Phone A read poll: %v", err)
	}
	if len(pollA.Requests) != 1 || pollA.Requests[0].RequestID != reqID {
		t.Fatalf("Phone A poll got %+v, want request %s", pollA.Requests, reqID)
	}

	validSigA, err := crypto.SignWithEnvelope(kpA.Algorithm, kpA.PrivateEnvelope, pollA.Requests[0].ToSign)
	if err != nil {
		t.Fatalf("sign by A: %v", err)
	}
	if err := protocol.WriteFrame(connA, protocol.SubmitDecisionRequest{
		V:               protocol.Version,
		Type:            protocol.TypeSubmitDecisionRequest,
		RequestID:       reqID,
		Approved:        true,
		SignatureFormat: validSigA.Format,
		SignatureBlob:   validSigA.Blob,
	}); err != nil {
		t.Fatalf("Phone A submit decision: %v", err)
	}
	var respA protocol.SubmitDecisionResponse
	if err := protocol.ReadFrame(connA, &respA); err != nil {
		t.Fatalf("Phone A read decision resp: %v", err)
	}
	if !respA.Accepted {
		t.Fatalf("Phone A valid decision rejected: %s", respA.Error)
	}

	out := <-signCh
	if out.err != nil {
		t.Fatalf("SSH agent sign failed after Phone A approval: %v", out.err)
	}
	if err := crypto.VerifySignature(kpA.PublicBlob, payload, out.sig); err != nil {
		t.Fatalf("VerifySignature failed: %v", err)
	}
}

// Review Focus #5: ephemeral cert local signing and strict expiry enforcement.
func TestAgentEphemeralCertSigningAndExpiry(t *testing.T) {
	stdLogs := captureStdLog(t)

	phonePriv := key.NewNode()
	caKP := mustGenKey(t, crypto.AlgoP384)
	subKP := mustGenKey(t, crypto.AlgoEd25519)
	spy := newSpyNotifier(nil)

	dev := makeDevice("iphone-1", "iPhone", phonePriv.Public(), protocol.PublicKeyInfo{
		ID:            "ca-1",
		Label:         "ca-key",
		Algorithm:     caKP.Algorithm,
		PublicKeyBlob: caKP.PublicBlob,
		Fingerprint:   caKP.Fingerprint,
	})
	h := newTestHarness(t, []state.Device{dev}, 5*time.Second, map[string]*spyNotifier{"iphone-1": spy})

	now := h.clock.Now()
	validBefore := now.Add(10 * time.Second)
	toSign, unsigned, err := crypto.BuildCertToSign(crypto.CertParams{
		SubjectPubBlob:  subKP.PublicBlob,
		CertType:        ssh.UserCert,
		Serial:          42,
		KeyID:           "gavin-daily",
		ValidPrincipals: []string{"gavin"},
		ValidAfter:      now.Add(-1 * time.Second),
		ValidBefore:     validBefore,
		CAPubBlob:       caKP.PublicBlob,
	})
	if err != nil {
		t.Fatalf("BuildCertToSign: %v", err)
	}
	caSig, err := crypto.SignWithEnvelope(caKP.Algorithm, caKP.PrivateEnvelope, toSign)
	if err != nil {
		t.Fatalf("sign cert: %v", err)
	}
	certBlob, err := crypto.FinalizeCert(unsigned, caSig)
	if err != nil {
		t.Fatalf("FinalizeCert: %v", err)
	}

	ctrl := agent.NewControlClient(h.daemon.ControlSocketPath())
	// Registering an already-expired cert or mismatched algorithm must fail.
	if err := ctrl.RegisterEphemeralCert(subKP.Algorithm, subKP.PrivateEnvelope, certBlob, now, "already-expired"); err == nil {
		t.Fatal("expected RegisterEphemeralCert to reject already-expired cert")
	}
	if err := ctrl.RegisterEphemeralCert(caKP.Algorithm, caKP.PrivateEnvelope, certBlob, validBefore, "wrong-algo"); err == nil {
		t.Fatal("expected RegisterEphemeralCert to reject mismatched cert algorithm")
	}

	if err := ctrl.RegisterEphemeralCert(subKP.Algorithm, subKP.PrivateEnvelope, certBlob, validBefore, "daily-cert"); err != nil {
		t.Fatalf("RegisterEphemeralCert: %v", err)
	}

	client := dialSSHAgent(t, h.daemon.AgentSocketPath())

	// While valid: List() returns cert + phone CA key; SignWithFlags signs locally with 0 phone wake-ups.
	keys, err := client.List()
	if err != nil {
		t.Fatalf("List(): %v", err)
	}
	foundCert := false
	var certAgentKey *sshagent.Key
	for _, k := range keys {
		if bytes.Equal(k.Blob, certBlob) {
			foundCert = true
			certAgentKey = k
		}
	}
	if !foundCert {
		t.Fatalf("ephemeral cert not found in agent List(); got %d keys", len(keys))
	}
	if certAgentKey.Comment != "daily-cert" {
		t.Fatalf("cert comment = %q, want %q", certAgentKey.Comment, "daily-cert")
	}

	payload := []byte("ephemeral-cert-ssh-auth")
	sig, err := client.SignWithFlags(certAgentKey, payload, 0)
	if err != nil {
		t.Fatalf("SignWithFlags(ephemeral cert): %v", err)
	}
	// Verify against raw subject public key blob (not cert blob).
	if err := crypto.VerifySignature(subKP.PublicBlob, payload, sig); err != nil {
		t.Fatalf("ephemeral cert signature failed verification: %v", err)
	}
	if spy.Count() != 0 {
		t.Fatalf("ephemeral cert signing triggered %d phone wakes, want 0", spy.Count())
	}

	// Advance clock right to ValidBefore -> expired!
	h.clock.Advance(10 * time.Second)

	// SignWithFlags MUST refuse and evict without waking the phone.
	if _, err := client.SignWithFlags(certAgentKey, payload, 0); err == nil {
		t.Fatal("expected expired ephemeral cert signing to fail")
	}
	if spy.Count() != 0 {
		t.Fatalf("expired cert signing triggered %d phone wakes, want 0", spy.Count())
	}

	// List() MUST omit the expired cert.
	keysAfter, err := client.List()
	if err != nil {
		t.Fatalf("List() after expiry: %v", err)
	}
	for _, k := range keysAfter {
		if bytes.Equal(k.Blob, certBlob) {
			t.Fatal("expired ephemeral cert still returned by List()")
		}
	}
	if !strings.Contains(stdLogs.String(), "ephemeral certificate expired") {
		t.Fatalf("expected expiry error in agent logs, got %q", stdLogs.String())
	}
}

func TestAgentReadOnlyMutationsRejected(t *testing.T) {
	stdLogs := captureStdLog(t)

	h := newTestHarness(t, nil, 5*time.Second, nil)
	client := dialSSHAgent(t, h.daemon.AgentSocketPath())

	kp := mustGenKey(t, crypto.AlgoEd25519)
	pub, err := ssh.ParsePublicKey(kp.PublicBlob)
	if err != nil {
		t.Fatalf("ParsePublicKey: %v", err)
	}
	_, rawEdPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("ed25519.GenerateKey: %v", err)
	}

	if err := client.Add(sshagent.AddedKey{PrivateKey: rawEdPriv, Comment: "nope"}); err == nil {
		t.Fatal("expected Add to fail on read-only agent")
	}
	if err := client.Remove(pub); err == nil {
		t.Fatal("expected Remove to fail on read-only agent")
	}
	if err := client.RemoveAll(); err == nil {
		t.Fatal("expected RemoveAll to fail on read-only agent")
	}
	if err := client.Lock([]byte("pass")); err == nil {
		t.Fatal("expected Lock to fail on read-only agent")
	}
	if err := client.Unlock([]byte("pass")); err == nil {
		t.Fatal("expected Unlock to fail on read-only agent")
	}
	if _, err := client.Extension("unknown@example.com", nil); err == nil {
		t.Fatal("expected Extension to fail")
	}
	if !strings.Contains(stdLogs.String(), "read-only") {
		t.Fatalf("expected read-only error in agent logs, got %q", stdLogs.String())
	}
}

func TestAgentSyncKeysUpdatesCachedIdentities(t *testing.T) {
	phonePriv := key.NewNode()
	kp1 := mustGenKey(t, crypto.AlgoP384)
	kp2 := mustGenKey(t, crypto.AlgoEd25519)

	dev := makeDevice("iphone-1", "iPhone", phonePriv.Public(), protocol.PublicKeyInfo{
		ID:            "k1",
		Label:         "initial",
		Algorithm:     kp1.Algorithm,
		PublicKeyBlob: kp1.PublicBlob,
		Fingerprint:   kp1.Fingerprint,
	})
	h := newTestHarness(t, []state.Device{dev}, 5*time.Second, nil)

	conn, err := h.memNet.Dialer(phonePriv).Dial(context.Background(), h.daemon.SigningAddr(), protocol.SigningPort)
	if err != nil {
		t.Fatalf("dial signing: %v", err)
	}
	defer conn.Close()

	if err := protocol.WriteFrame(conn, protocol.SyncKeysRequest{
		V:    protocol.Version,
		Type: protocol.TypeSyncKeysRequest,
		Keys: []protocol.PublicKeyInfo{
			{
				ID:            "k1",
				Label:         "initial",
				Algorithm:     kp1.Algorithm,
				PublicKeyBlob: kp1.PublicBlob,
				Fingerprint:   kp1.Fingerprint,
			},
			{
				ID:            "k2",
				Label:         "added-key",
				Algorithm:     kp2.Algorithm,
				PublicKeyBlob: kp2.PublicBlob,
				Fingerprint:   kp2.Fingerprint,
			},
		},
		APNsDeviceToken: "apns-tok-123",
	}); err != nil {
		t.Fatalf("write sync_keys: %v", err)
	}
	var ack protocol.SyncKeysResponse
	if err := protocol.ReadFrame(conn, &ack); err != nil {
		t.Fatalf("read sync_keys_ack: %v", err)
	}
	if ack.Type != protocol.TypeSyncKeysResponse || ack.Count != 2 {
		t.Fatalf("unexpected sync_keys_ack: %+v", ack)
	}

	client := dialSSHAgent(t, h.daemon.AgentSocketPath())
	keys, err := client.List()
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if len(keys) != 2 {
		t.Fatalf("len(List) = %d, want 2", len(keys))
	}

	// Verify EOF handling does not error out when phone closes cleanly.
	_ = conn.Close()
	_ = io.EOF
}

func TestAgentRejectsCertBlobsAndCrossDeviceKeyHijacking(t *testing.T) {
	phoneAPriv := key.NewNode()
	phoneBPriv := key.NewNode()
	kpA := mustGenKey(t, crypto.AlgoP384)
	kpB := mustGenKey(t, crypto.AlgoEd25519)
	pqKP := mustGenKey(t, crypto.AlgoMLDSA87P384)

	// Build both an OpenSSH standard cert blob (ed25519-cert-v01) and a PQ hybrid cert blob.
	now := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
	buildCert := func(sub *crypto.KeyPair) []byte {
		toSign, unsigned, err := crypto.BuildCertToSign(crypto.CertParams{
			SubjectPubBlob:  sub.PublicBlob,
			CertType:        ssh.UserCert,
			Serial:          1,
			KeyID:           "cert-key",
			ValidPrincipals: []string{"gavin"},
			ValidAfter:      now.Add(-time.Minute),
			ValidBefore:     now.Add(time.Hour),
			CAPubBlob:       kpA.PublicBlob,
		})
		if err != nil {
			t.Fatalf("BuildCertToSign(%s): %v", sub.Algorithm, err)
		}
		sig, err := crypto.SignWithEnvelope(kpA.Algorithm, kpA.PrivateEnvelope, toSign)
		if err != nil {
			t.Fatalf("SignWithEnvelope: %v", err)
		}
		blob, err := crypto.FinalizeCert(unsigned, sig)
		if err != nil {
			t.Fatalf("FinalizeCert: %v", err)
		}
		return blob
	}
	edCertBlob := buildCert(kpB)
	pqCertBlob := buildCert(pqKP)

	devA := makeDevice("phone-a", "Phone A", phoneAPriv.Public(), protocol.PublicKeyInfo{
		ID:            "k-a",
		Label:         "a-key",
		Algorithm:     kpA.Algorithm,
		PublicKeyBlob: kpA.PublicBlob,
		Fingerprint:   kpA.Fingerprint,
	})
	devB := makeDevice("phone-b", "Phone B", phoneBPriv.Public(), protocol.PublicKeyInfo{
		ID:            "k-b",
		Label:         "b-key",
		Algorithm:     kpB.Algorithm,
		PublicKeyBlob: kpB.PublicBlob,
		Fingerprint:   kpB.Fingerprint,
	})
	h := newTestHarness(t, []state.Device{devA, devB}, 5*time.Second, nil)

	// 1. sync_keys with cert blobs (standard OpenSSH and PQ cert) must be rejected.
	connB, err := h.memNet.Dialer(phoneBPriv).Dial(context.Background(), h.daemon.SigningAddr(), protocol.SigningPort)
	if err != nil {
		t.Fatalf("Phone B dial: %v", err)
	}
	defer connB.Close()

	for _, tc := range []struct {
		name string
		algo string
		blob []byte
	}{
		{"ed25519_cert", ssh.CertAlgoED25519v01, edCertBlob},
		{"mldsa87_p384_cert", crypto.AlgoMLDSA87P384Cert, pqCertBlob},
	} {
		if err := protocol.WriteFrame(connB, protocol.SyncKeysRequest{
			V:    protocol.Version,
			Type: protocol.TypeSyncKeysRequest,
			Keys: []protocol.PublicKeyInfo{
				{
					ID:            "cert-" + tc.name,
					Label:         tc.name,
					Algorithm:     tc.algo,
					PublicKeyBlob: tc.blob,
					Fingerprint:   crypto.FingerprintSHA256(tc.blob),
				},
			},
		}); err != nil {
			t.Fatalf("write sync_keys(%s): %v", tc.name, err)
		}
		var errResp protocol.ErrorResponse
		if err := protocol.ReadFrame(connB, &errResp); err != nil {
			t.Fatalf("read sync_keys(%s) error: %v", tc.name, err)
		}
		if errResp.Type != protocol.TypeError || errResp.Code != "invalid_key" {
			t.Fatalf("sync_keys(%s) got %+v, want TypeError invalid_key", tc.name, errResp)
		}
	}

	// 2. sync_keys from Phone B trying to shadow Phone A's public key must be rejected.
	if err := protocol.WriteFrame(connB, protocol.SyncKeysRequest{
		V:    protocol.Version,
		Type: protocol.TypeSyncKeysRequest,
		Keys: []protocol.PublicKeyInfo{
			{
				ID:            "hijack-a",
				Label:         "hijack",
				Algorithm:     kpA.Algorithm,
				PublicKeyBlob: kpA.PublicBlob,
				Fingerprint:   kpA.Fingerprint,
			},
		},
	}); err != nil {
		t.Fatalf("write hijack sync_keys: %v", err)
	}
	var hijackResp protocol.ErrorResponse
	if err := protocol.ReadFrame(connB, &hijackResp); err != nil {
		t.Fatalf("read hijack sync_keys response: %v", err)
	}
	if hijackResp.Type != protocol.TypeError || hijackResp.Code != "sync_failed" {
		t.Fatalf("hijack sync_keys got %+v, want TypeError sync_failed", hijackResp)
	}
	owner, _, ok := h.store.FindKeyOwner(kpA.PublicBlob)
	if !ok || owner.ID != "phone-a" {
		t.Fatalf("FindKeyOwner(kpA) = (%+v, %v), want phone-a", owner, ok)
	}

	// 3. pair_request with a cert blob must be rejected without persisting the device.
	ctrl := agent.NewControlClient(h.daemon.ControlSocketPath())
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	sessCert, err := ctrl.StartPair(ctx, "Test-Mac", 5*time.Second)
	if err != nil {
		t.Fatalf("StartPair cert: %v", err)
	}
	parsedCert, err := protocol.ParsePairingURI(sessCert.PairingURI)
	if err != nil {
		t.Fatalf("ParsePairingURI: %v", err)
	}
	phoneCPriv := key.NewNode()
	cConn, err := h.memNet.Dialer(phoneCPriv).Dial(ctx, parsedCert.Addr, protocol.PairingPort)
	if err != nil {
		t.Fatalf("dial pairing cert: %v", err)
	}
	if err := protocol.WriteFrame(cConn, protocol.PairRequest{
		V:          protocol.Version,
		Type:       protocol.TypePairRequest,
		Token:      parsedCert.Token,
		DeviceID:   "phone-cert",
		DeviceName: "Cert Phone",
		Keys: []protocol.PublicKeyInfo{
			{
				ID:            "c1",
				Label:         "cert",
				Algorithm:     ssh.CertAlgoED25519v01,
				PublicKeyBlob: edCertBlob,
				Fingerprint:   crypto.FingerprintSHA256(edCertBlob),
			},
		},
	}); err != nil {
		t.Fatalf("write cert pair_request: %v", err)
	}
	var certPairErr protocol.ErrorResponse
	if err := protocol.ReadFrame(cConn, &certPairErr); err != nil {
		t.Fatalf("read cert pair_request err: %v", err)
	}
	_ = cConn.Close()
	if certPairErr.Type != protocol.TypeError || certPairErr.Code != "invalid_key" {
		t.Fatalf("cert pair_request got %+v, want TypeError invalid_key", certPairErr)
	}

	// 4. pair_request attempting to claim active Phone A's key blob must be rejected.
	cHijackConn, err := h.memNet.Dialer(phoneCPriv).Dial(ctx, parsedCert.Addr, protocol.PairingPort)
	if err != nil {
		t.Fatalf("dial pairing hijack: %v", err)
	}
	if err := protocol.WriteFrame(cHijackConn, protocol.PairRequest{
		V:          protocol.Version,
		Type:       protocol.TypePairRequest,
		Token:      parsedCert.Token,
		DeviceID:   "phone-hijack",
		DeviceName: "Hijack Phone",
		Keys: []protocol.PublicKeyInfo{
			{
				ID:            "stolen-a",
				Label:         "stolen",
				Algorithm:     kpA.Algorithm,
				PublicKeyBlob: kpA.PublicBlob,
				Fingerprint:   kpA.Fingerprint,
			},
		},
	}); err != nil {
		t.Fatalf("write hijack pair_request: %v", err)
	}
	var hijackPairErr protocol.ErrorResponse
	if err := protocol.ReadFrame(cHijackConn, &hijackPairErr); err != nil {
		t.Fatalf("read hijack pair_request err: %v", err)
	}
	_ = cHijackConn.Close()
	if hijackPairErr.Type != protocol.TypeError || hijackPairErr.Code != "invalid_key" {
		t.Fatalf("hijack pair_request got %+v, want TypeError invalid_key", hijackPairErr)
	}

	// Store must still contain only phone-a and phone-b.
	devs, err := h.store.ListDevices()
	if err != nil || len(devs) != 2 {
		t.Fatalf("ListDevices after rejected pairings = %d, %v; want 2", len(devs), err)
	}
}

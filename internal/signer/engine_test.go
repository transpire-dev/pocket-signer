// Copyright 2027 Gavin Carothers
// SPDX-License-Identifier: Apache-2.0

package signer_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	sshagent "golang.org/x/crypto/ssh/agent"
	"tailscale.com/types/key"

	"github.com/transpire-dev/pocket-signer/internal/agent"
	"github.com/transpire-dev/pocket-signer/internal/crypto"
	"github.com/transpire-dev/pocket-signer/internal/inspect"
	"github.com/transpire-dev/pocket-signer/internal/protocol"
	"github.com/transpire-dev/pocket-signer/internal/push"
	"github.com/transpire-dev/pocket-signer/internal/signer"
	"github.com/transpire-dev/pocket-signer/internal/state"
	"github.com/transpire-dev/pocket-signer/internal/transport"
)

type rawPublicKey struct {
	format string
	blob   []byte
}

func (k rawPublicKey) Type() string    { return k.format }
func (k rawPublicKey) Marshal() []byte { return bytes.Clone(k.blob) }
func (k rawPublicKey) Verify(data []byte, sig *ssh.Signature) error {
	return crypto.VerifySignature(k.blob, data, sig)
}

type noopNotifier struct{}

func (noopNotifier) Wake(context.Context, string) error { return nil }

func buildSSHUserAuthPayload(t *testing.T, username string, pubBlob []byte, algo string) []byte {
	t.Helper()
	var buf bytes.Buffer
	writeBytes := func(b []byte) {
		var lenBuf [4]byte
		lenBuf[0] = byte(len(b) >> 24)
		lenBuf[1] = byte(len(b) >> 16)
		lenBuf[2] = byte(len(b) >> 8)
		lenBuf[3] = byte(len(b))
		buf.Write(lenBuf[:])
		buf.Write(b)
	}
	writeString := func(s string) { writeBytes([]byte(s)) }

	writeBytes([]byte("test-session-id-0123456789abcdef"))
	buf.WriteByte(50) // SSH_MSG_USERAUTH_REQUEST
	writeString(username)
	writeString("ssh-connection")
	writeString("publickey")
	buf.WriteByte(1) // has signature
	writeString(algo)
	writeBytes(pubBlob)
	return buf.Bytes()
}

type testMac struct {
	daemon  *agent.Daemon
	control *agent.ControlClient
	net     *transport.MemNetwork
	store   *state.Store
	sock    string
	cancel  context.CancelFunc
}

func startTestMac(t *testing.T) *testMac {
	t.Helper()
	// Use /tmp so Unix socket paths stay well under macOS's 104-byte sun_path limit.
	base, err := os.MkdirTemp("/tmp", "ps-mac-*")
	if err != nil {
		t.Fatalf("MkdirTemp: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(base) })
	dir := filepath.Join(base, "s")
	st, err := state.Open(dir)
	if err != nil {
		t.Fatalf("state.Open: %v", err)
	}
	cfg, err := st.LoadConfig()
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	cfg.SignTimeoutSeconds = 30
	if err := st.SaveConfig(cfg); err != nil {
		t.Fatalf("SaveConfig: %v", err)
	}

	mem := transport.NewMemNetwork()
	d, err := agent.NewDaemon(agent.DaemonConfig{
		Store: st,
		ListenSigning: func(_ context.Context, allowed []key.NodePublic, onConn func(*transport.PeerConn)) (transport.Listener, error) {
			return mem.Listen(allowed, onConn)
		},
		ListenPairing: func(_ context.Context, onConn func(*transport.PeerConn)) (transport.Listener, error) {
			return mem.ListenPairing(onConn)
		},
		PushFactory: func(state.Config, state.Device) (push.Notifier, error) {
			return noopNotifier{}, nil
		},
		HostID:   "host-test-1",
		HostName: "Test Workstation",
		Logf:    func(string, ...any) {},
	})
	if err != nil {
		t.Fatalf("agent.NewDaemon: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	if err := d.Start(ctx); err != nil {
		cancel()
		t.Fatalf("daemon.Start: %v", err)
	}
	t.Cleanup(func() {
		cancel()
		_ = d.Close()
	})

	return &testMac{
		daemon:  d,
		control: agent.NewControlClient(cfg.ControlSocketPath),
		net:     mem,
		store:   st,
		sock:    cfg.SocketPath,
		cancel:  cancel,
	}
}

func (m *testMac) dialSSHAgent(t *testing.T) (sshagent.ExtendedAgent, func()) {
	t.Helper()
	conn, err := net.Dial("unix", m.sock)
	if err != nil {
		t.Fatalf("dial agent socket: %v", err)
	}
	return sshagent.NewClient(conn), func() { _ = conn.Close() }
}

func pairPhone(t *testing.T, ctx context.Context, mac *testMac, eng *signer.Engine, deviceName, apnsToken string) signer.PairedHost {
	t.Helper()
	sess, err := mac.control.StartPair(ctx, "Test Workstation", 30*time.Second)
	if err != nil {
		t.Fatalf("StartPair: %v", err)
	}

	waitDone := make(chan error, 1)
	go func() {
		_, err := mac.control.WaitPair(ctx, sess.SessionID)
		waitDone <- err
	}()

	paired, err := eng.Pair(ctx, sess.PairingURI, deviceName, apnsToken)
	if err != nil {
		t.Fatalf("eng.Pair: %v", err)
	}
	if err := <-waitDone; err != nil {
		t.Fatalf("WaitPair: %v", err)
	}
	return paired
}

func newTestEngine(t *testing.T, mem *transport.MemNetwork) (*signer.Engine, string) {
	t.Helper()
	phoneDir := filepath.Join(t.TempDir(), "phone")
	vault, err := signer.NewFileKeyVault(filepath.Join(phoneDir, "keys"))
	if err != nil {
		t.Fatalf("NewFileKeyVault: %v", err)
	}
	eng, err := signer.NewEngine(phoneDir, vault, func(k key.NodePrivate) (transport.Dialer, error) {
		return mem.Dialer(k), nil
	})
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	return eng, phoneDir
}

func TestFullPhoneMacRoundTrip(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	mac := startTestMac(t)
	eng, phoneDir := newTestEngine(t, mac.net)

	// 1. Generate P-384 and hybrid PQ keys on the phone.
	p384Key, err := eng.GenerateKey(crypto.AlgoP384, "Work P-384")
	if err != nil {
		t.Fatalf("GenerateKey(P384): %v", err)
	}
	pqKey, err := eng.GenerateKey(crypto.AlgoMLDSA44Ed25519, "Prod PQ")
	if err != nil {
		t.Fatalf("GenerateKey(MLDSA44Ed25519): %v", err)
	}
	pq87Key, err := eng.GenerateKey(crypto.AlgoMLDSA87P384, "Prod PQ 87")
	if err != nil {
		t.Fatalf("GenerateKey(MLDSA87P384): %v", err)
	}

	keys, err := eng.ListKeys()
	if err != nil {
		t.Fatalf("ListKeys: %v", err)
	}
	if len(keys) != 3 {
		t.Fatalf("ListKeys len = %d, want 3", len(keys))
	}

	// 2. Pair via PairingURI.
	paired := pairPhone(t, ctx, mac, eng, "Gavin iPhone", "apns-tok-1")
	if paired.ID != "host-test-1" || paired.Name != "Test Workstation" || paired.SigningAddr == "" {
		t.Fatalf("unexpected PairedHost: %+v", paired)
	}

	hosts, err := eng.ListHosts()
	if err != nil {
		t.Fatalf("ListHosts: %v", err)
	}
	if len(hosts) != 1 || hosts[0].ID != paired.ID {
		t.Fatalf("ListHosts = %+v, want [%s]", hosts, paired.ID)
	}

	// Verify Mac cached all three keys.
	macKeys, err := mac.control.ListKeys()
	if err != nil {
		t.Fatalf("control.ListKeys: %v", err)
	}
	if len(macKeys) != 3 {
		t.Fatalf("Mac cached keys = %d, want 3", len(macKeys))
	}

	sshClient, closeClient := mac.dialSSHAgent(t)
	defer closeClient()

	// 3. Trigger SIGN_REQUEST for P-384, MLDSA44-Ed25519, and MLDSA87-P384, poll, inspect, approve.
	for _, tc := range []struct {
		name string
		key  protocol.PublicKeyInfo
		user string
	}{
		{"p384", p384Key, "alice"},
		{"mldsa44-ed25519", pqKey, "deploy"},
		{"mldsa87-p384", pq87Key, "ops"},
	} {
		t.Run("approve_"+tc.name, func(t *testing.T) {
			toSign := buildSSHUserAuthPayload(t, tc.user, tc.key.PublicKeyBlob, tc.key.Algorithm)
			type signRes struct {
				sig *ssh.Signature
				err error
			}
			resCh := make(chan signRes, 1)
			go func() {
				sig, err := sshClient.Sign(rawPublicKey{format: tc.key.Algorithm, blob: tc.key.PublicKeyBlob}, toSign)
				resCh <- signRes{sig: sig, err: err}
			}()

			views, err := eng.PollPending(ctx, paired.ID, 5)
			if err != nil {
				t.Fatalf("PollPending: %v", err)
			}
			if len(views) != 1 {
				t.Fatalf("PollPending len = %d, want 1", len(views))
			}
			v := views[0]
			if v.KeyID != tc.key.ID || v.KeyLabel != tc.key.Label {
				t.Fatalf("PendingView key = (%q, %q), want (%q, %q)", v.KeyID, v.KeyLabel, tc.key.ID, tc.key.Label)
			}
			if v.Summary.Kind != inspect.KindSSHUserAuth {
				t.Fatalf("Summary.Kind = %q, want %q", v.Summary.Kind, inspect.KindSSHUserAuth)
			}
			if v.Summary.Title != "SSH login as "+tc.user {
				t.Fatalf("Summary.Title = %q, want %q", v.Summary.Title, "SSH login as "+tc.user)
			}
			if v.Summary.HighRisk {
				t.Fatalf("Summary.HighRisk = true, warnings = %v", v.Summary.Warnings)
			}
			if v.Summary.PayloadBytes != len(toSign) {
				t.Fatalf("Summary.PayloadBytes = %d, want %d", v.Summary.PayloadBytes, len(toSign))
			}

			if err := eng.Approve(ctx, paired.ID, v.Challenge.RequestID); err != nil {
				t.Fatalf("Approve: %v", err)
			}

			res := <-resCh
			if res.err != nil {
				t.Fatalf("sshAgent.Sign: %v", res.err)
			}
			if err := crypto.VerifySignature(tc.key.PublicKeyBlob, toSign, res.sig); err != nil {
				t.Fatalf("VerifySignature: %v", err)
			}
		})
	}

	// 4. Trigger SIGN_REQUEST and reject it.
	t.Run("reject", func(t *testing.T) {
		var logBuf bytes.Buffer
		prevOut := log.Writer()
		log.SetOutput(&logBuf)
		defer log.SetOutput(prevOut)

		toSign := buildSSHUserAuthPayload(t, "mallory", p384Key.PublicKeyBlob, p384Key.Algorithm)
		errCh := make(chan error, 1)
		go func() {
			_, err := sshClient.Sign(rawPublicKey{format: p384Key.Algorithm, blob: p384Key.PublicKeyBlob}, toSign)
			errCh <- err
		}()

		views, err := eng.PollPending(ctx, paired.ID, 5)
		if err != nil {
			t.Fatalf("PollPending: %v", err)
		}
		if len(views) != 1 {
			t.Fatalf("PollPending len = %d, want 1", len(views))
		}
		if err := eng.Reject(ctx, paired.ID, views[0].Challenge.RequestID, "unexpected login"); err != nil {
			t.Fatalf("Reject: %v", err)
		}

		signErr := <-errCh
		if signErr == nil {
			t.Fatal("expected sshAgent.Sign error after rejection, got nil")
		}
		if !strings.Contains(logBuf.String(), "unexpected login") {
			t.Fatalf("expected agent rejection log containing reason, got %q", logBuf.String())
		}
	})

	// 5. Generate 3rd key and sync keys to Mac.
	p521Key, err := eng.GenerateKey(crypto.AlgoP521, "Backup P-521")
	if err != nil {
		t.Fatalf("GenerateKey(P521): %v", err)
	}
	if err := eng.SyncKeys(ctx, paired.ID, "apns-tok-2"); err != nil {
		t.Fatalf("SyncKeys: %v", err)
	}
	macKeys, err = mac.control.ListKeys()
	if err != nil {
		t.Fatalf("control.ListKeys after sync: %v", err)
	}
	if len(macKeys) != 4 {
		t.Fatalf("Mac cached keys after sync = %d, want 4", len(macKeys))
	}
	foundP521 := false
	for _, k := range macKeys {
		if k.Fingerprint == p521Key.Fingerprint {
			foundP521 = true
		}
	}
	if !foundP521 {
		t.Fatalf("Mac missing synced P-521 key %s", p521Key.Fingerprint)
	}

	// 6. Delete key removes it from phone vault & state, and SyncKeys propagates removal.
	if err := eng.DeleteKey(p521Key.ID); err != nil {
		t.Fatalf("DeleteKey: %v", err)
	}
	if err := eng.SyncKeys(ctx, paired.ID, "apns-tok-2"); err != nil {
		t.Fatalf("SyncKeys after delete: %v", err)
	}
	macKeys, err = mac.control.ListKeys()
	if err != nil {
		t.Fatalf("control.ListKeys after delete sync: %v", err)
	}
	if len(macKeys) != 3 {
		t.Fatalf("Mac cached keys after delete sync = %d, want 3", len(macKeys))
	}

	// 7. Re-opening Engine preserves device ID, keys, and paired Macs.
	vault2, err := signer.NewFileKeyVault(filepath.Join(phoneDir, "keys"))
	if err != nil {
		t.Fatalf("reopen NewFileKeyVault: %v", err)
	}
	eng2, err := signer.NewEngine(phoneDir, vault2, func(k key.NodePrivate) (transport.Dialer, error) {
		return mac.net.Dialer(k), nil
	})
	if err != nil {
		t.Fatalf("reopen NewEngine: %v", err)
	}
	if eng2.DeviceID() != eng.DeviceID() {
		t.Fatalf("DeviceID changed across reload: %q != %q", eng2.DeviceID(), eng.DeviceID())
	}
	reloadedKeys, err := eng2.ListKeys()
	if err != nil || len(reloadedKeys) != 3 {
		t.Fatalf("reloaded ListKeys = %d, %v; want 3", len(reloadedKeys), err)
	}
	reloadedHosts, err := eng2.ListHosts()
	if err != nil || len(reloadedHosts) != 1 {
		t.Fatalf("reloaded ListHosts = %d, %v; want 1", len(reloadedHosts), err)
	}

	// 8. Unpair host.
	if err := eng2.UnpairHost(paired.ID); err != nil {
		t.Fatalf("UnpairHost: %v", err)
	}
	hosts, err = eng2.ListHosts()
	if err != nil {
		t.Fatalf("ListHosts after unpair: %v", err)
	}
	if len(hosts) != 0 {
		t.Fatalf("ListHosts after unpair = %+v, want empty", hosts)
	}
	if _, err := eng2.PollPending(ctx, paired.ID, 0); !errors.Is(err, signer.ErrHostNotFound) {
		t.Fatalf("PollPending after unpair err = %v, want ErrHostNotFound", err)
	}
}

func TestMobileKeyMetadataAndApproveWithKeyBytes(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	mac := startTestMac(t)
	phoneDir := filepath.Join(t.TempDir(), "phone")

	// nil vault simulates iOS mobile/ keeping private keys solely in Keychain.
	eng, err := signer.NewEngine(phoneDir, nil, func(k key.NodePrivate) (transport.Dialer, error) {
		return mac.net.Dialer(k), nil
	})
	if err != nil {
		t.Fatalf("NewEngine with nil vault: %v", err)
	}

	kp, err := crypto.GenerateKey(crypto.AlgoP384)
	if err != nil {
		t.Fatalf("crypto.GenerateKey: %v", err)
	}
	wrongKP, err := crypto.GenerateKey(crypto.AlgoP384)
	if err != nil {
		t.Fatalf("crypto.GenerateKey wrong: %v", err)
	}

	meta := protocol.PublicKeyInfo{
		ID:            "ios-key-1",
		Label:         "Keychain P-384",
		Algorithm:     kp.Algorithm,
		PublicKeyBlob: kp.PublicBlob,
		Fingerprint:   kp.Fingerprint,
	}
	if err := eng.RegisterKeyMetadata(meta); err != nil {
		t.Fatalf("RegisterKeyMetadata: %v", err)
	}
	// Duplicate ID must fail.
	if err := eng.RegisterKeyMetadata(meta); !errors.Is(err, signer.ErrDuplicateKeyID) {
		t.Fatalf("duplicate RegisterKeyMetadata err = %v, want ErrDuplicateKeyID", err)
	}

	// Ensure GenerateKey / DeleteKey / Approve fail cleanly when vault is nil.
	if _, err := eng.GenerateKey(crypto.AlgoP384, "x"); err == nil {
		t.Fatal("expected error from GenerateKey with nil vault")
	}

	paired := pairPhone(t, ctx, mac, eng, "iOS Device", "")
	sshClient, closeClient := mac.dialSSHAgent(t)
	defer closeClient()

	toSign := buildSSHUserAuthPayload(t, "bob", kp.PublicBlob, kp.Algorithm)
	type signRes struct {
		sig *ssh.Signature
		err error
	}
	resCh := make(chan signRes, 1)
	go func() {
		sig, err := sshClient.Sign(rawPublicKey{format: kp.Algorithm, blob: kp.PublicBlob}, toSign)
		resCh <- signRes{sig: sig, err: err}
	}()

	views, err := eng.PollPending(ctx, paired.ID, 5)
	if err != nil {
		t.Fatalf("PollPending: %v", err)
	}
	if len(views) != 1 {
		t.Fatalf("PollPending len = %d, want 1", len(views))
	}
	reqID := views[0].Challenge.RequestID

	// Wrong private key must be rejected before signing.
	err = eng.ApproveWithKeyBytes(ctx, paired.ID, reqID, "wrong", wrongKP.PrivateEnvelope)
	if !errors.Is(err, signer.ErrKeyMismatch) {
		t.Fatalf("ApproveWithKeyBytes wrong key err = %v, want ErrKeyMismatch", err)
	}

	// Matching private key succeeds and does not mutate caller's slice.
	envCopy := bytes.Clone(kp.PrivateEnvelope)
	if err := eng.ApproveWithKeyBytes(ctx, paired.ID, reqID, meta.ID, envCopy); err != nil {
		t.Fatalf("ApproveWithKeyBytes: %v", err)
	}
	if !bytes.Equal(envCopy, kp.PrivateEnvelope) {
		t.Fatal("ApproveWithKeyBytes mutated caller envelope slice")
	}

	res := <-resCh
	if res.err != nil {
		t.Fatalf("sshAgent.Sign: %v", res.err)
	}
	if err := crypto.VerifySignature(kp.PublicBlob, toSign, res.sig); err != nil {
		t.Fatalf("VerifySignature: %v", err)
	}

	if err := eng.DeleteKeyMetadata(meta.ID); err != nil {
		t.Fatalf("DeleteKeyMetadata: %v", err)
	}
	keys, err := eng.ListKeys()
	if err != nil || len(keys) != 0 {
		t.Fatalf("ListKeys after DeleteKeyMetadata = %v, %v; want empty", keys, err)
	}
	if err := eng.DeleteKeyMetadata(meta.ID); !errors.Is(err, signer.ErrKeyNotFound) {
		t.Fatalf("DeleteKeyMetadata missing err = %v, want ErrKeyNotFound", err)
	}
}

func TestFileKeyVaultValidationAndPermissions(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "vault")
	v, err := signer.NewFileKeyVault(dir)
	if err != nil {
		t.Fatalf("NewFileKeyVault: %v", err)
	}
	info, err := os.Stat(dir)
	if err != nil {
		t.Fatalf("stat vault dir: %v", err)
	}
	if perm := info.Mode().Perm(); perm != 0o700 {
		t.Fatalf("vault dir perm = %04o, want 0700", perm)
	}

	// Invalid keyIDs must be rejected (path traversal, separators, dots, spaces, empty).
	for _, bad := range []string{"", "../evil", "a/b", `a\b`, "a.b", "has space", "key$1", ".."} {
		if err := v.StoreKey(bad, []byte("secret")); err == nil {
			t.Errorf("StoreKey(%q) succeeded, want error", bad)
		}
		if _, err := v.LoadKey(bad); err == nil {
			t.Errorf("LoadKey(%q) succeeded, want error", bad)
		}
		if err := v.DeleteKey(bad); err == nil {
			t.Errorf("DeleteKey(%q) succeeded, want error", bad)
		}
	}

	// Valid round-trip with 0600 file permissions.
	secret := []byte("top-secret-envelope")
	if err := v.StoreKey("k_abc-123", secret); err != nil {
		t.Fatalf("StoreKey: %v", err)
	}
	keyPath := filepath.Join(dir, "k_abc-123.key")
	finfo, err := os.Stat(keyPath)
	if err != nil {
		t.Fatalf("stat key file: %v", err)
	}
	if perm := finfo.Mode().Perm(); perm != 0o600 {
		t.Fatalf("key file perm = %04o, want 0600", perm)
	}
	got, err := v.LoadKey("k_abc-123")
	if err != nil {
		t.Fatalf("LoadKey: %v", err)
	}
	if !bytes.Equal(got, secret) {
		t.Fatalf("LoadKey = %q, want %q", got, secret)
	}

	// Loose file permissions must be rejected.
	if err := os.Chmod(keyPath, 0o644); err != nil {
		t.Fatalf("chmod 0644: %v", err)
	}
	if _, err := v.LoadKey("k_abc-123"); !errors.Is(err, signer.ErrInsecurePermissions) {
		t.Fatalf("LoadKey with 0644 err = %v, want ErrInsecurePermissions", err)
	}
	if err := os.Chmod(keyPath, 0o600); err != nil {
		t.Fatalf("restore chmod 0600: %v", err)
	}

	if err := v.DeleteKey("k_abc-123"); err != nil {
		t.Fatalf("DeleteKey: %v", err)
	}
	if _, err := v.LoadKey("k_abc-123"); !errors.Is(err, signer.ErrKeyNotFound) {
		t.Fatalf("LoadKey after delete err = %v, want ErrKeyNotFound", err)
	}

	// Loose vault directory permissions must be rejected.
	looseDir := filepath.Join(t.TempDir(), "loose")
	if err := os.MkdirAll(looseDir, 0o755); err != nil {
		t.Fatalf("mkdir loose: %v", err)
	}
	if err := os.Chmod(looseDir, 0o755); err != nil {
		t.Fatalf("chmod loose: %v", err)
	}
	if _, err := signer.NewFileKeyVault(looseDir); !errors.Is(err, signer.ErrInsecurePermissions) {
		t.Fatalf("NewFileKeyVault loose dir err = %v, want ErrInsecurePermissions", err)
	}
}

func TestEngineRejectsInsecureStatePermissions(t *testing.T) {
	mem := transport.NewMemNetwork()
	phoneDir := filepath.Join(t.TempDir(), "phone")
	vault, err := signer.NewFileKeyVault(filepath.Join(phoneDir, "keys"))
	if err != nil {
		t.Fatalf("NewFileKeyVault: %v", err)
	}
	if _, err := signer.NewEngine(phoneDir, vault, func(k key.NodePrivate) (transport.Dialer, error) {
		return mem.Dialer(k), nil
	}); err != nil {
		t.Fatalf("initial NewEngine: %v", err)
	}

	// Loose state.json must be rejected.
	statePath := filepath.Join(phoneDir, "state.json")
	if err := os.Chmod(statePath, 0o644); err != nil {
		t.Fatalf("chmod state.json: %v", err)
	}
	if _, err := signer.NewEngine(phoneDir, vault, func(k key.NodePrivate) (transport.Dialer, error) {
		return mem.Dialer(k), nil
	}); err == nil || !strings.Contains(err.Error(), "insecure permissions") {
		t.Fatalf("NewEngine with 0644 state.json err = %v, want insecure permissions", err)
	}
	if err := os.Chmod(statePath, 0o600); err != nil {
		t.Fatalf("restore state.json: %v", err)
	}

	// Loose client-key.json must be rejected.
	clientKeyPath := filepath.Join(phoneDir, "client-key.json")
	if err := os.Chmod(clientKeyPath, 0o644); err != nil {
		t.Fatalf("chmod client-key.json: %v", err)
	}
	if _, err := signer.NewEngine(phoneDir, vault, func(k key.NodePrivate) (transport.Dialer, error) {
		return mem.Dialer(k), nil
	}); err == nil {
		t.Fatal("NewEngine with 0644 client-key.json succeeded, want error")
	}
}

func TestEngineConcurrentAccess(t *testing.T) {
	mem := transport.NewMemNetwork()
	eng, _ := newTestEngine(t, mem)

	var wg sync.WaitGroup
	for i := 0; i < 6; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := eng.GenerateKey(crypto.AlgoP384, "concurrent"); err != nil {
				t.Errorf("GenerateKey: %v", err)
			}
			if _, err := eng.ListKeys(); err != nil {
				t.Errorf("ListKeys: %v", err)
			}
			if _, err := eng.ListHosts(); err != nil {
				t.Errorf("ListHosts: %v", err)
			}
		}()
	}
	wg.Wait()

	keys, err := eng.ListKeys()
	if err != nil {
		t.Fatalf("ListKeys: %v", err)
	}
	if len(keys) != 6 {
		t.Fatalf("ListKeys len = %d, want 6", len(keys))
	}
}

func TestSubmitPrecomputedSignatureVerifiesLocally(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	mac := startTestMac(t)
	phoneDir := filepath.Join(t.TempDir(), "phone")
	eng, err := signer.NewEngine(phoneDir, nil, func(k key.NodePrivate) (transport.Dialer, error) {
		return mac.net.Dialer(k), nil
	})
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}

	kp, err := crypto.GenerateKey(crypto.AlgoP384)
	if err != nil {
		t.Fatalf("crypto.GenerateKey: %v", err)
	}
	meta := protocol.PublicKeyInfo{
		ID:            "swift-p384",
		Label:         "SE P-384",
		Algorithm:     kp.Algorithm,
		PublicKeyBlob: kp.PublicBlob,
		Fingerprint:   kp.Fingerprint,
	}
	if err := eng.RegisterKeyMetadata(meta); err != nil {
		t.Fatalf("RegisterKeyMetadata: %v", err)
	}

	paired := pairPhone(t, ctx, mac, eng, "iPhone SE", "")
	sshClient, closeClient := mac.dialSSHAgent(t)
	defer closeClient()

	toSign := buildSSHUserAuthPayload(t, "carol", kp.PublicBlob, kp.Algorithm)
	type signRes struct {
		sig *ssh.Signature
		err error
	}
	resCh := make(chan signRes, 1)
	go func() {
		sig, err := sshClient.Sign(rawPublicKey{format: kp.Algorithm, blob: kp.PublicBlob}, toSign)
		resCh <- signRes{sig: sig, err: err}
	}()

	views, err := eng.PollPending(ctx, paired.ID, 5)
	if err != nil || len(views) != 1 {
		t.Fatalf("PollPending = %d, %v; want 1", len(views), err)
	}
	reqID := views[0].Challenge.RequestID

	ch, err := eng.GetPendingChallenge(paired.ID, reqID)
	if err != nil {
		t.Fatalf("GetPendingChallenge: %v", err)
	}
	if !bytes.Equal(ch.ToSign, toSign) {
		t.Fatal("GetPendingChallenge ToSign mismatch")
	}
	foundKey, ok := eng.FindKeyByFingerprint(ch.KeyFingerprint)
	if !ok || foundKey.ID != meta.ID {
		t.Fatalf("FindKeyByFingerprint = (%+v, %v), want %s", foundKey, ok, meta.ID)
	}

	// Tampered signature must fail local verification and leave challenge cached.
	badSig, err := crypto.SignWithEnvelope(kp.Algorithm, kp.PrivateEnvelope, []byte("wrong payload"))
	if err != nil {
		t.Fatalf("SignWithEnvelope bad: %v", err)
	}
	if err := eng.SubmitPrecomputedSignature(ctx, paired.ID, reqID, badSig); err == nil {
		t.Fatal("SubmitPrecomputedSignature accepted invalid signature, want error")
	}

	// Valid signature must pass local verification and satisfy ssh-agent.
	goodSig, err := crypto.SignWithEnvelope(kp.Algorithm, kp.PrivateEnvelope, ch.ToSign)
	if err != nil {
		t.Fatalf("SignWithEnvelope good: %v", err)
	}
	if err := eng.SubmitPrecomputedSignature(ctx, paired.ID, reqID, goodSig); err != nil {
		t.Fatalf("SubmitPrecomputedSignature: %v", err)
	}

	res := <-resCh
	if res.err != nil {
		t.Fatalf("sshAgent.Sign: %v", res.err)
	}
	if err := crypto.VerifySignature(kp.PublicBlob, toSign, res.sig); err != nil {
		t.Fatalf("VerifySignature: %v", err)
	}
}

func startRogueChallengeMac(t *testing.T, mem *transport.MemNetwork, spoofedChallenge protocol.SignChallenge) (pairURI string, submittedCh <-chan protocol.SubmitDecisionRequest) {
	t.Helper()
	submitted := make(chan protocol.SubmitDecisionRequest, 4)

	var signingAddr string
	signingListener, err := mem.Listen([]key.NodePublic{key.NewNode().Public()}, func(pc *transport.PeerConn) {
		defer pc.Close()
		msgType, raw, err := protocol.ReadEnvelope(pc)
		if err != nil {
			return
		}
		switch msgType {
		case protocol.TypePollPendingRequest:
			_ = protocol.WriteFrame(pc, protocol.PollPendingResponse{
				V:        protocol.Version,
				Type:     protocol.TypePollPendingResponse,
				Requests: []protocol.SignChallenge{spoofedChallenge},
			})
		case protocol.TypeSubmitDecisionRequest:
			var req protocol.SubmitDecisionRequest
			if jsonErr := json.Unmarshal(raw, &req); jsonErr == nil {
				submitted <- req
			}
			_ = protocol.WriteFrame(pc, protocol.SubmitDecisionResponse{
				V:         protocol.Version,
				Type:      protocol.TypeSubmitDecisionResponse,
				RequestID: req.RequestID,
				Accepted:  true,
			})
		}
	})
	if err != nil {
		t.Fatalf("mem.Listen: %v", err)
	}
	t.Cleanup(func() { _ = signingListener.Close() })
	signingAddr = signingListener.Addr()

	pairingListener, err := mem.ListenPairing(func(pc *transport.PeerConn) {
		defer pc.Close()
		msgType, _, err := protocol.ReadEnvelope(pc)
		if err != nil || msgType != protocol.TypePairRequest {
			return
		}
		signingListener.AllowClient(pc.PeerKey)
		_ = protocol.WriteFrame(pc, protocol.PairResponse{
			V:           protocol.Version,
			Type:        protocol.TypePairResponse,
			HostID:      "rogue-host-1",
			HostName:    "Rogue Host",
			SigningAddr: signingAddr,
		})
	})
	if err != nil {
		t.Fatalf("mem.ListenPairing: %v", err)
	}
	t.Cleanup(func() { _ = pairingListener.Close() })

	uri, err := protocol.FormatPairingURI(protocol.PairingURI{
		Version: protocol.Version,
		Addr:    pairingListener.Addr(),
		Token:   "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
		Name:    "Rogue Mac",
	})
	if err != nil {
		t.Fatalf("FormatPairingURI: %v", err)
	}
	return uri, submitted
}

func TestSubmitPrecomputedSignatureRejectsAlgorithmMismatch(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	mem := transport.NewMemNetwork()
	phoneDir := filepath.Join(t.TempDir(), "phone")
	eng, err := signer.NewEngine(phoneDir, nil, func(k key.NodePrivate) (transport.Dialer, error) {
		return mem.Dialer(k), nil
	})
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}

	compKP, err := crypto.GenerateKey(crypto.AlgoMLDSA87P384)
	if err != nil {
		t.Fatalf("crypto.GenerateKey: %v", err)
	}
	if err := eng.RegisterKeyMetadata(protocol.PublicKeyInfo{
		ID:            "k-comp",
		Label:         "Composite",
		Algorithm:     compKP.Algorithm,
		PublicKeyBlob: compKP.PublicBlob,
		Fingerprint:   compKP.Fingerprint,
	}); err != nil {
		t.Fatalf("RegisterKeyMetadata: %v", err)
	}

	// Compromised Mac sends a challenge claiming ecdsa-sha2-nistp384 for an ssh-mldsa87-p384 key.
	spoofed := protocol.SignChallenge{
		RequestID:      "req-spoof-algo",
		KeyFingerprint: compKP.Fingerprint,
		Algorithm:      crypto.AlgoP384,
		ToSign:         []byte("spoofed payload"),
		CreatedAt:      time.Now().UTC(),
		ExpiresAt:      time.Now().UTC().Add(time.Minute),
	}
	pairURI, submitted := startRogueChallengeMac(t, mem, spoofed)
	paired, err := eng.Pair(ctx, pairURI, "iPhone", "")
	if err != nil {
		t.Fatalf("Pair: %v", err)
	}

	views, err := eng.PollPending(ctx, paired.ID, 1)
	if err != nil || len(views) != 1 {
		t.Fatalf("PollPending = %d, %v; want 1", len(views), err)
	}

	validCompSig, err := crypto.SignWithEnvelope(compKP.Algorithm, compKP.PrivateEnvelope, spoofed.ToSign)
	if err != nil {
		t.Fatalf("SignWithEnvelope: %v", err)
	}

	// Must fail with ErrKeyMismatch because challenge algorithm != local key algorithm.
	if err := eng.SubmitPrecomputedSignature(ctx, paired.ID, spoofed.RequestID, validCompSig); !errors.Is(err, signer.ErrKeyMismatch) {
		t.Fatalf("SubmitPrecomputedSignature(spoofed challenge algo) err = %v, want ErrKeyMismatch", err)
	}

	// Also verify mismatched sig.Format fails with ErrKeyMismatch even when challenge matches local key.
	matching := protocol.SignChallenge{
		RequestID:      "req-match-algo",
		KeyFingerprint: compKP.Fingerprint,
		Algorithm:      crypto.AlgoMLDSA87P384,
		ToSign:         []byte("real payload"),
		CreatedAt:      time.Now().UTC(),
		ExpiresAt:      time.Now().UTC().Add(time.Minute),
	}
	pairURI2, submitted2 := startRogueChallengeMac(t, mem, matching)
	paired2, err := eng.Pair(ctx, pairURI2, "iPhone", "")
	if err != nil {
		t.Fatalf("Pair 2: %v", err)
	}
	if _, err := eng.PollPending(ctx, paired2.ID, 1); err != nil {
		t.Fatalf("PollPending 2: %v", err)
	}
	wrongFormatSig := &ssh.Signature{Format: crypto.AlgoP384, Blob: validCompSig.Blob}
	if err := eng.SubmitPrecomputedSignature(ctx, paired2.ID, matching.RequestID, wrongFormatSig); !errors.Is(err, signer.ErrKeyMismatch) {
		t.Fatalf("SubmitPrecomputedSignature(wrong sig.Format) err = %v, want ErrKeyMismatch", err)
	}

	select {
	case req := <-submitted:
		t.Fatalf("unexpected transmission to rogue mac 1: %+v", req)
	case req := <-submitted2:
		t.Fatalf("unexpected transmission to rogue mac 2: %+v", req)
	default:
	}
}

func buildSSHSIGPayload(namespace, hashAlgo string, digest []byte) []byte {
	var buf bytes.Buffer
	buf.WriteString("SSHSIG")
	writeBytes := func(b []byte) {
		var lenBuf [4]byte
		lenBuf[0] = byte(len(b) >> 24)
		lenBuf[1] = byte(len(b) >> 16)
		lenBuf[2] = byte(len(b) >> 8)
		lenBuf[3] = byte(len(b))
		buf.Write(lenBuf[:])
		buf.Write(b)
	}
	writeBytes([]byte(namespace))
	writeBytes(nil) // reserved
	writeBytes([]byte(hashAlgo))
	writeBytes(digest)
	return buf.Bytes()
}

func TestPollPendingFlagsAlgorithmMismatchAndUsesLocalAlgorithm(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	mem := transport.NewMemNetwork()
	phoneDir := filepath.Join(t.TempDir(), "phone")
	eng, err := signer.NewEngine(phoneDir, nil, func(k key.NodePrivate) (transport.Dialer, error) {
		return mem.Dialer(k), nil
	})
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}

	compKP, err := crypto.GenerateKey(crypto.AlgoMLDSA87P384)
	if err != nil {
		t.Fatalf("crypto.GenerateKey: %v", err)
	}
	if err := eng.RegisterKeyMetadata(protocol.PublicKeyInfo{
		ID:            "k-comp-1",
		Label:         "Composite PQ",
		Algorithm:     compKP.Algorithm,
		PublicKeyBlob: compKP.PublicBlob,
		Fingerprint:   compKP.Fingerprint,
	}); err != nil {
		t.Fatalf("RegisterKeyMetadata: %v", err)
	}

	// Rogue Mac spoofs challenge.Algorithm as ssh-mldsa44-ed25519 for a local ssh-mldsa87-p384 key.
	spoofed := protocol.SignChallenge{
		RequestID:      "req-poll-spoof",
		KeyFingerprint: compKP.Fingerprint,
		Algorithm:      crypto.AlgoMLDSA44Ed25519,
		ToSign:         buildSSHSIGPayload("git", "sha512", []byte("0123456789abcdef")),
		CreatedAt:      time.Now().UTC(),
		ExpiresAt:      time.Now().UTC().Add(time.Minute),
	}
	pairURI, _ := startRogueChallengeMac(t, mem, spoofed)
	paired, err := eng.Pair(ctx, pairURI, "iPhone", "")
	if err != nil {
		t.Fatalf("Pair: %v", err)
	}

	views, err := eng.PollPending(ctx, paired.ID, 1)
	if err != nil || len(views) != 1 {
		t.Fatalf("PollPending = %d, %v; want 1", len(views), err)
	}
	v := views[0]
	if !v.Summary.HighRisk {
		t.Fatal("expected Summary.HighRisk = true on algorithm mismatch")
	}
	foundMismatchWarning := false
	for _, w := range v.Summary.Warnings {
		if strings.Contains(w, crypto.AlgoMLDSA44Ed25519) && strings.Contains(w, crypto.AlgoMLDSA87P384) {
			foundMismatchWarning = true
		}
	}
	if !foundMismatchWarning {
		t.Fatalf("expected algorithm mismatch warning mentioning both algos, got %v", v.Summary.Warnings)
	}
	foundLocalAlgoField := false
	for _, f := range v.Summary.Fields {
		if f.Label == "Signing key algorithm" {
			if f.Value != crypto.AlgoMLDSA87P384 {
				t.Fatalf("Signing key algorithm field = %q, want local algorithm %q", f.Value, crypto.AlgoMLDSA87P384)
			}
			foundLocalAlgoField = true
		}
	}
	if !foundLocalAlgoField {
		t.Fatalf("expected Signing key algorithm field in SSHSIG summary, got %+v", v.Summary.Fields)
	}
}

func TestApproveWithKeyBytesRejectsSpoofedAlgorithmAndKeyIDMismatch(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	mem := transport.NewMemNetwork()
	phoneDir := filepath.Join(t.TempDir(), "phone")
	eng, err := signer.NewEngine(phoneDir, nil, func(k key.NodePrivate) (transport.Dialer, error) {
		return mem.Dialer(k), nil
	})
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}

	p384KP, err := crypto.GenerateKey(crypto.AlgoP384)
	if err != nil {
		t.Fatalf("crypto.GenerateKey: %v", err)
	}
	if err := eng.RegisterKeyMetadata(protocol.PublicKeyInfo{
		ID:            "k-p384-1",
		Label:         "Local P-384",
		Algorithm:     p384KP.Algorithm,
		PublicKeyBlob: p384KP.PublicBlob,
		Fingerprint:   p384KP.Fingerprint,
	}); err != nil {
		t.Fatalf("RegisterKeyMetadata: %v", err)
	}

	// 1. Rogue Mac sends spoofed algorithm (ssh-mldsa44-ed25519) for the registered P-384 key.
	spoofed := protocol.SignChallenge{
		RequestID:      "req-spoof-bytes",
		KeyFingerprint: p384KP.Fingerprint,
		Algorithm:      crypto.AlgoMLDSA44Ed25519,
		ToSign:         []byte("spoofed payload"),
		CreatedAt:      time.Now().UTC(),
		ExpiresAt:      time.Now().UTC().Add(time.Minute),
	}
	pairURI1, submitted1 := startRogueChallengeMac(t, mem, spoofed)
	paired1, err := eng.Pair(ctx, pairURI1, "iPhone", "")
	if err != nil {
		t.Fatalf("Pair 1: %v", err)
	}
	if _, err := eng.PollPending(ctx, paired1.ID, 1); err != nil {
		t.Fatalf("PollPending 1: %v", err)
	}
	if err := eng.ApproveWithKeyBytes(ctx, paired1.ID, spoofed.RequestID, "k-p384-1", p384KP.PrivateEnvelope); !errors.Is(err, signer.ErrKeyMismatch) {
		t.Fatalf("ApproveWithKeyBytes(spoofed algo) err = %v, want ErrKeyMismatch", err)
	}

	// 2. Matching algorithm, but mismatched keyID must fail with ErrKeyMismatch before signing.
	matching := protocol.SignChallenge{
		RequestID:      "req-match-bytes",
		KeyFingerprint: p384KP.Fingerprint,
		Algorithm:      p384KP.Algorithm,
		ToSign:         []byte("real payload"),
		CreatedAt:      time.Now().UTC(),
		ExpiresAt:      time.Now().UTC().Add(time.Minute),
	}
	pairURI2, submitted2 := startRogueChallengeMac(t, mem, matching)
	paired2, err := eng.Pair(ctx, pairURI2, "iPhone", "")
	if err != nil {
		t.Fatalf("Pair 2: %v", err)
	}
	if _, err := eng.PollPending(ctx, paired2.ID, 1); err != nil {
		t.Fatalf("PollPending 2: %v", err)
	}
	if err := eng.ApproveWithKeyBytes(ctx, paired2.ID, matching.RequestID, "wrong-key-id", p384KP.PrivateEnvelope); !errors.Is(err, signer.ErrKeyMismatch) {
		t.Fatalf("ApproveWithKeyBytes(wrong keyID) err = %v, want ErrKeyMismatch", err)
	}

	// 3. Unregistered fingerprint must fail with ErrKeyNotFound.
	unregKP, err := crypto.GenerateKey(crypto.AlgoP384)
	if err != nil {
		t.Fatalf("crypto.GenerateKey unreg: %v", err)
	}
	unreg := protocol.SignChallenge{
		RequestID:      "req-unreg",
		KeyFingerprint: unregKP.Fingerprint,
		Algorithm:      unregKP.Algorithm,
		ToSign:         []byte("unregistered payload"),
		CreatedAt:      time.Now().UTC(),
		ExpiresAt:      time.Now().UTC().Add(time.Minute),
	}
	pairURI3, submitted3 := startRogueChallengeMac(t, mem, unreg)
	paired3, err := eng.Pair(ctx, pairURI3, "iPhone", "")
	if err != nil {
		t.Fatalf("Pair 3: %v", err)
	}
	if _, err := eng.PollPending(ctx, paired3.ID, 1); err != nil {
		t.Fatalf("PollPending 3: %v", err)
	}
	if err := eng.ApproveWithKeyBytes(ctx, paired3.ID, unreg.RequestID, "", unregKP.PrivateEnvelope); !errors.Is(err, signer.ErrKeyNotFound) {
		t.Fatalf("ApproveWithKeyBytes(unregistered key) err = %v, want ErrKeyNotFound", err)
	}

	select {
	case req := <-submitted1:
		t.Fatalf("unexpected transmission to rogue mac 1: %+v", req)
	case req := <-submitted2:
		t.Fatalf("unexpected transmission to rogue mac 2: %+v", req)
	case req := <-submitted3:
		t.Fatalf("unexpected transmission to rogue mac 3: %+v", req)
	default:
	}
}

func TestRenameKeyValidationPersistenceRollbackAndSync(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	mac := startTestMac(t)
	eng, phoneDir := newTestEngine(t, mac.net)

	k, err := eng.GenerateKey(crypto.AlgoP384, "Initial Label")
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	paired := pairPhone(t, ctx, mac, eng, "Gavin iPhone", "")

	// Reject empty / whitespace-only labels.
	for _, badLabel := range []string{"", "   ", "\t  ", "line1\nline2", "line1\rline2", "line1\r\nline2", "trailing\n", "\rleading"} {
		if _, err := eng.RenameKey(k.ID, badLabel); err == nil {
			t.Errorf("RenameKey(%q, %q) succeeded, want error", k.ID, badLabel)
		}
	}

	// Reject missing or invalid key IDs.
	if _, err := eng.RenameKey("k-does-not-exist", "Valid Name"); !errors.Is(err, signer.ErrKeyNotFound) {
		t.Fatalf("RenameKey(missing) err = %v, want ErrKeyNotFound", err)
	}
	if _, err := eng.RenameKey("../evil", "Valid Name"); err == nil {
		t.Fatal("RenameKey(invalid id) succeeded, want error")
	}

	// Trims surrounding whitespace and returns updated PublicKeyInfo preserving blob & fingerprint.
	updated, err := eng.RenameKey(k.ID, "  Work Prod P-384  ")
	if err != nil {
		t.Fatalf("RenameKey: %v", err)
	}
	if updated.ID != k.ID || updated.Label != "Work Prod P-384" || updated.Algorithm != k.Algorithm || updated.Fingerprint != k.Fingerprint || !bytes.Equal(updated.PublicKeyBlob, k.PublicKeyBlob) {
		t.Fatalf("unexpected renamed key: got %+v, want label %q with same identity", updated, "Work Prod P-384")
	}

	// Persists across engine reload.
	vault2, err := signer.NewFileKeyVault(filepath.Join(phoneDir, "keys"))
	if err != nil {
		t.Fatalf("reopen vault: %v", err)
	}
	eng2, err := signer.NewEngine(phoneDir, vault2, func(nk key.NodePrivate) (transport.Dialer, error) {
		return mac.net.Dialer(nk), nil
	})
	if err != nil {
		t.Fatalf("reopen engine: %v", err)
	}
	reloadedKeys, err := eng2.ListKeys()
	if err != nil || len(reloadedKeys) != 1 || reloadedKeys[0].Label != "Work Prod P-384" {
		t.Fatalf("reloaded ListKeys = %+v, %v; want Work Prod P-384", reloadedKeys, err)
	}

	// SyncKeys propagates renamed label to paired Mac.
	if err := eng2.SyncKeys(ctx, paired.ID, ""); err != nil {
		t.Fatalf("SyncKeys: %v", err)
	}
	macKeys, err := mac.control.ListKeys()
	if err != nil || len(macKeys) != 1 || macKeys[0].Label != "Work Prod P-384" {
		t.Fatalf("Mac cached keys after rename sync = %+v, %v; want Work Prod P-384", macKeys, err)
	}

	// Roll back in-memory state if saveState fails (read-only state directory prevents temp file creation).
	if os.Geteuid() != 0 {
		if err := os.Chmod(phoneDir, 0o500); err != nil {
			t.Fatalf("chmod phoneDir 0500: %v", err)
		}
		t.Cleanup(func() { _ = os.Chmod(phoneDir, 0o700) })

		if _, err := eng2.RenameKey(k.ID, "Should Roll Back"); err == nil {
			t.Fatal("RenameKey with read-only stateDir succeeded, want error")
		}
		_ = os.Chmod(phoneDir, 0o700)

		afterFail, err := eng2.ListKeys()
		if err != nil || len(afterFail) != 1 || afterFail[0].Label != "Work Prod P-384" {
			t.Fatalf("ListKeys after failed save = %+v, %v; want rolled-back Work Prod P-384", afterFail, err)
		}
	}
}

func TestEnginePairAndSyncKeysTrackSyncedKeyCountAndTimestamp(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	mac := startTestMac(t)
	phoneDir := filepath.Join(t.TempDir(), "phone")
	vault, err := signer.NewFileKeyVault(filepath.Join(phoneDir, "keys"))
	if err != nil {
		t.Fatalf("NewFileKeyVault: %v", err)
	}
	eng, err := signer.NewEngine(phoneDir, vault, func(nk key.NodePrivate) (transport.Dialer, error) {
		return mac.net.Dialer(nk), nil
	})
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}

	// Generate 1 key before pairing.
	if _, err := eng.GenerateKey(crypto.AlgoP384, "Key One"); err != nil {
		t.Fatalf("GenerateKey 1: %v", err)
	}

	paired := pairPhone(t, ctx, mac, eng, "iPhone", "")
	if paired.SyncedKeyCount == nil || *paired.SyncedKeyCount != 1 {
		t.Fatalf("paired.SyncedKeyCount = %v, want 1", paired.SyncedKeyCount)
	}
	if paired.LastSyncedAt == nil || paired.LastSyncedAt.IsZero() {
		t.Fatalf("paired.LastSyncedAt = %v, want non-zero timestamp", paired.LastSyncedAt)
	}
	firstSync := *paired.LastSyncedAt

	// Generate a second key, sync, and verify count updates to 2 and persists across reload.
	if _, err := eng.GenerateKey(crypto.AlgoMLDSA87P384, "Key Two"); err != nil {
		t.Fatalf("GenerateKey 2: %v", err)
	}
	if err := eng.SyncKeys(ctx, paired.ID, ""); err != nil {
		t.Fatalf("SyncKeys: %v", err)
	}

	hosts, err := eng.ListHosts()
	if err != nil || len(hosts) != 1 {
		t.Fatalf("ListHosts = %+v, %v; want 1 host", hosts, err)
	}
	if hosts[0].SyncedKeyCount == nil || *hosts[0].SyncedKeyCount != 2 {
		t.Fatalf("SyncedKeyCount after sync = %v, want 2", hosts[0].SyncedKeyCount)
	}
	if hosts[0].LastSyncedAt == nil || hosts[0].LastSyncedAt.Before(firstSync) {
		t.Fatalf("LastSyncedAt = %v, want >= %v", hosts[0].LastSyncedAt, firstSync)
	}

	// Mutating returned pointer must not mutate Engine state.
	*hosts[0].SyncedKeyCount = 999
	hostsAgain, err := eng.ListHosts()
	if err != nil || len(hostsAgain) != 1 || hostsAgain[0].SyncedKeyCount == nil || *hostsAgain[0].SyncedKeyCount != 2 {
		t.Fatalf("ListHosts mutated via returned pointer: %+v", hostsAgain)
	}

	// Persists across reload.
	eng2, err := signer.NewEngine(phoneDir, vault, func(nk key.NodePrivate) (transport.Dialer, error) {
		return mac.net.Dialer(nk), nil
	})
	if err != nil {
		t.Fatalf("reopen engine: %v", err)
	}
	reloaded, err := eng2.ListHosts()
	if err != nil || len(reloaded) != 1 || reloaded[0].SyncedKeyCount == nil || *reloaded[0].SyncedKeyCount != 2 || reloaded[0].LastSyncedAt == nil {
		t.Fatalf("reloaded ListHosts = %+v, %v; want SyncedKeyCount=2 with LastSyncedAt", reloaded, err)
	}
}

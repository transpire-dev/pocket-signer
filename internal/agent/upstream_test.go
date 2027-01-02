// Copyright 2027 Gavin Carothers
// SPDX-License-Identifier: Apache-2.0

package agent_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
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
	"github.com/transpire-dev/pocket-signer/internal/protocol"
	"github.com/transpire-dev/pocket-signer/internal/state"
	"github.com/transpire-dev/pocket-signer/internal/transport"
)

type recordingUpstreamAgent struct {
	mu         sync.Mutex
	signer     ssh.Signer
	comment    string
	locked     bool
	passphrase []byte
	ops        []string
	lastFlags  sshagent.SignatureFlags
}

func newRecordingUpstreamAgent(signer ssh.Signer, comment string) *recordingUpstreamAgent {
	return &recordingUpstreamAgent{signer: signer, comment: comment}
}

func (u *recordingUpstreamAgent) recordLocked(op string) {
	u.ops = append(u.ops, op)
}

func (u *recordingUpstreamAgent) List() ([]*sshagent.Key, error) {
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.locked || u.signer == nil {
		return nil, nil
	}
	return []*sshagent.Key{{
		Format:  u.signer.PublicKey().Type(),
		Blob:    bytes.Clone(u.signer.PublicKey().Marshal()),
		Comment: u.comment,
	}}, nil
}

func (u *recordingUpstreamAgent) Signers() ([]ssh.Signer, error) {
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.locked || u.signer == nil {
		return nil, nil
	}
	return []ssh.Signer{u.signer}, nil
}

func (u *recordingUpstreamAgent) Sign(key ssh.PublicKey, data []byte) (*ssh.Signature, error) {
	return u.SignWithFlags(key, data, 0)
}

func (u *recordingUpstreamAgent) SignWithFlags(key ssh.PublicKey, data []byte, flags sshagent.SignatureFlags) (*ssh.Signature, error) {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.recordLocked("sign")
	u.lastFlags = flags
	if u.locked {
		return nil, errors.New("upstream: locked")
	}
	if u.signer == nil || !bytes.Equal(u.signer.PublicKey().Marshal(), key.Marshal()) {
		return nil, errors.New("upstream: key not found")
	}
	return u.signer.Sign(rand.Reader, data)
}

func (u *recordingUpstreamAgent) Add(key sshagent.AddedKey) error {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.recordLocked("add")
	if u.locked {
		return errors.New("upstream: locked")
	}
	signer, err := ssh.NewSignerFromKey(key.PrivateKey)
	if err != nil {
		return err
	}
	u.signer = signer
	u.comment = key.Comment
	return nil
}

func (u *recordingUpstreamAgent) Remove(key ssh.PublicKey) error {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.recordLocked("remove")
	if u.locked {
		return errors.New("upstream: locked")
	}
	if u.signer == nil || !bytes.Equal(u.signer.PublicKey().Marshal(), key.Marshal()) {
		return errors.New("upstream: key not found")
	}
	u.signer = nil
	u.comment = ""
	return nil
}

func (u *recordingUpstreamAgent) RemoveAll() error {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.recordLocked("remove_all")
	if u.locked {
		return errors.New("upstream: locked")
	}
	u.signer = nil
	u.comment = ""
	return nil
}

func (u *recordingUpstreamAgent) Lock(passphrase []byte) error {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.recordLocked("lock")
	u.locked = true
	u.passphrase = bytes.Clone(passphrase)
	return nil
}

func (u *recordingUpstreamAgent) Unlock(passphrase []byte) error {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.recordLocked("unlock")
	if !bytes.Equal(u.passphrase, passphrase) {
		return errors.New("upstream: wrong passphrase")
	}
	u.locked = false
	return nil
}

func (u *recordingUpstreamAgent) Extension(name string, data []byte) ([]byte, error) {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.recordLocked("extension:" + name)
	if name != "test@example.com" {
		return nil, sshagent.ErrExtensionUnsupported
	}
	return append([]byte("upstream-ext:"), data...), nil
}

func (u *recordingUpstreamAgent) operations() []string {
	u.mu.Lock()
	defer u.mu.Unlock()
	return append([]string(nil), u.ops...)
}

func (u *recordingUpstreamAgent) flags() sshagent.SignatureFlags {
	u.mu.Lock()
	defer u.mu.Unlock()
	return u.lastFlags
}

func startTestUpstreamAgent(t *testing.T, ag sshagent.ExtendedAgent) string {
	t.Helper()

	dir, err := os.MkdirTemp("/tmp", "ps-up-*")
	if err != nil {
		t.Fatalf("MkdirTemp: %v", err)
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		_ = os.RemoveAll(dir)
		t.Fatalf("chmod temp dir: %v", err)
	}
	sockPath := filepath.Join(dir, "upstream.sock")
	listener, err := net.Listen("unix", sockPath)
	if err != nil {
		_ = os.RemoveAll(dir)
		t.Fatalf("listen upstream socket: %v", err)
	}

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			wg.Add(1)
			go func(c net.Conn) {
				defer wg.Done()
				defer c.Close()
				_ = sshagent.ServeAgent(ag, c)
			}(conn)
		}
	}()
	t.Cleanup(func() {
		_ = listener.Close()
		wg.Wait()
		_ = os.RemoveAll(dir)
	})
	return sockPath
}

func TestAgentProxiesUpstreamListAndSign(t *testing.T) {
	_, upPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	upSigner, err := ssh.NewSignerFromKey(upPriv)
	if err != nil {
		t.Fatalf("NewSignerFromKey: %v", err)
	}
	upstream := newRecordingUpstreamAgent(upSigner, "upstream-ed25519")
	upstreamSock := startTestUpstreamAgent(t, upstream)

	phonePriv := key.NewNode()
	localKP := mustGenKey(t, crypto.AlgoP384)
	dev := makeDevice("iphone-1", "iPhone", phonePriv.Public(), protocol.PublicKeyInfo{
		ID:            "k1",
		Label:         "phone-key",
		Algorithm:     localKP.Algorithm,
		PublicKeyBlob: localKP.PublicBlob,
		Fingerprint:   localKP.Fingerprint,
	})
	h := newTestHarnessWithConfig(t, []state.Device{dev}, 5*time.Second, nil, func(cfg *agent.DaemonConfig) {
		cfg.UpstreamAgentPath = upstreamSock
	})

	client := dialSSHAgent(t, h.daemon.AgentSocketPath())
	keys, err := client.List()
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if len(keys) != 2 {
		t.Fatalf("List returned %d keys, want 2", len(keys))
	}
	foundLocal := false
	foundUpstream := false
	for _, k := range keys {
		if bytes.Equal(k.Blob, localKP.PublicBlob) && k.Comment == "phone-key" {
			foundLocal = true
		}
		if bytes.Equal(k.Blob, upSigner.PublicKey().Marshal()) && k.Comment == "upstream-ed25519" {
			foundUpstream = true
		}
	}
	if !foundLocal || !foundUpstream {
		t.Fatalf("List missing expected keys: local=%t upstream=%t", foundLocal, foundUpstream)
	}

	payload := []byte("proxy-me-with-flags")
	flags := sshagent.SignatureFlagRsaSha512
	sig, err := client.SignWithFlags(&sshagent.Key{
		Format: upSigner.PublicKey().Type(),
		Blob:   upSigner.PublicKey().Marshal(),
	}, payload, flags)
	if err != nil {
		t.Fatalf("SignWithFlags(upstream key): %v", err)
	}
	if err := upSigner.PublicKey().Verify(payload, sig); err != nil {
		t.Fatalf("upstream signature failed verification: %v", err)
	}
	if got := upstream.flags(); got != flags {
		t.Fatalf("upstream received flags %v, want %v", got, flags)
	}
	ops := upstream.operations()
	if len(ops) == 0 || ops[len(ops)-1] != "sign" {
		t.Fatalf("expected sign operation on upstream, got %v", ops)
	}

	st, err := agent.NewControlClient(h.daemon.ControlSocketPath()).Status()
	if err != nil {
		t.Fatalf("Status: %v", err)
	}
	if st.UpstreamAgentPath != upstreamSock {
		t.Fatalf("Status.UpstreamAgentPath = %q, want %q", st.UpstreamAgentPath, upstreamSock)
	}
}

func TestAgentProxiesUpstreamMutationsAndExtensions(t *testing.T) {
	_, upPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	upSigner, err := ssh.NewSignerFromKey(upPriv)
	if err != nil {
		t.Fatalf("NewSignerFromKey: %v", err)
	}
	upstream := newRecordingUpstreamAgent(upSigner, "initial")
	upstreamSock := startTestUpstreamAgent(t, upstream)

	h := newTestHarnessWithConfig(t, nil, 5*time.Second, nil, func(cfg *agent.DaemonConfig) {
		cfg.UpstreamAgentPath = upstreamSock
	})
	client := dialSSHAgent(t, h.daemon.AgentSocketPath())

	ext, err := client.Extension("test@example.com", []byte("payload"))
	if err != nil {
		t.Fatalf("Extension(test@example.com): %v", err)
	}
	if string(ext) != "upstream-ext:payload" {
		t.Fatalf("extension response = %q, want %q", ext, "upstream-ext:payload")
	}
	if _, err := client.Extension("unknown@example.com", nil); !errors.Is(err, sshagent.ErrExtensionUnsupported) {
		t.Fatalf("Extension(unknown@example.com) error = %v, want ErrExtensionUnsupported", err)
	}

	_, newPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey added: %v", err)
	}
	newSigner, err := ssh.NewSignerFromKey(newPriv)
	if err != nil {
		t.Fatalf("NewSignerFromKey added: %v", err)
	}
	if err := client.Add(sshagent.AddedKey{PrivateKey: newPriv, Comment: "added"}); err != nil {
		t.Fatalf("Add: %v", err)
	}
	keys, err := client.List()
	if err != nil {
		t.Fatalf("List after Add: %v", err)
	}
	if len(keys) != 1 || !bytes.Equal(keys[0].Blob, newSigner.PublicKey().Marshal()) || keys[0].Comment != "added" {
		t.Fatalf("List after Add = %+v, want added key", keys)
	}
	if err := client.Remove(newSigner.PublicKey()); err != nil {
		t.Fatalf("Remove: %v", err)
	}
	if err := client.Add(sshagent.AddedKey{PrivateKey: newPriv, Comment: "added"}); err != nil {
		t.Fatalf("Add before RemoveAll: %v", err)
	}
	if err := client.RemoveAll(); err != nil {
		t.Fatalf("RemoveAll: %v", err)
	}
	if err := client.Lock([]byte("secret")); err != nil {
		t.Fatalf("Lock: %v", err)
	}
	if err := client.Unlock([]byte("secret")); err != nil {
		t.Fatalf("Unlock: %v", err)
	}

	ops := upstream.operations()
	joined := strings.Join(ops, ",")
	for _, want := range []string{"extension:test@example.com", "extension:unknown@example.com", "add", "remove", "remove_all", "lock", "unlock"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("upstream operations %v missing %q", ops, want)
		}
	}
}

func TestAgentUpstreamListSurvivesUnavailableAgent(t *testing.T) {
	phonePriv := key.NewNode()
	kp := mustGenKey(t, crypto.AlgoEd25519)
	dev := makeDevice("iphone-1", "iPhone", phonePriv.Public(), protocol.PublicKeyInfo{
		ID:            "k1",
		Label:         "local-key",
		Algorithm:     kp.Algorithm,
		PublicKeyBlob: kp.PublicBlob,
		Fingerprint:   kp.Fingerprint,
	})
	missingSock := filepath.Join(t.TempDir(), "missing.sock")
	h := newTestHarnessWithConfig(t, []state.Device{dev}, 5*time.Second, nil, func(cfg *agent.DaemonConfig) {
		cfg.UpstreamAgentPath = missingSock
	})

	client := dialSSHAgent(t, h.daemon.AgentSocketPath())
	keys, err := client.List()
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if len(keys) != 1 || !bytes.Equal(keys[0].Blob, kp.PublicBlob) {
		t.Fatalf("List = %+v, want only local key", keys)
	}
	if !strings.Contains(h.logs.String(), "proxy upstream agent list") {
		t.Fatalf("expected upstream list failure in logs, got %q", h.logs.String())
	}
}

func TestSameSocketPathResolvesSymlink(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "agent.sock")
	link := filepath.Join(dir, "link.sock")
	if err := os.Symlink("agent.sock", link); err != nil {
		t.Fatalf("Symlink: %v", err)
	}
	if !agent.SameSocketPath(link, target) {
		t.Fatalf("SameSocketPath(%q, %q) = false, want true", link, target)
	}
	if agent.SameSocketPath(link, filepath.Join(dir, "other.sock")) {
		t.Fatal("SameSocketPath matched distinct sockets")
	}
}

func TestAgentRejectsUpstreamEqualToOwnSocket(t *testing.T) {
	dir, err := os.MkdirTemp("/tmp", "ps-self-*")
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
	unusedListen := func(context.Context, []key.NodePublic, func(*transport.PeerConn)) (transport.Listener, error) {
		return nil, errors.New("unused")
	}
	unusedPair := func(context.Context, func(*transport.PeerConn)) (transport.Listener, error) {
		return nil, errors.New("unused")
	}
	_, err = agent.NewDaemon(agent.DaemonConfig{
		Store:             store,
		ListenSigning:     unusedListen,
		ListenPairing:     unusedPair,
		UpstreamAgentPath: filepath.Join(dir, "agent.sock"),
	})
	if err == nil || !strings.Contains(err.Error(), "upstream agent") {
		t.Fatalf("NewDaemon with self upstream error = %v, want upstream socket rejection", err)
	}
}

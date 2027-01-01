// Copyright 2027 Gavin Carothers
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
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
	"github.com/transpire-dev/pocket-signer/internal/inspect"
	"github.com/transpire-dev/pocket-signer/internal/push"
	"github.com/transpire-dev/pocket-signer/internal/signer"
	"github.com/transpire-dev/pocket-signer/internal/state"
	"github.com/transpire-dev/pocket-signer/internal/transport"
)

const (
	openSSHAdd    = "/opt/homebrew/bin/ssh-add"
	openSSHKeygen = "/opt/homebrew/bin/ssh-keygen"
)

func requireOpenSSH(t *testing.T) {
	t.Helper()
	for _, bin := range []string{openSSHAdd, openSSHKeygen} {
		if _, err := os.Stat(bin); err != nil {
			t.Skipf("%s not installed: %v", bin, err)
		}
	}
}

func shortTempDir(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "ps-*")
	if err != nil {
		t.Fatalf("MkdirTemp: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return dir
}

type e2eEnv struct {
	t          *testing.T
	dir        string
	configDir  string
	phoneDir   string
	agentSock  string
	ctrlSock   string
	store      *state.Store
	daemon     *agent.Daemon
	engine     *signer.Engine
	mac        signer.PairedHost
	deviceID   string
	keys       map[string]keyInfo // keyed by canonical algorithm
	cancel     context.CancelFunc
	daemonDone chan struct{}
}

type keyInfo struct {
	ID          string
	Label       string
	Algorithm   string
	Fingerprint string
	PublicBlob  []byte
	AuthLine    string
}

func setupE2E(t *testing.T, algos []string) *e2eEnv {
	t.Helper()
	requireOpenSSH(t)
	return setupPairedAgent(t, algos)
}

func setupPairedAgent(t *testing.T, algos []string) *e2eEnv {
	t.Helper()
	dir := shortTempDir(t)
	configDir := filepath.Join(dir, "mac")
	phoneDir := filepath.Join(dir, "phone")

	store, err := state.Open(configDir)
	if err != nil {
		t.Fatalf("state.Open: %v", err)
	}
	agentSock := filepath.Join(configDir, "agent.sock")
	ctrlSock := filepath.Join(configDir, "control.sock")
	cfg, err := store.LoadConfig()
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	cfg.SocketPath = agentSock
	cfg.ControlSocketPath = ctrlSock
	cfg.SignTimeoutSeconds = 30
	if err := store.SaveConfig(cfg); err != nil {
		t.Fatalf("SaveConfig: %v", err)
	}

	mem := transport.NewMemNetwork()
	daemon, err := agent.NewDaemon(agent.DaemonConfig{
		Store: store,
		ListenSigning: func(_ context.Context, allowed []key.NodePublic, onConn func(*transport.PeerConn)) (transport.Listener, error) {
			return mem.Listen(allowed, onConn)
		},
		ListenPairing: func(_ context.Context, onConn func(*transport.PeerConn)) (transport.Listener, error) {
			return mem.ListenPairing(onConn)
		},
		PushFactory: push.ForDevice,
		SignTimeout: 30 * time.Second,
		Logf:        func(string, ...any) {},
		HostID:      "host-e2e",
		HostName:    "e2e-host",
	})
	if err != nil {
		t.Fatalf("NewDaemon: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	if err := daemon.Start(ctx); err != nil {
		cancel()
		t.Fatalf("daemon.Start: %v", err)
	}
	t.Cleanup(func() {
		cancel()
		_ = daemon.Close()
	})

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

	keys := make(map[string]keyInfo, len(algos))
	for _, algo := range algos {
		label := "phone-" + algo
		ki, err := eng.GenerateKey(algo, label)
		if err != nil {
			t.Fatalf("GenerateKey(%s): %v", algo, err)
		}
		authLine, err := crypto.FormatAuthorizedKey(ki.PublicKeyBlob, label)
		if err != nil {
			t.Fatalf("FormatAuthorizedKey(%s): %v", algo, err)
		}
		keys[algo] = keyInfo{
			ID:          ki.ID,
			Label:       ki.Label,
			Algorithm:   ki.Algorithm,
			Fingerprint: ki.Fingerprint,
			PublicBlob:  ki.PublicKeyBlob,
			AuthLine:    authLine,
		}
	}

	// Pair through real control.sock using agent.ControlClient.
	ctrl := agent.NewControlClient(ctrlSock)
	sess, err := ctrl.StartPair(ctx, "e2e-mac", 30*time.Second)
	if err != nil {
		t.Fatalf("StartPair: %v", err)
	}

	var (
		pairErr error
		paired  signer.PairedHost
		wg      sync.WaitGroup
	)
	wg.Add(1)
	go func() {
		defer wg.Done()
		paired, pairErr = eng.Pair(ctx, sess.PairingURI, "Test iPhone", "")
	}()

	dev, err := ctrl.WaitPair(ctx, sess.SessionID)
	if err != nil {
		t.Fatalf("WaitPair: %v", err)
	}
	wg.Wait()
	if pairErr != nil {
		t.Fatalf("eng.Pair: %v", pairErr)
	}
	if len(dev.Keys) != len(algos) {
		t.Fatalf("paired device has %d keys, want %d", len(dev.Keys), len(algos))
	}

	return &e2eEnv{
		t:         t,
		dir:       dir,
		configDir: configDir,
		phoneDir:  phoneDir,
		agentSock: agentSock,
		ctrlSock:  ctrlSock,
		store:     store,
		daemon:    daemon,
		engine:    eng,
		mac:       paired,
		deviceID:  dev.ID,
		keys:      keys,
		cancel:    cancel,
	}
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

func runCLI(t *testing.T, args ...string) (int, string, string) {
	t.Helper()
	var stdout, stderr bytes.Buffer
	code := run(args, &stdout, &stderr)
	return code, stdout.String(), stderr.String()
}

func runCmdWithAgent(t *testing.T, agentSock, bin string, args []string, stdin []byte) (stdout, stderr []byte, err error) {
	t.Helper()
	cmd := exec.Command(bin, args...)
	cmd.Env = append(os.Environ(), "SSH_AUTH_SOCK="+agentSock)
	if stdin != nil {
		cmd.Stdin = bytes.NewReader(stdin)
	}
	var outBuf, errBuf bytes.Buffer
	cmd.Stdout = &outBuf
	cmd.Stderr = &errBuf
	err = cmd.Run()
	return outBuf.Bytes(), errBuf.Bytes(), err
}

func startAutoApprover(ctx context.Context, t *testing.T, eng *signer.Engine, macID string, inspectFn func(signer.PendingView) error) (done <-chan error, approvedCount *atomic.Int64) {
	t.Helper()
	errCh := make(chan error, 1)
	count := &atomic.Int64{}
	go func() {
		defer close(errCh)
		for {
			if ctx.Err() != nil {
				return
			}
			views, err := eng.PollPending(ctx, macID, 1)
			if err != nil {
				if ctx.Err() != nil {
					return
				}
				errCh <- fmt.Errorf("PollPending: %w", err)
				return
			}
			for _, v := range views {
				// Decouple in-flight decision RPCs from pollCtx: once the daemon
				// receives SubmitDecisionRequest it immediately unblocks the SSH
				// agent caller, which calls stopPoll() before SubmitDecisionResponse
				// finishes returning to the phone.
				decisionCtx, cancelDecision := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
				if inspectFn != nil {
					if err := inspectFn(v); err != nil {
						_ = eng.Reject(decisionCtx, macID, v.Challenge.RequestID, err.Error())
						cancelDecision()
						errCh <- err
						return
					}
				}
				err := eng.Approve(decisionCtx, macID, v.Challenge.RequestID)
				cancelDecision()
				if err != nil {
					errCh <- fmt.Errorf("Approve(%s): %w", v.Challenge.RequestID, err)
					return
				}
				count.Add(1)
			}
		}
	}()
	return errCh, count
}

func findFieldValue(s inspect.Summary, label string) (string, bool) {
	for _, f := range s.Fields {
		if f.Label == label {
			return f.Value, true
		}
	}
	return "", false
}

func TestE2EOpenSSHSignAndVerifyAllAlgos(t *testing.T) {
	algos := []string{crypto.AlgoP384, crypto.AlgoP521, crypto.AlgoMLDSA44Ed25519, crypto.AlgoMLDSA87P384}
	env := setupE2E(t, algos)

	// 1. ssh-add -L lists all three keys.
	out, errOut, err := runCmdWithAgent(t, env.agentSock, openSSHAdd, []string{"-L"}, nil)
	if err != nil {
		t.Fatalf("ssh-add -L failed: %v\nstdout: %s\nstderr: %s", err, out, errOut)
	}
	listed := string(out)
	for _, algo := range algos {
		ki := env.keys[algo]
		if !strings.Contains(listed, ki.Algorithm) {
			t.Errorf("ssh-add -L missing algorithm %s:\n%s", ki.Algorithm, listed)
		}
		if !strings.Contains(listed, ki.Label) {
			t.Errorf("ssh-add -L missing label %s:\n%s", ki.Label, listed)
		}
	}

	// 2. CLI status and keys commands report live state cleanly without leaking full signing addr.
	code, stdout, stderr := runCLI(t, "status", "--config-dir", env.configDir)
	if code != 0 {
		t.Fatalf("status exited %d: stderr=%s stdout=%s", code, stderr, stdout)
	}
	for _, want := range []string{"running", "active", env.agentSock, "4"} {
		if !strings.Contains(stdout, want) {
			t.Errorf("status output missing %q:\n%s", want, stdout)
		}
	}
	code, stdout, stderr = runCLI(t, "keys", "--config-dir", env.configDir)
	if code != 0 {
		t.Fatalf("keys exited %d: stderr=%s stdout=%s", code, stderr, stdout)
	}
	for _, algo := range algos {
		if !strings.Contains(stdout, env.keys[algo].Fingerprint) {
			t.Errorf("keys output missing fingerprint %s:\n%s", env.keys[algo].Fingerprint, stdout)
		}
	}

	// 3. Sign and verify SSHSIG for P-384, P-521, and ssh-mldsa44-ed25519 via real OpenSSH.
	pollCtx, stopPoll := context.WithCancel(context.Background())
	var mu sync.Mutex
	var seenSummaries []inspect.Summary
	errCh, approved := startAutoApprover(pollCtx, t, env.engine, env.mac.ID, func(v signer.PendingView) error {
		mu.Lock()
		seenSummaries = append(seenSummaries, v.Summary)
		mu.Unlock()
		if v.Summary.Kind != inspect.KindSSHSIG {
			return fmt.Errorf("unexpected summary kind %q, want %q", v.Summary.Kind, inspect.KindSSHSIG)
		}
		return nil
	})
	defer func() {
		stopPoll()
		if err := <-errCh; err != nil {
			t.Errorf("approver error: %v", err)
		}
	}()

	const namespace = "git"
	for _, algo := range algos {
		t.Run(algo, func(t *testing.T) {
			ki := env.keys[algo]
			pubPath := filepath.Join(env.dir, algo+".pub")
			if err := os.WriteFile(pubPath, []byte(ki.AuthLine+"\n"), 0o644); err != nil {
				t.Fatalf("write pubkey: %v", err)
			}
			allowedPath := filepath.Join(env.dir, algo+".allowed_signers")
			if err := os.WriteFile(allowedPath, []byte("gavin@example.test "+ki.AuthLine+"\n"), 0o600); err != nil {
				t.Fatalf("write allowed_signers: %v", err)
			}
			msg := []byte("pocket-signer e2e openssh sign/verify for " + algo + "\n")

			sigOut, sigErr, err := runCmdWithAgent(t, env.agentSock, openSSHKeygen, []string{
				"-Y", "sign", "-f", pubPath, "-n", namespace,
			}, msg)
			if err != nil {
				t.Fatalf("ssh-keygen -Y sign failed for %s: %v\nstdout: %s\nstderr: %s", algo, err, sigOut, sigErr)
			}
			sigPath := filepath.Join(env.dir, algo+".sig")
			if err := os.WriteFile(sigPath, sigOut, 0o600); err != nil {
				t.Fatalf("write sig: %v", err)
			}

			verifyOut, verifyErr, err := runCmdWithAgent(t, env.agentSock, openSSHKeygen, []string{
				"-Y", "verify", "-f", allowedPath, "-I", "gavin@example.test", "-n", namespace, "-s", sigPath,
			}, msg)
			if err != nil {
				t.Fatalf("ssh-keygen -Y verify failed for %s: %v\nstdout: %s\nstderr: %s", algo, err, verifyOut, verifyErr)
			}
			if !strings.Contains(string(verifyOut), `Good "git" signature`) {
				t.Fatalf("unexpected verify output for %s: %s", algo, verifyOut)
			}
		})
	}

	if got := approved.Load(); got != int64(len(algos)) {
		t.Fatalf("approved %d requests, want %d", got, len(algos))
	}
}

func TestE2ECertMintStandardLoadAgentSignsLocally(t *testing.T) {
	env := setupE2E(t, []string{crypto.AlgoP384})
	ca := env.keys[crypto.AlgoP384]

	pollCtx, stopPoll := context.WithCancel(context.Background())
	var gotSummary inspect.Summary
	var summaryOnce sync.Once
	errCh, approved := startAutoApprover(pollCtx, t, env.engine, env.mac.ID, func(v signer.PendingView) error {
		summaryOnce.Do(func() { gotSummary = v.Summary })
		if v.Summary.Kind != inspect.KindSSHCertificate {
			return fmt.Errorf("got kind %q, want %q", v.Summary.Kind, inspect.KindSSHCertificate)
		}
		return nil
	})

	keyPath := filepath.Join(env.dir, "ephem_p384")
	code, stdout, stderr := runCLI(t,
		"cert", "mint",
		"--config-dir", env.configDir,
		"--ca", ca.Fingerprint,
		"--type", "p384",
		"--principals", "gavin,builder",
		"--key-id", "e2e-standard-cert",
		"--valid-for", "12h",
		"--out", keyPath,
		"--load-agent",
	)
	stopPoll()
	if err := <-errCh; err != nil {
		t.Fatalf("approver error: %v", err)
	}
	if code != 0 {
		t.Fatalf("cert mint exited %d: stderr=%s stdout=%s", code, stderr, stdout)
	}
	if approved.Load() != 1 {
		t.Fatalf("expected exactly 1 phone approval for cert mint, got %d", approved.Load())
	}

	if gotSummary.Kind != inspect.KindSSHCertificate {
		t.Fatalf("phone saw kind %q, want %q", gotSummary.Kind, inspect.KindSSHCertificate)
	}
	principalsVal, ok := findFieldValue(gotSummary, "Principals")
	if !ok || !strings.Contains(principalsVal, "gavin") || !strings.Contains(principalsVal, "builder") {
		t.Fatalf("phone cert summary missing principals gavin,builder: %+v", gotSummary.Fields)
	}
	keyIDVal, ok := findFieldValue(gotSummary, "Key ID")
	if !ok || keyIDVal != "e2e-standard-cert" {
		t.Fatalf("phone cert summary Key ID = %q (ok=%v), want e2e-standard-cert", keyIDVal, ok)
	}
	if _, ok := findFieldValue(gotSummary, "Valid after"); !ok {
		t.Fatalf("phone cert summary missing Valid after: %+v", gotSummary.Fields)
	}
	if _, ok := findFieldValue(gotSummary, "Valid before"); !ok {
		t.Fatalf("phone cert summary missing Valid before: %+v", gotSummary.Fields)
	}

	certPath := keyPath + "-cert.pub"
	inspectOut, err := exec.Command(openSSHKeygen, "-L", "-f", certPath).CombinedOutput()
	if err != nil {
		t.Fatalf("ssh-keygen -L failed: %v\noutput: %s", err, inspectOut)
	}
	inspectText := string(inspectOut)
	for _, want := range []string{
		`Key ID: "e2e-standard-cert"`,
		"gavin",
		"builder",
		ca.Fingerprint,
		"user certificate",
	} {
		if !strings.Contains(inspectText, want) {
			t.Errorf("ssh-keygen -L missing %q:\n%s", want, inspectText)
		}
	}

	// Verify ssh-add -L now exposes the loaded ephemeral cert.
	addOut, addErr, err := runCmdWithAgent(t, env.agentSock, openSSHAdd, []string{"-L"}, nil)
	if err != nil {
		t.Fatalf("ssh-add -L failed: %v\nstdout: %s\nstderr: %s", err, addOut, addErr)
	}
	if !strings.Contains(string(addOut), ssh.CertAlgoECDSA384v01) {
		t.Fatalf("ssh-add -L missing loaded ephemeral cert %s:\n%s", ssh.CertAlgoECDSA384v01, addOut)
	}

	// Subsequent ssh-keygen -Y sign with the minted cert MUST succeed locally
	// with NO phone approver running.
	msg := []byte("signed locally by ephemeral cert without waking phone\n")
	sigOut, sigErr, err := runCmdWithAgent(t, env.agentSock, openSSHKeygen, []string{
		"-Y", "sign", "-f", certPath, "-n", "file",
	}, msg)
	if err != nil {
		t.Fatalf("local cert sign failed: %v\nstdout: %s\nstderr: %s", err, sigOut, sigErr)
	}
	sigPath := filepath.Join(env.dir, "ephem.sig")
	if err := os.WriteFile(sigPath, sigOut, 0o600); err != nil {
		t.Fatalf("write sig: %v", err)
	}

	allowedPath := filepath.Join(env.dir, "ca.allowed_signers")
	allowedLine := fmt.Sprintf("gavin cert-authority %s\n", ca.AuthLine)
	if err := os.WriteFile(allowedPath, []byte(allowedLine), 0o600); err != nil {
		t.Fatalf("write allowed_signers: %v", err)
	}
	vcmd := exec.Command(openSSHKeygen, "-Y", "verify", "-f", allowedPath, "-I", "gavin", "-n", "file", "-s", sigPath)
	vcmd.Stdin = bytes.NewReader(msg)
	verifyOut, err := vcmd.CombinedOutput()
	if err != nil {
		t.Fatalf("ssh-keygen -Y verify (cert-authority) failed: %v\noutput: %s", err, verifyOut)
	}
	if !strings.Contains(string(verifyOut), `Good "file" signature`) {
		t.Fatalf("unexpected cert verify output: %s", verifyOut)
	}

	// Double-check phone saw zero pending requests from the local cert sign.
	views, err := env.engine.PollPending(context.Background(), env.mac.ID, 0)
	if err != nil {
		t.Fatalf("PollPending after local sign: %v", err)
	}
	if len(views) != 0 {
		t.Fatalf("expected 0 pending requests after local cert sign, got %d", len(views))
	}
}

func TestE2ECertMintMLDSA87P384LoadAgentSignsLocally(t *testing.T) {
	env := setupE2E(t, []string{crypto.AlgoMLDSA87P384})
	ca := env.keys[crypto.AlgoMLDSA87P384]

	pollCtx, stopPoll := context.WithCancel(context.Background())
	var gotSummary inspect.Summary
	var summaryOnce sync.Once
	errCh, approved := startAutoApprover(pollCtx, t, env.engine, env.mac.ID, func(v signer.PendingView) error {
		summaryOnce.Do(func() { gotSummary = v.Summary })
		if v.Summary.Kind != inspect.KindSSHCertificate {
			return fmt.Errorf("got kind %q, want %q", v.Summary.Kind, inspect.KindSSHCertificate)
		}
		return nil
	})

	keyPath := filepath.Join(env.dir, "ephem_mldsa87_p384")
	code, stdout, stderr := runCLI(t,
		"cert", "mint",
		"--config-dir", env.configDir,
		"--ca", ca.Fingerprint,
		"--type", "mldsa87-p384",
		"--principals", "gavin,builder",
		"--key-id", "e2e-mldsa87-cert",
		"--valid-for", "12h",
		"--out", keyPath,
		"--load-agent",
	)
	stopPoll()
	if err := <-errCh; err != nil {
		t.Fatalf("approver error: %v", err)
	}
	if code != 0 {
		t.Fatalf("cert mint exited %d: stderr=%s stdout=%s", code, stderr, stdout)
	}
	if approved.Load() != 1 {
		t.Fatalf("expected exactly 1 phone approval for cert mint, got %d", approved.Load())
	}
	if gotSummary.Kind != inspect.KindSSHCertificate {
		t.Fatalf("phone saw kind %q, want %q", gotSummary.Kind, inspect.KindSSHCertificate)
	}

	certPath := keyPath + "-cert.pub"
	inspectOut, err := exec.Command(openSSHKeygen, "-L", "-f", certPath).CombinedOutput()
	if err != nil {
		t.Fatalf("ssh-keygen -L failed: %v\noutput: %s", err, inspectOut)
	}
	for _, want := range []string{
		`Key ID: "e2e-mldsa87-cert"`,
		"gavin",
		"builder",
		ca.Fingerprint,
		"user certificate",
	} {
		if !strings.Contains(string(inspectOut), want) {
			t.Errorf("ssh-keygen -L missing %q:\n%s", want, inspectOut)
		}
	}

	addOut, addErr, err := runCmdWithAgent(t, env.agentSock, openSSHAdd, []string{"-L"}, nil)
	if err != nil {
		t.Fatalf("ssh-add -L failed: %v\nstdout: %s\nstderr: %s", err, addOut, addErr)
	}
	if !strings.Contains(string(addOut), crypto.AlgoMLDSA87P384Cert) {
		t.Fatalf("ssh-add -L missing loaded ephemeral cert %s:\n%s", crypto.AlgoMLDSA87P384Cert, addOut)
	}

	msg := []byte("signed locally by mldsa87-p384 ephemeral cert without waking phone\n")
	sigOut, sigErr, err := runCmdWithAgent(t, env.agentSock, openSSHKeygen, []string{
		"-Y", "sign", "-f", certPath, "-n", "file",
	}, msg)
	if err != nil {
		t.Fatalf("local cert sign failed: %v\nstdout: %s\nstderr: %s", err, sigOut, sigErr)
	}
	sigPath := filepath.Join(env.dir, "ephem_mldsa87.sig")
	if err := os.WriteFile(sigPath, sigOut, 0o600); err != nil {
		t.Fatalf("write sig: %v", err)
	}
	allowedPath := filepath.Join(env.dir, "ca_mldsa87.allowed_signers")
	allowedLine := fmt.Sprintf("gavin cert-authority %s\n", ca.AuthLine)
	if err := os.WriteFile(allowedPath, []byte(allowedLine), 0o600); err != nil {
		t.Fatalf("write allowed_signers: %v", err)
	}
	vcmd := exec.Command(openSSHKeygen, "-Y", "verify", "-f", allowedPath, "-I", "gavin", "-n", "file", "-s", sigPath)
	vcmd.Stdin = bytes.NewReader(msg)
	verifyOut, err := vcmd.CombinedOutput()
	if err != nil {
		t.Fatalf("ssh-keygen -Y verify (cert-authority) failed: %v\noutput: %s", err, verifyOut)
	}
	if !strings.Contains(string(verifyOut), `Good "file" signature`) {
		t.Fatalf("unexpected cert verify output: %s", verifyOut)
	}

	views, err := env.engine.PollPending(context.Background(), env.mac.ID, 0)
	if err != nil {
		t.Fatalf("PollPending after local sign: %v", err)
	}
	if len(views) != 0 {
		t.Fatalf("expected 0 pending requests after local cert sign, got %d", len(views))
	}
}

func TestCertMintRejectsAllmyramFlags(t *testing.T) {
	for _, flag := range []string{"allmyram", "dir"} {
		code, _, stderr := runCLI(t, "cert", "mint", "--"+flag, "--help")
		if code == 0 || !strings.Contains(stderr, "flag provided but not defined: -"+flag) {
			t.Errorf("%s: exit %d, stderr %q", flag, code, stderr)
		}
	}
}

// Set ALLMYRAM_BIN to test the real allmyram client through the paired agent.
func TestE2EAllmyramRenewal(t *testing.T) {
	bin := os.Getenv("ALLMYRAM_BIN")
	if bin == "" {
		t.Skip("set ALLMYRAM_BIN to an allmyram binary with hybrid owner support")
	}
	for _, algo := range []string{crypto.AlgoP384, crypto.AlgoMLDSA87P384} {
		t.Run(algo, func(t *testing.T) {
			checkAllmyramRenewal(t, bin, algo)
		})
	}
}

func checkAllmyramRenewal(t *testing.T, bin, algo string) {
	t.Helper()
	env := setupPairedAgent(t, []string{algo})
	ca := env.keys[algo]
	config := filepath.Join(env.dir, "allmyram", "client.json")
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	var days int
	done, approvals := startAutoApprover(ctx, t, env.engine, env.mac.ID, func(v signer.PendingView) error {
		s := v.Summary
		if s.HighRisk {
			return fmt.Errorf("unexpected warning: %v", s.Warnings)
		}
		if s.Kind == inspect.KindSSHCertificate && s.Title == "Sign allmyram day key certificate" {
			days++
		} else if s.Kind != inspect.KindAllmyramApproval {
			return fmt.Errorf("unexpected request %q", s.Title)
		}
		return nil
	})
	for _, args := range [][]string{
		{"init", "--config", config, "--agent-socket", env.agentSock, "--owner-key", ca.Fingerprint},
		{"renew-day-key", "--config", config},
	} {
		if out, err := exec.CommandContext(ctx, bin, args...).CombinedOutput(); err != nil {
			cancel()
			t.Fatalf("%s: %v, %s, approver: %v", args[0], err, out, <-done)
		}
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if approvals.Load() != 3 || days != 2 {
		t.Fatalf("got %d approvals including %d day certificates", approvals.Load(), days)
	}
}

func buildAllmyramPairPayload(prefix string, ownerBlob, subjectBlob []byte) []byte {
	inner := ssh.Marshal(struct {
		Owner []byte
		Key   []byte
	}{
		Owner: ownerBlob,
		Key:   subjectBlob,
	})
	out := make([]byte, 0, len(prefix)+len(inner))
	out = append(out, prefix...)
	out = append(out, inner...)
	return out
}

func buildAllmyramSinkPayload(ownerBlob []byte, signed uint64, nodeKey []byte) []byte {
	const prefix = "allmyram-sink-record-v1\x00"
	inner := ssh.Marshal(struct {
		Owner   []byte
		Signed  uint64
		NodeKey []byte
	}{
		Owner:   ownerBlob,
		Signed:  signed,
		NodeKey: nodeKey,
	})
	out := make([]byte, 0, len(prefix)+len(inner))
	out = append(out, prefix...)
	out = append(out, inner...)
	return out
}

func TestE2EAllmyramWirePayloads(t *testing.T) {
	algos := []string{crypto.AlgoP384, crypto.AlgoMLDSA44Ed25519, crypto.AlgoMLDSA87P384}
	env := setupPairedAgent(t, algos)

	clientKP, err := crypto.GenerateKey(crypto.AlgoEd25519)
	if err != nil {
		t.Fatalf("GenerateKey client: %v", err)
	}
	nodeKey := make([]byte, 32)
	if _, err := rand.Read(nodeKey); err != nil {
		t.Fatalf("rand nodeKey: %v", err)
	}
	nodeKeyHex := hex.EncodeToString(nodeKey)
	signedAt := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)

	conn, err := net.Dial("unix", env.agentSock)
	if err != nil {
		t.Fatalf("dial agent.sock: %v", err)
	}
	defer conn.Close()
	agentClient := sshagent.NewClient(conn)

	for _, algo := range algos {
		owner := env.keys[algo]
		agentKey := &sshagent.Key{
			Format:  owner.Algorithm,
			Blob:    owner.PublicBlob,
			Comment: owner.Label,
		}

		day, _, err := crypto.BuildCertToSign(crypto.CertParams{
			SubjectPubBlob: clientKP.PublicBlob, CAPubBlob: owner.PublicBlob,
			CertType: ssh.UserCert, KeyID: "allmyram day key",
			ValidPrincipals: []string{"allmyram-day-key"},
			ValidAfter:      signedAt.Add(-5 * time.Minute), ValidBefore: signedAt.Add(24 * time.Hour),
		})
		if err != nil {
			t.Fatal(err)
		}

		cases := []struct {
			name        string
			payload     []byte
			wantKind    string
			wantRisk    bool
			wantField   string
			wantContain string
		}{
			{
				name:        "day_certificate",
				payload:     day,
				wantKind:    inspect.KindSSHCertificate,
				wantField:   "Principals",
				wantContain: "allmyram-day-key",
			},
			{
				name:        "approval",
				payload:     buildAllmyramPairPayload("allmyram-client-key-v1\x00", owner.PublicBlob, clientKP.PublicBlob),
				wantKind:    inspect.KindAllmyramApproval,
				wantRisk:    false,
				wantField:   "Client key fingerprint",
				wantContain: clientKP.Fingerprint,
			},
			{
				name:        "revocation",
				payload:     buildAllmyramPairPayload("allmyram-revoke-v1\x00", owner.PublicBlob, clientKP.PublicBlob),
				wantKind:    inspect.KindAllmyramRevocation,
				wantRisk:    true,
				wantField:   "Revoked key fingerprint",
				wantContain: clientKP.Fingerprint,
			},
			{
				name:        "sink_record",
				payload:     buildAllmyramSinkPayload(owner.PublicBlob, uint64(signedAt.Unix()), nodeKey),
				wantKind:    inspect.KindAllmyramSinkRecord,
				wantRisk:    false,
				wantField:   "Node key",
				wantContain: nodeKeyHex,
			},
		}

		for _, tc := range cases {
			t.Run(algo+"/"+tc.name, func(t *testing.T) {
				pollCtx, stopPoll := context.WithCancel(context.Background())
				var got inspect.Summary
				errCh, approved := startAutoApprover(pollCtx, t, env.engine, env.mac.ID, func(v signer.PendingView) error {
					got = v.Summary
					return nil
				})

				sig, err := agentClient.SignWithFlags(agentKey, tc.payload, 0)
				stopPoll()
				if err := <-errCh; err != nil {
					t.Fatalf("approver error: %v", err)
				}
				if err != nil {
					t.Fatalf("SignWithFlags(%s/%s): %v", algo, tc.name, err)
				}
				if approved.Load() != 1 {
					t.Fatalf("approved = %d, want 1", approved.Load())
				}
				if got.Kind != tc.wantKind {
					t.Errorf("Kind = %q, want %q", got.Kind, tc.wantKind)
				}
				if got.HighRisk != tc.wantRisk {
					t.Errorf("HighRisk = %v, want %v", got.HighRisk, tc.wantRisk)
				}
				ownerField := "Owner fingerprint"
				if tc.wantKind == inspect.KindSSHCertificate {
					ownerField = "CA fingerprint"
					if got.Title != "Sign allmyram day key certificate" {
						t.Errorf("day certificate title = %q", got.Title)
					}
				}
				if ownerFP, ok := findFieldValue(got, ownerField); !ok || ownerFP != owner.Fingerprint {
					t.Errorf("%s = %q (ok=%v), want %q", ownerField, ownerFP, ok, owner.Fingerprint)
				}
				if fv, ok := findFieldValue(got, tc.wantField); !ok || !strings.Contains(fv, tc.wantContain) {
					t.Errorf("field %q = %q (ok=%v), want substring %q (fields=%+v)", tc.wantField, fv, ok, tc.wantContain, got.Fields)
				}
				if err := crypto.VerifySignature(owner.PublicBlob, tc.payload, sig); err != nil {
					t.Fatalf("VerifySignature failed: %v", err)
				}
			})
		}
	}
}

func TestE2EDeviceRevocationAndManagementCLI(t *testing.T) {
	env := setupE2E(t, []string{crypto.AlgoP384})
	ki := env.keys[crypto.AlgoP384]

	// Configure a webhook push server and test `devices set-push` + `push test`.
	var gotAuth string
	var gotBody map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		body, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(body, &gotBody)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	code, stdout, stderr := runCLI(t,
		"devices", "set-push", env.deviceID,
		"--config-dir", env.configDir,
		"--mode", "webhook",
		"--webhook-url", srv.URL,
		"--webhook-token", "secret-tok",
	)
	if code != 0 {
		t.Fatalf("devices set-push exited %d: stderr=%s stdout=%s", code, stderr, stdout)
	}

	code, stdout, stderr = runCLI(t, "devices", "list", "--config-dir", env.configDir)
	if code != 0 {
		t.Fatalf("devices list exited %d: stderr=%s stdout=%s", code, stderr, stdout)
	}
	if !strings.Contains(stdout, env.deviceID) || !strings.Contains(stdout, "webhook") || !strings.Contains(stdout, "active") {
		t.Fatalf("devices list unexpected output:\n%s", stdout)
	}

	code, stdout, stderr = runCLI(t, "push", "test", env.deviceID, "--config-dir", env.configDir)
	if code != 0 {
		t.Fatalf("push test exited %d: stderr=%s stdout=%s", code, stderr, stdout)
	}
	if gotAuth != "Bearer secret-tok" {
		t.Errorf("webhook Authorization = %q, want Bearer secret-tok", gotAuth)
	}
	reqID, _ := gotBody["request_id"].(string)
	if !strings.HasPrefix(reqID, "test-") {
		t.Errorf("webhook request_id = %q, want prefix test-", reqID)
	}

	// Revoke device via CLI.
	code, stdout, stderr = runCLI(t, "devices", "revoke", env.deviceID, "--config-dir", env.configDir)
	if code != 0 {
		t.Fatalf("devices revoke exited %d: stderr=%s stdout=%s", code, stderr, stdout)
	}

	// ssh-add -L immediately stops listing the revoked phone's keys.
	out, _, err := runCmdWithAgent(t, env.agentSock, openSSHAdd, []string{"-L"}, nil)
	if err == nil && strings.Contains(string(out), ki.Algorithm) {
		t.Fatalf("revoked key still listed by ssh-add -L:\n%s", out)
	}
	if strings.Contains(string(out), ki.Label) {
		t.Fatalf("revoked key label still listed by ssh-add -L:\n%s", out)
	}

	// Phone polling is blocked immediately.
	if _, err := env.engine.PollPending(context.Background(), env.mac.ID, 0); err == nil {
		t.Fatalf("expected PollPending to fail for revoked device, got nil error")
	}

	// Signing with the revoked key is refused immediately.
	// Capture ServeAgent's standard-logger line for the intentional failure.
	var agentLog syncBuffer
	origLogOut := log.Writer()
	log.SetOutput(&agentLog)
	defer log.SetOutput(origLogOut)

	conn, err := net.Dial("unix", env.agentSock)
	if err != nil {
		t.Fatalf("dial agent.sock: %v", err)
	}
	defer conn.Close()
	agentClient := sshagent.NewClient(conn)
	if _, err := agentClient.SignWithFlags(&sshagent.Key{Format: ki.Algorithm, Blob: ki.PublicBlob}, []byte("should fail"), 0); err == nil {
		t.Fatalf("expected SignWithFlags to fail for revoked key, got nil error")
	}
	if gotLog := agentLog.String(); !strings.Contains(gotLog, "agent: unknown or revoked key") {
		t.Fatalf("expected ServeAgent log to contain %q, got %q", "agent: unknown or revoked key", gotLog)
	}
}

func TestE2EAgentRefusesDebugAddr(t *testing.T) {
	t.Setenv("TS_DEBUG_ADDR", "127.0.0.1:9999")
	dir := shortTempDir(t)
	code, _, stderr := runCLI(t, "agent", "--config-dir", dir)
	if code == 0 {
		t.Fatalf("expected non-zero exit when TS_DEBUG_ADDR is set")
	}
	if !strings.Contains(stderr, "TS_DEBUG_ADDR") {
		t.Fatalf("expected stderr to mention TS_DEBUG_ADDR, got: %s", stderr)
	}
}

func TestE2EPairCLIAndOfflineStatus(t *testing.T) {
	dir := shortTempDir(t)
	configDir := filepath.Join(dir, "mac")
	phoneDir := filepath.Join(dir, "phone")

	// Offline status reports stopped cleanly and exits non-zero.
	code, stdout, stderr := runCLI(t, "status", "--config-dir", configDir)
	if code == 0 {
		t.Fatalf("expected non-zero exit for stopped daemon status")
	}
	if !strings.Contains(stdout, "stopped") {
		t.Fatalf("expected stopped status output, got stdout=%q stderr=%q", stdout, stderr)
	}

	store, err := state.Open(configDir)
	if err != nil {
		t.Fatalf("state.Open: %v", err)
	}
	cfg, err := store.LoadConfig()
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	cfg.SocketPath = filepath.Join(configDir, "agent.sock")
	cfg.ControlSocketPath = filepath.Join(configDir, "control.sock")
	if err := store.SaveConfig(cfg); err != nil {
		t.Fatalf("SaveConfig: %v", err)
	}

	mem := transport.NewMemNetwork()
	daemon, err := agent.NewDaemon(agent.DaemonConfig{
		Store: store,
		ListenSigning: func(_ context.Context, allowed []key.NodePublic, onConn func(*transport.PeerConn)) (transport.Listener, error) {
			return mem.Listen(allowed, onConn)
		},
		ListenPairing: func(_ context.Context, onConn func(*transport.PeerConn)) (transport.Listener, error) {
			return mem.ListenPairing(onConn)
		},
		PushFactory: push.ForDevice,
		Logf:        func(string, ...any) {},
		HostID:      "host-pair-cli",
		HostName:    "pair-cli-host",
	})
	if err != nil {
		t.Fatalf("NewDaemon: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	if err := daemon.Start(ctx); err != nil {
		cancel()
		t.Fatalf("daemon.Start: %v", err)
	}
	defer func() {
		cancel()
		_ = daemon.Close()
	}()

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
	if _, err := eng.GenerateKey(crypto.AlgoP384, "cli-pair-key"); err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}

	// Capture URI written by `pair` in real time using a pipe.
	pr, pw := io.Pipe()
	var stdoutBuf, stderrBuf syncBuffer
	cliDone := make(chan int, 1)
	go func() {
		mw := io.MultiWriter(pw, &stdoutBuf)
		code := run([]string{"pair", "--config-dir", configDir, "--name", "Pair CLI Mac", "--timeout", "10s"}, mw, &stderrBuf)
		_ = pw.Close()
		cliDone <- code
	}()

	var uri string
	buf := make([]byte, 4096)
	var acc strings.Builder
	for {
		n, rerr := pr.Read(buf)
		if n > 0 {
			acc.Write(buf[:n])
			for _, line := range strings.Split(acc.String(), "\n") {
				if strings.HasPrefix(line, "pocketsigner://") {
					uri = strings.TrimSpace(line)
					break
				}
			}
			if uri != "" {
				break
			}
		}
		if rerr != nil {
			break
		}
	}
	drainDone := make(chan struct{})
	go func() {
		defer close(drainDone)
		_, _ = io.Copy(io.Discard, pr)
	}()

	if uri == "" {
		<-drainDone
		<-cliDone
		t.Fatalf("pair CLI did not output pocketsigner:// URI; stdout=%s stderr=%s", stdoutBuf.String(), stderrBuf.String())
	}
	if _, err := eng.Pair(ctx, uri, "CLI Paired Phone", ""); err != nil {
		t.Fatalf("eng.Pair: %v", err)
	}

	exitCode := <-cliDone
	if exitCode != 0 {
		t.Fatalf("pair CLI exited %d: stderr=%s stdout=%s", exitCode, stderrBuf.String(), stdoutBuf.String())
	}
	pairOut := stdoutBuf.String()
	for _, want := range []string{"█", "CLI Paired Phone", "keys: 1"} {
		if !strings.Contains(pairOut, want) {
			t.Errorf("pair CLI output missing %q:\n%s", want, pairOut)
		}
	}
}

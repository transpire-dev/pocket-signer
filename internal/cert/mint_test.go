// Copyright 2027 Gavin Carothers
// SPDX-License-Identifier: Apache-2.0

package cert_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	"tailscale.com/types/key"

	"github.com/transpire-dev/pocket-signer/internal/agent"
	"github.com/transpire-dev/pocket-signer/internal/cert"
	"github.com/transpire-dev/pocket-signer/internal/crypto"
	"github.com/transpire-dev/pocket-signer/internal/inspect"
	"github.com/transpire-dev/pocket-signer/internal/protocol"
	"github.com/transpire-dev/pocket-signer/internal/push"
	"github.com/transpire-dev/pocket-signer/internal/state"
	"github.com/transpire-dev/pocket-signer/internal/transport"
)

func requireOpenSSH106(t *testing.T) string {
	t.Helper()
	bin := "/opt/homebrew/bin/ssh-keygen"
	if _, err := os.Stat(bin); err != nil {
		t.Skipf("%s not installed: %v", bin, err)
	}
	sshBin := "/opt/homebrew/bin/ssh"
	out, err := exec.Command(sshBin, "-V").CombinedOutput()
	if err != nil {
		t.Fatalf("%s -V failed: %v (%s)", sshBin, err, out)
	}
	re := regexp.MustCompile(`OpenSSH_(\d+)\.(\d+)`)
	m := re.FindSubmatch(out)
	if m == nil {
		t.Fatalf("could not parse OpenSSH version from %q", out)
	}
	major, _ := strconv.Atoi(string(m[1]))
	minor, _ := strconv.Atoi(string(m[2]))
	if major < 10 || (major == 10 && minor < 6) {
		t.Skipf("OpenSSH %d.%d < 10.6", major, minor)
	}
	return bin
}

type testPhoneAgent struct {
	daemon   *agent.Daemon
	store    *state.Store
	memNet   *transport.MemNetwork
	phoneKey key.NodePrivate
	caKeys   map[string]*crypto.KeyPair // fingerprint -> keypair
	now      time.Time
	cancel   context.CancelFunc

	mu         sync.Mutex
	captured   []protocol.SignChallenge
	stopPhone  chan struct{}
	phoneDone  chan struct{}
	customSign func(ch protocol.SignChallenge, kp *crypto.KeyPair) (*ssh.Signature, error)
}

func newTestPhoneAgent(t *testing.T, now time.Time, caAlgos ...string) (*testPhoneAgent, []*crypto.KeyPair) {
	t.Helper()

	// Use a short directory under /tmp so macOS Unix socket paths stay under
	// the 104-byte sun_path limit.
	dir, err := os.MkdirTemp("/tmp", "ps-cert-*")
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

	phonePriv := key.NewNode()
	caKeys := make(map[string]*crypto.KeyPair, len(caAlgos))
	infos := make([]protocol.PublicKeyInfo, 0, len(caAlgos))
	list := make([]*crypto.KeyPair, 0, len(caAlgos))
	for i, algo := range caAlgos {
		kp, err := crypto.GenerateKey(algo)
		if err != nil {
			t.Fatalf("GenerateKey(%s): %v", algo, err)
		}
		caKeys[kp.Fingerprint] = kp
		list = append(list, kp)
		infos = append(infos, protocol.PublicKeyInfo{
			ID:            fmt.Sprintf("ca-%d", i+1),
			Label:         fmt.Sprintf("ca-%s-%d", algo, i+1),
			Algorithm:     kp.Algorithm,
			PublicKeyBlob: kp.PublicBlob,
			Fingerprint:   kp.Fingerprint,
		})
	}

	if err := store.UpsertDevice(state.Device{
		ID:         "iphone-1",
		Name:       "Test iPhone",
		NodePublic: phonePriv.Public(),
		Keys:       infos,
	}); err != nil {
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
		PushFactory: func(_ state.Config, _ state.Device) (push.Notifier, error) {
			return push.NoneNotifier{}, nil
		},
		Clock:       func() time.Time { return now },
		SignTimeout: 5 * time.Second,
		HostName:    "Test-Host",
	})
	if err != nil {
		t.Fatalf("NewDaemon: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	if err := d.Start(ctx); err != nil {
		cancel()
		t.Fatalf("Daemon.Start: %v", err)
	}

	pa := &testPhoneAgent{
		daemon:    d,
		store:     store,
		memNet:    memNet,
		phoneKey:  phonePriv,
		caKeys:    caKeys,
		now:       now,
		cancel:    cancel,
		stopPhone: make(chan struct{}),
		phoneDone: make(chan struct{}),
	}

	go pa.runPhoneLoop(t)

	t.Cleanup(func() {
		close(pa.stopPhone)
		cancel()
		_ = d.Close()
		<-pa.phoneDone
	})

	return pa, list
}

func (p *testPhoneAgent) runPhoneLoop(t *testing.T) {
	t.Helper()
	defer close(p.phoneDone)

	conn, err := p.memNet.Dialer(p.phoneKey).Dial(context.Background(), p.daemon.SigningAddr(), protocol.SigningPort)
	if err != nil {
		t.Errorf("phone dial signing addr: %v", err)
		return
	}
	defer conn.Close()

	for {
		select {
		case <-p.stopPhone:
			return
		default:
		}
		if err := protocol.WriteFrame(conn, protocol.PollPendingRequest{
			V:           protocol.Version,
			Type:        protocol.TypePollPendingRequest,
			WaitSeconds: 1,
		}); err != nil {
			return
		}
		var pollResp protocol.PollPendingResponse
		if err := protocol.ReadFrame(conn, &pollResp); err != nil {
			return
		}
		for _, ch := range pollResp.Requests {
			p.mu.Lock()
			p.captured = append(p.captured, ch)
			custom := p.customSign
			kp := p.caKeys[ch.KeyFingerprint]
			p.mu.Unlock()

			if kp == nil {
				_ = protocol.WriteFrame(conn, protocol.SubmitDecisionRequest{
					V:            protocol.Version,
					Type:         protocol.TypeSubmitDecisionRequest,
					RequestID:    ch.RequestID,
					Approved:     false,
					RejectReason: "unknown CA key",
				})
				var decResp protocol.SubmitDecisionResponse
				_ = protocol.ReadFrame(conn, &decResp)
				continue
			}

			var sig *ssh.Signature
			var signErr error
			if custom != nil {
				sig, signErr = custom(ch, kp)
			} else {
				sig, signErr = crypto.SignWithEnvelope(kp.Algorithm, kp.PrivateEnvelope, ch.ToSign)
			}
			if signErr != nil {
				_ = protocol.WriteFrame(conn, protocol.SubmitDecisionRequest{
					V:            protocol.Version,
					Type:         protocol.TypeSubmitDecisionRequest,
					RequestID:    ch.RequestID,
					Approved:     false,
					RejectReason: signErr.Error(),
				})
			} else {
				_ = protocol.WriteFrame(conn, protocol.SubmitDecisionRequest{
					V:               protocol.Version,
					Type:            protocol.TypeSubmitDecisionRequest,
					RequestID:       ch.RequestID,
					Approved:        true,
					SignatureFormat: sig.Format,
					SignatureBlob:   sig.Blob,
				})
			}
			var decResp protocol.SubmitDecisionResponse
			if err := protocol.ReadFrame(conn, &decResp); err != nil {
				return
			}
		}
	}
}

func (p *testPhoneAgent) Captured() []protocol.SignChallenge {
	p.mu.Lock()
	defer p.mu.Unlock()
	out := make([]protocol.SignChallenge, len(p.captured))
	copy(out, p.captured)
	return out
}

func TestNormalizeSubjectAlgo(t *testing.T) {
	cases := []struct {
		in      string
		want    string
		wantErr bool
	}{
		{"p384", crypto.AlgoP384, false},
		{crypto.AlgoP384, crypto.AlgoP384, false},
		{"p521", crypto.AlgoP521, false},
		{crypto.AlgoP521, crypto.AlgoP521, false},
		{"mldsa44-ed25519", crypto.AlgoMLDSA44Ed25519, false},
		{crypto.AlgoMLDSA44Ed25519, crypto.AlgoMLDSA44Ed25519, false},
		{"mldsa87-p384", crypto.AlgoMLDSA87P384, false},
		{crypto.AlgoMLDSA87P384, crypto.AlgoMLDSA87P384, false},
		{"ed25519", crypto.AlgoEd25519, false},
		{crypto.AlgoEd25519, crypto.AlgoEd25519, false},
		{"rsa", "", true},
		{"", "", true},
	}
	for _, tc := range cases {
		got, err := cert.NormalizeSubjectAlgo(tc.in)
		if tc.wantErr {
			if err == nil {
				t.Errorf("NormalizeSubjectAlgo(%q): want error, got %q", tc.in, got)
			}
			continue
		}
		if err != nil {
			t.Errorf("NormalizeSubjectAlgo(%q): unexpected error: %v", tc.in, err)
			continue
		}
		if got != tc.want {
			t.Errorf("NormalizeSubjectAlgo(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestMintStandardUserCertMatrix(t *testing.T) {
	keygen := requireOpenSSH106(t)
	now := time.Now().UTC().Truncate(time.Second)

	subjectAlgos := []string{"p384", "p521", "mldsa44-ed25519", "mldsa87-p384", "ed25519"}
	caAlgos := []string{crypto.AlgoP384, crypto.AlgoP521, crypto.AlgoMLDSA44Ed25519, crypto.AlgoMLDSA87P384}

	for _, caAlgo := range caAlgos {
		pa, cas := newTestPhoneAgent(t, now, caAlgo)
		ca := cas[0]

		for _, subAlgo := range subjectAlgos {
			name := fmt.Sprintf("sub_%s_by_ca_%s", subAlgo, caAlgo)
			t.Run(name, func(t *testing.T) {
				outDir := t.TempDir()
				keyPath := filepath.Join(outDir, "nested", "id_"+subAlgo)
				certPath := keyPath + "-cert.pub"
				keyID := "test-" + name
				principals := []string{"gavin", "deploy"}
				validFor := 6 * time.Hour

				mc, err := cert.MintStandardUserCert(cert.MintStandardOptions{
					AgentSocket:   pa.daemon.AgentSocketPath(),
					SubjectAlgo:   subAlgo,
					KeyID:         keyID,
					Principals:    principals,
					ValidFor:      validFor,
					OutputKeyPath: keyPath,
					Now:           func() time.Time { return now },
				})
				if err != nil {
					t.Fatalf("MintStandardUserCert: %v", err)
				}

				// File permissions.
				keyInfo, err := os.Stat(keyPath)
				if err != nil {
					t.Fatalf("stat private key: %v", err)
				}
				if perm := keyInfo.Mode().Perm(); perm != 0o600 {
					t.Fatalf("private key mode = %04o, want 0600", perm)
				}
				certInfo, err := os.Stat(certPath)
				if err != nil {
					t.Fatalf("stat cert: %v", err)
				}
				if perm := certInfo.Mode().Perm(); perm != 0o644 {
					t.Fatalf("cert mode = %04o, want 0644", perm)
				}

				// Contents match returned MintedCert.
				diskKey, err := os.ReadFile(keyPath)
				if err != nil {
					t.Fatalf("read key: %v", err)
				}
				if !bytes.Equal(diskKey, mc.PrivatePEM) {
					t.Fatal("on-disk private key does not match MintedCert.PrivatePEM")
				}
				diskCert, err := os.ReadFile(certPath)
				if err != nil {
					t.Fatalf("read cert: %v", err)
				}
				if strings.TrimSpace(string(diskCert)) != mc.CertAuthorizedKey {
					t.Fatal("on-disk cert does not match MintedCert.CertAuthorizedKey")
				}

				// VerifyCert passes.
				parsed, err := crypto.VerifyCert(mc.CertBlob, ca.PublicBlob, now)
				if err != nil {
					t.Fatalf("crypto.VerifyCert: %v", err)
				}
				if parsed.CertType != ssh.UserCert {
					t.Fatalf("CertType = %d, want %d", parsed.CertType, ssh.UserCert)
				}
				if parsed.KeyID != keyID {
					t.Fatalf("KeyID = %q, want %q", parsed.KeyID, keyID)
				}
				if !reflect.DeepEqual(parsed.ValidPrincipals, principals) {
					t.Fatalf("ValidPrincipals = %v, want %v", parsed.ValidPrincipals, principals)
				}
				if mc.CAFingerprint != ca.Fingerprint {
					t.Fatalf("CAFingerprint = %q, want %q", mc.CAFingerprint, ca.Fingerprint)
				}
				wantExts := map[string]string{
					"permit-X11-forwarding":   "",
					"permit-agent-forwarding": "",
					"permit-port-forwarding":  "",
					"permit-pty":              "",
					"permit-user-rc":          "",
				}
				if !reflect.DeepEqual(parsed.Extensions, wantExts) {
					t.Fatalf("Extensions = %v, want %v", parsed.Extensions, wantExts)
				}

				// Verify ssh-keygen -y parses private key cleanly.
				pubOut, err := exec.Command(keygen, "-y", "-f", keyPath).CombinedOutput()
				if err != nil {
					t.Fatalf("ssh-keygen -y failed: %v\noutput: %s", err, pubOut)
				}
				wantPub, err := crypto.FormatAuthorizedKey(mc.PublicBlob, "")
				if err != nil {
					t.Fatalf("FormatAuthorizedKey: %v", err)
				}
				if !strings.HasPrefix(strings.TrimSpace(string(pubOut)), wantPub) {
					t.Fatalf("ssh-keygen -y output mismatch:\ngot:  %q\nwant prefix: %q", strings.TrimSpace(string(pubOut)), wantPub)
				}

				// Verify real ssh-keygen -L parses the minted cert and reports exact fields.
				inspectOut, err := exec.Command(keygen, "-L", "-f", certPath).CombinedOutput()
				if err != nil {
					t.Fatalf("ssh-keygen -L failed: %v\noutput: %s", err, inspectOut)
				}
				text := string(inspectOut)
				wantValid := "Valid: from " + mc.ValidAfter.Local().Format("2006-01-02T15:04:05") + " to " + mc.ValidBefore.Local().Format("2006-01-02T15:04:05")
				for _, want := range []string{
					"user certificate",
					"Key ID: \"" + keyID + "\"",
					wantValid,
					"gavin",
					"deploy",
					"permit-pty",
					"permit-user-rc",
					"permit-port-forwarding",
					"permit-agent-forwarding",
					"permit-X11-forwarding",
					ca.Fingerprint,
				} {
					if !strings.Contains(text, want) {
						t.Errorf("ssh-keygen -L missing %q:\n%s", want, text)
					}
				}
			})
		}
	}
}

func TestMintStandardUserCertExplicitEmptyExtensionsAndCriticalOptions(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	pa, cas := newTestPhoneAgent(t, now, crypto.AlgoP384)
	ca := cas[0]

	mc, err := cert.MintStandardUserCert(cert.MintStandardOptions{
		AgentSocket:     pa.daemon.AgentSocketPath(),
		KeyID:           "restricted",
		Principals:      []string{"ops"},
		ValidFor:        15 * time.Minute,
		Extensions:      map[string]string{},
		CriticalOptions: map[string]string{"force-command": "/usr/bin/true"},
		Now:             func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("MintStandardUserCert: %v", err)
	}
	parsed, err := crypto.VerifyCert(mc.CertBlob, ca.PublicBlob, now)
	if err != nil {
		t.Fatalf("VerifyCert: %v", err)
	}
	if len(parsed.Extensions) != 0 {
		t.Fatalf("Extensions = %v, want empty", parsed.Extensions)
	}
	if got := parsed.CriticalOptions["force-command"]; got != "/usr/bin/true" {
		t.Fatalf("CriticalOptions[force-command] = %q, want /usr/bin/true", got)
	}
}

func TestMintCASelectionAndSkipsEphemeralCerts(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)

	t.Run("multiple_cas_require_fingerprint", func(t *testing.T) {
		pa, cas := newTestPhoneAgent(t, now, crypto.AlgoP384, crypto.AlgoP521)

		_, err := cert.MintStandardUserCert(cert.MintStandardOptions{
			AgentSocket: pa.daemon.AgentSocketPath(),
			KeyID:       "ambiguous",
			Principals:  []string{"gavin"},
			Now:         func() time.Time { return now },
		})
		if err == nil {
			t.Fatal("expected error when multiple CA keys exist without CAFingerprint")
		}
		if !strings.Contains(err.Error(), "--ca") {
			t.Fatalf("expected error to mention --ca, got: %v", err)
		}

		// Selecting explicitly by fingerprint succeeds.
		mc, err := cert.MintStandardUserCert(cert.MintStandardOptions{
			AgentSocket:   pa.daemon.AgentSocketPath(),
			CAFingerprint: cas[1].Fingerprint,
			KeyID:         "explicit",
			Principals:    []string{"gavin"},
			Now:           func() time.Time { return now },
		})
		if err != nil {
			t.Fatalf("MintStandardUserCert with explicit CAFingerprint: %v", err)
		}
		if mc.CAFingerprint != cas[1].Fingerprint {
			t.Fatalf("CAFingerprint = %q, want %q", mc.CAFingerprint, cas[1].Fingerprint)
		}

		// Unknown fingerprint fails.
		_, err = cert.MintStandardUserCert(cert.MintStandardOptions{
			AgentSocket:   pa.daemon.AgentSocketPath(),
			CAFingerprint: "SHA256:doesnotexist",
			KeyID:         "missing",
			Principals:    []string{"gavin"},
			Now:           func() time.Time { return now },
		})
		if err == nil {
			t.Fatal("expected error for unknown CAFingerprint")
		}
	})

	t.Run("skips_loaded_ephemeral_cert", func(t *testing.T) {
		for _, tc := range []struct {
			name        string
			caAlgo      string
			subjectAlgo string
		}{
			{"p384", crypto.AlgoP384, "p384"},
			{"mldsa87-p384", crypto.AlgoMLDSA87P384, "mldsa87-p384"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				pa, cas := newTestPhoneAgent(t, now, tc.caAlgo)
				ca := cas[0]

				// First mint an ephemeral cert and register it on the daemon so agent.List()
				// offers both the certificate AND the raw CA key.
				first, err := cert.MintStandardUserCert(cert.MintStandardOptions{
					AgentSocket: pa.daemon.AgentSocketPath(),
					SubjectAlgo: tc.subjectAlgo,
					KeyID:       "ephemeral-1",
					Principals:  []string{"gavin"},
					Now:         func() time.Time { return now },
				})
				if err != nil {
					t.Fatalf("first mint: %v", err)
				}
				ctrl := agent.NewControlClient(pa.daemon.ControlSocketPath())
				if err := ctrl.RegisterEphemeralCert(first.SubjectAlgo, first.PrivateEnvelope, first.CertBlob, first.ValidBefore, "ephemeral-1"); err != nil {
					t.Fatalf("RegisterEphemeralCert: %v", err)
				}

				// Second mint without CAFingerprint must skip the cert and pick the raw CA key.
				second, err := cert.MintStandardUserCert(cert.MintStandardOptions{
					AgentSocket: pa.daemon.AgentSocketPath(),
					SubjectAlgo: tc.subjectAlgo,
					KeyID:       "ephemeral-2",
					Principals:  []string{"gavin"},
					Now:         func() time.Time { return now },
				})
				if err != nil {
					t.Fatalf("second mint failed when ephemeral cert was loaded: %v", err)
				}
				if second.CAFingerprint != ca.Fingerprint {
					t.Fatalf("CAFingerprint = %q, want %q", second.CAFingerprint, ca.Fingerprint)
				}
			})
		}
	})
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

func TestMintRejectsBadSignatureAndWritesNoFiles(t *testing.T) {
	var logBuf syncBuffer
	prevWriter := log.Writer()
	log.SetOutput(&logBuf)
	t.Cleanup(func() { log.SetOutput(prevWriter) })

	now := time.Now().UTC().Truncate(time.Second)
	pa, _ := newTestPhoneAgent(t, now, crypto.AlgoP384)
	pa.mu.Lock()
	pa.customSign = func(_ protocol.SignChallenge, kp *crypto.KeyPair) (*ssh.Signature, error) {
		return crypto.SignWithEnvelope(kp.Algorithm, kp.PrivateEnvelope, []byte("wrong-payload"))
	}
	pa.mu.Unlock()

	keyPath := filepath.Join(t.TempDir(), "should-not-exist")
	_, err := cert.MintStandardUserCert(cert.MintStandardOptions{
		AgentSocket:   pa.daemon.AgentSocketPath(),
		KeyID:         "forged-test",
		Principals:    []string{"gavin"},
		OutputKeyPath: keyPath,
		Now:           func() time.Time { return now },
	})
	if err == nil {
		t.Fatal("expected error when agent returns forged signature")
	}
	if !strings.Contains(logBuf.String(), "signature verification failed") {
		t.Fatalf("expected agent log to contain signature verification failure, got %q", logBuf.String())
	}
	if _, statErr := os.Stat(keyPath); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("private key file should not exist on failed mint, got err=%v", statErr)
	}
	if _, statErr := os.Stat(keyPath + "-cert.pub"); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("cert file should not exist on failed mint, got err=%v", statErr)
	}
}

func TestMintAllmyramDayKey(t *testing.T) {
	keygen := requireOpenSSH106(t)
	now := time.Now().UTC().Truncate(time.Second)
	pa, cas := newTestPhoneAgent(t, now, crypto.AlgoMLDSA44Ed25519)
	ca := cas[0]

	dir := filepath.Join(t.TempDir(), "daykey")
	mc, err := cert.MintAllmyramDayKey(cert.MintAllmyramOptions{
		AgentSocket: pa.daemon.AgentSocketPath(),
		Dir:         dir,
		Now:         func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("MintAllmyramDayKey: %v", err)
	}

	keyPath := filepath.Join(dir, "day-key")
	certPath := filepath.Join(dir, "day-key-cert.pub")

	keyInfo, err := os.Stat(keyPath)
	if err != nil {
		t.Fatalf("stat day-key: %v", err)
	}
	if perm := keyInfo.Mode().Perm(); perm != 0o600 {
		t.Fatalf("day-key mode = %04o, want 0600", perm)
	}
	certInfo, err := os.Stat(certPath)
	if err != nil {
		t.Fatalf("stat day-key-cert.pub: %v", err)
	}
	if perm := certInfo.Mode().Perm(); perm != 0o644 {
		t.Fatalf("day-key-cert.pub mode = %04o, want 0644", perm)
	}

	parsed, err := crypto.VerifyCert(mc.CertBlob, ca.PublicBlob, now)
	if err != nil {
		t.Fatalf("crypto.VerifyCert: %v", err)
	}
	if parsed.KeyAlgo != crypto.AlgoEd25519 {
		t.Fatalf("KeyAlgo = %q, want %q", parsed.KeyAlgo, crypto.AlgoEd25519)
	}
	if parsed.CertType != ssh.UserCert {
		t.Fatalf("CertType = %d, want %d", parsed.CertType, ssh.UserCert)
	}
	if parsed.KeyID != "allmyram day key" {
		t.Fatalf("KeyID = %q, want %q", parsed.KeyID, "allmyram day key")
	}
	if !reflect.DeepEqual(parsed.ValidPrincipals, []string{"day-key"}) {
		t.Fatalf("ValidPrincipals = %v, want [day-key]", parsed.ValidPrincipals)
	}
	if wantAfter := now.Add(-5 * time.Minute); !parsed.ValidAfter.Equal(wantAfter) {
		t.Fatalf("ValidAfter = %s, want %s", parsed.ValidAfter, wantAfter)
	}
	if wantBefore := now.Add(24 * time.Hour); !parsed.ValidBefore.Equal(wantBefore) {
		t.Fatalf("ValidBefore = %s, want %s", parsed.ValidBefore, wantBefore)
	}
	if len(parsed.Extensions) != 0 {
		t.Fatalf("Extensions = %v, want empty", parsed.Extensions)
	}
	if len(parsed.CriticalOptions) != 0 {
		t.Fatalf("CriticalOptions = %v, want empty", parsed.CriticalOptions)
	}

	// Verify ssh-keygen -L parses the allmyram day key certificate cleanly.
	inspectOut, err := exec.Command(keygen, "-L", "-f", certPath).CombinedOutput()
	if err != nil {
		t.Fatalf("ssh-keygen -L failed: %v\noutput: %s", err, inspectOut)
	}
	text := string(inspectOut)
	wantValid := "Valid: from " + parsed.ValidAfter.Local().Format("2006-01-02T15:04:05") + " to " + parsed.ValidBefore.Local().Format("2006-01-02T15:04:05")
	for _, want := range []string{
		"ssh-ed25519-cert-v01@openssh.com",
		"Key ID: \"allmyram day key\"",
		"day-key",
		wantValid,
		ca.Fingerprint,
	} {
		if !strings.Contains(text, want) {
			t.Errorf("ssh-keygen -L missing %q:\n%s", want, text)
		}
	}

	// Verify internal/inspect.Inspect on the actual signed payload highlights "allmyram day key".
	captured := pa.Captured()
	if len(captured) != 1 {
		t.Fatalf("captured %d sign challenges, want 1", len(captured))
	}
	summary := inspect.Inspect(captured[0].ToSign, captured[0].Algorithm, captured[0].KeyFingerprint)
	if summary.Kind != inspect.KindSSHCertificate {
		t.Fatalf("summary.Kind = %q, want %q", summary.Kind, inspect.KindSSHCertificate)
	}
	if summary.HighRisk {
		t.Fatalf("summary.HighRisk = true, warnings = %v", summary.Warnings)
	}
	if !strings.Contains(summary.Title, "allmyram day key") && summary.Subtitle != "allmyram day key" {
		t.Fatalf("expected inspect summary to highlight %q, got title=%q subtitle=%q", "allmyram day key", summary.Title, summary.Subtitle)
	}
}

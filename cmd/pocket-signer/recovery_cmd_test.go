// Copyright 2027 Pocket Signer contributors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	sshagent "golang.org/x/crypto/ssh/agent"

	"github.com/transpire-dev/pocket-signer/internal/cert"
	"github.com/transpire-dev/pocket-signer/internal/crypto"
)

// Test the CLI and the actual OpenSSH agent protocol. No network access or
// paired phone is required. The test only uses freshly generated test keys.
func TestRecoveryCLIWithOpenSSHAgent(t *testing.T) {
	for _, caType := range []string{"p384", "mldsa44-ed25519", "mldsa87-p384"} {
		t.Run(caType, func(t *testing.T) {
			if caType != "p384" {
				sshBin, err := exec.LookPath("ssh")
				if err != nil {
					t.Skip("ssh not installed")
				}
				out, err := exec.Command(sshBin, "-Q", "key").Output()
				if err != nil {
					t.Fatal(err)
				}
				if !strings.Contains("\n"+string(out), "\nssh-"+caType+"\n") {
					t.Skipf("OpenSSH does not support %s", caType)
				}
			}
			testRecoveryCLIWithOpenSSHAgent(t, caType)
		})
	}
}

func testRecoveryCLIWithOpenSSHAgent(t *testing.T, caType string) {
	bin, err := exec.LookPath("ssh-agent")
	if err != nil {
		t.Skip("ssh-agent not installed")
	}
	dir, err := os.MkdirTemp("/tmp", "ps-recovery-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	socket := filepath.Join(dir, "agent.sock")
	proc := exec.Command(bin, "-D", "-a", socket)
	if err := proc.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		_ = proc.Process.Kill()
		_ = proc.Wait()
	}()
	var conn net.Conn
	for until := time.Now().Add(5 * time.Second); time.Now().Before(until); {
		conn, err = net.DialTimeout("unix", socket, 100*time.Millisecond)
		if err == nil {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if conn == nil {
		t.Fatalf("ssh-agent failed to start: %v", err)
	}
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(30 * time.Second)); err != nil {
		t.Fatal(err)
	}
	client := sshagent.NewClient(conn)
	t.Setenv("SSH_AUTH_SOCK", socket)
	prompt := func(_ bool) ([]byte, error) {
		return []byte("test-only recovery passphrase"), nil
	}

	path := filepath.Join(dir, "recovery-ca")
	var output, stderr bytes.Buffer
	args := []string{"--out", path, "--principals", "alice"}
	// Exercise the P-384 default as well as both explicit hybrid types.
	if caType != "p384" {
		args = append(args, "--type", caType)
	}
	if err := cmdRecoveryCA(args, &output, &stderr, prompt); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(output.String(), "cert-authority") || strings.Contains(output.String(), "PRIVATE KEY") {
		t.Fatal("CA init did not print only public enrollment details")
	}
	pubBytes, err := os.ReadFile(path + ".pub")
	if err != nil {
		t.Fatal(err)
	}
	encrypted, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(encrypted)
	pass, err := prompt(false)
	if err != nil {
		t.Fatal(err)
	}
	ca, err := cert.ReadRecoveryCA(bytes.NewReader(encrypted), pass)
	clear(pass)
	if err != nil {
		t.Fatal(err)
	}
	if closer, ok := ca.(io.Closer); ok {
		defer closer.Close()
	}
	caPub := ca.PublicKey().Marshal()
	wantAlgo, err := cert.RecoveryCAAlgo(caType)
	if err != nil || ca.PublicKey().Type() != wantAlgo {
		t.Fatalf("unexpected CA algorithm: %q, %v", ca.PublicKey().Type(), err)
	}
	wantLine, err := crypto.FormatAuthorizedKey(caPub, cert.RecoveryKeyID)
	if err != nil || strings.TrimSpace(string(pubBytes)) != wantLine {
		t.Fatalf("CA public key differs: %v", err)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}

	for _, keyType := range []string{"ed25519", "p384"} {
		output.Reset()
		err = cmdRecoveryMint([]string{
			"--ca", "-", "--ca-fingerprint", crypto.FingerprintSHA256(caPub),
			"--principals", "alice", "--type", keyType, "--valid-for", "2m",
		}, bytes.NewReader(encrypted), &output, &stderr, prompt)
		if err != nil {
			t.Fatalf("mint %s: %v", keyType, err)
		}
		keys, err := client.List()
		if err != nil || len(keys) != 1 {
			t.Fatalf("expected exactly one certified identity, got %d: %v", len(keys), err)
		}
		parsed, err := crypto.VerifyCert(keys[0].Blob, caPub, time.Now())
		if err != nil {
			t.Fatalf("agent does not hold a verified certificate: %v", err)
		}
		if parsed.CertType != ssh.UserCert || parsed.KeyID != cert.RecoveryKeyID ||
			len(parsed.ValidPrincipals) != 1 || parsed.ValidPrincipals[0] != "alice" {
			t.Fatal("wrong recovery certificate")
		}
		message := []byte("test agent signature")
		sig, err := client.Sign(keys[0], message)
		if err != nil {
			t.Fatal(err)
		}
		if err := crypto.VerifySignature(parsed.SubjectPubBlob, message, sig); err != nil {
			t.Fatalf("bad subject signature: %v", err)
		}
		if err := client.Remove(keys[0]); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("CA file was recreated after stdin restore: %v", err)
	}
}

func TestRecoveryCLIInvalidArguments(t *testing.T) {
	prompt := func(_ bool) ([]byte, error) {
		t.Fatal("invalid command must not request the passphrase")
		return nil, nil
	}
	var out, stderr bytes.Buffer
	for _, args := range [][]string{
		{"--ca", "-", "--principals", "alice", "--valid-for", "24h"},
		{"--ca", "-", "--principals", "*"},
		{"--ca", "-", "--principals", "alice", "--control-socket", "a", "--socket", "b"},
		{"--ca", "-", "--principals", "alice", "ignored"},
	} {
		if err := cmdRecoveryMint(args, strings.NewReader(""), &out, &stderr, prompt); err == nil {
			t.Errorf("accepted invalid args: %v", args)
		}
	}
	if err := cmdRecoveryCA([]string{"--out", filepath.Join(t.TempDir(), "ca"), "--principals", "alice,*"}, &out, &stderr, prompt); err == nil {
		t.Fatal("accepted wildcard principal")
	}
	for _, algo := range []string{"ed25519", "ssh-ed25519", "bogus"} {
		if err := cmdRecoveryCA([]string{"--out", filepath.Join(t.TempDir(), "ca"), "--principals", "alice", "--type", algo}, &out, &stderr, prompt); err == nil {
			t.Fatalf("unsupported recovery CA type %q accepted", algo)
		}
	}

}

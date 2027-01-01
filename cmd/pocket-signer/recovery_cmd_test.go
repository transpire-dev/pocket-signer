// Copyright 2027 Pocket Signer contributors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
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
)

// Test the CLI and the actual OpenSSH agent protocol. No network access or
// paired phone is required. The test only uses freshly generated test keys.
func TestRecoveryCLIWithOpenSSHAgent(t *testing.T) {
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
	if err := cmdRecoveryCA([]string{"--out", path, "--principals", "alice"}, &output, &stderr, prompt); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(output.String(), "cert-authority") || strings.Contains(output.String(), "PRIVATE KEY") {
		t.Fatal("CA init did not print only public enrollment details")
	}
	pubBytes, err := os.ReadFile(path + ".pub")
	if err != nil {
		t.Fatal(err)
	}
	ca, _, _, _, err := ssh.ParseAuthorizedKey(pubBytes)
	if err != nil {
		t.Fatal(err)
	}
	encrypted, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(encrypted)
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}

	for _, keyType := range []string{"ed25519", "p384"} {
		output.Reset()
		err = cmdRecoveryMint([]string{
			"--ca", "-", "--ca-fingerprint", ssh.FingerprintSHA256(ca),
			"--principals", "alice", "--type", keyType, "--valid-for", "2m",
		}, bytes.NewReader(encrypted), &output, &stderr, prompt)
		if err != nil {
			t.Fatalf("mint %s: %v", keyType, err)
		}
		keys, err := client.List()
		if err != nil || len(keys) != 1 {
			t.Fatalf("expected exactly one certified identity, got %d: %v", len(keys), err)
		}
		pub, err := ssh.ParsePublicKey(keys[0].Blob)
		if err != nil {
			t.Fatal(err)
		}
		certificate, ok := pub.(*ssh.Certificate)
		if !ok {
			t.Fatal("agent holds raw key instead of certified identity")
		}
		if !bytes.Equal(certificate.SignatureKey.Marshal(), ca.Marshal()) {
			t.Fatal("wrong CA")
		}
		if certificate.KeyId != cert.RecoveryKeyID {
			t.Fatalf("unexpected key ID %s", certificate.KeyId)
		}
		checker := ssh.CertChecker{}
		if err := checker.CheckCert("alice", certificate); err != nil {
			t.Fatalf("invalid certificate: %v", err)
		}
		if err := checker.CheckCert("bob", certificate); err == nil {
			t.Fatal("wrong principal accepted")
		}
		message := []byte("test agent signature")
		sig, err := client.Sign(certificate, message)
		if err != nil {
			t.Fatal(err)
		}
		if err := certificate.Key.Verify(message, sig); err != nil {
			t.Fatalf("bad subject signature: %v", err)
		}
		if err := client.Remove(certificate); err != nil {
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
}

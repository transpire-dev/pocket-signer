// Copyright 2027 Pocket Signer contributors
// SPDX-License-Identifier: Apache-2.0

package cert_test

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/transpire-dev/pocket-signer/internal/cert"
	"github.com/transpire-dev/pocket-signer/internal/crypto"
)

func TestRecoveryCAAndCertificate(t *testing.T) {
	for _, keyType := range []string{"p384", "mldsa44-ed25519", "mldsa87-p384"} {
		t.Run(keyType, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "backup-ca")
			pass := []byte("a test-only long recovery passphrase")
			defer clear(pass)
			info, err := cert.GenerateRecoveryCA(path, keyType, "alice,bob", pass)
			if err != nil {
				t.Fatal(err)
			}
			if !strings.HasPrefix(info.AuthorizedKey, `restrict,pty,cert-authority,principals="alice,bob" `) {
				t.Fatalf("unexpected enrollment line: %s", info.AuthorizedKey)
			}
			stat, err := os.Stat(path)
			if err != nil {
				t.Fatal(err)
			}
			if stat.Mode().Perm() != 0o600 {
				t.Fatalf("private mode: %o", stat.Mode().Perm())
			}
			pem, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			defer clear(pem)
			if _, err := ssh.ParsePrivateKey(pem); err == nil {
				t.Fatal("CA key is not encrypted")
			}
			if _, err := cert.ReadRecoveryCA(bytes.NewReader(pem), []byte("wrong")); err == nil {
				t.Fatal("wrong passphrase accepted")
			}
			ca, err := cert.ReadRecoveryCA(bytes.NewReader(pem), pass)
			if err != nil {
				t.Fatal(err)
			}
			pubText, err := os.ReadFile(path + ".pub")
			if err != nil {
				t.Fatal(err)
			}
			if closer, ok := ca.(io.Closer); ok {
				defer closer.Close()
			}
			pub := ca.PublicKey()
			wantLine, err := crypto.FormatAuthorizedKey(pub.Marshal(), cert.RecoveryKeyID)
			if err != nil || strings.TrimSpace(string(pubText)) != wantLine {
				t.Fatalf("public/private mismatch: %v", err)
			}
			wantAlgo, err := cert.RecoveryCAAlgo(keyType)
			if err != nil || pub.Type() != wantAlgo {
				t.Fatalf("unexpected CA algorithm: %q, %v", pub.Type(), err)
			}
			if info.Fingerprint != crypto.FingerprintSHA256(pub.Marshal()) {
				t.Fatal("fingerprint mismatch")
			}
			if _, err := cert.MintRecoveryUserCert(ca, "p384", "alice", "SHA256:wrong", time.Hour); err == nil {
				t.Fatal("wrong recovery CA fingerprint accepted")
			}
			for _, ttl := range []time.Duration{0, -time.Hour, 30 * time.Second, 13 * time.Hour, time.Minute + time.Millisecond} {
				if _, err := cert.MintRecoveryUserCert(ca, "p384", "alice", info.Fingerprint, ttl); err == nil {
					t.Fatalf("invalid lifetime %s accepted", ttl)
				}
			}
			minted, err := cert.MintRecoveryUserCert(ca, "p384", "alice", info.Fingerprint, time.Hour)
			if err != nil {
				t.Fatal(err)
			}
			defer clear(minted.PrivateEnvelope)
			defer clear(minted.PrivatePEM)
			parsed, err := crypto.VerifyCert(minted.CertBlob, pub.Marshal(), time.Now())
			if err != nil {
				t.Fatal(err)
			}
			if parsed.CertType != ssh.UserCert || parsed.KeyID != cert.RecoveryKeyID ||
				len(parsed.ValidPrincipals) != 1 || parsed.ValidPrincipals[0] != "alice" {
				t.Fatalf("unexpected certificate fields: %+v", parsed)
			}
			if len(parsed.Extensions) != 1 {
				t.Fatalf("unexpected extensions: %v", parsed.Extensions)
			}
			if _, ok := parsed.Extensions["permit-pty"]; !ok {
				t.Fatal("missing permit-pty")
			}
			if parsed.ValidBefore.Sub(parsed.ValidAfter) != time.Hour+cert.DefaultClockSkew {
				t.Fatal("unexpected validity window")
			}
			if _, err := crypto.VerifyCert(minted.CertBlob, pub.Marshal(), parsed.ValidBefore); err == nil {
				t.Fatal("expired certificate accepted")
			}
			if bytes.Equal(parsed.SubjectPubBlob, pub.Marshal()) {
				t.Fatal("CA used as the login key")
			}
			another, err := cert.MintRecoveryUserCert(ca, "p384", "alice", info.Fingerprint, time.Hour)
			if err != nil {
				t.Fatal(err)
			}
			defer clear(another.PrivateEnvelope)
			defer clear(another.PrivatePEM)
			if bytes.Equal(minted.PublicBlob, another.PublicBlob) {
				t.Fatal("recovery mint reused a previous subject key")
			}
			if _, err := cert.GenerateRecoveryCA(path, keyType, "alice", pass); err == nil {
				t.Fatal("overwrote an existing CA")
			}
			after, err := os.ReadFile(path)
			if err != nil || !bytes.Equal(after, pem) {
				t.Fatalf("existing CA changed: %v", err)
			}
			clear(after)
		})
	}
}

func TestRecoveryRejectsUnsafeEnrollment(t *testing.T) {
	for _, raw := range []string{"", "alice,", "alice,,bob", "*", "!alice", "alice\nroot", `alice" restrict`} {
		if _, err := cert.RecoveryPrincipals(raw); err == nil {
			t.Errorf("accepted principal list %q", raw)
		}
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "ca")
	pass := []byte("test-only passphrase")
	if _, err := cert.GenerateRecoveryCA(path, "p384", "alice", nil); err == nil {
		t.Fatal("accepted empty passphrase")
	}
	if err := os.WriteFile(path+".pub", []byte("existing"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := cert.GenerateRecoveryCA(path, "p384", "alice", pass); err == nil {
		t.Fatal("overwrote an existing public key")
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("failed generation left a private key: %v", err)
	}
	b, err := os.ReadFile(path + ".pub")
	if err != nil || string(b) != "existing" {
		t.Fatalf("existing public key changed: %s, %v", b, err)
	}
	if _, err := cert.ReadRecoveryCA(strings.NewReader(strings.Repeat("x", 65537)), pass); err == nil {
		t.Fatal("accepted oversized key")
	}
}

// Existing Ed25519 backups must remain usable after removing this generation
// option. The user should never lose emergency access due to an upgrade.
func TestRecoveryLegacyEd25519(t *testing.T) {
	pass := []byte("legacy test passphrase")
	path := filepath.Join(t.TempDir(), "backup-ca")
	if _, err := cert.GenerateRecoveryCA(path, "ed25519", "alice", pass); err == nil {
		t.Fatal("new standalone Ed25519 CA accepted")
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("rejected CA generation created a file: %v", err)
	}
	kp, err := crypto.GenerateKey(crypto.AlgoEd25519)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(kp.PrivateEnvelope)
	pem, err := crypto.MarshalPrivateKeyPEMWithPassphrase(kp.Algorithm, kp.PrivateEnvelope, cert.RecoveryKeyID, pass)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(pem)
	ca, err := cert.ReadRecoveryCA(bytes.NewReader(pem), pass)
	if err != nil {
		t.Fatal(err)
	}
	minted, err := cert.MintRecoveryUserCert(ca, "ed25519", "alice", kp.Fingerprint, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(minted.PrivateEnvelope)
	defer clear(minted.PrivatePEM)
	if _, err := crypto.VerifyCert(minted.CertBlob, kp.PublicBlob, time.Now()); err != nil {
		t.Fatal(err)
	}
}

// Copyright 2027 Pocket Signer contributors
// SPDX-License-Identifier: Apache-2.0

package crypto

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/pem"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
)

// Independent bcrypt/AES-CTR fixture produced with Python bcrypt.kdf and
// cryptography's AES CTR; tests the OpenSSH key/IV and KDF encoding.
func TestRecoveryHybridBcryptCipherFixture(t *testing.T) {
	salt := make([]byte, 16)
	plain := make([]byte, 32)
	for i := range salt {
		salt[i] = byte(i)
	}
	for i := range plain {
		plain[i] = byte(i)
	}
	opts := ssh.Marshal(bcryptOptions{Salt: salt, Rounds: 32})
	pass := []byte("test-only-passphrase")
	buf := bytes.Clone(plain)
	if err := cryptCompositeSection(buf, opts, pass); err != nil {
		t.Fatal(err)
	}
	if got := hex.EncodeToString(buf); got != "5c1086a74c8acb0402c581d20409f920c04d98082f3b82f2feb8371159f6b130" {
		t.Fatalf("bcrypt/AES-CTR fixture mismatch: %s", got)
	}
	if err := cryptCompositeSection(buf, opts, pass); err != nil || !bytes.Equal(buf, plain) {
		t.Fatalf("decryption mismatch: %v", err)
	}
	for _, rounds := range []uint32{0, maxRecoveryBcryptRounds + 1} {
		opts := ssh.Marshal(bcryptOptions{Salt: salt, Rounds: rounds})
		if err := cryptCompositeSection(buf, opts, pass); err == nil {
			t.Fatalf("accepted invalid bcrypt rounds %d", rounds)
		}
	}
}

func TestRecoveryEncryptedHybridPrivateKey(t *testing.T) {
	for _, algo := range []string{AlgoMLDSA44Ed25519, AlgoMLDSA87P384} {
		t.Run(algo, func(t *testing.T) {
			kp, err := GenerateKey(algo)
			if err != nil {
				t.Fatal(err)
			}
			defer clear(kp.PrivateEnvelope)
			pass := []byte("test-only encrypted hybrid passphrase")
			encoded, err := MarshalPrivateKeyPEMWithPassphrase(algo, kp.PrivateEnvelope, "test", pass)
			if err != nil {
				t.Fatal(err)
			}
			defer clear(encoded)
			block, _ := pem.Decode(encoded)
			var outer openSSHPrivateKey
			if block == nil || !bytes.HasPrefix(block.Bytes, []byte(openSSHKeyMagic)) {
				t.Fatal("invalid OpenSSH container")
			}
			if err := ssh.Unmarshal(block.Bytes[len(openSSHKeyMagic):], &outer); err != nil {
				t.Fatal(err)
			}
			if outer.CipherName != "aes256-ctr" || outer.KdfName != "bcrypt" {
				t.Fatal("private key is not encrypted")
			}
			if _, err := ParseEncryptedPrivateKeyPEM(encoded, []byte("wrong")); err == nil {
				t.Fatal("wrong passphrase accepted")
			}
			raw, err := MarshalPrivateKeyPEM(algo, kp.PrivateEnvelope, "test")
			if err != nil {
				t.Fatal(err)
			}
			defer clear(raw)
			if _, err := ParseEncryptedPrivateKeyPEM(raw, pass); err == nil {
				t.Fatal("unencrypted key accepted")
			}
			signer, err := ParseEncryptedPrivateKeyPEM(encoded, pass)
			if err != nil {
				t.Fatal(err)
			}
			closer := signer.(io.Closer)
			defer closer.Close()
			if !bytes.Equal(signer.PublicKey().Marshal(), kp.PublicBlob) {
				t.Fatal("restored public key differs")
			}
			msg := []byte("test message")
			sig, err := signer.Sign(rand.Reader, msg)
			if err != nil {
				t.Fatal(err)
			}
			if err := VerifySignature(kp.PublicBlob, msg, sig); err != nil {
				t.Fatal(err)
			}

			// Tamper with the outer public key while preserving the encrypted
			// body: restoration must reject this key rather than signing.
			outer.PubKey[len(outer.PubKey)-1] ^= 1
			tampered := pem.EncodeToMemory(&pem.Block{
				Type:  "OPENSSH PRIVATE KEY",
				Bytes: append([]byte(openSSHKeyMagic), ssh.Marshal(outer)...),
			})
			if _, err := ParseEncryptedPrivateKeyPEM(tampered, pass); err == nil {
				t.Fatal("tampered public key accepted")
			}
			// The lifetime of the restored envelope is explicit.
			if err := closer.Close(); err != nil {
				t.Fatal(err)
			}
			if _, err := signer.Sign(rand.Reader, msg); err == nil {
				t.Fatal("closed signer still signs")
			}
		})
	}
}

// Check both directions with the real OpenSSH toolchain, when the particular
// hybrid algorithm is installed. Test passphrases are nonsecret fixtures.
func TestRecoveryHybridOpenSSHKeyInterop(t *testing.T) {
	sshBin, err := exec.LookPath("ssh")
	if err != nil {
		t.Skip("ssh not installed")
	}
	keygen, err := exec.LookPath("ssh-keygen")
	if err != nil {
		t.Skip("ssh-keygen not installed")
	}
	supported, err := exec.Command(sshBin, "-Q", "key").Output()
	if err != nil {
		t.Fatal(err)
	}
	for _, algo := range []string{AlgoMLDSA44Ed25519, AlgoMLDSA87P384} {
		t.Run(algo, func(t *testing.T) {
			if !strings.Contains("\n"+string(supported), "\n"+algo+"\n") {
				t.Skipf("OpenSSH does not support %s", algo)
			}
			const pass = "fixed-test-passphrase"
			dir := t.TempDir()
			kp, err := GenerateKey(algo)
			if err != nil {
				t.Fatal(err)
			}
			defer clear(kp.PrivateEnvelope)
			encoded, err := MarshalPrivateKeyPEMWithPassphrase(algo, kp.PrivateEnvelope, "test", []byte(pass))
			if err != nil {
				t.Fatal(err)
			}
			defer clear(encoded)
			path := filepath.Join(dir, "pocket-ca")
			if err := os.WriteFile(path, encoded, 0o600); err != nil {
				t.Fatal(err)
			}
			got, err := exec.Command(keygen, "-y", "-P", pass, "-f", path).CombinedOutput()
			if err != nil {
				t.Fatalf("OpenSSH could not restore Pocket Signer CA: %v: %s", err, got)
			}
			want, err := FormatAuthorizedKey(kp.PublicBlob, "test")
			if err != nil || strings.TrimSpace(string(got)) != want {
				t.Fatal("OpenSSH restored a different public key")
			}

			path = filepath.Join(dir, "openssh-ca")
			out, err := exec.Command(keygen, "-t", strings.TrimPrefix(algo, "ssh-"), "-N", pass, "-C", "test", "-f", path).CombinedOutput()
			if err != nil {
				t.Fatalf("OpenSSH keygen: %v: %s", err, out)
			}
			encoded, err = os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			defer clear(encoded)
			signer, err := ParseEncryptedPrivateKeyPEM(encoded, []byte(pass))
			if err != nil {
				t.Fatal(err)
			}
			defer signer.(io.Closer).Close()
			got, err = os.ReadFile(path + ".pub")
			if err != nil {
				t.Fatal(err)
			}
			want, err = FormatAuthorizedKey(signer.PublicKey().Marshal(), "test")
			if err != nil || strings.TrimSpace(string(got)) != want {
				t.Fatal("Pocket Signer restored a different OpenSSH public key")
			}
		})
	}
}

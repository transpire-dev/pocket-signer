// Copyright 2027 Gavin Carothers
// SPDX-License-Identifier: Apache-2.0

package crypto

import (
	"bytes"
	"crypto/sha512"
	"encoding/pem"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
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

func buildSSHSIGData(namespace, hashAlgo string, message []byte) []byte {
	h := sha512.Sum512(message)
	var b bytes.Buffer
	b.WriteString("SSHSIG")
	b.Write(ssh.Marshal(struct {
		Namespace string
		Reserved  string
		HashAlgo  string
		Hash      []byte
	}{
		Namespace: namespace,
		Reserved:  "",
		HashAlgo:  hashAlgo,
		Hash:      h[:],
	}))
	return b.Bytes()
}

func marshalSSHSIGArmored(pubBlob []byte, namespace, hashAlgo string, sig *ssh.Signature) []byte {
	var body bytes.Buffer
	body.WriteString("SSHSIG")
	body.Write(ssh.Marshal(struct {
		Version   uint32
		PubKey    []byte
		Namespace string
		Reserved  string
		HashAlgo  string
		Signature []byte
	}{
		Version:   1,
		PubKey:    pubBlob,
		Namespace: namespace,
		Reserved:  "",
		HashAlgo:  hashAlgo,
		Signature: ssh.Marshal(sig),
	}))
	return pem.EncodeToMemory(&pem.Block{
		Type:  "SSH SIGNATURE",
		Bytes: body.Bytes(),
	})
}

func TestOpenSSHInteropSSHSIGVerify(t *testing.T) {
	keygen := requireOpenSSH106(t)
	dir := t.TempDir()

	for _, algo := range []string{AlgoP384, AlgoP521, AlgoMLDSA44Ed25519, AlgoMLDSA87P384} {
		t.Run(algo, func(t *testing.T) {
			kp, err := GenerateKey(algo)
			if err != nil {
				t.Fatalf("GenerateKey: %v", err)
			}
			authLine, err := FormatAuthorizedKey(kp.PublicBlob, "")
			if err != nil {
				t.Fatalf("FormatAuthorizedKey: %v", err)
			}
			allowedSigners := filepath.Join(dir, algo+".allowed_signers")
			if err := os.WriteFile(allowedSigners, []byte("alice@example.test "+authLine+"\n"), 0o600); err != nil {
				t.Fatalf("write allowed_signers: %v", err)
			}

			msg := []byte("pocket-signer OpenSSH 10.6p2 SSHSIG interop test for " + algo + "\n")
			msgPath := filepath.Join(dir, algo+".msg")
			if err := os.WriteFile(msgPath, msg, 0o600); err != nil {
				t.Fatalf("write msg: %v", err)
			}

			const namespace = "git"
			toSign := buildSSHSIGData(namespace, "sha512", msg)
			sig, err := SignWithEnvelope(algo, kp.PrivateEnvelope, toSign)
			if err != nil {
				t.Fatalf("SignWithEnvelope: %v", err)
			}
			sigPath := filepath.Join(dir, algo+".sig")
			if err := os.WriteFile(sigPath, marshalSSHSIGArmored(kp.PublicBlob, namespace, "sha512", sig), 0o600); err != nil {
				t.Fatalf("write sig: %v", err)
			}

			cmd := exec.Command(keygen, "-Y", "verify", "-f", allowedSigners, "-I", "alice@example.test", "-n", namespace, "-s", sigPath)
			cmd.Stdin = bytes.NewReader(msg)
			out, err := cmd.CombinedOutput()
			if err != nil {
				t.Fatalf("ssh-keygen -Y verify failed for %s: %v\noutput: %s", algo, err, out)
			}
			if !strings.Contains(string(out), "Good \"git\" signature") {
				t.Fatalf("unexpected ssh-keygen -Y verify output for %s: %s", algo, out)
			}
		})
	}
}

func TestOpenSSHInteropCertInspect(t *testing.T) {
	keygen := requireOpenSSH106(t)
	dir := t.TempDir()
	now := time.Now().UTC().Truncate(time.Second)

	cases := []struct {
		name    string
		subAlgo string
		caAlgo  string
	}{
		{"mldsa_cert_by_mldsa_ca", AlgoMLDSA44Ed25519, AlgoMLDSA44Ed25519},
		{"p384_cert_by_mldsa_ca", AlgoP384, AlgoMLDSA44Ed25519},
		{"mldsa87_p384_cert_by_mldsa87_p384_ca", AlgoMLDSA87P384, AlgoMLDSA87P384},
		{"p384_cert_by_mldsa87_p384_ca", AlgoP384, AlgoMLDSA87P384},
		{"p521_cert_by_p384_ca", AlgoP521, AlgoP384},
		{"ed25519_cert_by_p521_ca", AlgoEd25519, AlgoP521},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ca, err := GenerateKey(tc.caAlgo)
			if err != nil {
				t.Fatalf("GenerateKey CA: %v", err)
			}
			sub, err := GenerateKey(tc.subAlgo)
			if err != nil {
				t.Fatalf("GenerateKey subject: %v", err)
			}
			keyID := "pocket-signer-" + tc.name
			params := CertParams{
				SubjectPubBlob:  sub.PublicBlob,
				CertType:        ssh.UserCert,
				Serial:          12345,
				KeyID:           keyID,
				ValidPrincipals: []string{"gavin", "builder"},
				ValidAfter:      now.Add(-5 * time.Minute),
				ValidBefore:     now.Add(12 * time.Hour),
				Extensions:      map[string]string{"permit-pty": ""},
				CAPubBlob:       ca.PublicBlob,
			}
			toSign, unsigned, err := BuildCertToSign(params)
			if err != nil {
				t.Fatalf("BuildCertToSign: %v", err)
			}
			sig, err := SignWithEnvelope(tc.caAlgo, ca.PrivateEnvelope, toSign)
			if err != nil {
				t.Fatalf("SignWithEnvelope: %v", err)
			}
			certBlob, err := FinalizeCert(unsigned, sig)
			if err != nil {
				t.Fatalf("FinalizeCert: %v", err)
			}
			certLine, err := FormatAuthorizedKey(certBlob, "")
			if err != nil {
				t.Fatalf("FormatAuthorizedKey: %v", err)
			}
			certPath := filepath.Join(dir, tc.name+"-cert.pub")
			if err := os.WriteFile(certPath, []byte(certLine+"\n"), 0o644); err != nil {
				t.Fatalf("write cert: %v", err)
			}

			out, err := exec.Command(keygen, "-L", "-f", certPath).CombinedOutput()
			if err != nil {
				t.Fatalf("ssh-keygen -L failed for %s: %v\noutput: %s", tc.name, err, out)
			}
			text := string(out)
			wantValid := "Valid: from " + params.ValidAfter.Local().Format("2006-01-02T15:04:05") + " to " + params.ValidBefore.Local().Format("2006-01-02T15:04:05")
			for _, want := range []string{
				"Key ID: \"" + keyID + "\"",
				"Serial: 12345",
				wantValid,
				"gavin",
				"builder",
				"permit-pty",
				ca.Fingerprint,
				"user certificate",
			} {
				if !strings.Contains(text, want) {
					t.Errorf("ssh-keygen -L output missing %q:\n%s", want, text)
				}
			}
		})
	}
}

func TestOpenSSHInteropMarshalPrivateKeyPEM(t *testing.T) {
	keygen := requireOpenSSH106(t)
	dir := t.TempDir()

	for _, algo := range []string{AlgoP384, AlgoP521, AlgoEd25519, AlgoMLDSA44Ed25519, AlgoMLDSA87P384} {
		t.Run(algo, func(t *testing.T) {
			kp, err := GenerateKey(algo)
			if err != nil {
				t.Fatalf("GenerateKey: %v", err)
			}
			pemBytes, err := MarshalPrivateKeyPEM(algo, kp.PrivateEnvelope, "ephemeral")
			if err != nil {
				t.Fatalf("MarshalPrivateKeyPEM: %v", err)
			}
			keyPath := filepath.Join(dir, "id_"+algo)
			if err := os.WriteFile(keyPath, pemBytes, 0o600); err != nil {
				t.Fatalf("write private key: %v", err)
			}
			out, err := exec.Command(keygen, "-y", "-f", keyPath).CombinedOutput()
			if err != nil {
				t.Fatalf("ssh-keygen -y failed for %s: %v\noutput: %s", algo, err, out)
			}
			wantLine, err := FormatAuthorizedKey(kp.PublicBlob, "ephemeral")
			if err != nil {
				t.Fatalf("FormatAuthorizedKey: %v", err)
			}
			gotLine := strings.TrimSpace(string(out))
			if gotLine != wantLine {
				t.Fatalf("ssh-keygen -y output mismatch for %s:\ngot:  %q\nwant: %q", algo, gotLine, wantLine)
			}
		})
	}
}

// Copyright 2027 Gavin Carothers
// SPDX-License-Identifier: Apache-2.0

package crypto

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/pem"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

func TestGenerateSignVerifyAllAlgorithms(t *testing.T) {
	algos := []struct {
		algo            string
		wantEnvelopeLen int
	}{
		{AlgoP384, 48},
		{AlgoP521, 66},
		{AlgoEd25519, 32},
		{AlgoMLDSA44Ed25519, 64},
		{AlgoMLDSA87P384, 80},
	}

	for _, tc := range algos {
		t.Run(tc.algo, func(t *testing.T) {
			kp, err := GenerateKey(tc.algo)
			if err != nil {
				t.Fatalf("GenerateKey(%q): %v", tc.algo, err)
			}
			if kp.Algorithm != tc.algo {
				t.Fatalf("Algorithm = %q, want %q", kp.Algorithm, tc.algo)
			}
			if len(kp.PrivateEnvelope) != tc.wantEnvelopeLen {
				t.Fatalf("len(PrivateEnvelope) = %d, want %d", len(kp.PrivateEnvelope), tc.wantEnvelopeLen)
			}
			if !strings.HasPrefix(kp.Fingerprint, "SHA256:") {
				t.Fatalf("Fingerprint %q missing SHA256: prefix", kp.Fingerprint)
			}
			if got := FingerprintSHA256(kp.PublicBlob); got != kp.Fingerprint {
				t.Fatalf("FingerprintSHA256 mismatch: got %q, want %q", got, kp.Fingerprint)
			}

			// Round-trip public derivation from envelope.
			envCopy := bytes.Clone(kp.PrivateEnvelope)
			pubBlob, fp, err := PublicKeyFromPrivateEnvelope(tc.algo, kp.PrivateEnvelope)
			if err != nil {
				t.Fatalf("PublicKeyFromPrivateEnvelope: %v", err)
			}
			if !bytes.Equal(pubBlob, kp.PublicBlob) {
				t.Fatalf("derived PublicBlob differs from generated PublicBlob")
			}
			if fp != kp.Fingerprint {
				t.Fatalf("derived fingerprint = %q, want %q", fp, kp.Fingerprint)
			}

			// Sign + verify.
			msg := []byte("pocket-signer unit test payload")
			sig, err := SignWithEnvelope(tc.algo, kp.PrivateEnvelope, msg)
			if err != nil {
				t.Fatalf("SignWithEnvelope: %v", err)
			}
			if sig.Format != tc.algo {
				t.Fatalf("sig.Format = %q, want %q", sig.Format, tc.algo)
			}
			if !bytes.Equal(kp.PrivateEnvelope, envCopy) {
				t.Fatalf("SignWithEnvelope mutated caller's PrivateEnvelope")
			}
			if err := VerifySignature(kp.PublicBlob, msg, sig); err != nil {
				t.Fatalf("VerifySignature valid message: %v", err)
			}

			// Tampered message rejected.
			tamperedMsg := bytes.Clone(msg)
			tamperedMsg[0] ^= 0xff
			if err := VerifySignature(kp.PublicBlob, tamperedMsg, sig); err == nil {
				t.Fatalf("VerifySignature accepted tampered message")
			}

			// Tampered signature rejected.
			tamperedSig := &ssh.Signature{
				Format: sig.Format,
				Blob:   bytes.Clone(sig.Blob),
				Rest:   bytes.Clone(sig.Rest),
			}
			tamperedSig.Blob[len(tamperedSig.Blob)-1] ^= 0x01
			if err := VerifySignature(kp.PublicBlob, msg, tamperedSig); err == nil {
				t.Fatalf("VerifySignature accepted tampered signature")
			}

			// Wrong key rejected.
			other, err := GenerateKey(tc.algo)
			if err != nil {
				t.Fatalf("GenerateKey(other): %v", err)
			}
			if err := VerifySignature(other.PublicBlob, msg, sig); err == nil {
				t.Fatalf("VerifySignature accepted signature from different key")
			}

			// ParsePublicKeyBlob round-trip.
			gotAlgo, gotFP, err := ParsePublicKeyBlob(kp.PublicBlob)
			if err != nil {
				t.Fatalf("ParsePublicKeyBlob: %v", err)
			}
			if gotAlgo != tc.algo || gotFP != kp.Fingerprint {
				t.Fatalf("ParsePublicKeyBlob = (%q, %q), want (%q, %q)", gotAlgo, gotFP, tc.algo, kp.Fingerprint)
			}

			// FormatAuthorizedKey.
			authLine, err := FormatAuthorizedKey(kp.PublicBlob, "test@phone")
			if err != nil {
				t.Fatalf("FormatAuthorizedKey: %v", err)
			}
			if !strings.HasPrefix(authLine, tc.algo+" ") || !strings.HasSuffix(authLine, " test@phone") {
				t.Fatalf("unexpected authorized_key line: %q", authLine)
			}

			// FormatAuthorizedKey without comment.
			noComment, err := FormatAuthorizedKey(kp.PublicBlob, "")
			if err != nil {
				t.Fatalf("FormatAuthorizedKey no comment: %v", err)
			}
			if strings.Contains(noComment, "  ") || strings.HasSuffix(noComment, " ") || strings.HasSuffix(noComment, "\n") {
				t.Fatalf("unexpected whitespace in authorized_key line: %q", noComment)
			}

			// MarshalPrivateKeyPEM produces valid OPENSSH PRIVATE KEY block.
			pemBytes, err := MarshalPrivateKeyPEM(tc.algo, kp.PrivateEnvelope, "test@phone")
			if err != nil {
				t.Fatalf("MarshalPrivateKeyPEM: %v", err)
			}
			block, rest := pem.Decode(pemBytes)
			if block == nil || len(rest) != 0 {
				t.Fatalf("MarshalPrivateKeyPEM did not produce a single clean PEM block")
			}
			if block.Type != "OPENSSH PRIVATE KEY" {
				t.Fatalf("PEM type = %q, want OPENSSH PRIVATE KEY", block.Type)
			}
			if !bytes.HasPrefix(block.Bytes, []byte("openssh-key-v1\x00")) {
				t.Fatalf("PEM payload missing openssh-key-v1 magic")
			}
		})
	}
}

func TestInvalidAlgorithmAndEnvelopeSizes(t *testing.T) {
	if _, err := GenerateKey("ssh-dss"); err == nil {
		t.Fatalf("expected error for unsupported algorithm")
	}

	cases := []struct {
		algo string
		bad  []byte
	}{
		{AlgoP384, make([]byte, 47)},
		{AlgoP384, make([]byte, 49)},
		{AlgoP384, make([]byte, 48)}, // zero scalar invalid
		{AlgoP521, make([]byte, 65)},
		{AlgoP521, make([]byte, 67)},
		{AlgoP521, make([]byte, 66)}, // zero scalar invalid
		{AlgoEd25519, make([]byte, 31)},
		{AlgoEd25519, make([]byte, 64)},
		{AlgoMLDSA44Ed25519, make([]byte, 32)},
		{AlgoMLDSA44Ed25519, make([]byte, 63)},
		{AlgoMLDSA44Ed25519, make([]byte, 65)},
		{AlgoMLDSA87P384, make([]byte, 64)},
		{AlgoMLDSA87P384, make([]byte, 79)},
		{AlgoMLDSA87P384, make([]byte, 80)}, // zero P-384 scalar invalid
		{AlgoMLDSA87P384, make([]byte, 81)},
		{"unknown-algo", make([]byte, 32)},
	}
	for _, tc := range cases {
		if _, _, err := PublicKeyFromPrivateEnvelope(tc.algo, tc.bad); err == nil {
			t.Errorf("PublicKeyFromPrivateEnvelope(%q, len=%d) succeeded, want error", tc.algo, len(tc.bad))
		}
		if _, err := SignWithEnvelope(tc.algo, tc.bad, []byte("hi")); err == nil {
			t.Errorf("SignWithEnvelope(%q, len=%d) succeeded, want error", tc.algo, len(tc.bad))
		}
		if _, err := MarshalPrivateKeyPEM(tc.algo, tc.bad, "c"); err == nil {
			t.Errorf("MarshalPrivateKeyPEM(%q, len=%d) succeeded, want error", tc.algo, len(tc.bad))
		}
	}
}

func TestECDSAScalarRangeRejected(t *testing.T) {
	// Scalar equal to curve order N must be rejected.
	p384N := elliptic.P384().Params().N.FillBytes(make([]byte, 48))
	if _, _, err := PublicKeyFromPrivateEnvelope(AlgoP384, p384N); err == nil {
		t.Errorf("P-384 accepted scalar == N")
	}
	p521N := elliptic.P521().Params().N.FillBytes(make([]byte, 66))
	if _, _, err := PublicKeyFromPrivateEnvelope(AlgoP521, p521N); err == nil {
		t.Errorf("P-521 accepted scalar == N")
	}
}

func TestParsePublicKeyBlobStandardLegacyKeys(t *testing.T) {
	// P-256 (legacy allmyram owner key).
	p256, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate P-256: %v", err)
	}
	sshP256, err := ssh.NewPublicKey(&p256.PublicKey)
	if err != nil {
		t.Fatalf("ssh.NewPublicKey P-256: %v", err)
	}
	algo, fp, err := ParsePublicKeyBlob(sshP256.Marshal())
	if err != nil {
		t.Fatalf("ParsePublicKeyBlob P-256: %v", err)
	}
	if algo != ssh.KeyAlgoECDSA256 || fp != ssh.FingerprintSHA256(sshP256) {
		t.Fatalf("P-256 got (%q, %q), want (%q, %q)", algo, fp, ssh.KeyAlgoECDSA256, ssh.FingerprintSHA256(sshP256))
	}

	// RSA.
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate RSA: %v", err)
	}
	sshRSA, err := ssh.NewPublicKey(&rsaKey.PublicKey)
	if err != nil {
		t.Fatalf("ssh.NewPublicKey RSA: %v", err)
	}
	algo, fp, err = ParsePublicKeyBlob(sshRSA.Marshal())
	if err != nil {
		t.Fatalf("ParsePublicKeyBlob RSA: %v", err)
	}
	if algo != ssh.KeyAlgoRSA || fp != ssh.FingerprintSHA256(sshRSA) {
		t.Fatalf("RSA got (%q, %q), want (%q, %q)", algo, fp, ssh.KeyAlgoRSA, ssh.FingerprintSHA256(sshRSA))
	}

	// Malformed blob rejected.
	if _, _, err := ParsePublicKeyBlob([]byte("garbage")); err == nil {
		t.Fatalf("expected error for malformed blob")
	}
	// Trailing bytes rejected.
	withTrailing := append(bytes.Clone(sshP256.Marshal()), 0x00)
	if _, _, err := ParsePublicKeyBlob(withTrailing); err == nil {
		t.Fatalf("expected error for trailing bytes")
	}
}

func TestVerifySignatureRejectsCertsAndTrailingSigRest(t *testing.T) {
	ca, err := GenerateKey(AlgoP384)
	if err != nil {
		t.Fatalf("GenerateKey CA: %v", err)
	}
	now := time.Unix(1798600000, 0).UTC()
	msg := []byte("sig validation payload")

	for _, subAlgo := range []string{AlgoP384, AlgoP521, AlgoEd25519, AlgoMLDSA44Ed25519, AlgoMLDSA87P384} {
		t.Run(subAlgo, func(t *testing.T) {
			sub, err := GenerateKey(subAlgo)
			if err != nil {
				t.Fatalf("GenerateKey %s: %v", subAlgo, err)
			}
			sig, err := SignWithEnvelope(subAlgo, sub.PrivateEnvelope, msg)
			if err != nil {
				t.Fatalf("SignWithEnvelope: %v", err)
			}

			// Trailing bytes in sig.Rest must be rejected for every algorithm.
			withRest := &ssh.Signature{
				Format: sig.Format,
				Blob:   bytes.Clone(sig.Blob),
				Rest:   []byte{0xde, 0xad},
			}
			if err := VerifySignature(sub.PublicBlob, msg, withRest); err == nil {
				t.Errorf("VerifySignature accepted non-empty sig.Rest for %s", subAlgo)
			}

			// Certificate blobs must be rejected uniformly by VerifySignature.
			toSign, unsigned, err := BuildCertToSign(CertParams{
				SubjectPubBlob:  sub.PublicBlob,
				CertType:        ssh.UserCert,
				Serial:          1,
				KeyID:           "k",
				ValidPrincipals: []string{"u"},
				ValidAfter:      now,
				ValidBefore:     now.Add(time.Hour),
				CAPubBlob:       ca.PublicBlob,
			})
			if err != nil {
				t.Fatalf("BuildCertToSign: %v", err)
			}
			caSig, err := SignWithEnvelope(ca.Algorithm, ca.PrivateEnvelope, toSign)
			if err != nil {
				t.Fatalf("SignWithEnvelope CA: %v", err)
			}
			certBlob, err := FinalizeCert(unsigned, caSig)
			if err != nil {
				t.Fatalf("FinalizeCert: %v", err)
			}
			if err := VerifySignature(certBlob, msg, sig); err == nil {
				t.Errorf("VerifySignature accepted certificate blob for %s", subAlgo)
			}
		})
	}
}

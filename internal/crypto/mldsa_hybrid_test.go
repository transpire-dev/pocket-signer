// Copyright 2027 Gavin Carothers
// SPDX-License-Identifier: Apache-2.0

package crypto

import (
	"bytes"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/sha512"
	"testing"

	"golang.org/x/crypto/ssh"
)

func TestMLDSA44Ed25519ExactWireSizes(t *testing.T) {
	kp, err := GenerateKey(AlgoMLDSA44Ed25519)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	if len(kp.PublicBlob) != 1371 {
		t.Fatalf("len(PublicBlob) = %d, want 1371", len(kp.PublicBlob))
	}
	if len(kp.PrivateEnvelope) != 64 {
		t.Fatalf("len(PrivateEnvelope) = %d, want 64", len(kp.PrivateEnvelope))
	}

	msg := []byte("composite signature exact wire size check")
	sig, err := SignWithEnvelope(AlgoMLDSA44Ed25519, kp.PrivateEnvelope, msg)
	if err != nil {
		t.Fatalf("SignWithEnvelope: %v", err)
	}
	wireSig := ssh.Marshal(sig)
	if len(wireSig) != 2511 {
		t.Fatalf("len(ssh.Marshal(sig)) = %d, want 2511", len(wireSig))
	}
	if len(sig.Blob) != 2484 {
		t.Fatalf("len(sig.Blob) = %d, want 2484 (2420 + 64)", len(sig.Blob))
	}
}

func TestMLDSA44Ed25519CompositeDomainSeparation(t *testing.T) {
	kp, err := GenerateKey(AlgoMLDSA44Ed25519)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	msg := []byte("domain separation test")
	sig, err := SignWithEnvelope(AlgoMLDSA44Ed25519, kp.PrivateEnvelope, msg)
	if err != nil {
		t.Fatalf("SignWithEnvelope: %v", err)
	}

	// Independently reconstruct M' and verify both halves directly.
	var wirePub struct {
		Algo string
		Key  []byte
	}
	if err := ssh.Unmarshal(kp.PublicBlob, &wirePub); err != nil {
		t.Fatalf("unmarshal public blob: %v", err)
	}
	if wirePub.Algo != AlgoMLDSA44Ed25519 || len(wirePub.Key) != 1312+32 {
		t.Fatalf("unexpected public blob structure: algo=%q len=%d", wirePub.Algo, len(wirePub.Key))
	}
	mldsaPK, err := mldsa.NewPublicKey(mldsa.MLDSA44(), wirePub.Key[:1312])
	if err != nil {
		t.Fatalf("mldsa.NewPublicKey: %v", err)
	}
	edPK := ed25519.PublicKey(wirePub.Key[1312:])

	digest := sha512.Sum512(msg)
	mPrime := make([]byte, 0, 32+30+1+64)
	mPrime = append(mPrime, "CompositeAlgorithmSignatures2025"...)
	mPrime = append(mPrime, "COMPSIG-MLDSA44-Ed25519-SHA512"...)
	mPrime = append(mPrime, 0x00)
	mPrime = append(mPrime, digest[:]...)

	if err := mldsa.Verify(mldsaPK, mPrime, sig.Blob[:2420], &mldsa.Options{Context: "COMPSIG-MLDSA44-Ed25519-SHA512"}); err != nil {
		t.Fatalf("independent ML-DSA-44 verification failed: %v", err)
	}
	if !ed25519.Verify(edPK, mPrime, sig.Blob[2420:]) {
		t.Fatalf("independent Ed25519 verification failed")
	}

	// Both halves must be checked: flipping a byte in ML-DSA half OR Ed25519 half must fail.
	badMLDSA := &ssh.Signature{Format: sig.Format, Blob: bytes.Clone(sig.Blob)}
	badMLDSA.Blob[0] ^= 0x01
	if err := VerifySignature(kp.PublicBlob, msg, badMLDSA); err == nil {
		t.Fatalf("VerifySignature accepted corrupted ML-DSA-44 signature half")
	}
	badEd := &ssh.Signature{Format: sig.Format, Blob: bytes.Clone(sig.Blob)}
	badEd.Blob[2420] ^= 0x01
	if err := VerifySignature(kp.PublicBlob, msg, badEd); err == nil {
		t.Fatalf("VerifySignature accepted corrupted Ed25519 signature half")
	}
}

func TestMLDSA44Ed25519RejectsMalformedWireBlobs(t *testing.T) {
	kp, err := GenerateKey(AlgoMLDSA44Ed25519)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	msg := []byte("malformed check")
	sig, err := SignWithEnvelope(AlgoMLDSA44Ed25519, kp.PrivateEnvelope, msg)
	if err != nil {
		t.Fatalf("SignWithEnvelope: %v", err)
	}

	// Wrong signature format.
	wrongFmt := &ssh.Signature{Format: AlgoEd25519, Blob: sig.Blob}
	if err := VerifySignature(kp.PublicBlob, msg, wrongFmt); err == nil {
		t.Fatalf("accepted mismatched signature format")
	}
	// Trailing bytes in public key blob.
	trailingPub := append(bytes.Clone(kp.PublicBlob), 0x00)
	if _, _, err := ParsePublicKeyBlob(trailingPub); err == nil {
		t.Fatalf("accepted public blob with trailing bytes")
	}
	if err := VerifySignature(trailingPub, msg, sig); err == nil {
		t.Fatalf("VerifySignature accepted public blob with trailing bytes")
	}
	// Short inner public key.
	shortPub := ssh.Marshal(struct {
		Algo string
		Key  []byte
	}{AlgoMLDSA44Ed25519, make([]byte, 1343)})
	if _, _, err := ParsePublicKeyBlob(shortPub); err == nil {
		t.Fatalf("accepted truncated hybrid public blob")
	}
}

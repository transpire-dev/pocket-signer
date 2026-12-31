// Copyright 2027 Gavin Carothers
// SPDX-License-Identifier: Apache-2.0

package crypto

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/sha512"
	"encoding/binary"
	"encoding/pem"
	"math/big"
	"testing"

	"golang.org/x/crypto/ssh"
)

func TestMLDSA87P384ExactWireSizes(t *testing.T) {
	kp, err := GenerateKey(AlgoMLDSA87P384)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	if len(kp.PublicBlob) != 2717 {
		t.Fatalf("len(PublicBlob) = %d, want 2717", len(kp.PublicBlob))
	}
	if len(kp.PrivateEnvelope) != 80 {
		t.Fatalf("len(PrivateEnvelope) = %d, want 80", len(kp.PrivateEnvelope))
	}

	var wirePub struct {
		Algo string
		Key  []byte
	}
	if err := ssh.Unmarshal(kp.PublicBlob, &wirePub); err != nil {
		t.Fatalf("unmarshal public blob: %v", err)
	}
	if wirePub.Algo != AlgoMLDSA87P384 {
		t.Fatalf("wirePub.Algo = %q, want %q", wirePub.Algo, AlgoMLDSA87P384)
	}
	if len(wirePub.Key) != 2693 {
		t.Fatalf("len(wirePub.Key) = %d, want 2693", len(wirePub.Key))
	}
	// Trailing bytes of inner pk_blob must be string(sec1_uncompressed_97bytes): 4 + 97 = 101 bytes.
	if got := binary.BigEndian.Uint32(wirePub.Key[2592:2596]); got != 97 {
		t.Fatalf("P-384 SEC1 length prefix = %d, want 97", got)
	}
	if wirePub.Key[2596] != 0x04 {
		t.Fatalf("P-384 SEC1 prefix byte = 0x%02x, want 0x04", wirePub.Key[2596])
	}

	msg := []byte("composite mldsa87-p384 exact wire size check")
	sig, err := SignWithEnvelope(AlgoMLDSA87P384, kp.PrivateEnvelope, msg)
	if err != nil {
		t.Fatalf("SignWithEnvelope: %v", err)
	}
	if sig.Format != AlgoMLDSA87P384 {
		t.Fatalf("sig.Format = %q, want %q", sig.Format, AlgoMLDSA87P384)
	}
	if len(sig.Blob) <= 4627 {
		t.Fatalf("len(sig.Blob) = %d, want > 4627", len(sig.Blob))
	}
}

func TestMLDSA87P384CompositeDomainSeparation(t *testing.T) {
	kp, err := GenerateKey(AlgoMLDSA87P384)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	msg := []byte("mldsa87-p384 domain separation test")
	sig, err := SignWithEnvelope(AlgoMLDSA87P384, kp.PrivateEnvelope, msg)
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
	mldsaPK, err := mldsa.NewPublicKey(mldsa.MLDSA87(), wirePub.Key[:2592])
	if err != nil {
		t.Fatalf("mldsa.NewPublicKey: %v", err)
	}
	ecPK, err := ecdsa.ParseUncompressedPublicKey(elliptic.P384(), wirePub.Key[2596:2693])
	if err != nil {
		t.Fatalf("ecdsa.ParseUncompressedPublicKey: %v", err)
	}

	digest512 := sha512.Sum512(msg)
	const label = "COMPSIG-MLDSA87-ECDSA-P384-SHA512"
	mPrime := make([]byte, 0, 32+len(label)+1+64)
	mPrime = append(mPrime, "CompositeAlgorithmSignatures2025"...)
	mPrime = append(mPrime, label...)
	mPrime = append(mPrime, 0x00)
	mPrime = append(mPrime, digest512[:]...)
	if len(mPrime) != 130 {
		t.Fatalf("len(M') = %d, want 130", len(mPrime))
	}

	if err := mldsa.Verify(mldsaPK, mPrime, sig.Blob[:4627], &mldsa.Options{Context: label}); err != nil {
		t.Fatalf("independent ML-DSA-87 verification failed: %v", err)
	}

	// Decode r and s consecutive SSH mpints directly after mldsa87_sig.
	rest := sig.Blob[4627:]
	rLen := binary.BigEndian.Uint32(rest[:4])
	rBytes := rest[4 : 4+rLen]
	rest = rest[4+rLen:]
	sLen := binary.BigEndian.Uint32(rest[:4])
	sBytes := rest[4 : 4+sLen]
	rest = rest[4+sLen:]
	if len(rest) != 0 {
		t.Fatalf("unexpected trailing bytes after s: %d", len(rest))
	}
	r := new(big.Int).SetBytes(rBytes)
	s := new(big.Int).SetBytes(sBytes)

	// ECDSA P-384 half MUST verify against SHA-384(M'), NOT SHA-512(M').
	digest384 := sha512.Sum384(mPrime)
	if !ecdsa.Verify(ecPK, digest384[:], r, s) {
		t.Fatalf("independent ECDSA P-384 verification over SHA-384(M') failed")
	}
	// Sanity: SHA-512(M') must NOT verify.
	wrongDigest := sha512.Sum512(mPrime)
	if ecdsa.Verify(ecPK, wrongDigest[:], r, s) {
		t.Fatalf("ECDSA P-384 unexpectedly verified against SHA-512(M')")
	}

	// Both halves must be checked: flipping a byte in ML-DSA half OR ECDSA half must fail.
	badMLDSA := &ssh.Signature{Format: sig.Format, Blob: bytes.Clone(sig.Blob)}
	badMLDSA.Blob[0] ^= 0x01
	if err := VerifySignature(kp.PublicBlob, msg, badMLDSA); err == nil {
		t.Fatalf("VerifySignature accepted corrupted ML-DSA-87 signature half")
	}
	badEC := &ssh.Signature{Format: sig.Format, Blob: bytes.Clone(sig.Blob)}
	badEC.Blob[len(badEC.Blob)-1] ^= 0x01
	if err := VerifySignature(kp.PublicBlob, msg, badEC); err == nil {
		t.Fatalf("VerifySignature accepted corrupted ECDSA P-384 signature half")
	}
}

func TestMLDSA87P384RejectsMalformedWireBlobs(t *testing.T) {
	kp, err := GenerateKey(AlgoMLDSA87P384)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	msg := []byte("malformed check")
	sig, err := SignWithEnvelope(AlgoMLDSA87P384, kp.PrivateEnvelope, msg)
	if err != nil {
		t.Fatalf("SignWithEnvelope: %v", err)
	}

	// Wrong signature format.
	wrongFmt := &ssh.Signature{Format: AlgoP384, Blob: sig.Blob}
	if err := VerifySignature(kp.PublicBlob, msg, wrongFmt); err == nil {
		t.Fatalf("accepted mismatched signature format")
	}

	// Non-empty sig.Rest.
	withRest := &ssh.Signature{Format: sig.Format, Blob: bytes.Clone(sig.Blob), Rest: []byte{0x00}}
	if err := VerifySignature(kp.PublicBlob, msg, withRest); err == nil {
		t.Fatalf("accepted signature with non-empty sig.Rest")
	}

	// Trailing bytes after mpint(s) inside sig_inner.
	trailingSigInner := &ssh.Signature{Format: sig.Format, Blob: append(bytes.Clone(sig.Blob), 0x00)}
	if err := VerifySignature(kp.PublicBlob, msg, trailingSigInner); err == nil {
		t.Fatalf("accepted sig_inner with trailing byte after mpint(s)")
	}

	// Truncated sig_inner.
	shortSig := &ssh.Signature{Format: sig.Format, Blob: bytes.Clone(sig.Blob[:len(sig.Blob)-1])}
	if err := VerifySignature(kp.PublicBlob, msg, shortSig); err == nil {
		t.Fatalf("accepted truncated sig_inner")
	}
	tooShortSig := &ssh.Signature{Format: sig.Format, Blob: make([]byte, 4627)}
	if err := VerifySignature(kp.PublicBlob, msg, tooShortSig); err == nil {
		t.Fatalf("accepted sig_inner missing mpints")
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
	}{AlgoMLDSA87P384, make([]byte, 2692)})
	if _, _, err := ParsePublicKeyBlob(shortPub); err == nil {
		t.Fatalf("accepted truncated hybrid public blob")
	}

	// Wrong SEC1 length prefix inside inner public key.
	var wirePub struct {
		Algo string
		Key  []byte
	}
	if err := ssh.Unmarshal(kp.PublicBlob, &wirePub); err != nil {
		t.Fatalf("unmarshal public blob: %v", err)
	}
	badLenInner := bytes.Clone(wirePub.Key)
	binary.BigEndian.PutUint32(badLenInner[2592:2596], 96)
	badLenPub := ssh.Marshal(struct {
		Algo string
		Key  []byte
	}{AlgoMLDSA87P384, badLenInner})
	if _, _, err := ParsePublicKeyBlob(badLenPub); err == nil {
		t.Fatalf("accepted inner public blob with wrong P-384 length prefix")
	}

	// Invalid P-384 curve point (corrupted Y coordinate).
	badPointInner := bytes.Clone(wirePub.Key)
	badPointInner[len(badPointInner)-1] ^= 0x01
	badPointPub := ssh.Marshal(struct {
		Algo string
		Key  []byte
	}{AlgoMLDSA87P384, badPointInner})
	if _, _, err := ParsePublicKeyBlob(badPointPub); err == nil {
		t.Fatalf("accepted inner public blob with off-curve P-384 point")
	}

	// Invalid negative and non-minimal mpint encodings in signature.
	mldsaSig := bytes.Clone(sig.Blob[:4627])
	negR := make([]byte, 0, 4627+10)
	negR = append(negR, mldsaSig...)
	negR = append(negR, 0, 0, 0, 1, 0x80) // negative r
	negR = append(negR, 0, 0, 0, 1, 0x01) // valid s
	if err := VerifySignature(kp.PublicBlob, msg, &ssh.Signature{Format: AlgoMLDSA87P384, Blob: negR}); err == nil {
		t.Fatalf("accepted negative mpint r in signature")
	}

	nonMinimalR := make([]byte, 0, 4627+12)
	nonMinimalR = append(nonMinimalR, mldsaSig...)
	nonMinimalR = append(nonMinimalR, 0, 0, 0, 2, 0x00, 0x01) // non-minimal leading zero
	nonMinimalR = append(nonMinimalR, 0, 0, 0, 1, 0x01)
	if err := VerifySignature(kp.PublicBlob, msg, &ssh.Signature{Format: AlgoMLDSA87P384, Blob: nonMinimalR}); err == nil {
		t.Fatalf("accepted non-minimal mpint r in signature")
	}

	// Zero mpint r/s.
	zeroR := make([]byte, 0, 4627+9)
	zeroR = append(zeroR, mldsaSig...)
	zeroR = append(zeroR, 0, 0, 0, 0)       // r = 0
	zeroR = append(zeroR, 0, 0, 0, 1, 0x01) // s = 1
	if err := VerifySignature(kp.PublicBlob, msg, &ssh.Signature{Format: AlgoMLDSA87P384, Blob: zeroR}); err == nil {
		t.Fatalf("accepted zero mpint r in signature")
	}
}

func TestMLDSA87P384MPIntMinimalEncoding(t *testing.T) {
	cases := []struct {
		name string
		in   *big.Int
		want []byte
	}{
		{"small positive", big.NewInt(1), []byte{0, 0, 0, 1, 0x01}},
		{"msb clear", big.NewInt(0x7f), []byte{0, 0, 0, 1, 0x7f}},
		{"msb set gets leading zero", big.NewInt(0x80), []byte{0, 0, 0, 2, 0x00, 0x80}},
		{"multi byte msb set", new(big.Int).SetBytes([]byte{0xff, 0x01}), []byte{0, 0, 0, 3, 0x00, 0xff, 0x01}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := appendSSHMPInt(nil, tc.in.Bytes())
			if !bytes.Equal(got, tc.want) {
				t.Fatalf("appendSSHMPInt(%x) = %x, want %x", tc.in, got, tc.want)
			}
			val, rest, err := readSSHMPIntPositive(got)
			if err != nil {
				t.Fatalf("readSSHMPIntPositive: %v", err)
			}
			if len(rest) != 0 {
				t.Fatalf("unexpected rest: %x", rest)
			}
			if val.Cmp(tc.in) != 0 {
				t.Fatalf("round-trip got %x, want %x", val, tc.in)
			}
		})
	}

	// Private key envelope with MSB-set P-384 scalar must encode as 49-byte signed mpint (leading 0x00).
	kp, err := GenerateKey(AlgoMLDSA87P384)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	msbEnv := bytes.Clone(kp.PrivateEnvelope)
	clear(msbEnv[mldsa87SeedSize:])
	msbEnv[mldsa87SeedSize] = 0x80
	msbEnv[len(msbEnv)-1] = 0x01
	pemBytes, err := MarshalPrivateKeyPEM(AlgoMLDSA87P384, msbEnv, "roundtrip")
	if err != nil {
		t.Fatalf("MarshalPrivateKeyPEM: %v", err)
	}
	block, _ := pem.Decode(pemBytes)
	if block == nil {
		t.Fatal("failed to decode PEM block")
	}
	var outer struct {
		CipherName string
		KdfName    string
		KdfOpts    string
		NumKeys    uint32
		PubKey     []byte
		PrivBlock  []byte
	}
	if !bytes.HasPrefix(block.Bytes, []byte("openssh-key-v1\x00")) {
		t.Fatal("missing openssh-key-v1 magic")
	}
	if err := ssh.Unmarshal(block.Bytes[len("openssh-key-v1\x00"):], &outer); err != nil {
		t.Fatalf("unmarshal outer PEM: %v", err)
	}
	var priv struct {
		Check1  uint32
		Check2  uint32
		KeyType string
		Pub     []byte
		Priv    []byte
		Comment string
		Rest    []byte `ssh:"rest"`
	}
	if err := ssh.Unmarshal(outer.PrivBlock, &priv); err != nil {
		t.Fatalf("unmarshal priv block: %v", err)
	}
	if priv.Check1 != priv.Check2 || priv.KeyType != AlgoMLDSA87P384 || len(priv.Pub) != 2693 {
		t.Fatalf("unexpected priv section header: check1=%x check2=%x type=%q pubLen=%d", priv.Check1, priv.Check2, priv.KeyType, len(priv.Pub))
	}
	if len(priv.Priv) != 32+4+49 {
		t.Fatalf("len(sk_blob) = %d, want %d", len(priv.Priv), 32+4+49)
	}
	if gotLen := binary.BigEndian.Uint32(priv.Priv[32:36]); gotLen != 49 {
		t.Fatalf("mpint(d) length = %d, want 49", gotLen)
	}
	if priv.Priv[36] != 0x00 || priv.Priv[37] != 0x80 || priv.Priv[84] != 0x01 {
		t.Fatalf("unexpected mpint(d) bytes: %x...%x", priv.Priv[36:39], priv.Priv[83:])
	}
	for i, b := range priv.Rest {
		if b != byte(i+1) {
			t.Fatalf("bad padding byte at %d: got %d, want %d", i, b, i+1)
		}
	}
}

// Copyright 2027 Gavin Carothers
// SPDX-License-Identifier: Apache-2.0

package crypto

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha512"
	"math/big"
	"testing"

	"golang.org/x/crypto/ssh"
)

func padScalar(v *big.Int, size int) []byte {
	out := make([]byte, size)
	v.FillBytes(out)
	return out
}

func TestBuildPublicKeyBlobAndAssembleSwiftSignature(t *testing.T) {
	msg := []byte("pocket-signer swift bridge test payload")

	t.Run("p384_der_and_raw", func(t *testing.T) {
		priv, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
		if err != nil {
			t.Fatalf("GenerateKey P-384: %v", err)
		}
		sec1, err := priv.PublicKey.Bytes()
		if err != nil {
			t.Fatalf("PublicKey.Bytes: %v", err)
		}

		pubBlob, fp, err := BuildPublicKeyBlob(AlgoP384, sec1, nil)
		if err != nil {
			t.Fatalf("BuildPublicKeyBlob(P384): %v", err)
		}
		wantPub, err := ssh.NewPublicKey(&priv.PublicKey)
		if err != nil {
			t.Fatalf("ssh.NewPublicKey: %v", err)
		}
		if !bytes.Equal(pubBlob, wantPub.Marshal()) {
			t.Fatal("BuildPublicKeyBlob(P384) blob mismatch")
		}
		if fp != FingerprintSHA256(pubBlob) {
			t.Fatalf("fingerprint = %q, want %q", fp, FingerprintSHA256(pubBlob))
		}

		digest := sha512.Sum384(msg)

		// DER path (SecKeyCreateSignature X9.62)
		derSig, err := ecdsa.SignASN1(rand.Reader, priv, digest[:])
		if err != nil {
			t.Fatalf("SignASN1: %v", err)
		}
		sshSig, err := AssembleSwiftSignature(AlgoP384, derSig, nil, nil)
		if err != nil {
			t.Fatalf("AssembleSwiftSignature(DER): %v", err)
		}
		if err := VerifySignature(pubBlob, msg, sshSig); err != nil {
			t.Fatalf("VerifySignature(P384 DER): %v", err)
		}

		// Raw r||s path (CryptoKit rawRepresentation, 96 bytes)
		r, s, err := ecdsa.Sign(rand.Reader, priv, digest[:])
		if err != nil {
			t.Fatalf("ecdsa.Sign: %v", err)
		}
		rawRS := append(padScalar(r, p384ScalarSize), padScalar(s, p384ScalarSize)...)
		sshSigRaw, err := AssembleSwiftSignature(AlgoP384, nil, rawRS, nil)
		if err != nil {
			t.Fatalf("AssembleSwiftSignature(raw): %v", err)
		}
		if err := VerifySignature(pubBlob, msg, sshSigRaw); err != nil {
			t.Fatalf("VerifySignature(P384 raw): %v", err)
		}
	})

	t.Run("p521_der_and_raw", func(t *testing.T) {
		priv, err := ecdsa.GenerateKey(elliptic.P521(), rand.Reader)
		if err != nil {
			t.Fatalf("GenerateKey P-521: %v", err)
		}
		sec1, err := priv.PublicKey.Bytes()
		if err != nil {
			t.Fatalf("PublicKey.Bytes: %v", err)
		}

		pubBlob, fp, err := BuildPublicKeyBlob(AlgoP521, sec1, nil)
		if err != nil {
			t.Fatalf("BuildPublicKeyBlob(P521): %v", err)
		}
		wantPub, err := ssh.NewPublicKey(&priv.PublicKey)
		if err != nil {
			t.Fatalf("ssh.NewPublicKey: %v", err)
		}
		if !bytes.Equal(pubBlob, wantPub.Marshal()) {
			t.Fatal("BuildPublicKeyBlob(P521) blob mismatch")
		}
		if fp != FingerprintSHA256(pubBlob) {
			t.Fatalf("fingerprint = %q, want %q", fp, FingerprintSHA256(pubBlob))
		}

		digest := sha512.Sum512(msg)

		derSig, err := ecdsa.SignASN1(rand.Reader, priv, digest[:])
		if err != nil {
			t.Fatalf("SignASN1: %v", err)
		}
		sshSig, err := AssembleSwiftSignature(AlgoP521, derSig, nil, nil)
		if err != nil {
			t.Fatalf("AssembleSwiftSignature(DER): %v", err)
		}
		if err := VerifySignature(pubBlob, msg, sshSig); err != nil {
			t.Fatalf("VerifySignature(P521 DER): %v", err)
		}

		r, s, err := ecdsa.Sign(rand.Reader, priv, digest[:])
		if err != nil {
			t.Fatalf("ecdsa.Sign: %v", err)
		}
		rawRS := append(padScalar(r, p521ScalarSize), padScalar(s, p521ScalarSize)...)
		sshSigRaw, err := AssembleSwiftSignature(AlgoP521, nil, rawRS, nil)
		if err != nil {
			t.Fatalf("AssembleSwiftSignature(raw): %v", err)
		}
		if err := VerifySignature(pubBlob, msg, sshSigRaw); err != nil {
			t.Fatalf("VerifySignature(P521 raw): %v", err)
		}
	})

	t.Run("mldsa87_p384_der_and_raw", func(t *testing.T) {
		mldsaPriv, err := mldsa.GenerateKey(mldsa.MLDSA87())
		if err != nil {
			t.Fatalf("mldsa.GenerateKey: %v", err)
		}
		p384Priv, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
		if err != nil {
			t.Fatalf("ecdsa.GenerateKey: %v", err)
		}
		sec1, err := p384Priv.PublicKey.Bytes()
		if err != nil {
			t.Fatalf("PublicKey.Bytes: %v", err)
		}
		mldsaPK := mldsaPriv.PublicKey().Bytes()

		pubBlob, fp, err := BuildPublicKeyBlob(AlgoMLDSA87P384, sec1, mldsaPK)
		if err != nil {
			t.Fatalf("BuildPublicKeyBlob(MLDSA87P384): %v", err)
		}
		parsedAlgo, parsedFP, err := ParsePublicKeyBlob(pubBlob)
		if err != nil {
			t.Fatalf("ParsePublicKeyBlob: %v", err)
		}
		if parsedAlgo != AlgoMLDSA87P384 || parsedFP != fp {
			t.Fatalf("parsed = (%q, %q), want (%q, %q)", parsedAlgo, parsedFP, AlgoMLDSA87P384, fp)
		}

		mPrime := CompositeMLDSA87P384Representative(msg)
		mldsaSig, err := mldsaPriv.Sign(rand.Reader, mPrime, &mldsa.Options{Context: MLDSA87P384Context})
		if err != nil {
			t.Fatalf("mldsaPriv.Sign: %v", err)
		}
		digest384 := sha512.Sum384(mPrime)

		// DER ECDSA component
		derSig, err := ecdsa.SignASN1(rand.Reader, p384Priv, digest384[:])
		if err != nil {
			t.Fatalf("SignASN1: %v", err)
		}
		sshSigDER, err := AssembleSwiftSignature(AlgoMLDSA87P384, derSig, nil, mldsaSig)
		if err != nil {
			t.Fatalf("AssembleSwiftSignature(MLDSA87P384 DER): %v", err)
		}
		if err := VerifySignature(pubBlob, msg, sshSigDER); err != nil {
			t.Fatalf("VerifySignature(MLDSA87P384 DER): %v", err)
		}

		// Raw r||s ECDSA component
		r, s, err := ecdsa.Sign(rand.Reader, p384Priv, digest384[:])
		if err != nil {
			t.Fatalf("ecdsa.Sign: %v", err)
		}
		rawRS := append(padScalar(r, p384ScalarSize), padScalar(s, p384ScalarSize)...)
		sshSigRaw, err := AssembleSwiftSignature(AlgoMLDSA87P384, nil, rawRS, mldsaSig)
		if err != nil {
			t.Fatalf("AssembleSwiftSignature(MLDSA87P384 raw): %v", err)
		}
		if err := VerifySignature(pubBlob, msg, sshSigRaw); err != nil {
			t.Fatalf("VerifySignature(MLDSA87P384 raw): %v", err)
		}
	})
}

func TestBuildPublicKeyBlobRejectsInvalidInputs(t *testing.T) {
	p384Priv, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	validP384, _ := p384Priv.PublicKey.Bytes()

	mldsaPriv, err := mldsa.GenerateKey(mldsa.MLDSA87())
	if err != nil {
		t.Fatalf("mldsa.GenerateKey: %v", err)
	}
	validMLDSA := mldsaPriv.PublicKey().Bytes()

	cases := []struct {
		name      string
		algo      string
		ecdsaSEC1 []byte
		mldsa87PK []byte
	}{
		{"unsupported_algo", AlgoMLDSA44Ed25519, validP384, nil},
		{"p384_wrong_len", AlgoP384, validP384[:96], nil},
		{"p384_unexpected_mldsa", AlgoP384, validP384, validMLDSA},
		{"p384_off_curve", AlgoP384, append([]byte{0x04}, make([]byte, 96)...), nil},
		{"p521_wrong_len", AlgoP521, validP384, nil},
		{"p521_unexpected_mldsa", AlgoP521, make([]byte, 133), validMLDSA},
		{"mldsa87p384_missing_mldsa", AlgoMLDSA87P384, validP384, nil},
		{"mldsa87p384_short_mldsa", AlgoMLDSA87P384, validP384, validMLDSA[:100]},
		{"mldsa87p384_missing_p384", AlgoMLDSA87P384, nil, validMLDSA},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, _, err := BuildPublicKeyBlob(tc.algo, tc.ecdsaSEC1, tc.mldsa87PK); err == nil {
				t.Fatalf("BuildPublicKeyBlob(%s) succeeded, want error", tc.name)
			}
		})
	}
}

func TestAssembleSwiftSignatureRejectsInvalidInputs(t *testing.T) {
	p384Priv, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	digest := sha512.Sum384([]byte("x"))
	validDER, _ := ecdsa.SignASN1(rand.Reader, p384Priv, digest[:])
	r, s, _ := ecdsa.Sign(rand.Reader, p384Priv, digest[:])
	validRaw96 := append(padScalar(r, p384ScalarSize), padScalar(s, p384ScalarSize)...)
	dummyMLDSA := make([]byte, mldsa87SigSize)

	zeroRaw96 := make([]byte, 96)
	trailingDER := append(bytes.Clone(validDER), 0x00)

	cases := []struct {
		name     string
		algo     string
		der      []byte
		rawRS    []byte
		mldsaSig []byte
	}{
		{"unsupported_algo", AlgoMLDSA44Ed25519, validDER, nil, nil},
		{"neither_der_nor_raw", AlgoP384, nil, nil, nil},
		{"both_der_and_raw", AlgoP384, validDER, validRaw96, nil},
		{"trailing_der_bytes", AlgoP384, trailingDER, nil, nil},
		{"wrong_raw_len_p384", AlgoP384, nil, make([]byte, 132), nil},
		{"wrong_raw_len_p521", AlgoP521, nil, validRaw96, nil},
		{"zero_scalars", AlgoP384, nil, zeroRaw96, nil},
		{"unexpected_mldsa_for_p384", AlgoP384, validDER, nil, dummyMLDSA},
		{"missing_mldsa_for_composite", AlgoMLDSA87P384, validDER, nil, nil},
		{"short_mldsa_for_composite", AlgoMLDSA87P384, validDER, nil, make([]byte, 100)},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := AssembleSwiftSignature(tc.algo, tc.der, tc.rawRS, tc.mldsaSig); err == nil {
				t.Fatalf("AssembleSwiftSignature(%s) succeeded, want error", tc.name)
			}
		})
	}
}

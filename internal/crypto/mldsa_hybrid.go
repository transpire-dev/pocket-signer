// Copyright 2027 Gavin Carothers
// SPDX-License-Identifier: Apache-2.0

package crypto

import (
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha512"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"fmt"

	"golang.org/x/crypto/ssh"
)

const (
	mldsa44PubSize     = 1312
	mldsa44SigSize     = 2420
	mldsa44SeedSize    = 32
	ed25519PubSize     = ed25519.PublicKeySize  // 32
	ed25519SigSize     = ed25519.SignatureSize  // 64
	ed25519SeedSize    = ed25519.SeedSize       // 32
	hybridPubSize      = mldsa44PubSize + ed25519PubSize
	hybridSigSize      = mldsa44SigSize + ed25519SigSize
	hybridEnvelopeSize = mldsa44SeedSize + ed25519SeedSize

	compositePrefix = "CompositeAlgorithmSignatures2025"
	compositeLabel  = "COMPSIG-MLDSA44-Ed25519-SHA512"
)

type sshWirePubKey struct {
	Algo string
	Key  []byte
}

func compositeMessageRepresentative(msg []byte) []byte {
	digest := sha512.Sum512(msg)
	mPrime := make([]byte, 0, len(compositePrefix)+len(compositeLabel)+1+len(digest))
	mPrime = append(mPrime, compositePrefix...)
	mPrime = append(mPrime, compositeLabel...)
	mPrime = append(mPrime, 0x00)
	mPrime = append(mPrime, digest[:]...)
	return mPrime
}

func generateMLDSA44Ed25519() (*KeyPair, error) {
	mldsaPriv, err := mldsa.GenerateKey(mldsa.MLDSA44())
	if err != nil {
		return nil, fmt.Errorf("generate ML-DSA-44 key: %w", err)
	}
	mldsaSeed := mldsaPriv.Bytes()
	defer clear(mldsaSeed)

	edPub, edPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate Ed25519 key: %w", err)
	}
	defer clear(edPriv)

	env := make([]byte, hybridEnvelopeSize)
	copy(env[:mldsa44SeedSize], mldsaSeed)
	copy(env[mldsa44SeedSize:], edPriv.Seed())

	rawPub := make([]byte, hybridPubSize)
	copy(rawPub[:mldsa44PubSize], mldsaPriv.PublicKey().Bytes())
	copy(rawPub[mldsa44PubSize:], edPub)

	pubBlob := ssh.Marshal(sshWirePubKey{
		Algo: AlgoMLDSA44Ed25519,
		Key:  rawPub,
	})

	return &KeyPair{
		Algorithm:       AlgoMLDSA44Ed25519,
		PrivateEnvelope: env,
		PublicBlob:      pubBlob,
		Fingerprint:     FingerprintSHA256(pubBlob),
	}, nil
}

func expandMLDSA44Ed25519Envelope(envelope []byte) (*mldsa.PrivateKey, ed25519.PrivateKey, []byte, error) {
	if len(envelope) != hybridEnvelopeSize {
		return nil, nil, nil, fmt.Errorf("invalid %s private envelope length %d, want %d", AlgoMLDSA44Ed25519, len(envelope), hybridEnvelopeSize)
	}
	buf := make([]byte, hybridEnvelopeSize)
	copy(buf, envelope)
	defer clear(buf)

	mldsaPriv, err := mldsa.NewPrivateKey(mldsa.MLDSA44(), buf[:mldsa44SeedSize])
	if err != nil {
		return nil, nil, nil, fmt.Errorf("parse ML-DSA-44 seed: %w", err)
	}
	edPriv := ed25519.NewKeyFromSeed(buf[mldsa44SeedSize:])

	rawPub := make([]byte, hybridPubSize)
	copy(rawPub[:mldsa44PubSize], mldsaPriv.PublicKey().Bytes())
	copy(rawPub[mldsa44PubSize:], edPriv.Public().(ed25519.PublicKey))

	return mldsaPriv, edPriv, rawPub, nil
}

func deriveMLDSA44Ed25519PublicKey(envelope []byte) (pubBlob []byte, rawPub []byte, err error) {
	_, edPriv, rawPub, err := expandMLDSA44Ed25519Envelope(envelope)
	if err != nil {
		return nil, nil, err
	}
	clear(edPriv)
	pubBlob = ssh.Marshal(sshWirePubKey{
		Algo: AlgoMLDSA44Ed25519,
		Key:  rawPub,
	})
	return pubBlob, rawPub, nil
}

func signMLDSA44Ed25519(envelope, data []byte) (*ssh.Signature, error) {
	mldsaPriv, edPriv, _, err := expandMLDSA44Ed25519Envelope(envelope)
	if err != nil {
		return nil, err
	}
	defer clear(edPriv)

	mPrime := compositeMessageRepresentative(data)
	mldsaSig, err := mldsaPriv.Sign(rand.Reader, mPrime, &mldsa.Options{Context: compositeLabel})
	if err != nil {
		return nil, fmt.Errorf("ML-DSA-44 sign: %w", err)
	}
	if len(mldsaSig) != mldsa44SigSize {
		return nil, fmt.Errorf("unexpected ML-DSA-44 signature length %d, want %d", len(mldsaSig), mldsa44SigSize)
	}
	edSig := ed25519.Sign(edPriv, mPrime)

	blob := make([]byte, hybridSigSize)
	copy(blob[:mldsa44SigSize], mldsaSig)
	copy(blob[mldsa44SigSize:], edSig)

	return &ssh.Signature{
		Format: AlgoMLDSA44Ed25519,
		Blob:   blob,
	}, nil
}

func parseMLDSA44Ed25519PublicBlob(blob []byte) ([]byte, error) {
	var wire sshWirePubKey
	if err := ssh.Unmarshal(blob, &wire); err != nil {
		return nil, fmt.Errorf("parse %s public key: %w", AlgoMLDSA44Ed25519, err)
	}
	if wire.Algo != AlgoMLDSA44Ed25519 {
		return nil, fmt.Errorf("unexpected algorithm %q, want %q", wire.Algo, AlgoMLDSA44Ed25519)
	}
	if len(wire.Key) != hybridPubSize {
		return nil, fmt.Errorf("invalid %s public key length %d, want %d", AlgoMLDSA44Ed25519, len(wire.Key), hybridPubSize)
	}
	if _, err := mldsa.NewPublicKey(mldsa.MLDSA44(), wire.Key[:mldsa44PubSize]); err != nil {
		return nil, fmt.Errorf("invalid ML-DSA-44 public key: %w", err)
	}
	return wire.Key, nil
}

func verifyMLDSA44Ed25519(pubBlob, data []byte, sig *ssh.Signature) error {
	if sig == nil {
		return errors.New("nil signature")
	}
	if sig.Format != AlgoMLDSA44Ed25519 {
		return fmt.Errorf("signature format %q does not match key algorithm %q", sig.Format, AlgoMLDSA44Ed25519)
	}
	if len(sig.Rest) != 0 {
		return fmt.Errorf("unexpected trailing bytes in signature: %d", len(sig.Rest))
	}
	if len(sig.Blob) != hybridSigSize {
		return fmt.Errorf("invalid %s signature length %d, want %d", AlgoMLDSA44Ed25519, len(sig.Blob), hybridSigSize)
	}
	rawPub, err := parseMLDSA44Ed25519PublicBlob(pubBlob)
	if err != nil {
		return err
	}
	mldsaPK, err := mldsa.NewPublicKey(mldsa.MLDSA44(), rawPub[:mldsa44PubSize])
	if err != nil {
		return fmt.Errorf("parse ML-DSA-44 public key: %w", err)
	}
	edPK := ed25519.PublicKey(rawPub[mldsa44PubSize:])

	mPrime := compositeMessageRepresentative(data)
	if err := mldsa.Verify(mldsaPK, mPrime, sig.Blob[:mldsa44SigSize], &mldsa.Options{Context: compositeLabel}); err != nil {
		return fmt.Errorf("ML-DSA-44 verification failed: %w", err)
	}
	if !ed25519.Verify(edPK, mPrime, sig.Blob[mldsa44SigSize:]) {
		return errors.New("Ed25519 verification failed")
	}
	return nil
}

func marshalMLDSA44Ed25519PrivateKeyPEM(envelope []byte, comment string) ([]byte, error) {
	pubBlob, rawPub, err := deriveMLDSA44Ed25519PublicKey(envelope)
	if err != nil {
		return nil, err
	}

	envCopy := make([]byte, hybridEnvelopeSize)
	copy(envCopy, envelope)
	defer clear(envCopy)

	var checkBytes [4]byte
	if _, err := rand.Read(checkBytes[:]); err != nil {
		return nil, fmt.Errorf("generate checkint: %w", err)
	}
	checkInt := binary.BigEndian.Uint32(checkBytes[:])

	privInner := ssh.Marshal(struct {
		Check1  uint32
		Check2  uint32
		KeyType string
		Pub     []byte
		Priv    []byte
		Comment string
	}{
		Check1:  checkInt,
		Check2:  checkInt,
		KeyType: AlgoMLDSA44Ed25519,
		Pub:     rawPub,
		Priv:    envCopy,
		Comment: comment,
	})
	defer clear(privInner)

	// OpenSSH unencrypted private key section pads with 1, 2, ... to an 8-byte boundary.
	const blockSize = 8
	for i := byte(1); len(privInner)%blockSize != 0; i++ {
		privInner = append(privInner, i)
	}

	outer := make([]byte, 0, len("openssh-key-v1\x00")+len(pubBlob)+len(privInner)+64)
	outer = append(outer, "openssh-key-v1\x00"...)
	outer = append(outer, ssh.Marshal(struct {
		CipherName string
		KdfName    string
		KdfOpts    string
		NumKeys    uint32
		PubKey     []byte
		PrivBlock  []byte
	}{
		CipherName: "none",
		KdfName:    "none",
		KdfOpts:    "",
		NumKeys:    1,
		PubKey:     pubBlob,
		PrivBlock:  privInner,
	})...)
	defer clear(outer)

	return pem.EncodeToMemory(&pem.Block{
		Type:  "OPENSSH PRIVATE KEY",
		Bytes: outer,
	}), nil
}

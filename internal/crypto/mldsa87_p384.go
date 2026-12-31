// Copyright 2027 Gavin Carothers
// SPDX-License-Identifier: Apache-2.0

package crypto

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha512"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"

	"golang.org/x/crypto/ssh"
)

const (
	mldsa87PubSize          = 2592
	mldsa87SigSize          = 4627
	mldsa87SeedSize         = 32
	p384SEC1PubSize         = 1 + 48 + 48 // 97 bytes uncompressed SEC1 point
	mldsa87P384InnerPubSize = mldsa87PubSize + 4 + p384SEC1PubSize
	mldsa87P384EnvelopeSize = mldsa87SeedSize + p384ScalarSize

	mldsa87P384Label = "COMPSIG-MLDSA87-ECDSA-P384-SHA512"
)

func compositeMLDSA87P384Representative(msg []byte) []byte {
	digest := sha512.Sum512(msg)
	mPrime := make([]byte, 0, len(compositePrefix)+len(mldsa87P384Label)+1+len(digest))
	mPrime = append(mPrime, compositePrefix...)
	mPrime = append(mPrime, mldsa87P384Label...)
	mPrime = append(mPrime, 0x00)
	mPrime = append(mPrime, digest[:]...)
	return mPrime
}

func encodeMLDSA87P384InnerPub(mldsaPK, p384SEC1 []byte) []byte {
	rawPub := make([]byte, mldsa87P384InnerPubSize)
	copy(rawPub[:mldsa87PubSize], mldsaPK)
	binary.BigEndian.PutUint32(rawPub[mldsa87PubSize:mldsa87PubSize+4], p384SEC1PubSize)
	copy(rawPub[mldsa87PubSize+4:], p384SEC1)
	return rawPub
}

func generateMLDSA87P384() (*KeyPair, error) {
	mldsaPriv, err := mldsa.GenerateKey(mldsa.MLDSA87())
	if err != nil {
		return nil, fmt.Errorf("generate ML-DSA-87 key: %w", err)
	}
	mldsaSeed := mldsaPriv.Bytes()
	defer clear(mldsaSeed)

	p384Priv, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate P-384 key: %w", err)
	}
	p384Scalar, err := p384Priv.Bytes()
	if err != nil {
		return nil, fmt.Errorf("encode P-384 private key: %w", err)
	}
	defer clear(p384Scalar)
	if len(p384Scalar) != p384ScalarSize {
		return nil, fmt.Errorf("unexpected P-384 private scalar length %d, want %d", len(p384Scalar), p384ScalarSize)
	}
	p384SEC1, err := p384Priv.PublicKey.Bytes()
	if err != nil {
		return nil, fmt.Errorf("encode P-384 public key: %w", err)
	}
	if len(p384SEC1) != p384SEC1PubSize {
		return nil, fmt.Errorf("unexpected P-384 public key length %d, want %d", len(p384SEC1), p384SEC1PubSize)
	}

	env := make([]byte, mldsa87P384EnvelopeSize)
	copy(env[:mldsa87SeedSize], mldsaSeed)
	copy(env[mldsa87SeedSize:], p384Scalar)

	rawPub := encodeMLDSA87P384InnerPub(mldsaPriv.PublicKey().Bytes(), p384SEC1)
	pubBlob := ssh.Marshal(sshWirePubKey{
		Algo: AlgoMLDSA87P384,
		Key:  rawPub,
	})

	return &KeyPair{
		Algorithm:       AlgoMLDSA87P384,
		PrivateEnvelope: env,
		PublicBlob:      pubBlob,
		Fingerprint:     FingerprintSHA256(pubBlob),
	}, nil
}

func expandMLDSA87P384Envelope(envelope []byte) (*mldsa.PrivateKey, *ecdsa.PrivateKey, []byte, error) {
	if len(envelope) != mldsa87P384EnvelopeSize {
		return nil, nil, nil, fmt.Errorf("invalid %s private envelope length %d, want %d", AlgoMLDSA87P384, len(envelope), mldsa87P384EnvelopeSize)
	}
	buf := make([]byte, mldsa87P384EnvelopeSize)
	copy(buf, envelope)
	defer clear(buf)

	mldsaPriv, err := mldsa.NewPrivateKey(mldsa.MLDSA87(), buf[:mldsa87SeedSize])
	if err != nil {
		return nil, nil, nil, fmt.Errorf("parse ML-DSA-87 seed: %w", err)
	}
	p384Priv, err := ecdsa.ParseRawPrivateKey(elliptic.P384(), buf[mldsa87SeedSize:])
	if err != nil {
		return nil, nil, nil, fmt.Errorf("parse P-384 private scalar: %w", err)
	}
	p384SEC1, err := p384Priv.PublicKey.Bytes()
	if err != nil {
		return nil, nil, nil, fmt.Errorf("encode P-384 public key: %w", err)
	}
	if len(p384SEC1) != p384SEC1PubSize {
		return nil, nil, nil, fmt.Errorf("unexpected P-384 public key length %d, want %d", len(p384SEC1), p384SEC1PubSize)
	}

	rawPub := encodeMLDSA87P384InnerPub(mldsaPriv.PublicKey().Bytes(), p384SEC1)
	return mldsaPriv, p384Priv, rawPub, nil
}

func deriveMLDSA87P384PublicKey(envelope []byte) (pubBlob []byte, rawPub []byte, err error) {
	_, _, rawPub, err = expandMLDSA87P384Envelope(envelope)
	if err != nil {
		return nil, nil, err
	}
	pubBlob = ssh.Marshal(sshWirePubKey{
		Algo: AlgoMLDSA87P384,
		Key:  rawPub,
	})
	return pubBlob, rawPub, nil
}

func signMLDSA87P384(envelope, data []byte) (*ssh.Signature, error) {
	mldsaPriv, p384Priv, _, err := expandMLDSA87P384Envelope(envelope)
	if err != nil {
		return nil, err
	}

	mPrime := compositeMLDSA87P384Representative(data)
	mldsaSig, err := mldsaPriv.Sign(rand.Reader, mPrime, &mldsa.Options{Context: mldsa87P384Label})
	if err != nil {
		return nil, fmt.Errorf("ML-DSA-87 sign: %w", err)
	}
	if len(mldsaSig) != mldsa87SigSize {
		return nil, fmt.Errorf("unexpected ML-DSA-87 signature length %d, want %d", len(mldsaSig), mldsa87SigSize)
	}

	digest384 := sha512.Sum384(mPrime)
	r, s, err := ecdsa.Sign(rand.Reader, p384Priv, digest384[:])
	if err != nil {
		return nil, fmt.Errorf("ECDSA P-384 sign: %w", err)
	}

	blob := make([]byte, 0, mldsa87SigSize+2*(4+p384ScalarSize+1))
	blob = append(blob, mldsaSig...)
	blob = appendSSHMPInt(blob, r.Bytes())
	blob = appendSSHMPInt(blob, s.Bytes())

	return &ssh.Signature{
		Format: AlgoMLDSA87P384,
		Blob:   blob,
	}, nil
}

func parseMLDSA87P384PublicBlob(blob []byte) (*mldsa.PublicKey, *ecdsa.PublicKey, error) {
	var wire sshWirePubKey
	if err := ssh.Unmarshal(blob, &wire); err != nil {
		return nil, nil, fmt.Errorf("parse %s public key: %w", AlgoMLDSA87P384, err)
	}
	if wire.Algo != AlgoMLDSA87P384 {
		return nil, nil, fmt.Errorf("unexpected algorithm %q, want %q", wire.Algo, AlgoMLDSA87P384)
	}
	if len(wire.Key) != mldsa87P384InnerPubSize {
		return nil, nil, fmt.Errorf("invalid %s public key length %d, want %d", AlgoMLDSA87P384, len(wire.Key), mldsa87P384InnerPubSize)
	}
	mldsaPK, err := mldsa.NewPublicKey(mldsa.MLDSA87(), wire.Key[:mldsa87PubSize])
	if err != nil {
		return nil, nil, fmt.Errorf("invalid ML-DSA-87 public key: %w", err)
	}
	pointLen := binary.BigEndian.Uint32(wire.Key[mldsa87PubSize : mldsa87PubSize+4])
	if pointLen != p384SEC1PubSize {
		return nil, nil, fmt.Errorf("invalid P-384 public key length prefix %d, want %d", pointLen, p384SEC1PubSize)
	}
	ecPK, err := ecdsa.ParseUncompressedPublicKey(elliptic.P384(), wire.Key[mldsa87PubSize+4:])
	if err != nil {
		return nil, nil, fmt.Errorf("invalid P-384 public key: %w", err)
	}
	return mldsaPK, ecPK, nil
}

func verifyMLDSA87P384(pubBlob, data []byte, sig *ssh.Signature) error {
	if sig == nil {
		return errors.New("nil signature")
	}
	if sig.Format != AlgoMLDSA87P384 {
		return fmt.Errorf("signature format %q does not match key algorithm %q", sig.Format, AlgoMLDSA87P384)
	}
	if len(sig.Rest) != 0 {
		return fmt.Errorf("unexpected trailing bytes in signature: %d", len(sig.Rest))
	}
	if len(sig.Blob) <= mldsa87SigSize {
		return fmt.Errorf("invalid %s signature length %d, want > %d", AlgoMLDSA87P384, len(sig.Blob), mldsa87SigSize)
	}
	mldsaPK, ecPK, err := parseMLDSA87P384PublicBlob(pubBlob)
	if err != nil {
		return err
	}

	r, rest, err := readSSHMPIntPositive(sig.Blob[mldsa87SigSize:])
	if err != nil {
		return fmt.Errorf("parse ECDSA P-384 signature r: %w", err)
	}
	s, rest, err := readSSHMPIntPositive(rest)
	if err != nil {
		return fmt.Errorf("parse ECDSA P-384 signature s: %w", err)
	}
	if len(rest) != 0 {
		return fmt.Errorf("unexpected trailing bytes in %s signature: %d", AlgoMLDSA87P384, len(rest))
	}

	order := elliptic.P384().Params().N
	if r.Cmp(order) >= 0 || s.Cmp(order) >= 0 {
		return errors.New("ECDSA P-384 signature scalar out of range")
	}

	mPrime := compositeMLDSA87P384Representative(data)
	if err := mldsa.Verify(mldsaPK, mPrime, sig.Blob[:mldsa87SigSize], &mldsa.Options{Context: mldsa87P384Label}); err != nil {
		return fmt.Errorf("ML-DSA-87 verification failed: %w", err)
	}
	digest384 := sha512.Sum384(mPrime)
	if !ecdsa.Verify(ecPK, digest384[:], r, s) {
		return errors.New("ECDSA P-384 verification failed")
	}
	return nil
}

func marshalMLDSA87P384PrivateKeyPEM(envelope []byte, comment string) ([]byte, error) {
	if len(envelope) != mldsa87P384EnvelopeSize {
		return nil, fmt.Errorf("invalid %s private envelope length %d, want %d", AlgoMLDSA87P384, len(envelope), mldsa87P384EnvelopeSize)
	}
	envCopy := make([]byte, mldsa87P384EnvelopeSize)
	copy(envCopy, envelope)
	defer clear(envCopy)

	pubBlob, rawPub, err := deriveMLDSA87P384PublicKey(envCopy)
	if err != nil {
		return nil, err
	}

	skBlob := make([]byte, 0, mldsa87SeedSize+4+p384ScalarSize+1)
	skBlob = append(skBlob, envCopy[:mldsa87SeedSize]...)
	skBlob = appendSSHMPInt(skBlob, envCopy[mldsa87SeedSize:])
	defer clear(skBlob)

	var checkBytes [4]byte
	if _, err := rand.Read(checkBytes[:]); err != nil {
		return nil, fmt.Errorf("generate checkint: %w", err)
	}
	checkInt := binary.BigEndian.Uint32(checkBytes[:])

	rawPrivInner := ssh.Marshal(struct {
		Check1  uint32
		Check2  uint32
		KeyType string
		Pub     []byte
		Priv    []byte
		Comment string
	}{
		Check1:  checkInt,
		Check2:  checkInt,
		KeyType: AlgoMLDSA87P384,
		Pub:     rawPub,
		Priv:    skBlob,
		Comment: comment,
	})
	// OpenSSH unencrypted private key section pads with 1, 2, ... to an 8-byte boundary.
	const blockSize = 8
	paddedLen := ((len(rawPrivInner) + blockSize - 1) / blockSize) * blockSize
	privInner := make([]byte, len(rawPrivInner), paddedLen)
	copy(privInner, rawPrivInner)
	clear(rawPrivInner)
	defer clear(privInner)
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

// appendSSHMPInt encodes a non-negative big-endian magnitude as an RFC 4251 SSH mpint.
func appendSSHMPInt(dst, mag []byte) []byte {
	for len(mag) > 0 && mag[0] == 0 {
		mag = mag[1:]
	}
	var lenBuf [4]byte
	if len(mag) == 0 {
		return append(dst, lenBuf[:]...)
	}
	extra := 0
	if mag[0]&0x80 != 0 {
		extra = 1
	}
	binary.BigEndian.PutUint32(lenBuf[:], uint32(len(mag)+extra))
	dst = append(dst, lenBuf[:]...)
	if extra == 1 {
		dst = append(dst, 0x00)
	}
	return append(dst, mag...)
}

// readSSHMPIntPositive strictly decodes a positive RFC 4251 SSH mpint.
func readSSHMPIntPositive(data []byte) (*big.Int, []byte, error) {
	if len(data) < 4 {
		return nil, nil, errors.New("short read for mpint length")
	}
	n := binary.BigEndian.Uint32(data[:4])
	rest := data[4:]
	if uint64(n) > uint64(len(rest)) {
		return nil, nil, errors.New("mpint length exceeds buffer")
	}
	if n == 0 {
		return nil, nil, errors.New("mpint must be positive")
	}
	raw := rest[:int(n)]
	if raw[0]&0x80 != 0 {
		return nil, nil, errors.New("mpint must not be negative")
	}
	if len(raw) > 1 && raw[0] == 0x00 && raw[1]&0x80 == 0 {
		return nil, nil, errors.New("mpint has non-minimal leading zero")
	}
	val := new(big.Int).SetBytes(raw)
	return val, rest[int(n):], nil
}

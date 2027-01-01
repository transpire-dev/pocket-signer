// Copyright 2027 Gavin Carothers
// SPDX-License-Identifier: Apache-2.0

package crypto

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"fmt"
	"strings"

	"golang.org/x/crypto/ssh"
)

const (
	AlgoP384               = "ecdsa-sha2-nistp384"
	AlgoP521               = "ecdsa-sha2-nistp521"
	AlgoMLDSA44Ed25519     = "ssh-mldsa44-ed25519"
	AlgoMLDSA44Ed25519Cert = "ssh-mldsa44-ed25519-cert"
	AlgoMLDSA87P384        = "ssh-mldsa87-p384"
	AlgoMLDSA87P384Cert    = "ssh-mldsa87-p384-cert"
	AlgoEd25519            = "ssh-ed25519"

	p384ScalarSize = 48
	p521ScalarSize = 66
)

type KeyPair struct {
	Algorithm       string
	PrivateEnvelope []byte
	PublicBlob      []byte
	Fingerprint     string
}

func FingerprintSHA256(pubBlob []byte) string {
	sum := sha256.Sum256(pubBlob)
	return "SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:])
}

func GenerateKey(algo string) (*KeyPair, error) {
	switch algo {
	case AlgoP384:
		return generateECDSA(AlgoP384, elliptic.P384(), p384ScalarSize)
	case AlgoP521:
		return generateECDSA(AlgoP521, elliptic.P521(), p521ScalarSize)
	case AlgoEd25519:
		pub, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return nil, fmt.Errorf("generate Ed25519 key: %w", err)
		}
		defer clear(priv)
		env := make([]byte, ed25519SeedSize)
		copy(env, priv.Seed())
		sshPub, err := ssh.NewPublicKey(pub)
		if err != nil {
			return nil, fmt.Errorf("marshal Ed25519 public key: %w", err)
		}
		pubBlob := sshPub.Marshal()
		return &KeyPair{
			Algorithm:       AlgoEd25519,
			PrivateEnvelope: env,
			PublicBlob:      pubBlob,
			Fingerprint:     FingerprintSHA256(pubBlob),
		}, nil
	case AlgoMLDSA44Ed25519:
		return generateMLDSA44Ed25519()
	case AlgoMLDSA87P384:
		return generateMLDSA87P384()
	default:
		return nil, fmt.Errorf("unsupported algorithm %q", algo)
	}
}

func generateECDSA(algo string, curve elliptic.Curve, scalarSize int) (*KeyPair, error) {
	priv, err := ecdsa.GenerateKey(curve, rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate %s key: %w", algo, err)
	}
	env, err := priv.Bytes()
	if err != nil {
		return nil, fmt.Errorf("encode %s private key: %w", algo, err)
	}
	if len(env) != scalarSize {
		clear(env)
		return nil, fmt.Errorf("unexpected %s private scalar length %d, want %d", algo, len(env), scalarSize)
	}
	sshPub, err := ssh.NewPublicKey(&priv.PublicKey)
	if err != nil {
		clear(env)
		return nil, fmt.Errorf("marshal %s public key: %w", algo, err)
	}
	pubBlob := sshPub.Marshal()
	return &KeyPair{
		Algorithm:       algo,
		PrivateEnvelope: env,
		PublicBlob:      pubBlob,
		Fingerprint:     FingerprintSHA256(pubBlob),
	}, nil
}

func parsePrivateKeyFromEnvelope(algo string, envelope []byte) (crypto.Signer, func(), error) {
	switch algo {
	case AlgoP384:
		return parseECDSAPrivateEnvelope(AlgoP384, elliptic.P384(), p384ScalarSize, envelope)
	case AlgoP521:
		return parseECDSAPrivateEnvelope(AlgoP521, elliptic.P521(), p521ScalarSize, envelope)
	case AlgoEd25519:
		if len(envelope) != ed25519SeedSize {
			return nil, nil, fmt.Errorf("invalid %s private envelope length %d, want %d", algo, len(envelope), ed25519SeedSize)
		}
		buf := make([]byte, ed25519SeedSize)
		copy(buf, envelope)
		priv := ed25519.NewKeyFromSeed(buf)
		clear(buf)
		return priv, func() { clear(priv) }, nil
	default:
		return nil, nil, fmt.Errorf("unsupported algorithm %q", algo)
	}
}

func parseECDSAPrivateEnvelope(algo string, curve elliptic.Curve, scalarSize int, envelope []byte) (*ecdsa.PrivateKey, func(), error) {
	if len(envelope) != scalarSize {
		return nil, nil, fmt.Errorf("invalid %s private envelope length %d, want %d", algo, len(envelope), scalarSize)
	}
	buf := make([]byte, scalarSize)
	copy(buf, envelope)
	defer clear(buf)

	priv, err := ecdsa.ParseRawPrivateKey(curve, buf)
	if err != nil {
		return nil, nil, fmt.Errorf("parse %s private scalar: %w", algo, err)
	}
	return priv, func() {}, nil
}

func PublicKeyFromPrivateEnvelope(algo string, envelope []byte) (pubBlob []byte, fingerprint string, err error) {
	if algo == AlgoMLDSA44Ed25519 {
		pubBlob, _, err = deriveMLDSA44Ed25519PublicKey(envelope)
		if err != nil {
			return nil, "", err
		}
		return pubBlob, FingerprintSHA256(pubBlob), nil
	}
	if algo == AlgoMLDSA87P384 {
		pubBlob, _, err = deriveMLDSA87P384PublicKey(envelope)
		if err != nil {
			return nil, "", err
		}
		return pubBlob, FingerprintSHA256(pubBlob), nil
	}
	signer, cleanup, err := parsePrivateKeyFromEnvelope(algo, envelope)
	if err != nil {
		return nil, "", err
	}
	defer cleanup()

	sshPub, err := ssh.NewPublicKey(signer.Public())
	if err != nil {
		return nil, "", fmt.Errorf("marshal %s public key: %w", algo, err)
	}
	pubBlob = sshPub.Marshal()
	return pubBlob, FingerprintSHA256(pubBlob), nil
}

func SignWithEnvelope(algo string, envelope []byte, data []byte) (*ssh.Signature, error) {
	if algo == AlgoMLDSA44Ed25519 {
		return signMLDSA44Ed25519(envelope, data)
	}
	if algo == AlgoMLDSA87P384 {
		return signMLDSA87P384(envelope, data)
	}
	priv, cleanup, err := parsePrivateKeyFromEnvelope(algo, envelope)
	if err != nil {
		return nil, err
	}
	defer cleanup()

	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		return nil, fmt.Errorf("create SSH signer for %s: %w", algo, err)
	}
	sig, err := signer.Sign(rand.Reader, data)
	if err != nil {
		return nil, fmt.Errorf("sign with %s: %w", algo, err)
	}
	return sig, nil
}

func VerifySignature(pubBlob []byte, data []byte, sig *ssh.Signature) error {
	if sig == nil {
		return errors.New("nil signature")
	}
	if len(sig.Rest) != 0 {
		return fmt.Errorf("unexpected trailing bytes in signature: %d", len(sig.Rest))
	}
	algo, err := peekSSHString(pubBlob)
	if err != nil {
		return err
	}
	if algo == AlgoMLDSA44Ed25519 {
		return verifyMLDSA44Ed25519(pubBlob, data, sig)
	}
	if algo == AlgoMLDSA87P384 {
		return verifyMLDSA87P384(pubBlob, data, sig)
	}
	if _, isCert := certAlgoToKeyAlgo[algo]; isCert {
		return fmt.Errorf("use VerifyCert for certificate blob %q", algo)
	}
	pub, err := ssh.ParsePublicKey(pubBlob)
	if err != nil {
		return fmt.Errorf("parse public key: %w", err)
	}
	if err := pub.Verify(data, sig); err != nil {
		return fmt.Errorf("signature verification failed: %w", err)
	}
	return nil
}

func ParsePublicKeyBlob(blob []byte) (algo string, fingerprint string, err error) {
	algo, err = peekSSHString(blob)
	if err != nil {
		return "", "", err
	}
	if algo == AlgoMLDSA44Ed25519 {
		if _, err := parseMLDSA44Ed25519PublicBlob(blob); err != nil {
			return "", "", err
		}
		return AlgoMLDSA44Ed25519, FingerprintSHA256(blob), nil
	}
	if algo == AlgoMLDSA87P384 {
		if _, _, err := parseMLDSA87P384PublicBlob(blob); err != nil {
			return "", "", err
		}
		return AlgoMLDSA87P384, FingerprintSHA256(blob), nil
	}
	if _, isCert := certAlgoToKeyAlgo[algo]; isCert {
		if _, err := parseCertBlobStructure(blob); err != nil {
			return "", "", err
		}
		return algo, FingerprintSHA256(blob), nil
	}
	pub, err := ssh.ParsePublicKey(blob)
	if err != nil {
		return "", "", fmt.Errorf("parse public key: %w", err)
	}
	return pub.Type(), ssh.FingerprintSHA256(pub), nil
}

func FormatAuthorizedKey(pubBlob []byte, comment string) (string, error) {
	algo, _, err := ParsePublicKeyBlob(pubBlob)
	if err != nil {
		return "", err
	}
	line := algo + " " + base64.StdEncoding.EncodeToString(pubBlob)
	if trimmed := strings.TrimSpace(comment); trimmed != "" {
		line += " " + trimmed
	}
	return line, nil
}

func MarshalPrivateKeyPEM(algo string, envelope []byte, comment string) ([]byte, error) {
	if algo == AlgoMLDSA44Ed25519 {
		return marshalMLDSA44Ed25519PrivateKeyPEM(envelope, comment)
	}
	if algo == AlgoMLDSA87P384 {
		return marshalMLDSA87P384PrivateKeyPEM(envelope, comment)
	}
	priv, cleanup, err := parsePrivateKeyFromEnvelope(algo, envelope)
	if err != nil {
		return nil, err
	}
	defer cleanup()

	block, err := ssh.MarshalPrivateKey(priv, comment)
	if err != nil {
		return nil, fmt.Errorf("marshal %s private key: %w", algo, err)
	}
	defer clear(block.Bytes)
	return pem.EncodeToMemory(block), nil
}

// MarshalPrivateKeyPEMWithPassphrase encodes an SSH private key
// in the standard passphrase-encrypted OpenSSH format.
func MarshalPrivateKeyPEMWithPassphrase(algo string, envelope []byte, comment string, passphrase []byte) ([]byte, error) {
	if len(passphrase) == 0 {
		return nil, errors.New("private key passphrase is required")
	}
	if algo == AlgoMLDSA44Ed25519 || algo == AlgoMLDSA87P384 {
		return marshalHybridPrivateKeyPEM(algo, envelope, comment, passphrase)
	}
	priv, cleanup, err := parsePrivateKeyFromEnvelope(algo, envelope)
	if err != nil {
		return nil, err
	}
	defer cleanup()

	block, err := ssh.MarshalPrivateKeyWithPassphrase(priv, comment, passphrase)
	if err != nil {
		return nil, fmt.Errorf("marshal encrypted %s private key: %w", algo, err)
	}
	defer clear(block.Bytes)
	return pem.EncodeToMemory(block), nil
}

func peekSSHString(blob []byte) (string, error) {
	if len(blob) < 4 {
		return "", errors.New("public key blob too short")
	}
	n := binary.BigEndian.Uint32(blob[:4])
	if int64(4)+int64(n) > int64(len(blob)) {
		return "", errors.New("public key blob length prefix exceeds buffer")
	}
	return string(blob[4 : 4+n]), nil
}

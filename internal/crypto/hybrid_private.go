// Copyright 2027 Pocket Signer contributors
// SPDX-License-Identifier: Apache-2.0

package crypto

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"fmt"
	"io"

	"golang.org/x/crypto/ssh"

	"github.com/transpire-dev/pocket-signer/internal/crypto/bcrypt_pbkdf"
)

// OpenSSH's PROTOCOL.key container, with the composite key-specific encoding
// already used by Pocket Signer. bcrypt + AES-256-CTR is OpenSSH's standard
// interoperable passphrase encryption; no new private-key format is required.
const (
	openSSHKeyMagic         = "openssh-key-v1\x00"
	recoveryBcryptRounds    = 32
	maxRecoveryBcryptRounds = 1024
)

type openSSHPrivateKey struct {
	CipherName string
	KdfName    string
	KdfOpts    []byte
	NumKeys    uint32
	PubKey     []byte
	PrivBlock  []byte
}

type compositePrivateSection struct {
	Check1  uint32
	Check2  uint32
	KeyType string
	Pub     []byte
	Priv    []byte
	Comment string
	Padding []byte `ssh:"rest"`
}

type bcryptOptions struct {
	Salt   []byte
	Rounds uint32
}

func marshalHybridPrivateKeyPEM(algo string, envelope []byte, comment string, passphrase []byte) ([]byte, error) {
	var pubBlob, rawPub, privBlob []byte
	var err error
	switch algo {
	case AlgoMLDSA44Ed25519:
		pubBlob, rawPub, err = deriveMLDSA44Ed25519PublicKey(envelope)
		if err == nil {
			privBlob = bytes.Clone(envelope)
		}
	case AlgoMLDSA87P384:
		pubBlob, rawPub, err = deriveMLDSA87P384PublicKey(envelope)
		if err == nil {
			privBlob = make([]byte, 0, mldsa87SeedSize+4+p384ScalarSize+1)
			privBlob = append(privBlob, envelope[:mldsa87SeedSize]...)
			privBlob = appendSSHMPInt(privBlob, envelope[mldsa87SeedSize:])
		}
	default:
		return nil, fmt.Errorf("unsupported composite key type %q", algo)
	}
	if err != nil {
		return nil, err
	}
	defer clear(privBlob)

	var checkBytes [4]byte
	if _, err := rand.Read(checkBytes[:]); err != nil {
		return nil, err
	}
	check := binary.BigEndian.Uint32(checkBytes[:])
	section := ssh.Marshal(compositePrivateSection{
		Check1:  check,
		Check2:  check,
		KeyType: algo,
		Pub:     rawPub,
		Priv:    privBlob,
		Comment: comment,
	})
	defer clear(section)
	outer := openSSHPrivateKey{
		CipherName: "none",
		KdfName:    "none",
		NumKeys:    1,
		PubKey:     pubBlob,
	}
	blockSize := 8
	if len(passphrase) != 0 {
		blockSize = aes.BlockSize
		outer.CipherName = "aes256-ctr"
		outer.KdfName = "bcrypt"
		salt := make([]byte, 16)
		if _, err := rand.Read(salt); err != nil {
			return nil, err
		}
		outer.KdfOpts = ssh.Marshal(bcryptOptions{Salt: salt, Rounds: recoveryBcryptRounds})
	}
	padded := make([]byte, len(section), len(section)+blockSize-1)
	copy(padded, section)
	for i := byte(1); len(padded)%blockSize != 0; i++ {
		padded = append(padded, i)
	}
	defer clear(padded)
	if len(passphrase) != 0 {
		if err := cryptCompositeSection(padded, outer.KdfOpts, passphrase); err != nil {
			return nil, err
		}
	}
	outer.PrivBlock = padded
	body := ssh.Marshal(outer)
	defer clear(body)
	encoded := make([]byte, 0, len(openSSHKeyMagic)+len(body))
	encoded = append(encoded, openSSHKeyMagic...)
	encoded = append(encoded, body...)
	defer clear(encoded)
	return pem.EncodeToMemory(&pem.Block{Type: "OPENSSH PRIVATE KEY", Bytes: encoded}), nil
}

func cryptCompositeSection(data, kdfOpts, passphrase []byte) error {
	var opts bcryptOptions
	if err := ssh.Unmarshal(kdfOpts, &opts); err != nil {
		return fmt.Errorf("invalid bcrypt options: %w", err)
	}
	if len(opts.Salt) == 0 || len(opts.Salt) > 1024 || opts.Rounds == 0 || opts.Rounds > maxRecoveryBcryptRounds {
		return errors.New("invalid or excessive bcrypt parameters")
	}
	keyIV, err := bcrypt_pbkdf.Key(passphrase, opts.Salt, int(opts.Rounds), 32+aes.BlockSize)
	if err != nil {
		return err
	}
	defer clear(keyIV)
	block, err := aes.NewCipher(keyIV[:32])
	if err != nil {
		return err
	}
	cipher.NewCTR(block, keyIV[32:]).XORKeyStream(data, data)
	return nil
}

// ParseEncryptedPrivateKeyPEM restores conventional and hybrid OpenSSH keys.
// Both the outer public key and all inner components must agree with the
// private envelope. Hybrid signers implement io.Closer to wipe their envelope
// after recovery; the caller must close them when done.
func ParseEncryptedPrivateKeyPEM(data, passphrase []byte) (ssh.Signer, error) {
	if len(passphrase) == 0 {
		return nil, errors.New("private key passphrase is required")
	}
	block, rest := pem.Decode(data)
	if block == nil || block.Type != "OPENSSH PRIVATE KEY" || len(bytes.TrimSpace(rest)) != 0 {
		return nil, errors.New("expected exactly one OpenSSH private key PEM block")
	}
	defer clear(block.Bytes)
	if !bytes.HasPrefix(block.Bytes, []byte(openSSHKeyMagic)) {
		return nil, errors.New("invalid OpenSSH private key magic")
	}
	var outer openSSHPrivateKey
	if err := ssh.Unmarshal(block.Bytes[len(openSSHKeyMagic):], &outer); err != nil {
		return nil, err
	}
	defer clear(outer.PrivBlock)
	if outer.NumKeys != 1 || outer.CipherName == "none" || outer.KdfName == "none" {
		return nil, errors.New("expected a single encrypted OpenSSH private key")
	}
	algo, err := peekSSHString(outer.PubKey)
	if err != nil {
		return nil, err
	}
	if algo != AlgoMLDSA44Ed25519 && algo != AlgoMLDSA87P384 {
		return ssh.ParsePrivateKeyWithPassphrase(data, passphrase)
	}
	if outer.CipherName != "aes256-ctr" || outer.KdfName != "bcrypt" {
		return nil, errors.New("composite recovery keys require OpenSSH aes256-ctr with bcrypt")
	}
	if len(outer.PrivBlock) == 0 || len(outer.PrivBlock)%aes.BlockSize != 0 {
		return nil, errors.New("invalid encrypted private key block length")
	}

	plain := bytes.Clone(outer.PrivBlock)
	defer clear(plain)
	if err := cryptCompositeSection(plain, outer.KdfOpts, passphrase); err != nil {
		return nil, err
	}
	if binary.BigEndian.Uint32(plain[:4]) != binary.BigEndian.Uint32(plain[4:8]) {
		return nil, errors.New("incorrect passphrase or damaged private key")
	}
	var section compositePrivateSection
	if err := ssh.Unmarshal(plain, &section); err != nil {
		return nil, fmt.Errorf("invalid composite private key: %w", err)
	}
	defer clear(section.Priv)
	if section.KeyType != algo || section.Check1 != section.Check2 || len(section.Padding) >= aes.BlockSize {
		return nil, errors.New("invalid composite private key section")
	}
	for i, b := range section.Padding {
		if b != byte(i+1) {
			return nil, errors.New("invalid OpenSSH private key padding")
		}
	}
	var envelope []byte
	switch algo {
	case AlgoMLDSA44Ed25519:
		if len(section.Priv) != hybridEnvelopeSize {
			return nil, errors.New("invalid ML-DSA-44 + Ed25519 private key length")
		}
		envelope = bytes.Clone(section.Priv)
	case AlgoMLDSA87P384:
		if len(section.Priv) <= mldsa87SeedSize {
			return nil, errors.New("invalid ML-DSA-87 + P-384 private key length")
		}
		d, trailing, err := readSSHMPIntPositive(section.Priv[mldsa87SeedSize:])
		if err != nil || len(trailing) != 0 || d.BitLen() > 8*p384ScalarSize {
			return nil, errors.New("invalid P-384 private scalar")
		}
		envelope = make([]byte, mldsa87P384EnvelopeSize)
		copy(envelope, section.Priv[:mldsa87SeedSize])
		d.FillBytes(envelope[mldsa87SeedSize:])
	}
	defer clear(envelope)
	pubBlob, _, err := PublicKeyFromPrivateEnvelope(algo, envelope)
	if err != nil {
		return nil, err
	}
	innerPub := ssh.Marshal(sshWirePubKey{Algo: algo, Key: section.Pub})
	if !bytes.Equal(pubBlob, outer.PubKey) || !bytes.Equal(pubBlob, innerPub) {
		return nil, errors.New("composite private key does not match public key")
	}
	return &hybridRecoverySigner{
		pub:      hybridRecoveryPublicKey{algo: algo, blob: pubBlob},
		envelope: bytes.Clone(envelope),
	}, nil
}

// Adapt our existing hybrid signing code to ssh.Signer; no dependence on the
// upstream Go SSH library's support for a particular composite wire name.
type hybridRecoveryPublicKey struct {
	algo string
	blob []byte
}

func (p hybridRecoveryPublicKey) Type() string    { return p.algo }
func (p hybridRecoveryPublicKey) Marshal() []byte { return bytes.Clone(p.blob) }
func (p hybridRecoveryPublicKey) Verify(data []byte, sig *ssh.Signature) error {
	return VerifySignature(p.blob, data, sig)
}

type hybridRecoverySigner struct {
	pub      hybridRecoveryPublicKey
	envelope []byte
}

func (s *hybridRecoverySigner) PublicKey() ssh.PublicKey { return s.pub }
func (s *hybridRecoverySigner) Sign(_ io.Reader, data []byte) (*ssh.Signature, error) {
	if s.envelope == nil {
		return nil, errors.New("composite recovery signer is closed")
	}
	return SignWithEnvelope(s.pub.algo, s.envelope, data)
}
func (s *hybridRecoverySigner) Close() error {
	clear(s.envelope)
	s.envelope = nil
	return nil
}

var _ ssh.Signer = (*hybridRecoverySigner)(nil)
var _ io.Closer = (*hybridRecoverySigner)(nil)

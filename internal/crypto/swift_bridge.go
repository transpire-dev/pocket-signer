// Copyright 2027 Gavin Carothers
// SPDX-License-Identifier: Apache-2.0

package crypto

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"encoding/asn1"
	"errors"
	"fmt"
	"math/big"

	"golang.org/x/crypto/ssh"
)

const (
	// MLDSA87P384Context is the OpenSSH 10.7 ML-DSA-87 signing context string
	// for ssh-mldsa87-p384 composite signatures.
	MLDSA87P384Context = mldsa87P384Label

	p521SEC1PubSize = 1 + p521ScalarSize + p521ScalarSize // 133 bytes uncompressed SEC1 point
)

// CompositeMLDSA87P384Representative computes the OpenSSH 10.7 domain-separated
// representative M' = CompositePrefix || Label || 0x00 || SHA-512(msg) that both
// ML-DSA-87 (with context MLDSA87P384Context) and ECDSA P-384 (over SHA-384(M')) sign.
func CompositeMLDSA87P384Representative(msg []byte) []byte {
	return compositeMLDSA87P384Representative(msg)
}

// BuildPublicKeyBlob validates raw key bytes exported by Apple Security/CryptoKit
// and builds the canonical OpenSSH wire public key blob and SHA-256 fingerprint.
func BuildPublicKeyBlob(algo string, ecdsaSEC1 []byte, mldsa87PK []byte) (pubBlob []byte, fingerprint string, err error) {
	switch algo {
	case AlgoP384:
		if len(mldsa87PK) != 0 {
			return nil, "", fmt.Errorf("unexpected mldsa87 public key bytes for %s", algo)
		}
		if len(ecdsaSEC1) != p384SEC1PubSize {
			return nil, "", fmt.Errorf("invalid P-384 SEC1 public key length %d, want %d", len(ecdsaSEC1), p384SEC1PubSize)
		}
		ecPub, err := ecdsa.ParseUncompressedPublicKey(elliptic.P384(), ecdsaSEC1)
		if err != nil {
			return nil, "", fmt.Errorf("invalid P-384 public key: %w", err)
		}
		sshPub, err := ssh.NewPublicKey(ecPub)
		if err != nil {
			return nil, "", fmt.Errorf("marshal P-384 public key: %w", err)
		}
		pubBlob = sshPub.Marshal()
		return pubBlob, FingerprintSHA256(pubBlob), nil

	case AlgoP521:
		if len(mldsa87PK) != 0 {
			return nil, "", fmt.Errorf("unexpected mldsa87 public key bytes for %s", algo)
		}
		if len(ecdsaSEC1) != p521SEC1PubSize {
			return nil, "", fmt.Errorf("invalid P-521 SEC1 public key length %d, want %d", len(ecdsaSEC1), p521SEC1PubSize)
		}
		ecPub, err := ecdsa.ParseUncompressedPublicKey(elliptic.P521(), ecdsaSEC1)
		if err != nil {
			return nil, "", fmt.Errorf("invalid P-521 public key: %w", err)
		}
		sshPub, err := ssh.NewPublicKey(ecPub)
		if err != nil {
			return nil, "", fmt.Errorf("marshal P-521 public key: %w", err)
		}
		pubBlob = sshPub.Marshal()
		return pubBlob, FingerprintSHA256(pubBlob), nil

	case AlgoMLDSA87P384:
		if len(mldsa87PK) != mldsa87PubSize {
			return nil, "", fmt.Errorf("invalid ML-DSA-87 public key length %d, want %d", len(mldsa87PK), mldsa87PubSize)
		}
		if _, err := mldsa.NewPublicKey(mldsa.MLDSA87(), mldsa87PK); err != nil {
			return nil, "", fmt.Errorf("invalid ML-DSA-87 public key: %w", err)
		}
		if len(ecdsaSEC1) != p384SEC1PubSize {
			return nil, "", fmt.Errorf("invalid P-384 SEC1 public key length %d, want %d", len(ecdsaSEC1), p384SEC1PubSize)
		}
		if _, err := ecdsa.ParseUncompressedPublicKey(elliptic.P384(), ecdsaSEC1); err != nil {
			return nil, "", fmt.Errorf("invalid P-384 public key: %w", err)
		}
		rawPub := encodeMLDSA87P384InnerPub(mldsa87PK, ecdsaSEC1)
		pubBlob = ssh.Marshal(sshWirePubKey{
			Algo: AlgoMLDSA87P384,
			Key:  rawPub,
		})
		return pubBlob, FingerprintSHA256(pubBlob), nil

	default:
		return nil, "", fmt.Errorf("unsupported raw public key algorithm %q", algo)
	}
}

type asn1ECDSASignature struct {
	R, S *big.Int
}

// AssembleSwiftSignature packs raw signature outputs from Apple Security/CryptoKit
// into a canonical OpenSSH wire signature. For ECDSA, callers supply either ASN.1 DER
// (SecKeyCreateSignature X9.62 output) or fixed-width raw r||s (CryptoKit rawRepresentation).
func AssembleSwiftSignature(algo string, ecdsaDER, ecdsaRawRS, mldsa87Sig []byte) (*ssh.Signature, error) {
	var (
		curve      elliptic.Curve
		scalarSize int
		needMLDSA  bool
	)
	switch algo {
	case AlgoP384:
		curve = elliptic.P384()
		scalarSize = p384ScalarSize
	case AlgoP521:
		curve = elliptic.P521()
		scalarSize = p521ScalarSize
	case AlgoMLDSA87P384:
		curve = elliptic.P384()
		scalarSize = p384ScalarSize
		needMLDSA = true
	default:
		return nil, fmt.Errorf("unsupported swift signature algorithm %q", algo)
	}

	if !needMLDSA && len(mldsa87Sig) != 0 {
		return nil, fmt.Errorf("unexpected mldsa87 signature bytes for %s", algo)
	}
	if needMLDSA && len(mldsa87Sig) != mldsa87SigSize {
		return nil, fmt.Errorf("invalid ML-DSA-87 signature length %d, want %d", len(mldsa87Sig), mldsa87SigSize)
	}

	r, s, err := parseSwiftECDSASignature(curve, scalarSize, ecdsaDER, ecdsaRawRS)
	if err != nil {
		return nil, err
	}

	if !needMLDSA {
		blob := make([]byte, 0, 2*(4+scalarSize+1))
		blob = appendSSHMPInt(blob, r.Bytes())
		blob = appendSSHMPInt(blob, s.Bytes())
		return &ssh.Signature{
			Format: algo,
			Blob:   blob,
		}, nil
	}

	blob := make([]byte, 0, mldsa87SigSize+2*(4+p384ScalarSize+1))
	blob = append(blob, mldsa87Sig...)
	blob = appendSSHMPInt(blob, r.Bytes())
	blob = appendSSHMPInt(blob, s.Bytes())
	return &ssh.Signature{
		Format: AlgoMLDSA87P384,
		Blob:   blob,
	}, nil
}

func parseSwiftECDSASignature(curve elliptic.Curve, scalarSize int, derSig, rawRS []byte) (*big.Int, *big.Int, error) {
	hasDER := len(derSig) > 0
	hasRaw := len(rawRS) > 0
	if hasDER == hasRaw {
		return nil, nil, errors.New("must provide exactly one of ecdsa_der or ecdsa_raw_rs")
	}

	var r, s *big.Int
	if hasDER {
		var parsed asn1ECDSASignature
		rest, err := asn1.Unmarshal(derSig, &parsed)
		if err != nil {
			return nil, nil, fmt.Errorf("parse ECDSA DER signature: %w", err)
		}
		if len(rest) != 0 {
			return nil, nil, fmt.Errorf("unexpected trailing bytes in ECDSA DER signature: %d", len(rest))
		}
		if parsed.R == nil || parsed.S == nil {
			return nil, nil, errors.New("ECDSA DER signature missing r or s")
		}
		r, s = parsed.R, parsed.S
	} else {
		wantLen := 2 * scalarSize
		if len(rawRS) != wantLen {
			return nil, nil, fmt.Errorf("invalid raw ECDSA signature length %d, want %d", len(rawRS), wantLen)
		}
		r = new(big.Int).SetBytes(rawRS[:scalarSize])
		s = new(big.Int).SetBytes(rawRS[scalarSize:])
	}

	order := curve.Params().N
	if r.Sign() <= 0 || s.Sign() <= 0 || r.Cmp(order) >= 0 || s.Cmp(order) >= 0 {
		return nil, nil, errors.New("ECDSA signature scalar out of range")
	}
	return r, s, nil
}

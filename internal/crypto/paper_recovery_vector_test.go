// Copyright 2027 Gavin Carothers
// SPDX-License-Identifier: Apache-2.0

package crypto

import (
	"bytes"
	"crypto/elliptic"
	"crypto/hkdf"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"strings"
	"testing"

	"golang.org/x/crypto/argon2"
)

const (
	bech32mConst   = uint32(0x2bc830a3)
	bech32Alphabet = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"

	psrecHRP          = "psrec"
	psrecAlgoMLDSA87  = byte(0x01)
	psrecArgon2Time   = byte(3)
	psrecArgon2MemLog = byte(16) // 2^16 KiB = 65536 KiB (64 MiB)
	psrecArgon2Thread = byte(4)

	psrecSaltDomain   = "PSREC1-SALT"
	psrecHKDFSalt     = "PSREC1-HKDF-V1"
	psrecMLDSA87Info  = "PSREC1-MLDSA87-SEED"
	psrecP384InfoBase = "PSREC1-P384-SCALAR"
	psrecP384OrderHex = "ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973"
)

var bech32Generator = [5]uint32{0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3}

func bech32Polymod(values []byte) uint32 {
	chk := uint32(1)
	for _, v := range values {
		top := chk >> 25
		chk = (chk&0x1ffffff)<<5 ^ uint32(v)
		for i := range 5 {
			if (top>>i)&1 == 1 {
				chk ^= bech32Generator[i]
			}
		}
	}
	return chk
}

func bech32HRPExpand(hrp string) []byte {
	out := make([]byte, 0, len(hrp)*2+1)
	for i := range len(hrp) {
		out = append(out, hrp[i]>>5)
	}
	out = append(out, 0)
	for i := range len(hrp) {
		out = append(out, hrp[i]&31)
	}
	return out
}

func bech32mEncode(hrp string, data5 []byte) (string, error) {
	if len(hrp) == 0 {
		return "", errors.New("bech32m: empty HRP")
	}
	for i := range len(hrp) {
		c := hrp[i]
		if c < 33 || c > 126 || (c >= 'A' && c <= 'Z') {
			return "", fmt.Errorf("bech32m: invalid HRP byte 0x%02x", c)
		}
	}
	if len(hrp)+1+len(data5)+6 > 90 {
		return "", errors.New("bech32m: encoded length exceeds 90")
	}
	values := make([]byte, 0, len(hrp)*2+1+len(data5)+6)
	values = append(values, bech32HRPExpand(hrp)...)
	values = append(values, data5...)
	values = append(values, 0, 0, 0, 0, 0, 0)
	polymod := bech32Polymod(values) ^ bech32mConst

	var b strings.Builder
	b.Grow(len(hrp) + 1 + len(data5) + 6)
	b.WriteString(hrp)
	b.WriteByte('1')
	for _, v := range data5 {
		if v >= 32 {
			return "", fmt.Errorf("bech32m: data value %d out of range", v)
		}
		b.WriteByte(bech32Alphabet[v])
	}
	for i := range 6 {
		b.WriteByte(bech32Alphabet[(polymod>>uint(5*(5-i)))&31])
	}
	return b.String(), nil
}

func bech32mDecode(s string) (hrp string, data5 []byte, err error) {
	if len(s) < 8 || len(s) > 90 {
		return "", nil, fmt.Errorf("bech32m: invalid length %d", len(s))
	}
	var hasLower, hasUpper bool
	for i := range len(s) {
		c := s[i]
		if c < 33 || c > 126 {
			return "", nil, fmt.Errorf("bech32m: byte 0x%02x out of range", c)
		}
		if c >= 'a' && c <= 'z' {
			hasLower = true
		} else if c >= 'A' && c <= 'Z' {
			hasUpper = true
		}
	}
	if hasLower && hasUpper {
		return "", nil, errors.New("bech32m: mixed case")
	}
	lower := strings.ToLower(s)
	pos := strings.LastIndexByte(lower, '1')
	if pos < 1 || pos+7 > len(lower) {
		return "", nil, errors.New("bech32m: invalid separator position")
	}
	hrp = lower[:pos]
	dataPart := lower[pos+1:]
	values := make([]byte, len(dataPart))
	for i := range len(dataPart) {
		idx := strings.IndexByte(bech32Alphabet, dataPart[i])
		if idx < 0 {
			return "", nil, fmt.Errorf("bech32m: invalid data character %q", dataPart[i])
		}
		values[i] = byte(idx)
	}
	combined := append(bech32HRPExpand(hrp), values...)
	if bech32Polymod(combined) != bech32mConst {
		return "", nil, errors.New("bech32m: checksum mismatch")
	}
	return hrp, values[:len(values)-6], nil
}

func convertBits(data []byte, fromBits, toBits uint, pad bool) ([]byte, error) {
	acc := uint32(0)
	bits := uint(0)
	maxv := uint32((1 << toBits) - 1)
	maxAcc := uint32((1 << (fromBits + toBits - 1)) - 1)
	out := make([]byte, 0, (len(data)*int(fromBits)+int(toBits)-1)/int(toBits))
	for _, value := range data {
		if uint32(value)>>fromBits != 0 {
			return nil, fmt.Errorf("bech32m: invalid input value %d for %d bits", value, fromBits)
		}
		acc = ((acc << fromBits) | uint32(value)) & maxAcc
		bits += fromBits
		for bits >= toBits {
			bits -= toBits
			out = append(out, byte((acc>>bits)&maxv))
		}
	}
	if pad {
		if bits > 0 {
			out = append(out, byte((acc<<(toBits-bits))&maxv))
		}
	} else if bits >= fromBits || ((acc<<(toBits-bits))&maxv) != 0 {
		return nil, errors.New("bech32m: invalid padding bits")
	}
	return out, nil
}

func TestBech32mBIP350Vectors(t *testing.T) {
	valid := []string{
		"A1LQFN3A",
		"a1lqfn3a",
		"an83characterlonghumanreadablepartthatcontainsthetheexcludedcharactersbioandnumber11sg7hg6",
		"abcdef1l7aum6echk45nj3s0wdvt2fg8x9yrzpqzd3ryx",
		"11llllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllludsr8",
		"split1checkupstagehandshakeupstreamerranterredcaperredlc445v",
		"?1v759aa",
	}
	for _, vec := range valid {
		t.Run("valid/"+vec, func(t *testing.T) {
			hrp, data5, err := bech32mDecode(vec)
			if err != nil {
				t.Fatalf("bech32mDecode(%q) failed: %v", vec, err)
			}
			got, err := bech32mEncode(hrp, data5)
			if err != nil {
				t.Fatalf("bech32mEncode(%q) failed: %v", hrp, err)
			}
			if got != strings.ToLower(vec) {
				t.Fatalf("round-trip got %q, want %q", got, strings.ToLower(vec))
			}
		})
	}

	invalid := []struct {
		name string
		vec  string
	}{
		{"hrp_space", "\x201xj0phk"},
		{"hrp_del", "\x7f1g6xzxy"},
		{"hrp_high_bit", "\x801vctc34"},
		{"too_long", "an84characterslonghumanreadablepartthatcontainsthetheexcludedcharactersbioandnumber11d6pts4"},
		{"no_separator", "qyrz8wqd2c9m"},
		{"empty_hrp", "1qyrz8wqd2c9m"},
		{"invalid_char_b", "y1b0jsk6g"},
		{"invalid_char_i", "lt1igcx5c0"},
		{"invalid_char_o", "in1muywd"},
		{"bech32_const_lower", "a12uel5l"},
		{"bech32_const_upper", "A12UEL5L"},
		{"mixed_case_short", "A1lqfn3a"},
		{"mixed_case_long", "Abcdef1l7aum6echk45nj3s0wdvt2fg8x9yrzpqzd3ryx"},
		{"bad_checksum", "a1lqfn3p"},
		{"too_short", "a1lqfn3"},
		{"empty", ""},
	}
	for _, tc := range invalid {
		t.Run("invalid/"+tc.name, func(t *testing.T) {
			if _, _, err := bech32mDecode(tc.vec); err == nil {
				t.Fatalf("bech32mDecode(%q) succeeded, want error", tc.vec)
			}
		})
	}
}

func TestPSREC1GoldenVector(t *testing.T) {
	// Pinned canonical PSREC1 golden vector values (reused verbatim in Swift tests and docs/paper-recovery.md).
	const (
		wantPaperSeedHex   = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
		passphrase         = "correct horse battery staple"
		wantHeader4Hex     = "01031004"
		wantSalt16Hex      = "95f756a130e8dfe2e3c6387db7d3ef81"
		wantStretched32Hex = "6bb2085a9ea8a1513fa946f5c54368cfe5030932a663d9fbcc8829f4f86ae299"
		wantMLDSA87SeedHex = "1c7fe8931386f6a0254e2e8495d6059eb5bea956c6529b1d564a6e9c4101b5d5"
		wantP384ScalarHex  = "7de44575f8bab6abe6a62889d62c7d903e0fac779f5180a97a89aca966eac38f22515b115cb3f6e48bcb689c0b399a44"
		wantP384Counter    = 0
		wantPubKeyCheckHex = "0d1c5317"
		wantPSREC1         = "PSREC1QYP3QPQDR3F3WQQPQGPSGPGXQUYQJZSTPSXSURCSZYFPX9Q4ZCT3SXG6RVWP68SLXZ68QW"
		wantPubKeyBlobLen  = 2717
		wantPubBlobSHA256  = "0d1c53178d208ffcb39c4456fa5f898ae896683918133a64409d6d1c35549858"
		wantFingerprint    = "SHA256:DRxTF40gj/yznERW+l+JiuiWaDkYEzpkQJ1tHDVUmFg"
	)

	paperSeed, err := hex.DecodeString(wantPaperSeedHex)
	if err != nil {
		t.Fatalf("decode paper seed: %v", err)
	}
	header4 := []byte{psrecAlgoMLDSA87, psrecArgon2Time, psrecArgon2MemLog, psrecArgon2Thread}
	if got := hex.EncodeToString(header4); got != wantHeader4Hex {
		t.Fatalf("header4 = %s, want %s", got, wantHeader4Hex)
	}

	// Step 2: salt16 = SHA256("PSREC1-SALT" || header4 || paper_seed)[0:16]
	saltInput := make([]byte, 0, len(psrecSaltDomain)+len(header4)+len(paperSeed))
	saltInput = append(saltInput, psrecSaltDomain...)
	saltInput = append(saltInput, header4...)
	saltInput = append(saltInput, paperSeed...)
	saltSum := sha256.Sum256(saltInput)
	salt16 := saltSum[:16]

	// Step 3: stretched32 = Argon2id(passphrase, salt16, t=3, m=65536 KiB, p=4, len=32)
	stretched32 := argon2.IDKey([]byte(passphrase), salt16, 3, 65536, 4, 32)
	defer clear(stretched32)

	// Step 4: prk = HKDF-SHA512-Extract(salt="PSREC1-HKDF-V1", ikm=stretched32 || paper_seed)
	ikm := make([]byte, 0, len(stretched32)+len(paperSeed))
	ikm = append(ikm, stretched32...)
	ikm = append(ikm, paperSeed...)
	defer clear(ikm)
	prk, err := hkdf.Extract(sha512.New, ikm, []byte(psrecHKDFSalt))
	if err != nil {
		t.Fatalf("hkdf.Extract: %v", err)
	}
	defer clear(prk)

	// Step 5: mldsa87Seed32 = HKDF-SHA512-Expand(prk, info="PSREC1-MLDSA87-SEED", len=32)
	mldsa87Seed32, err := hkdf.Expand(sha512.New, prk, psrecMLDSA87Info, 32)
	if err != nil {
		t.Fatalf("hkdf.Expand ML-DSA-87 seed: %v", err)
	}
	defer clear(mldsa87Seed32)

	// Step 6: P-384 counter rejection against n_P384.
	p384Order := elliptic.P384().Params().N
	if got := p384Order.Text(16); got != psrecP384OrderHex {
		t.Fatalf("n_P384 = %s, want %s", got, psrecP384OrderHex)
	}
	var p384Scalar48 []byte
	foundCounter := -1
	for counter := range 256 {
		info := append([]byte(psrecP384InfoBase), byte(counter))
		cand, err := hkdf.Expand(sha512.New, prk, string(info), 48)
		if err != nil {
			t.Fatalf("hkdf.Expand P-384 scalar counter=%d: %v", counter, err)
		}
		v := new(big.Int).SetBytes(cand)
		if v.Sign() > 0 && v.Cmp(p384Order) < 0 {
			p384Scalar48 = cand
			foundCounter = counter
			break
		}
		clear(cand)
	}
	if p384Scalar48 == nil {
		t.Fatal("all 256 P-384 scalar candidates rejected")
	}
	defer clear(p384Scalar48)

	// Step 7: Derive OpenSSH public key blob, pubkey_check, fingerprint, and PSREC1 Bech32m string.
	envelope80 := make([]byte, 0, len(mldsa87Seed32)+len(p384Scalar48))
	envelope80 = append(envelope80, mldsa87Seed32...)
	envelope80 = append(envelope80, p384Scalar48...)
	defer clear(envelope80)

	pubKeyBlob, fingerprint, err := PublicKeyFromPrivateEnvelope(AlgoMLDSA87P384, envelope80)
	if err != nil {
		t.Fatalf("PublicKeyFromPrivateEnvelope: %v", err)
	}
	if len(pubKeyBlob) != wantPubKeyBlobLen {
		t.Fatalf("len(pubKeyBlob) = %d, want %d", len(pubKeyBlob), wantPubKeyBlobLen)
	}
	pubSum := sha256.Sum256(pubKeyBlob)
	pubkeyCheck4 := pubSum[:4]

	payload40 := make([]byte, 0, 40)
	payload40 = append(payload40, header4...)
	payload40 = append(payload40, pubkeyCheck4...)
	payload40 = append(payload40, paperSeed...)
	if len(payload40) != 40 {
		t.Fatalf("len(payload40) = %d, want 40", len(payload40))
	}

	data5, err := convertBits(payload40, 8, 5, false)
	if err != nil {
		t.Fatalf("convertBits 8->5: %v", err)
	}
	if len(data5) != 64 {
		t.Fatalf("len(data5) = %d, want 64", len(data5))
	}
	encodedLower, err := bech32mEncode(psrecHRP, data5)
	if err != nil {
		t.Fatalf("bech32mEncode: %v", err)
	}
	psrec1 := strings.ToUpper(encodedLower)
	if len(psrec1) != 76 || !strings.HasPrefix(psrec1, "PSREC1") {
		t.Fatalf("unexpected PSREC1 encoding: len=%d val=%q", len(psrec1), psrec1)
	}

	// Verify decode round-trip back to payload40.
	decodedHRP, decodedData5, err := bech32mDecode(psrec1)
	if err != nil {
		t.Fatalf("bech32mDecode(psrec1): %v", err)
	}
	if decodedHRP != psrecHRP {
		t.Fatalf("decoded HRP = %q, want %q", decodedHRP, psrecHRP)
	}
	decodedPayload, err := convertBits(decodedData5, 5, 8, false)
	if err != nil {
		t.Fatalf("convertBits 5->8: %v", err)
	}
	if !bytes.Equal(decodedPayload, payload40) {
		t.Fatalf("decoded payload mismatch")
	}

	t.Logf("PSREC1 vector:\n  salt16=%x\n  stretched32=%x\n  mldsa87Seed32=%x\n  p384Scalar48=%x\n  p384Counter=%d\n  pubkeyCheck4=%x\n  psrec1=%s\n  pubKeyBlobSHA256=%x\n  fingerprint=%s",
		salt16, stretched32, mldsa87Seed32, p384Scalar48, foundCounter, pubkeyCheck4, psrec1, pubSum, fingerprint)

	if got := hex.EncodeToString(salt16); got != wantSalt16Hex {
		t.Errorf("salt16 = %s, want %s", got, wantSalt16Hex)
	}
	if got := hex.EncodeToString(stretched32); got != wantStretched32Hex {
		t.Errorf("stretched32 = %s, want %s", got, wantStretched32Hex)
	}
	if got := hex.EncodeToString(mldsa87Seed32); got != wantMLDSA87SeedHex {
		t.Errorf("mldsa87Seed32 = %s, want %s", got, wantMLDSA87SeedHex)
	}
	if got := hex.EncodeToString(p384Scalar48); got != wantP384ScalarHex {
		t.Errorf("p384Scalar48 = %s, want %s", got, wantP384ScalarHex)
	}
	if foundCounter != wantP384Counter {
		t.Errorf("p384Counter = %d, want %d", foundCounter, wantP384Counter)
	}
	if got := hex.EncodeToString(pubkeyCheck4); got != wantPubKeyCheckHex {
		t.Errorf("pubkeyCheck4 = %s, want %s", got, wantPubKeyCheckHex)
	}
	if psrec1 != wantPSREC1 {
		t.Errorf("psrec1 = %s, want %s", psrec1, wantPSREC1)
	}
	if got := hex.EncodeToString(pubSum[:]); got != wantPubBlobSHA256 {
		t.Errorf("pubKeyBlobSHA256 = %s, want %s", got, wantPubBlobSHA256)
	}
	if fingerprint != wantFingerprint {
		t.Errorf("fingerprint = %s, want %s", fingerprint, wantFingerprint)
	}

	// Sign and verify a sample message with the derived envelope.
	msg := []byte("pocket-signer PSREC1 golden vector signing check")
	sig, err := SignWithEnvelope(AlgoMLDSA87P384, envelope80, msg)
	if err != nil {
		t.Fatalf("SignWithEnvelope: %v", err)
	}
	if err := VerifySignature(pubKeyBlob, msg, sig); err != nil {
		t.Fatalf("VerifySignature: %v", err)
	}
}

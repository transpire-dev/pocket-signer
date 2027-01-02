// Copyright 2027 Gavin Carothers
// SPDX-License-Identifier: Apache-2.0

package crypto

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"slices"
	"sort"
	"time"

	"golang.org/x/crypto/ssh"
)

const certNonceSize = 32

type CertParams struct {
	SubjectPubBlob  []byte
	CertType        uint32
	Serial          uint64
	KeyID           string
	ValidPrincipals []string
	ValidAfter      time.Time
	ValidBefore     time.Time
	CriticalOptions map[string]string
	Extensions      map[string]string
	CAPubBlob       []byte
}

type UnsignedCert struct {
	toSign    []byte
	caPubBlob []byte
}

type ParsedCert struct {
	CertType           uint32
	KeyAlgo            string
	SubjectPubBlob     []byte
	SubjectFingerprint string
	Serial             uint64
	KeyID              string
	ValidPrincipals    []string
	ValidAfter         time.Time
	ValidBefore        time.Time
	CriticalOptions    map[string]string
	Extensions         map[string]string
	CAPubBlob          []byte
	CAFingerprint      string
	CertAlgo           string
}

var certAlgoToKeyAlgo = map[string]string{
	ssh.CertAlgoED25519v01:  ssh.KeyAlgoED25519,
	ssh.CertAlgoECDSA256v01: ssh.KeyAlgoECDSA256,
	ssh.CertAlgoECDSA384v01: ssh.KeyAlgoECDSA384,
	ssh.CertAlgoECDSA521v01: ssh.KeyAlgoECDSA521,
	ssh.CertAlgoRSAv01:      ssh.KeyAlgoRSA,
	AlgoMLDSA44Ed25519Cert:  AlgoMLDSA44Ed25519,
	AlgoMLDSA87P384Cert:     AlgoMLDSA87P384,
}

// IsCertAlgorithm reports whether algo is a known SSH certificate algorithm.
func IsCertAlgorithm(algo string) bool {
	_, ok := certAlgoToKeyAlgo[algo]
	return ok
}

func keyAlgoToCertAlgo(keyAlgo string) (string, error) {
	switch keyAlgo {
	case AlgoP384:
		return ssh.CertAlgoECDSA384v01, nil
	case AlgoP521:
		return ssh.CertAlgoECDSA521v01, nil
	case AlgoEd25519:
		return ssh.CertAlgoED25519v01, nil
	case AlgoMLDSA44Ed25519:
		return AlgoMLDSA44Ed25519Cert, nil
	case AlgoMLDSA87P384:
		return AlgoMLDSA87P384Cert, nil
	case ssh.KeyAlgoECDSA256:
		return ssh.CertAlgoECDSA256v01, nil
	case ssh.KeyAlgoRSA:
		return ssh.CertAlgoRSAv01, nil
	default:
		return "", fmt.Errorf("unsupported certificate subject key algorithm %q", keyAlgo)
	}
}

func validateRawCAPublicKey(blob []byte) error {
	caAlgo, _, err := ParsePublicKeyBlob(blob)
	if err != nil {
		return err
	}
	if _, ok := certAlgoToKeyAlgo[caAlgo]; ok {
		return fmt.Errorf("CA key must be a raw public key, not certificate %q", caAlgo)
	}
	return nil
}

func unmarshalCertSignature(sigWire []byte) (*ssh.Signature, error) {
	var sig ssh.Signature
	if err := ssh.Unmarshal(sigWire, &sig); err != nil {
		return nil, fmt.Errorf("unmarshal certificate signature: %w", err)
	}
	if len(sig.Rest) != 0 {
		return nil, fmt.Errorf("unexpected trailing bytes in certificate signature: %d", len(sig.Rest))
	}
	return &sig, nil
}

func BuildCertToSign(p CertParams) (toSign []byte, unsignedCert *UnsignedCert, err error) {
	if p.CertType != ssh.UserCert && p.CertType != ssh.HostCert {
		return nil, nil, fmt.Errorf("invalid cert type %d (want UserCert=%d or HostCert=%d)", p.CertType, ssh.UserCert, ssh.HostCert)
	}
	subAlgo, _, err := ParsePublicKeyBlob(p.SubjectPubBlob)
	if err != nil {
		return nil, nil, fmt.Errorf("invalid subject public key: %w", err)
	}
	certAlgo, err := keyAlgoToCertAlgo(subAlgo)
	if err != nil {
		return nil, nil, err
	}
	if err := validateRawCAPublicKey(p.CAPubBlob); err != nil {
		return nil, nil, fmt.Errorf("invalid CA public key: %w", err)
	}
	if !p.ValidBefore.After(p.ValidAfter) {
		return nil, nil, errors.New("ValidBefore must be after ValidAfter")
	}
	validAfter := p.ValidAfter.Unix()
	validBefore := p.ValidBefore.Unix()
	if validAfter < 0 || validBefore < 0 {
		return nil, nil, errors.New("certificate validity timestamps must be >= 0")
	}

	nonce := make([]byte, certNonceSize)
	if _, err := rand.Read(nonce); err != nil {
		return nil, nil, fmt.Errorf("generate cert nonce: %w", err)
	}

	// Strip the leading string(subAlgo) from SubjectPubBlob to obtain the cert key body fields.
	r := newSSHReader(p.SubjectPubBlob)
	if _, err := r.readString(); err != nil {
		return nil, nil, fmt.Errorf("read subject algorithm prefix: %w", err)
	}
	subjectKeyFields := r.rest()

	var buf bytes.Buffer
	writeSSHString(&buf, []byte(certAlgo))
	writeSSHString(&buf, nonce)
	buf.Write(subjectKeyFields)
	writeUint64(&buf, p.Serial)
	writeUint32(&buf, p.CertType)
	writeSSHString(&buf, []byte(p.KeyID))
	writeSSHString(&buf, encodeStringList(p.ValidPrincipals))
	writeUint64(&buf, uint64(validAfter))
	writeUint64(&buf, uint64(validBefore))
	writeSSHString(&buf, encodeTuples(p.CriticalOptions))
	writeSSHString(&buf, encodeTuples(p.Extensions))
	writeSSHString(&buf, nil) // reserved
	writeSSHString(&buf, p.CAPubBlob)

	toSign = buf.Bytes()
	unsignedCert = &UnsignedCert{
		toSign:    bytes.Clone(toSign),
		caPubBlob: bytes.Clone(p.CAPubBlob),
	}
	return toSign, unsignedCert, nil
}

func FinalizeCert(unsigned *UnsignedCert, sig *ssh.Signature) (certBlob []byte, err error) {
	if unsigned == nil || len(unsigned.toSign) == 0 || len(unsigned.caPubBlob) == 0 {
		return nil, errors.New("invalid unsigned certificate")
	}
	if err := VerifySignature(unsigned.caPubBlob, unsigned.toSign, sig); err != nil {
		return nil, fmt.Errorf("certificate signature does not verify against CA key: %w", err)
	}
	var buf bytes.Buffer
	buf.Write(unsigned.toSign)
	writeSSHString(&buf, ssh.Marshal(sig))
	return buf.Bytes(), nil
}

func ParseCertForSigning(toSign []byte) (*ParsedCert, error) {
	parsed, r, err := parseCertPrefix(toSign)
	if err != nil {
		return nil, err
	}
	if !r.eof() {
		return nil, fmt.Errorf("unexpected trailing bytes in unsigned certificate: %d", len(r.rest()))
	}
	return parsed, nil
}

func VerifyCert(certBlob []byte, expectedCAPubBlob []byte, now time.Time) (*ParsedCert, error) {
	if err := validateRawCAPublicKey(expectedCAPubBlob); err != nil {
		return nil, fmt.Errorf("invalid expected CA public key: %w", err)
	}
	parsed, r, err := parseCertPrefix(certBlob)
	if err != nil {
		return nil, err
	}
	sigWire, err := r.readBytes()
	if err != nil {
		return nil, fmt.Errorf("read certificate signature: %w", err)
	}
	if !r.eof() {
		return nil, fmt.Errorf("unexpected trailing bytes in certificate: %d", len(r.rest()))
	}
	if !bytes.Equal(parsed.CAPubBlob, expectedCAPubBlob) {
		return nil, errors.New("certificate CA key does not match expected CA")
	}

	sig, err := unmarshalCertSignature(sigWire)
	if err != nil {
		return nil, err
	}

	signedLen := len(certBlob) - len(sigWire) - 4
	if err := VerifySignature(parsed.CAPubBlob, certBlob[:signedLen], sig); err != nil {
		return nil, fmt.Errorf("verify certificate signature: %w", err)
	}

	if now.Before(parsed.ValidAfter) {
		return nil, fmt.Errorf("certificate not valid until %s", parsed.ValidAfter.UTC().Format(time.RFC3339))
	}
	if !now.Before(parsed.ValidBefore) {
		return nil, fmt.Errorf("certificate expired at %s", parsed.ValidBefore.UTC().Format(time.RFC3339))
	}
	return parsed, nil
}

// ParseCert parses and validates the structure of a complete SSH certificate blob.
func ParseCert(certBlob []byte) (*ParsedCert, error) {
	return parseCertBlobStructure(certBlob)
}

func parseCertBlobStructure(certBlob []byte) (*ParsedCert, error) {
	parsed, r, err := parseCertPrefix(certBlob)
	if err != nil {
		return nil, err
	}
	sigWire, err := r.readBytes()
	if err != nil {
		return nil, fmt.Errorf("read certificate signature: %w", err)
	}
	if !r.eof() {
		return nil, fmt.Errorf("unexpected trailing bytes in certificate: %d", len(r.rest()))
	}
	if _, err := unmarshalCertSignature(sigWire); err != nil {
		return nil, err
	}
	return parsed, nil
}

func parseCertPrefix(data []byte) (*ParsedCert, *sshReader, error) {
	r := newSSHReader(data)
	certAlgo, err := r.readString()
	if err != nil {
		return nil, nil, fmt.Errorf("read cert algorithm: %w", err)
	}
	keyAlgo, ok := certAlgoToKeyAlgo[certAlgo]
	if !ok {
		return nil, nil, fmt.Errorf("unsupported certificate algorithm %q", certAlgo)
	}
	if _, err := r.readBytes(); err != nil { // nonce
		return nil, nil, fmt.Errorf("read cert nonce: %w", err)
	}

	subjectFieldsStart := r.pos
	if err := skipSubjectKeyFields(r, keyAlgo); err != nil {
		return nil, nil, fmt.Errorf("read cert subject key (%s): %w", keyAlgo, err)
	}
	subjectFields := data[subjectFieldsStart:r.pos]

	var subBuf bytes.Buffer
	writeSSHString(&subBuf, []byte(keyAlgo))
	subBuf.Write(subjectFields)
	subjectPubBlob := subBuf.Bytes()
	if _, _, err := ParsePublicKeyBlob(subjectPubBlob); err != nil {
		return nil, nil, fmt.Errorf("invalid cert subject key: %w", err)
	}

	serial, err := r.readUint64()
	if err != nil {
		return nil, nil, fmt.Errorf("read cert serial: %w", err)
	}
	certType, err := r.readUint32()
	if err != nil {
		return nil, nil, fmt.Errorf("read cert type: %w", err)
	}
	if certType != ssh.UserCert && certType != ssh.HostCert {
		return nil, nil, fmt.Errorf("invalid cert type %d", certType)
	}
	keyID, err := r.readString()
	if err != nil {
		return nil, nil, fmt.Errorf("read cert key_id: %w", err)
	}
	principalsRaw, err := r.readBytes()
	if err != nil {
		return nil, nil, fmt.Errorf("read cert valid_principals: %w", err)
	}
	validPrincipals, err := decodeStringList(principalsRaw)
	if err != nil {
		return nil, nil, fmt.Errorf("decode cert valid_principals: %w", err)
	}
	validAfterRaw, err := r.readUint64()
	if err != nil {
		return nil, nil, fmt.Errorf("read cert valid_after: %w", err)
	}
	validBeforeRaw, err := r.readUint64()
	if err != nil {
		return nil, nil, fmt.Errorf("read cert valid_before: %w", err)
	}
	critRaw, err := r.readBytes()
	if err != nil {
		return nil, nil, fmt.Errorf("read cert critical_options: %w", err)
	}
	critOpts, err := decodeTuples(critRaw)
	if err != nil {
		return nil, nil, fmt.Errorf("decode cert critical_options: %w", err)
	}
	extRaw, err := r.readBytes()
	if err != nil {
		return nil, nil, fmt.Errorf("read cert extensions: %w", err)
	}
	exts, err := decodeTuples(extRaw)
	if err != nil {
		return nil, nil, fmt.Errorf("decode cert extensions: %w", err)
	}
	if _, err := r.readBytes(); err != nil { // reserved
		return nil, nil, fmt.Errorf("read cert reserved: %w", err)
	}
	caPubBlob, err := r.readBytes()
	if err != nil {
		return nil, nil, fmt.Errorf("read cert signature_key: %w", err)
	}
	if err := validateRawCAPublicKey(caPubBlob); err != nil {
		return nil, nil, fmt.Errorf("invalid cert CA key: %w", err)
	}

	return &ParsedCert{
		CertType:           certType,
		KeyAlgo:            keyAlgo,
		SubjectPubBlob:     subjectPubBlob,
		SubjectFingerprint: FingerprintSHA256(subjectPubBlob),
		Serial:             serial,
		KeyID:              keyID,
		ValidPrincipals:    validPrincipals,
		ValidAfter:         uint64ToTime(validAfterRaw),
		ValidBefore:        uint64ToTime(validBeforeRaw),
		CriticalOptions:    critOpts,
		Extensions:         exts,
		CAPubBlob:          bytes.Clone(caPubBlob),
		CAFingerprint:      FingerprintSHA256(caPubBlob),
		CertAlgo:           certAlgo,
	}, r, nil
}

func skipSubjectKeyFields(r *sshReader, keyAlgo string) error {
	switch keyAlgo {
	case AlgoEd25519, AlgoMLDSA44Ed25519, AlgoMLDSA87P384:
		_, err := r.readBytes()
		return err
	case ssh.KeyAlgoECDSA256, AlgoP384, AlgoP521:
		if _, err := r.readBytes(); err != nil { // curve identifier
			return err
		}
		_, err := r.readBytes() // EC point
		return err
	case ssh.KeyAlgoRSA:
		if _, err := r.readBytes(); err != nil { // e
			return err
		}
		_, err := r.readBytes() // n
		return err
	default:
		return fmt.Errorf("unsupported subject key algorithm %q", keyAlgo)
	}
}

func uint64ToTime(v uint64) time.Time {
	if v > math.MaxInt64 {
		return time.Unix(math.MaxInt64, 0).UTC()
	}
	return time.Unix(int64(v), 0).UTC()
}

func encodeStringList(ss []string) []byte {
	var buf bytes.Buffer
	for _, s := range ss {
		writeSSHString(&buf, []byte(s))
	}
	return buf.Bytes()
}

func decodeStringList(data []byte) ([]string, error) {
	r := newSSHReader(data)
	var out []string
	for !r.eof() {
		s, err := r.readString()
		if err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, nil
}

func encodeTuples(m map[string]string) []byte {
	if len(m) == 0 {
		return nil
	}
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var buf bytes.Buffer
	for _, k := range keys {
		writeSSHString(&buf, []byte(k))
		v := m[k]
		if v == "" {
			writeSSHString(&buf, nil)
		} else {
			var inner bytes.Buffer
			writeSSHString(&inner, []byte(v))
			writeSSHString(&buf, inner.Bytes())
		}
	}
	return buf.Bytes()
}

func decodeTuples(data []byte) (map[string]string, error) {
	r := newSSHReader(data)
	out := make(map[string]string)
	var lastKey string
	haveLast := false
	for !r.eof() {
		k, err := r.readString()
		if err != nil {
			return nil, err
		}
		if haveLast && k <= lastKey {
			return nil, fmt.Errorf("certificate options not in lexical order: %q after %q", k, lastKey)
		}
		lastKey = k
		haveLast = true

		rawVal, err := r.readBytes()
		if err != nil {
			return nil, err
		}
		if len(rawVal) == 0 {
			out[k] = ""
			continue
		}
		vr := newSSHReader(rawVal)
		val, err := vr.readString()
		if err != nil {
			return nil, err
		}
		if !vr.eof() {
			return nil, fmt.Errorf("trailing bytes in certificate option %q value", k)
		}
		out[k] = val
	}
	return out, nil
}

func writeUint32(buf *bytes.Buffer, v uint32) {
	var b [4]byte
	binary.BigEndian.PutUint32(b[:], v)
	buf.Write(b[:])
}

func writeUint64(buf *bytes.Buffer, v uint64) {
	var b [8]byte
	binary.BigEndian.PutUint64(b[:], v)
	buf.Write(b[:])
}

func writeSSHString(buf *bytes.Buffer, b []byte) {
	writeUint32(buf, uint32(len(b)))
	buf.Write(b)
}

type sshReader struct {
	data []byte
	pos  int
}

func newSSHReader(data []byte) *sshReader {
	return &sshReader{data: data}
}

func (r *sshReader) eof() bool {
	return r.pos >= len(r.data)
}

func (r *sshReader) rest() []byte {
	return r.data[r.pos:]
}

func (r *sshReader) readUint32() (uint32, error) {
	if len(r.data)-r.pos < 4 {
		return 0, errors.New("short read for uint32")
	}
	v := binary.BigEndian.Uint32(r.data[r.pos : r.pos+4])
	r.pos += 4
	return v, nil
}

func (r *sshReader) readUint64() (uint64, error) {
	if len(r.data)-r.pos < 8 {
		return 0, errors.New("short read for uint64")
	}
	v := binary.BigEndian.Uint64(r.data[r.pos : r.pos+8])
	r.pos += 8
	return v, nil
}

func (r *sshReader) readBytes() ([]byte, error) {
	n, err := r.readUint32()
	if err != nil {
		return nil, err
	}
	if uint64(n) > uint64(len(r.data)-r.pos) {
		return nil, errors.New("length prefix exceeds buffer")
	}
	out := r.data[r.pos : r.pos+int(n)]
	r.pos += int(n)
	return slices.Clone(out), nil
}

func (r *sshReader) readString() (string, error) {
	b, err := r.readBytes()
	if err != nil {
		return "", err
	}
	return string(b), nil
}

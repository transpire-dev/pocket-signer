// Copyright 2027 Gavin Carothers
// SPDX-License-Identifier: Apache-2.0

package inspect

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"sort"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/transpire-dev/pocket-signer/internal/crypto"
)

const (
	KindSSHUserAuth        = "ssh_userauth"
	KindSSHSIG             = "ssh_sig"
	KindSSHCertificate     = "ssh_certificate"
	KindAllmyramApproval   = "allmyram_approval"
	KindAllmyramRevocation = "allmyram_revocation"
	KindAllmyramSinkRecord = "allmyram_sink_record"
	KindUnknownRaw         = "unknown_raw"

	allmyramApprovalPrefix   = "allmyram-client-key-v1\x00"
	allmyramRevocationPrefix = "allmyram-revoke-v1\x00"
	allmyramSinkRecordPrefix = "allmyram-sink-record-v1\x00"
	allmyramDayKeyID         = "allmyram day key"
	allmyramDayPrincipal     = "allmyram-day-key"
	// allmyram allows five minutes of clock skew at each end.
	maxDaySpan  = 24*time.Hour + 10*time.Minute
	sshsigMagic = "SSHSIG"

	sshMsgUserAuthRequest = 50
	allmyramNodeKeySize   = 32
)

var knownCertAlgos = map[string]struct{}{
	ssh.CertAlgoED25519v01:        {},
	ssh.CertAlgoECDSA256v01:       {},
	ssh.CertAlgoECDSA384v01:       {},
	ssh.CertAlgoECDSA521v01:       {},
	ssh.CertAlgoRSAv01:            {},
	crypto.AlgoMLDSA44Ed25519Cert: {},
	crypto.AlgoMLDSA87P384Cert:    {},
}

type Field struct {
	Label string `json:"label"`
	Value string `json:"value"`
}

type Summary struct {
	Kind          string   `json:"kind"`
	Title         string   `json:"title"`
	Subtitle      string   `json:"subtitle,omitempty"`
	HighRisk      bool     `json:"high_risk"`
	Warnings      []string `json:"warnings,omitempty"`
	Fields        []Field  `json:"fields"`
	PayloadSHA256 string   `json:"payload_sha256"`
	PayloadBytes  int      `json:"payload_bytes"`
}

// Inspect parses the raw bytes to be signed into a verified, human-readable Summary.
// Every structured parser requires zero trailing bytes; malformed or unrecognized
// payloads fall back to KindUnknownRaw with HighRisk set to true and a warning.
func Inspect(toSign []byte, keyAlgo string, keyFingerprint string) Summary {
	sum := sha256.Sum256(toSign)
	payloadSHA256 := hex.EncodeToString(sum[:])
	payloadBytes := len(toSign)

	switch {
	case bytes.HasPrefix(toSign, []byte(allmyramApprovalPrefix)):
		s, err := inspectAllmyramPair(
			toSign[len(allmyramApprovalPrefix):],
			KindAllmyramApproval,
			"Approve allmyram client key",
			"Client key",
			false,
			keyFingerprint,
		)
		if err != nil {
			return unknownFallback(payloadSHA256, payloadBytes, keyAlgo, keyFingerprint,
				fmt.Sprintf("Malformed allmyram approval payload: %v", err))
		}
		s.PayloadSHA256 = payloadSHA256
		s.PayloadBytes = payloadBytes
		return s

	case bytes.HasPrefix(toSign, []byte(allmyramRevocationPrefix)):
		s, err := inspectAllmyramPair(
			toSign[len(allmyramRevocationPrefix):],
			KindAllmyramRevocation,
			"Revoke allmyram client key",
			"Revoked key",
			true,
			keyFingerprint,
		)
		if err != nil {
			return unknownFallback(payloadSHA256, payloadBytes, keyAlgo, keyFingerprint,
				fmt.Sprintf("Malformed allmyram revocation payload: %v", err))
		}
		s.PayloadSHA256 = payloadSHA256
		s.PayloadBytes = payloadBytes
		return s

	case bytes.HasPrefix(toSign, []byte(allmyramSinkRecordPrefix)):
		s, err := inspectAllmyramSinkRecord(
			toSign[len(allmyramSinkRecordPrefix):],
			keyFingerprint,
		)
		if err != nil {
			return unknownFallback(payloadSHA256, payloadBytes, keyAlgo, keyFingerprint,
				fmt.Sprintf("Malformed allmyram sink record payload: %v", err))
		}
		s.PayloadSHA256 = payloadSHA256
		s.PayloadBytes = payloadBytes
		return s

	case bytes.HasPrefix(toSign, []byte(sshsigMagic)):
		s, err := inspectSSHSIG(toSign[len(sshsigMagic):], keyAlgo, keyFingerprint)
		if err != nil {
			return unknownFallback(payloadSHA256, payloadBytes, keyAlgo, keyFingerprint,
				fmt.Sprintf("Malformed SSHSIG payload: %v", err))
		}
		s.PayloadSHA256 = payloadSHA256
		s.PayloadBytes = payloadBytes
		return s
	}

	if first, err := peekSSHString(toSign); err == nil {
		if _, isCert := knownCertAlgos[first]; isCert {
			s, err := inspectCertificate(toSign, keyFingerprint)
			if err != nil {
				return unknownFallback(payloadSHA256, payloadBytes, keyAlgo, keyFingerprint,
					fmt.Sprintf("Malformed SSH certificate payload: %v", err))
			}
			s.PayloadSHA256 = payloadSHA256
			s.PayloadBytes = payloadBytes
			return s
		}
	}

	if s, matched, err := inspectSSHUserAuth(toSign, keyFingerprint); matched {
		if err != nil {
			return unknownFallback(payloadSHA256, payloadBytes, keyAlgo, keyFingerprint,
				fmt.Sprintf("Malformed SSH userauth payload: %v", err))
		}
		s.PayloadSHA256 = payloadSHA256
		s.PayloadBytes = payloadBytes
		return s
	}

	return unknownFallback(payloadSHA256, payloadBytes, keyAlgo, keyFingerprint,
		"Unrecognized signing payload — verify before approving")
}

func inspectAllmyramPair(body []byte, kind, title, subjectLabel string, highRisk bool, signingFP string) (Summary, error) {
	r := newSSHReader(body)
	ownerBlob, err := r.readBytes()
	if err != nil {
		return Summary{}, fmt.Errorf("read owner key: %w", err)
	}
	clientBlob, err := r.readBytes()
	if err != nil {
		return Summary{}, fmt.Errorf("read %s: %w", strings.ToLower(subjectLabel), err)
	}
	if !r.eof() {
		return Summary{}, fmt.Errorf("unexpected trailing bytes: %d", r.remaining())
	}

	ownerAlgo, ownerFP, err := crypto.ParsePublicKeyBlob(ownerBlob)
	if err != nil {
		return Summary{}, fmt.Errorf("invalid owner public key: %w", err)
	}
	clientAlgo, clientFP, err := crypto.ParsePublicKeyBlob(clientBlob)
	if err != nil {
		return Summary{}, fmt.Errorf("invalid %s public key: %w", strings.ToLower(subjectLabel), err)
	}

	var warnings []string
	if signingFP != "" && ownerFP != signingFP {
		warnings = append(warnings, "Owner key fingerprint does not match signing key")
		highRisk = true
	}

	return Summary{
		Kind:     kind,
		Title:    title,
		Subtitle: clientAlgo,
		HighRisk: highRisk,
		Warnings: warnings,
		Fields: []Field{
			{Label: "Owner algorithm", Value: ownerAlgo},
			{Label: "Owner fingerprint", Value: ownerFP},
			{Label: subjectLabel + " algorithm", Value: clientAlgo},
			{Label: subjectLabel + " fingerprint", Value: clientFP},
		},
	}, nil
}

func inspectAllmyramSinkRecord(body []byte, signingFP string) (Summary, error) {
	r := newSSHReader(body)
	ownerBlob, err := r.readBytes()
	if err != nil {
		return Summary{}, fmt.Errorf("read owner key: %w", err)
	}
	signedUnix, err := r.readUint64()
	if err != nil {
		return Summary{}, fmt.Errorf("read signed timestamp: %w", err)
	}
	nodeKey, err := r.readBytes()
	if err != nil {
		return Summary{}, fmt.Errorf("read node key: %w", err)
	}
	if !r.eof() {
		return Summary{}, fmt.Errorf("unexpected trailing bytes: %d", r.remaining())
	}

	ownerAlgo, ownerFP, err := crypto.ParsePublicKeyBlob(ownerBlob)
	if err != nil {
		return Summary{}, fmt.Errorf("invalid owner public key: %w", err)
	}
	if len(nodeKey) != 0 && len(nodeKey) != allmyramNodeKeySize {
		return Summary{}, fmt.Errorf("invalid node key length %d (want 0 or %d)", len(nodeKey), allmyramNodeKeySize)
	}

	nodeKeyDisplay := "none (clear sink)"
	title := "Clear allmyram sink record"
	if len(nodeKey) == allmyramNodeKeySize {
		nodeKeyDisplay = hex.EncodeToString(nodeKey)
		title = "Update allmyram sink record"
	}

	highRisk := false
	var warnings []string
	if signingFP != "" && ownerFP != signingFP {
		warnings = append(warnings, "Owner key fingerprint does not match signing key")
		highRisk = true
	}

	signedAt := uint64ToTime(signedUnix).Format(time.RFC3339)

	return Summary{
		Kind:     KindAllmyramSinkRecord,
		Title:    title,
		Subtitle: nodeKeyDisplay,
		HighRisk: highRisk,
		Warnings: warnings,
		Fields: []Field{
			{Label: "Owner algorithm", Value: ownerAlgo},
			{Label: "Owner fingerprint", Value: ownerFP},
			{Label: "Signed at", Value: signedAt},
			{Label: "Node key", Value: nodeKeyDisplay},
		},
	}, nil
}

func inspectSSHSIG(body []byte, keyAlgo, keyFingerprint string) (Summary, error) {
	r := newSSHReader(body)
	namespace, err := r.readString()
	if err != nil {
		return Summary{}, fmt.Errorf("read namespace: %w", err)
	}
	reserved, err := r.readBytes()
	if err != nil {
		return Summary{}, fmt.Errorf("read reserved: %w", err)
	}
	hashAlgo, err := r.readString()
	if err != nil {
		return Summary{}, fmt.Errorf("read hash algorithm: %w", err)
	}
	digest, err := r.readBytes()
	if err != nil {
		return Summary{}, fmt.Errorf("read message digest: %w", err)
	}
	if !r.eof() {
		return Summary{}, fmt.Errorf("unexpected trailing bytes: %d", r.remaining())
	}
	if namespace == "" {
		return Summary{}, errors.New("empty namespace")
	}
	if hashAlgo == "" {
		return Summary{}, errors.New("empty hash algorithm")
	}
	if len(digest) == 0 {
		return Summary{}, errors.New("empty message digest")
	}

	title := fmt.Sprintf("SSH signature (%s)", namespace)
	if namespace == "git" {
		title = "Sign git commit/tag (SSHSIG)"
	}

	fields := []Field{
		{Label: "Namespace", Value: namespace},
		{Label: "Hash algorithm", Value: hashAlgo},
		{Label: "Digest", Value: hex.EncodeToString(digest)},
	}
	if len(reserved) > 0 {
		fields = append(fields, Field{Label: "Reserved", Value: hex.EncodeToString(reserved)})
	}
	if keyAlgo != "" {
		fields = append(fields, Field{Label: "Signing key algorithm", Value: keyAlgo})
	}
	if keyFingerprint != "" {
		fields = append(fields, Field{Label: "Signing key fingerprint", Value: keyFingerprint})
	}

	return Summary{
		Kind:     KindSSHSIG,
		Title:    title,
		Subtitle: namespace,
		HighRisk: false,
		Fields:   fields,
	}, nil
}

func inspectCertificate(toSign []byte, signingFP string) (Summary, error) {
	parsed, err := crypto.ParseCertForSigning(toSign)
	if err != nil {
		return Summary{}, err
	}

	certTypeLabel := "User"
	if parsed.CertType == ssh.HostCert {
		certTypeLabel = "Host"
	}

	title := fmt.Sprintf("Sign SSH %s certificate", strings.ToLower(certTypeLabel))
	subtitle := parsed.KeyID

	highRisk := false
	var warnings []string
	if signingFP != "" && parsed.CAFingerprint != signingFP {
		warnings = append(warnings, "Certificate CA key fingerprint does not match signing key")
		highRisk = true
	}
	if !parsed.ValidBefore.After(parsed.ValidAfter) {
		warnings = append(warnings, "Certificate validity end is not after validity start")
		highRisk = true
	}

	// The requesting host chooses the key ID. Only the signed certificate
	// type and sole principal identify an allmyram day key.
	dayScope := parsed.CertType == ssh.UserCert && len(parsed.ValidPrincipals) == 1 &&
		parsed.ValidPrincipals[0] == allmyramDayPrincipal
	if dayScope {
		if parsed.ValidBefore.Sub(parsed.ValidAfter) > maxDaySpan {
			warnings = append(warnings, "Certificate exceeds the allmyram day key lifetime")
			highRisk = true
		}
		if len(parsed.CriticalOptions) != 0 {
			warnings = append(warnings, "allmyram rejects day keys with critical options")
			highRisk = true
		}
		if !highRisk {
			title = "Sign allmyram day key certificate"
			subtitle = allmyramDayKeyID
		}
	} else if parsed.KeyID == allmyramDayKeyID {
		warnings = append(warnings, "The key ID claims an allmyram day key but the certificate must be a user certificate solely for allmyram-day-key")
		highRisk = true
	}
	if highRisk && subtitle == allmyramDayKeyID {
		subtitle = ""
	}

	principals := "(none)"
	if len(parsed.ValidPrincipals) > 0 {
		principals = strings.Join(parsed.ValidPrincipals, ", ")
	}
	duration := parsed.ValidBefore.Sub(parsed.ValidAfter)

	fields := []Field{
		{Label: "Certificate type", Value: certTypeLabel},
		{Label: "Cert algorithm", Value: parsed.CertAlgo},
		{Label: "Key ID", Value: parsed.KeyID},
		{Label: "Serial", Value: strconv.FormatUint(parsed.Serial, 10)},
		{Label: "Principals", Value: principals},
		{Label: "Valid after", Value: parsed.ValidAfter.UTC().Format(time.RFC3339)},
		{Label: "Valid before", Value: parsed.ValidBefore.UTC().Format(time.RFC3339)},
		{Label: "Duration", Value: duration.String()},
		{Label: "Subject algorithm", Value: parsed.KeyAlgo},
		{Label: "Subject fingerprint", Value: parsed.SubjectFingerprint},
		{Label: "CA fingerprint", Value: parsed.CAFingerprint},
	}
	if len(parsed.CriticalOptions) > 0 {
		fields = append(fields, Field{Label: "Critical options", Value: formatSortedMap(parsed.CriticalOptions)})
	}
	if len(parsed.Extensions) > 0 {
		fields = append(fields, Field{Label: "Extensions", Value: formatSortedMap(parsed.Extensions)})
	}

	return Summary{
		Kind:     KindSSHCertificate,
		Title:    title,
		Subtitle: subtitle,
		HighRisk: highRisk,
		Warnings: warnings,
		Fields:   fields,
	}, nil
}

func inspectSSHUserAuth(toSign []byte, signingFP string) (Summary, bool, error) {
	r := newSSHReader(toSign)
	sessionID, err := r.readBytes()
	if err != nil {
		return Summary{}, false, nil
	}
	msgType, err := r.readByte()
	if err != nil || msgType != sshMsgUserAuthRequest {
		return Summary{}, false, nil
	}
	username, err := r.readString()
	if err != nil {
		return Summary{}, false, nil
	}
	service, err := r.readString()
	if err != nil {
		return Summary{}, false, nil
	}
	if service != "ssh-connection" {
		return Summary{}, false, nil
	}
	method, err := r.readString()
	if err != nil {
		return Summary{}, false, nil
	}
	if method != "publickey" {
		return Summary{}, false, nil
	}
	hasSig, err := r.readByte()
	if err != nil {
		return Summary{}, true, fmt.Errorf("read publickey signature flag: %w", err)
	}
	if hasSig != 1 {
		return Summary{}, true, fmt.Errorf("unexpected publickey signature flag %d (want 1)", hasSig)
	}
	algo, err := r.readString()
	if err != nil {
		return Summary{}, true, fmt.Errorf("read algorithm: %w", err)
	}
	pubBlob, err := r.readBytes()
	if err != nil {
		return Summary{}, true, fmt.Errorf("read public key blob: %w", err)
	}
	if !r.eof() {
		return Summary{}, true, fmt.Errorf("unexpected trailing bytes: %d", r.remaining())
	}

	blobAlgo, blobFP, err := crypto.ParsePublicKeyBlob(pubBlob)
	if err != nil {
		return Summary{}, true, fmt.Errorf("invalid public key blob: %w", err)
	}

	highRisk := false
	var warnings []string
	if signingFP != "" && blobFP != signingFP {
		warnings = append(warnings, "Public key fingerprint in userauth request does not match signing key")
		highRisk = true
	}
	if !userAuthAlgoMatchesBlob(algo, blobAlgo) {
		warnings = append(warnings, fmt.Sprintf("Requested algorithm %q does not match public key blob type %q", algo, blobAlgo))
		highRisk = true
	}

	title := "SSH login"
	if username != "" {
		title = "SSH login as " + username
	}
	sessionHash := sha256.Sum256(sessionID)

	return Summary{
		Kind:     KindSSHUserAuth,
		Title:    title,
		Subtitle: algo,
		HighRisk: highRisk,
		Warnings: warnings,
		Fields: []Field{
			{Label: "Username", Value: username},
			{Label: "Service", Value: service},
			{Label: "Method", Value: method},
			{Label: "Algorithm", Value: algo},
			{Label: "Key fingerprint", Value: blobFP},
			{Label: "Session ID SHA-256", Value: hex.EncodeToString(sessionHash[:])},
		},
	}, true, nil
}

func userAuthAlgoMatchesBlob(reqAlgo, blobAlgo string) bool {
	if reqAlgo == blobAlgo {
		return true
	}
	// RFC 8332: RSA keys use rsa-sha2-256 / rsa-sha2-512 with ssh-rsa public key blobs.
	if blobAlgo == ssh.KeyAlgoRSA && (reqAlgo == ssh.KeyAlgoRSASHA256 || reqAlgo == ssh.KeyAlgoRSASHA512) {
		return true
	}
	return false
}

func unknownFallback(payloadSHA256 string, payloadBytes int, keyAlgo, keyFingerprint, warning string) Summary {
	fields := []Field{
		{Label: "Size", Value: fmt.Sprintf("%d bytes", payloadBytes)},
		{Label: "SHA-256", Value: payloadSHA256},
	}
	if keyAlgo != "" {
		fields = append(fields, Field{Label: "Signing key algorithm", Value: keyAlgo})
	}
	if keyFingerprint != "" {
		fields = append(fields, Field{Label: "Signing key fingerprint", Value: keyFingerprint})
	}
	return Summary{
		Kind:          KindUnknownRaw,
		Title:         "Unknown signing payload",
		HighRisk:      true,
		Warnings:      []string{warning},
		Fields:        fields,
		PayloadSHA256: payloadSHA256,
		PayloadBytes:  payloadBytes,
	}
}

func formatSortedMap(m map[string]string) string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		if v := m[k]; v != "" {
			parts = append(parts, k+"="+v)
		} else {
			parts = append(parts, k)
		}
	}
	return strings.Join(parts, ", ")
}

func uint64ToTime(v uint64) time.Time {
	if v > math.MaxInt64 {
		return time.Unix(math.MaxInt64, 0).UTC()
	}
	return time.Unix(int64(v), 0).UTC()
}

func peekSSHString(blob []byte) (string, error) {
	if len(blob) < 4 {
		return "", errors.New("buffer too short")
	}
	n := binary.BigEndian.Uint32(blob[:4])
	if uint64(n) > uint64(len(blob)-4) {
		return "", errors.New("length prefix exceeds buffer")
	}
	return string(blob[4 : 4+int(n)]), nil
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

func (r *sshReader) remaining() int {
	return len(r.data) - r.pos
}

func (r *sshReader) readByte() (byte, error) {
	if r.remaining() < 1 {
		return 0, errors.New("short read for byte")
	}
	b := r.data[r.pos]
	r.pos++
	return b, nil
}

func (r *sshReader) readUint32() (uint32, error) {
	if r.remaining() < 4 {
		return 0, errors.New("short read for uint32")
	}
	v := binary.BigEndian.Uint32(r.data[r.pos : r.pos+4])
	r.pos += 4
	return v, nil
}

func (r *sshReader) readUint64() (uint64, error) {
	if r.remaining() < 8 {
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
	if uint64(n) > uint64(r.remaining()) {
		return nil, errors.New("length prefix exceeds buffer")
	}
	out := r.data[r.pos : r.pos+int(n)]
	r.pos += int(n)
	return out, nil
}

func (r *sshReader) readString() (string, error) {
	b, err := r.readBytes()
	if err != nil {
		return "", err
	}
	return string(b), nil
}

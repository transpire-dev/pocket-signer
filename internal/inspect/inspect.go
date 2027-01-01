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

	"github.com/transpire-dev/pocket-signer/internal/crypto"
)

const (
	KindSSHUserAuth    = "ssh_userauth"
	KindSSHSIG         = "ssh_sig"
	KindSSHCertificate = "ssh_certificate"
	KindUnknownRaw     = "unknown_raw"
)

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

// ExtensionInfo describes a compiled-in payload/certificate inspection extension.
type ExtensionInfo struct {
	Name    string   `json:"name"`
	Summary string   `json:"summary"`
	DocPath string   `json:"doc_path,omitempty"`
	Kinds   []string `json:"kinds,omitempty"`
}

// Extension plugs tool-specific raw payload parsers and/or SSH certificate
// validators into the phone-side inspector. Extensions are always compiled into
// the phone binary so a host can never supply its own parser or display template.
type Extension struct {
	Info ExtensionInfo
	// InspectRaw optionally inspects non-SSH binary signing payloads.
	// Return matched=false if the payload does not belong to this extension.
	// Returning matched=true with a non-nil error fails closed to KindUnknownRaw.
	InspectRaw func(toSign []byte, keyAlgo, keyFingerprint string) (summary Summary, matched bool, err error)
	// InspectCert optionally validates or annotates a parsed SSH certificate
	// after core OpenSSH checks have run.
	InspectCert func(parsed *crypto.ParsedCert, summary *Summary)
}

// compiledExtensions lists every built-in inspection extension in deterministic
// evaluation order. Each extension lives in its own ext_<name>.go file.
var compiledExtensions = []Extension{
	allmyramExtension,
}

// Extensions returns metadata for every compiled-in inspection extension.
func Extensions() []ExtensionInfo {
	out := make([]ExtensionInfo, len(compiledExtensions))
	for i, ext := range compiledExtensions {
		info := ext.Info
		if len(info.Kinds) > 0 {
			info.Kinds = append([]string(nil), info.Kinds...)
		}
		out[i] = info
	}
	return out
}

func applyCertExtensions(parsed *crypto.ParsedCert, summary *Summary) {
	baseKind := summary.Kind
	for _, ext := range compiledExtensions {
		if ext.InspectCert == nil {
			continue
		}
		prevHighRisk := summary.HighRisk
		prevWarnings := append([]string(nil), summary.Warnings...)

		ext.InspectCert(parsed, summary)

		// Extensions may only strengthen, never weaken, core security invariants.
		summary.Kind = baseKind
		if prevHighRisk {
			summary.HighRisk = true
		}
		if len(prevWarnings) > 0 {
			present := make(map[string]struct{}, len(summary.Warnings))
			for _, w := range summary.Warnings {
				present[w] = struct{}{}
			}
			var restored []string
			for _, w := range prevWarnings {
				if _, ok := present[w]; !ok {
					restored = append(restored, w)
				}
			}
			if len(restored) > 0 {
				summary.Warnings = append(restored, summary.Warnings...)
			}
		}
	}
}

// Inspect parses the raw bytes to be signed into a verified, human-readable Summary.
// Every structured parser requires zero trailing bytes; malformed or unrecognized
// payloads fall back to KindUnknownRaw with HighRisk set to true and a warning.
func Inspect(toSign []byte, keyAlgo string, keyFingerprint string) Summary {
	sum := sha256.Sum256(toSign)
	payloadSHA256 := hex.EncodeToString(sum[:])
	payloadBytes := len(toSign)

	for _, ext := range compiledExtensions {
		if ext.InspectRaw == nil {
			continue
		}
		s, matched, err := ext.InspectRaw(toSign, keyAlgo, keyFingerprint)
		if !matched {
			continue
		}
		if err != nil {
			return unknownFallback(payloadSHA256, payloadBytes, keyAlgo, keyFingerprint, err.Error())
		}
		s.PayloadSHA256 = payloadSHA256
		s.PayloadBytes = payloadBytes
		return s
	}

	if bytes.HasPrefix(toSign, []byte(sshsigMagic)) {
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

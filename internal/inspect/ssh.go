// Copyright 2027 Gavin Carothers
// SPDX-License-Identifier: Apache-2.0

package inspect

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/transpire-dev/pocket-signer/internal/crypto"
)

const (
	sshsigMagic           = "SSHSIG"
	sshMsgUserAuthRequest = 50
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

	summary := Summary{
		Kind:     KindSSHCertificate,
		Title:    title,
		Subtitle: subtitle,
		HighRisk: highRisk,
		Warnings: warnings,
		Fields:   fields,
	}
	applyCertExtensions(parsed, &summary)
	return summary, nil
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

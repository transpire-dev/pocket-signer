// Copyright 2027 Gavin Carothers
// SPDX-License-Identifier: Apache-2.0

package inspect

import (
	"bytes"
	"encoding/hex"
	"fmt"
	"math"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/transpire-dev/pocket-signer/internal/crypto"
)

const (
	KindAllmyramApproval   = "allmyram_approval"
	KindAllmyramRevocation = "allmyram_revocation"
	KindAllmyramSinkRecord = "allmyram_sink_record"

	allmyramApprovalPrefix   = "allmyram-client-key-v1\x00"
	allmyramRevocationPrefix = "allmyram-revoke-v1\x00"
	allmyramSinkRecordPrefix = "allmyram-sink-record-v1\x00"
	allmyramDayKeyID         = "allmyram day key"
	allmyramDayPrincipal     = "allmyram-day-key"
	// allmyram allows five minutes of clock skew at each end.
	allmyramMaxDaySpan  = 24*time.Hour + 10*time.Minute
	allmyramNodeKeySize = 32
)

var allmyramExtension = Extension{
	Info: ExtensionInfo{
		Name:    "allmyram",
		Summary: "Inspects allmyram client-key approvals, revocations, sink records, and day-key SSH certificates.",
		DocPath: "docs/development/reference/inspection-extensions.md#allmyram",
		Kinds: []string{
			KindAllmyramApproval,
			KindAllmyramRevocation,
			KindAllmyramSinkRecord,
		},
	},
	InspectRaw:  inspectAllmyramRaw,
	InspectCert: inspectAllmyramDayCert,
}

func inspectAllmyramRaw(toSign []byte, _ string, keyFingerprint string) (Summary, bool, error) {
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
			return Summary{}, true, fmt.Errorf("Malformed allmyram approval payload: %w", err)
		}
		return s, true, nil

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
			return Summary{}, true, fmt.Errorf("Malformed allmyram revocation payload: %w", err)
		}
		return s, true, nil

	case bytes.HasPrefix(toSign, []byte(allmyramSinkRecordPrefix)):
		s, err := inspectAllmyramSinkRecord(
			toSign[len(allmyramSinkRecordPrefix):],
			keyFingerprint,
		)
		if err != nil {
			return Summary{}, true, fmt.Errorf("Malformed allmyram sink record payload: %w", err)
		}
		return s, true, nil

	default:
		return Summary{}, false, nil
	}
}

// inspectAllmyramDayCert validates allmyram's day-key certificate scope and limits.
// The requesting host chooses the key ID, so only the signed certificate type
// and sole principal ("allmyram-day-key") identify a genuine allmyram day key.
func inspectAllmyramDayCert(parsed *crypto.ParsedCert, summary *Summary) {
	dayScope := parsed.CertType == ssh.UserCert &&
		len(parsed.ValidPrincipals) == 1 &&
		parsed.ValidPrincipals[0] == allmyramDayPrincipal
	if dayScope {
		if parsed.ValidBefore.Sub(parsed.ValidAfter) > allmyramMaxDaySpan {
			summary.Warnings = append(summary.Warnings, "Certificate exceeds the allmyram day key lifetime")
			summary.HighRisk = true
		}
		if len(parsed.CriticalOptions) != 0 {
			summary.Warnings = append(summary.Warnings, "allmyram rejects day keys with critical options")
			summary.HighRisk = true
		}
		if !summary.HighRisk {
			summary.Title = "Sign allmyram day key certificate"
			summary.Subtitle = allmyramDayKeyID
		}
	} else if strings.EqualFold(strings.TrimSpace(parsed.KeyID), allmyramDayKeyID) {
		summary.Warnings = append(summary.Warnings, "The key ID claims an allmyram day key but the certificate must be a user certificate solely for allmyram-day-key")
		summary.HighRisk = true
	}
	if summary.HighRisk && strings.EqualFold(strings.TrimSpace(summary.Subtitle), allmyramDayKeyID) {
		summary.Subtitle = ""
	}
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

func uint64ToTime(v uint64) time.Time {
	if v > math.MaxInt64 {
		return time.Unix(math.MaxInt64, 0).UTC()
	}
	return time.Unix(int64(v), 0).UTC()
}

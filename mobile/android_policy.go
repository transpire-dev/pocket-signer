// Copyright 2027 Pocket Signer contributors
// SPDX-License-Identifier: Apache-2.0

package mobile

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/transpire-dev/pocket-signer/internal/crypto"
	"github.com/transpire-dev/pocket-signer/internal/inspect"
	"github.com/transpire-dev/pocket-signer/internal/protocol"
	"github.com/transpire-dev/pocket-signer/internal/signer"
)

const (
	androidMaxLifetime = 12*time.Hour + 5*time.Minute // CLI backdates by 5 min.
	androidClockSkew   = 5 * time.Minute
)

var (
	androidKeyIDPattern     = regexp.MustCompile(`^android-[a-f0-9]{32}$`)
	androidPrincipalPattern = regexp.MustCompile(`^[A-Za-z0-9._@-]{1,128}$`)
	androidPrintableID      = regexp.MustCompile(`^[ -~]{1,128}$`)
)

// RegisterAndroidP384 registers only public data. The caller chooses a stable
// key ID before generating the Keystore alias, so it needn't persist a key-ID
// to alias mapping after this operation. No private key enters the Go bridge.
func RegisterAndroidP384(keyID, principal, sec1B64 string) ([]byte, error) {
	eng, err := getEngine()
	if err != nil {
		return nil, err
	}
	if !androidKeyIDPattern.MatchString(keyID) || !androidPrincipalPattern.MatchString(principal) {
		return nil, errors.New("android: invalid key ID or principal")
	}
	sec1, err := base64.StdEncoding.Strict().DecodeString(sec1B64)
	if err != nil {
		return nil, errors.New("android: invalid SEC1 encoding")
	}
	blob, fp, err := crypto.BuildPublicKeyBlob(crypto.AlgoP384, sec1, nil)
	if err != nil {
		return nil, err
	}
	info := protocol.PublicKeyInfo{
		ID:            keyID,
		Label:         "Android CA: " + principal,
		Algorithm:     crypto.AlgoP384,
		PublicKeyBlob: blob,
		Fingerprint:   fp,
	}
	if err := eng.RegisterKeyMetadata(info); err != nil {
		return nil, err
	}
	return json.Marshal(info)
}

// AndroidCertificateApproval contains the exact bytes that Android's
// authenticated Signature object must sign and their Go-verified description.
type AndroidCertificateApproval struct {
	RequestID      string          `json:"request_id"`
	KeyID          string          `json:"key_id"`
	KeyFingerprint string          `json:"key_fingerprint"`
	ToSignB64      string          `json:"to_sign_b64"`
	ExpiresAt      time.Time       `json:"expires_at"`
	Summary        inspect.Summary `json:"summary"`
}

// validateAndroidCertificate is deliberately narrower than the iOS signer.
// It allows only current, short-lived, single-principal SSH user certificates
// whose CA is exactly the registered P-384 key. No generic signing oracle.
func validateAndroidCertificate(ch protocol.SignChallenge, info protocol.PublicKeyInfo, principal string, now time.Time) (inspect.Summary, error) {
	if !androidPrincipalPattern.MatchString(principal) ||
		!androidKeyIDPattern.MatchString(info.ID) ||
		info.Algorithm != crypto.AlgoP384 || ch.Algorithm != crypto.AlgoP384 ||
		ch.KeyFingerprint != info.Fingerprint {
		return inspect.Summary{}, errors.New("android: key, algorithm or principal does not match local CA policy")
	}
	if ch.ExpiresAt.IsZero() || !now.Before(ch.ExpiresAt) {
		return inspect.Summary{}, errors.New("android: signing request has expired")
	}
	p, err := crypto.ParseCertForSigning(ch.ToSign)
	if err != nil {
		return inspect.Summary{}, fmt.Errorf("android: only valid SSH user certificates may be signed: %w", err)
	}
	if p.CertType != ssh.UserCert || !bytes.Equal(p.CAPubBlob, info.PublicKeyBlob) ||
		p.CAFingerprint != info.Fingerprint || bytes.Equal(p.SubjectPubBlob, info.PublicKeyBlob) {
		return inspect.Summary{}, errors.New("android: wrong certificate type, CA or subject")
	}
	if len(p.ValidPrincipals) != 1 || p.ValidPrincipals[0] != principal {
		return inspect.Summary{}, errors.New("android: certificate must name exactly your configured principal")
	}
	if !androidPrintableID.MatchString(p.KeyID) {
		return inspect.Summary{}, errors.New("android: certificate key ID must contain 1–128 printable ASCII characters")
	}
	switch p.KeyAlgo {
	case crypto.AlgoEd25519, crypto.AlgoP384, crypto.AlgoP521:
	default:
		return inspect.Summary{}, errors.New("android: unsupported certificate subject algorithm")
	}
	if !p.ValidBefore.After(p.ValidAfter) || !p.ValidBefore.After(now) ||
		p.ValidBefore.Sub(p.ValidAfter) > androidMaxLifetime ||
		p.ValidAfter.Before(now.Add(-2*androidClockSkew)) ||
		p.ValidAfter.After(now.Add(androidClockSkew)) ||
		p.ValidBefore.After(now.Add(12*time.Hour + androidClockSkew)) {
		return inspect.Summary{}, errors.New("android: certificate is expired, too long-lived or outside the clock-skew window")
	}
	// The existing CLI uses these empty-value extensions. Keep the approved
	// set explicit and display all of them. Reject unknown critical options.
	if len(p.CriticalOptions) != 0 {
		return inspect.Summary{}, errors.New("android: certificate critical options are not supported in this version")
	}
	for name, value := range p.Extensions {
		switch name {
		case "permit-X11-forwarding", "permit-agent-forwarding", "permit-port-forwarding", "permit-pty", "permit-user-rc":
			if value == "" {
				continue
			}
		}
		return inspect.Summary{}, errors.New("android: unsupported certificate extension")
	}
	summary := inspect.Inspect(ch.ToSign, ch.Algorithm, info.Fingerprint)
	if summary.Kind != inspect.KindSSHCertificate || summary.HighRisk {
		return inspect.Summary{}, errors.New("android: certificate failed payload inspection")
	}
	return summary, nil
}

func androidCertificate(eng *signer.Engine, hostID, reqID, principal string) (protocol.SignChallenge, protocol.PublicKeyInfo, inspect.Summary, error) {
	ch, err := eng.GetPendingChallenge(hostID, reqID)
	if err != nil {
		return protocol.SignChallenge{}, protocol.PublicKeyInfo{}, inspect.Summary{}, err
	}
	info, ok := eng.FindKeyByFingerprint(ch.KeyFingerprint)
	if !ok {
		return protocol.SignChallenge{}, protocol.PublicKeyInfo{}, inspect.Summary{}, signer.ErrKeyNotFound
	}
	// The native app also stores the principal by alias in private preferences.
	if info.Label != "Android CA: " + principal {
		return protocol.SignChallenge{}, protocol.PublicKeyInfo{}, inspect.Summary{}, errors.New("android: configured CA principal differs from registration")
	}
	summary, err := validateAndroidCertificate(ch, info, principal, time.Now())
	return ch, info, summary, err
}

// PrepareAndroidCertificate re-reads the cached challenge, applies the CA policy,
// and produces the verified display and exact signing bytes in one operation.
func PrepareAndroidCertificate(hostID, reqID, principal string) ([]byte, error) {
	eng, err := getEngine()
	if err != nil {
		return nil, err
	}
	ch, info, summary, err := androidCertificate(eng, hostID, reqID, principal)
	if err != nil {
		return nil, err
	}
	return json.Marshal(AndroidCertificateApproval{
		RequestID:      ch.RequestID,
		KeyID:          info.ID,
		KeyFingerprint: info.Fingerprint,
		ToSignB64:      base64.StdEncoding.EncodeToString(ch.ToSign),
		ExpiresAt:      ch.ExpiresAt,
		Summary:        summary,
	})
}

type AndroidCertificateDecision struct {
	Principal     string `json:"principal"`
	PayloadSHA256 string `json:"payload_sha256"`
	ECDSADERB64   string `json:"ecdsa_der_b64"`
}

// ApproveAndroidCertificate accepts only a DER P-384 signature over the exact
// reviewed certificate. The Go engine verifies it before forwarding it.
func ApproveAndroidCertificate(hostID, reqID string, decisionJSON []byte) error {
	eng, err := getEngine()
	if err != nil {
		return err
	}
	var decision AndroidCertificateDecision
	if err := json.Unmarshal(decisionJSON, &decision); err != nil {
		return err
	}
	_, _, summary, err := androidCertificate(eng, hostID, reqID, decision.Principal)
	if err != nil {
		return err
	}
	if summary.PayloadSHA256 != decision.PayloadSHA256 {
		return errors.New("android: pending payload changed since review")
	}
	der, err := base64.StdEncoding.Strict().DecodeString(decision.ECDSADERB64)
	if err != nil {
		return err
	}
	sig, err := crypto.AssembleSwiftSignature(crypto.AlgoP384, der, nil, nil)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), defaultRPCTimeout)
	defer cancel()
	return eng.SubmitPrecomputedSignature(ctx, hostID, reqID, sig)
}

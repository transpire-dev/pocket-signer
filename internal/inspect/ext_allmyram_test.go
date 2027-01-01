// Copyright 2027 Gavin Carothers
// SPDX-License-Identifier: Apache-2.0

package inspect

import (
	"encoding/hex"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/transpire-dev/pocket-signer/internal/crypto"
)

func buildAllmyramPair(prefix string, owner, key []byte) []byte {
	inner := ssh.Marshal(struct {
		Owner []byte
		Key   []byte
	}{
		Owner: owner,
		Key:   key,
	})
	out := make([]byte, 0, len(prefix)+len(inner))
	out = append(out, prefix...)
	out = append(out, inner...)
	return out
}

func buildAllmyramSinkRecord(owner []byte, signed uint64, nodeKey []byte) []byte {
	const prefix = "allmyram-sink-record-v1\x00"
	inner := ssh.Marshal(struct {
		Owner   []byte
		Signed  uint64
		NodeKey []byte
	}{
		Owner:   owner,
		Signed:  signed,
		NodeKey: nodeKey,
	})
	out := make([]byte, 0, len(prefix)+len(inner))
	out = append(out, prefix...)
	out = append(out, inner...)
	return out
}

func TestInspectAllmyramDayKeyCertificates(t *testing.T) {
	caP384 := mustGenerateKey(t, crypto.AlgoP384)
	subjP384 := mustGenerateKey(t, crypto.AlgoP384)
	subjEd := mustGenerateKey(t, crypto.AlgoEd25519)
	validAfter := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)

	t.Run("allmyram day key cert", func(t *testing.T) {
		dayBefore := validAfter.Add(24*time.Hour + 5*time.Minute)
		payload := mustBuildCertToSign(t, crypto.CertParams{
			SubjectPubBlob:  subjEd.PublicBlob,
			CertType:        ssh.UserCert,
			Serial:          1,
			KeyID:           "allmyram day key",
			ValidPrincipals: []string{"allmyram-day-key"},
			ValidAfter:      validAfter,
			ValidBefore:     dayBefore,
			CAPubBlob:       caP384.PublicBlob,
		})
		s := Inspect(payload, caP384.Algorithm, caP384.Fingerprint)
		if s.Kind != KindSSHCertificate {
			t.Fatalf("Kind = %q, want %q", s.Kind, KindSSHCertificate)
		}
		if !strings.Contains(s.Title, "allmyram day key") {
			t.Fatalf("Title = %q, want allmyram day key highlight", s.Title)
		}
		if s.Subtitle != "allmyram day key" {
			t.Fatalf("Subtitle = %q, want %q", s.Subtitle, "allmyram day key")
		}
		assertFieldContains(t, s, "Key ID", "allmyram day key")
		assertFieldContains(t, s, "Principals", "allmyram-day-key")
		assertFieldContains(t, s, "Duration", "24h5m0s")
		assertFieldContains(t, s, "Subject fingerprint", subjEd.Fingerprint)
		if s.HighRisk {
			t.Fatalf("unexpected warnings: %v", s.Warnings)
		}
	})

	t.Run("day key identity comes from certificate scope", func(t *testing.T) {
		for _, tc := range []struct {
			name       string
			kind       uint32
			id         string
			principals []string
			day        bool
		}{
			{"different ID", ssh.UserCert, "renewal", []string{"allmyram-day-key"}, true},
			{"host", ssh.HostCert, "allmyram day key", []string{"allmyram-day-key"}, false},
			{"extra principal", ssh.UserCert, "allmyram day key", []string{"allmyram-day-key", "alice"}, false},
			{"wrong principal", ssh.UserCert, "allmyram day key", []string{"day-key"}, false},
			{"case-variant spoofed ID", ssh.UserCert, "Allmyram day key", []string{"root"}, false},
			{"padded spoofed ID", ssh.UserCert, " allmyram day key ", []string{"root"}, false},
			{"unrestricted", ssh.UserCert, "allmyram day key", nil, false},
		} {
			t.Run(tc.name, func(t *testing.T) {
				payload := mustBuildCertToSign(t, crypto.CertParams{
					SubjectPubBlob: subjP384.PublicBlob, CAPubBlob: caP384.PublicBlob,
					CertType: tc.kind, KeyID: tc.id, ValidPrincipals: tc.principals,
					ValidAfter: validAfter, ValidBefore: validAfter.Add(24 * time.Hour),
				})
				s := Inspect(payload, caP384.Algorithm, caP384.Fingerprint)
				if s.Kind != KindSSHCertificate || (s.Title == "Sign allmyram day key certificate") != tc.day || s.HighRisk == tc.day {
					t.Fatalf("unexpected classification: %q, high risk %v", s.Title, s.HighRisk)
				}
				assertFieldContains(t, s, "Key ID", tc.id)
			})
		}
	})

	t.Run("day key limits", func(t *testing.T) {
		for _, tc := range []struct {
			name    string
			span    time.Duration
			options map[string]string
			warn    bool
		}{
			{"maximum", 24*time.Hour + 10*time.Minute, nil, false},
			{"overlong", 24*time.Hour + 10*time.Minute + time.Second, nil, true},
			{"critical option", 24 * time.Hour, map[string]string{"force-command": "true"}, true},
		} {
			t.Run(tc.name, func(t *testing.T) {
				payload := mustBuildCertToSign(t, crypto.CertParams{
					SubjectPubBlob: subjEd.PublicBlob, CAPubBlob: caP384.PublicBlob,
					CertType: ssh.UserCert, KeyID: "allmyram day key", ValidPrincipals: []string{"allmyram-day-key"},
					ValidAfter: validAfter, ValidBefore: validAfter.Add(tc.span), CriticalOptions: tc.options,
				})
				s := Inspect(payload, caP384.Algorithm, caP384.Fingerprint)
				if s.Kind != KindSSHCertificate || s.HighRisk != tc.warn || (len(s.Warnings) > 0) != tc.warn {
					t.Fatalf("unexpected classification: %+v", s)
				}
				if tc.warn && (s.Title == "Sign allmyram day key certificate" || s.Subtitle == "allmyram day key") {
					t.Fatal("unexpected day key highlight")
				}
			})
		}
	})

	t.Run("day key with core warning stays high risk without highlight", func(t *testing.T) {
		otherCA := mustGenerateKey(t, crypto.AlgoP384)
		payload := mustBuildCertToSign(t, crypto.CertParams{
			SubjectPubBlob:  subjEd.PublicBlob,
			CAPubBlob:       caP384.PublicBlob,
			CertType:        ssh.UserCert,
			KeyID:           "allmyram day key",
			ValidPrincipals: []string{"allmyram-day-key"},
			ValidAfter:      validAfter,
			ValidBefore:     validAfter.Add(24 * time.Hour),
		})
		s := Inspect(payload, otherCA.Algorithm, otherCA.Fingerprint)
		if s.Kind != KindSSHCertificate || !s.HighRisk || len(s.Warnings) == 0 {
			t.Fatalf("expected core CA mismatch warning + HighRisk, got %+v", s)
		}
		if s.Title == "Sign allmyram day key certificate" || s.Subtitle != "" {
			t.Fatalf("expected day key highlight suppressed on core warning, got title=%q subtitle=%q", s.Title, s.Subtitle)
		}

		// Build an inverted-validity certificate payload directly (bypassing
		// BuildCertToSign's client-side check) as a hostile host could send.
		subjKey, err := ssh.ParsePublicKey(subjEd.PublicBlob)
		if err != nil {
			t.Fatalf("ParsePublicKey subject: %v", err)
		}
		caKey, err := ssh.ParsePublicKey(caP384.PublicBlob)
		if err != nil {
			t.Fatalf("ParsePublicKey CA: %v", err)
		}
		cert := &ssh.Certificate{
			Nonce:           make([]byte, 32),
			Key:             subjKey,
			Serial:          1,
			CertType:        ssh.UserCert,
			KeyId:           "allmyram day key",
			ValidPrincipals: []string{"allmyram-day-key"},
			ValidAfter:      uint64(validAfter.Unix()),
			ValidBefore:     uint64(validAfter.Unix()),
			SignatureKey:    caKey,
		}
		inverted := cert.Marshal()
		// Strip the trailing empty signature length prefix (4 zero bytes) to obtain toSign bytes.
		invertedToSign := inverted[:len(inverted)-4]
		s2 := Inspect(invertedToSign, caP384.Algorithm, caP384.Fingerprint)
		if s2.Kind != KindSSHCertificate || !s2.HighRisk || len(s2.Warnings) == 0 {
			t.Fatalf("expected inverted validity warning + HighRisk, got %+v", s2)
		}
		if s2.Title == "Sign allmyram day key certificate" || s2.Subtitle != "" {
			t.Fatalf("expected day key highlight suppressed on inverted validity, got title=%q subtitle=%q", s2.Title, s2.Subtitle)
		}
	})
}

func TestInspectAllmyramPayloads(t *testing.T) {
	p256Blob, p256FP := mustGenerateP256Blob(t)
	edKP := mustGenerateKey(t, crypto.AlgoEd25519)
	p384KP := mustGenerateKey(t, crypto.AlgoP384)
	hybridKP := mustGenerateKey(t, crypto.AlgoMLDSA44Ed25519)
	hybrid87KP := mustGenerateKey(t, crypto.AlgoMLDSA87P384)

	owners := []struct {
		name string
		algo string
		blob []byte
		fp   string
	}{
		{"P-256 owner", ssh.KeyAlgoECDSA256, p256Blob, p256FP},
		{"Ed25519 owner", edKP.Algorithm, edKP.PublicBlob, edKP.Fingerprint},
		{"P-384 owner", p384KP.Algorithm, p384KP.PublicBlob, p384KP.Fingerprint},
		{"ssh-mldsa44-ed25519 owner", hybridKP.Algorithm, hybridKP.PublicBlob, hybridKP.Fingerprint},
		{"ssh-mldsa87-p384 owner", hybrid87KP.Algorithm, hybrid87KP.PublicBlob, hybrid87KP.Fingerprint},
	}

	for _, owner := range owners {
		t.Run("approval "+owner.name, func(t *testing.T) {
			payload := buildAllmyramPair("allmyram-client-key-v1\x00", owner.blob, edKP.PublicBlob)
			s := Inspect(payload, owner.algo, owner.fp)
			if s.Kind != KindAllmyramApproval {
				t.Fatalf("Kind = %q, want %q", s.Kind, KindAllmyramApproval)
			}
			if s.HighRisk {
				t.Fatalf("HighRisk = true, want false")
			}
			if len(s.Warnings) != 0 {
				t.Fatalf("unexpected warnings: %v", s.Warnings)
			}
			assertFieldContains(t, s, "Owner fingerprint", owner.fp)
			assertFieldContains(t, s, "Client key algorithm", edKP.Algorithm)
			assertFieldContains(t, s, "Client key fingerprint", edKP.Fingerprint)
			assertPayloadDigest(t, s, payload)
		})

		t.Run("revocation "+owner.name, func(t *testing.T) {
			payload := buildAllmyramPair("allmyram-revoke-v1\x00", owner.blob, edKP.PublicBlob)
			s := Inspect(payload, owner.algo, owner.fp)
			if s.Kind != KindAllmyramRevocation {
				t.Fatalf("Kind = %q, want %q", s.Kind, KindAllmyramRevocation)
			}
			if !s.HighRisk {
				t.Fatalf("HighRisk = false, want true for revocation")
			}
			assertFieldContains(t, s, "Owner fingerprint", owner.fp)
			assertFieldContains(t, s, "Revoked key algorithm", edKP.Algorithm)
			assertFieldContains(t, s, "Revoked key fingerprint", edKP.Fingerprint)
			assertPayloadDigest(t, s, payload)
		})

		t.Run("sink record with node key "+owner.name, func(t *testing.T) {
			signedAt := time.Date(2026, 12, 30, 18, 30, 0, 0, time.UTC)
			nodeKey := make([]byte, 32)
			for i := range nodeKey {
				nodeKey[i] = byte(i + 1)
			}
			payload := buildAllmyramSinkRecord(owner.blob, uint64(signedAt.Unix()), nodeKey)
			s := Inspect(payload, owner.algo, owner.fp)
			if s.Kind != KindAllmyramSinkRecord {
				t.Fatalf("Kind = %q, want %q", s.Kind, KindAllmyramSinkRecord)
			}
			if s.HighRisk {
				t.Fatalf("HighRisk = true, want false")
			}
			if len(s.Warnings) != 0 {
				t.Fatalf("unexpected warnings: %v", s.Warnings)
			}
			assertFieldContains(t, s, "Owner fingerprint", owner.fp)
			assertFieldContains(t, s, "Signed at", signedAt.Format(time.RFC3339))
			assertFieldContains(t, s, "Node key", hex.EncodeToString(nodeKey))
			assertPayloadDigest(t, s, payload)
		})

		t.Run("sink record clear "+owner.name, func(t *testing.T) {
			signedAt := time.Date(2026, 12, 30, 19, 0, 0, 0, time.UTC)
			payload := buildAllmyramSinkRecord(owner.blob, uint64(signedAt.Unix()), nil)
			s := Inspect(payload, owner.algo, owner.fp)
			if s.Kind != KindAllmyramSinkRecord {
				t.Fatalf("Kind = %q, want %q", s.Kind, KindAllmyramSinkRecord)
			}
			if s.HighRisk {
				t.Fatalf("HighRisk = true, want false")
			}
			assertFieldContains(t, s, "Node key", "none (clear sink)")
			assertPayloadDigest(t, s, payload)
		})
	}

	t.Run("sink record invalid node key length falls back", func(t *testing.T) {
		for _, n := range []int{1, 16, 31, 33, 64} {
			payload := buildAllmyramSinkRecord(p384KP.PublicBlob, 1798600000, make([]byte, n))
			assertUnknownFallback(t, "invalid nodeKey len", payload, p384KP.Algorithm, p384KP.Fingerprint)
		}
	})

	t.Run("allmyram owner fingerprint mismatch warns", func(t *testing.T) {
		other := mustGenerateKey(t, crypto.AlgoP384)
		approval := buildAllmyramPair("allmyram-client-key-v1\x00", p384KP.PublicBlob, edKP.PublicBlob)
		s := Inspect(approval, other.Algorithm, other.Fingerprint)
		if s.Kind != KindAllmyramApproval || !s.HighRisk || len(s.Warnings) == 0 {
			t.Fatalf("expected warning+HighRisk for approval owner mismatch, got %+v", s)
		}

		sink := buildAllmyramSinkRecord(p384KP.PublicBlob, 1798600000, nil)
		s2 := Inspect(sink, other.Algorithm, other.Fingerprint)
		if s2.Kind != KindAllmyramSinkRecord || !s2.HighRisk || len(s2.Warnings) == 0 {
			t.Fatalf("expected warning+HighRisk for sink owner mismatch, got %+v", s2)
		}
	})

	t.Run("allmyram malformed inner keys fall back", func(t *testing.T) {
		assertUnknownFallback(t, "bad owner key", buildAllmyramPair("allmyram-client-key-v1\x00", []byte("bad"), edKP.PublicBlob), p384KP.Algorithm, p384KP.Fingerprint)
		assertUnknownFallback(t, "bad client key", buildAllmyramPair("allmyram-revoke-v1\x00", p384KP.PublicBlob, []byte("bad")), p384KP.Algorithm, p384KP.Fingerprint)
		assertUnknownFallback(t, "bad sink owner", buildAllmyramSinkRecord([]byte("bad"), 1798600000, nil), p384KP.Algorithm, p384KP.Fingerprint)
	})
}

func TestInspectAllmyramTrailingGarbageAndTruncation(t *testing.T) {
	kp := mustGenerateKey(t, crypto.AlgoP384)
	edKP := mustGenerateKey(t, crypto.AlgoEd25519)
	now := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)

	validApproval := buildAllmyramPair("allmyram-client-key-v1\x00", kp.PublicBlob, edKP.PublicBlob)
	validRevocation := buildAllmyramPair("allmyram-revoke-v1\x00", kp.PublicBlob, edKP.PublicBlob)
	validSink := buildAllmyramSinkRecord(kp.PublicBlob, uint64(now.Unix()), make([]byte, 32))

	cases := []struct {
		name    string
		payload []byte
	}{
		{"allmyram approval + 1 byte", append(append([]byte{}, validApproval...), 0x99)},
		{"allmyram revocation + 1 byte", append(append([]byte{}, validRevocation...), 0x99)},
		{"allmyram sink + 1 byte", append(append([]byte{}, validSink...), 0x99)},
		{"truncated approval", validApproval[:len(validApproval)-5]},
		{"only allmyram prefix", []byte("allmyram-client-key-v1\x00")},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			assertUnknownFallback(t, tc.name, tc.payload, kp.Algorithm, kp.Fingerprint)
		})
	}
}

// Copyright 2027 Gavin Carothers
// SPDX-License-Identifier: Apache-2.0

package inspect

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/transpire-dev/pocket-signer/internal/crypto"
)

func mustGenerateP256Blob(t *testing.T) ([]byte, string) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate P-256 key: %v", err)
	}
	pub, err := ssh.NewPublicKey(&priv.PublicKey)
	if err != nil {
		t.Fatalf("marshal P-256 public key: %v", err)
	}
	blob := pub.Marshal()
	return blob, crypto.FingerprintSHA256(blob)
}

func mustGenerateRSABlob(t *testing.T) ([]byte, string) {
	t.Helper()
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate RSA key: %v", err)
	}
	pub, err := ssh.NewPublicKey(&priv.PublicKey)
	if err != nil {
		t.Fatalf("marshal RSA public key: %v", err)
	}
	blob := pub.Marshal()
	return blob, crypto.FingerprintSHA256(blob)
}

func mustGenerateKey(t *testing.T, algo string) *crypto.KeyPair {
	t.Helper()
	kp, err := crypto.GenerateKey(algo)
	if err != nil {
		t.Fatalf("GenerateKey(%q): %v", algo, err)
	}
	return kp
}

func buildUserAuthPayload(sessionID []byte, username, service, method string, hasSig byte, algo string, pubBlob []byte) []byte {
	var out []byte
	out = appendSSHBytes(out, sessionID)
	out = append(out, 50) // SSH_MSG_USERAUTH_REQUEST
	out = appendSSHBytes(out, []byte(username))
	out = appendSSHBytes(out, []byte(service))
	out = appendSSHBytes(out, []byte(method))
	out = append(out, hasSig)
	out = appendSSHBytes(out, []byte(algo))
	out = appendSSHBytes(out, pubBlob)
	return out
}

func buildSSHSIGPayload(namespace, reserved, hashAlgo string, digest []byte) []byte {
	out := make([]byte, 0, 6+len(namespace)+len(reserved)+len(hashAlgo)+len(digest)+16)
	out = append(out, "SSHSIG"...)
	out = appendSSHBytes(out, []byte(namespace))
	out = appendSSHBytes(out, []byte(reserved))
	out = appendSSHBytes(out, []byte(hashAlgo))
	out = appendSSHBytes(out, digest)
	return out
}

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

func appendSSHBytes(dst, b []byte) []byte {
	var lenBuf [4]byte
	binary.BigEndian.PutUint32(lenBuf[:], uint32(len(b)))
	dst = append(dst, lenBuf[:]...)
	return append(dst, b...)
}

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func findField(s Summary, label string) (string, bool) {
	for _, f := range s.Fields {
		if f.Label == label {
			return f.Value, true
		}
	}
	return "", false
}

func assertFieldContains(t *testing.T, s Summary, label, wantSubstr string) {
	t.Helper()
	got, ok := findField(s, label)
	if !ok {
		t.Fatalf("missing field %q in summary %+v", label, s.Fields)
	}
	if !strings.Contains(got, wantSubstr) {
		t.Fatalf("field %q = %q, want substring %q", label, got, wantSubstr)
	}
}

func assertPayloadDigest(t *testing.T, s Summary, payload []byte) {
	t.Helper()
	wantHash := sha256Hex(payload)
	if s.PayloadSHA256 != wantHash {
		t.Fatalf("PayloadSHA256 = %q, want %q", s.PayloadSHA256, wantHash)
	}
	if s.PayloadBytes != len(payload) {
		t.Fatalf("PayloadBytes = %d, want %d", s.PayloadBytes, len(payload))
	}
}

func assertUnknownFallback(t *testing.T, name string, payload []byte, keyAlgo, keyFP string) {
	t.Helper()
	s := Inspect(payload, keyAlgo, keyFP)
	if s.Kind != KindUnknownRaw {
		t.Fatalf("%s: Kind = %q, want %q (summary=%+v)", name, s.Kind, KindUnknownRaw, s)
	}
	if !s.HighRisk {
		t.Fatalf("%s: HighRisk = false, want true", name)
	}
	if len(s.Warnings) == 0 {
		t.Fatalf("%s: Warnings is empty, want non-empty", name)
	}
	assertPayloadDigest(t, s, payload)
}

func mustBuildCertToSign(t *testing.T, p crypto.CertParams) []byte {
	t.Helper()
	toSign, _, err := crypto.BuildCertToSign(p)
	if err != nil {
		t.Fatalf("BuildCertToSign: %v", err)
	}
	return toSign
}

func TestInspectSSHUserAuth(t *testing.T) {
	kp := mustGenerateKey(t, crypto.AlgoP384)
	sessionID := []byte("0123456789abcdef0123456789abcdef")
	payload := buildUserAuthPayload(sessionID, "alice", "ssh-connection", "publickey", 1, kp.Algorithm, kp.PublicBlob)

	s := Inspect(payload, kp.Algorithm, kp.Fingerprint)
	if s.Kind != KindSSHUserAuth {
		t.Fatalf("Kind = %q, want %q", s.Kind, KindSSHUserAuth)
	}
	if s.HighRisk {
		t.Fatalf("HighRisk = true, want false")
	}
	if len(s.Warnings) != 0 {
		t.Fatalf("unexpected warnings: %v", s.Warnings)
	}
	assertFieldContains(t, s, "Username", "alice")
	assertFieldContains(t, s, "Algorithm", kp.Algorithm)
	assertFieldContains(t, s, "Key fingerprint", kp.Fingerprint)
	assertFieldContains(t, s, "Session ID SHA-256", sha256Hex(sessionID))
	assertPayloadDigest(t, s, payload)
}

func TestInspectSSHUserAuthHybridAndCertAndMismatches(t *testing.T) {
	t.Run("hybrid mldsa44-ed25519", func(t *testing.T) {
		kp := mustGenerateKey(t, crypto.AlgoMLDSA44Ed25519)
		sessionID := []byte("hybrid-session-id")
		payload := buildUserAuthPayload(sessionID, "gavin", "ssh-connection", "publickey", 1, kp.Algorithm, kp.PublicBlob)
		s := Inspect(payload, kp.Algorithm, kp.Fingerprint)
		if s.Kind != KindSSHUserAuth {
			t.Fatalf("Kind = %q, want %q", s.Kind, KindSSHUserAuth)
		}
		if s.HighRisk || len(s.Warnings) != 0 {
			t.Fatalf("unexpected risk/warnings: highRisk=%v warnings=%v", s.HighRisk, s.Warnings)
		}
		assertFieldContains(t, s, "Algorithm", crypto.AlgoMLDSA44Ed25519)
		assertFieldContains(t, s, "Key fingerprint", kp.Fingerprint)
	})

	t.Run("hybrid mldsa87-p384", func(t *testing.T) {
		kp := mustGenerateKey(t, crypto.AlgoMLDSA87P384)
		sessionID := []byte("hybrid-87-session-id")
		payload := buildUserAuthPayload(sessionID, "gavin", "ssh-connection", "publickey", 1, kp.Algorithm, kp.PublicBlob)
		s := Inspect(payload, kp.Algorithm, kp.Fingerprint)
		if s.Kind != KindSSHUserAuth {
			t.Fatalf("Kind = %q, want %q", s.Kind, KindSSHUserAuth)
		}
		if s.HighRisk || len(s.Warnings) != 0 {
			t.Fatalf("unexpected risk/warnings: highRisk=%v warnings=%v", s.HighRisk, s.Warnings)
		}
		assertFieldContains(t, s, "Algorithm", crypto.AlgoMLDSA87P384)
		assertFieldContains(t, s, "Key fingerprint", kp.Fingerprint)
	})

	t.Run("signed certificate userauth", func(t *testing.T) {
		ca := mustGenerateKey(t, crypto.AlgoP384)
		subj := mustGenerateKey(t, crypto.AlgoP384)
		now := time.Now().UTC().Truncate(time.Second)
		certBlob, certFP := mustSignCertBlob(t, ca, subj, now)
		payload := buildUserAuthPayload([]byte("cert-session"), "alice", "ssh-connection", "publickey", 1, ssh.CertAlgoECDSA384v01, certBlob)
		s := Inspect(payload, ssh.CertAlgoECDSA384v01, certFP)
		if s.Kind != KindSSHUserAuth {
			t.Fatalf("Kind = %q, want %q", s.Kind, KindSSHUserAuth)
		}
		if s.HighRisk || len(s.Warnings) != 0 {
			t.Fatalf("unexpected risk/warnings: highRisk=%v warnings=%v", s.HighRisk, s.Warnings)
		}
		assertFieldContains(t, s, "Key fingerprint", certFP)
	})

	t.Run("fingerprint mismatch warns", func(t *testing.T) {
		kp := mustGenerateKey(t, crypto.AlgoP384)
		other := mustGenerateKey(t, crypto.AlgoP384)
		payload := buildUserAuthPayload([]byte("sess"), "bob", "ssh-connection", "publickey", 1, kp.Algorithm, kp.PublicBlob)
		s := Inspect(payload, other.Algorithm, other.Fingerprint)
		if s.Kind != KindSSHUserAuth {
			t.Fatalf("Kind = %q, want %q", s.Kind, KindSSHUserAuth)
		}
		if !s.HighRisk {
			t.Fatalf("HighRisk = false, want true on fingerprint mismatch")
		}
		if len(s.Warnings) == 0 {
			t.Fatalf("expected warning on fingerprint mismatch")
		}
	})

	t.Run("algorithm mismatch warns", func(t *testing.T) {
		kp := mustGenerateKey(t, crypto.AlgoP384)
		payload := buildUserAuthPayload([]byte("sess"), "bob", "ssh-connection", "publickey", 1, crypto.AlgoEd25519, kp.PublicBlob)
		s := Inspect(payload, kp.Algorithm, kp.Fingerprint)
		if s.Kind != KindSSHUserAuth {
			t.Fatalf("Kind = %q, want %q", s.Kind, KindSSHUserAuth)
		}
		if !s.HighRisk || len(s.Warnings) == 0 {
			t.Fatalf("expected HighRisk and warning on algorithm mismatch, got highRisk=%v warnings=%v", s.HighRisk, s.Warnings)
		}
	})

	t.Run("rsa-sha2-512 with ssh-rsa blob allowed", func(t *testing.T) {
		rsaBlob, rsaFP := mustGenerateRSABlob(t)
		payload := buildUserAuthPayload([]byte("rsa-sess"), "carol", "ssh-connection", "publickey", 1, ssh.KeyAlgoRSASHA512, rsaBlob)
		s := Inspect(payload, ssh.KeyAlgoRSA, rsaFP)
		if s.Kind != KindSSHUserAuth {
			t.Fatalf("Kind = %q, want %q", s.Kind, KindSSHUserAuth)
		}
		if s.HighRisk || len(s.Warnings) != 0 {
			t.Fatalf("unexpected risk/warnings for rsa-sha2-512: highRisk=%v warnings=%v", s.HighRisk, s.Warnings)
		}
		assertFieldContains(t, s, "Algorithm", ssh.KeyAlgoRSASHA512)
	})

	t.Run("invalid fields fall back to unknown_raw", func(t *testing.T) {
		kp := mustGenerateKey(t, crypto.AlgoP384)
		badService := buildUserAuthPayload([]byte("s"), "alice", "ssh-userauth", "publickey", 1, kp.Algorithm, kp.PublicBlob)
		badMethod := buildUserAuthPayload([]byte("s"), "alice", "ssh-connection", "password", 1, kp.Algorithm, kp.PublicBlob)
		badBool := buildUserAuthPayload([]byte("s"), "alice", "ssh-connection", "publickey", 0, kp.Algorithm, kp.PublicBlob)
		badBlob := buildUserAuthPayload([]byte("s"), "alice", "ssh-connection", "publickey", 1, kp.Algorithm, []byte("not-a-pubkey"))

		assertUnknownFallback(t, "bad service", badService, kp.Algorithm, kp.Fingerprint)
		assertUnknownFallback(t, "bad method", badMethod, kp.Algorithm, kp.Fingerprint)
		assertUnknownFallback(t, "bad bool", badBool, kp.Algorithm, kp.Fingerprint)
		assertUnknownFallback(t, "bad pubkey blob", badBlob, kp.Algorithm, kp.Fingerprint)
	})
}

func TestInspectSSHSIG(t *testing.T) {
	kp := mustGenerateKey(t, crypto.AlgoP384)
	digest := sha256.Sum256([]byte("commit object bytes"))

	t.Run("git namespace", func(t *testing.T) {
		payload := buildSSHSIGPayload("git", "", "sha512", digest[:])
		s := Inspect(payload, kp.Algorithm, kp.Fingerprint)
		if s.Kind != KindSSHSIG {
			t.Fatalf("Kind = %q, want %q", s.Kind, KindSSHSIG)
		}
		if s.HighRisk || len(s.Warnings) != 0 {
			t.Fatalf("unexpected risk/warnings: highRisk=%v warnings=%v", s.HighRisk, s.Warnings)
		}
		if !strings.Contains(strings.ToLower(s.Title), "git") {
			t.Fatalf("Title = %q, expected git highlight", s.Title)
		}
		assertFieldContains(t, s, "Namespace", "git")
		assertFieldContains(t, s, "Hash algorithm", "sha512")
		assertFieldContains(t, s, "Digest", hex.EncodeToString(digest[:]))
		assertPayloadDigest(t, s, payload)
	})

	t.Run("file namespace with reserved", func(t *testing.T) {
		payload := buildSSHSIGPayload("file", "resv", "sha256", digest[:])
		s := Inspect(payload, kp.Algorithm, kp.Fingerprint)
		if s.Kind != KindSSHSIG {
			t.Fatalf("Kind = %q, want %q", s.Kind, KindSSHSIG)
		}
		if s.HighRisk || len(s.Warnings) != 0 {
			t.Fatalf("unexpected risk/warnings: highRisk=%v warnings=%v", s.HighRisk, s.Warnings)
		}
		assertFieldContains(t, s, "Namespace", "file")
		assertFieldContains(t, s, "Hash algorithm", "sha256")
		assertFieldContains(t, s, "Digest", hex.EncodeToString(digest[:]))
		assertPayloadDigest(t, s, payload)
	})

	t.Run("empty required fields fall back", func(t *testing.T) {
		assertUnknownFallback(t, "empty namespace", buildSSHSIGPayload("", "", "sha512", digest[:]), kp.Algorithm, kp.Fingerprint)
		assertUnknownFallback(t, "empty hash algo", buildSSHSIGPayload("git", "", "", digest[:]), kp.Algorithm, kp.Fingerprint)
		assertUnknownFallback(t, "empty digest", buildSSHSIGPayload("git", "", "sha512", nil), kp.Algorithm, kp.Fingerprint)
	})
}

func TestInspectSSHCertificates(t *testing.T) {
	caP384 := mustGenerateKey(t, crypto.AlgoP384)
	subjP384 := mustGenerateKey(t, crypto.AlgoP384)
	subjEd := mustGenerateKey(t, crypto.AlgoEd25519)
	subjHybrid := mustGenerateKey(t, crypto.AlgoMLDSA44Ed25519)
	subjHybrid87 := mustGenerateKey(t, crypto.AlgoMLDSA87P384)
	validAfter := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
	validBefore := validAfter.Add(12 * time.Hour)

	t.Run("standard P-384 user cert", func(t *testing.T) {
		payload := mustBuildCertToSign(t, crypto.CertParams{
			SubjectPubBlob:  subjP384.PublicBlob,
			CertType:        ssh.UserCert,
			Serial:          42,
			KeyID:           "gavin-dev-mac",
			ValidPrincipals: []string{"gavin", "deploy"},
			ValidAfter:      validAfter,
			ValidBefore:     validBefore,
			CriticalOptions: map[string]string{"force-command": "/usr/bin/git-shell"},
			Extensions:      map[string]string{"permit-pty": ""},
			CAPubBlob:       caP384.PublicBlob,
		})
		s := Inspect(payload, caP384.Algorithm, caP384.Fingerprint)
		if s.Kind != KindSSHCertificate {
			t.Fatalf("Kind = %q, want %q", s.Kind, KindSSHCertificate)
		}
		if s.HighRisk || len(s.Warnings) != 0 {
			t.Fatalf("unexpected risk/warnings: highRisk=%v warnings=%v", s.HighRisk, s.Warnings)
		}
		assertFieldContains(t, s, "Certificate type", "User")
		assertFieldContains(t, s, "Cert algorithm", ssh.CertAlgoECDSA384v01)
		assertFieldContains(t, s, "Key ID", "gavin-dev-mac")
		assertFieldContains(t, s, "Principals", "gavin, deploy")
		assertFieldContains(t, s, "Valid after", validAfter.Format(time.RFC3339))
		assertFieldContains(t, s, "Valid before", validBefore.Format(time.RFC3339))
		assertFieldContains(t, s, "Duration", "12h0m0s")
		assertFieldContains(t, s, "Subject fingerprint", subjP384.Fingerprint)
		assertFieldContains(t, s, "CA fingerprint", caP384.Fingerprint)
		assertFieldContains(t, s, "Critical options", "force-command=/usr/bin/git-shell")
		assertFieldContains(t, s, "Extensions", "permit-pty")
		assertPayloadDigest(t, s, payload)
	})

	t.Run("host cert", func(t *testing.T) {
		payload := mustBuildCertToSign(t, crypto.CertParams{
			SubjectPubBlob:  subjP384.PublicBlob,
			CertType:        ssh.HostCert,
			Serial:          99,
			KeyID:           "bastion.example.internal",
			ValidPrincipals: []string{"bastion.example.internal"},
			ValidAfter:      validAfter,
			ValidBefore:     validBefore.Add(12 * time.Hour),
			CAPubBlob:       caP384.PublicBlob,
		})
		s := Inspect(payload, caP384.Algorithm, caP384.Fingerprint)
		if s.Kind != KindSSHCertificate {
			t.Fatalf("Kind = %q, want %q", s.Kind, KindSSHCertificate)
		}
		if s.HighRisk || len(s.Warnings) != 0 {
			t.Fatalf("unexpected risk/warnings: highRisk=%v warnings=%v", s.HighRisk, s.Warnings)
		}
		assertFieldContains(t, s, "Certificate type", "Host")
		assertFieldContains(t, s, "Key ID", "bastion.example.internal")
		assertFieldContains(t, s, "Principals", "bastion.example.internal")
		assertFieldContains(t, s, "Subject fingerprint", subjP384.Fingerprint)
	})

	t.Run("ssh-mldsa44-ed25519-cert", func(t *testing.T) {
		payload := mustBuildCertToSign(t, crypto.CertParams{
			SubjectPubBlob:  subjHybrid.PublicBlob,
			CertType:        ssh.UserCert,
			Serial:          101,
			KeyID:           "pq-user",
			ValidPrincipals: []string{"gavin"},
			ValidAfter:      validAfter,
			ValidBefore:     validBefore,
			CAPubBlob:       caP384.PublicBlob,
		})
		s := Inspect(payload, caP384.Algorithm, caP384.Fingerprint)
		if s.Kind != KindSSHCertificate {
			t.Fatalf("Kind = %q, want %q", s.Kind, KindSSHCertificate)
		}
		assertFieldContains(t, s, "Cert algorithm", crypto.AlgoMLDSA44Ed25519Cert)
		assertFieldContains(t, s, "Subject fingerprint", subjHybrid.Fingerprint)
	})

	t.Run("ssh-mldsa87-p384-cert", func(t *testing.T) {
		payload := mustBuildCertToSign(t, crypto.CertParams{
			SubjectPubBlob:  subjHybrid87.PublicBlob,
			CertType:        ssh.UserCert,
			Serial:          102,
			KeyID:           "pq87-user",
			ValidPrincipals: []string{"gavin"},
			ValidAfter:      validAfter,
			ValidBefore:     validBefore,
			CAPubBlob:       caP384.PublicBlob,
		})
		s := Inspect(payload, caP384.Algorithm, caP384.Fingerprint)
		if s.Kind != KindSSHCertificate {
			t.Fatalf("Kind = %q, want %q", s.Kind, KindSSHCertificate)
		}
		assertFieldContains(t, s, "Cert algorithm", crypto.AlgoMLDSA87P384Cert)
		assertFieldContains(t, s, "Subject fingerprint", subjHybrid87.Fingerprint)
	})

	t.Run("allmyram day key cert", func(t *testing.T) {
		dayAfter := validAfter
		dayBefore := validAfter.Add(24*time.Hour + 5*time.Minute)
		payload := mustBuildCertToSign(t, crypto.CertParams{
			SubjectPubBlob:  subjEd.PublicBlob,
			CertType:        ssh.UserCert,
			Serial:          1,
			KeyID:           "allmyram day key",
			ValidPrincipals: []string{"allmyram-day-key"},
			ValidAfter:      dayAfter,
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

	t.Run("CA fingerprint mismatch warns", func(t *testing.T) {
		otherCA := mustGenerateKey(t, crypto.AlgoP384)
		payload := mustBuildCertToSign(t, crypto.CertParams{
			SubjectPubBlob:  subjP384.PublicBlob,
			CertType:        ssh.UserCert,
			Serial:          5,
			KeyID:           "mismatch",
			ValidPrincipals: []string{"alice"},
			ValidAfter:      validAfter,
			ValidBefore:     validBefore,
			CAPubBlob:       caP384.PublicBlob,
		})
		s := Inspect(payload, otherCA.Algorithm, otherCA.Fingerprint)
		if s.Kind != KindSSHCertificate {
			t.Fatalf("Kind = %q, want %q", s.Kind, KindSSHCertificate)
		}
		if !s.HighRisk || len(s.Warnings) == 0 {
			t.Fatalf("expected HighRisk and warning for CA fingerprint mismatch, got highRisk=%v warnings=%v", s.HighRisk, s.Warnings)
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

func TestInspectTrailingGarbageFallsBack(t *testing.T) {
	kp := mustGenerateKey(t, crypto.AlgoP384)
	edKP := mustGenerateKey(t, crypto.AlgoEd25519)
	digest := sha256.Sum256([]byte("msg"))
	now := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)

	validUserAuth := buildUserAuthPayload([]byte("session"), "alice", "ssh-connection", "publickey", 1, kp.Algorithm, kp.PublicBlob)
	validSSHSIG := buildSSHSIGPayload("git", "", "sha512", digest[:])
	validCert := mustBuildCertToSign(t, crypto.CertParams{
		SubjectPubBlob:  edKP.PublicBlob,
		CertType:        ssh.UserCert,
		Serial:          1,
		KeyID:           "k",
		ValidPrincipals: []string{"alice"},
		ValidAfter:      now,
		ValidBefore:     now.Add(time.Hour),
		CAPubBlob:       kp.PublicBlob,
	})
	validApproval := buildAllmyramPair("allmyram-client-key-v1\x00", kp.PublicBlob, edKP.PublicBlob)
	validRevocation := buildAllmyramPair("allmyram-revoke-v1\x00", kp.PublicBlob, edKP.PublicBlob)
	validSink := buildAllmyramSinkRecord(kp.PublicBlob, uint64(now.Unix()), make([]byte, 32))

	cases := []struct {
		name    string
		payload []byte
	}{
		{"userauth + 1 byte", append(append([]byte{}, validUserAuth...), 0x42)},
		{"sshsig + 1 byte", append(append([]byte{}, validSSHSIG...), 0x00)},
		{"cert + 1 byte", append(append([]byte{}, validCert...), 0x01)},
		{"allmyram approval + 1 byte", append(append([]byte{}, validApproval...), 0x99)},
		{"allmyram revocation + 1 byte", append(append([]byte{}, validRevocation...), 0x99)},
		{"allmyram sink + 1 byte", append(append([]byte{}, validSink...), 0x99)},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			assertUnknownFallback(t, tc.name, tc.payload, kp.Algorithm, kp.Fingerprint)
		})
	}
}

func TestInspectTruncatedAndRandomBytes(t *testing.T) {
	kp := mustGenerateKey(t, crypto.AlgoP384)
	validSSHSIG := buildSSHSIGPayload("git", "", "sha512", []byte{1, 2, 3, 4})
	validApproval := buildAllmyramPair("allmyram-client-key-v1\x00", kp.PublicBlob, kp.PublicBlob)

	cases := []struct {
		name    string
		payload []byte
	}{
		{"empty", nil},
		{"random bytes", []byte{0xde, 0xad, 0xbe, 0xef, 0x01, 0x02, 0x03}},
		{"truncated sshsig", validSSHSIG[:len(validSSHSIG)-3]},
		{"truncated approval", validApproval[:len(validApproval)-5]},
		{"only sshsig magic", []byte("SSHSIG")},
		{"only allmyram prefix", []byte("allmyram-client-key-v1\x00")},
		{"overflow length prefix", []byte{0xff, 0xff, 0xff, 0xff, 0x01}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			assertUnknownFallback(t, tc.name, tc.payload, kp.Algorithm, kp.Fingerprint)
		})
	}
}

func TestSummaryJSONTags(t *testing.T) {
	s := Summary{
		Kind:          KindUnknownRaw,
		Title:         "t",
		Subtitle:      "sub",
		HighRisk:      true,
		Warnings:      []string{"w"},
		Fields:        []Field{{Label: "L", Value: "V"}},
		PayloadSHA256: "abc",
		PayloadBytes:  3,
	}
	raw, err := json.Marshal(s)
	if err != nil {
		t.Fatalf("json.Marshal: %v", err)
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatalf("json.Unmarshal: %v", err)
	}
	for _, key := range []string{"kind", "title", "subtitle", "high_risk", "warnings", "fields", "payload_sha256", "payload_bytes"} {
		if _, ok := m[key]; !ok {
			t.Fatalf("missing JSON key %q in %s", key, raw)
		}
	}
	fields := m["fields"].([]any)
	f0 := fields[0].(map[string]any)
	if f0["label"] != "L" || f0["value"] != "V" {
		t.Fatalf("unexpected field JSON: %v", f0)
	}
}

func mustSignCertBlob(t *testing.T, ca, subj *crypto.KeyPair, now time.Time) ([]byte, string) {
	t.Helper()
	toSign, unsigned, err := crypto.BuildCertToSign(crypto.CertParams{
		SubjectPubBlob:  subj.PublicBlob,
		CertType:        ssh.UserCert,
		Serial:          7,
		KeyID:           "alice-laptop",
		ValidPrincipals: []string{"alice"},
		ValidAfter:      now.Add(-time.Minute),
		ValidBefore:     now.Add(time.Hour),
		CAPubBlob:       ca.PublicBlob,
	})
	if err != nil {
		t.Fatalf("BuildCertToSign: %v", err)
	}
	sig, err := crypto.SignWithEnvelope(ca.Algorithm, ca.PrivateEnvelope, toSign)
	if err != nil {
		t.Fatalf("SignWithEnvelope: %v", err)
	}
	certBlob, err := crypto.FinalizeCert(unsigned, sig)
	if err != nil {
		t.Fatalf("FinalizeCert: %v", err)
	}
	return certBlob, crypto.FingerprintSHA256(certBlob)
}

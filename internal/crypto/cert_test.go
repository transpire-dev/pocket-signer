package crypto

import (
	"bytes"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

func TestCertMatrixBuildFinalizeVerifyParse(t *testing.T) {
	subjects := []string{AlgoP384, AlgoP521, AlgoEd25519, AlgoMLDSA44Ed25519}
	cas := []string{AlgoP384, AlgoP521, AlgoMLDSA44Ed25519}

	now := time.Unix(1798600000, 0).UTC()

	for _, caAlgo := range cas {
		ca, err := GenerateKey(caAlgo)
		if err != nil {
			t.Fatalf("GenerateKey CA %s: %v", caAlgo, err)
		}
		for _, subAlgo := range subjects {
			name := subAlgo + "_signed_by_" + caAlgo
			t.Run(name, func(t *testing.T) {
				sub, err := GenerateKey(subAlgo)
				if err != nil {
					t.Fatalf("GenerateKey subject %s: %v", subAlgo, err)
				}
				params := CertParams{
					SubjectPubBlob:  sub.PublicBlob,
					CertType:        ssh.UserCert,
					Serial:          42,
					KeyID:           "alice-laptop",
					ValidPrincipals: []string{"alice", "deploy"},
					ValidAfter:      now.Add(-5 * time.Minute),
					ValidBefore:     now.Add(12 * time.Hour),
					CriticalOptions: map[string]string{"force-command": "/usr/bin/true"},
					Extensions: map[string]string{
						"permit-pty":             "",
						"permit-user-rc":         "",
						"permit-agent-forwarding": "",
					},
					CAPubBlob: ca.PublicBlob,
				}

				toSign, unsigned, err := BuildCertToSign(params)
				if err != nil {
					t.Fatalf("BuildCertToSign: %v", err)
				}

				// ParseCertForSigning decodes raw bytes-for-signing cleanly.
				parsedUnsigned, err := ParseCertForSigning(toSign)
				if err != nil {
					t.Fatalf("ParseCertForSigning: %v", err)
				}
				assertParsedCertMatches(t, parsedUnsigned, params, sub, ca)

				// Sign with CA envelope and finalize.
				sig, err := SignWithEnvelope(caAlgo, ca.PrivateEnvelope, toSign)
				if err != nil {
					t.Fatalf("SignWithEnvelope: %v", err)
				}
				certBlob, err := FinalizeCert(unsigned, sig)
				if err != nil {
					t.Fatalf("FinalizeCert: %v", err)
				}

				// VerifyCert validates CA, validity window, and signature.
				parsed, err := VerifyCert(certBlob, ca.PublicBlob, now)
				if err != nil {
					t.Fatalf("VerifyCert: %v", err)
				}
				assertParsedCertMatches(t, parsed, params, sub, ca)

				// ParsePublicKeyBlob accepts cert blobs including ssh-mldsa44-ed25519-cert.
				gotAlgo, gotFP, err := ParsePublicKeyBlob(certBlob)
				if err != nil {
					t.Fatalf("ParsePublicKeyBlob(cert): %v", err)
				}
				if gotAlgo != parsed.CertAlgo {
					t.Fatalf("ParsePublicKeyBlob algo = %q, want %q", gotAlgo, parsed.CertAlgo)
				}
				if gotFP != FingerprintSHA256(certBlob) {
					t.Fatalf("ParsePublicKeyBlob fp = %q, want %q", gotFP, FingerprintSHA256(certBlob))
				}

				// FormatAuthorizedKey works on cert blobs.
				line, err := FormatAuthorizedKey(certBlob, "cert-comment")
				if err != nil {
					t.Fatalf("FormatAuthorizedKey(cert): %v", err)
				}
				if !strings.HasPrefix(line, parsed.CertAlgo+" ") || !strings.HasSuffix(line, " cert-comment") {
					t.Fatalf("unexpected cert authorized_key line: %q", line)
				}

				// Standard non-hybrid certs with non-hybrid CAs must also parse via x/crypto/ssh.
				if subAlgo != AlgoMLDSA44Ed25519 && caAlgo != AlgoMLDSA44Ed25519 {
					pk, err := ssh.ParsePublicKey(certBlob)
					if err != nil {
						t.Fatalf("ssh.ParsePublicKey(%s cert): %v", subAlgo, err)
					}
					if _, ok := pk.(*ssh.Certificate); !ok {
						t.Fatalf("ssh.ParsePublicKey did not return *ssh.Certificate")
					}
				}
			})
		}
	}
}

func assertParsedCertMatches(t *testing.T, got *ParsedCert, want CertParams, sub, ca *KeyPair) {
	t.Helper()
	if got.CertType != want.CertType {
		t.Errorf("CertType = %d, want %d", got.CertType, want.CertType)
	}
	if got.KeyAlgo != sub.Algorithm {
		t.Errorf("KeyAlgo = %q, want %q", got.KeyAlgo, sub.Algorithm)
	}
	if !bytes.Equal(got.SubjectPubBlob, sub.PublicBlob) {
		t.Errorf("SubjectPubBlob mismatch")
	}
	if got.SubjectFingerprint != sub.Fingerprint {
		t.Errorf("SubjectFingerprint = %q, want %q", got.SubjectFingerprint, sub.Fingerprint)
	}
	if got.Serial != want.Serial {
		t.Errorf("Serial = %d, want %d", got.Serial, want.Serial)
	}
	if got.KeyID != want.KeyID {
		t.Errorf("KeyID = %q, want %q", got.KeyID, want.KeyID)
	}
	if !slices.Equal(got.ValidPrincipals, want.ValidPrincipals) {
		t.Errorf("ValidPrincipals = %v, want %v", got.ValidPrincipals, want.ValidPrincipals)
	}
	if !got.ValidAfter.Equal(want.ValidAfter) {
		t.Errorf("ValidAfter = %v, want %v", got.ValidAfter, want.ValidAfter)
	}
	if !got.ValidBefore.Equal(want.ValidBefore) {
		t.Errorf("ValidBefore = %v, want %v", got.ValidBefore, want.ValidBefore)
	}
	if len(got.CriticalOptions) != len(want.CriticalOptions) {
		t.Errorf("CriticalOptions = %v, want %v", got.CriticalOptions, want.CriticalOptions)
	}
	for k, v := range want.CriticalOptions {
		if got.CriticalOptions[k] != v {
			t.Errorf("CriticalOptions[%q] = %q, want %q", k, got.CriticalOptions[k], v)
		}
	}
	if len(got.Extensions) != len(want.Extensions) {
		t.Errorf("Extensions = %v, want %v", got.Extensions, want.Extensions)
	}
	for k, v := range want.Extensions {
		if got.Extensions[k] != v {
			t.Errorf("Extensions[%q] = %q, want %q", k, got.Extensions[k], v)
		}
	}
	if !bytes.Equal(got.CAPubBlob, ca.PublicBlob) {
		t.Errorf("CAPubBlob mismatch")
	}
	if got.CAFingerprint != ca.Fingerprint {
		t.Errorf("CAFingerprint = %q, want %q", got.CAFingerprint, ca.Fingerprint)
	}
	wantCertAlgo := sub.Algorithm + "-cert-v01@openssh.com"
	if sub.Algorithm == AlgoMLDSA44Ed25519 {
		wantCertAlgo = AlgoMLDSA44Ed25519Cert
	}
	if got.CertAlgo != wantCertAlgo {
		t.Errorf("CertAlgo = %q, want %q", got.CertAlgo, wantCertAlgo)
	}
}

func TestVerifyCertRejections(t *testing.T) {
	ca, err := GenerateKey(AlgoMLDSA44Ed25519)
	if err != nil {
		t.Fatalf("GenerateKey CA: %v", err)
	}
	otherCA, err := GenerateKey(AlgoMLDSA44Ed25519)
	if err != nil {
		t.Fatalf("GenerateKey otherCA: %v", err)
	}
	sub, err := GenerateKey(AlgoP384)
	if err != nil {
		t.Fatalf("GenerateKey sub: %v", err)
	}
	now := time.Unix(1798600000, 0).UTC()
	params := CertParams{
		SubjectPubBlob:  sub.PublicBlob,
		CertType:        ssh.UserCert,
		Serial:          7,
		KeyID:           "expiry-test",
		ValidPrincipals: []string{"gavin"},
		ValidAfter:      now,
		ValidBefore:     now.Add(time.Hour),
		CAPubBlob:       ca.PublicBlob,
	}
	toSign, unsigned, err := BuildCertToSign(params)
	if err != nil {
		t.Fatalf("BuildCertToSign: %v", err)
	}
	sig, err := SignWithEnvelope(ca.Algorithm, ca.PrivateEnvelope, toSign)
	if err != nil {
		t.Fatalf("SignWithEnvelope: %v", err)
	}
	certBlob, err := FinalizeCert(unsigned, sig)
	if err != nil {
		t.Fatalf("FinalizeCert: %v", err)
	}

	// Valid at ValidAfter.
	if _, err := VerifyCert(certBlob, ca.PublicBlob, now); err != nil {
		t.Fatalf("VerifyCert at ValidAfter: %v", err)
	}
	// Rejected before ValidAfter.
	if _, err := VerifyCert(certBlob, ca.PublicBlob, now.Add(-time.Second)); err == nil {
		t.Errorf("VerifyCert accepted not-yet-valid cert")
	}
	// Rejected at ValidBefore.
	if _, err := VerifyCert(certBlob, ca.PublicBlob, now.Add(time.Hour)); err == nil {
		t.Errorf("VerifyCert accepted expired cert at ValidBefore")
	}
	// Rejected with wrong expected CA.
	if _, err := VerifyCert(certBlob, otherCA.PublicBlob, now); err == nil {
		t.Errorf("VerifyCert accepted wrong expected CA")
	}
	// Rejected with tampered byte.
	tampered := bytes.Clone(certBlob)
	tampered[len(tampered)-1] ^= 0x01
	if _, err := VerifyCert(tampered, ca.PublicBlob, now); err == nil {
		t.Errorf("VerifyCert accepted tampered cert")
	}
	// Rejected with trailing byte.
	trailing := append(bytes.Clone(certBlob), 0x00)
	if _, err := VerifyCert(trailing, ca.PublicBlob, now); err == nil {
		t.Errorf("VerifyCert accepted cert with trailing byte")
	}
	// FinalizeCert rejects signature from wrong CA.
	wrongSig, err := SignWithEnvelope(otherCA.Algorithm, otherCA.PrivateEnvelope, toSign)
	if err != nil {
		t.Fatalf("SignWithEnvelope wrong CA: %v", err)
	}
	if _, err := FinalizeCert(unsigned, wrongSig); err == nil {
		t.Errorf("FinalizeCert accepted signature from wrong CA")
	}
}

func TestParseCertForSigningRejectsTrailingAndBadInputs(t *testing.T) {
	ca, err := GenerateKey(AlgoP384)
	if err != nil {
		t.Fatalf("GenerateKey CA: %v", err)
	}
	sub, err := GenerateKey(AlgoMLDSA44Ed25519)
	if err != nil {
		t.Fatalf("GenerateKey sub: %v", err)
	}
	now := time.Unix(1798600000, 0).UTC()
	toSign, _, err := BuildCertToSign(CertParams{
		SubjectPubBlob:  sub.PublicBlob,
		CertType:        ssh.HostCert,
		Serial:          1,
		KeyID:           "host-1",
		ValidPrincipals: []string{"example.internal"},
		ValidAfter:      now,
		ValidBefore:     now.Add(time.Hour),
		CAPubBlob:       ca.PublicBlob,
	})
	if err != nil {
		t.Fatalf("BuildCertToSign: %v", err)
	}
	if _, err := ParseCertForSigning(append(bytes.Clone(toSign), 0x00)); err == nil {
		t.Errorf("ParseCertForSigning accepted trailing byte")
	}
	if _, err := ParseCertForSigning(toSign[:len(toSign)-1]); err == nil {
		t.Errorf("ParseCertForSigning accepted truncated cert")
	}
	if _, err := ParseCertForSigning(ssh.Marshal(struct{ Algo string }{"ssh-unknown-cert-v01@openssh.com"})); err == nil {
		t.Errorf("ParseCertForSigning accepted unknown cert algo")
	}
}

func TestBuildCertToSignValidation(t *testing.T) {
	ca, err := GenerateKey(AlgoP384)
	if err != nil {
		t.Fatalf("GenerateKey CA: %v", err)
	}
	sub, err := GenerateKey(AlgoP384)
	if err != nil {
		t.Fatalf("GenerateKey sub: %v", err)
	}
	now := time.Unix(1798600000, 0).UTC()

	// Invalid cert type.
	if _, _, err := BuildCertToSign(CertParams{
		SubjectPubBlob: sub.PublicBlob,
		CertType:       99,
		ValidAfter:     now,
		ValidBefore:    now.Add(time.Hour),
		CAPubBlob:      ca.PublicBlob,
	}); err == nil {
		t.Errorf("expected error for invalid CertType")
	}
	// ValidBefore <= ValidAfter.
	if _, _, err := BuildCertToSign(CertParams{
		SubjectPubBlob: sub.PublicBlob,
		CertType:       ssh.UserCert,
		ValidAfter:     now,
		ValidBefore:    now,
		CAPubBlob:      ca.PublicBlob,
	}); err == nil {
		t.Errorf("expected error for ValidBefore <= ValidAfter")
	}
}

func TestAllmyramDayKeyCertSignedByPocketSignerCAs(t *testing.T) {
	dayKey, err := GenerateKey(AlgoEd25519)
	if err != nil {
		t.Fatalf("GenerateKey dayKey: %v", err)
	}
	now := time.Unix(1798600000, 0).UTC()
	for _, caAlgo := range []string{AlgoP384, AlgoP521, AlgoMLDSA44Ed25519} {
		t.Run(caAlgo, func(t *testing.T) {
			ca, err := GenerateKey(caAlgo)
			if err != nil {
				t.Fatalf("GenerateKey CA: %v", err)
			}
			params := CertParams{
				SubjectPubBlob:  dayKey.PublicBlob,
				CertType:        ssh.UserCert,
				KeyID:           "allmyram day key",
				ValidPrincipals: []string{"day-key"},
				ValidAfter:      now.Add(-5 * time.Minute),
				ValidBefore:     now.Add(24 * time.Hour),
				CAPubBlob:       ca.PublicBlob,
			}
			toSign, unsigned, err := BuildCertToSign(params)
			if err != nil {
				t.Fatalf("BuildCertToSign: %v", err)
			}
			sig, err := SignWithEnvelope(caAlgo, ca.PrivateEnvelope, toSign)
			if err != nil {
				t.Fatalf("SignWithEnvelope: %v", err)
			}
			certBlob, err := FinalizeCert(unsigned, sig)
			if err != nil {
				t.Fatalf("FinalizeCert: %v", err)
			}
			parsed, err := VerifyCert(certBlob, ca.PublicBlob, now)
			if err != nil {
				t.Fatalf("VerifyCert: %v", err)
			}
			if parsed.KeyID != "allmyram day key" || !slices.Equal(parsed.ValidPrincipals, []string{"day-key"}) {
				t.Fatalf("unexpected day-key cert fields: %+v", parsed)
			}
		})
	}
}

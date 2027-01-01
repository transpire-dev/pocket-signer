// Copyright 2027 Pocket Signer contributors
// SPDX-License-Identifier: Apache-2.0

package mobile

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha512"
	"encoding/base64"
	"encoding/json"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	"tailscale.com/types/key"

	"github.com/transpire-dev/pocket-signer/internal/cert"
	"github.com/transpire-dev/pocket-signer/internal/crypto"
	"github.com/transpire-dev/pocket-signer/internal/inspect"
	"github.com/transpire-dev/pocket-signer/internal/protocol"
	"github.com/transpire-dev/pocket-signer/internal/signer"
	"github.com/transpire-dev/pocket-signer/internal/transport"
)

const testAndroidID = "android-0123456789abcdef0123456789abcdef"

func TestAndroidCertificatePolicy(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	ca, err := crypto.GenerateKey(crypto.AlgoP384)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(ca.PrivateEnvelope)
	sub, err := crypto.GenerateKey(crypto.AlgoEd25519)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(sub.PrivateEnvelope)
	otherCA, err := crypto.GenerateKey(crypto.AlgoP384)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(otherCA.PrivateEnvelope)
	info := protocol.PublicKeyInfo{
		ID: testAndroidID, Algorithm: crypto.AlgoP384,
		PublicKeyBlob: ca.PublicBlob, Fingerprint: ca.Fingerprint,
	}
	base := crypto.CertParams{
		SubjectPubBlob: sub.PublicBlob,
		CertType: ssh.UserCert,
		Serial: 1,
		KeyID: "day key",
		ValidPrincipals: []string{"alice"},
		ValidAfter: now.Add(-5 * time.Minute),
		ValidBefore: now.Add(12 * time.Hour),
		CAPubBlob: ca.PublicBlob,
		Extensions: map[string]string{"permit-pty": ""},
	}
	tests := []struct {
		name string
		mutate func(*crypto.CertParams)
		mutateChallenge func(*protocol.SignChallenge)
		principal string
		wantOK bool
	}{
		{name: "default twelve hours incl skew", principal: "alice", wantOK: true},
		{name: "host cert", principal: "alice", mutate: func(p *crypto.CertParams) { p.CertType = ssh.HostCert }},
		{name: "empty principals", principal: "alice", mutate: func(p *crypto.CertParams) { p.ValidPrincipals = nil }},
		{name: "other principal", principal: "alice", mutate: func(p *crypto.CertParams) { p.ValidPrincipals = []string{"root"} }},
		{name: "multiple principals", principal: "alice", mutate: func(p *crypto.CertParams) { p.ValidPrincipals = []string{"alice", "root"} }},
		{name: "invalid local principal", principal: "alice,root"},
		{name: "wrong CA", principal: "alice", mutate: func(p *crypto.CertParams) { p.CAPubBlob = otherCA.PublicBlob }},
		{name: "CA as subject", principal: "alice", mutate: func(p *crypto.CertParams) { p.SubjectPubBlob = ca.PublicBlob }},
		{name: "long lived", principal: "alice", mutate: func(p *crypto.CertParams) { p.ValidBefore = now.Add(24 * time.Hour) }},
		{name: "expired cert", principal: "alice", mutate: func(p *crypto.CertParams) { p.ValidBefore = now.Add(-time.Minute) }},
		{name: "future cert", principal: "alice", mutate: func(p *crypto.CertParams) { p.ValidAfter = now.Add(time.Hour) }},
		{name: "backdated cert", principal: "alice", mutate: func(p *crypto.CertParams) { p.ValidAfter = now.Add(-time.Hour); p.ValidBefore = now.Add(time.Hour) }},
		{name: "untrusted key ID", principal: "alice", mutate: func(p *crypto.CertParams) { p.KeyID = "id\nPrincipals: root" }},
		{name: "unknown extension", principal: "alice", mutate: func(p *crypto.CertParams) { p.Extensions = map[string]string{"unknown": ""} }},
		{name: "unknown critical option", principal: "alice", mutate: func(p *crypto.CertParams) { p.CriticalOptions = map[string]string{"force-command": "x"} }},
		{name: "wrong algorithm", principal: "alice", mutateChallenge: func(ch *protocol.SignChallenge) { ch.Algorithm = crypto.AlgoP521 }},
		{name: "wrong fingerprint", principal: "alice", mutateChallenge: func(ch *protocol.SignChallenge) { ch.KeyFingerprint = otherCA.Fingerprint }},
		{name: "expired request", principal: "alice", mutateChallenge: func(ch *protocol.SignChallenge) { ch.ExpiresAt = now }},
		{name: "arbitrary bytes", principal: "alice", mutateChallenge: func(ch *protocol.SignChallenge) { ch.ToSign = []byte("arbitrary") }},
		{name: "trailing bytes", principal: "alice", mutateChallenge: func(ch *protocol.SignChallenge) { ch.ToSign = append(ch.ToSign, 0) }},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			p := base
			if tc.mutate != nil {
				tc.mutate(&p)
			}
			raw, _, err := crypto.BuildCertToSign(p)
			if err != nil {
				t.Fatalf("build test certificate: %v", err)
			}
			ch := protocol.SignChallenge{
				RequestID: "req", Algorithm: crypto.AlgoP384, KeyFingerprint: info.Fingerprint,
				ToSign: raw, CreatedAt: now, ExpiresAt: now.Add(time.Minute),
			}
			if tc.mutateChallenge != nil {
				tc.mutateChallenge(&ch)
			}
			summary, err := validateAndroidCertificate(ch, info, tc.principal, now)
			if (err == nil) != tc.wantOK {
				t.Fatalf("error %v; want success %t", err, tc.wantOK)
			}
			if tc.wantOK && summary.Kind != inspect.KindSSHCertificate {
				t.Fatalf("unexpected summary: %+v", summary)
			}
		})
	}
}

// A real agent + certificate mint round-trip. Software ECDSA in the test
// stands in for AndroidKeyStore; actual hardware is checked on-device.
func TestAndroidCertificateEndToEnd(t *testing.T) {
	resetForTest()
	t.Cleanup(resetForTest)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	host := startTestMac(t)
	if err := initWithDialerFactory(filepath.Join(t.TempDir(), "phone"), func(k key.NodePrivate) (transport.Dialer, error) {
		return host.net.Dialer(k), nil
	}); err != nil {
		t.Fatal(err)
	}
	privateKey, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	sec1, err := privateKey.PublicKey.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	infoJSON, err := RegisterAndroidP384(testAndroidID, "alice", base64.StdEncoding.EncodeToString(sec1))
	if err != nil {
		t.Fatal(err)
	}
	var info protocol.PublicKeyInfo
	if err := json.Unmarshal(infoJSON, &info); err != nil {
		t.Fatal(err)
	}
	if info.ID != testAndroidID || info.Label != "Android CA: alice" {
		t.Fatalf("unexpected CA metadata: %+v", info)
	}
	session, err := host.control.StartPair(ctx, "Linux", 30*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	waitPair := make(chan error, 1)
	go func() {
		_, err := host.control.WaitPair(ctx, session.SessionID)
		waitPair <- err
	}()
	pairedJSON, err := Pair(session.PairingURI, "Android test", "")
	if err != nil {
		t.Fatal(err)
	}
	if err := <-waitPair; err != nil {
		t.Fatal(err)
	}
	var paired signer.PairedHost
	if err := json.Unmarshal(pairedJSON, &paired); err != nil {
		t.Fatal(err)
	}

	type mintResult struct {
		minted *cert.MintedCert
		err error
	}
	done := make(chan mintResult, 1)
	go func() {
		minted, err := cert.MintStandardUserCert(cert.MintStandardOptions{
			AgentSocket: host.sock, CAFingerprint: info.Fingerprint,
			SubjectAlgo: "ed25519", KeyID: "android-day", Principals: []string{"alice"},
			ValidFor: 12 * time.Hour,
		})
		done <- mintResult{minted: minted, err: err}
	}()
	var pending []signer.PendingView
	for len(pending) == 0 {
		if ctx.Err() != nil {
			t.Fatal(ctx.Err())
		}
		raw, err := PollPending(paired.ID, 1)
		if err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(raw, &pending); err != nil {
			t.Fatal(err)
		}
	}
	request := pending[0].Challenge
	if _, err := PrepareAndroidCertificate(paired.ID, request.RequestID, "root"); err == nil {
		t.Fatal("approved different local principal")
	}
	raw, err := PrepareAndroidCertificate(paired.ID, request.RequestID, "alice")
	if err != nil {
		t.Fatal(err)
	}
	var approval AndroidCertificateApproval
	if err := json.Unmarshal(raw, &approval); err != nil {
		t.Fatal(err)
	}
	payload, err := base64.StdEncoding.DecodeString(approval.ToSignB64)
	if err != nil || !bytes.Equal(payload, request.ToSign) {
		t.Fatal("approval bytes do not match request")
	}
	digest := sha512.Sum384(payload)
	der, err := ecdsa.SignASN1(rand.Reader, privateKey, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	decision := AndroidCertificateDecision{
		Principal: "alice", PayloadSHA256: "wrong",
		ECDSADERB64: base64.StdEncoding.EncodeToString(der),
	}
	if err := ApproveAndroidCertificate(paired.ID, request.RequestID, mustMarshalJSON(t, decision)); err == nil {
		t.Fatal("accepted signature with wrong reviewed payload digest")
	}
	decision.PayloadSHA256 = approval.Summary.PayloadSHA256
	decision.ECDSADERB64 = base64.StdEncoding.EncodeToString([]byte{1, 2, 3})
	if err := ApproveAndroidCertificate(paired.ID, request.RequestID, mustMarshalJSON(t, decision)); err == nil {
		t.Fatal("accepted invalid DER")
	}
	wrongKey, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	wrongDer, err := ecdsa.SignASN1(rand.Reader, wrongKey, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	decision.ECDSADERB64 = base64.StdEncoding.EncodeToString(wrongDer)
	if err := ApproveAndroidCertificate(paired.ID, request.RequestID, mustMarshalJSON(t, decision)); err == nil {
		t.Fatal("accepted signature from another key")
	}
	decision.ECDSADERB64 = base64.StdEncoding.EncodeToString(der)
	if err := ApproveAndroidCertificate(paired.ID, request.RequestID, mustMarshalJSON(t, decision)); err != nil {
		t.Fatal(err)
	}
	select {
	case result := <-done:
		if result.err != nil {
			t.Fatal(result.err)
		}
		defer clear(result.minted.PrivateEnvelope)
		defer clear(result.minted.PrivatePEM)
		parsed, err := crypto.VerifyCert(result.minted.CertBlob, info.PublicKeyBlob, time.Now())
		if err != nil {
			t.Fatal(err)
		}
		if len(parsed.ValidPrincipals) != 1 || parsed.ValidPrincipals[0] != "alice" {
			t.Fatalf("incorrect certificate: %+v", parsed)
		}
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	if err := ApproveAndroidCertificate(paired.ID, request.RequestID, mustMarshalJSON(t, decision)); err == nil {
		t.Fatal("accepted approval replay")
	}
}

// Copyright 2027 Gavin Carothers
// SPDX-License-Identifier: Apache-2.0

package mobile

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha512"
	"encoding/base64"
	"encoding/json"
	"errors"
	"log"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	sshagent "golang.org/x/crypto/ssh/agent"
	"tailscale.com/types/key"

	"github.com/transpire-dev/pocket-signer/internal/agent"
	"github.com/transpire-dev/pocket-signer/internal/crypto"
	"github.com/transpire-dev/pocket-signer/internal/inspect"
	"github.com/transpire-dev/pocket-signer/internal/protocol"
	"github.com/transpire-dev/pocket-signer/internal/push"
	"github.com/transpire-dev/pocket-signer/internal/signer"
	"github.com/transpire-dev/pocket-signer/internal/state"
	"github.com/transpire-dev/pocket-signer/internal/transport"
)

type rawPublicKey struct {
	format string
	blob   []byte
}

func (k rawPublicKey) Type() string    { return k.format }
func (k rawPublicKey) Marshal() []byte { return bytes.Clone(k.blob) }
func (k rawPublicKey) Verify(data []byte, sig *ssh.Signature) error {
	return crypto.VerifySignature(k.blob, data, sig)
}

type noopNotifier struct{}

func (noopNotifier) Wake(context.Context, string) error { return nil }

func buildSSHUserAuthPayload(t *testing.T, username string, pubBlob []byte, algo string) []byte {
	t.Helper()
	var buf bytes.Buffer
	writeBytes := func(b []byte) {
		var lenBuf [4]byte
		lenBuf[0] = byte(len(b) >> 24)
		lenBuf[1] = byte(len(b) >> 16)
		lenBuf[2] = byte(len(b) >> 8)
		lenBuf[3] = byte(len(b))
		buf.Write(lenBuf[:])
		buf.Write(b)
	}
	writeString := func(s string) { writeBytes([]byte(s)) }

	writeBytes([]byte("mobile-test-session-id-0123456789"))
	buf.WriteByte(50) // SSH_MSG_USERAUTH_REQUEST
	writeString(username)
	writeString("ssh-connection")
	writeString("publickey")
	buf.WriteByte(1)
	writeString(algo)
	writeBytes(pubBlob)
	return buf.Bytes()
}

type testMac struct {
	daemon  *agent.Daemon
	control *agent.ControlClient
	net     *transport.MemNetwork
	sock    string
}

func startTestMac(t *testing.T) *testMac {
	t.Helper()
	base, err := os.MkdirTemp("/tmp", "ps-mob-*")
	if err != nil {
		t.Fatalf("MkdirTemp: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(base) })
	dir := filepath.Join(base, "s")
	st, err := state.Open(dir)
	if err != nil {
		t.Fatalf("state.Open: %v", err)
	}
	cfg, err := st.LoadConfig()
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	cfg.SignTimeoutSeconds = 30
	if err := st.SaveConfig(cfg); err != nil {
		t.Fatalf("SaveConfig: %v", err)
	}

	mem := transport.NewMemNetwork()
	d, err := agent.NewDaemon(agent.DaemonConfig{
		Store: st,
		ListenSigning: func(_ context.Context, allowed []key.NodePublic, onConn func(*transport.PeerConn)) (transport.Listener, error) {
			return mem.Listen(allowed, onConn)
		},
		ListenPairing: func(_ context.Context, onConn func(*transport.PeerConn)) (transport.Listener, error) {
			return mem.ListenPairing(onConn)
		},
		PushFactory: func(state.Config, state.Device) (push.Notifier, error) {
			return noopNotifier{}, nil
		},
		HostID:   "host-mobile-1",
		HostName: "Mobile Test Host",
		Logf:    func(string, ...any) {},
	})
	if err != nil {
		t.Fatalf("agent.NewDaemon: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	if err := d.Start(ctx); err != nil {
		cancel()
		t.Fatalf("daemon.Start: %v", err)
	}
	t.Cleanup(func() {
		cancel()
		_ = d.Close()
	})

	return &testMac{
		daemon:  d,
		control: agent.NewControlClient(cfg.ControlSocketPath),
		net:     mem,
		sock:    cfg.SocketPath,
	}
}

func (m *testMac) dialSSHAgent(t *testing.T) (sshagent.ExtendedAgent, func()) {
	t.Helper()
	conn, err := net.Dial("unix", m.sock)
	if err != nil {
		t.Fatalf("dial agent socket: %v", err)
	}
	return sshagent.NewClient(conn), func() { _ = conn.Close() }
}

func padBigInt(v *big.Int, size int) []byte {
	out := make([]byte, size)
	v.FillBytes(out)
	return out
}

func TestUninitializedBridgeErrorsAndPureInspect(t *testing.T) {
	resetForTest()
	t.Cleanup(resetForTest)

	if _, err := ListKeys(); !errors.Is(err, ErrNotInitialized) {
		t.Fatalf("ListKeys before Init err = %v, want ErrNotInitialized", err)
	}
	if _, err := ListHosts(); !errors.Is(err, ErrNotInitialized) {
		t.Fatalf("ListHosts before Init err = %v, want ErrNotInitialized", err)
	}
	if _, err := GenerateKey(crypto.AlgoMLDSA44Ed25519, "k"); !errors.Is(err, ErrNotInitialized) {
		t.Fatalf("GenerateKey before Init err = %v, want ErrNotInitialized", err)
	}
	if _, err := RegisterRawPublicKey([]byte(`{}`)); !errors.Is(err, ErrNotInitialized) {
		t.Fatalf("RegisterRawPublicKey before Init err = %v, want ErrNotInitialized", err)
	}
	if err := RegisterKeyMetadata([]byte(`{}`)); !errors.Is(err, ErrNotInitialized) {
		t.Fatalf("RegisterKeyMetadata before Init err = %v, want ErrNotInitialized", err)
	}
	if err := DeleteKeyMetadata("k-1"); !errors.Is(err, ErrNotInitialized) {
		t.Fatalf("DeleteKeyMetadata before Init err = %v, want ErrNotInitialized", err)
	}
	if _, err := RenameKey("k-1", "New"); !errors.Is(err, ErrNotInitialized) {
		t.Fatalf("RenameKey before Init err = %v, want ErrNotInitialized", err)
	}
	if _, err := Pair("pocketsigner://pair?v=1", "iPhone", ""); !errors.Is(err, ErrNotInitialized) {
		t.Fatalf("Pair before Init err = %v, want ErrNotInitialized", err)
	}
	if err := UnpairHost("host-1"); !errors.Is(err, ErrNotInitialized) {
		t.Fatalf("UnpairHost before Init err = %v, want ErrNotInitialized", err)
	}
	if err := SyncKeys("mac-1", ""); !errors.Is(err, ErrNotInitialized) {
		t.Fatalf("SyncKeys before Init err = %v, want ErrNotInitialized", err)
	}
	if _, err := PollPending("mac-1", 0); !errors.Is(err, ErrNotInitialized) {
		t.Fatalf("PollPending before Init err = %v, want ErrNotInitialized", err)
	}
	if _, err := PrepareSwiftSign("mac-1", "req-1"); !errors.Is(err, ErrNotInitialized) {
		t.Fatalf("PrepareSwiftSign before Init err = %v, want ErrNotInitialized", err)
	}
	if err := ApproveWithSwiftSignature("mac-1", "req-1", []byte(`{}`)); !errors.Is(err, ErrNotInitialized) {
		t.Fatalf("ApproveWithSwiftSignature before Init err = %v, want ErrNotInitialized", err)
	}
	if err := ApproveWithKey("mac-1", "req-1", "k-1", []byte("x")); !errors.Is(err, ErrNotInitialized) {
		t.Fatalf("ApproveWithKey before Init err = %v, want ErrNotInitialized", err)
	}
	if err := Reject("mac-1", "req-1", "no"); !errors.Is(err, ErrNotInitialized) {
		t.Fatalf("Reject before Init err = %v, want ErrNotInitialized", err)
	}

	// InspectPayload is pure and must work even before Init.
	kp, err := crypto.GenerateKey(crypto.AlgoP384)
	if err != nil {
		t.Fatalf("crypto.GenerateKey: %v", err)
	}
	payload := buildSSHUserAuthPayload(t, "gavin", kp.PublicBlob, kp.Algorithm)
	summaryJSON, err := InspectPayload(payload, kp.Algorithm, kp.Fingerprint)
	if err != nil {
		t.Fatalf("InspectPayload: %v", err)
	}
	var summary inspect.Summary
	if err := json.Unmarshal(summaryJSON, &summary); err != nil {
		t.Fatalf("unmarshal Summary: %v", err)
	}
	if summary.Kind != inspect.KindSSHUserAuth || summary.Title != "SSH login as gavin" || summary.HighRisk {
		t.Fatalf("unexpected Summary: %+v", summary)
	}
}

func TestInitProductionDialerNoPrivateKeysOnDisk(t *testing.T) {
	resetForTest()
	t.Cleanup(resetForTest)

	stateDir := filepath.Join(t.TempDir(), "ios-state")
	if err := Init(stateDir, ""); err != nil {
		t.Fatalf("Init: %v", err)
	}

	genJSON, err := GenerateKey(crypto.AlgoMLDSA44Ed25519, "iOS Keychain PQ")
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	var gen GenerateKeyResult
	if err := json.Unmarshal(genJSON, &gen); err != nil {
		t.Fatalf("unmarshal GenerateKeyResult: %v", err)
	}
	if gen.KeyInfo.ID == "" || gen.KeyInfo.Algorithm != crypto.AlgoMLDSA44Ed25519 || gen.PrivateEnvelopeB64 == "" {
		t.Fatalf("unexpected GenerateKeyResult: %+v", gen)
	}

	// Go MUST NOT write private keys or create a vault directory on disk.
	entries, err := os.ReadDir(stateDir)
	if err != nil {
		t.Fatalf("ReadDir: %v", err)
	}
	names := make([]string, 0, len(entries))
	for _, e := range entries {
		names = append(names, e.Name())
	}
	if len(names) != 2 {
		t.Fatalf("stateDir entries = %v, want only [client-key.json state.json]", names)
	}
	stateRaw, err := os.ReadFile(filepath.Join(stateDir, "state.json"))
	if err != nil {
		t.Fatalf("ReadFile state.json: %v", err)
	}
	if strings.Contains(string(stateRaw), gen.PrivateEnvelopeB64) {
		t.Fatal("state.json leaked private_envelope_b64!")
	}
}

func TestMobileBridgeEndToEnd(t *testing.T) {
	resetForTest()
	t.Cleanup(resetForTest)

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	mac := startTestMac(t)
	stateDir := filepath.Join(t.TempDir(), "phone")
	if err := initWithDialerFactory(stateDir, func(k key.NodePrivate) (transport.Dialer, error) {
		return mac.net.Dialer(k), nil
	}); err != nil {
		t.Fatalf("initWithDialerFactory: %v", err)
	}

	// Empty lists return JSON arrays, never null.
	if raw, err := ListKeys(); err != nil || string(raw) != "[]" {
		t.Fatalf("initial ListKeys = %q, %v; want []", string(raw), err)
	}
	if raw, err := ListHosts(); err != nil || string(raw) != "[]" {
		t.Fatalf("initial ListHosts = %q, %v; want []", string(raw), err)
	}

	// 1. Generate ssh-mldsa44-ed25519 in Go (Swift stores private_envelope in Keychain).
	mldsa44JSON, err := GenerateKey(crypto.AlgoMLDSA44Ed25519, "Go MLDSA44")
	if err != nil {
		t.Fatalf("GenerateKey(MLDSA44Ed25519): %v", err)
	}
	var mldsa44Gen GenerateKeyResult
	if err := json.Unmarshal(mldsa44JSON, &mldsa44Gen); err != nil {
		t.Fatalf("unmarshal mldsa44Gen: %v", err)
	}
	mldsa44Env, err := base64.StdEncoding.DecodeString(mldsa44Gen.PrivateEnvelopeB64)
	if err != nil {
		t.Fatalf("decode mldsa44 envelope: %v", err)
	}

	// 2. Swift-generated keys registered via RegisterRawPublicKey (private keys stay in Swift!).
	p384Priv, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey P-384: %v", err)
	}
	p384SEC1, _ := p384Priv.PublicKey.Bytes()
	p384InfoJSON, err := RegisterRawPublicKey(mustMarshalJSON(t, RegisterRawPublicKeyRequest{
		Algorithm:    crypto.AlgoP384,
		Label:        "Swift P-384",
		ECDSASEC1B64: base64.StdEncoding.EncodeToString(p384SEC1),
	}))
	if err != nil {
		t.Fatalf("RegisterRawPublicKey(P384): %v", err)
	}
	var p384Info protocol.PublicKeyInfo
	if err := json.Unmarshal(p384InfoJSON, &p384Info); err != nil {
		t.Fatalf("unmarshal p384Info: %v", err)
	}

	p521Priv, err := ecdsa.GenerateKey(elliptic.P521(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey P-521: %v", err)
	}
	p521SEC1, _ := p521Priv.PublicKey.Bytes()
	p521InfoJSON, err := RegisterRawPublicKey(mustMarshalJSON(t, RegisterRawPublicKeyRequest{
		Algorithm:    crypto.AlgoP521,
		Label:        "Swift P-521",
		ECDSASEC1B64: base64.StdEncoding.EncodeToString(p521SEC1),
	}))
	if err != nil {
		t.Fatalf("RegisterRawPublicKey(P521): %v", err)
	}
	var p521Info protocol.PublicKeyInfo
	if err := json.Unmarshal(p521InfoJSON, &p521Info); err != nil {
		t.Fatalf("unmarshal p521Info: %v", err)
	}

	compMLDSAPriv, err := mldsa.GenerateKey(mldsa.MLDSA87())
	if err != nil {
		t.Fatalf("mldsa.GenerateKey: %v", err)
	}
	compP384Priv, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatalf("ecdsa.GenerateKey P-384: %v", err)
	}
	compP384SEC1, _ := compP384Priv.PublicKey.Bytes()
	compInfoJSON, err := RegisterRawPublicKey(mustMarshalJSON(t, RegisterRawPublicKeyRequest{
		Algorithm:    crypto.AlgoMLDSA87P384,
		Label:        "Swift MLDSA87-P384",
		ECDSASEC1B64: base64.StdEncoding.EncodeToString(compP384SEC1),
		MLDSA87PKB64: base64.StdEncoding.EncodeToString(compMLDSAPriv.PublicKey().Bytes()),
	}))
	if err != nil {
		t.Fatalf("RegisterRawPublicKey(MLDSA87P384): %v", err)
	}
	var compInfo protocol.PublicKeyInfo
	if err := json.Unmarshal(compInfoJSON, &compInfo); err != nil {
		t.Fatalf("unmarshal compInfo: %v", err)
	}

	// RegisterKeyMetadata + DeleteKeyMetadata round-trip.
	extraKP, err := crypto.GenerateKey(crypto.AlgoP384)
	if err != nil {
		t.Fatalf("extra GenerateKey: %v", err)
	}
	extraInfo := protocol.PublicKeyInfo{
		ID:            "k-extra-meta",
		Label:         "Extra Metadata",
		Algorithm:     extraKP.Algorithm,
		PublicKeyBlob: extraKP.PublicBlob,
		Fingerprint:   extraKP.Fingerprint,
	}
	if err := RegisterKeyMetadata(mustMarshalJSON(t, extraInfo)); err != nil {
		t.Fatalf("RegisterKeyMetadata: %v", err)
	}
	if err := DeleteKeyMetadata(extraInfo.ID); err != nil {
		t.Fatalf("DeleteKeyMetadata: %v", err)
	}

	keysJSON, err := ListKeys()
	if err != nil {
		t.Fatalf("ListKeys: %v", err)
	}
	var keys []protocol.PublicKeyInfo
	if err := json.Unmarshal(keysJSON, &keys); err != nil {
		t.Fatalf("unmarshal keys: %v", err)
	}
	if len(keys) != 4 {
		t.Fatalf("ListKeys len = %d, want 4", len(keys))
	}

	// 3. Pair with Mac over MemNetwork.
	sess, err := mac.control.StartPair(ctx, "Mobile Test Mac", 30*time.Second)
	if err != nil {
		t.Fatalf("StartPair: %v", err)
	}
	waitDone := make(chan error, 1)
	go func() {
		_, err := mac.control.WaitPair(ctx, sess.SessionID)
		waitDone <- err
	}()
	pairedJSON, err := Pair(sess.PairingURI, "Gavin iPhone 17", "apns-token-1")
	if err != nil {
		t.Fatalf("Pair: %v", err)
	}
	if err := <-waitDone; err != nil {
		t.Fatalf("WaitPair: %v", err)
	}
	var paired signer.PairedHost
	if err := json.Unmarshal(pairedJSON, &paired); err != nil {
		t.Fatalf("unmarshal PairedHost: %v", err)
	}
	if paired.ID != "host-mobile-1" {
		t.Fatalf("paired.ID = %q, want host-mobile-1", paired.ID)
	}

	hostsJSON, err := ListHosts()
	if err != nil {
		t.Fatalf("ListHosts: %v", err)
	}
	var hosts []signer.PairedHost
	if err := json.Unmarshal(hostsJSON, &hosts); err != nil || len(hosts) != 1 {
		t.Fatalf("ListHosts = %+v, %v; want 1", hosts, err)
	}

	// PollPending with nothing queued returns [].
	emptyPending, err := PollPending(paired.ID, 0)
	if err != nil {
		t.Fatalf("PollPending(empty): %v", err)
	}
	if string(emptyPending) != "[]" {
		t.Fatalf("PollPending(empty) = %q, want []", string(emptyPending))
	}

	sshClient, closeClient := mac.dialSSHAgent(t)
	defer closeClient()

	// Helper to trigger an SSH signing request and poll it via the mobile bridge.
	triggerAndPoll := func(t *testing.T, keyInfo protocol.PublicKeyInfo, user string) (signer.PendingView, []byte, <-chan struct {
		sig *ssh.Signature
		err error
	}) {
		t.Helper()
		toSign := buildSSHUserAuthPayload(t, user, keyInfo.PublicKeyBlob, keyInfo.Algorithm)
		resCh := make(chan struct {
			sig *ssh.Signature
			err error
		}, 1)
		go func() {
			sig, err := sshClient.Sign(rawPublicKey{format: keyInfo.Algorithm, blob: keyInfo.PublicKeyBlob}, toSign)
			resCh <- struct {
				sig *ssh.Signature
				err error
			}{sig: sig, err: err}
		}()

		pendingJSON, err := PollPending(paired.ID, 5)
		if err != nil {
			t.Fatalf("PollPending: %v", err)
		}
		var views []signer.PendingView
		if err := json.Unmarshal(pendingJSON, &views); err != nil {
			t.Fatalf("unmarshal PendingView: %v", err)
		}
		if len(views) != 1 {
			t.Fatalf("PollPending len = %d, want 1", len(views))
		}
		v := views[0]
		if v.Summary.Kind != inspect.KindSSHUserAuth || v.Summary.Title != "SSH login as "+user || v.Summary.HighRisk {
			t.Fatalf("unexpected Summary: %+v", v.Summary)
		}
		if v.KeyID != keyInfo.ID || v.KeyLabel != keyInfo.Label {
			t.Fatalf("PendingView key = (%q, %q), want (%q, %q)", v.KeyID, v.KeyLabel, keyInfo.ID, keyInfo.Label)
		}
		return v, toSign, resCh
	}

	// 4. Swift-native P-384 signing (DER + raw r||s), plus tampered rejection check.
	t.Run("swift_p384_der_and_tamper_check", func(t *testing.T) {
		v, toSign, resCh := triggerAndPoll(t, p384Info, "alice")
		prepJSON, err := PrepareSwiftSign(paired.ID, v.Challenge.RequestID)
		if err != nil {
			t.Fatalf("PrepareSwiftSign: %v", err)
		}
		var prep SwiftSignPayload
		if err := json.Unmarshal(prepJSON, &prep); err != nil {
			t.Fatalf("unmarshal SwiftSignPayload: %v", err)
		}
		if prep.RequestID != v.Challenge.RequestID || prep.Algorithm != crypto.AlgoP384 || prep.KeyID != p384Info.ID {
			t.Fatalf("unexpected SwiftSignPayload: %+v", prep)
		}
		if prep.MPrimeB64 != "" || prep.MLDSAContext != "" {
			t.Fatalf("expected empty MPrime/MLDSAContext for P-384, got %+v", prep)
		}
		decodedToSign, err := base64.StdEncoding.DecodeString(prep.ToSignB64)
		if err != nil || !bytes.Equal(decodedToSign, toSign) {
			t.Fatal("PrepareSwiftSign to_sign_b64 mismatch")
		}

		// Tampered signature must fail local cryptographic verification before transmitting.
		wrongDigest := sha512.Sum384([]byte("tampered"))
		badDER, _ := ecdsa.SignASN1(rand.Reader, p384Priv, wrongDigest[:])
		if err := ApproveWithSwiftSignature(paired.ID, v.Challenge.RequestID, mustMarshalJSON(t, SwiftSignatureInput{
			ECDSADERB64: base64.StdEncoding.EncodeToString(badDER),
		})); err == nil {
			t.Fatal("ApproveWithSwiftSignature accepted tampered signature, want error")
		}

		// Now sign properly in DER format.
		digest := sha512.Sum384(decodedToSign)
		derSig, err := ecdsa.SignASN1(rand.Reader, p384Priv, digest[:])
		if err != nil {
			t.Fatalf("SignASN1: %v", err)
		}
		if err := ApproveWithSwiftSignature(paired.ID, v.Challenge.RequestID, mustMarshalJSON(t, SwiftSignatureInput{
			ECDSADERB64: base64.StdEncoding.EncodeToString(derSig),
		})); err != nil {
			t.Fatalf("ApproveWithSwiftSignature(P384 DER): %v", err)
		}

		res := <-resCh
		if res.err != nil {
			t.Fatalf("sshAgent.Sign: %v", res.err)
		}
		if err := crypto.VerifySignature(p384Info.PublicKeyBlob, toSign, res.sig); err != nil {
			t.Fatalf("VerifySignature: %v", err)
		}
	})

	t.Run("swift_p384_raw_rs", func(t *testing.T) {
		v, toSign, resCh := triggerAndPoll(t, p384Info, "bob")
		prepJSON, err := PrepareSwiftSign(paired.ID, v.Challenge.RequestID)
		if err != nil {
			t.Fatalf("PrepareSwiftSign: %v", err)
		}
		var prep SwiftSignPayload
		_ = json.Unmarshal(prepJSON, &prep)
		decodedToSign, _ := base64.StdEncoding.DecodeString(prep.ToSignB64)
		digest := sha512.Sum384(decodedToSign)
		r, s, err := ecdsa.Sign(rand.Reader, p384Priv, digest[:])
		if err != nil {
			t.Fatalf("ecdsa.Sign: %v", err)
		}
		rawRS := append(padBigInt(r, 48), padBigInt(s, 48)...)
		if err := ApproveWithSwiftSignature(paired.ID, v.Challenge.RequestID, mustMarshalJSON(t, SwiftSignatureInput{
			ECDSARawRSB64: base64.StdEncoding.EncodeToString(rawRS),
		})); err != nil {
			t.Fatalf("ApproveWithSwiftSignature(P384 raw): %v", err)
		}

		res := <-resCh
		if res.err != nil {
			t.Fatalf("sshAgent.Sign: %v", res.err)
		}
		if err := crypto.VerifySignature(p384Info.PublicKeyBlob, toSign, res.sig); err != nil {
			t.Fatalf("VerifySignature: %v", err)
		}
	})

	// 5. Swift-native P-521 signing (DER + raw r||s).
	t.Run("swift_p521_der", func(t *testing.T) {
		v, toSign, resCh := triggerAndPoll(t, p521Info, "carol")
		prepJSON, err := PrepareSwiftSign(paired.ID, v.Challenge.RequestID)
		if err != nil {
			t.Fatalf("PrepareSwiftSign: %v", err)
		}
		var prep SwiftSignPayload
		_ = json.Unmarshal(prepJSON, &prep)
		decodedToSign, _ := base64.StdEncoding.DecodeString(prep.ToSignB64)
		digest := sha512.Sum512(decodedToSign)
		derSig, err := ecdsa.SignASN1(rand.Reader, p521Priv, digest[:])
		if err != nil {
			t.Fatalf("SignASN1: %v", err)
		}
		if err := ApproveWithSwiftSignature(paired.ID, v.Challenge.RequestID, mustMarshalJSON(t, SwiftSignatureInput{
			ECDSADERB64: base64.StdEncoding.EncodeToString(derSig),
		})); err != nil {
			t.Fatalf("ApproveWithSwiftSignature(P521 DER): %v", err)
		}

		res := <-resCh
		if res.err != nil {
			t.Fatalf("sshAgent.Sign: %v", res.err)
		}
		if err := crypto.VerifySignature(p521Info.PublicKeyBlob, toSign, res.sig); err != nil {
			t.Fatalf("VerifySignature: %v", err)
		}
	})

	t.Run("swift_p521_raw_rs", func(t *testing.T) {
		v, toSign, resCh := triggerAndPoll(t, p521Info, "dave")
		prepJSON, err := PrepareSwiftSign(paired.ID, v.Challenge.RequestID)
		if err != nil {
			t.Fatalf("PrepareSwiftSign: %v", err)
		}
		var prep SwiftSignPayload
		_ = json.Unmarshal(prepJSON, &prep)
		decodedToSign, _ := base64.StdEncoding.DecodeString(prep.ToSignB64)
		digest := sha512.Sum512(decodedToSign)
		r, s, err := ecdsa.Sign(rand.Reader, p521Priv, digest[:])
		if err != nil {
			t.Fatalf("ecdsa.Sign: %v", err)
		}
		rawRS := append(padBigInt(r, 66), padBigInt(s, 66)...)
		if err := ApproveWithSwiftSignature(paired.ID, v.Challenge.RequestID, mustMarshalJSON(t, SwiftSignatureInput{
			ECDSARawRSB64: base64.StdEncoding.EncodeToString(rawRS),
		})); err != nil {
			t.Fatalf("ApproveWithSwiftSignature(P521 raw): %v", err)
		}

		res := <-resCh
		if res.err != nil {
			t.Fatalf("sshAgent.Sign: %v", res.err)
		}
		if err := crypto.VerifySignature(p521Info.PublicKeyBlob, toSign, res.sig); err != nil {
			t.Fatalf("VerifySignature: %v", err)
		}
	})

	// 6. Swift-native ssh-mldsa87-p384 signing (DER + raw r||s).
	t.Run("swift_mldsa87_p384_der", func(t *testing.T) {
		v, toSign, resCh := triggerAndPoll(t, compInfo, "eve")
		prepJSON, err := PrepareSwiftSign(paired.ID, v.Challenge.RequestID)
		if err != nil {
			t.Fatalf("PrepareSwiftSign: %v", err)
		}
		var prep SwiftSignPayload
		if err := json.Unmarshal(prepJSON, &prep); err != nil {
			t.Fatalf("unmarshal SwiftSignPayload: %v", err)
		}
		if prep.MLDSAContext != crypto.MLDSA87P384Context || prep.MPrimeB64 == "" {
			t.Fatalf("expected MLDSAContext=%q and non-empty MPrimeB64, got %+v", crypto.MLDSA87P384Context, prep)
		}
		mPrime, err := base64.StdEncoding.DecodeString(prep.MPrimeB64)
		if err != nil {
			t.Fatalf("decode m_prime_b64: %v", err)
		}

		mldsaSig, err := compMLDSAPriv.Sign(rand.Reader, mPrime, &mldsa.Options{Context: prep.MLDSAContext})
		if err != nil {
			t.Fatalf("mldsa.Sign: %v", err)
		}
		digest384 := sha512.Sum384(mPrime)
		derSig, err := ecdsa.SignASN1(rand.Reader, compP384Priv, digest384[:])
		if err != nil {
			t.Fatalf("SignASN1: %v", err)
		}

		if err := ApproveWithSwiftSignature(paired.ID, v.Challenge.RequestID, mustMarshalJSON(t, SwiftSignatureInput{
			ECDSADERB64:   base64.StdEncoding.EncodeToString(derSig),
			MLDSA87SigB64: base64.StdEncoding.EncodeToString(mldsaSig),
		})); err != nil {
			t.Fatalf("ApproveWithSwiftSignature(MLDSA87P384 DER): %v", err)
		}

		res := <-resCh
		if res.err != nil {
			t.Fatalf("sshAgent.Sign: %v", res.err)
		}
		if err := crypto.VerifySignature(compInfo.PublicKeyBlob, toSign, res.sig); err != nil {
			t.Fatalf("VerifySignature: %v", err)
		}
	})

	t.Run("swift_mldsa87_p384_raw_rs", func(t *testing.T) {
		v, toSign, resCh := triggerAndPoll(t, compInfo, "frank")
		prepJSON, err := PrepareSwiftSign(paired.ID, v.Challenge.RequestID)
		if err != nil {
			t.Fatalf("PrepareSwiftSign: %v", err)
		}
		var prep SwiftSignPayload
		_ = json.Unmarshal(prepJSON, &prep)
		mPrime, _ := base64.StdEncoding.DecodeString(prep.MPrimeB64)

		mldsaSig, err := compMLDSAPriv.Sign(rand.Reader, mPrime, &mldsa.Options{Context: prep.MLDSAContext})
		if err != nil {
			t.Fatalf("mldsa.Sign: %v", err)
		}
		digest384 := sha512.Sum384(mPrime)
		r, s, err := ecdsa.Sign(rand.Reader, compP384Priv, digest384[:])
		if err != nil {
			t.Fatalf("ecdsa.Sign: %v", err)
		}
		rawRS := append(padBigInt(r, 48), padBigInt(s, 48)...)

		if err := ApproveWithSwiftSignature(paired.ID, v.Challenge.RequestID, mustMarshalJSON(t, SwiftSignatureInput{
			ECDSARawRSB64: base64.StdEncoding.EncodeToString(rawRS),
			MLDSA87SigB64: base64.StdEncoding.EncodeToString(mldsaSig),
		})); err != nil {
			t.Fatalf("ApproveWithSwiftSignature(MLDSA87P384 raw): %v", err)
		}

		res := <-resCh
		if res.err != nil {
			t.Fatalf("sshAgent.Sign: %v", res.err)
		}
		if err := crypto.VerifySignature(compInfo.PublicKeyBlob, toSign, res.sig); err != nil {
			t.Fatalf("VerifySignature: %v", err)
		}
	})

	// 7. Go-signed ssh-mldsa44-ed25519 via ApproveWithKey (and PrepareSwiftSign must reject non-Swift algo).
	t.Run("approve_with_key_mldsa44_ed25519", func(t *testing.T) {
		v, toSign, resCh := triggerAndPoll(t, mldsa44Gen.KeyInfo, "deploy")
		if _, err := PrepareSwiftSign(paired.ID, v.Challenge.RequestID); err == nil {
			t.Fatal("PrepareSwiftSign accepted non-Swift algorithm ssh-mldsa44-ed25519, want error")
		}
		envCopy := bytes.Clone(mldsa44Env)
		if err := ApproveWithKey(paired.ID, v.Challenge.RequestID, mldsa44Gen.KeyInfo.ID, envCopy); err != nil {
			t.Fatalf("ApproveWithKey: %v", err)
		}
		if !bytes.Equal(envCopy, mldsa44Env) {
			t.Fatal("ApproveWithKey mutated caller's privateEnvelope slice")
		}

		res := <-resCh
		if res.err != nil {
			t.Fatalf("sshAgent.Sign: %v", res.err)
		}
		if err := crypto.VerifySignature(mldsa44Gen.KeyInfo.PublicKeyBlob, toSign, res.sig); err != nil {
			t.Fatalf("VerifySignature: %v", err)
		}
	})

	// 8. Reject path.
	t.Run("reject", func(t *testing.T) {
		var logBuf bytes.Buffer
		prevOut := log.Writer()
		log.SetOutput(&logBuf)
		defer log.SetOutput(prevOut)

		v, _, resCh := triggerAndPoll(t, p384Info, "mallory")
		if err := Reject(paired.ID, v.Challenge.RequestID, "denied on iphone"); err != nil {
			t.Fatalf("Reject: %v", err)
		}
		res := <-resCh
		if res.err == nil {
			t.Fatal("expected sshAgent.Sign error on reject, got nil")
		}
		if !strings.Contains(logBuf.String(), "denied on iphone") {
			t.Fatalf("expected agent log to contain rejection reason, got %q", logBuf.String())
		}
	})

	// 9. RenameKey updates label and SyncKeys propagates rename + deletion to Mac.
	renamedJSON, err := RenameKey(p384Info.ID, "  Renamed P-384  ")
	if err != nil {
		t.Fatalf("RenameKey(p384): %v", err)
	}
	var renamedP384 protocol.PublicKeyInfo
	if err := json.Unmarshal(renamedJSON, &renamedP384); err != nil {
		t.Fatalf("unmarshal renamedP384: %v", err)
	}
	if renamedP384.ID != p384Info.ID || renamedP384.Label != "Renamed P-384" || renamedP384.Fingerprint != p384Info.Fingerprint {
		t.Fatalf("unexpected renamedP384: %+v", renamedP384)
	}
	if _, err := RenameKey(p384Info.ID, "bad\nlabel"); err == nil {
		t.Fatal("RenameKey(newline) succeeded, want error")
	}
	if _, err := RenameKey(p384Info.ID, "   "); err == nil {
		t.Fatal("RenameKey(blank) succeeded, want error")
	}
	if _, err := RenameKey("k-missing", "Nope"); !errors.Is(err, signer.ErrKeyNotFound) {
		t.Fatalf("RenameKey(missing) err = %v, want ErrKeyNotFound", err)
	}

	if err := DeleteKeyMetadata(p521Info.ID); err != nil {
		t.Fatalf("DeleteKeyMetadata(p521): %v", err)
	}
	if err := SyncKeys(paired.ID, "apns-token-2"); err != nil {
		t.Fatalf("SyncKeys: %v", err)
	}
	macKeys, err := mac.control.ListKeys()
	if err != nil {
		t.Fatalf("control.ListKeys: %v", err)
	}
	if len(macKeys) != 3 {
		t.Fatalf("Mac cached keys after SyncKeys = %d, want 3", len(macKeys))
	}
	foundRenamed := false
	for _, mk := range macKeys {
		if mk.ID == p384Info.ID && mk.Label == "Renamed P-384" {
			foundRenamed = true
		}
	}
	if !foundRenamed {
		t.Fatalf("Mac cached keys missing renamed P-384 label: %+v", macKeys)
	}

	// 10. UnpairHost removes host and clears pending state.
	if err := UnpairHost(paired.ID); err != nil {
		t.Fatalf("UnpairHost: %v", err)
	}
	if raw, err := ListHosts(); err != nil || string(raw) != "[]" {
		t.Fatalf("ListHosts after unpair = %q, %v; want []", string(raw), err)
	}
	if _, err := PollPending(paired.ID, 0); !errors.Is(err, signer.ErrHostNotFound) {
		t.Fatalf("PollPending after unpair err = %v, want ErrHostNotFound", err)
	}
}

func TestMobileBridgeErrorPaths(t *testing.T) {
	resetForTest()
	t.Cleanup(resetForTest)

	stateDir := filepath.Join(t.TempDir(), "phone")
	if err := Init(stateDir, ""); err != nil {
		t.Fatalf("Init: %v", err)
	}

	if _, err := GenerateKey("ssh-rsa", "bad"); err == nil {
		t.Fatal("GenerateKey(ssh-rsa) succeeded, want error")
	}
	if _, err := RegisterRawPublicKey([]byte(`not-json`)); err == nil {
		t.Fatal("RegisterRawPublicKey(not-json) succeeded, want error")
	}
	if _, err := RegisterRawPublicKey([]byte(`{"algorithm":"ecdsa-sha2-nistp384","ecdsa_sec1_b64":"!!!"}`)); err == nil {
		t.Fatal("RegisterRawPublicKey(bad base64) succeeded, want error")
	}
	if _, err := RegisterRawPublicKey([]byte(`{"algorithm":"ecdsa-sha2-nistp384","ecdsa_sec1_b64":"AAAA"}`)); err == nil {
		t.Fatal("RegisterRawPublicKey(short point) succeeded, want error")
	}
	if err := RegisterKeyMetadata([]byte(`not-json`)); err == nil {
		t.Fatal("RegisterKeyMetadata(not-json) succeeded, want error")
	}
	if err := DeleteKeyMetadata("k-nonexistent"); !errors.Is(err, signer.ErrKeyNotFound) {
		t.Fatalf("DeleteKeyMetadata missing err = %v, want ErrKeyNotFound", err)
	}
	if _, err := PrepareSwiftSign("host-missing", "req-1"); !errors.Is(err, signer.ErrHostNotFound) {
		t.Fatalf("PrepareSwiftSign missing host err = %v, want ErrHostNotFound", err)
	}
	if err := ApproveWithSwiftSignature("host-missing", "req-1", []byte(`{}`)); !errors.Is(err, signer.ErrHostNotFound) {
		t.Fatalf("ApproveWithSwiftSignature missing host err = %v, want ErrHostNotFound", err)
	}
	if err := ApproveWithKey("host-missing", "req-1", "k-1", []byte("secret")); !errors.Is(err, signer.ErrHostNotFound) {
		t.Fatalf("ApproveWithKey missing host err = %v, want ErrHostNotFound", err)
	}
	if err := Reject("host-missing", "req-1", "no"); !errors.Is(err, signer.ErrHostNotFound) {
		t.Fatalf("Reject missing host err = %v, want ErrHostNotFound", err)
	}
	if err := UnpairHost("host-missing"); !errors.Is(err, signer.ErrHostNotFound) {
		t.Fatalf("UnpairHost missing host err = %v, want ErrHostNotFound", err)
	}
	if err := SyncKeys("host-missing", ""); !errors.Is(err, signer.ErrHostNotFound) {
		t.Fatalf("SyncKeys missing host err = %v, want ErrHostNotFound", err)
	}

	// InspectPayload falls back to unknown_raw with HighRisk=true for unrecognized bytes.
	rawSummaryJSON, err := InspectPayload([]byte("arbitrary-bytes"), crypto.AlgoP384, "SHA256:test")
	if err != nil {
		t.Fatalf("InspectPayload(unknown): %v", err)
	}
	var rawSummary inspect.Summary
	if err := json.Unmarshal(rawSummaryJSON, &rawSummary); err != nil {
		t.Fatalf("unmarshal unknown Summary: %v", err)
	}
	if rawSummary.Kind != inspect.KindUnknownRaw || !rawSummary.HighRisk {
		t.Fatalf("unexpected unknown Summary: %+v", rawSummary)
	}
}

func TestPrepareSwiftSignRejectsAlgorithmMismatchOracle(t *testing.T) {
	resetForTest()
	t.Cleanup(resetForTest)

	mem := transport.NewMemNetwork()
	stateDir := filepath.Join(t.TempDir(), "phone")
	if err := initWithDialerFactory(stateDir, func(k key.NodePrivate) (transport.Dialer, error) {
		return mem.Dialer(k), nil
	}); err != nil {
		t.Fatalf("initWithDialerFactory: %v", err)
	}

	compMLDSA, err := mldsa.GenerateKey(mldsa.MLDSA87())
	if err != nil {
		t.Fatalf("mldsa.GenerateKey: %v", err)
	}
	compP384, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatalf("ecdsa.GenerateKey: %v", err)
	}
	compP384SEC1, _ := compP384.PublicKey.Bytes()
	compInfoJSON, err := RegisterRawPublicKey(mustMarshalJSON(t, RegisterRawPublicKeyRequest{
		Algorithm:    crypto.AlgoMLDSA87P384,
		Label:        "Composite Oracle Guard",
		ECDSASEC1B64: base64.StdEncoding.EncodeToString(compP384SEC1),
		MLDSA87PKB64: base64.StdEncoding.EncodeToString(compMLDSA.PublicKey().Bytes()),
	}))
	if err != nil {
		t.Fatalf("RegisterRawPublicKey: %v", err)
	}
	var compInfo protocol.PublicKeyInfo
	if err := json.Unmarshal(compInfoJSON, &compInfo); err != nil {
		t.Fatalf("unmarshal compInfo: %v", err)
	}

	// Rogue Mac sends a challenge claiming ecdsa-sha2-nistp384 for our ssh-mldsa87-p384 key.
	spoofed := protocol.SignChallenge{
		RequestID:      "req-downgrade",
		KeyFingerprint: compInfo.Fingerprint,
		Algorithm:      crypto.AlgoP384,
		ToSign:         []byte("cross-protocol-oracle-attempt"),
		CreatedAt:      time.Now().UTC(),
		ExpiresAt:      time.Now().UTC().Add(time.Minute),
	}

	var signingAddr string
	signingListener, err := mem.Listen([]key.NodePublic{key.NewNode().Public()}, func(pc *transport.PeerConn) {
		defer pc.Close()
		msgType, _, err := protocol.ReadEnvelope(pc)
		if err != nil {
			return
		}
		if msgType == protocol.TypePollPendingRequest {
			_ = protocol.WriteFrame(pc, protocol.PollPendingResponse{
				V:        protocol.Version,
				Type:     protocol.TypePollPendingResponse,
				Requests: []protocol.SignChallenge{spoofed},
			})
		}
	})
	if err != nil {
		t.Fatalf("mem.Listen: %v", err)
	}
	t.Cleanup(func() { _ = signingListener.Close() })
	signingAddr = signingListener.Addr()

	pairingListener, err := mem.ListenPairing(func(pc *transport.PeerConn) {
		defer pc.Close()
		msgType, _, err := protocol.ReadEnvelope(pc)
		if err != nil || msgType != protocol.TypePairRequest {
			return
		}
		signingListener.AllowClient(pc.PeerKey)
		_ = protocol.WriteFrame(pc, protocol.PairResponse{
			V:           protocol.Version,
			Type:        protocol.TypePairResponse,
			HostID:      "rogue-host-oracle",
			HostName:    "Rogue Host",
			SigningAddr: signingAddr,
		})
	})
	if err != nil {
		t.Fatalf("mem.ListenPairing: %v", err)
	}
	t.Cleanup(func() { _ = pairingListener.Close() })

	uri, err := protocol.FormatPairingURI(protocol.PairingURI{
		Version: protocol.Version,
		Addr:    pairingListener.Addr(),
		Token:   "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
		Name:    "Rogue Mac",
	})
	if err != nil {
		t.Fatalf("FormatPairingURI: %v", err)
	}
	pairedJSON, err := Pair(uri, "iPhone", "")
	if err != nil {
		t.Fatalf("Pair: %v", err)
	}
	var paired signer.PairedHost
	_ = json.Unmarshal(pairedJSON, &paired)

	if _, err := PollPending(paired.ID, 1); err != nil {
		t.Fatalf("PollPending: %v", err)
	}

	if _, err := PrepareSwiftSign(paired.ID, spoofed.RequestID); !errors.Is(err, signer.ErrKeyMismatch) {
		t.Fatalf("PrepareSwiftSign(spoofed algo) err = %v, want ErrKeyMismatch", err)
	}

	// Even if Swift bypassed PrepareSwiftSign and submitted a P-384 DER sig, ApproveWithSwiftSignature must reject it.
	digest := sha512.Sum384(spoofed.ToSign)
	derSig, _ := ecdsa.SignASN1(rand.Reader, compP384, digest[:])
	if err := ApproveWithSwiftSignature(paired.ID, spoofed.RequestID, mustMarshalJSON(t, SwiftSignatureInput{
		ECDSADERB64: base64.StdEncoding.EncodeToString(derSig),
	})); !errors.Is(err, signer.ErrKeyMismatch) {
		t.Fatalf("ApproveWithSwiftSignature(spoofed algo) err = %v, want ErrKeyMismatch", err)
	}
}

func mustMarshalJSON(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatalf("json.Marshal: %v", err)
	}
	return b
}

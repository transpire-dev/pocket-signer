// Copyright 2027 Gavin Carothers
// SPDX-License-Identifier: Apache-2.0

package mobile

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"time"

	"tailscale.com/types/key"

	"github.com/transpire-dev/pocket-signer/internal/crypto"
	"github.com/transpire-dev/pocket-signer/internal/inspect"
	"github.com/transpire-dev/pocket-signer/internal/protocol"
	"github.com/transpire-dev/pocket-signer/internal/signer"
	"github.com/transpire-dev/pocket-signer/internal/transport"
)

const (
	defaultRPCTimeout  = 20 * time.Second
	defaultPairTimeout = 30 * time.Second
	pollTimeoutBuffer  = 15 * time.Second
)

// ErrNotInitialized is returned when a bridge operation requiring state is called before Init.
var ErrNotInitialized = errors.New("mobile: bridge not initialized; call Init first")

// GenerateKeyResult is returned as JSON by GenerateKey. Swift immediately stores
// the decoded private envelope in the iOS Keychain and wipes its temporary buffer.
type GenerateKeyResult struct {
	KeyInfo            protocol.PublicKeyInfo `json:"key_info"`
	PrivateEnvelopeB64 string                 `json:"private_envelope_b64"`
}

// RegisterRawPublicKeyRequest is the JSON input to RegisterRawPublicKey for
// keys generated natively in Apple Secure Enclave or CryptoKit.
type RegisterRawPublicKeyRequest struct {
	Algorithm    string `json:"algorithm"`
	Label        string `json:"label"`
	ECDSASEC1B64 string `json:"ecdsa_sec1_b64"`
	MLDSA87PKB64 string `json:"mldsa87_pk_b64,omitempty"`
}

// SwiftSignPayload is returned as JSON by PrepareSwiftSign with all domain-separated
// inputs needed for Swift to sign natively in Secure Enclave / CryptoKit.
type SwiftSignPayload struct {
	RequestID      string `json:"request_id"`
	Algorithm      string `json:"algorithm"`
	KeyID          string `json:"key_id"`
	KeyFingerprint string `json:"key_fingerprint"`
	ToSignB64      string `json:"to_sign_b64"`
	MPrimeB64      string `json:"m_prime_b64,omitempty"`
	MLDSAContext   string `json:"mldsa_context,omitempty"`
}

// SwiftSignatureInput is the JSON input to ApproveWithSwiftSignature.
// For ECDSA components, Swift supplies either ASN.1 DER (SecKeyCreateSignature X9.62)
// or fixed-width raw r||s (CryptoKit rawRepresentation).
type SwiftSignatureInput struct {
	ECDSADERB64   string `json:"ecdsa_der_b64,omitempty"`
	ECDSARawRSB64 string `json:"ecdsa_raw_rs_b64,omitempty"`
	MLDSA87SigB64 string `json:"mldsa87_sig_b64,omitempty"`
}

var (
	bridgeMu sync.RWMutex
	engine   *signer.Engine
)

// Init initializes the mobile signer engine in stateDir using a nil KeyVault so
// Go never persists SSH private keys to disk. If derpMapURL is empty, tailcat's
// default public DERP map is used.
func Init(stateDir string, derpMapURL string) error {
	return initWithDialerFactory(stateDir, func(k key.NodePrivate) (transport.Dialer, error) {
		return transport.NewTailcatDialer(k, derpMapURL, nil)
	})
}

func initWithDialerFactory(stateDir string, dialerFactory func(key.NodePrivate) (transport.Dialer, error)) error {
	eng, err := signer.NewEngine(stateDir, nil, dialerFactory)
	if err != nil {
		return err
	}
	bridgeMu.Lock()
	engine = eng
	bridgeMu.Unlock()
	return nil
}

func resetForTest() {
	bridgeMu.Lock()
	engine = nil
	bridgeMu.Unlock()
}

func getEngine() (*signer.Engine, error) {
	bridgeMu.RLock()
	eng := engine
	bridgeMu.RUnlock()
	if eng == nil {
		return nil, ErrNotInitialized
	}
	return eng, nil
}

// GenerateKey generates a key pair in Go (used for ssh-mldsa44-ed25519 or fallback),
// registers its public metadata in the engine, clears Go's private key buffer, and
// returns JSON {"key_info": ..., "private_envelope_b64": ...}.
func GenerateKey(algo, label string) ([]byte, error) {
	eng, err := getEngine()
	if err != nil {
		return nil, err
	}

	kp, err := crypto.GenerateKey(algo)
	if err != nil {
		return nil, fmt.Errorf("mobile: generate key: %w", err)
	}
	defer clear(kp.PrivateEnvelope)

	keyID, err := newKeyID()
	if err != nil {
		return nil, fmt.Errorf("mobile: generate key id: %w", err)
	}
	info := protocol.PublicKeyInfo{
		ID:            keyID,
		Label:         label,
		Algorithm:     kp.Algorithm,
		PublicKeyBlob: bytes.Clone(kp.PublicBlob),
		Fingerprint:   kp.Fingerprint,
	}
	if err := eng.RegisterKeyMetadata(info); err != nil {
		return nil, err
	}

	res := GenerateKeyResult{
		KeyInfo:            info,
		PrivateEnvelopeB64: base64.StdEncoding.EncodeToString(kp.PrivateEnvelope),
	}
	clear(kp.PrivateEnvelope)

	out, err := json.Marshal(res)
	if err != nil {
		_ = eng.DeleteKeyMetadata(keyID)
		return nil, fmt.Errorf("mobile: marshal generated key: %w", err)
	}
	return out, nil
}

// RegisterRawPublicKey validates raw public key bytes from Swift (Secure Enclave or
// CryptoKit), constructs the canonical OpenSSH wire blob + SHA-256 fingerprint + fresh
// key_id, registers the public metadata, and returns protocol.PublicKeyInfo JSON.
func RegisterRawPublicKey(reqJSON []byte) ([]byte, error) {
	eng, err := getEngine()
	if err != nil {
		return nil, err
	}

	var req RegisterRawPublicKeyRequest
	if err := json.Unmarshal(reqJSON, &req); err != nil {
		return nil, fmt.Errorf("mobile: decode RegisterRawPublicKey request: %w", err)
	}

	ecdsaSEC1, err := decodeBase64Field("ecdsa_sec1_b64", req.ECDSASEC1B64)
	if err != nil {
		return nil, err
	}
	mldsa87PK, err := decodeBase64Field("mldsa87_pk_b64", req.MLDSA87PKB64)
	if err != nil {
		return nil, err
	}

	pubBlob, fp, err := crypto.BuildPublicKeyBlob(req.Algorithm, ecdsaSEC1, mldsa87PK)
	if err != nil {
		return nil, fmt.Errorf("mobile: build public key blob: %w", err)
	}

	keyID, err := newKeyID()
	if err != nil {
		return nil, fmt.Errorf("mobile: generate key id: %w", err)
	}

	info := protocol.PublicKeyInfo{
		ID:            keyID,
		Label:         req.Label,
		Algorithm:     req.Algorithm,
		PublicKeyBlob: pubBlob,
		Fingerprint:   fp,
	}
	if err := eng.RegisterKeyMetadata(info); err != nil {
		return nil, err
	}
	return json.Marshal(info)
}

// RegisterKeyMetadata validates and stores public key metadata JSON.
func RegisterKeyMetadata(keyInfoJSON []byte) error {
	eng, err := getEngine()
	if err != nil {
		return err
	}
	var info protocol.PublicKeyInfo
	if err := json.Unmarshal(keyInfoJSON, &info); err != nil {
		return fmt.Errorf("mobile: decode key metadata: %w", err)
	}
	return eng.RegisterKeyMetadata(info)
}

// DeleteKeyMetadata removes public key metadata for keyID.
func DeleteKeyMetadata(keyID string) error {
	eng, err := getEngine()
	if err != nil {
		return err
	}
	return eng.DeleteKeyMetadata(keyID)
}

// RenameKey updates the label for keyID and returns the updated protocol.PublicKeyInfo JSON.
func RenameKey(keyID, newLabel string) ([]byte, error) {
	eng, err := getEngine()
	if err != nil {
		return nil, err
	}
	updated, err := eng.RenameKey(keyID, newLabel)
	if err != nil {
		return nil, err
	}
	return json.Marshal(updated)
}

// ListKeys returns all registered public key metadata entries as a JSON array.
func ListKeys() ([]byte, error) {
	eng, err := getEngine()
	if err != nil {
		return nil, err
	}
	keys, err := eng.ListKeys()
	if err != nil {
		return nil, err
	}
	if keys == nil {
		keys = []protocol.PublicKeyInfo{}
	}
	return json.Marshal(keys)
}

// Pair completes a pairing handshake from uri and returns PairedHost JSON.
func Pair(uri, deviceName, apnsToken string) ([]byte, error) {
	eng, err := getEngine()
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), defaultPairTimeout)
	defer cancel()

	paired, err := eng.Pair(ctx, uri, deviceName, apnsToken)
	if err != nil {
		return nil, err
	}
	return json.Marshal(paired)
}

// ListHosts returns all paired hosts as a JSON array.
func ListHosts() ([]byte, error) {
	eng, err := getEngine()
	if err != nil {
		return nil, err
	}
	hosts, err := eng.ListHosts()
	if err != nil {
		return nil, err
	}
	if hosts == nil {
		hosts = []signer.PairedHost{}
	}
	return json.Marshal(hosts)
}

// UnpairHost removes hostID from local state.
func UnpairHost(hostID string) error {
	eng, err := getEngine()
	if err != nil {
		return err
	}
	return eng.UnpairHost(hostID)
}

// SyncKeys sends the phone's current public keys and optional APNs token to hostID.
func SyncKeys(hostID, apnsToken string) error {
	eng, err := getEngine()
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), defaultRPCTimeout)
	defer cancel()
	return eng.SyncKeys(ctx, hostID, apnsToken)
}

// PollPending long-polls hostID for pending signing challenges and returns []PendingView JSON
// including phone-verified inspect.Summary fields.
func PollPending(hostID string, waitSeconds int) ([]byte, error) {
	eng, err := getEngine()
	if err != nil {
		return nil, err
	}
	if waitSeconds < 0 {
		waitSeconds = 0
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(waitSeconds)*time.Second+pollTimeoutBuffer)
	defer cancel()

	views, err := eng.PollPending(ctx, hostID, waitSeconds)
	if err != nil {
		return nil, err
	}
	if views == nil {
		views = []signer.PendingView{}
	}
	return json.Marshal(views)
}

func isSwiftSignableAlgorithm(algo string) bool {
	switch algo {
	case crypto.AlgoP384, crypto.AlgoP521, crypto.AlgoMLDSA87P384:
		return true
	default:
		return false
	}
}

// PrepareSwiftSign returns the challenge bytes and domain-separated inputs needed for
// Swift to sign natively in Secure Enclave / CryptoKit.
func PrepareSwiftSign(hostID, reqID string) ([]byte, error) {
	eng, err := getEngine()
	if err != nil {
		return nil, err
	}
	ch, err := eng.GetPendingChallenge(hostID, reqID)
	if err != nil {
		return nil, err
	}
	keyInfo, ok := eng.FindKeyByFingerprint(ch.KeyFingerprint)
	if !ok {
		return nil, fmt.Errorf("%w: fingerprint %s", signer.ErrKeyNotFound, ch.KeyFingerprint)
	}
	if ch.Algorithm != keyInfo.Algorithm {
		return nil, fmt.Errorf("%w: challenge algorithm %q does not match local key %s algorithm %q", signer.ErrKeyMismatch, ch.Algorithm, keyInfo.ID, keyInfo.Algorithm)
	}
	if !isSwiftSignableAlgorithm(keyInfo.Algorithm) {
		return nil, fmt.Errorf("mobile: algorithm %q is not Swift-signable; use ApproveWithKey", keyInfo.Algorithm)
	}

	payload := SwiftSignPayload{
		RequestID:      ch.RequestID,
		Algorithm:      keyInfo.Algorithm,
		KeyID:          keyInfo.ID,
		KeyFingerprint: ch.KeyFingerprint,
		ToSignB64:      base64.StdEncoding.EncodeToString(ch.ToSign),
	}
	if keyInfo.Algorithm == crypto.AlgoMLDSA87P384 {
		mPrime := crypto.CompositeMLDSA87P384Representative(ch.ToSign)
		payload.MPrimeB64 = base64.StdEncoding.EncodeToString(mPrime)
		payload.MLDSAContext = crypto.MLDSA87P384Context
	}
	return json.Marshal(payload)
}

// ApproveWithSwiftSignature parses a Swift-produced signature (ECDSA DER or raw r||s,
// plus ML-DSA-87 signature for ssh-mldsa87-p384), cryptographically verifies it against
// the local public key blob, and submits the approval to hostID.
func ApproveWithSwiftSignature(hostID, reqID string, sigJSON []byte) error {
	eng, err := getEngine()
	if err != nil {
		return err
	}
	ch, err := eng.GetPendingChallenge(hostID, reqID)
	if err != nil {
		return err
	}
	keyInfo, ok := eng.FindKeyByFingerprint(ch.KeyFingerprint)
	if !ok {
		return fmt.Errorf("%w: fingerprint %s", signer.ErrKeyNotFound, ch.KeyFingerprint)
	}
	if ch.Algorithm != keyInfo.Algorithm {
		return fmt.Errorf("%w: challenge algorithm %q does not match local key %s algorithm %q", signer.ErrKeyMismatch, ch.Algorithm, keyInfo.ID, keyInfo.Algorithm)
	}
	if !isSwiftSignableAlgorithm(keyInfo.Algorithm) {
		return fmt.Errorf("mobile: algorithm %q is not Swift-signable; use ApproveWithKey", keyInfo.Algorithm)
	}

	var in SwiftSignatureInput
	if err := json.Unmarshal(sigJSON, &in); err != nil {
		return fmt.Errorf("mobile: decode swift signature input: %w", err)
	}
	ecdsaDER, err := decodeBase64Field("ecdsa_der_b64", in.ECDSADERB64)
	if err != nil {
		return err
	}
	ecdsaRawRS, err := decodeBase64Field("ecdsa_raw_rs_b64", in.ECDSARawRSB64)
	if err != nil {
		return err
	}
	mldsa87Sig, err := decodeBase64Field("mldsa87_sig_b64", in.MLDSA87SigB64)
	if err != nil {
		return err
	}

	sig, err := crypto.AssembleSwiftSignature(keyInfo.Algorithm, ecdsaDER, ecdsaRawRS, mldsa87Sig)
	if err != nil {
		return fmt.Errorf("mobile: assemble swift signature: %w", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), defaultRPCTimeout)
	defer cancel()
	return eng.SubmitPrecomputedSignature(ctx, hostID, reqID, sig)
}

// ApproveWithKey signs a pending challenge inside Go using a transient copy of
// privateEnvelope (used for ssh-mldsa44-ed25519) and immediately clears the buffer.
func ApproveWithKey(hostID, reqID, keyID string, privateEnvelope []byte) error {
	buf := make([]byte, len(privateEnvelope))
	copy(buf, privateEnvelope)
	defer clear(buf)

	eng, err := getEngine()
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), defaultRPCTimeout)
	defer cancel()
	return eng.ApproveWithKeyBytes(ctx, hostID, reqID, keyID, buf)
}

// Reject submits a rejection decision for reqID to hostID.
func Reject(hostID, reqID, reason string) error {
	eng, err := getEngine()
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), defaultRPCTimeout)
	defer cancel()
	return eng.Reject(ctx, hostID, reqID, reason)
}

// InspectPayload parses raw signing payload bytes into a verified inspect.Summary JSON.
func InspectPayload(toSign []byte, algo, fingerprint string) ([]byte, error) {
	summary := inspect.Inspect(toSign, algo, fingerprint)
	return json.Marshal(summary)
}

func decodeBase64Field(name, val string) ([]byte, error) {
	if val == "" {
		return nil, nil
	}
	b, err := base64.StdEncoding.DecodeString(val)
	if err != nil {
		return nil, fmt.Errorf("mobile: invalid base64 in %s: %w", name, err)
	}
	return b, nil
}

func newKeyID() (string, error) {
	var raw [8]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", err
	}
	return "k-" + hex.EncodeToString(raw[:]), nil
}

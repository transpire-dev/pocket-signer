// Copyright 2027 Gavin Carothers
// SPDX-License-Identifier: Apache-2.0

package signer

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"
	"tailscale.com/types/key"

	"github.com/transpire-dev/pocket-signer/internal/crypto"
	"github.com/transpire-dev/pocket-signer/internal/inspect"
	"github.com/transpire-dev/pocket-signer/internal/protocol"
	"github.com/transpire-dev/pocket-signer/internal/transport"
)

var (
	// ErrHostNotFound is returned when the specified host ID is not paired.
	ErrHostNotFound = errors.New("signer: paired host not found")

	// ErrChallengeNotFound is returned when no polled challenge is cached for (hostID, reqID).
	ErrChallengeNotFound = errors.New("signer: pending challenge not found")

	// ErrKeyMismatch is returned when the supplied private key does not match the challenge fingerprint.
	ErrKeyMismatch = errors.New("signer: key fingerprint does not match challenge")

	// ErrDuplicateKeyID is returned when attempting to register a key ID that already exists.
	ErrDuplicateKeyID = errors.New("signer: key id already exists")

	errNilVault = errors.New("signer: key vault is nil")
)

// PendingView pairs a polled signing challenge with its verified human-readable
// inspection summary and local key metadata when available.
type PendingView struct {
	Challenge protocol.SignChallenge `json:"challenge"`
	Summary   inspect.Summary        `json:"summary"`
	KeyLabel  string                 `json:"key_label,omitempty"`
	KeyID     string                 `json:"key_id,omitempty"`
}

type challengeKey struct {
	hostID string
	reqID  string
}

// Engine is the phone-side signing core shared by cmd/pocket-signer-sim and mobile/.
// All methods are safe for concurrent use.
type Engine struct {
	stateDir string
	vault    KeyVault
	dialer   transport.Dialer
	clock    func() time.Time

	mu         sync.Mutex
	state      phoneState
	challenges map[challengeKey]protocol.SignChallenge
}

// NewEngine loads or initializes phone state inside stateDir (mode 0700) using
// mode 0600 files for client-key.json and state.json. vault may be nil when
// private keys are stored externally (for example in iOS Keychain via mobile/).
// If dialerFactory is nil, transport.NewTailcatDialer is used.
func NewEngine(
	stateDir string,
	vault KeyVault,
	dialerFactory func(key.NodePrivate) (transport.Dialer, error),
) (*Engine, error) {
	if err := ensurePrivateDir(stateDir); err != nil {
		return nil, err
	}
	clientKeyPath := filepath.Join(stateDir, clientKeyFileName)
	statePath := filepath.Join(stateDir, stateFileName)

	if err := checkExistingFilePerm(clientKeyPath); err != nil {
		return nil, err
	}
	st, exists, err := loadState(statePath)
	if err != nil {
		return nil, err
	}

	clientKey, err := transport.LoadOrCreateClientKey(clientKeyPath)
	if err != nil {
		return nil, fmt.Errorf("signer: load client key: %w", err)
	}

	if dialerFactory == nil {
		dialerFactory = func(k key.NodePrivate) (transport.Dialer, error) {
			return transport.NewTailcatDialer(k, "", nil)
		}
	}
	dialer, err := dialerFactory(clientKey)
	if err != nil {
		return nil, fmt.Errorf("signer: create dialer: %w", err)
	}

	if !exists || st.DeviceID == "" {
		if st.DeviceID == "" {
			id, err := randomHex(8)
			if err != nil {
				return nil, fmt.Errorf("signer: generate device id: %w", err)
			}
			st.DeviceID = "phone-" + id
		}
		if st.Keys == nil {
			st.Keys = []protocol.PublicKeyInfo{}
		}
		if st.Hosts == nil {
			st.Hosts = []PairedHost{}
		}
		if err := saveState(statePath, st); err != nil {
			return nil, err
		}
	}

	return &Engine{
		stateDir:   stateDir,
		vault:      vault,
		dialer:     dialer,
		clock:      time.Now,
		state:      st,
		challenges: make(map[challengeKey]protocol.SignChallenge),
	}, nil
}

func (e *Engine) statePath() string {
	return filepath.Join(e.stateDir, stateFileName)
}

// DeviceID returns the persistent identifier for this phone signer.
func (e *Engine) DeviceID() string {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.state.DeviceID
}

// GenerateKey creates a new key pair, stores its private envelope in the vault,
// zeroizes the local copy, and persists the public key metadata.
func (e *Engine) GenerateKey(algo, label string) (protocol.PublicKeyInfo, error) {
	if e.vault == nil {
		return protocol.PublicKeyInfo{}, errNilVault
	}
	kp, err := crypto.GenerateKey(algo)
	if err != nil {
		return protocol.PublicKeyInfo{}, fmt.Errorf("signer: generate key: %w", err)
	}
	defer clear(kp.PrivateEnvelope)

	suffix, err := randomHex(8)
	if err != nil {
		return protocol.PublicKeyInfo{}, fmt.Errorf("signer: generate key id: %w", err)
	}
	keyID := "k-" + suffix

	if err := e.vault.StoreKey(keyID, kp.PrivateEnvelope); err != nil {
		return protocol.PublicKeyInfo{}, fmt.Errorf("signer: store key %s: %w", keyID, err)
	}

	info := protocol.PublicKeyInfo{
		ID:            keyID,
		Label:         label,
		Algorithm:     kp.Algorithm,
		PublicKeyBlob: bytes.Clone(kp.PublicBlob),
		Fingerprint:   kp.Fingerprint,
	}

	e.mu.Lock()
	e.state.Keys = append(e.state.Keys, clonePublicKeyInfo(info))
	err = saveState(e.statePath(), e.state)
	if err != nil {
		e.state.Keys = e.state.Keys[:len(e.state.Keys)-1]
	}
	e.mu.Unlock()

	if err != nil {
		_ = e.vault.DeleteKey(keyID)
		return protocol.PublicKeyInfo{}, err
	}
	return info, nil
}

// RegisterKeyMetadata validates and records public key metadata without touching
// the KeyVault. Used by mobile/ when private keys are stored in iOS Keychain.
func (e *Engine) RegisterKeyMetadata(info protocol.PublicKeyInfo) error {
	if err := validateKeyID(info.ID); err != nil {
		return err
	}
	algo, fp, err := crypto.ParsePublicKeyBlob(info.PublicKeyBlob)
	if err != nil {
		return fmt.Errorf("signer: invalid public key blob: %w", err)
	}
	if info.Algorithm != "" && info.Algorithm != algo {
		return fmt.Errorf("signer: key algorithm %q does not match blob type %q", info.Algorithm, algo)
	}
	if info.Fingerprint != "" && info.Fingerprint != fp {
		return fmt.Errorf("signer: key fingerprint %q does not match blob %q", info.Fingerprint, fp)
	}

	canonical := protocol.PublicKeyInfo{
		ID:            info.ID,
		Label:         info.Label,
		Algorithm:     algo,
		PublicKeyBlob: bytes.Clone(info.PublicKeyBlob),
		Fingerprint:   fp,
	}

	e.mu.Lock()
	defer e.mu.Unlock()

	for _, existing := range e.state.Keys {
		if existing.ID == canonical.ID {
			return fmt.Errorf("%w: %s", ErrDuplicateKeyID, canonical.ID)
		}
	}
	e.state.Keys = append(e.state.Keys, canonical)
	if err := saveState(e.statePath(), e.state); err != nil {
		e.state.Keys = e.state.Keys[:len(e.state.Keys)-1]
		return err
	}
	return nil
}

// DeleteKeyMetadata removes only the public key metadata record for keyID.
func (e *Engine) DeleteKeyMetadata(keyID string) error {
	if err := validateKeyID(keyID); err != nil {
		return err
	}

	e.mu.Lock()
	defer e.mu.Unlock()

	idx := -1
	for i, k := range e.state.Keys {
		if k.ID == keyID {
			idx = i
			break
		}
	}
	if idx < 0 {
		return fmt.Errorf("%w: %s", ErrKeyNotFound, keyID)
	}

	prev := e.state.Keys
	next := make([]protocol.PublicKeyInfo, 0, len(prev)-1)
	next = append(next, prev[:idx]...)
	next = append(next, prev[idx+1:]...)
	e.state.Keys = next
	if err := saveState(e.statePath(), e.state); err != nil {
		e.state.Keys = prev
		return err
	}
	return nil
}

// ListKeys returns a copy of all registered public key metadata entries.
func (e *Engine) ListKeys() ([]protocol.PublicKeyInfo, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	return clonePublicKeyInfos(e.state.Keys), nil
}

// RenameKey updates the label for keyID, persists state.json atomically (rolling back
// in-memory state on save failure), and returns the updated PublicKeyInfo.
// Rejects empty/whitespace-only labels and labels containing CR or LF so authorized_keys
// lines remain single-line and well-formed.
func (e *Engine) RenameKey(keyID, newLabel string) (protocol.PublicKeyInfo, error) {
	if err := validateKeyID(keyID); err != nil {
		return protocol.PublicKeyInfo{}, err
	}
	if strings.ContainsAny(newLabel, "\r\n") {
		return protocol.PublicKeyInfo{}, errors.New("signer: key label must not contain newline characters")
	}
	trimmed := strings.TrimSpace(newLabel)
	if trimmed == "" {
		return protocol.PublicKeyInfo{}, errors.New("signer: key label must not be empty")
	}

	e.mu.Lock()
	defer e.mu.Unlock()

	idx := -1
	for i, k := range e.state.Keys {
		if k.ID == keyID {
			idx = i
			break
		}
	}
	if idx < 0 {
		return protocol.PublicKeyInfo{}, fmt.Errorf("%w: %s", ErrKeyNotFound, keyID)
	}

	prevLabel := e.state.Keys[idx].Label
	e.state.Keys[idx].Label = trimmed
	if err := saveState(e.statePath(), e.state); err != nil {
		e.state.Keys[idx].Label = prevLabel
		return protocol.PublicKeyInfo{}, err
	}
	return clonePublicKeyInfo(e.state.Keys[idx]), nil
}

// DeleteKey deletes the key's private envelope from the vault and removes its metadata.
func (e *Engine) DeleteKey(keyID string) error {
	if err := validateKeyID(keyID); err != nil {
		return err
	}
	if e.vault == nil {
		return errNilVault
	}

	e.mu.Lock()
	idx := -1
	for i, k := range e.state.Keys {
		if k.ID == keyID {
			idx = i
			break
		}
	}
	e.mu.Unlock()

	if idx < 0 {
		return fmt.Errorf("%w: %s", ErrKeyNotFound, keyID)
	}
	if err := e.vault.DeleteKey(keyID); err != nil && !errors.Is(err, ErrKeyNotFound) {
		return err
	}
	return e.DeleteKeyMetadata(keyID)
}

// Pair completes a single-use pairing handshake with a host agent from uriStr.
func (e *Engine) Pair(ctx context.Context, uriStr string, deviceName string, apnsToken string) (PairedHost, error) {
	uri, err := protocol.ParsePairingURI(uriStr)
	if err != nil {
		return PairedHost{}, err
	}

	e.mu.Lock()
	deviceID := e.state.DeviceID
	keys := clonePublicKeyInfos(e.state.Keys)
	e.mu.Unlock()

	req := protocol.PairRequest{
		V:               protocol.Version,
		Type:            protocol.TypePairRequest,
		Token:           uri.Token,
		DeviceName:      deviceName,
		DeviceID:        deviceID,
		Keys:            keys,
		APNsDeviceToken: apnsToken,
	}

	var resp protocol.PairResponse
	if err := e.roundTrip(ctx, uri.Addr, protocol.PairingPort, req, protocol.TypePairResponse, &resp); err != nil {
		return PairedHost{}, err
	}
	if resp.HostID == "" || resp.SigningAddr == "" {
		return PairedHost{}, errors.New("signer: pair response missing host_id or signing_addr")
	}
	name := resp.HostName
	if name == "" {
		name = uri.Name
	}
	now := e.clock().UTC()
	syncedCount := len(keys)
	syncedAt := now
	paired := PairedHost{
		ID:             resp.HostID,
		Name:           name,
		SigningAddr:    resp.SigningAddr,
		PairedAt:       now,
		SyncedKeyCount: &syncedCount,
		LastSyncedAt:   &syncedAt,
	}

	e.mu.Lock()
	defer e.mu.Unlock()

	prev := e.state.Hosts
	next := make([]PairedHost, len(prev))
	copy(next, prev)
	replaced := false
	for i := range next {
		if next[i].ID == paired.ID {
			next[i] = paired
			replaced = true
			break
		}
	}
	if !replaced {
		next = append(next, paired)
	}
	e.state.Hosts = next
	if err := saveState(e.statePath(), e.state); err != nil {
		e.state.Hosts = prev
		return PairedHost{}, err
	}
	return clonePairedHost(paired), nil
}

// ListHosts returns a copy of all paired hosts.
func (e *Engine) ListHosts() ([]PairedHost, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	out := make([]PairedHost, len(e.state.Hosts))
	for i, h := range e.state.Hosts {
		out[i] = clonePairedHost(h)
	}
	return out, nil
}

// UnpairHost removes hostID from local state and drops any cached challenges for it.
func (e *Engine) UnpairHost(hostID string) error {
	e.mu.Lock()
	defer e.mu.Unlock()

	idx := -1
	for i, h := range e.state.Hosts {
		if h.ID == hostID {
			idx = i
			break
		}
	}
	if idx < 0 {
		return fmt.Errorf("%w: %s", ErrHostNotFound, hostID)
	}

	prev := e.state.Hosts
	next := make([]PairedHost, 0, len(prev)-1)
	next = append(next, prev[:idx]...)
	next = append(next, prev[idx+1:]...)
	e.state.Hosts = next
	if err := saveState(e.statePath(), e.state); err != nil {
		e.state.Hosts = prev
		return err
	}
	for k := range e.challenges {
		if k.hostID == hostID {
			delete(e.challenges, k)
		}
	}
	return nil
}

// SyncKeys sends this phone's current public keys (and optional APNs token) to hostID.
func (e *Engine) SyncKeys(ctx context.Context, hostID string, apnsToken string) error {
	e.mu.Lock()
	host, ok := e.findHostLocked(hostID)
	keys := clonePublicKeyInfos(e.state.Keys)
	e.mu.Unlock()
	if !ok {
		return fmt.Errorf("%w: %s", ErrHostNotFound, hostID)
	}

	req := protocol.SyncKeysRequest{
		V:               protocol.Version,
		Type:            protocol.TypeSyncKeysRequest,
		Keys:            keys,
		APNsDeviceToken: apnsToken,
	}
	var resp protocol.SyncKeysResponse
	if err := e.roundTrip(ctx, host.SigningAddr, protocol.SigningPort, req, protocol.TypeSyncKeysResponse, &resp); err != nil {
		return err
	}

	syncedCount := resp.Count
	if syncedCount < 0 {
		syncedCount = len(keys)
	}
	syncedAt := e.clock().UTC()

	e.mu.Lock()
	defer e.mu.Unlock()
	idx := -1
	for i := range e.state.Hosts {
		if e.state.Hosts[i].ID == hostID {
			idx = i
			break
		}
	}
	if idx < 0 {
		return nil
	}
	prev := e.state.Hosts[idx]
	updated := clonePairedHost(prev)
	updated.SyncedKeyCount = &syncedCount
	updated.LastSyncedAt = &syncedAt
	e.state.Hosts[idx] = updated
	if err := saveState(e.statePath(), e.state); err != nil {
		e.state.Hosts[idx] = prev
		return err
	}
	return nil
}

// PollPending long-polls hostID for pending signing challenges, runs inspect.Inspect
// on each challenge, caches them in memory for subsequent Approve calls, and returns
// enriched PendingView items.
func (e *Engine) PollPending(ctx context.Context, hostID string, waitSeconds int) ([]PendingView, error) {
	host, ok := e.findHost(hostID)
	if !ok {
		return nil, fmt.Errorf("%w: %s", ErrHostNotFound, hostID)
	}
	if waitSeconds < 0 {
		waitSeconds = 0
	}

	req := protocol.PollPendingRequest{
		V:           protocol.Version,
		Type:        protocol.TypePollPendingRequest,
		WaitSeconds: waitSeconds,
	}
	var resp protocol.PollPendingResponse
	if err := e.roundTrip(ctx, host.SigningAddr, protocol.SigningPort, req, protocol.TypePollPendingResponse, &resp); err != nil {
		return nil, err
	}

	views := make([]PendingView, 0, len(resp.Requests))
	e.mu.Lock()
	for _, ch := range resp.Requests {
		cached := ch
		cached.ToSign = bytes.Clone(ch.ToSign)
		e.challenges[challengeKey{hostID: hostID, reqID: ch.RequestID}] = cached

		keyInfo, found := e.findKeyInfoByFingerprintLocked(ch.KeyFingerprint)
		inspectAlgo := cached.Algorithm
		keyID := ""
		keyLabel := ""
		algoMismatch := false
		if found {
			keyID = keyInfo.ID
			keyLabel = keyInfo.Label
			if cached.Algorithm != keyInfo.Algorithm {
				inspectAlgo = keyInfo.Algorithm
				algoMismatch = true
			}
		}
		summary := inspect.Inspect(cached.ToSign, inspectAlgo, cached.KeyFingerprint)
		if algoMismatch {
			summary.HighRisk = true
			summary.Warnings = append(summary.Warnings, fmt.Sprintf(
				"Challenge algorithm %q does not match local key %s algorithm %q",
				cached.Algorithm, keyInfo.ID, keyInfo.Algorithm,
			))
		}
		views = append(views, PendingView{
			Challenge: cached,
			Summary:   summary,
			KeyLabel:  keyLabel,
			KeyID:     keyID,
		})
	}
	e.mu.Unlock()
	return views, nil
}

// GetPendingChallenge returns a copy of the cached pending challenge for (hostID, reqID).
func (e *Engine) GetPendingChallenge(hostID, reqID string) (protocol.SignChallenge, error) {
	e.mu.Lock()
	defer e.mu.Unlock()

	if _, ok := e.findHostLocked(hostID); !ok {
		return protocol.SignChallenge{}, fmt.Errorf("%w: %s", ErrHostNotFound, hostID)
	}
	ch, ok := e.challenges[challengeKey{hostID: hostID, reqID: reqID}]
	if !ok {
		return protocol.SignChallenge{}, fmt.Errorf("%w: %s", ErrChallengeNotFound, reqID)
	}
	ch.ToSign = bytes.Clone(ch.ToSign)
	return ch, nil
}

// FindKeyByFingerprint returns a copy of the registered public key matching fingerprint.
func (e *Engine) FindKeyByFingerprint(fingerprint string) (protocol.PublicKeyInfo, bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	k, ok := e.findKeyInfoByFingerprintLocked(fingerprint)
	if !ok {
		return protocol.PublicKeyInfo{}, false
	}
	return clonePublicKeyInfo(k), true
}

// SubmitPrecomputedSignature cryptographically verifies sig against the local key's
// public key blob for the cached challenge before submitting the approval to hostID.
func (e *Engine) SubmitPrecomputedSignature(ctx context.Context, hostID, reqID string, sig *ssh.Signature) error {
	if sig == nil {
		return errors.New("signer: signature must not be nil")
	}

	e.mu.Lock()
	host, ok := e.findHostLocked(hostID)
	if !ok {
		e.mu.Unlock()
		return fmt.Errorf("%w: %s", ErrHostNotFound, hostID)
	}
	ch, ok := e.challenges[challengeKey{hostID: hostID, reqID: reqID}]
	if !ok {
		e.mu.Unlock()
		return fmt.Errorf("%w: %s", ErrChallengeNotFound, reqID)
	}
	keyInfo, ok := e.findKeyInfoByFingerprintLocked(ch.KeyFingerprint)
	if !ok {
		e.mu.Unlock()
		return fmt.Errorf("%w: fingerprint %s", ErrKeyNotFound, ch.KeyFingerprint)
	}
	toSign := bytes.Clone(ch.ToSign)
	pubBlob := bytes.Clone(keyInfo.PublicKeyBlob)
	keyID := keyInfo.ID
	keyAlgo := keyInfo.Algorithm
	chAlgo := ch.Algorithm
	e.mu.Unlock()

	if chAlgo != keyAlgo {
		return fmt.Errorf("%w: challenge algorithm %q does not match local key %s algorithm %q", ErrKeyMismatch, chAlgo, keyID, keyAlgo)
	}
	if sig.Format != keyAlgo {
		return fmt.Errorf("%w: signature format %q does not match local key %s algorithm %q", ErrKeyMismatch, sig.Format, keyID, keyAlgo)
	}
	if err := crypto.VerifySignature(pubBlob, toSign, sig); err != nil {
		return fmt.Errorf("signer: verify precomputed signature for %s: %w", reqID, err)
	}

	req := protocol.SubmitDecisionRequest{
		V:               protocol.Version,
		Type:            protocol.TypeSubmitDecisionRequest,
		RequestID:       reqID,
		Approved:        true,
		SignatureFormat: sig.Format,
		SignatureBlob:   bytes.Clone(sig.Blob),
	}
	var resp protocol.SubmitDecisionResponse
	if err := e.roundTrip(ctx, host.SigningAddr, protocol.SigningPort, req, protocol.TypeSubmitDecisionResponse, &resp); err != nil {
		return err
	}

	e.mu.Lock()
	delete(e.challenges, challengeKey{hostID: hostID, reqID: reqID})
	e.mu.Unlock()

	if !resp.Accepted {
		if resp.Error != "" {
			return fmt.Errorf("signer: approval rejected by host: %s", resp.Error)
		}
		return errors.New("signer: approval rejected by host")
	}
	return nil
}

// ApproveWithKeyBytes verifies envelope matches the cached challenge's key fingerprint,
// signs the challenge using a zeroized local copy of envelope, and submits the approval.
func (e *Engine) ApproveWithKeyBytes(ctx context.Context, hostID, reqID, keyID string, envelope []byte) error {
	buf := make([]byte, len(envelope))
	copy(buf, envelope)
	defer clear(buf)

	e.mu.Lock()
	host, ok := e.findHostLocked(hostID)
	if !ok {
		e.mu.Unlock()
		return fmt.Errorf("%w: %s", ErrHostNotFound, hostID)
	}
	ch, ok := e.challenges[challengeKey{hostID: hostID, reqID: reqID}]
	if !ok {
		e.mu.Unlock()
		return fmt.Errorf("%w: %s", ErrChallengeNotFound, reqID)
	}
	keyInfo, ok := e.findKeyInfoByFingerprintLocked(ch.KeyFingerprint)
	if !ok {
		e.mu.Unlock()
		return fmt.Errorf("%w: fingerprint %s", ErrKeyNotFound, ch.KeyFingerprint)
	}
	ch.ToSign = bytes.Clone(ch.ToSign)
	localKeyID := keyInfo.ID
	localAlgo := keyInfo.Algorithm
	e.mu.Unlock()

	if keyID != "" && keyID != localKeyID {
		return fmt.Errorf("%w: key id %q does not match registered key %q for fingerprint %s", ErrKeyMismatch, keyID, localKeyID, ch.KeyFingerprint)
	}
	if ch.Algorithm != localAlgo {
		return fmt.Errorf("%w: challenge algorithm %q does not match local key %s algorithm %q", ErrKeyMismatch, ch.Algorithm, localKeyID, localAlgo)
	}

	_, fp, err := crypto.PublicKeyFromPrivateEnvelope(localAlgo, buf)
	if err != nil {
		return fmt.Errorf("signer: derive public key for %s: %w", localKeyID, err)
	}
	if fp != ch.KeyFingerprint {
		return fmt.Errorf("%w: key %s has %s, challenge requires %s", ErrKeyMismatch, localKeyID, fp, ch.KeyFingerprint)
	}

	sig, err := crypto.SignWithEnvelope(localAlgo, buf, ch.ToSign)
	clear(buf)
	if err != nil {
		return fmt.Errorf("signer: sign challenge %s: %w", reqID, err)
	}

	req := protocol.SubmitDecisionRequest{
		V:               protocol.Version,
		Type:            protocol.TypeSubmitDecisionRequest,
		RequestID:       reqID,
		Approved:        true,
		SignatureFormat: sig.Format,
		SignatureBlob:   sig.Blob,
	}
	var resp protocol.SubmitDecisionResponse
	if err := e.roundTrip(ctx, host.SigningAddr, protocol.SigningPort, req, protocol.TypeSubmitDecisionResponse, &resp); err != nil {
		return err
	}

	e.mu.Lock()
	delete(e.challenges, challengeKey{hostID: hostID, reqID: reqID})
	e.mu.Unlock()

	if !resp.Accepted {
		if resp.Error != "" {
			return fmt.Errorf("signer: approval rejected by host: %s", resp.Error)
		}
		return errors.New("signer: approval rejected by host")
	}
	return nil
}

// Approve loads the private key matching the cached challenge's fingerprint from
// the KeyVault, calls ApproveWithKeyBytes, and zeroizes the loaded envelope.
func (e *Engine) Approve(ctx context.Context, hostID, reqID string) error {
	if e.vault == nil {
		return errNilVault
	}

	e.mu.Lock()
	if _, ok := e.findHostLocked(hostID); !ok {
		e.mu.Unlock()
		return fmt.Errorf("%w: %s", ErrHostNotFound, hostID)
	}
	ch, ok := e.challenges[challengeKey{hostID: hostID, reqID: reqID}]
	if !ok {
		e.mu.Unlock()
		return fmt.Errorf("%w: %s", ErrChallengeNotFound, reqID)
	}
	keyID, _ := e.findKeyByFingerprintLocked(ch.KeyFingerprint)
	e.mu.Unlock()

	if keyID == "" {
		return fmt.Errorf("%w: fingerprint %s", ErrKeyNotFound, ch.KeyFingerprint)
	}

	env, err := e.vault.LoadKey(keyID)
	if err != nil {
		return err
	}
	defer clear(env)

	return e.ApproveWithKeyBytes(ctx, hostID, reqID, keyID, env)
}

// Reject submits a rejection decision for reqID to hostID.
func (e *Engine) Reject(ctx context.Context, hostID, reqID, reason string) error {
	host, ok := e.findHost(hostID)
	if !ok {
		return fmt.Errorf("%w: %s", ErrHostNotFound, hostID)
	}

	req := protocol.SubmitDecisionRequest{
		V:            protocol.Version,
		Type:         protocol.TypeSubmitDecisionRequest,
		RequestID:    reqID,
		Approved:     false,
		RejectReason: reason,
	}
	var resp protocol.SubmitDecisionResponse
	if err := e.roundTrip(ctx, host.SigningAddr, protocol.SigningPort, req, protocol.TypeSubmitDecisionResponse, &resp); err != nil {
		return err
	}

	e.mu.Lock()
	delete(e.challenges, challengeKey{hostID: hostID, reqID: reqID})
	e.mu.Unlock()

	if !resp.Accepted {
		if resp.Error != "" {
			return fmt.Errorf("signer: rejection refused by host: %s", resp.Error)
		}
		return errors.New("signer: rejection refused by host")
	}
	return nil
}

func (e *Engine) roundTrip(ctx context.Context, addr string, port uint16, req any, wantType string, dst any) error {
	conn, err := e.dialer.Dial(ctx, addr, port)
	if err != nil {
		return err
	}
	defer conn.Close()

	stopWatch := context.AfterFunc(ctx, func() {
		_ = conn.Close()
	})
	defer stopWatch()

	if err := protocol.WriteFrame(conn, req); err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return ctxErr
		}
		return err
	}

	msgType, raw, err := protocol.ReadEnvelope(conn)
	if err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return ctxErr
		}
		return err
	}
	if msgType == protocol.TypeError {
		var perr protocol.ErrorResponse
		if uerr := json.Unmarshal(raw, &perr); uerr != nil {
			return fmt.Errorf("signer: remote error (decode failed: %w)", uerr)
		}
		return fmt.Errorf("signer: remote error [%s]: %s", perr.Code, perr.Message)
	}
	if msgType != wantType {
		return fmt.Errorf("signer: unexpected response type %q (want %q)", msgType, wantType)
	}
	if dst != nil {
		if err := json.Unmarshal(raw, dst); err != nil {
			return fmt.Errorf("signer: decode %s response: %w", wantType, err)
		}
	}
	return nil
}

func (e *Engine) findHost(hostID string) (PairedHost, bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.findHostLocked(hostID)
}

func (e *Engine) findHostLocked(hostID string) (PairedHost, bool) {
	for _, h := range e.state.Hosts {
		if h.ID == hostID {
			return h, true
		}
	}
	return PairedHost{}, false
}

func (e *Engine) findKeyByFingerprintLocked(fp string) (keyID, label string) {
	if k, ok := e.findKeyInfoByFingerprintLocked(fp); ok {
		return k.ID, k.Label
	}
	return "", ""
}

func (e *Engine) findKeyInfoByFingerprintLocked(fp string) (protocol.PublicKeyInfo, bool) {
	for _, k := range e.state.Keys {
		if k.Fingerprint == fp {
			return k, true
		}
	}
	return protocol.PublicKeyInfo{}, false
}

func clonePublicKeyInfo(k protocol.PublicKeyInfo) protocol.PublicKeyInfo {
	k.PublicKeyBlob = bytes.Clone(k.PublicKeyBlob)
	return k
}

func clonePublicKeyInfos(in []protocol.PublicKeyInfo) []protocol.PublicKeyInfo {
	out := make([]protocol.PublicKeyInfo, len(in))
	for i, k := range in {
		out[i] = clonePublicKeyInfo(k)
	}
	return out
}

func randomHex(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

// Copyright 2027 Gavin Carothers
// SPDX-License-Identifier: Apache-2.0

package agent

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"sort"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"
	"tailscale.com/types/key"

	"github.com/transpire-dev/pocket-signer/internal/crypto"
	"github.com/transpire-dev/pocket-signer/internal/protocol"
)

const maxPollWait = 30 * time.Second

type decisionResult struct {
	sig *ssh.Signature
	err error
}

// PendingRequest tracks an in-flight SSH signing request bound to a single paired device.
type PendingRequest struct {
	ID              string
	OwnerNodePublic key.NodePublic
	KeyFingerprint  string
	Algorithm       string
	PublicKeyBlob   []byte
	ToSign          []byte
	Flags           uint32
	CreatedAt       time.Time
	ExpiresAt       time.Time
	ClientHint      string

	timeout  time.Duration
	done     chan decisionResult
	resolved bool
}

// Broker coordinates pending SSH signing requests between the SSH agent and paired phones.
type Broker struct {
	mu       sync.Mutex
	clock    func() time.Time
	pending  map[string]*PendingRequest
	notify   map[key.NodePublic]chan struct{}
	closed   bool
	closedCh chan struct{}
}

func newBroker(clock func() time.Time) *Broker {
	if clock == nil {
		clock = time.Now
	}
	return &Broker{
		clock:    clock,
		pending:  make(map[string]*PendingRequest),
		notify:   make(map[key.NodePublic]chan struct{}),
		closedCh: make(chan struct{}),
	}
}

func randomID(nBytes int) (string, error) {
	b := make([]byte, nBytes)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("agent: generate random id: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

func (b *Broker) Enqueue(
	owner key.NodePublic,
	keyFingerprint string,
	algorithm string,
	publicKeyBlob []byte,
	toSign []byte,
	flags uint32,
	timeout time.Duration,
	clientHint string,
) (*PendingRequest, error) {
	if owner.IsZero() {
		return nil, errors.New("agent: owner node key must not be zero")
	}
	if timeout <= 0 {
		return nil, errors.New("agent: sign timeout must be positive")
	}
	id, err := randomID(16)
	if err != nil {
		return nil, err
	}

	b.mu.Lock()
	defer b.mu.Unlock()

	if b.closed {
		return nil, errors.New("agent: broker is closed")
	}

	now := b.clock().UTC()
	req := &PendingRequest{
		ID:              id,
		OwnerNodePublic: owner,
		KeyFingerprint:  keyFingerprint,
		Algorithm:       algorithm,
		PublicKeyBlob:   bytes.Clone(publicKeyBlob),
		ToSign:          bytes.Clone(toSign),
		Flags:           flags,
		CreatedAt:       now,
		ExpiresAt:       now.Add(timeout),
		ClientHint:      clientHint,
		timeout:         timeout,
		done:            make(chan decisionResult, 1),
	}
	b.pending[id] = req
	b.wakeLocked(owner)
	return req, nil
}

func (b *Broker) wakeLocked(owner key.NodePublic) {
	if ch, ok := b.notify[owner]; ok {
		close(ch)
		delete(b.notify, owner)
	}
}

func (b *Broker) resolveLocked(req *PendingRequest, res decisionResult) {
	if req.resolved {
		return
	}
	req.resolved = true
	delete(b.pending, req.ID)
	req.done <- res
}

func (b *Broker) pruneExpiredLocked(now time.Time) {
	for _, req := range b.pending {
		if !now.Before(req.ExpiresAt) {
			b.resolveLocked(req, decisionResult{err: errors.New("agent: signing request timed out")})
		}
	}
}

// Wait blocks until req receives a decision, times out, ctx is canceled, or the broker closes.
func (b *Broker) Wait(ctx context.Context, req *PendingRequest) (*ssh.Signature, error) {
	timer := time.NewTimer(req.timeout)
	defer timer.Stop()

	select {
	case res := <-req.done:
		return res.sig, res.err
	case <-timer.C:
		return b.cancelOrDrain(req, errors.New("agent: signing request timed out"))
	case <-ctx.Done():
		return b.cancelOrDrain(req, ctx.Err())
	case <-b.closedCh:
		return b.cancelOrDrain(req, errors.New("agent: daemon shutting down"))
	}
}

func (b *Broker) cancelOrDrain(req *PendingRequest, reason error) (*ssh.Signature, error) {
	b.mu.Lock()
	if !req.resolved {
		b.resolveLocked(req, decisionResult{err: reason})
		b.mu.Unlock()
		res := <-req.done
		return res.sig, res.err
	}
	b.mu.Unlock()
	res := <-req.done
	return res.sig, res.err
}

// Poll returns pending signing challenges owned strictly by owner.
// If wait > 0 and no requests are currently pending, Poll blocks until a request
// for owner arrives, wait elapses, ctx is canceled, or the broker closes.
func (b *Broker) Poll(ctx context.Context, owner key.NodePublic, wait time.Duration) ([]protocol.SignChallenge, error) {
	if wait < 0 {
		wait = 0
	}
	if wait > maxPollWait {
		wait = maxPollWait
	}

	var timer *time.Timer
	defer func() {
		if timer != nil {
			timer.Stop()
		}
	}()

	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		b.mu.Lock()
		b.pruneExpiredLocked(b.clock())
		challenges := b.challengesForOwnerLocked(owner)
		if len(challenges) > 0 || wait == 0 || b.closed {
			b.mu.Unlock()
			return challenges, nil
		}
		ch, ok := b.notify[owner]
		if !ok {
			ch = make(chan struct{})
			b.notify[owner] = ch
		}
		b.mu.Unlock()

		if timer == nil {
			timer = time.NewTimer(wait)
		}

		select {
		case <-ch:
			continue
		case <-timer.C:
			b.mu.Lock()
			b.pruneExpiredLocked(b.clock())
			challenges := b.challengesForOwnerLocked(owner)
			b.mu.Unlock()
			return challenges, nil
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-b.closedCh:
			return []protocol.SignChallenge{}, nil
		}
	}
}

func (b *Broker) challengesForOwnerLocked(owner key.NodePublic) []protocol.SignChallenge {
	var matching []*PendingRequest
	for _, req := range b.pending {
		if req.OwnerNodePublic == owner && !req.resolved {
			matching = append(matching, req)
		}
	}
	sort.Slice(matching, func(i, j int) bool {
		if !matching[i].CreatedAt.Equal(matching[j].CreatedAt) {
			return matching[i].CreatedAt.Before(matching[j].CreatedAt)
		}
		return matching[i].ID < matching[j].ID
	})
	out := make([]protocol.SignChallenge, 0, len(matching))
	for _, req := range matching {
		out = append(out, protocol.SignChallenge{
			RequestID:      req.ID,
			KeyFingerprint: req.KeyFingerprint,
			Algorithm:      req.Algorithm,
			Flags:          req.Flags,
			ToSign:         bytes.Clone(req.ToSign),
			CreatedAt:      req.CreatedAt,
			ExpiresAt:      req.ExpiresAt,
			ClientHint:     req.ClientHint,
		})
	}
	return out
}

// SubmitDecision validates device ownership and, on approval, cryptographically verifies
// the signature before resolving the pending request.
func (b *Broker) SubmitDecision(peerKey key.NodePublic, dec protocol.SubmitDecisionRequest) protocol.SubmitDecisionResponse {
	resp := protocol.SubmitDecisionResponse{
		V:         protocol.Version,
		Type:      protocol.TypeSubmitDecisionResponse,
		RequestID: dec.RequestID,
	}

	b.mu.Lock()
	defer b.mu.Unlock()

	req, ok := b.pending[dec.RequestID]
	if !ok || req.resolved {
		resp.Accepted = false
		resp.Error = "unknown or expired signing request"
		return resp
	}

	// Enforce strict cross-device ownership isolation: reject without disturbing the request.
	if req.OwnerNodePublic != peerKey {
		resp.Accepted = false
		resp.Error = "signing request belongs to a different device"
		return resp
	}

	if !b.clock().Before(req.ExpiresAt) {
		b.resolveLocked(req, decisionResult{err: errors.New("agent: signing request timed out")})
		resp.Accepted = false
		resp.Error = "signing request expired"
		return resp
	}

	if !dec.Approved {
		reason := dec.RejectReason
		if reason == "" {
			reason = "rejected by signer"
		}
		b.resolveLocked(req, decisionResult{err: fmt.Errorf("agent: signing request rejected: %s", reason)})
		resp.Accepted = true
		return resp
	}

	if dec.SignatureFormat == "" || len(dec.SignatureBlob) == 0 {
		b.resolveLocked(req, decisionResult{err: errors.New("agent: empty signature returned by signer")})
		resp.Accepted = false
		resp.Error = "approved decision missing signature"
		return resp
	}

	sig := &ssh.Signature{
		Format: dec.SignatureFormat,
		Blob:   bytes.Clone(dec.SignatureBlob),
	}
	if err := crypto.VerifySignature(req.PublicKeyBlob, req.ToSign, sig); err != nil {
		b.resolveLocked(req, decisionResult{err: fmt.Errorf("agent: signature verification failed: %w", err)})
		resp.Accepted = false
		resp.Error = fmt.Sprintf("signature verification failed: %v", err)
		return resp
	}

	b.resolveLocked(req, decisionResult{sig: sig})
	resp.Accepted = true
	return resp
}

// CancelForDevice cancels all pending requests owned by owner and wakes any pollers for owner.
func (b *Broker) CancelForDevice(owner key.NodePublic, reason error) int {
	b.mu.Lock()
	defer b.mu.Unlock()

	if reason == nil {
		reason = errors.New("agent: device revoked")
	}
	n := 0
	for _, req := range b.pending {
		if req.OwnerNodePublic == owner {
			b.resolveLocked(req, decisionResult{err: reason})
			n++
		}
	}
	b.wakeLocked(owner)
	return n
}

func (b *Broker) PendingCount() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.pruneExpiredLocked(b.clock())
	return len(b.pending)
}

func (b *Broker) Close() {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.closed {
		return
	}
	b.closed = true
	close(b.closedCh)
	for _, req := range b.pending {
		b.resolveLocked(req, decisionResult{err: errors.New("agent: daemon shutting down")})
	}
	for owner, ch := range b.notify {
		close(ch)
		delete(b.notify, owner)
	}
}

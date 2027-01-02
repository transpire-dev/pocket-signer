// Copyright 2027 Gavin Carothers
// SPDX-License-Identifier: Apache-2.0

package agent

import (
	"bytes"
	"errors"
	"fmt"
	"sort"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"
	sshagent "golang.org/x/crypto/ssh/agent"

	"github.com/transpire-dev/pocket-signer/internal/crypto"
)

type ephemeralEntry struct {
	algo            string
	certFormat      string
	fingerprint     string
	privateEnvelope []byte
	certBlob        []byte
	validBefore     time.Time
	comment         string
}

type ephemeralStore struct {
	mu      sync.Mutex
	clock   func() time.Time
	entries map[string]*ephemeralEntry // keyed by string(certBlob)
}

func newEphemeralStore(clock func() time.Time) *ephemeralStore {
	if clock == nil {
		clock = time.Now
	}
	return &ephemeralStore{
		clock:   clock,
		entries: make(map[string]*ephemeralEntry),
	}
}

func (s *ephemeralStore) Register(algo string, privEnvelope, certBlob []byte, validBefore time.Time, comment string) error {
	if algo == "" {
		return errors.New("agent: ephemeral cert algorithm must not be empty")
	}
	if len(privEnvelope) == 0 {
		return errors.New("agent: ephemeral cert private envelope must not be empty")
	}
	if len(certBlob) == 0 {
		return errors.New("agent: ephemeral cert blob must not be empty")
	}
	if validBefore.IsZero() {
		return errors.New("agent: ephemeral cert valid_before must not be zero")
	}

	now := s.clock()
	if !now.Before(validBefore) {
		return errors.New("agent: ephemeral certificate is already expired")
	}

	certFormat, fp, err := crypto.ParsePublicKeyBlob(certBlob)
	if err != nil {
		return fmt.Errorf("agent: invalid ephemeral cert blob: %w", err)
	}
	if !certFormatMatchesAlgo(certFormat, algo) {
		return fmt.Errorf("agent: ephemeral cert format %q does not match key algorithm %q", certFormat, algo)
	}
	if _, _, err := crypto.PublicKeyFromPrivateEnvelope(algo, privEnvelope); err != nil {
		return fmt.Errorf("agent: invalid ephemeral private envelope: %w", err)
	}

	entry := &ephemeralEntry{
		algo:            algo,
		certFormat:      certFormat,
		fingerprint:     fp,
		privateEnvelope: bytes.Clone(privEnvelope),
		certBlob:        bytes.Clone(certBlob),
		validBefore:     validBefore.UTC(),
		comment:         comment,
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	s.evictExpiredLocked(now)
	k := string(certBlob)
	if prev, ok := s.entries[k]; ok {
		clear(prev.privateEnvelope)
	}
	s.entries[k] = entry
	return nil
}

func (s *ephemeralStore) evictExpiredLocked(now time.Time) {
	for k, e := range s.entries {
		if !now.Before(e.validBefore) {
			clear(e.privateEnvelope)
			delete(s.entries, k)
		}
	}
}

func (s *ephemeralStore) List() []*sshagent.Key {
	s.mu.Lock()
	defer s.mu.Unlock()

	s.evictExpiredLocked(s.clock())
	out := make([]*sshagent.Key, 0, len(s.entries))
	for _, e := range s.entries {
		out = append(out, &sshagent.Key{
			Format:  e.certFormat,
			Blob:    bytes.Clone(e.certBlob),
			Comment: e.comment,
		})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Comment != out[j].Comment {
			return out[i].Comment < out[j].Comment
		}
		return bytes.Compare(out[i].Blob, out[j].Blob) < 0
	})
	return out
}

func (s *ephemeralStore) ListSummaries() []KeySummary {
	s.mu.Lock()
	defer s.mu.Unlock()

	s.evictExpiredLocked(s.clock())
	out := make([]KeySummary, 0, len(s.entries))
	for _, e := range s.entries {
		vb := e.validBefore
		out = append(out, KeySummary{
			Label:         e.comment,
			Algorithm:     e.certFormat,
			Fingerprint:   e.fingerprint,
			PublicKeyBlob: bytes.Clone(e.certBlob),
			Ephemeral:     true,
			ValidBefore:   &vb,
		})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Label != out[j].Label {
			return out[i].Label < out[j].Label
		}
		return out[i].Fingerprint < out[j].Fingerprint
	})
	return out
}

// Sign signs data locally if pubBlob matches a registered ephemeral cert.
// If the cert is found but expired, it is evicted (and its key material wiped)
// and Sign returns (nil, true, err) so callers refuse without waking any phone.
func (s *ephemeralStore) Sign(pubBlob, data []byte) (*ssh.Signature, bool, error) {
	s.mu.Lock()
	k := string(pubBlob)
	entry, ok := s.entries[k]
	if !ok {
		s.mu.Unlock()
		return nil, false, nil
	}
	if !s.clock().Before(entry.validBefore) {
		clear(entry.privateEnvelope)
		delete(s.entries, k)
		s.mu.Unlock()
		return nil, true, errors.New("agent: ephemeral certificate expired")
	}
	algo := entry.algo
	env := bytes.Clone(entry.privateEnvelope)
	s.mu.Unlock()

	defer clear(env)
	sig, err := crypto.SignWithEnvelope(algo, env, data)
	if err != nil {
		return nil, true, fmt.Errorf("agent: sign with ephemeral cert: %w", err)
	}
	return sig, true, nil
}

// FindValid returns a copy of the first non-expired cached certificate for which
// match returns true, preferring the one with the latest ValidBefore. Expired
// entries are evicted (and their key material wiped) first.
func (s *ephemeralStore) FindValid(match func(*crypto.ParsedCert) bool) *ProvisionedCert {
	if match == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	now := s.clock()
	s.evictExpiredLocked(now)

	type candidate struct {
		entry  *ephemeralEntry
		parsed *crypto.ParsedCert
	}
	var matches []candidate
	for _, e := range s.entries {
		if !now.Before(e.validBefore) {
			continue
		}
		parsed, err := crypto.ParseCert(e.certBlob)
		if err != nil || now.Before(parsed.ValidAfter) || !now.Before(parsed.ValidBefore) {
			continue
		}
		if match(parsed) {
			matches = append(matches, candidate{entry: e, parsed: parsed})
		}
	}
	if len(matches) == 0 {
		return nil
	}
	sort.Slice(matches, func(i, j int) bool {
		if !matches[i].entry.validBefore.Equal(matches[j].entry.validBefore) {
			return matches[j].entry.validBefore.Before(matches[i].entry.validBefore)
		}
		return matches[i].entry.fingerprint < matches[j].entry.fingerprint
	})
	best := matches[0]
	certAuthKey, err := crypto.FormatAuthorizedKey(best.entry.certBlob, "")
	if err != nil {
		return nil
	}
	return &ProvisionedCert{
		SubjectAlgo:       best.parsed.KeyAlgo,
		CAFingerprint:     best.parsed.CAFingerprint,
		KeyID:             best.parsed.KeyID,
		Principals:        append([]string(nil), best.parsed.ValidPrincipals...),
		PublicBlob:        bytes.Clone(best.parsed.SubjectPubBlob),
		CertBlob:          bytes.Clone(best.entry.certBlob),
		CertAuthorizedKey: certAuthKey,
		ValidAfter:        best.parsed.ValidAfter,
		ValidBefore:       best.parsed.ValidBefore,
		PrivateEnvelope:   bytes.Clone(best.entry.privateEnvelope),
		Reused:            true,
	}
}

func (s *ephemeralStore) Count() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.evictExpiredLocked(s.clock())
	return len(s.entries)
}

func (s *ephemeralStore) Close() {
	s.mu.Lock()
	defer s.mu.Unlock()
	for k, e := range s.entries {
		clear(e.privateEnvelope)
		delete(s.entries, k)
	}
}

func certFormatMatchesAlgo(certFormat, algo string) bool {
	if certFormat == algo {
		return true
	}
	switch algo {
	case crypto.AlgoEd25519:
		return certFormat == ssh.CertAlgoED25519v01
	case crypto.AlgoP384:
		return certFormat == ssh.CertAlgoECDSA384v01
	case crypto.AlgoP521:
		return certFormat == ssh.CertAlgoECDSA521v01
	case crypto.AlgoMLDSA44Ed25519:
		return certFormat == crypto.AlgoMLDSA44Ed25519Cert
	case crypto.AlgoMLDSA87P384:
		return certFormat == crypto.AlgoMLDSA87P384Cert
	default:
		return false
	}
}

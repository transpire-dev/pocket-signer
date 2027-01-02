// Copyright 2027 Gavin Carothers
// SPDX-License-Identifier: Apache-2.0

package agent

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/transpire-dev/pocket-signer/internal/cert"
	"github.com/transpire-dev/pocket-signer/internal/crypto"
	"github.com/transpire-dev/pocket-signer/internal/state"
)

const defaultProvisionTimeout = 5 * time.Minute

// ProvisionCertOptions describes an ephemeral user certificate request to the agent.
// When a valid cached certificate matching these parameters exists, the agent reuses
// it without contacting the paired phone; otherwise it requests a fresh certificate
// signature over the existing tailcat signing connection.
type ProvisionCertOptions struct {
	CAFingerprint  string
	SubjectAlgo    string
	KeyID          string
	Principals     []string
	ValidFor       time.Duration
	Comment        string
	IncludePrivate bool
}

// ProvisionedCert describes an ephemeral SSH user certificate provisioned (or reused)
// by the agent.
type ProvisionedCert struct {
	SubjectAlgo       string    `json:"subject_algo"`
	CAFingerprint     string    `json:"ca_fingerprint"`
	KeyID             string    `json:"key_id"`
	Principals        []string  `json:"principals"`
	PublicBlob        []byte    `json:"public_blob"`
	CertBlob          []byte    `json:"cert_blob"`
	CertAuthorizedKey string    `json:"cert_authorized_key"`
	ValidAfter        time.Time `json:"valid_after"`
	ValidBefore       time.Time `json:"valid_before"`
	PrivateEnvelope   []byte    `json:"private_envelope,omitempty"`
	Reused            bool      `json:"reused,omitempty"`
}

type provisionCall struct {
	done chan struct{}
	res  *ProvisionedCert
	err  error
}

type caCandidate struct {
	dev  state.Device
	key  stateKey
	algo string
	fp   string
}

type stateKey struct {
	ID            string
	Label         string
	Algorithm     string
	PublicKeyBlob []byte
	Fingerprint   string
}

func cloneProvisionedCert(in *ProvisionedCert) *ProvisionedCert {
	if in == nil {
		return nil
	}
	out := *in
	out.Principals = append([]string(nil), in.Principals...)
	out.PublicBlob = bytes.Clone(in.PublicBlob)
	out.CertBlob = bytes.Clone(in.CertBlob)
	out.PrivateEnvelope = bytes.Clone(in.PrivateEnvelope)
	return &out
}

func normalizeProvisionOptions(opts ProvisionCertOptions) (ProvisionCertOptions, error) {
	subject := opts.SubjectAlgo
	if subject == "" {
		subject = cert.DefaultSubjectAlgo
	}
	algo, err := cert.NormalizeSubjectAlgo(subject)
	if err != nil {
		return ProvisionCertOptions{}, err
	}
	if opts.ValidFor == 0 {
		opts.ValidFor = cert.DefaultValidFor
	}
	if opts.ValidFor < 0 {
		return ProvisionCertOptions{}, fmt.Errorf("agent: cert valid duration must be positive, got %v", opts.ValidFor)
	}
	if len(opts.Principals) == 0 {
		return ProvisionCertOptions{}, errors.New("agent: cert requires at least one principal")
	}
	principals := make([]string, 0, len(opts.Principals))
	for i, p := range opts.Principals {
		p = strings.TrimSpace(p)
		if p == "" {
			return ProvisionCertOptions{}, fmt.Errorf("agent: principal at index %d must not be empty", i)
		}
		principals = append(principals, p)
	}
	keyID := strings.TrimSpace(opts.KeyID)
	if keyID == "" {
		keyID = "pocket-signer"
	}
	comment := opts.Comment
	if comment == "" {
		comment = keyID
	}
	opts.SubjectAlgo = algo
	opts.Principals = principals
	opts.KeyID = keyID
	opts.Comment = comment
	return opts, nil
}

func (d *Daemon) caCandidates(caFingerprint string) ([]caCandidate, error) {
	active, err := d.store.ActiveDevices()
	if err != nil {
		return nil, fmt.Errorf("agent: load active devices: %w", err)
	}
	var out []caCandidate
	for _, dev := range active {
		for _, ki := range dev.Keys {
			algo, fp, err := crypto.ParsePublicKeyBlob(ki.PublicKeyBlob)
			if err != nil || crypto.IsCertAlgorithm(algo) {
				continue
			}
			if caFingerprint != "" && fp != caFingerprint {
				continue
			}
			out = append(out, caCandidate{
				dev: dev,
				key: stateKey{
					ID:            ki.ID,
					Label:         ki.Label,
					Algorithm:     algo,
					PublicKeyBlob: bytes.Clone(ki.PublicKeyBlob),
					Fingerprint:   fp,
				},
				algo: algo,
				fp:   fp,
			})
		}
	}
	if len(out) == 0 {
		if caFingerprint != "" {
			return nil, fmt.Errorf("agent: CA key %s not found among active paired devices", caFingerprint)
		}
		return nil, errors.New("agent: no active paired device CA key is available")
	}
	return out, nil
}

func normalizePrincipals(p []string) []string {
	out := make([]string, len(p))
	copy(out, p)
	sort.Strings(out)
	return out
}

func provisionMatch(opts ProvisionCertOptions, caFingerprint string) func(*crypto.ParsedCert) bool {
	wantPrincipals := normalizePrincipals(opts.Principals)
	return func(p *crypto.ParsedCert) bool {
		if p.CertType != ssh.UserCert {
			return false
		}
		if p.KeyAlgo != opts.SubjectAlgo || p.KeyID != opts.KeyID || p.CAFingerprint != caFingerprint {
			return false
		}
		return slices.Equal(normalizePrincipals(p.ValidPrincipals), wantPrincipals)
	}
}

func provisionKey(chosen caCandidate, opts ProvisionCertOptions) string {
	principals := normalizePrincipals(opts.Principals)
	var b strings.Builder
	b.WriteString(chosen.fp)
	b.WriteByte('|')
	b.WriteString(opts.SubjectAlgo)
	b.WriteByte('|')
	b.WriteString(opts.KeyID)
	b.WriteByte('|')
	b.WriteString(strings.Join(principals, ","))
	return b.String()
}

// ProvisionCert returns a valid cached ephemeral certificate matching opts, or
// provisions a new one by requesting a certificate signature from the owning
// paired phone over the tailcat signing connection.
func (d *Daemon) ProvisionCert(ctx context.Context, opts ProvisionCertOptions) (*ProvisionedCert, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	norm, err := normalizeProvisionOptions(opts)
	if err != nil {
		return nil, err
	}

	candidates, err := d.caCandidates(norm.CAFingerprint)
	if err != nil {
		return nil, err
	}
	if len(candidates) > 1 {
		// If a valid cached cert already matches one of the CA keys, reuse it even
		// when the caller did not disambiguate the CA.
		if existing := d.ephemeral.FindValid(func(p *crypto.ParsedCert) bool {
			for _, c := range candidates {
				if provisionMatch(norm, c.fp)(p) {
					return true
				}
			}
			return false
		}); existing != nil {
			return existing, nil
		}
		if norm.CAFingerprint == "" {
			return nil, fmt.Errorf("agent: %d CA keys available; specify CA fingerprint", len(candidates))
		}
		// Multiple candidates sharing the exact fingerprint are unusable without
		// device disambiguation; identical keys are not normally permitted.
		return nil, fmt.Errorf("agent: CA fingerprint %s matches %d paired keys", norm.CAFingerprint, len(candidates))
	}
	chosen := candidates[0]
	match := provisionMatch(norm, chosen.fp)

	if existing := d.ephemeral.FindValid(match); existing != nil {
		return existing, nil
	}

	key := provisionKey(chosen, norm)
	for {
		if existing := d.ephemeral.FindValid(match); existing != nil {
			return existing, nil
		}

		d.provisionMu.Lock()
		if call, ok := d.provisions[key]; ok {
			d.provisionMu.Unlock()
			select {
			case <-call.done:
				if call.err != nil {
					return nil, call.err
				}
				return cloneProvisionedCert(call.res), nil
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-d.runCtx().Done():
				return nil, errors.New("agent: daemon shutting down")
			}
		}
		call := &provisionCall{done: make(chan struct{})}
		d.provisions[key] = call
		d.provisionMu.Unlock()

		res, err := d.provisionNewCert(ctx, chosen, norm)
		call.res, call.err = res, err
		close(call.done)

		d.provisionMu.Lock()
		delete(d.provisions, key)
		d.provisionMu.Unlock()

		if err != nil {
			return nil, err
		}
		return cloneProvisionedCert(res), nil
	}
}

func (d *Daemon) provisionNewCert(ctx context.Context, chosen caCandidate, opts ProvisionCertOptions) (*ProvisionedCert, error) {
	cfg, err := d.store.LoadConfig()
	if err != nil {
		return nil, fmt.Errorf("agent: load config: %w", err)
	}
	timeout := time.Duration(cfg.SignTimeoutSeconds) * time.Second
	if timeout <= 0 {
		timeout = state.DefaultSignTimeoutSeconds * time.Second
	}
	if d.signTimeout > 0 {
		timeout = d.signTimeout
	}

	var serialBuf [8]byte
	if _, err := rand.Read(serialBuf[:]); err != nil {
		return nil, fmt.Errorf("agent: generate cert serial: %w", err)
	}
	serial := binary.BigEndian.Uint64(serialBuf[:])

	kp, err := crypto.GenerateKey(opts.SubjectAlgo)
	if err != nil {
		return nil, fmt.Errorf("agent: generate cert subject key: %w", err)
	}
	defer clear(kp.PrivateEnvelope)
	resultPriv := bytes.Clone(kp.PrivateEnvelope)
	clearResultPriv := true
	defer func() {
		if clearResultPriv {
			clear(resultPriv)
		}
	}()

	now := d.clock().UTC().Truncate(time.Second)
	validAfter := now.Add(-cert.DefaultClockSkew)
	validBefore := now.Add(opts.ValidFor)

	toSign, unsigned, err := crypto.BuildCertToSign(crypto.CertParams{
		SubjectPubBlob:  kp.PublicBlob,
		CertType:        ssh.UserCert,
		Serial:          serial,
		KeyID:           opts.KeyID,
		ValidPrincipals: opts.Principals,
		ValidAfter:      validAfter,
		ValidBefore:     validBefore,
		Extensions:      cert.DefaultStandardExtensions(),
		CAPubBlob:       chosen.key.PublicKeyBlob,
	})
	if err != nil {
		return nil, fmt.Errorf("agent: build unsigned cert: %w", err)
	}

	req, err := d.broker.Enqueue(
		chosen.dev.NodePublic,
		chosen.key.Fingerprint,
		chosen.algo,
		chosen.key.PublicKeyBlob,
		toSign,
		0,
		timeout,
		"",
	)
	if err != nil {
		return nil, err
	}
	d.triggerWake(cfg, chosen.dev, req.ID)

	waitCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	stopParent := context.AfterFunc(d.runCtx(), cancel)
	defer stopParent()
	sig, err := d.broker.Wait(waitCtx, req)
	if err != nil {
		return nil, err
	}

	certBlob, err := crypto.FinalizeCert(unsigned, sig)
	if err != nil {
		return nil, fmt.Errorf("agent: finalize cert: %w", err)
	}
	if _, err := crypto.VerifyCert(certBlob, chosen.key.PublicKeyBlob, now); err != nil {
		return nil, fmt.Errorf("agent: verify provisioned cert: %w", err)
	}
	certAuthKey, err := crypto.FormatAuthorizedKey(certBlob, "")
	if err != nil {
		return nil, fmt.Errorf("agent: format provisioned cert: %w", err)
	}

	storePriv := bytes.Clone(kp.PrivateEnvelope)
	defer clear(storePriv)
	if err := d.ephemeral.Register(opts.SubjectAlgo, storePriv, certBlob, validBefore, opts.Comment); err != nil {
		return nil, err
	}

	clearResultPriv = false
	return &ProvisionedCert{
		SubjectAlgo:       opts.SubjectAlgo,
		CAFingerprint:     chosen.key.Fingerprint,
		KeyID:             opts.KeyID,
		Principals:        append([]string(nil), opts.Principals...),
		PublicBlob:        bytes.Clone(kp.PublicBlob),
		CertBlob:          bytes.Clone(certBlob),
		CertAuthorizedKey: certAuthKey,
		ValidAfter:        validAfter,
		ValidBefore:       validBefore,
		PrivateEnvelope:   resultPriv,
	}, nil
}

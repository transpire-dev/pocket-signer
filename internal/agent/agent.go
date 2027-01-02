// Copyright 2027 Gavin Carothers
// SPDX-License-Identifier: Apache-2.0

package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"time"

	"golang.org/x/crypto/ssh"
	sshagent "golang.org/x/crypto/ssh/agent"

	"github.com/transpire-dev/pocket-signer/internal/crypto"
	"github.com/transpire-dev/pocket-signer/internal/state"
)

const wakeTimeout = 10 * time.Second

var errAgentReadOnly = errors.New("pocket-signer agent is read-only; keys are managed on paired devices")

type sshAgent struct {
	daemon *Daemon
}

var _ sshagent.ExtendedAgent = (*sshAgent)(nil)

// List returns non-expired ephemeral certificates followed by cached public keys
// from all active (non-revoked) paired devices without waking any phone.
func (a *sshAgent) List() ([]*sshagent.Key, error) {
	keys := a.daemon.ephemeral.List()

	devs, err := a.daemon.store.ActiveDevices()
	if err != nil {
		return nil, fmt.Errorf("agent: load active devices: %w", err)
	}
	for _, dev := range devs {
		for _, ki := range dev.Keys {
			format := ki.Algorithm
			if format == "" {
				parsedAlgo, _, err := crypto.ParsePublicKeyBlob(ki.PublicKeyBlob)
				if err != nil {
					continue
				}
				format = parsedAlgo
			}
			comment := ki.Label
			if comment == "" {
				comment = dev.Name
			}
			keys = append(keys, &sshagent.Key{
				Format:  format,
				Blob:    bytes.Clone(ki.PublicKeyBlob),
				Comment: comment,
			})
		}
	}
	if a.daemon.upstream != nil {
		upstreamKeys, err := a.daemon.upstream.list()
		if err != nil {
			a.daemon.logf("agent: proxy upstream agent list: %v", err)
		} else {
			seen := make(map[string]struct{}, len(keys))
			for _, k := range keys {
				seen[string(k.Blob)] = struct{}{}
			}
			for _, k := range upstreamKeys {
				if k == nil {
					continue
				}
				if _, ok := seen[string(k.Blob)]; ok {
					continue
				}
				seen[string(k.Blob)] = struct{}{}
				keys = append(keys, &sshagent.Key{
					Format:  k.Format,
					Blob:    bytes.Clone(k.Blob),
					Comment: k.Comment,
				})
			}
		}
	}
	return keys, nil
}

func (a *sshAgent) Sign(key ssh.PublicKey, data []byte) (*ssh.Signature, error) {
	return a.SignWithFlags(key, data, 0)
}

func (a *sshAgent) SignWithFlags(pubKey ssh.PublicKey, data []byte, flags sshagent.SignatureFlags) (*ssh.Signature, error) {
	if pubKey == nil {
		return nil, errors.New("agent: public key is nil")
	}
	pubBlob := pubKey.Marshal()

	// 1. Local ephemeral certificate fast path (zero phone wake-ups).
	if sig, found, err := a.daemon.ephemeral.Sign(pubBlob, data); found {
		if err != nil {
			return nil, err
		}
		return sig, nil
	}

	// 2. Look up owning active phone device.
	dev, keyInfo, ok := a.daemon.store.FindKeyOwner(pubBlob)
	if !ok {
		if a.daemon.upstream != nil {
			return a.daemon.upstream.sign(pubKey, data, flags)
		}
		return nil, errors.New("agent: unknown or revoked key")
	}

	cfg, err := a.daemon.store.LoadConfig()
	if err != nil {
		return nil, fmt.Errorf("agent: load config: %w", err)
	}
	timeout := time.Duration(cfg.SignTimeoutSeconds) * time.Second
	if timeout <= 0 {
		timeout = state.DefaultSignTimeoutSeconds * time.Second
	}
	if a.daemon.signTimeout > 0 {
		timeout = a.daemon.signTimeout
	}

	req, err := a.daemon.broker.Enqueue(
		dev.NodePublic,
		keyInfo.Fingerprint,
		keyInfo.Algorithm,
		keyInfo.PublicKeyBlob,
		data,
		uint32(flags),
		timeout,
		"",
	)
	if err != nil {
		return nil, err
	}

	// 3. Best-effort asynchronous wake-up push notification. Failure never cancels signing.
	a.daemon.triggerWake(cfg, *dev, req.ID)

	// 4. Wait for phone decision, timeout, or daemon shutdown.
	sig, err := a.daemon.broker.Wait(a.daemon.runCtx(), req)
	if err != nil {
		return nil, err
	}

	// 5. Defense-in-depth cryptographic verification before returning to SSH client.
	if err := crypto.VerifySignature(keyInfo.PublicKeyBlob, data, sig); err != nil {
		return nil, fmt.Errorf("agent: signature verification failed: %w", err)
	}
	return sig, nil
}

func (a *sshAgent) Add(key sshagent.AddedKey) error {
	if a.daemon.upstream == nil {
		return errAgentReadOnly
	}
	return a.daemon.upstream.add(key)
}

func (a *sshAgent) Remove(key ssh.PublicKey) error {
	if a.daemon.upstream == nil {
		return errAgentReadOnly
	}
	return a.daemon.upstream.remove(key)
}

func (a *sshAgent) RemoveAll() error {
	if a.daemon.upstream == nil {
		return errAgentReadOnly
	}
	return a.daemon.upstream.removeAll()
}

func (a *sshAgent) Lock(passphrase []byte) error {
	if a.daemon.upstream == nil {
		return errAgentReadOnly
	}
	return a.daemon.upstream.lock(passphrase)
}

func (a *sshAgent) Unlock(passphrase []byte) error {
	if a.daemon.upstream == nil {
		return errAgentReadOnly
	}
	return a.daemon.upstream.unlock(passphrase)
}

func (a *sshAgent) Extension(name string, data []byte) ([]byte, error) {
	switch name {
	case "provision-cert", "provision_cert", "provision-certificate", "provision_certificate",
		"pocket-signer-provision-cert", "pocket-signer@provision-cert":
		var p provisionCertParams
		if trimmed := bytes.TrimSpace(data); len(trimmed) > 0 {
			if err := json.Unmarshal(trimmed, &p); err != nil {
				return nil, fmt.Errorf("agent: decode %s extension: %w", name, err)
			}
		}
		opts, err := p.options()
		if err != nil {
			return nil, err
		}
		res, err := a.daemon.ProvisionCert(a.daemon.runCtx(), opts)
		if err != nil {
			return nil, err
		}
		return json.Marshal(res)
	default:
		if a.daemon.upstream != nil {
			return a.daemon.upstream.extension(name, data)
		}
		return nil, sshagent.ErrExtensionUnsupported
	}
}

func (a *sshAgent) Signers() ([]ssh.Signer, error) {
	keys, err := a.List()
	if err != nil {
		return nil, err
	}
	signers := make([]ssh.Signer, 0, len(keys))
	for _, k := range keys {
		signers = append(signers, &agentKeySigner{agent: a, key: k})
	}
	return signers, nil
}

type agentKeySigner struct {
	agent *sshAgent
	key   *sshagent.Key
}

func (s *agentKeySigner) PublicKey() ssh.PublicKey {
	return s.key
}

func (s *agentKeySigner) Sign(_ io.Reader, data []byte) (*ssh.Signature, error) {
	return s.agent.SignWithFlags(s.key, data, 0)
}

func (d *Daemon) triggerWake(cfg state.Config, dev state.Device, reqID string) {
	notifier, err := d.pushFactory(cfg, dev)
	if err != nil {
		d.logf("agent: create push notifier for device %s: %v", dev.ID, err)
		return
	}
	if notifier == nil {
		return
	}
	d.goTracked(func() {
		wakeCtx, cancel := context.WithTimeout(d.runCtx(), wakeTimeout)
		defer cancel()
		if err := notifier.Wake(wakeCtx, reqID); err != nil {
			d.logf("agent: push wake failed for device %s (request %s): %v", dev.ID, reqID, err)
		}
	})
}

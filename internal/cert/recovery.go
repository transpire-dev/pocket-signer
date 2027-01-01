// Copyright 2027 Pocket Signer contributors
// SPDX-License-Identifier: Apache-2.0

package cert

import (
	"crypto/ed25519"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
	sshagent "golang.org/x/crypto/ssh/agent"

	"github.com/transpire-dev/pocket-signer/internal/crypto"
)

const (
	DefaultRecoveryValidFor = time.Hour
	MaxRecoveryValidFor     = 12 * time.Hour
	RecoveryKeyID           = "pocket-signer-recovery"
	maxRecoveryKeySize      = 64 * 1024
)

// RecoveryPrincipals accepts only literal account/principal names, not an
// authorized_keys pattern or option. The output is safe inside a quoted
// principals= list, with no possible wildcard or option injection.
func RecoveryPrincipals(raw string) ([]string, error) {
	var principals []string
	seen := make(map[string]bool)
	for _, value := range strings.Split(raw, ",") {
		p := strings.TrimSpace(value)
		if p == "" {
			return nil, errors.New("recovery: provide at least one non-empty principal")
		}
		for _, c := range p {
			if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' ||
				c >= '0' && c <= '9' || strings.ContainsRune("._@+-", c)) {
				return nil, fmt.Errorf("recovery: invalid literal principal %q", p)
			}
		}
		if !seen[p] {
			principals = append(principals, p)
			seen[p] = true
		}
	}
	return principals, nil
}

func recoveryAlgo(name string) (string, error) {
	switch name {
	case "ed25519", crypto.AlgoEd25519:
		return crypto.AlgoEd25519, nil
	case "p384", crypto.AlgoP384:
		return crypto.AlgoP384, nil
	default:
		return "", errors.New("recovery: key type must be ed25519 or p384")
	}
}

// RecoveryCA contains only public details of a newly generated CA.
type RecoveryCA struct {
	Fingerprint   string
	PublicKey     string
	AuthorizedKey string
}

// GenerateRecoveryCA creates a new, independent software CA in standard
// passphrase-encrypted OpenSSH format. It never writes an unencrypted key
// or replaces existing files.
func GenerateRecoveryCA(path, keyType, principalsRaw string, passphrase []byte) (*RecoveryCA, error) {
	if path == "" || path == "-" {
		return nil, errors.New("recovery: a CA output file is required")
	}
	if len(passphrase) == 0 {
		return nil, errors.New("recovery: a non-empty passphrase is required")
	}
	principals, err := RecoveryPrincipals(principalsRaw)
	if err != nil {
		return nil, err
	}
	algo, err := recoveryAlgo(keyType)
	if err != nil {
		return nil, err
	}

	kp, err := crypto.GenerateKey(algo)
	if err != nil {
		return nil, err
	}
	defer clear(kp.PrivateEnvelope)

	privatePEM, err := crypto.MarshalPrivateKeyPEMWithPassphrase(algo, kp.PrivateEnvelope, RecoveryKeyID, passphrase)
	if err != nil {
		return nil, err
	}
	defer clear(privatePEM)
	publicLine, err := crypto.FormatAuthorizedKey(kp.PublicBlob, RecoveryKeyID)
	if err != nil {
		return nil, err
	}

	if err := writeRecoveryFile(path, privatePEM, 0o600); err != nil {
		return nil, fmt.Errorf("recovery: write encrypted CA: %w", err)
	}
	if err := writeRecoveryFile(path+".pub", []byte(publicLine+"\n"), 0o644); err != nil {
		if removeErr := os.Remove(path); removeErr != nil {
			return nil, fmt.Errorf("recovery: write public CA: %w; cleanup of %s failed: %v", err, path, removeErr)
		}
		return nil, fmt.Errorf("recovery: write public CA: %w", err)
	}
	return &RecoveryCA{
		Fingerprint:   kp.Fingerprint,
		PublicKey:     publicLine,
		AuthorizedKey: `restrict,pty,cert-authority,principals="` + strings.Join(principals, ",") + `" ` + publicLine,
	}, nil
}

// writeRecoveryFile uses exclusive creation, including for the public key,
// instead of the overwrite semantics used for rotating ephemeral day keys.
func writeRecoveryFile(path string, data []byte, mode os.FileMode) (err error) {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
	if err != nil {
		return err
	}
	defer func() {
		if closeErr := f.Close(); err == nil {
			err = closeErr
		}
		if err != nil {
			_ = os.Remove(path)
		}
	}()
	if _, err = f.Write(data); err != nil {
		return err
	}
	return f.Sync()
}

// ReadRecoveryCA accepts an encrypted OpenSSH private key from a reader (file
// or stdin). The size limit bounds memory use; no plaintext key is written.
func ReadRecoveryCA(r io.Reader, passphrase []byte) (ssh.Signer, error) {
	if len(passphrase) == 0 {
		return nil, errors.New("recovery: a non-empty passphrase is required")
	}
	pem, err := io.ReadAll(io.LimitReader(r, maxRecoveryKeySize+1))
	if err != nil {
		return nil, fmt.Errorf("recovery: read CA: %w", err)
	}
	defer clear(pem)
	if len(pem) > maxRecoveryKeySize {
		return nil, errors.New("recovery: CA key too large")
	}
	signer, err := ssh.ParsePrivateKeyWithPassphrase(pem, passphrase)
	if err != nil {
		return nil, fmt.Errorf("recovery: decrypt CA: %w", err)
	}
	if _, err := recoveryAlgo(signer.PublicKey().Type()); err != nil {
		return nil, err
	}
	return signer, nil
}

// MintRecoveryUserCert signs a fresh, memory-only user identity. The
// certificate is deliberately limited to PTY use and a short lifetime.
func MintRecoveryUserCert(ca ssh.Signer, keyType, principalsRaw, expectedFingerprint string, validFor time.Duration) (*MintedCert, error) {
	if ca == nil {
		return nil, errors.New("recovery: CA signer is required")
	}
	if _, err := recoveryAlgo(ca.PublicKey().Type()); err != nil {
		return nil, err
	}
	if expectedFingerprint != "" && ssh.FingerprintSHA256(ca.PublicKey()) != expectedFingerprint {
		return nil, errors.New("recovery: restored CA does not match expected fingerprint")
	}
	if validFor < time.Minute || validFor > MaxRecoveryValidFor || validFor%time.Second != 0 {
		return nil, fmt.Errorf("recovery: lifetime must be whole seconds between 1m and %s", MaxRecoveryValidFor)
	}
	algo, err := recoveryAlgo(keyType)
	if err != nil {
		return nil, err
	}
	principals, err := RecoveryPrincipals(principalsRaw)
	if err != nil {
		return nil, err
	}
	return MintStandardUserCertWithSigner(MintStandardOptions{
		SubjectAlgo: algo,
		KeyID:       RecoveryKeyID,
		Principals:  principals,
		ValidFor:    validFor,
		Extensions:  map[string]string{"permit-pty": ""},
	}, ca)
}

// LoadRecoveryAgent adds only the certified ephemeral subject key to a
// conventional SSH agent. Its lifetime constraint is no greater than the
// remaining certificate lifetime. The recovery CA is never sent to the agent.
func LoadRecoveryAgent(socketPath string, minted *MintedCert) error {
	if socketPath == "" {
		return errors.New("recovery: set SSH_AUTH_SOCK or --socket to a trusted local ssh-agent")
	}
	if minted == nil {
		return errors.New("recovery: missing minted certificate")
	}
	pub, err := ssh.ParsePublicKey(minted.CertBlob)
	if err != nil {
		return fmt.Errorf("recovery: parse certificate: %w", err)
	}
	certificate, ok := pub.(*ssh.Certificate)
	if !ok || certificate.CertType != ssh.UserCert {
		return errors.New("recovery: expected SSH user certificate")
	}
	raw, err := ssh.ParseRawPrivateKey(minted.PrivatePEM)
	if err != nil {
		return fmt.Errorf("recovery: parse subject key: %w", err)
	}
	switch k := raw.(type) {
	case ed25519.PrivateKey:
		defer clear(k)
	case *ed25519.PrivateKey:
		defer clear(*k)
	}

	conn, err := net.DialTimeout("unix", socketPath, 5*time.Second)
	if err != nil {
		return fmt.Errorf("recovery: connect to ssh-agent: %w", err)
	}
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		return err
	}
	lifetime := time.Until(minted.ValidBefore) / time.Second
	if lifetime < 1 || lifetime > MaxRecoveryValidFor/time.Second {
		return errors.New("recovery: invalid or expired agent identity lifetime")
	}
	if err := sshagent.NewClient(conn).Add(sshagent.AddedKey{
		PrivateKey:   raw,
		Certificate:  certificate,
		Comment:      RecoveryKeyID,
		LifetimeSecs: uint32(lifetime),
	}); err != nil {
		return fmt.Errorf("recovery: add certificate to ssh-agent (if using Pocket Signer, specify --control-socket instead): %w", err)
	}
	return nil
}

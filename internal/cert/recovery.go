// Copyright 2027 Pocket Signer contributors
// SPDX-License-Identifier: Apache-2.0

package cert

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/big"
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

func recoverySubjectAlgo(name string) (string, error) {
	switch name {
	case "ed25519", crypto.AlgoEd25519:
		return crypto.AlgoEd25519, nil
	case "p384", crypto.AlgoP384:
		return crypto.AlgoP384, nil
	default:
		return "", errors.New("recovery: key type must be ed25519 or p384")
	}
}

// RecoveryCAAlgo validates new recovery CA types. Legacy Ed25519 CAs
// remain restorable so upgrading cannot strand an existing backup.
func RecoveryCAAlgo(name string) (string, error) {
	switch name {
	case "p384", crypto.AlgoP384:
		return crypto.AlgoP384, nil
	case "mldsa44-ed25519", crypto.AlgoMLDSA44Ed25519:
		return crypto.AlgoMLDSA44Ed25519, nil
	case "mldsa87-p384", crypto.AlgoMLDSA87P384:
		return crypto.AlgoMLDSA87P384, nil
	default:
		return "", errors.New("recovery: CA key type must be p384, mldsa44-ed25519, or mldsa87-p384")
	}
}

func validRestoredCAType(algo string) error {
	if algo == crypto.AlgoEd25519 {
		return nil
	}
	_, err := RecoveryCAAlgo(algo)
	return err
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
	algo, err := RecoveryCAAlgo(keyType)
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
	signer, err := crypto.ParseEncryptedPrivateKeyPEM(pem, passphrase)
	if err != nil {
		return nil, fmt.Errorf("recovery: decrypt CA: %w", err)
	}
	if err := validRestoredCAType(signer.PublicKey().Type()); err != nil {
		if closer, ok := signer.(io.Closer); ok {
			_ = closer.Close()
		}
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
	if err := validRestoredCAType(ca.PublicKey().Type()); err != nil {
		return nil, err
	}
	if expectedFingerprint != "" && crypto.FingerprintSHA256(ca.PublicKey().Marshal()) != expectedFingerprint {
		return nil, errors.New("recovery: restored CA does not match expected fingerprint")
	}
	if validFor < time.Minute || validFor > MaxRecoveryValidFor || validFor%time.Second != 0 {
		return nil, fmt.Errorf("recovery: lifetime must be whole seconds between 1m and %s", MaxRecoveryValidFor)
	}
	algo, err := recoverySubjectAlgo(keyType)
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
	if crypto.FingerprintSHA256(minted.CAPubBlob) != minted.CAFingerprint {
		return errors.New("recovery: certificate CA fingerprint mismatch")
	}
	parsed, err := crypto.VerifyCert(minted.CertBlob, minted.CAPubBlob, time.Now())
	if err != nil {
		return fmt.Errorf("recovery: verify certificate: %w", err)
	}
	if parsed.CertType != ssh.UserCert || !parsed.ValidBefore.Equal(minted.ValidBefore) {
		return errors.New("recovery: expected SSH user certificate with matching validity")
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
	signer, err := ssh.NewSignerFromKey(raw)
	if err != nil {
		return err
	}
	if !bytes.Equal(signer.PublicKey().Marshal(), parsed.SubjectPubBlob) ||
		!bytes.Equal(minted.PublicBlob, parsed.SubjectPubBlob) {
		return errors.New("recovery: certificate and subject private key do not match")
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
	// Preserve the native Go agent path whenever it supports this certificate.
	if pub, parseErr := ssh.ParsePublicKey(minted.CertBlob); parseErr == nil {
		certificate, ok := pub.(*ssh.Certificate)
		if !ok {
			return errors.New("recovery: expected SSH user certificate")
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
	caAlgo, _, err := crypto.ParsePublicKeyBlob(minted.CAPubBlob)
	if err != nil {
		return err
	}
	if caAlgo != crypto.AlgoMLDSA44Ed25519 && caAlgo != crypto.AlgoMLDSA87P384 {
		return errors.New("recovery: standard SSH parser rejected non-hybrid certificate")
	}
	// Go's SSH parser does not understand every hybrid CA wire name.
	// Encode the ordinary SSH_AGENTC_ADD_ID_CONSTRAINED certificate
	// request directly, passing the already verified certificate unchanged.
	// The agent must understand the hybrid CA signature, even when the
	// ephemeral subject key is classical.
	req, err := recoveryAgentRequest(raw, parsed.CertAlgo, minted.CertBlob, uint32(lifetime))
	if err != nil {
		return err
	}
	defer clear(req)
	var length [4]byte
	binary.BigEndian.PutUint32(length[:], uint32(len(req)))
	if n, err := conn.Write(length[:]); err != nil {
		return err
	} else if n != len(length) {
		return io.ErrShortWrite
	}
	if n, err := conn.Write(req); err != nil {
		return err
	} else if n != len(req) {
		return io.ErrShortWrite
	}
	if _, err := io.ReadFull(conn, length[:]); err != nil {
		return err
	}
	if binary.BigEndian.Uint32(length[:]) != 1 {
		return errors.New("recovery: unexpected SSH agent response length")
	}
	var reply [1]byte
	if _, err := io.ReadFull(conn, reply[:]); err != nil {
		return err
	}
	if reply[0] != 6 { // SSH_AGENT_SUCCESS
		return errors.New("recovery: ssh-agent rejected certificate (check hybrid support or explicitly use --control-socket)")
	}
	return nil
}

// recoveryAgentRequest follows the OpenSSH agent protocol and the same
// certificate layouts used by golang.org/x/crypto/ssh/agent. Only a
// conventional ephemeral private key is encoded here, never the CA.
func recoveryAgentRequest(raw any, certAlgo string, certBlob []byte, lifetime uint32) ([]byte, error) {
	if lifetime == 0 {
		return nil, errors.New("recovery: agent identity must expire")
	}
	var fields []byte
	switch k := raw.(type) {
	case *ecdsa.PrivateKey:
		if certAlgo != ssh.CertAlgoECDSA384v01 {
			return nil, errors.New("recovery: expected a P-384 certificate")
		}
		fields = ssh.Marshal(struct {
			Type    string
			Cert    []byte
			D       *big.Int
			Comment string
		}{
			Type:    certAlgo,
			Cert:    certBlob,
			D:       k.D,
			Comment: RecoveryKeyID,
		})
	case ed25519.PrivateKey:
		if certAlgo != ssh.CertAlgoED25519v01 || len(k) != ed25519.PrivateKeySize {
			return nil, errors.New("recovery: expected an Ed25519 certificate")
		}
		fields = ssh.Marshal(struct {
			Type    string
			Cert    []byte
			Pub     []byte
			Priv    []byte
			Comment string
		}{
			Type:    certAlgo,
			Cert:    certBlob,
			Pub:     k[ed25519.SeedSize:],
			Priv:    k,
			Comment: RecoveryKeyID,
		})
	case *ed25519.PrivateKey:
		return recoveryAgentRequest(ed25519.PrivateKey(*k), certAlgo, certBlob, lifetime)
	default:
		return nil, fmt.Errorf("recovery: unsupported ephemeral agent key %T", raw)
	}
	defer clear(fields)
	req := make([]byte, 0, 1+len(fields)+5)
	req = append(req, 25) // SSH_AGENTC_ADD_ID_CONSTRAINED
	req = append(req, fields...)
	req = append(req, 1) // SSH_AGENT_CONSTRAIN_LIFETIME
	req = binary.BigEndian.AppendUint32(req, lifetime)
	return req, nil
}

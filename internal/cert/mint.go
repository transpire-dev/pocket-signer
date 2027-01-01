// Copyright 2027 Gavin Carothers
// SPDX-License-Identifier: Apache-2.0

package cert

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
	sshagent "golang.org/x/crypto/ssh/agent"

	"github.com/transpire-dev/pocket-signer/internal/crypto"
)

const (
	DefaultSubjectAlgo   = "p384"
	DefaultValidFor      = 12 * time.Hour
	DefaultClockSkew     = 5 * time.Minute
	AllmyramDayKeyID     = "allmyram day key"
	AllmyramDayPrincipal = "day-key"
	AllmyramDaySkew      = 5 * time.Minute
	AllmyramDayLifetime  = 24 * time.Hour
)

var certAlgorithms = map[string]struct{}{
	ssh.CertAlgoED25519v01:        {},
	ssh.CertAlgoECDSA256v01:       {},
	ssh.CertAlgoECDSA384v01:       {},
	ssh.CertAlgoECDSA521v01:       {},
	ssh.CertAlgoRSAv01:            {},
	crypto.AlgoMLDSA44Ed25519Cert: {},
	crypto.AlgoMLDSA87P384Cert:    {},
}

// MintStandardOptions configures MintStandardUserCert.
type MintStandardOptions struct {
	AgentSocket     string
	CAFingerprint   string
	SubjectAlgo     string
	KeyID           string
	Principals      []string
	ValidFor        time.Duration
	Extensions      map[string]string
	CriticalOptions map[string]string
	OutputKeyPath   string
	Now             func() time.Time
}

// MintAllmyramOptions configures MintAllmyramDayKey.
type MintAllmyramOptions struct {
	AgentSocket   string
	CAFingerprint string
	Dir           string
	Now           func() time.Time
}

// MintedCert holds a newly minted ephemeral SSH user certificate and keypair.
type MintedCert struct {
	CAPubBlob         []byte
	SubjectAlgo       string
	PrivateEnvelope   []byte
	PrivatePEM        []byte
	PublicBlob        []byte
	CertBlob          []byte
	CertAuthorizedKey string
	ValidAfter        time.Time
	ValidBefore       time.Time
	CAFingerprint     string
}

// NormalizeSubjectAlgo maps CLI short names and full SSH algorithm names to
// canonical internal/crypto algorithm identifiers.
func NormalizeSubjectAlgo(name string) (string, error) {
	switch name {
	case "p384", crypto.AlgoP384:
		return crypto.AlgoP384, nil
	case "p521", crypto.AlgoP521:
		return crypto.AlgoP521, nil
	case "mldsa44-ed25519", crypto.AlgoMLDSA44Ed25519:
		return crypto.AlgoMLDSA44Ed25519, nil
	case "mldsa87-p384", crypto.AlgoMLDSA87P384:
		return crypto.AlgoMLDSA87P384, nil
	case "ed25519", crypto.AlgoEd25519:
		return crypto.AlgoEd25519, nil
	default:
		return "", fmt.Errorf("cert: unsupported subject key algorithm %q (want p384, p521, mldsa44-ed25519, mldsa87-p384, or ed25519)", name)
	}
}

func defaultStandardExtensions() map[string]string {
	return map[string]string{
		"permit-X11-forwarding":   "",
		"permit-agent-forwarding": "",
		"permit-port-forwarding":  "",
		"permit-pty":              "",
		"permit-user-rc":          "",
	}
}

// MintStandardUserCert generates an ephemeral subject keypair, requests a user
// certificate signature from a CA key held by the SSH agent, verifies the
// certificate before writing anything to disk, and optionally writes
// OutputKeyPath (0600) and OutputKeyPath+"-cert.pub" (0644) atomically.
func MintStandardUserCert(opts MintStandardOptions) (*MintedCert, error) {
	req, err := standardMintRequest(opts)
	if err != nil {
		return nil, err
	}
	return mintUserCert(req)
}

// MintStandardUserCertWithSigner uses an explicitly supplied local CA signer
// instead of an SSH agent. It shares the same certificate construction and
// verification path as remote CA signing.
func MintStandardUserCertWithSigner(opts MintStandardOptions, ca ssh.Signer) (*MintedCert, error) {
	if ca == nil {
		return nil, errors.New("cert: CA signer is required")
	}
	if opts.AgentSocket != "" || opts.CAFingerprint != "" {
		return nil, errors.New("cert: local CA signer cannot be combined with agent selection")
	}
	req, err := standardMintRequest(opts)
	if err != nil {
		return nil, err
	}
	pub := ca.PublicKey().Marshal()
	return mintUserCertWithCA(req, pub, func(data []byte) (*ssh.Signature, error) {
		return ca.Sign(rand.Reader, data)
	})
}

func standardMintRequest(opts MintStandardOptions) (mintRequest, error) {
	subjectName := opts.SubjectAlgo
	if subjectName == "" {
		subjectName = DefaultSubjectAlgo
	}
	subjectAlgo, err := NormalizeSubjectAlgo(subjectName)
	if err != nil {
		return mintRequest{}, err
	}

	validFor := opts.ValidFor
	if validFor == 0 {
		validFor = DefaultValidFor
	}
	if validFor < 0 {
		return mintRequest{}, fmt.Errorf("cert: valid duration must be positive, got %v", validFor)
	}

	if len(opts.Principals) == 0 {
		return mintRequest{}, errors.New("cert: at least one principal is required")
	}
	principals := make([]string, len(opts.Principals))
	for i, p := range opts.Principals {
		if strings.TrimSpace(p) == "" {
			return mintRequest{}, fmt.Errorf("cert: principal at index %d must not be empty", i)
		}
		principals[i] = p
	}

	exts := opts.Extensions
	if exts == nil {
		exts = defaultStandardExtensions()
	}

	var serialBuf [8]byte
	if _, err := rand.Read(serialBuf[:]); err != nil {
		return mintRequest{}, fmt.Errorf("cert: generate serial: %w", err)
	}
	serial := binary.BigEndian.Uint64(serialBuf[:])

	now := currentTime(opts.Now)
	return mintRequest{
		agentSocket:     opts.AgentSocket,
		caFingerprint:   opts.CAFingerprint,
		subjectAlgo:     subjectAlgo,
		serial:          serial,
		keyID:           opts.KeyID,
		principals:      principals,
		validAfter:      now.Add(-DefaultClockSkew),
		validBefore:     now.Add(validFor),
		now:             now,
		extensions:      exts,
		criticalOptions: opts.CriticalOptions,
		keyComment:      opts.KeyID,
		outputKeyPath:   opts.OutputKeyPath,
	}, nil
}

// MintAllmyramDayKey mints an Ed25519 day-key certificate matching allmyram's
// internal/trust/daykey.go specification and writes day-key (0600) and
// day-key-cert.pub (0644) atomically into opts.Dir.
func MintAllmyramDayKey(opts MintAllmyramOptions) (*MintedCert, error) {
	if opts.Dir == "" {
		return nil, errors.New("cert: output directory is required for allmyram day key")
	}
	now := currentTime(opts.Now)
	return mintUserCert(mintRequest{
		agentSocket:   opts.AgentSocket,
		caFingerprint: opts.CAFingerprint,
		subjectAlgo:   crypto.AlgoEd25519,
		serial:        0,
		keyID:         AllmyramDayKeyID,
		principals:    []string{AllmyramDayPrincipal},
		validAfter:    now.Add(-AllmyramDaySkew),
		validBefore:   now.Add(AllmyramDayLifetime),
		now:           now,
		keyComment:    AllmyramDayKeyID,
		outputKeyPath: filepath.Join(opts.Dir, "day-key"),
	})
}

type mintRequest struct {
	agentSocket     string
	caFingerprint   string
	subjectAlgo     string
	serial          uint64
	keyID           string
	principals      []string
	validAfter      time.Time
	validBefore     time.Time
	now             time.Time
	extensions      map[string]string
	criticalOptions map[string]string
	keyComment      string
	outputKeyPath   string
}

func currentTime(nowFn func() time.Time) time.Time {
	if nowFn == nil {
		nowFn = time.Now
	}
	return nowFn().UTC().Truncate(time.Second)
}

func mintUserCert(req mintRequest) (*MintedCert, error) {
	socketPath := req.agentSocket
	if socketPath == "" {
		socketPath = os.Getenv("SSH_AUTH_SOCK")
	}
	if socketPath == "" {
		return nil, errors.New("cert: SSH agent socket is empty (set AgentSocket or SSH_AUTH_SOCK)")
	}

	conn, err := net.Dial("unix", socketPath)
	if err != nil {
		return nil, fmt.Errorf("cert: connect to SSH agent %s: %w", socketPath, err)
	}
	defer conn.Close()

	agentClient := sshagent.NewClient(conn)
	caKey, _, err := selectCAKey(agentClient, req.caFingerprint)
	if err != nil {
		return nil, err
	}
	return mintUserCertWithCA(req, caKey.Blob, func(data []byte) (*ssh.Signature, error) {
		sig, err := agentClient.SignWithFlags(caKey, data, 0)
		if err != nil {
			return nil, fmt.Errorf("agent sign: %w", err)
		}
		return sig, nil
	})
}

func mintUserCertWithCA(req mintRequest, caPubBlob []byte, sign func([]byte) (*ssh.Signature, error)) (*MintedCert, error) {
	caFP := crypto.FingerprintSHA256(caPubBlob)

	kp, err := crypto.GenerateKey(req.subjectAlgo)
	if err != nil {
		return nil, fmt.Errorf("cert: generate subject key: %w", err)
	}
	clearPriv := true
	defer func() {
		if clearPriv {
			clear(kp.PrivateEnvelope)
		}
	}()

	toSign, unsigned, err := crypto.BuildCertToSign(crypto.CertParams{
		SubjectPubBlob:  kp.PublicBlob,
		CertType:        ssh.UserCert,
		Serial:          req.serial,
		KeyID:           req.keyID,
		ValidPrincipals: req.principals,
		ValidAfter:      req.validAfter,
		ValidBefore:     req.validBefore,
		CriticalOptions: req.criticalOptions,
		Extensions:      req.extensions,
		CAPubBlob:       caPubBlob,
	})
	if err != nil {
		return nil, fmt.Errorf("cert: build unsigned certificate: %w", err)
	}

	sig, err := sign(toSign)
	if err != nil {
		return nil, fmt.Errorf("cert: CA sign certificate: %w", err)
	}

	certBlob, err := crypto.FinalizeCert(unsigned, sig)
	if err != nil {
		return nil, fmt.Errorf("cert: finalize certificate: %w", err)
	}

	if _, err := crypto.VerifyCert(certBlob, caPubBlob, req.now); err != nil {
		return nil, fmt.Errorf("cert: verify minted certificate: %w", err)
	}

	certAuthKey, err := crypto.FormatAuthorizedKey(certBlob, "")
	if err != nil {
		return nil, fmt.Errorf("cert: format certificate authorized key: %w", err)
	}

	privPEM, err := crypto.MarshalPrivateKeyPEM(req.subjectAlgo, kp.PrivateEnvelope, req.keyComment)
	if err != nil {
		return nil, fmt.Errorf("cert: marshal private key PEM: %w", err)
	}
	defer func() {
		if clearPriv {
			clear(privPEM)
		}
	}()

	if req.outputKeyPath != "" {
		certPath := req.outputKeyPath + "-cert.pub"
		if err := writeFileAtomic(req.outputKeyPath, privPEM, 0o600); err != nil {
			return nil, fmt.Errorf("cert: write private key %s: %w", req.outputKeyPath, err)
		}
		if err := writeFileAtomic(certPath, []byte(certAuthKey+"\n"), 0o644); err != nil {
			return nil, fmt.Errorf("cert: write certificate %s: %w", certPath, err)
		}
	}

	clearPriv = false
	return &MintedCert{
		CAPubBlob:         bytes.Clone(caPubBlob),
		SubjectAlgo:       req.subjectAlgo,
		PrivateEnvelope:   kp.PrivateEnvelope,
		PrivatePEM:        privPEM,
		PublicBlob:        kp.PublicBlob,
		CertBlob:          certBlob,
		CertAuthorizedKey: certAuthKey,
		ValidAfter:        req.validAfter,
		ValidBefore:       req.validBefore,
		CAFingerprint:     caFP,
	}, nil
}

func selectCAKey(agentClient sshagent.Agent, caFingerprint string) (*sshagent.Key, string, error) {
	listed, err := agentClient.List()
	if err != nil {
		return nil, "", fmt.Errorf("cert: list SSH agent keys: %w", err)
	}

	type candidate struct {
		key *sshagent.Key
		fp  string
	}
	var candidates []candidate
	for _, k := range listed {
		algo, fp, err := crypto.ParsePublicKeyBlob(k.Blob)
		if err != nil {
			continue
		}
		if _, isCert := certAlgorithms[algo]; isCert {
			continue
		}
		candidates = append(candidates, candidate{
			key: &sshagent.Key{Format: algo, Blob: k.Blob, Comment: k.Comment},
			fp:  fp,
		})
	}

	if caFingerprint != "" {
		for _, c := range candidates {
			if c.fp == caFingerprint {
				return c.key, c.fp, nil
			}
		}
		return nil, "", fmt.Errorf("cert: CA key %s not found among %d non-certificate agent key(s)", caFingerprint, len(candidates))
	}

	switch len(candidates) {
	case 0:
		return nil, "", errors.New("cert: no non-certificate CA key found in SSH agent")
	case 1:
		return candidates[0].key, candidates[0].fp, nil
	default:
		return nil, "", fmt.Errorf("cert: SSH agent offers %d non-certificate keys; specify --ca <fingerprint>", len(candidates))
	}
}

func writeFileAtomic(target string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(target)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create directory %s: %w", dir, err)
	}

	tmp, err := os.CreateTemp(dir, filepath.Base(target)+".tmp-*")
	if err != nil {
		return fmt.Errorf("create temp file: %w", err)
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()

	if err := tmp.Chmod(perm); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("chmod temp file: %w", err)
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("write temp file: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("sync temp file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close temp file: %w", err)
	}
	if err := os.Rename(tmpName, target); err != nil {
		return fmt.Errorf("rename temp file: %w", err)
	}
	cleanup = false

	if dirFD, err := os.Open(dir); err == nil {
		_ = dirFD.Sync()
		_ = dirFD.Close()
	}
	return nil
}

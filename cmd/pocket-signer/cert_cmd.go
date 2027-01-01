// Copyright 2027 Gavin Carothers
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/transpire-dev/pocket-signer/internal/agent"
	"github.com/transpire-dev/pocket-signer/internal/cert"
)

const allmyramKeyTypeNote = "Note: unmodified allmyram currently checks CheckOwnerKeyType for P-256/Ed25519 until updated for P-384/P-521/ML-DSA."

func defaultAllmyramDir() string {
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return ".config/allmyram"
	}
	return filepath.Join(home, ".config", "allmyram")
}

func cmdCert(defaultDir string, args []string, stdout, stderr io.Writer) error {
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" || args[0] == "help" {
		fmt.Fprintln(stdout, `Usage: pocket-signer cert <command> [flags]

Commands:
  mint             Mint an ephemeral SSH user certificate signed by your paired phone
  recovery-ca      Generate an independent, encrypted software CA for offline backup
  recovery-mint    Mint a short-lived SSH user certificate using the offline CA

Flags for mint:

  --allmyram              Mint an allmyram Ed25519 day key into --dir (default ~/.config/allmyram)
  --ca FINGERPRINT        CA key SHA256 fingerprint (required when agent holds multiple keys)
  --type ALGO             Subject key type: p384, p521, mldsa44-ed25519, mldsa87-p384, or ed25519 (default p384)
  --principals LIST       Comma-separated valid principals (standard mode)
  --key-id ID             Certificate key ID (default pocket-signer)
  --valid-for DURATION    Certificate lifetime (default 12h)
  --out PATH              Output private key path (cert written to PATH-cert.pub)
  --dir DIR               Output directory for --allmyram (default ~/.config/allmyram)
  --load-agent            Load ephemeral cert into running pocket-signer agent for local signing
  --socket PATH           Override SSH agent socket path
  --control-socket PATH   Override control socket path
  --config-dir DIR        Config/state directory

`+allmyramKeyTypeNote)
		if len(args) == 0 {
			return errors.New("cert requires a subcommand (mint, recovery-ca, recovery-mint)")
		}
		return nil
	}

	switch args[0] {
	case "mint":
		return cmdCertMint(defaultDir, args[1:], stdout, stderr)
	case "recovery-ca":
		return cmdRecoveryCA(args[1:], stdout, stderr, readRecoveryPassphrase)
	case "recovery-mint":
		return cmdRecoveryMint(args[1:], os.Stdin, stdout, stderr, readRecoveryPassphrase)
	default:
		return fmt.Errorf("unknown cert subcommand %q (expected mint, recovery-ca, or recovery-mint)", args[0])
	}
}

func cmdCertMint(defaultDir string, args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("cert mint", flag.ContinueOnError)
	fs.SetOutput(stderr)
	configDir := fs.String("config-dir", defaultDir, "config/state directory")
	agentOverride := fs.String("socket", "", "override SSH agent socket path")
	ctrlOverride := fs.String("control-socket", "", "override control socket path")
	allmyram := fs.Bool("allmyram", false, "mint an allmyram Ed25519 day key")
	caFP := fs.String("ca", "", "CA key SHA256 fingerprint")
	keyType := fs.String("type", cert.DefaultSubjectAlgo, "subject key type: p384, p521, mldsa44-ed25519, mldsa87-p384, or ed25519")
	principalsRaw := fs.String("principals", "", "comma-separated principals")
	keyID := fs.String("key-id", "pocket-signer", "certificate key ID")
	validFor := fs.Duration("valid-for", cert.DefaultValidFor, "certificate lifetime")
	outPath := fs.String("out", "", "output private key path")
	dir := fs.String("dir", defaultAllmyramDir(), "output directory for --allmyram")
	loadAgent := fs.Bool("load-agent", false, "load ephemeral cert into running agent")
	fs.Usage = func() {
		_ = cmdCert(defaultDir, []string{"--help"}, stderr, stderr)
	}
	if err := fs.Parse(args); err != nil {
		return err
	}

	agentSock, err := resolveAgentSocket(*configDir, *agentOverride)
	if err != nil {
		return err
	}

	if *allmyram {
		if *loadAgent {
			return errors.New("--load-agent cannot be combined with --allmyram")
		}
		minted, err := cert.MintAllmyramDayKey(cert.MintAllmyramOptions{
			AgentSocket:   agentSock,
			CAFingerprint: *caFP,
			Dir:           *dir,
		})
		if err != nil {
			return err
		}
		defer clear(minted.PrivateEnvelope)
		defer clear(minted.PrivatePEM)

		keyPath := filepath.Join(*dir, "day-key")
		certPath := keyPath + "-cert.pub"
		fmt.Fprintf(stdout, "Minted allmyram day key\n  key:         %s (0600)\n  cert:        %s (0644)\n  ca:          %s\n  valid_from:  %s\n  valid_to:    %s\n%s\n",
			keyPath, certPath, minted.CAFingerprint,
			minted.ValidAfter.UTC().Format(time.RFC3339),
			minted.ValidBefore.UTC().Format(time.RFC3339),
			allmyramKeyTypeNote)
		return nil
	}

	if *outPath == "" && !*loadAgent {
		return errors.New("cert mint requires --out PATH and/or --load-agent")
	}

	var principals []string
	for _, p := range strings.Split(*principalsRaw, ",") {
		p = strings.TrimSpace(p)
		if p != "" {
			principals = append(principals, p)
		}
	}
	if len(principals) == 0 {
		return errors.New("cert mint requires --principals")
	}

	minted, err := cert.MintStandardUserCert(cert.MintStandardOptions{
		AgentSocket:   agentSock,
		CAFingerprint: *caFP,
		SubjectAlgo:   *keyType,
		KeyID:         *keyID,
		Principals:    principals,
		ValidFor:      *validFor,
		OutputKeyPath: *outPath,
	})
	if err != nil {
		return err
	}
	defer clear(minted.PrivateEnvelope)
	defer clear(minted.PrivatePEM)

	if *loadAgent {
		ctrlSock, err := resolveControlSocket(*configDir, *ctrlOverride)
		if err != nil {
			return err
		}
		if err := agent.NewControlClient(ctrlSock).RegisterEphemeralCert(
			minted.SubjectAlgo,
			minted.PrivateEnvelope,
			minted.CertBlob,
			minted.ValidBefore,
			*keyID,
		); err != nil {
			return fmt.Errorf("load ephemeral cert into agent: %w", err)
		}
	}

	fmt.Fprintf(stdout, "Minted SSH user certificate\n  subject:     %s\n  ca:          %s\n  key_id:      %s\n  principals:  %s\n  valid_from:  %s\n  valid_to:    %s\n  loaded:      %t\n",
		minted.SubjectAlgo, minted.CAFingerprint, *keyID,
		strings.Join(principals, ","),
		minted.ValidAfter.UTC().Format(time.RFC3339),
		minted.ValidBefore.UTC().Format(time.RFC3339),
		*loadAgent)
	if *outPath != "" {
		fmt.Fprintf(stdout, "  key:         %s (0600)\n  cert:        %s-cert.pub (0644)\n", *outPath, *outPath)
	}
	return nil
}

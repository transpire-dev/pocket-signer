// Copyright 2027 Gavin Carothers
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/transpire-dev/pocket-signer/internal/agent"
	"github.com/transpire-dev/pocket-signer/internal/cert"
	"github.com/transpire-dev/pocket-signer/internal/crypto"
)

func cmdCert(defaultDir string, args []string, stdout, stderr io.Writer) error {
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" || args[0] == "help" {
		fmt.Fprintln(stdout, `Usage: pocket-signer cert mint [flags]

Mint an ephemeral SSH user certificate signed by a CA key on your paired phone.

Flags:
  --ca FINGERPRINT        CA key SHA256 fingerprint (required when agent holds multiple keys)
  --type ALGO             Subject key type: p384, p521, mldsa44-ed25519, mldsa87-p384, or ed25519 (default p384)
  --principals LIST       Comma-separated valid principals
  --key-id ID             Certificate key ID (default pocket-signer)
  --valid-for DURATION    Certificate lifetime (default 12h)
  --out PATH              Output private key path (cert written to PATH-cert.pub)
  --load-agent            Load ephemeral cert into running pocket-signer agent for local signing
  --socket PATH           Override SSH agent socket path
  --control-socket PATH   Override control socket path
  --config-dir DIR        Config/state directory`)
		if len(args) == 0 {
			return errors.New("cert requires subcommand 'mint'")
		}
		return nil
	}

	if args[0] != "mint" {
		return fmt.Errorf("unknown cert subcommand %q (expected 'mint')", args[0])
	}
	return cmdCertMint(defaultDir, args[1:], stdout, stderr)
}

func cmdCertMint(defaultDir string, args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("cert mint", flag.ContinueOnError)
	fs.SetOutput(stderr)
	configDir := fs.String("config-dir", defaultDir, "config/state directory")
	agentOverride := fs.String("socket", "", "override SSH agent socket path")
	ctrlOverride := fs.String("control-socket", "", "override control socket path")
	caFP := fs.String("ca", "", "CA key SHA256 fingerprint")
	keyType := fs.String("type", cert.DefaultSubjectAlgo, "subject key type: p384, p521, mldsa44-ed25519, mldsa87-p384, or ed25519")
	principalsRaw := fs.String("principals", "", "comma-separated principals")
	keyID := fs.String("key-id", "pocket-signer", "certificate key ID")
	validFor := fs.Duration("valid-for", cert.DefaultValidFor, "certificate lifetime")
	outPath := fs.String("out", "", "output private key path")
	loadAgent := fs.Bool("load-agent", false, "load ephemeral cert into running agent")
	fs.Usage = func() {
		_ = cmdCert(defaultDir, []string{"--help"}, stderr, stderr)
	}
	if err := fs.Parse(args); err != nil {
		return err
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

	if *loadAgent {
		ctrlSock, err := resolveControlSocket(*configDir, *ctrlOverride)
		if err != nil {
			return err
		}
		provisioned, err := agent.NewControlClient(ctrlSock).ProvisionCert(agent.ProvisionCertOptions{
			CAFingerprint:  *caFP,
			SubjectAlgo:    *keyType,
			KeyID:          *keyID,
			Principals:     principals,
			ValidFor:       *validFor,
			Comment:        *keyID,
			IncludePrivate: *outPath != "",
		})
		if err != nil {
			return fmt.Errorf("provision ephemeral cert through agent: %w", err)
		}
		defer clear(provisioned.PrivateEnvelope)

		if *outPath != "" {
			privPEM, err := crypto.MarshalPrivateKeyPEM(provisioned.SubjectAlgo, provisioned.PrivateEnvelope, provisioned.KeyID)
			if err != nil {
				return fmt.Errorf("marshal provisioned private key: %w", err)
			}
			defer clear(privPEM)
			if err := cert.WriteKeyAndCert(*outPath, privPEM, provisioned.CertAuthorizedKey); err != nil {
				return err
			}
		}

		fmt.Fprintf(stdout, "Minted SSH user certificate\n  subject:     %s\n  ca:          %s\n  key_id:      %s\n  principals:  %s\n  valid_from:  %s\n  valid_to:    %s\n  loaded:      %t\n",
			provisioned.SubjectAlgo, provisioned.CAFingerprint, provisioned.KeyID,
			strings.Join(provisioned.Principals, ","),
			provisioned.ValidAfter.UTC().Format(time.RFC3339),
			provisioned.ValidBefore.UTC().Format(time.RFC3339),
			true)
		if *outPath != "" {
			fmt.Fprintf(stdout, "  key:         %s (0600)\n  cert:        %s-cert.pub (0644)\n", *outPath, *outPath)
		}
		return nil
	}

	agentSock, err := resolveAgentSocket(*configDir, *agentOverride)
	if err != nil {
		return err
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

	fmt.Fprintf(stdout, "Minted SSH user certificate\n  subject:     %s\n  ca:          %s\n  key_id:      %s\n  principals:  %s\n  valid_from:  %s\n  valid_to:    %s\n  loaded:      %t\n",
		minted.SubjectAlgo, minted.CAFingerprint, *keyID,
		strings.Join(principals, ","),
		minted.ValidAfter.UTC().Format(time.RFC3339),
		minted.ValidBefore.UTC().Format(time.RFC3339),
		false)
	if *outPath != "" {
		fmt.Fprintf(stdout, "  key:         %s (0600)\n  cert:        %s-cert.pub (0644)\n", *outPath, *outPath)
	}
	return nil
}

// Copyright 2027 Pocket Signer contributors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"golang.org/x/term"

	"github.com/transpire-dev/pocket-signer/internal/agent"
	"github.com/transpire-dev/pocket-signer/internal/cert"
)

type recoveryPassphraseReader func(confirm bool) ([]byte, error)

// Prompt on the controlling terminal so an encrypted paper key can also be
// supplied on stdin. Never accept passwords via flags or environment variables.
func readRecoveryPassphrase(confirm bool) ([]byte, error) {
	tty, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
	if err != nil {
		return nil, fmt.Errorf("recovery: a controlling terminal is required for the passphrase: %w", err)
	}
	defer tty.Close()
	fd := int(tty.Fd())
	if !term.IsTerminal(fd) {
		return nil, errors.New("recovery: passphrase requires an interactive terminal")
	}
	fmt.Fprint(tty, "Recovery CA passphrase: ")
	pass, err := term.ReadPassword(fd)
	fmt.Fprintln(tty)
	if err != nil {
		clear(pass)
		return nil, err
	}
	if len(pass) == 0 {
		return nil, errors.New("recovery: passphrase must not be empty")
	}
	if confirm {
		fmt.Fprint(tty, "Repeat passphrase: ")
		repeat, err := term.ReadPassword(fd)
		fmt.Fprintln(tty)
		defer clear(repeat)
		if err != nil {
			clear(pass)
			return nil, err
		}
		if !bytes.Equal(pass, repeat) {
			clear(pass)
			return nil, errors.New("recovery: passphrases do not match")
		}
	}
	return pass, nil
}

func cmdRecoveryCA(args []string, stdout, stderr io.Writer, prompt recoveryPassphraseReader) error {
	fs := flag.NewFlagSet("cert recovery-ca", flag.ContinueOnError)
	fs.SetOutput(stderr)
	out := fs.String("out", "", "encrypted CA private key file (public key written to PATH.pub)")
	keyType := fs.String("type", "p384", "CA key type: p384, mldsa44-ed25519, or mldsa87-p384")
	principals := fs.String("principals", "", "comma-separated literal account principals for server enrollment")
	fs.Usage = func() {
		fmt.Fprintln(stderr, "Usage: pocket-signer cert recovery-ca --out PATH --principals alice [--type p384|mldsa44-ed25519|mldsa87-p384]")
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 || *out == "" || *out == "-" {
		return errors.New("recovery-ca requires --out PATH and --principals LIST, with no positional arguments")
	}
	if _, err := cert.RecoveryPrincipals(*principals); err != nil {
		return err
	}
	if _, err := cert.RecoveryCAAlgo(*keyType); err != nil {
		return err
	}
	for _, path := range []string{*out, *out + ".pub"} {
		if _, err := os.Lstat(path); err == nil {
			return fmt.Errorf("recovery-ca: refusing to overwrite %s", path)
		} else if !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	pass, err := prompt(true)
	if err != nil {
		return err
	}
	defer clear(pass)
	ca, err := cert.GenerateRecoveryCA(*out, *keyType, *principals, pass)
	if err != nil {
		return err
	}
	fmt.Fprintf(stdout, "Created an independent recovery CA\n  encrypted key: %s\n  public key:    %s.pub\n  fingerprint:   %s\n\nEnroll the following line in the intended account's ~/.ssh/authorized_keys:\n%s\n",
		*out, *out, ca.Fingerprint, ca.AuthorizedKey)
	fmt.Fprintln(stdout, "\nKeep the encrypted private key offline; retain its passphrase separately. Never install the CA private key on a server.")
	return nil
}

func cmdRecoveryMint(args []string, stdin io.Reader, stdout, stderr io.Writer, prompt recoveryPassphraseReader) error {
	fs := flag.NewFlagSet("cert recovery-mint", flag.ContinueOnError)
	fs.SetOutput(stderr)
	caPath := fs.String("ca", "", "encrypted CA private key path, or - to read from stdin")
	expectedFP := fs.String("ca-fingerprint", "", "expected CA SHA256 fingerprint (recommended)")
	keyType := fs.String("type", "ed25519", "ephemeral subject key type: ed25519 or p384")
	principals := fs.String("principals", "", "comma-separated literal account principals")
	validFor := fs.Duration("valid-for", cert.DefaultRecoveryValidFor, "certificate lifetime (1m to 12h)")
	socket := fs.String("socket", "", "SSH agent socket (default SSH_AUTH_SOCK)")
	control := fs.String("control-socket", "", "explicit Pocket Signer control socket instead of a standard ssh-agent")
	fs.Usage = func() {
		fmt.Fprintln(stderr, "Usage: pocket-signer cert recovery-mint --ca PATH --principals alice [flags]\nMint a new memory-only certified key and load it into the selected local agent.")
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 || *caPath == "" {
		return errors.New("recovery-mint requires --ca PATH and --principals LIST, with no positional arguments")
	}
	if _, err := cert.RecoveryPrincipals(*principals); err != nil {
		return err
	}
	if *validFor < time.Minute || *validFor > cert.MaxRecoveryValidFor || *validFor%time.Second != 0 {
		return errors.New("recovery-mint: --valid-for must be whole seconds from 1m to 12h")
	}
	if *socket != "" && *control != "" {
		return errors.New("recovery-mint: --socket and --control-socket are mutually exclusive")
	}
	socketPath := *socket
	if *control == "" {
		if socketPath == "" {
			socketPath = os.Getenv("SSH_AUTH_SOCK")
		}
		if strings.TrimSpace(socketPath) == "" {
			return errors.New("recovery-mint: set SSH_AUTH_SOCK, --socket, or --control-socket")
		}
	}

	reader := stdin
	if *caPath != "-" {
		f, err := os.Open(*caPath)
		if err != nil {
			return err
		}
		defer f.Close()
		info, err := f.Stat()
		if err != nil {
			return err
		}
		if !info.Mode().IsRegular() || info.Mode().Perm()&0o077 != 0 {
			return errors.New("recovery-mint: CA file must be a regular file accessible only to its owner (chmod 600)")
		}
		reader = f
	}
	pass, err := prompt(false)
	if err != nil {
		return err
	}
	defer clear(pass)
	ca, err := cert.ReadRecoveryCA(reader, pass)
	clear(pass)
	if err != nil {
		return err
	}

	if closer, ok := ca.(io.Closer); ok {
		defer closer.Close()
	}

	minted, err := cert.MintRecoveryUserCert(ca, *keyType, *principals, *expectedFP, *validFor)
	if err != nil {
		return err
	}
	defer clear(minted.PrivateEnvelope)
	defer clear(minted.PrivatePEM)

	// Never send the CA to an agent, nor use the phone/control daemon as a
	// fallback implicitly. Only the freshly certified subject is transferred.
	if *control != "" {
		if err := agent.NewControlClient(*control).RegisterEphemeralCert(
			minted.SubjectAlgo, minted.PrivateEnvelope, minted.CertBlob,
			minted.ValidBefore, cert.RecoveryKeyID,
		); err != nil {
			return fmt.Errorf("recovery-mint: load ephemeral cert into Pocket Signer: %w", err)
		}
	} else if err := cert.LoadRecoveryAgent(socketPath, minted); err != nil {
		return err
	}
	fmt.Fprintf(stdout, "Loaded recovery SSH user certificate\n  CA:         %s\n  subject:    %s\n  principals: %s\n  valid_to:   %s\n  cert:       %s\n",
		minted.CAFingerprint, minted.SubjectAlgo, *principals,
		minted.ValidBefore.UTC().Format(time.RFC3339), minted.CertAuthorizedKey)
	return nil
}

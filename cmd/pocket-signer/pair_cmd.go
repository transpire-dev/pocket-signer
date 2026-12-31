// Copyright 2027 Gavin Carothers
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/transpire-dev/pocket-signer/internal/agent"
	"github.com/transpire-dev/pocket-signer/internal/state"
)

func cmdPair(defaultDir string, args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("pair", flag.ContinueOnError)
	fs.SetOutput(stderr)
	configDir := fs.String("config-dir", defaultDir, "config/state directory")
	ctrlOverride := fs.String("control-socket", "", "override control socket path")
	name := fs.String("name", "", "host display label shown on the phone")
	timeout := fs.Duration("timeout", 2*time.Minute, "pairing window duration")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *timeout <= 0 {
		return fmt.Errorf("--timeout must be positive, got %v", *timeout)
	}

	ctrlSock, err := resolveControlSocket(*configDir, *ctrlOverride)
	if err != nil {
		return err
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	waitCtx, cancel := context.WithTimeout(ctx, *timeout+5*time.Second)
	defer cancel()

	ctrl := agent.NewControlClient(ctrlSock)
	sess, err := ctrl.StartPair(waitCtx, *name, *timeout)
	if err != nil {
		return err
	}

	qrText, err := state.RenderTerminalQR(sess.PairingURI)
	if err != nil {
		return err
	}

	fmt.Fprint(stdout, qrText)
	fmt.Fprintf(stdout, "\nPairing URI (expires %s):\n%s\n\nWaiting for phone to pair...\n",
		sess.ExpiresAt.UTC().Format(time.RFC3339), sess.PairingURI)

	dev, err := ctrl.WaitPair(waitCtx, sess.SessionID)
	if err != nil {
		return err
	}

	fmt.Fprintf(stdout, "Paired device\n  name: %s\n  id:   %s\n  keys: %d\n", dev.Name, dev.ID, len(dev.Keys))
	return nil
}

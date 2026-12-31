// Copyright 2027 Gavin Carothers
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"time"

	"github.com/transpire-dev/pocket-signer/internal/push"
	"github.com/transpire-dev/pocket-signer/internal/state"
)

func cmdPush(defaultDir string, args []string, stdout, stderr io.Writer) error {
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" || args[0] == "help" {
		fmt.Fprintln(stdout, "Usage: pocket-signer push test <device-id> [--config-dir DIR]")
		if len(args) == 0 {
			return errors.New("push requires subcommand 'test'")
		}
		return nil
	}
	if args[0] != "test" {
		return fmt.Errorf("unknown push subcommand %q (expected 'test')", args[0])
	}

	fs := flag.NewFlagSet("push test", flag.ContinueOnError)
	fs.SetOutput(stderr)
	configDir := fs.String("config-dir", defaultDir, "config/state directory")
	if err := parseFlagsAllowPositional(fs, args[1:]); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		return errors.New("push test requires exactly one <device-id>")
	}
	id := fs.Arg(0)

	store, err := state.Open(*configDir)
	if err != nil {
		return err
	}
	cfg, err := store.LoadConfig()
	if err != nil {
		return err
	}
	devs, err := store.ListDevices()
	if err != nil {
		return err
	}

	var target *state.Device
	for i := range devs {
		if devs[i].ID == id {
			dev := devs[i]
			target = &dev
			break
		}
	}
	if target == nil {
		return fmt.Errorf("%w: %s", state.ErrDeviceNotFound, id)
	}
	if target.RevokedAt != nil {
		return fmt.Errorf("%w: %s", state.ErrDeviceRevoked, id)
	}

	notifier, err := push.ForDevice(cfg, *target)
	if err != nil {
		return err
	}

	var rnd [6]byte
	if _, err := rand.Read(rnd[:]); err != nil {
		return fmt.Errorf("generate test request ID: %w", err)
	}
	reqID := "test-" + hex.EncodeToString(rnd[:])

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if err := notifier.Wake(ctx, reqID); err != nil {
		return err
	}

	mode := target.Push.Mode
	if mode == "" {
		mode = state.PushNone
	}
	fmt.Fprintf(stdout, "Sent test push to %s (mode=%s, request_id=%s)\n", id, mode, reqID)
	return nil
}

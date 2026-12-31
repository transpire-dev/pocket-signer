// Copyright 2027 Gavin Carothers
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"time"

	"github.com/transpire-dev/pocket-signer/internal/agent"
	"github.com/transpire-dev/pocket-signer/internal/state"
)

func cmdDevices(defaultDir string, args []string, stdout, stderr io.Writer) error {
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" || args[0] == "help" {
		fmt.Fprintln(stdout, `Usage:
  pocket-signer devices list [--config-dir DIR] [--control-socket PATH]
  pocket-signer devices revoke <id> [--config-dir DIR] [--control-socket PATH]
  pocket-signer devices set-push <id> --mode none|ntfy|apns|webhook [flags]`)
		if len(args) == 0 {
			return errors.New("devices requires subcommand: list, revoke, or set-push")
		}
		return nil
	}

	switch args[0] {
	case "list":
		return cmdDevicesList(defaultDir, args[1:], stdout, stderr)
	case "revoke":
		return cmdDevicesRevoke(defaultDir, args[1:], stdout, stderr)
	case "set-push":
		return cmdDevicesSetPush(defaultDir, args[1:], stdout, stderr)
	default:
		return fmt.Errorf("unknown devices subcommand %q (expected list, revoke, or set-push)", args[0])
	}
}

func cmdDevicesList(defaultDir string, args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("devices list", flag.ContinueOnError)
	fs.SetOutput(stderr)
	configDir := fs.String("config-dir", defaultDir, "config/state directory")
	ctrlOverride := fs.String("control-socket", "", "override control socket path")
	if err := fs.Parse(args); err != nil {
		return err
	}

	ctrlSock, err := resolveControlSocket(*configDir, *ctrlOverride)
	if err != nil {
		return err
	}

	devs, err := agent.NewControlClient(ctrlSock).ListDevices()
	if err != nil {
		if !isControlUnavailable(err) {
			return err
		}
		store, openErr := state.Open(*configDir)
		if openErr != nil {
			return fmt.Errorf("agent not running (%v); open store: %w", err, openErr)
		}
		devs, err = store.ListDevices()
		if err != nil {
			return err
		}
	}

	if len(devs) == 0 {
		fmt.Fprintln(stdout, "No paired devices.")
		return nil
	}
	for _, d := range devs {
		status := "active"
		if d.RevokedAt != nil {
			status = "revoked"
		}
		pushMode := string(d.Push.Mode)
		if pushMode == "" {
			pushMode = string(state.PushNone)
		}
		fmt.Fprintf(stdout, "%-20s  %-20s  %-7s  keys=%-2d  push=%-7s  enrolled=%s\n",
			d.ID, d.Name, status, len(d.Keys), pushMode, d.EnrolledAt.UTC().Format(time.RFC3339))
	}
	return nil
}

func cmdDevicesRevoke(defaultDir string, args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("devices revoke", flag.ContinueOnError)
	fs.SetOutput(stderr)
	configDir := fs.String("config-dir", defaultDir, "config/state directory")
	ctrlOverride := fs.String("control-socket", "", "override control socket path")
	if err := parseFlagsAllowPositional(fs, args); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		return errors.New("devices revoke requires exactly one <device-id>")
	}
	id := fs.Arg(0)

	ctrlSock, err := resolveControlSocket(*configDir, *ctrlOverride)
	if err != nil {
		return err
	}

	err = agent.NewControlClient(ctrlSock).RevokeDevice(id)
	if err != nil {
		if !isControlUnavailable(err) {
			return err
		}
		store, openErr := state.Open(*configDir)
		if openErr != nil {
			return fmt.Errorf("agent not running (%v); open store: %w", err, openErr)
		}
		if revErr := store.RevokeDevice(id); revErr != nil {
			return revErr
		}
		fmt.Fprintln(stderr, "warning: agent is not running; revoked offline in devices.json (restart pocket-signer agent if another instance is running)")
	}

	fmt.Fprintf(stdout, "Revoked device %s\n", id)
	return nil
}

func cmdDevicesSetPush(defaultDir string, args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("devices set-push", flag.ContinueOnError)
	fs.SetOutput(stderr)
	configDir := fs.String("config-dir", defaultDir, "config/state directory")
	ctrlOverride := fs.String("control-socket", "", "override control socket path")
	mode := fs.String("mode", "", "push mode: none, ntfy, apns, or webhook")
	ntfyURL := fs.String("ntfy-url", "", "ntfy topic URL")
	ntfyToken := fs.String("ntfy-token", "", "optional ntfy bearer token")
	webhookURL := fs.String("webhook-url", "", "webhook endpoint URL")
	webhookToken := fs.String("webhook-token", "", "optional webhook bearer token")
	apnsToken := fs.String("apns-token", "", "APNs device token")
	if err := parseFlagsAllowPositional(fs, args); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		return errors.New("devices set-push requires exactly one <device-id>")
	}
	id := fs.Arg(0)

	pushMode := state.PushMode(*mode)
	switch pushMode {
	case state.PushNone:
	case state.PushNtfy:
		if *ntfyURL == "" {
			return errors.New("--mode ntfy requires --ntfy-url")
		}
	case state.PushWebhook:
		if *webhookURL == "" {
			return errors.New("--mode webhook requires --webhook-url")
		}
	case state.PushAPNs:
		if *apnsToken == "" {
			return errors.New("--mode apns requires --apns-token")
		}
	default:
		return fmt.Errorf("invalid --mode %q (want none, ntfy, apns, or webhook)", *mode)
	}

	pushCfg := state.DevicePushConfig{
		Mode:            pushMode,
		NtfyURL:         *ntfyURL,
		NtfyToken:       *ntfyToken,
		WebhookURL:      *webhookURL,
		WebhookToken:    *webhookToken,
		APNsDeviceToken: *apnsToken,
	}

	ctrlSock, err := resolveControlSocket(*configDir, *ctrlOverride)
	if err != nil {
		return err
	}

	err = agent.NewControlClient(ctrlSock).UpdateDevicePush(id, pushCfg)
	if err != nil {
		if !isControlUnavailable(err) {
			return err
		}
		store, openErr := state.Open(*configDir)
		if openErr != nil {
			return fmt.Errorf("agent not running (%v); open store: %w", err, openErr)
		}
		if updErr := store.UpdateDevicePush(id, pushCfg); updErr != nil {
			return updErr
		}
	}

	fmt.Fprintf(stdout, "Updated push config for %s (mode=%s)\n", id, pushMode)
	return nil
}

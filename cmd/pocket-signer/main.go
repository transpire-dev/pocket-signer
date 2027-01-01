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
	"runtime/debug"
	"strings"
	"syscall"
	"time"

	"github.com/transpire-dev/pocket-signer/internal/agent"
	"github.com/transpire-dev/pocket-signer/internal/crypto"
	"github.com/transpire-dev/pocket-signer/internal/state"
	"github.com/transpire-dev/pocket-signer/internal/transport"
)

// version is overridden at build time with -ldflags "-X main.version=vX.Y.Z".
var version = "dev"

func resolvedVersion() string {
	if v := strings.TrimSpace(version); v != "" && v != "dev" {
		return v
	}
	if info, ok := debug.ReadBuildInfo(); ok {
		if v := strings.TrimSpace(info.Main.Version); v != "" && v != "(devel)" {
			return v
		}
	}
	return "dev"
}

func cmdVersion(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("version", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() {
		fmt.Fprintln(stderr, "Usage: pocket-signer version\n\nPrint the Pocket Signer version and exit.")
	}
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("version: unexpected arguments: %s", strings.Join(fs.Args(), " "))
	}
	fmt.Fprintf(stdout, "pocket-signer %s\n", resolvedVersion())
	return nil
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func defaultConfigDir() string {
	if dir := strings.TrimSpace(os.Getenv("POCKET_SIGNER_CONFIG_DIR")); dir != "" {
		return dir
	}
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return ".pocket-signer"
	}
	return filepath.Join(home, ".config", "pocket-signer")
}

func usage(w io.Writer) {
	fmt.Fprintln(w, `Usage: pocket-signer [--config-dir DIR] <command> [args]

SSH agent daemon and CLI for Pocket Signer (macOS and Linux).

Global flags:
  --config-dir DIR     Config/state directory (default ~/.config/pocket-signer or $POCKET_SIGNER_CONFIG_DIR)
  --version            Print version and exit

Commands:
  agent [--config-dir DIR] [--socket PATH] [--control-socket PATH] [--derp-map-url URL] [--host-name NAME]
                       Run the SSH agent daemon and tailcat listeners
  pair [--name LABEL] [--timeout 2m]
                       Show pairing QR code and wait for an iPhone to pair
  cert mint [flags]    Mint an ephemeral SSH user certificate or allmyram day key
  cert recovery-ca [flags]
                       Generate an encrypted offline software recovery CA
  cert recovery-mint [flags]
                       Sign and load a short-lived SSH identity from a recovery CA
  devices list         List paired devices
  devices revoke <id>  Revoke a paired device
  devices set-push <id> --mode none|ntfy|apns|webhook [flags]
                       Configure wake-up push notifications for a device
  keys                 List cached phone public keys and loaded ephemeral certs
  status               Show daemon status and redacted signing listener address
  push test <id>       Send a test wake-up push notification to a paired device
  version              Print version and exit`)
}

func run(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("pocket-signer", flag.ContinueOnError)
	fs.SetOutput(stderr)
	configDir := fs.String("config-dir", defaultConfigDir(), "config/state directory")
	showVersion := fs.Bool("version", false, "print version and exit")
	fs.Usage = func() { usage(stderr) }

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	rest := fs.Args()
	if *showVersion {
		if len(rest) > 0 {
			fmt.Fprintf(stderr, "pocket-signer: unexpected arguments with --version: %s\n", strings.Join(rest, " "))
			return 2
		}
		fmt.Fprintf(stdout, "pocket-signer %s\n", resolvedVersion())
		return 0
	}
	if len(rest) == 0 {
		usage(stderr)
		return 2
	}

	cmd := rest[0]
	cmdArgs := rest[1:]

	var err error
	switch cmd {
	case "help", "-h", "--help":
		usage(stdout)
		return 0
	case "version":
		err = cmdVersion(cmdArgs, stdout, stderr)
	case "agent":
		err = cmdAgent(*configDir, cmdArgs, stdout, stderr)
	case "pair":
		err = cmdPair(*configDir, cmdArgs, stdout, stderr)
	case "cert":
		err = cmdCert(*configDir, cmdArgs, stdout, stderr)
	case "devices":
		err = cmdDevices(*configDir, cmdArgs, stdout, stderr)
	case "keys":
		err = cmdKeys(*configDir, cmdArgs, stdout, stderr)
	case "status":
		err = cmdStatus(*configDir, cmdArgs, stdout, stderr)
	case "push":
		err = cmdPush(*configDir, cmdArgs, stdout, stderr)
	default:
		err = fmt.Errorf("unknown subcommand %q (run with --help for usage)", cmd)
	}
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		fmt.Fprintf(stderr, "pocket-signer: %v\n", err)
		return 1
	}
	return 0
}

// resolveControlSocket returns override if set, otherwise reads control_socket_path
// from config.json when present without creating configDir.
func resolveControlSocket(configDir, override string) (string, error) {
	if override != "" {
		return override, nil
	}
	cfgPath := filepath.Join(configDir, "config.json")
	if _, err := os.Stat(cfgPath); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return filepath.Join(configDir, "control.sock"), nil
		}
		return "", fmt.Errorf("stat %s: %w", cfgPath, err)
	}
	store, err := state.Open(configDir)
	if err != nil {
		return "", err
	}
	cfg, err := store.LoadConfig()
	if err != nil {
		return "", err
	}
	return cfg.ControlSocketPath, nil
}

// resolveAgentSocket returns override if set, then the daemon config's
// socket_path (if config.json exists), then <configDir>/agent.sock (if it
// exists), then SSH_AUTH_SOCK, else <configDir>/agent.sock.
func resolveAgentSocket(configDir, override string) (string, error) {
	if override != "" {
		return override, nil
	}
	cfgPath := filepath.Join(configDir, "config.json")
	if _, err := os.Stat(cfgPath); err == nil {
		store, err := state.Open(configDir)
		if err != nil {
			return "", err
		}
		cfg, err := store.LoadConfig()
		if err != nil {
			return "", err
		}
		return cfg.SocketPath, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return "", fmt.Errorf("stat %s: %w", cfgPath, err)
	}
	localSock := filepath.Join(configDir, "agent.sock")
	if _, err := os.Stat(localSock); err == nil {
		return localSock, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return "", fmt.Errorf("stat %s: %w", localSock, err)
	}
	if env := strings.TrimSpace(os.Getenv("SSH_AUTH_SOCK")); env != "" {
		return env, nil
	}
	return localSock, nil
}

func isControlUnavailable(err error) bool {
	return errors.Is(err, syscall.ECONNREFUSED) ||
		errors.Is(err, syscall.ENOENT) ||
		errors.Is(err, os.ErrNotExist)
}

// parseFlagsAllowPositional parses flags placed before or after positional arguments.
// It treats "--" as ending flag parsing and preserves positional argument order.
func parseFlagsAllowPositional(fs *flag.FlagSet, args []string) error {
	var flagsOnly, positional []string
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" {
			positional = append(positional, args[i+1:]...)
			break
		}
		if strings.HasPrefix(arg, "-") && arg != "-" {
			flagsOnly = append(flagsOnly, arg)
			if !strings.Contains(arg, "=") {
				name := strings.TrimLeft(arg, "-")
				if f := fs.Lookup(name); f != nil {
					if bf, ok := f.Value.(interface{ IsBoolFlag() bool }); !ok || !bf.IsBoolFlag() {
						if i+1 < len(args) {
							i++
							flagsOnly = append(flagsOnly, args[i])
						}
					}
				}
			}
			continue
		}
		positional = append(positional, arg)
	}
	combined := make([]string, 0, len(flagsOnly)+len(positional))
	combined = append(combined, flagsOnly...)
	combined = append(combined, positional...)
	return fs.Parse(combined)
}

func cmdKeys(defaultDir string, args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("keys", flag.ContinueOnError)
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

	keys, err := agent.NewControlClient(ctrlSock).ListKeys()
	if err != nil {
		if !isControlUnavailable(err) {
			return err
		}
		store, openErr := state.Open(*configDir)
		if openErr != nil {
			return fmt.Errorf("agent not running (%v); open store: %w", err, openErr)
		}
		active, listErr := store.ActiveDevices()
		if listErr != nil {
			return listErr
		}
		fmt.Fprintln(stderr, "warning: agent is not running; showing cached device keys only (ephemeral certs unavailable)")
		for _, dev := range active {
			for _, ki := range dev.Keys {
				keys = append(keys, agent.KeySummary{
					DeviceID:      dev.ID,
					DeviceName:    dev.Name,
					ID:            ki.ID,
					Label:         ki.Label,
					Algorithm:     ki.Algorithm,
					Fingerprint:   ki.Fingerprint,
					PublicKeyBlob: ki.PublicKeyBlob,
				})
			}
		}
	}

	if len(keys) == 0 {
		fmt.Fprintln(stdout, "No keys available.")
		return nil
	}
	for _, k := range keys {
		owner := k.DeviceName
		if k.Ephemeral {
			owner = "ephemeral"
			if k.ValidBefore != nil {
				owner = "ephemeral (until " + k.ValidBefore.UTC().Format(time.RFC3339) + ")"
			}
		} else if owner == "" {
			owner = k.DeviceID
		}
		authLine, err := crypto.FormatAuthorizedKey(k.PublicKeyBlob, k.Label)
		if err != nil {
			authLine = fmt.Sprintf("<invalid public key: %v>", err)
		}
		fmt.Fprintf(stdout, "%-20s  %-22s  %-26s  %s\n  %s\n", owner, k.Label, k.Algorithm, k.Fingerprint, authLine)
	}
	return nil
}

func cmdStatus(defaultDir string, args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("status", flag.ContinueOnError)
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

	ctrl := agent.NewControlClient(ctrlSock)
	st, err := ctrl.Status()
	if err != nil {
		if isControlUnavailable(err) {
			fmt.Fprintf(stdout, "Daemon:         stopped\nControl socket: %s\n", ctrlSock)
			return fmt.Errorf("agent not running at %s", ctrlSock)
		}
		return err
	}

	cachedKeyCount := 0
	if keys, kerr := ctrl.ListKeys(); kerr == nil {
		for _, k := range keys {
			if !k.Ephemeral {
				cachedKeyCount++
			}
		}
	}

	listenerState := "stopped"
	if st.SigningActive {
		listenerState = "active"
	}
	redactedAddr := "none"
	if st.SigningAddr != "" {
		redactedAddr = transport.Redact(st.SigningAddr, st.SigningAddr)
	}

	fmt.Fprintf(stdout, "Daemon:          running (%s / %s)\n", st.HostName, st.HostID)
	fmt.Fprintf(stdout, "Agent socket:    %s\n", st.AgentSocketPath)
	fmt.Fprintf(stdout, "Control socket:  %s\n", st.ControlSocketPath)
	fmt.Fprintf(stdout, "Signing listen:  %s\n", listenerState)
	fmt.Fprintf(stdout, "Signing addr:    %s\n", redactedAddr)
	fmt.Fprintf(stdout, "Active devices:  %d (%d total)\n", st.ActiveDeviceCount, st.TotalDeviceCount)
	fmt.Fprintf(stdout, "Cached keys:     %d\n", cachedKeyCount)
	fmt.Fprintf(stdout, "Pending reqs:    %d\n", st.PendingRequestCount)
	fmt.Fprintf(stdout, "Ephemeral certs: %d\n", st.EphemeralCertCount)
	return nil
}

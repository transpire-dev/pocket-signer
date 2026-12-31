// Copyright 2027 Gavin Carothers
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"tailscale.com/types/key"

	"github.com/transpire-dev/pocket-signer/internal/crypto"
	"github.com/transpire-dev/pocket-signer/internal/signer"
	"github.com/transpire-dev/pocket-signer/internal/transport"
)

func main() {
	if err := run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr); err != nil {
		fmt.Fprintf(os.Stderr, "pocket-signer-sim: %v\n", err)
		os.Exit(1)
	}
}

func defaultStateDir() string {
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return ".pocket-signer-sim"
	}
	return filepath.Join(home, ".config", "pocket-signer-sim")
}

func usage(w io.Writer) {
	fmt.Fprintln(w, `Usage: pocket-signer-sim [global flags] <command> [args]

Headless phone-side signer simulator for Pocket Signer testing and dry-runs.

Global flags:
  --state-dir DIR      State directory (default ~/.config/pocket-signer-sim)
  --derp-map-url URL   Optional custom DERP map URL for tailcat

Commands:
  init                                          Create state dir and tailcat client identity
  keygen --algo p384|p521|mldsa44-ed25519|mldsa87-p384 --label NAME
                                                Generate and store a signing key
  keys                                          List stored public keys
  pair --uri <pocketsigner://...> [--name NAME] Pair with a host agent
  hosts                                         List paired hosts
  sync --host <id>                              Sync local public keys to a host
  poll --host <id> [--wait 10]                  Poll pending signing requests
  approve --host <id> --req <id>                Approve a pending signing request
  reject --host <id> --req <id> [--reason TEXT] Reject a pending signing request
  watch --host <id> [--auto-approve]            Long-poll and inspect/approve/reject requests`)
}

func run(args []string, stdin io.Reader, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("pocket-signer-sim", flag.ContinueOnError)
	fs.SetOutput(stderr)
	stateDir := fs.String("state-dir", defaultStateDir(), "state directory")
	derpMapURL := fs.String("derp-map-url", "", "optional custom DERP map URL")
	fs.Usage = func() { usage(stderr) }

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	rest := fs.Args()
	if len(rest) == 0 {
		usage(stderr)
		return errors.New("missing subcommand")
	}

	cmd := rest[0]
	cmdArgs := rest[1:]
	if cmd == "help" || cmd == "-h" || cmd == "--help" {
		usage(stdout)
		return nil
	}

	eng, err := openEngine(*stateDir, *derpMapURL, stderr)
	if err != nil {
		return err
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	switch cmd {
	case "init":
		fmt.Fprintf(stdout, "Initialized pocket-signer-sim\n  state_dir: %s\n  device_id: %s\n", *stateDir, eng.DeviceID())
		return nil
	case "keygen":
		return cmdKeygen(eng, cmdArgs, stdout, stderr)
	case "keys":
		return cmdKeys(eng, stdout)
	case "pair":
		return cmdPair(ctx, eng, cmdArgs, stdout, stderr)
	case "hosts":
		return cmdHosts(eng, stdout)
	case "sync":
		return cmdSync(ctx, eng, cmdArgs, stdout, stderr)
	case "poll":
		return cmdPoll(ctx, eng, cmdArgs, stdout, stderr)
	case "approve":
		return cmdApprove(ctx, eng, cmdArgs, stdout, stderr)
	case "reject":
		return cmdReject(ctx, eng, cmdArgs, stdout, stderr)
	case "watch":
		return cmdWatch(ctx, eng, cmdArgs, stdin, stdout, stderr)
	default:
		return fmt.Errorf("unknown subcommand %q (run with --help for usage)", cmd)
	}
}

func openEngine(stateDir, derpMapURL string, logOut io.Writer) (*signer.Engine, error) {
	vault, err := signer.NewFileKeyVault(filepath.Join(stateDir, "keys"))
	if err != nil {
		return nil, err
	}
	return signer.NewEngine(stateDir, vault, func(k key.NodePrivate) (transport.Dialer, error) {
		return transport.NewTailcatDialer(k, derpMapURL, logOut)
	})
}

func parseAlgo(raw string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "p384", crypto.AlgoP384:
		return crypto.AlgoP384, nil
	case "p521", crypto.AlgoP521:
		return crypto.AlgoP521, nil
	case "mldsa44-ed25519", crypto.AlgoMLDSA44Ed25519:
		return crypto.AlgoMLDSA44Ed25519, nil
	case "mldsa87-p384", crypto.AlgoMLDSA87P384:
		return crypto.AlgoMLDSA87P384, nil
	default:
		return "", fmt.Errorf("unsupported --algo %q (want p384, p521, mldsa44-ed25519, or mldsa87-p384)", raw)
	}
}

func cmdKeygen(eng *signer.Engine, args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("keygen", flag.ContinueOnError)
	fs.SetOutput(stderr)
	algoFlag := fs.String("algo", "p384", "key algorithm: p384, p521, mldsa44-ed25519, or mldsa87-p384")
	label := fs.String("label", "", "human-readable key label")
	if err := fs.Parse(args); err != nil {
		return err
	}
	algo, err := parseAlgo(*algoFlag)
	if err != nil {
		return err
	}
	if strings.TrimSpace(*label) == "" {
		return errors.New("keygen requires --label")
	}

	info, err := eng.GenerateKey(algo, *label)
	if err != nil {
		return err
	}
	authLine, err := crypto.FormatAuthorizedKey(info.PublicKeyBlob, info.Label)
	if err != nil {
		return err
	}
	fmt.Fprintf(stdout, "id:          %s\nlabel:       %s\nalgorithm:   %s\nfingerprint: %s\nauthorized:  %s\n",
		info.ID, info.Label, info.Algorithm, info.Fingerprint, authLine)
	return nil
}

func cmdKeys(eng *signer.Engine, stdout io.Writer) error {
	keys, err := eng.ListKeys()
	if err != nil {
		return err
	}
	if len(keys) == 0 {
		fmt.Fprintln(stdout, "No keys stored.")
		return nil
	}
	for _, k := range keys {
		authLine, err := crypto.FormatAuthorizedKey(k.PublicKeyBlob, k.Label)
		if err != nil {
			authLine = fmt.Sprintf("<invalid public key: %v>", err)
		}
		fmt.Fprintf(stdout, "%s  %s  %s  %s\n  %s\n", k.ID, k.Label, k.Algorithm, k.Fingerprint, authLine)
	}
	return nil
}

func cmdPair(ctx context.Context, eng *signer.Engine, args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("pair", flag.ContinueOnError)
	fs.SetOutput(stderr)
	uri := fs.String("uri", "", "pocketsigner://pair?... URI")
	name := fs.String("name", "", "device name shown on host")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *uri == "" {
		return errors.New("pair requires --uri")
	}
	devName := *name
	if devName == "" {
		if h, err := os.Hostname(); err == nil && h != "" {
			devName = "sim-" + h
		} else {
			devName = "pocket-signer-sim"
		}
	}

	host, err := eng.Pair(ctx, *uri, devName, "")
	if err != nil {
		return err
	}
	fmt.Fprintf(stdout, "Paired with host\n  id:           %s\n  name:         %s\n  signing_addr: %s\n",
		host.ID, host.Name, transport.Redact(host.SigningAddr, host.SigningAddr))
	return nil
}

func cmdHosts(eng *signer.Engine, stdout io.Writer) error {
	hosts, err := eng.ListHosts()
	if err != nil {
		return err
	}
	if len(hosts) == 0 {
		fmt.Fprintln(stdout, "No paired hosts.")
		return nil
	}
	for _, h := range hosts {
		fmt.Fprintf(stdout, "%s  %s  paired=%s\n", h.ID, h.Name, h.PairedAt.UTC().Format(time.RFC3339))
	}
	return nil
}

func cmdSync(ctx context.Context, eng *signer.Engine, args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("sync", flag.ContinueOnError)
	fs.SetOutput(stderr)
	hostID := fs.String("host", "", "paired host ID")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *hostID == "" {
		return errors.New("sync requires --host")
	}
	if err := eng.SyncKeys(ctx, *hostID, ""); err != nil {
		return err
	}
	keys, err := eng.ListKeys()
	if err != nil {
		return err
	}
	fmt.Fprintf(stdout, "Synced %d key(s) to %s\n", len(keys), *hostID)
	return nil
}

func cmdPoll(ctx context.Context, eng *signer.Engine, args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("poll", flag.ContinueOnError)
	fs.SetOutput(stderr)
	hostID := fs.String("host", "", "paired host ID")
	waitSec := fs.Int("wait", 10, "long-poll wait seconds")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *hostID == "" {
		return errors.New("poll requires --host")
	}
	views, err := eng.PollPending(ctx, *hostID, *waitSec)
	if err != nil {
		return err
	}
	if len(views) == 0 {
		fmt.Fprintln(stdout, "No pending signing requests.")
		return nil
	}
	for _, v := range views {
		printPendingView(stdout, v)
	}
	return nil
}

func cmdApprove(ctx context.Context, eng *signer.Engine, args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("approve", flag.ContinueOnError)
	fs.SetOutput(stderr)
	hostID := fs.String("host", "", "paired host ID")
	reqID := fs.String("req", "", "request ID")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *hostID == "" || *reqID == "" {
		return errors.New("approve requires --host and --req")
	}

	views, err := eng.PollPending(ctx, *hostID, 0)
	if err != nil {
		return err
	}
	var found *signer.PendingView
	for i := range views {
		if views[i].Challenge.RequestID == *reqID {
			found = &views[i]
			break
		}
	}
	if found == nil {
		return fmt.Errorf("request %s not found among pending challenges on %s", *reqID, *hostID)
	}
	printPendingView(stdout, *found)
	if err := eng.Approve(ctx, *hostID, *reqID); err != nil {
		return err
	}
	fmt.Fprintf(stdout, "Approved request %s\n", *reqID)
	return nil
}

func cmdReject(ctx context.Context, eng *signer.Engine, args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("reject", flag.ContinueOnError)
	fs.SetOutput(stderr)
	hostID := fs.String("host", "", "paired host ID")
	reqID := fs.String("req", "", "request ID")
	reason := fs.String("reason", "rejected by user", "rejection reason")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *hostID == "" || *reqID == "" {
		return errors.New("reject requires --host and --req")
	}
	if err := eng.Reject(ctx, *hostID, *reqID, *reason); err != nil {
		return err
	}
	fmt.Fprintf(stdout, "Rejected request %s\n", *reqID)
	return nil
}

func cmdWatch(ctx context.Context, eng *signer.Engine, args []string, stdin io.Reader, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("watch", flag.ContinueOnError)
	fs.SetOutput(stderr)
	hostID := fs.String("host", "", "paired host ID")
	autoApprove := fs.Bool("auto-approve", false, "automatically approve all incoming requests")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *hostID == "" {
		return errors.New("watch requires --host")
	}

	reader := bufio.NewReader(stdin)
	fmt.Fprintf(stdout, "Watching %s for signing requests (Ctrl+C to stop)...\n", *hostID)
	for {
		if err := ctx.Err(); err != nil {
			return nil
		}
		views, err := eng.PollPending(ctx, *hostID, 20)
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			fmt.Fprintf(stderr, "poll error: %v\n", err)
			select {
			case <-ctx.Done():
				return nil
			case <-time.After(time.Second):
			}
			continue
		}
		for _, v := range views {
			printPendingView(stdout, v)
			reqID := v.Challenge.RequestID
			if *autoApprove {
				if err := eng.Approve(ctx, *hostID, reqID); err != nil {
					fmt.Fprintf(stderr, "approve %s error: %v\n", reqID, err)
				} else {
					fmt.Fprintf(stdout, "Auto-approved %s\n", reqID)
				}
				continue
			}

			fmt.Fprintf(stdout, "Decision for %s [a]pprove / [r]eject / [s]kip: ", reqID)
			line, readErr := reader.ReadString('\n')
			if readErr != nil && !errors.Is(readErr, io.EOF) {
				return readErr
			}
			switch strings.ToLower(strings.TrimSpace(line)) {
			case "a", "approve", "y", "yes":
				if err := eng.Approve(ctx, *hostID, reqID); err != nil {
					fmt.Fprintf(stderr, "approve %s error: %v\n", reqID, err)
				} else {
					fmt.Fprintf(stdout, "Approved %s\n", reqID)
				}
			case "r", "reject", "n", "no":
				if err := eng.Reject(ctx, *hostID, reqID, "rejected in pocket-signer-sim watch"); err != nil {
					fmt.Fprintf(stderr, "reject %s error: %v\n", reqID, err)
				} else {
					fmt.Fprintf(stdout, "Rejected %s\n", reqID)
				}
			default:
				fmt.Fprintf(stdout, "Skipped %s\n", reqID)
			}
			if errors.Is(readErr, io.EOF) {
				return nil
			}
		}
	}
}

func printPendingView(w io.Writer, v signer.PendingView) {
	fmt.Fprintf(w, "--- Request %s ---\n", v.Challenge.RequestID)
	fmt.Fprintf(w, "  title:          %s\n", v.Summary.Title)
	fmt.Fprintf(w, "  kind:           %s\n", v.Summary.Kind)
	if v.KeyID != "" || v.KeyLabel != "" {
		fmt.Fprintf(w, "  key:            %s (%s)\n", v.KeyLabel, v.KeyID)
	}
	fmt.Fprintf(w, "  key_fp:         %s\n", v.Challenge.KeyFingerprint)
	fmt.Fprintf(w, "  algorithm:      %s\n", v.Challenge.Algorithm)
	if v.Summary.HighRisk {
		fmt.Fprintln(w, "  risk:           HIGH RISK")
	}
	for _, warn := range v.Summary.Warnings {
		fmt.Fprintf(w, "  warning:        %s\n", warn)
	}
	for _, f := range v.Summary.Fields {
		fmt.Fprintf(w, "  %s: %s\n", f.Label, f.Value)
	}
	fmt.Fprintf(w, "  payload_sha256: %s (%d bytes)\n", v.Summary.PayloadSHA256, v.Summary.PayloadBytes)
	fmt.Fprintf(w, "  expires_at:     %s\n", v.Challenge.ExpiresAt.UTC().Format(time.RFC3339))
}

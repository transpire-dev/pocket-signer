// Copyright 2027 Gavin Carothers
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"tailscale.com/types/key"

	"github.com/transpire-dev/pocket-signer/internal/agent"
	"github.com/transpire-dev/pocket-signer/internal/push"
	"github.com/transpire-dev/pocket-signer/internal/state"
	"github.com/transpire-dev/pocket-signer/internal/transport"
)

func cmdAgent(defaultDir string, args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("agent", flag.ContinueOnError)
	fs.SetOutput(stderr)
	configDir := fs.String("config-dir", defaultDir, "config/state directory")
	socketPath := fs.String("socket", "", "override SSH agent Unix socket path")
	ctrlSocket := fs.String("control-socket", "", "override control Unix socket path")
	upstreamAgent := fs.String("upstream-agent", "", "proxy another SSH agent at PATH (persisted; default: original SSH_AUTH_SOCK)")
	derpMapURL := fs.String("derp-map-url", "", "optional custom DERP map URL for tailcat")
	hostName := fs.String("host-name", "", "display name advertised during pairing")
	if err := fs.Parse(args); err != nil {
		return err
	}

	if err := transport.RefuseDebugAddr(); err != nil {
		return err
	}

	store, err := state.Open(*configDir)
	if err != nil {
		return err
	}
	cfg, err := store.LoadConfig()
	if err != nil {
		return err
	}

	configChanged := false
	if *socketPath != "" && cfg.SocketPath != *socketPath {
		cfg.SocketPath = *socketPath
		configChanged = true
	}
	if *ctrlSocket != "" && cfg.ControlSocketPath != *ctrlSocket {
		cfg.ControlSocketPath = *ctrlSocket
		configChanged = true
	}
	if *derpMapURL != "" && cfg.DERPMapURL != *derpMapURL {
		cfg.DERPMapURL = *derpMapURL
		configChanged = true
	}
	if *upstreamAgent != "" && cfg.UpstreamAgentPath != *upstreamAgent {
		cfg.UpstreamAgentPath = *upstreamAgent
		configChanged = true
	}
	if configChanged {
		if err := store.SaveConfig(cfg); err != nil {
			return err
		}
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	upstreamAgentPath := resolveUpstreamAgent(cfg.UpstreamAgentPath, os.Getenv("SSH_AUTH_SOCK"), cfg.SocketPath)

	serverKeyPath := filepath.Join(*configDir, "server-key.json")
	serverID, err := transport.LoadOrCreateServerKey(ctx, serverKeyPath, cfg.DERPMapURL)
	if err != nil {
		return err
	}

	var signingAddr atomic.Value
	redactedLogf := func(format string, a ...any) {
		addr, _ := signingAddr.Load().(string)
		msg := transport.Redact(fmt.Sprintf(format, a...), addr)
		fmt.Fprintln(stderr, msg)
	}

	daemon, err := agent.NewDaemon(agent.DaemonConfig{
		Store: store,
		ListenSigning: func(lctx context.Context, allowed []key.NodePublic, onConn func(*transport.PeerConn)) (transport.Listener, error) {
			l, err := transport.ListenTailcat(lctx, transport.ServerConfig{
				Identity:   serverID,
				DERPMapURL: cfg.DERPMapURL,
				LogOut:     stderr,
			}, allowed, onConn)
			if err == nil {
				signingAddr.Store(l.Addr())
			}
			return l, err
		},
		ListenPairing: func(lctx context.Context, onConn func(*transport.PeerConn)) (transport.Listener, error) {
			return transport.ListenTailcatPairing(lctx, cfg.DERPMapURL, onConn)
		},
		PushFactory:       push.ForDevice,
		SignTimeout:       time.Duration(cfg.SignTimeoutSeconds) * time.Second,
		Logf:              redactedLogf,
		HostID:            deriveHostID(serverID.Private.Public()),
		HostName:          *hostName,
		UpstreamAgentPath: upstreamAgentPath,
	})
	if err != nil {
		return err
	}

	if err := daemon.Start(ctx); err != nil {
		return err
	}
	if addr := daemon.SigningAddr(); addr != "" {
		signingAddr.Store(addr)
	}

	fmt.Fprintf(stdout, "Pocket Signer agent listening\nSSH_AUTH_SOCK=%s\n", daemon.AgentSocketPath())

	<-ctx.Done()
	return daemon.Close()
}

func resolveUpstreamAgent(configuredPath, envPath, agentSocket string) string {
	if configured := strings.TrimSpace(configuredPath); configured != "" {
		return configured
	}
	envPath = strings.TrimSpace(envPath)
	if envPath == "" || agent.SameSocketPath(envPath, agentSocket) {
		return ""
	}
	return envPath
}

func deriveHostID(pub key.NodePublic) string {
	raw := pub.Raw32()
	sum := sha256.Sum256(raw[:])
	return "host-" + hex.EncodeToString(sum[:8])
}

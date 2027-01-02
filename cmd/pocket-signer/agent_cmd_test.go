// Copyright 2027 Gavin Carothers
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/tailscale/tailcat"
	"tailscale.com/tailcfg"
	"tailscale.com/types/key"

	"github.com/transpire-dev/pocket-signer/internal/transport"
)

func TestDeriveHostIDPersistentAcrossServerKeyReloads(t *testing.T) {
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "server-key.json")

	orig := transport.ServerIdentity{
		Private:      key.NewNode(),
		PresharedKey: tailcat.NewPresharedKey(),
		Region: &tailcfg.DERPRegion{
			RegionID:   1,
			RegionCode: "nyc",
			RegionName: "New York City",
		},
	}
	raw, err := json.MarshalIndent(orig, "", "  ")
	if err != nil {
		t.Fatalf("marshal server identity: %v", err)
	}
	if err := os.WriteFile(keyPath, raw, 0o600); err != nil {
		t.Fatalf("write server-key.json: %v", err)
	}

	ctx := context.Background()
	id1, err := transport.LoadOrCreateServerKey(ctx, keyPath, "")
	if err != nil {
		t.Fatalf("LoadOrCreateServerKey 1: %v", err)
	}
	id2, err := transport.LoadOrCreateServerKey(ctx, keyPath, "")
	if err != nil {
		t.Fatalf("LoadOrCreateServerKey 2: %v", err)
	}

	hostID1 := deriveHostID(id1.Private.Public())
	hostID2 := deriveHostID(id2.Private.Public())
	if hostID1 != hostID2 {
		t.Fatalf("deriveHostID not stable across reloads: %q != %q", hostID1, hostID2)
	}
	if !strings.HasPrefix(hostID1, "host-") || len(hostID1) != len("host-")+16 {
		t.Fatalf("unexpected HostID format: %q", hostID1)
	}

	otherHostID := deriveHostID(key.NewNode().Public())
	if otherHostID == hostID1 {
		t.Fatalf("distinct server keys collided on HostID %q", hostID1)
	}
}

func TestResolveUpstreamAgentPrefersConfigThenAmbientEnv(t *testing.T) {
	for _, tc := range []struct {
		name       string
		configured string
		env        string
		agentSock  string
		want       string
	}{
		{name: "configured", configured: "/tmp/configured.sock", env: "/tmp/env.sock", agentSock: "/tmp/pocket.sock", want: "/tmp/configured.sock"},
		{name: "ambient_env", env: "/tmp/env.sock", agentSock: "/tmp/pocket.sock", want: "/tmp/env.sock"},
		{name: "skip_self_env", env: "/tmp/pocket.sock", agentSock: "/tmp/pocket.sock", want: ""},
		{name: "none", agentSock: "/tmp/pocket.sock", want: ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := resolveUpstreamAgent(tc.configured, tc.env, tc.agentSock)
			if got != tc.want {
				t.Fatalf("resolveUpstreamAgent = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestResolveAgentSocketPrefersLocalSocketOverAmbientEnv(t *testing.T) {
	dir := t.TempDir()
	localSock := filepath.Join(dir, "agent.sock")
	if err := os.WriteFile(localSock, nil, 0o600); err != nil {
		t.Fatalf("create placeholder agent.sock: %v", err)
	}
	t.Setenv("SSH_AUTH_SOCK", "/tmp/secretive-ambient.sock")

	got, err := resolveAgentSocket(dir, "")
	if err != nil {
		t.Fatalf("resolveAgentSocket: %v", err)
	}
	if got != localSock {
		t.Fatalf("resolveAgentSocket = %q, want local %q (not ambient SSH_AUTH_SOCK)", got, localSock)
	}

	// Without local agent.sock or config.json, ambient SSH_AUTH_SOCK is still used.
	emptyDir := t.TempDir()
	gotEnv, err := resolveAgentSocket(emptyDir, "")
	if err != nil {
		t.Fatalf("resolveAgentSocket(emptyDir): %v", err)
	}
	if gotEnv != "/tmp/secretive-ambient.sock" {
		t.Fatalf("resolveAgentSocket(emptyDir) = %q, want ambient SSH_AUTH_SOCK", gotEnv)
	}
}

func TestVersionCommandAndFlag(t *testing.T) {
	for _, args := range [][]string{
		{"version"},
		{"--version"},
		{"-version"},
		{"--config-dir", "/tmp", "--version"},
		{"--config-dir", "/tmp", "version"},
	} {
		var stdout, stderr bytes.Buffer
		code := run(args, &stdout, &stderr)
		if code != 0 {
			t.Fatalf("run(%v) exit code = %d, want 0 (stderr=%q)", args, code, stderr.String())
		}
		if stderr.Len() != 0 {
			t.Fatalf("run(%v) unexpected stderr: %q", args, stderr.String())
		}
		got := strings.TrimSpace(stdout.String())
		if !strings.HasPrefix(got, "pocket-signer ") || len(strings.Fields(got)) < 2 {
			t.Fatalf("run(%v) stdout = %q, want 'pocket-signer <version>'", args, got)
		}
	}

	orig := version
	t.Cleanup(func() { version = orig })

	version = "v0.1.0"
	for _, args := range [][]string{{"version"}, {"--version"}} {
		var stdout, stderr bytes.Buffer
		if code := run(args, &stdout, &stderr); code != 0 {
			t.Fatalf("run(%v) exit code = %d, want 0 (stderr=%q)", args, code, stderr.String())
		}
		if stderr.Len() != 0 {
			t.Fatalf("run(%v) unexpected stderr: %q", args, stderr.String())
		}
		if got := strings.TrimSpace(stdout.String()); got != "pocket-signer v0.1.0" {
			t.Fatalf("run(%v) stdout = %q, want %q", args, got, "pocket-signer v0.1.0")
		}
	}

	// Empty or whitespace version falls back cleanly.
	version = "   "
	{
		var stdout, stderr bytes.Buffer
		if code := run([]string{"version"}, &stdout, &stderr); code != 0 {
			t.Fatalf("run([version]) with blank version exit code = %d, want 0", code)
		}
		got := strings.TrimSpace(stdout.String())
		if !strings.HasPrefix(got, "pocket-signer ") || len(strings.Fields(got)) < 2 {
			t.Fatalf("run([version]) with blank version stdout = %q, want non-empty fallback", got)
		}
	}

	// version --help exits 0 with help output.
	{
		var stdout, stderr bytes.Buffer
		if code := run([]string{"version", "--help"}, &stdout, &stderr); code != 0 {
			t.Fatalf("run([version --help]) exit code = %d, want 0", code)
		}
		if !strings.Contains(stderr.String(), "Usage:") {
			t.Fatalf("run([version --help]) stderr = %q, want Usage text", stderr.String())
		}
	}

	// Unexpected arguments or unknown flags must be rejected.
	for _, badArgs := range [][]string{
		{"version", "extra"},
		{"version", "--bogus"},
		{"--version", "extra"},
		{"--version", "agent"},
	} {
		var stdout, stderr bytes.Buffer
		code := run(badArgs, &stdout, &stderr)
		if code == 0 {
			t.Fatalf("run(%v) succeeded (stdout=%q), want non-zero exit", badArgs, stdout.String())
		}
		if stderr.Len() == 0 {
			t.Fatalf("run(%v) wrote nothing to stderr, want error message", badArgs)
		}
	}
}

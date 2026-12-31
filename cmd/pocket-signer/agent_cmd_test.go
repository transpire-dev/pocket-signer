// Copyright 2027 Gavin Carothers
// SPDX-License-Identifier: Apache-2.0

package main

import (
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

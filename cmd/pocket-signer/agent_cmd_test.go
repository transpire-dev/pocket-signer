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

	"pocketsigner.org/internal/transport"
)

func TestDeriveMacIDPersistentAcrossServerKeyReloads(t *testing.T) {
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

	macID1 := deriveMacID(id1.Private.Public())
	macID2 := deriveMacID(id2.Private.Public())
	if macID1 != macID2 {
		t.Fatalf("deriveMacID not stable across reloads: %q != %q", macID1, macID2)
	}
	if !strings.HasPrefix(macID1, "mac-") || len(macID1) != len("mac-")+16 {
		t.Fatalf("unexpected MacID format: %q", macID1)
	}

	otherMacID := deriveMacID(key.NewNode().Public())
	if otherMacID == macID1 {
		t.Fatalf("distinct server keys collided on MacID %q", macID1)
	}
}

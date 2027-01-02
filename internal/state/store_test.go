// Copyright 2027 Gavin Carothers
// SPDX-License-Identifier: Apache-2.0

package state

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/transpire-dev/pocket-signer/internal/protocol"
	"tailscale.com/types/key"
)

func testNodePublic(t *testing.T) key.NodePublic {
	t.Helper()
	return key.NewNode().Public()
}

func testDevice(id, name string, pub key.NodePublic, keyBlob []byte, fp string) Device {
	return Device{
		ID:         id,
		Name:       name,
		NodePublic: pub,
		Keys: []protocol.PublicKeyInfo{
			{
				ID:            "key-" + id,
				Label:         "iPhone key " + id,
				Algorithm:     "ssh-ed25519",
				PublicKeyBlob: keyBlob,
				Fingerprint:   fp,
			},
		},
		Push: DevicePushConfig{
			Mode: PushNone,
		},
	}
}

func TestOpenCreates0700DirAndDefaults(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "pocket-signer")
	s, err := Open(dir)
	if err != nil {
		t.Fatalf("Open(%q) failed: %v", dir, err)
	}

	info, err := os.Stat(dir)
	if err != nil {
		t.Fatalf("Stat(%q) failed: %v", dir, err)
	}
	if got := info.Mode().Perm(); got != 0o700 {
		t.Fatalf("dir perm = %04o, want 0700", got)
	}

	cfg, err := s.LoadConfig()
	if err != nil {
		t.Fatalf("LoadConfig failed: %v", err)
	}
	if cfg.Mode != ModeDailyCert {
		t.Errorf("default Mode = %q, want %q", cfg.Mode, ModeDailyCert)
	}
	if cfg.SignTimeoutSeconds != 90 {
		t.Errorf("default SignTimeoutSeconds = %d, want 90", cfg.SignTimeoutSeconds)
	}
	if want := filepath.Join(dir, "agent.sock"); cfg.SocketPath != want {
		t.Errorf("default SocketPath = %q, want %q", cfg.SocketPath, want)
	}
	if want := filepath.Join(dir, "control.sock"); cfg.ControlSocketPath != want {
		t.Errorf("default ControlSocketPath = %q, want %q", cfg.ControlSocketPath, want)
	}

	devs, err := s.ListDevices()
	if err != nil {
		t.Fatalf("ListDevices failed: %v", err)
	}
	if len(devs) != 0 {
		t.Fatalf("ListDevices len = %d, want 0", len(devs))
	}
}

func TestOpenRejectsInsecureDirPermissions(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "loose-dir")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}

	if _, err := Open(dir); err == nil {
		t.Fatalf("Open(%q) succeeded with 0755 dir, want error", dir)
	} else if !errors.Is(err, ErrInsecurePermissions) {
		t.Fatalf("Open error = %v, want ErrInsecurePermissions", err)
	}
}

func TestSaveAndLoadConfigCreates0600File(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state")
	s, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}

	want := Config{
		Mode:               ModePerConnection,
		SignTimeoutSeconds: 45,
		SocketPath:         filepath.Join(dir, "custom-agent.sock"),
		ControlSocketPath:  filepath.Join(dir, "custom-control.sock"),
		UpstreamAgentPath:  filepath.Join(dir, "upstream.sock"),
		DERPMapURL:         "https://derp.example/map.json",
		APNs: APNsConfig{
			TeamID:   "TEAM123456",
			KeyID:    "KEY1234567",
			KeyPath:  "/path/to/AuthKey.p8",
			BundleID: "org.pocketsigner.ios",
			Sandbox:  true,
		},
	}
	if err := s.SaveConfig(want); err != nil {
		t.Fatalf("SaveConfig failed: %v", err)
	}

	cfgPath := filepath.Join(dir, "config.json")
	info, err := os.Stat(cfgPath)
	if err != nil {
		t.Fatalf("Stat(%q) failed: %v", cfgPath, err)
	}
	if got := info.Mode().Perm(); got != 0o600 {
		t.Fatalf("config.json perm = %04o, want 0600", got)
	}

	got, err := s.LoadConfig()
	if err != nil {
		t.Fatalf("LoadConfig failed: %v", err)
	}
	if got != want {
		t.Fatalf("LoadConfig = %+v, want %+v", got, want)
	}
}

func TestSaveConfigRejectsInvalidModeAndTimeout(t *testing.T) {
	s, err := Open(filepath.Join(t.TempDir(), "state"))
	if err != nil {
		t.Fatal(err)
	}
	if err := s.SaveConfig(Config{Mode: "invalid_mode"}); err == nil {
		t.Fatal("SaveConfig accepted invalid mode")
	}
	if err := s.SaveConfig(Config{Mode: ModeDailyCert, SignTimeoutSeconds: -5}); err == nil {
		t.Fatal("SaveConfig accepted negative SignTimeoutSeconds")
	}
}

func TestRejects0644ConfigAndDevicesFiles(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state")
	s, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}

	cfgPath := filepath.Join(dir, "config.json")
	rawCfg, _ := json.Marshal(Config{Mode: ModeDailyCert, SignTimeoutSeconds: 90})
	if err := os.WriteFile(cfgPath, rawCfg, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(cfgPath, 0o644); err != nil {
		t.Fatal(err)
	}

	if _, err := s.LoadConfig(); err == nil {
		t.Fatal("LoadConfig succeeded on 0644 config.json, want error")
	} else if !errors.Is(err, ErrInsecurePermissions) {
		t.Fatalf("LoadConfig error = %v, want ErrInsecurePermissions", err)
	}
	if _, err := Open(dir); err == nil {
		t.Fatal("Open succeeded on 0644 config.json, want error")
	}

	if err := os.Remove(cfgPath); err != nil {
		t.Fatal(err)
	}

	devPath := filepath.Join(dir, "devices.json")
	if err := os.WriteFile(devPath, []byte("[]\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(devPath, 0o644); err != nil {
		t.Fatal(err)
	}

	if _, err := s.ListDevices(); err == nil {
		t.Fatal("ListDevices succeeded on 0644 devices.json, want error")
	} else if !errors.Is(err, ErrInsecurePermissions) {
		t.Fatalf("ListDevices error = %v, want ErrInsecurePermissions", err)
	}
	if _, err := s.ActiveDevices(); err == nil {
		t.Fatal("ActiveDevices succeeded on 0644 devices.json, want error")
	}
	if _, err := Open(dir); err == nil {
		t.Fatal("Open succeeded on 0644 devices.json, want error")
	}
	if _, _, ok := s.FindKeyOwner([]byte("abc")); ok {
		t.Fatal("FindKeyOwner returned true on 0644 devices.json")
	}
}

func TestDeviceLifecycleAndPermissions(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state")
	s, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}

	pub1 := testNodePublic(t)
	pub2 := testNodePublic(t)
	blob1 := []byte("ssh-ed25519-blob-1")
	blob2 := []byte("ssh-ed25519-blob-2")

	d1 := testDevice("dev-1", "Gavin iPhone", pub1, blob1, "SHA256:one")
	d2 := testDevice("dev-2", "Backup iPhone", pub2, blob2, "SHA256:two")

	if err := s.UpsertDevice(d1); err != nil {
		t.Fatalf("UpsertDevice d1: %v", err)
	}
	if err := s.UpsertDevice(d2); err != nil {
		t.Fatalf("UpsertDevice d2: %v", err)
	}

	devPath := filepath.Join(dir, "devices.json")
	info, err := os.Stat(devPath)
	if err != nil {
		t.Fatal(err)
	}
	if got := info.Mode().Perm(); got != 0o600 {
		t.Fatalf("devices.json perm = %04o, want 0600", got)
	}

	// Verify upsert replaces existing device with same ID.
	d1Updated := d1
	d1Updated.Name = "Gavin iPhone Pro"
	if err := s.UpsertDevice(d1Updated); err != nil {
		t.Fatalf("UpsertDevice update: %v", err)
	}

	all, err := s.ListDevices()
	if err != nil {
		t.Fatal(err)
	}
	if len(all) != 2 {
		t.Fatalf("ListDevices len = %d, want 2", len(all))
	}
	if all[0].Name != "Gavin iPhone Pro" {
		t.Errorf("updated name = %q, want %q", all[0].Name, "Gavin iPhone Pro")
	}
	if all[0].EnrolledAt.IsZero() {
		t.Error("expected EnrolledAt to be populated")
	}
	if all[0].Push.Mode != PushNone {
		t.Errorf("default Push.Mode = %q, want %q", all[0].Push.Mode, PushNone)
	}

	// FindKeyOwner finds active device.
	owner, ki, ok := s.FindKeyOwner(blob1)
	if !ok {
		t.Fatal("FindKeyOwner(blob1) returned false")
	}
	if owner.ID != "dev-1" || !bytes.Equal(ki.PublicKeyBlob, blob1) {
		t.Fatalf("FindKeyOwner(blob1) = (%+v, %+v)", owner, ki)
	}
	if _, _, ok := s.FindKeyOwner([]byte("unknown")); ok {
		t.Fatal("FindKeyOwner(unknown) returned true")
	}

	// Revoke d1.
	if err := s.RevokeDevice("dev-1"); err != nil {
		t.Fatalf("RevokeDevice: %v", err)
	}
	if err := s.RevokeDevice("does-not-exist"); !errors.Is(err, ErrDeviceNotFound) {
		t.Fatalf("RevokeDevice missing err = %v, want ErrDeviceNotFound", err)
	}

	all, err = s.ListDevices()
	if err != nil {
		t.Fatal(err)
	}
	if len(all) != 2 {
		t.Fatalf("ListDevices after revoke len = %d, want 2", len(all))
	}
	if all[0].RevokedAt == nil {
		t.Fatal("expected dev-1 RevokedAt to be set")
	}

	active, err := s.ActiveDevices()
	if err != nil {
		t.Fatal(err)
	}
	if len(active) != 1 || active[0].ID != "dev-2" {
		t.Fatalf("ActiveDevices = %+v, want only dev-2", active)
	}

	// FindKeyOwner must ignore revoked device.
	if _, _, ok := s.FindKeyOwner(blob1); ok {
		t.Fatal("FindKeyOwner returned true for revoked device key")
	}
	if owner, _, ok := s.FindKeyOwner(blob2); !ok || owner.ID != "dev-2" {
		t.Fatalf("FindKeyOwner(blob2) = (%+v, %v), want dev-2", owner, ok)
	}
}

func TestUpdateDeviceKeysAndPush(t *testing.T) {
	s, err := Open(filepath.Join(t.TempDir(), "state"))
	if err != nil {
		t.Fatal(err)
	}

	pub := testNodePublic(t)
	d := testDevice("dev-1", "iPhone", pub, []byte("old-blob"), "SHA256:old")
	d.Push = DevicePushConfig{
		Mode:            PushAPNs,
		APNsDeviceToken: "initial-token",
	}
	if err := s.UpsertDevice(d); err != nil {
		t.Fatal(err)
	}

	newKeys := []protocol.PublicKeyInfo{
		{
			ID:            "new-k1",
			Label:         "Rotated",
			Algorithm:     "ssh-ed25519",
			PublicKeyBlob: []byte("new-blob"),
			Fingerprint:   "SHA256:new",
		},
	}

	// Empty apnsToken must preserve existing token.
	if err := s.UpdateDeviceKeys(pub, newKeys, ""); err != nil {
		t.Fatalf("UpdateDeviceKeys empty token: %v", err)
	}
	devs, err := s.ListDevices()
	if err != nil {
		t.Fatal(err)
	}
	if devs[0].Push.APNsDeviceToken != "initial-token" {
		t.Fatalf("APNsDeviceToken = %q, want initial-token", devs[0].Push.APNsDeviceToken)
	}
	if _, _, ok := s.FindKeyOwner([]byte("old-blob")); ok {
		t.Fatal("old key blob still matched after UpdateDeviceKeys")
	}
	if _, ki, ok := s.FindKeyOwner([]byte("new-blob")); !ok || ki.ID != "new-k1" {
		t.Fatalf("new key blob lookup = (%+v, %v), want new-k1", ki, ok)
	}

	// Non-empty apnsToken replaces token.
	if err := s.UpdateDeviceKeys(pub, newKeys, "updated-token"); err != nil {
		t.Fatalf("UpdateDeviceKeys updated token: %v", err)
	}
	devs, err = s.ListDevices()
	if err != nil {
		t.Fatal(err)
	}
	if devs[0].Push.APNsDeviceToken != "updated-token" {
		t.Fatalf("APNsDeviceToken = %q, want updated-token", devs[0].Push.APNsDeviceToken)
	}

	// UpdateDevicePush updates push config.
	wantPush := DevicePushConfig{
		Mode:      PushNtfy,
		NtfyURL:   "https://ntfy.example/topic",
		NtfyToken: "tk_secret",
	}
	if err := s.UpdateDevicePush("dev-1", wantPush); err != nil {
		t.Fatalf("UpdateDevicePush: %v", err)
	}
	devs, err = s.ListDevices()
	if err != nil {
		t.Fatal(err)
	}
	if devs[0].Push != wantPush {
		t.Fatalf("Push = %+v, want %+v", devs[0].Push, wantPush)
	}

	// Reject invalid push mode.
	if err := s.UpdateDevicePush("dev-1", DevicePushConfig{Mode: "carrier_pigeon"}); err == nil {
		t.Fatal("UpdateDevicePush accepted invalid mode")
	}

	// Missing device returns ErrDeviceNotFound.
	if err := s.UpdateDeviceKeys(testNodePublic(t), newKeys, ""); !errors.Is(err, ErrDeviceNotFound) {
		t.Fatalf("UpdateDeviceKeys unknown err = %v, want ErrDeviceNotFound", err)
	}
	if err := s.UpdateDevicePush("missing", wantPush); !errors.Is(err, ErrDeviceNotFound) {
		t.Fatalf("UpdateDevicePush unknown err = %v, want ErrDeviceNotFound", err)
	}

	// Revoked device rejects key updates and push updates.
	if err := s.RevokeDevice("dev-1"); err != nil {
		t.Fatal(err)
	}
	if err := s.UpdateDeviceKeys(pub, newKeys, "tok"); !errors.Is(err, ErrDeviceRevoked) {
		t.Fatalf("UpdateDeviceKeys revoked err = %v, want ErrDeviceRevoked", err)
	}
	if err := s.UpdateDevicePush("dev-1", wantPush); !errors.Is(err, ErrDeviceRevoked) {
		t.Fatalf("UpdateDevicePush revoked err = %v, want ErrDeviceRevoked", err)
	}
}

func TestStoreConcurrentAccess(t *testing.T) {
	s, err := Open(filepath.Join(t.TempDir(), "state"))
	if err != nil {
		t.Fatal(err)
	}

	var wg sync.WaitGroup
	for i := range 10 {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			id := "dev-" + string(rune('a'+i))
			pub := key.NewNode().Public()
			dev := Device{
				ID:         id,
				Name:       id,
				NodePublic: pub,
				Keys: []protocol.PublicKeyInfo{
					{ID: "k", Label: "k", Algorithm: "ssh-ed25519", PublicKeyBlob: []byte(id), Fingerprint: "SHA256:" + id},
				},
				EnrolledAt: time.Now().UTC(),
			}
			if err := s.UpsertDevice(dev); err != nil {
				t.Errorf("UpsertDevice(%s): %v", id, err)
			}
			if _, err := s.ActiveDevices(); err != nil {
				t.Errorf("ActiveDevices: %v", err)
			}
			_, _, _ = s.FindKeyOwner([]byte(id))
		}(i)
	}
	wg.Wait()

	devs, err := s.ListDevices()
	if err != nil {
		t.Fatal(err)
	}
	if len(devs) != 10 {
		t.Fatalf("ListDevices len = %d, want 10", len(devs))
	}
}

func TestStoreRejectsCrossDeviceKeyHijacking(t *testing.T) {
	s, err := Open(filepath.Join(t.TempDir(), "state"))
	if err != nil {
		t.Fatal(err)
	}

	pubA := testNodePublic(t)
	pubB := testNodePublic(t)
	blobA := []byte("ssh-ed25519-blob-a")
	blobB := []byte("ssh-ed25519-blob-b")

	devA := testDevice("dev-a", "Phone A", pubA, blobA, "SHA256:a")
	devB := testDevice("dev-b", "Phone B", pubB, blobB, "SHA256:b")

	if err := s.UpsertDevice(devA); err != nil {
		t.Fatalf("UpsertDevice devA: %v", err)
	}

	// 1. UpsertDevice for a different active device claiming devA's key must fail.
	hijackDev := testDevice("dev-hijack", "Hijack", testNodePublic(t), blobA, "SHA256:a")
	if err := s.UpsertDevice(hijackDev); !errors.Is(err, ErrKeyAlreadyRegistered) {
		t.Fatalf("UpsertDevice(hijack) err = %v, want ErrKeyAlreadyRegistered", err)
	}
	devs, err := s.ListDevices()
	if err != nil || len(devs) != 1 {
		t.Fatalf("ListDevices after rejected hijack = %d, %v; want 1", len(devs), err)
	}

	// 2. Re-upserting devA with its own key must still succeed.
	devA.Name = "Phone A Renamed"
	if err := s.UpsertDevice(devA); err != nil {
		t.Fatalf("UpsertDevice(devA self update): %v", err)
	}

	// 3. Register devB with its own key, then attempt UpdateDeviceKeys claiming devA's key.
	if err := s.UpsertDevice(devB); err != nil {
		t.Fatalf("UpsertDevice(devB): %v", err)
	}
	err = s.UpdateDeviceKeys(pubB, []protocol.PublicKeyInfo{
		{ID: "stolen", Label: "stolen", Algorithm: "ssh-ed25519", PublicKeyBlob: blobA, Fingerprint: "SHA256:a"},
	}, "")
	if !errors.Is(err, ErrKeyAlreadyRegistered) {
		t.Fatalf("UpdateDeviceKeys(hijack) err = %v, want ErrKeyAlreadyRegistered", err)
	}
	owner, _, ok := s.FindKeyOwner(blobA)
	if !ok || owner.ID != "dev-a" {
		t.Fatalf("FindKeyOwner(blobA) = (%+v, %v), want dev-a", owner, ok)
	}

	// 4. After revoking devA, devB may legitimately register blobA.
	if err := s.RevokeDevice("dev-a"); err != nil {
		t.Fatalf("RevokeDevice(dev-a): %v", err)
	}
	if err := s.UpdateDeviceKeys(pubB, []protocol.PublicKeyInfo{
		{ID: "migrated", Label: "migrated", Algorithm: "ssh-ed25519", PublicKeyBlob: blobA, Fingerprint: "SHA256:a"},
	}, ""); err != nil {
		t.Fatalf("UpdateDeviceKeys after revoking prior owner: %v", err)
	}
	owner, _, ok = s.FindKeyOwner(blobA)
	if !ok || owner.ID != "dev-b" {
		t.Fatalf("FindKeyOwner(blobA) after migration = (%+v, %v), want dev-b", owner, ok)
	}
}

func TestStoreUpsertWithPrevAndRestoreDevice(t *testing.T) {
	s, err := Open(filepath.Join(t.TempDir(), "state"))
	if err != nil {
		t.Fatal(err)
	}

	pub1 := testNodePublic(t)
	d1 := testDevice("dev-1", "Original", pub1, []byte("blob-1"), "SHA256:1")

	prev, err := s.UpsertDeviceWithPrev(d1)
	if err != nil {
		t.Fatalf("UpsertDeviceWithPrev new: %v", err)
	}
	if prev != nil {
		t.Fatalf("expected nil prev for new device, got %+v", prev)
	}

	// Roll back newly inserted device -> removed completely.
	if err := s.RestoreDevice("dev-1", prev); err != nil {
		t.Fatalf("RestoreDevice(nil): %v", err)
	}
	devs, err := s.ListDevices()
	if err != nil || len(devs) != 0 {
		t.Fatalf("ListDevices after rollback = %d, %v; want 0", len(devs), err)
	}

	// Insert, then overwrite, then roll back to previous snapshot.
	if err := s.UpsertDevice(d1); err != nil {
		t.Fatalf("UpsertDevice d1: %v", err)
	}
	d1New := d1
	d1New.Name = "Overwritten"
	prev, err = s.UpsertDeviceWithPrev(d1New)
	if err != nil {
		t.Fatalf("UpsertDeviceWithPrev update: %v", err)
	}
	if prev == nil || prev.Name != "Original" {
		t.Fatalf("unexpected prev snapshot: %+v", prev)
	}
	if err := s.RestoreDevice("dev-1", prev); err != nil {
		t.Fatalf("RestoreDevice(prev): %v", err)
	}
	devs, err = s.ListDevices()
	if err != nil || len(devs) != 1 || devs[0].Name != "Original" {
		t.Fatalf("ListDevices after restore = %+v, %v; want Original", devs, err)
	}
}

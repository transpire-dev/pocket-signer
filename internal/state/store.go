// Copyright 2027 Gavin Carothers
// SPDX-License-Identifier: Apache-2.0

package state

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"
	"syscall"
	"time"

	"github.com/transpire-dev/pocket-signer/internal/protocol"
	"tailscale.com/types/key"
)

// PushMode selects how the Mac agent wakes a paired iPhone.
type PushMode string

const (
	PushNone    PushMode = "none"
	PushNtfy    PushMode = "ntfy"
	PushAPNs    PushMode = "apns"
	PushWebhook PushMode = "webhook"
)

const (
	ModeDailyCert     = "daily_cert"
	ModePerConnection = "per_connection"

	DefaultSignTimeoutSeconds = 90

	configFileName  = "config.json"
	devicesFileName = "devices.json"
)

var (
	ErrInsecurePermissions  = errors.New("state: insecure permissions")
	ErrDeviceNotFound       = errors.New("state: device not found")
	ErrDeviceRevoked        = errors.New("state: device is revoked")
	ErrKeyAlreadyRegistered = errors.New("state: public key already registered to another active device")
)

// APNsConfig holds Mac-side credentials for direct Apple Push Notification service delivery.
type APNsConfig struct {
	TeamID   string `json:"team_id,omitempty"`
	KeyID    string `json:"key_id,omitempty"`
	KeyPath  string `json:"key_path,omitempty"`
	BundleID string `json:"bundle_id,omitempty"`
	Sandbox  bool   `json:"sandbox,omitempty"`
}

// Config holds persisted Mac agent settings.
type Config struct {
	Mode               string     `json:"mode"`
	SignTimeoutSeconds int        `json:"sign_timeout_seconds"`
	SocketPath         string     `json:"socket_path"`
	ControlSocketPath  string     `json:"control_socket_path"`
	UpstreamAgentPath  string     `json:"upstream_agent_path,omitempty"`
	DERPMapURL         string     `json:"derp_map_url,omitempty"`
	APNs               APNsConfig `json:"apns,omitempty"`
}

// DevicePushConfig holds per-device wake-up notification settings.
type DevicePushConfig struct {
	Mode            PushMode `json:"mode"`
	NtfyURL         string   `json:"ntfy_url,omitempty"`
	NtfyToken       string   `json:"ntfy_token,omitempty"`
	WebhookURL      string   `json:"webhook_url,omitempty"`
	WebhookToken    string   `json:"webhook_token,omitempty"`
	APNsDeviceToken string   `json:"apns_device_token,omitempty"`
}

// Device describes a paired iPhone signer persisted on disk.
type Device struct {
	ID         string                   `json:"id"`
	Name       string                   `json:"name"`
	NodePublic key.NodePublic           `json:"node_public"`
	Keys       []protocol.PublicKeyInfo `json:"keys"`
	Push       DevicePushConfig         `json:"push"`
	EnrolledAt time.Time                `json:"enrolled_at"`
	RevokedAt  *time.Time               `json:"revoked_at,omitempty"`
}

// Store persists Mac agent configuration and paired devices inside a 0700 directory
// using atomic 0600 file writes and strict permission checks on read.
type Store struct {
	dir string
	mu  sync.Mutex
}

// Open ensures dir exists with 0700 permissions and validates permissions on
// dir and any existing state files.
func Open(dir string) (*Store, error) {
	if dir == "" {
		return nil, errors.New("state: directory path must not be empty")
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("state: create %s: %w", dir, err)
	}
	info, err := os.Stat(dir)
	if err != nil {
		return nil, fmt.Errorf("state: stat %s: %w", dir, err)
	}
	if !info.IsDir() {
		return nil, fmt.Errorf("state: %s is not a directory", dir)
	}
	if perm := info.Mode().Perm(); perm&0o077 != 0 {
		return nil, fmt.Errorf("%w: %04o on %s (want 0700)", ErrInsecurePermissions, perm, dir)
	}

	s := &Store{dir: dir}
	for _, path := range []string{s.configPath(), s.devicesPath()} {
		if err := checkExistingFilePerm(path); err != nil {
			return nil, err
		}
	}
	return s, nil
}

func (s *Store) configPath() string  { return filepath.Join(s.dir, configFileName) }
func (s *Store) devicesPath() string { return filepath.Join(s.dir, devicesFileName) }

func (s *Store) defaultConfig() Config {
	return Config{
		Mode:               ModeDailyCert,
		SignTimeoutSeconds: DefaultSignTimeoutSeconds,
		SocketPath:         filepath.Join(s.dir, "agent.sock"),
		ControlSocketPath:  filepath.Join(s.dir, "control.sock"),
	}
}

func (s *Store) normalizeConfig(cfg Config) (Config, error) {
	if cfg.Mode == "" {
		cfg.Mode = ModeDailyCert
	}
	if cfg.Mode != ModeDailyCert && cfg.Mode != ModePerConnection {
		return Config{}, fmt.Errorf("state: invalid mode %q (want %q or %q)", cfg.Mode, ModeDailyCert, ModePerConnection)
	}
	if cfg.SignTimeoutSeconds == 0 {
		cfg.SignTimeoutSeconds = DefaultSignTimeoutSeconds
	}
	if cfg.SignTimeoutSeconds < 0 {
		return Config{}, fmt.Errorf("state: invalid sign_timeout_seconds %d (must be positive)", cfg.SignTimeoutSeconds)
	}
	if cfg.SocketPath == "" {
		cfg.SocketPath = filepath.Join(s.dir, "agent.sock")
	}
	if cfg.ControlSocketPath == "" {
		cfg.ControlSocketPath = filepath.Join(s.dir, "control.sock")
	}
	return cfg, nil
}

func validPushMode(m PushMode) bool {
	switch m {
	case PushNone, PushNtfy, PushAPNs, PushWebhook:
		return true
	default:
		return false
	}
}

func checkExistingFilePerm(path string) error {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return fmt.Errorf("state: open %s: %w", path, err)
	}
	defer f.Close()
	return validateFileInfo(path, f)
}

func validateFileInfo(path string, f *os.File) error {
	info, err := f.Stat()
	if err != nil {
		return fmt.Errorf("state: stat %s: %w", path, err)
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("state: %s is not a regular file", path)
	}
	if perm := info.Mode().Perm(); perm&0o077 != 0 {
		return fmt.Errorf("%w: %04o on %s (want 0600)", ErrInsecurePermissions, perm, path)
	}
	return nil
}

func readSecureFile(path string) ([]byte, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	// Stat the open descriptor to avoid a TOCTOU race between permission check and read.
	if err := validateFileInfo(path, f); err != nil {
		return nil, err
	}
	data, err := io.ReadAll(f)
	if err != nil {
		return nil, fmt.Errorf("state: read %s: %w", path, err)
	}
	return data, nil
}

func (s *Store) writeFileAtomic(target string, data []byte) error {
	tmp, err := os.CreateTemp(s.dir, filepath.Base(target)+".tmp-*")
	if err != nil {
		return fmt.Errorf("state: create temp file for %s: %w", target, err)
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()

	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("state: chmod %s: %w", tmpName, err)
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("state: write %s: %w", tmpName, err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("state: sync %s: %w", tmpName, err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("state: close %s: %w", tmpName, err)
	}
	if err := os.Rename(tmpName, target); err != nil {
		return fmt.Errorf("state: rename %s -> %s: %w", tmpName, target, err)
	}
	cleanup = false

	if dirFD, err := os.Open(s.dir); err == nil {
		_ = dirFD.Sync()
		_ = dirFD.Close()
	}
	return nil
}

// LoadConfig loads config.json or returns defaults if it does not yet exist.
func (s *Store) LoadConfig() (Config, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	data, err := readSecureFile(s.configPath())
	if err != nil {
		if os.IsNotExist(err) {
			return s.defaultConfig(), nil
		}
		return Config{}, err
	}
	var cfg Config
	if err := json.Unmarshal(data, &cfg); err != nil {
		return Config{}, fmt.Errorf("state: parse %s: %w", s.configPath(), err)
	}
	return s.normalizeConfig(cfg)
}

// SaveConfig validates and atomically writes config.json with 0600 permissions.
func (s *Store) SaveConfig(cfg Config) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	norm, err := s.normalizeConfig(cfg)
	if err != nil {
		return err
	}
	data, err := json.MarshalIndent(norm, "", "  ")
	if err != nil {
		return fmt.Errorf("state: encode config: %w", err)
	}
	data = append(data, '\n')
	return s.writeFileAtomic(s.configPath(), data)
}

func (s *Store) loadDevicesLocked() ([]Device, error) {
	data, err := readSecureFile(s.devicesPath())
	if err != nil {
		if os.IsNotExist(err) {
			return []Device{}, nil
		}
		return nil, err
	}
	var devs []Device
	if err := json.Unmarshal(data, &devs); err != nil {
		return nil, fmt.Errorf("state: parse %s: %w", s.devicesPath(), err)
	}
	if devs == nil {
		devs = []Device{}
	}
	return devs, nil
}

func (s *Store) saveDevicesLocked(devs []Device) error {
	data, err := json.MarshalIndent(devs, "", "  ")
	if err != nil {
		return fmt.Errorf("state: encode devices: %w", err)
	}
	data = append(data, '\n')
	return s.writeFileAtomic(s.devicesPath(), data)
}

// ListDevices returns all paired devices, including revoked ones.
func (s *Store) ListDevices() ([]Device, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.loadDevicesLocked()
}

// ActiveDevices returns all non-revoked paired devices.
func (s *Store) ActiveDevices() ([]Device, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	devs, err := s.loadDevicesLocked()
	if err != nil {
		return nil, err
	}
	active := make([]Device, 0, len(devs))
	for _, d := range devs {
		if d.RevokedAt == nil {
			active = append(active, d)
		}
	}
	return active, nil
}

func cloneDevice(d Device) Device {
	out := d
	if d.Keys != nil {
		out.Keys = make([]protocol.PublicKeyInfo, len(d.Keys))
		for i, k := range d.Keys {
			k.PublicKeyBlob = bytes.Clone(k.PublicKeyBlob)
			out.Keys[i] = k
		}
	}
	if d.RevokedAt != nil {
		t := *d.RevokedAt
		out.RevokedAt = &t
	}
	return out
}

func checkKeyConflictsLocked(devs []Device, ownerID string, keys []protocol.PublicKeyInfo) error {
	for _, d := range devs {
		if d.RevokedAt != nil || d.ID == ownerID {
			continue
		}
		for _, existing := range d.Keys {
			if len(existing.PublicKeyBlob) == 0 {
				continue
			}
			for _, candidate := range keys {
				if len(candidate.PublicKeyBlob) == 0 {
					continue
				}
				if bytes.Equal(existing.PublicKeyBlob, candidate.PublicKeyBlob) {
					return fmt.Errorf("%w: key %q is already registered to device %q", ErrKeyAlreadyRegistered, candidate.Fingerprint, d.ID)
				}
			}
		}
	}
	return nil
}

// UpsertDevice inserts a new device or replaces an existing device with the same ID.
// Active devices cannot register a public key blob already owned by a different active device.
func (s *Store) UpsertDevice(dev Device) error {
	_, err := s.UpsertDeviceWithPrev(dev)
	return err
}

// UpsertDeviceWithPrev inserts or replaces dev and returns a copy of the prior
// device record for dev.ID (or nil if dev.ID was newly added) so callers can
// roll back the change if a subsequent step fails.
func (s *Store) UpsertDeviceWithPrev(dev Device) (*Device, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if dev.ID == "" {
		return nil, errors.New("state: device ID must not be empty")
	}
	if dev.EnrolledAt.IsZero() {
		dev.EnrolledAt = time.Now().UTC()
	}
	if dev.Push.Mode == "" {
		dev.Push.Mode = PushNone
	}
	if !validPushMode(dev.Push.Mode) {
		return nil, fmt.Errorf("state: invalid push mode %q", dev.Push.Mode)
	}

	devs, err := s.loadDevicesLocked()
	if err != nil {
		return nil, err
	}
	if dev.RevokedAt == nil {
		if err := checkKeyConflictsLocked(devs, dev.ID, dev.Keys); err != nil {
			return nil, err
		}
	}
	for i := range devs {
		if devs[i].ID == dev.ID {
			prev := cloneDevice(devs[i])
			devs[i] = cloneDevice(dev)
			if err := s.saveDevicesLocked(devs); err != nil {
				return nil, err
			}
			return &prev, nil
		}
	}
	devs = append(devs, cloneDevice(dev))
	if err := s.saveDevicesLocked(devs); err != nil {
		return nil, err
	}
	return nil, nil
}

// RestoreDevice rolls back a previous UpsertDeviceWithPrev call by restoring prev
// if non-nil or removing the device with ID id if prev is nil.
func (s *Store) RestoreDevice(id string, prev *Device) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	devs, err := s.loadDevicesLocked()
	if err != nil {
		return err
	}
	if prev == nil {
		filtered := make([]Device, 0, len(devs))
		changed := false
		for _, d := range devs {
			if d.ID == id {
				changed = true
				continue
			}
			filtered = append(filtered, d)
		}
		if !changed {
			return nil
		}
		return s.saveDevicesLocked(filtered)
	}

	restored := cloneDevice(*prev)
	for i := range devs {
		if devs[i].ID == id {
			devs[i] = restored
			return s.saveDevicesLocked(devs)
		}
	}
	devs = append(devs, restored)
	return s.saveDevicesLocked(devs)
}

// RevokeDevice marks the device with the given ID as revoked.
func (s *Store) RevokeDevice(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	devs, err := s.loadDevicesLocked()
	if err != nil {
		return err
	}
	for i := range devs {
		if devs[i].ID == id {
			if devs[i].RevokedAt == nil {
				now := time.Now().UTC()
				devs[i].RevokedAt = &now
				return s.saveDevicesLocked(devs)
			}
			return nil
		}
	}
	return fmt.Errorf("%w: %s", ErrDeviceNotFound, id)
}

// UpdateDeviceKeys replaces the advertised public keys (and, if non-empty, APNs token)
// for the active device matching nodePub.
func (s *Store) UpdateDeviceKeys(nodePub key.NodePublic, keys []protocol.PublicKeyInfo, apnsToken string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	devs, err := s.loadDevicesLocked()
	if err != nil {
		return err
	}
	sawRevoked := false
	for i := range devs {
		if devs[i].NodePublic != nodePub {
			continue
		}
		if devs[i].RevokedAt != nil {
			sawRevoked = true
			continue
		}
		if err := checkKeyConflictsLocked(devs, devs[i].ID, keys); err != nil {
			return err
		}
		devs[i].Keys = keys
		if apnsToken != "" {
			devs[i].Push.APNsDeviceToken = apnsToken
		}
		return s.saveDevicesLocked(devs)
	}
	if sawRevoked {
		return fmt.Errorf("%w: %s", ErrDeviceRevoked, nodePub.ShortString())
	}
	return fmt.Errorf("%w: %s", ErrDeviceNotFound, nodePub.ShortString())
}

// UpdateDevicePush replaces the push notification configuration for an active device.
func (s *Store) UpdateDevicePush(id string, push DevicePushConfig) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if push.Mode == "" {
		push.Mode = PushNone
	}
	if !validPushMode(push.Mode) {
		return fmt.Errorf("state: invalid push mode %q", push.Mode)
	}

	devs, err := s.loadDevicesLocked()
	if err != nil {
		return err
	}
	for i := range devs {
		if devs[i].ID != id {
			continue
		}
		if devs[i].RevokedAt != nil {
			return fmt.Errorf("%w: %s", ErrDeviceRevoked, id)
		}
		devs[i].Push = push
		return s.saveDevicesLocked(devs)
	}
	return fmt.Errorf("%w: %s", ErrDeviceNotFound, id)
}

// FindKeyOwner locates the active (non-revoked) device owning pubBlob.
func (s *Store) FindKeyOwner(pubBlob []byte) (*Device, *protocol.PublicKeyInfo, bool) {
	if len(pubBlob) == 0 {
		return nil, nil, false
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	devs, err := s.loadDevicesLocked()
	if err != nil {
		return nil, nil, false
	}
	for i := range devs {
		if devs[i].RevokedAt != nil {
			continue
		}
		for j := range devs[i].Keys {
			if bytes.Equal(devs[i].Keys[j].PublicKeyBlob, pubBlob) {
				dev := devs[i]
				ki := devs[i].Keys[j]
				return &dev, &ki, true
			}
		}
	}
	return nil, nil, false
}

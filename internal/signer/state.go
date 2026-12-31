// Copyright 2027 Gavin Carothers
// SPDX-License-Identifier: Apache-2.0

package signer

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"time"

	"github.com/transpire-dev/pocket-signer/internal/protocol"
)

const (
	clientKeyFileName = "client-key.json"
	stateFileName     = "state.json"
)

// PairedHost describes a host agent (macOS or Linux) paired with this phone signer.
type PairedHost struct {
	ID             string     `json:"id"`
	Name           string     `json:"name"`
	SigningAddr    string     `json:"signing_addr"`
	PairedAt       time.Time  `json:"paired_at"`
	SyncedKeyCount *int       `json:"synced_key_count,omitempty"`
	LastSyncedAt   *time.Time `json:"last_synced_at,omitempty"`
}

func clonePairedHost(h PairedHost) PairedHost {
	if h.SyncedKeyCount != nil {
		c := *h.SyncedKeyCount
		h.SyncedKeyCount = &c
	}
	if h.LastSyncedAt != nil {
		t := *h.LastSyncedAt
		h.LastSyncedAt = &t
	}
	return h
}

type phoneState struct {
	DeviceID string                   `json:"device_id"`
	Keys     []protocol.PublicKeyInfo `json:"keys"`
	Hosts    []PairedHost             `json:"hosts"`
}

func ensurePrivateDir(dir string) error {
	if dir == "" {
		return errors.New("signer: directory path must not be empty")
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("signer: create %s: %w", dir, err)
	}
	info, err := os.Stat(dir)
	if err != nil {
		return fmt.Errorf("signer: stat %s: %w", dir, err)
	}
	if !info.IsDir() {
		return fmt.Errorf("signer: %s is not a directory", dir)
	}
	if perm := info.Mode().Perm(); perm&0o077 != 0 {
		return fmt.Errorf("%w: %04o on %s (want 0700)", ErrInsecurePermissions, perm, dir)
	}
	return nil
}

func checkExistingFilePerm(path string) error {
	info, err := os.Stat(path)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("signer: stat %s: %w", path, err)
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("signer: %s is not a regular file", path)
	}
	if perm := info.Mode().Perm(); perm&0o077 != 0 {
		return fmt.Errorf("%w: %04o on %s (want 0600)", ErrInsecurePermissions, perm, path)
	}
	return nil
}

func loadState(path string) (phoneState, bool, error) {
	if err := checkExistingFilePerm(path); err != nil {
		return phoneState{}, false, err
	}
	data, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return phoneState{}, false, nil
		}
		return phoneState{}, false, fmt.Errorf("signer: read %s: %w", path, err)
	}
	var st phoneState
	if err := json.Unmarshal(data, &st); err != nil {
		return phoneState{}, false, fmt.Errorf("signer: parse %s: %w", path, err)
	}
	if st.Keys == nil {
		st.Keys = []protocol.PublicKeyInfo{}
	}
	if st.Hosts == nil {
		st.Hosts = []PairedHost{}
	}
	return st, true, nil
}

func saveState(path string, st phoneState) error {
	if st.Keys == nil {
		st.Keys = []protocol.PublicKeyInfo{}
	}
	if st.Hosts == nil {
		st.Hosts = []PairedHost{}
	}
	data, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return fmt.Errorf("signer: marshal state: %w", err)
	}
	data = append(data, '\n')
	return atomicWriteFile(path, data)
}

func atomicWriteFile(path string, data []byte) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		return fmt.Errorf("signer: create temp file for %s: %w", path, err)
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
		return fmt.Errorf("signer: chmod temp file for %s: %w", path, err)
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("signer: write temp file for %s: %w", path, err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("signer: sync temp file for %s: %w", path, err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("signer: close temp file for %s: %w", path, err)
	}
	if err := os.Rename(tmpName, path); err != nil {
		return fmt.Errorf("signer: rename temp file to %s: %w", path, err)
	}
	cleanup = false
	return nil
}

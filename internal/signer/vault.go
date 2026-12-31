// Copyright 2027 Gavin Carothers
// SPDX-License-Identifier: Apache-2.0

package signer

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sync"
)

var (
	// ErrInsecurePermissions is returned when a state directory or secret file
	// is accessible to group or other users.
	ErrInsecurePermissions = errors.New("signer: insecure permissions")

	// ErrKeyNotFound is returned when a requested key ID does not exist.
	ErrKeyNotFound = errors.New("signer: key not found")

	validKeyIDRe = regexp.MustCompile(`^[a-zA-Z0-9_-]+$`)
)

// KeyVault stores and retrieves raw private key envelopes by key ID.
// iOS builds may pass a nil KeyVault to Engine and manage private envelopes
// directly in Keychain via RegisterKeyMetadata and ApproveWithKeyBytes.
type KeyVault interface {
	StoreKey(keyID string, envelope []byte) error
	LoadKey(keyID string) ([]byte, error)
	DeleteKey(keyID string) error
}

// FileKeyVault persists private key envelopes as mode 0600 files inside a
// mode 0700 directory. It is intended for pocket-signer-sim and tests.
type FileKeyVault struct {
	dir string
	mu  sync.Mutex
}

// NewFileKeyVault ensures dir exists with mode 0700 and rejects loose permissions.
func NewFileKeyVault(dir string) (*FileKeyVault, error) {
	if err := ensurePrivateDir(dir); err != nil {
		return nil, err
	}
	return &FileKeyVault{dir: dir}, nil
}

func validateKeyID(keyID string) error {
	if !validKeyIDRe.MatchString(keyID) {
		return fmt.Errorf("signer: invalid key id %q (must match ^[a-zA-Z0-9_-]+$)", keyID)
	}
	return nil
}

func (v *FileKeyVault) keyPath(keyID string) string {
	return filepath.Join(v.dir, keyID+".key")
}

// StoreKey atomically writes envelope to <dir>/<keyID>.key with mode 0600.
func (v *FileKeyVault) StoreKey(keyID string, envelope []byte) error {
	if err := validateKeyID(keyID); err != nil {
		return err
	}
	if len(envelope) == 0 {
		return errors.New("signer: refusing to store empty key envelope")
	}

	buf := make([]byte, len(envelope))
	copy(buf, envelope)
	defer clear(buf)

	v.mu.Lock()
	defer v.mu.Unlock()

	return atomicWriteFile(v.keyPath(keyID), buf)
}

// LoadKey reads the private key envelope for keyID after validating file permissions.
func (v *FileKeyVault) LoadKey(keyID string) ([]byte, error) {
	if err := validateKeyID(keyID); err != nil {
		return nil, err
	}

	v.mu.Lock()
	defer v.mu.Unlock()

	path := v.keyPath(keyID)
	info, err := os.Stat(path)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, fmt.Errorf("%w: %s", ErrKeyNotFound, keyID)
		}
		return nil, fmt.Errorf("signer: stat key %s: %w", keyID, err)
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("signer: key file %s is not a regular file", path)
	}
	if perm := info.Mode().Perm(); perm&0o077 != 0 {
		return nil, fmt.Errorf("%w: %04o on %s (want 0600)", ErrInsecurePermissions, perm, path)
	}

	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("signer: read key %s: %w", keyID, err)
	}
	return data, nil
}

// DeleteKey removes the stored envelope file for keyID.
func (v *FileKeyVault) DeleteKey(keyID string) error {
	if err := validateKeyID(keyID); err != nil {
		return err
	}

	v.mu.Lock()
	defer v.mu.Unlock()

	path := v.keyPath(keyID)
	if err := os.Remove(path); err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return fmt.Errorf("%w: %s", ErrKeyNotFound, keyID)
		}
		return fmt.Errorf("signer: delete key %s: %w", keyID, err)
	}
	return nil
}

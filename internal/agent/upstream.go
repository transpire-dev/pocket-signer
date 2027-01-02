// Copyright 2027 Gavin Carothers
// SPDX-License-Identifier: Apache-2.0

package agent

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
	sshagent "golang.org/x/crypto/ssh/agent"
)

const upstreamDialTimeout = 5 * time.Second

type upstreamAgent struct {
	path string
}

func newUpstreamAgent(path string) *upstreamAgent {
	return &upstreamAgent{path: path}
}

func (u *upstreamAgent) dial() (net.Conn, sshagent.ExtendedAgent, error) {
	ctx, cancel := context.WithTimeout(context.Background(), upstreamDialTimeout)
	defer cancel()

	var d net.Dialer
	conn, err := d.DialContext(ctx, "unix", u.path)
	if err != nil {
		return nil, nil, fmt.Errorf("agent: dial upstream agent %s: %w", u.path, err)
	}
	return conn, sshagent.NewClient(conn), nil
}

func (u *upstreamAgent) list() ([]*sshagent.Key, error) {
	conn, client, err := u.dial()
	if err != nil {
		return nil, err
	}
	defer conn.Close()

	keys, err := client.List()
	if err != nil {
		return nil, fmt.Errorf("agent: list upstream agent keys: %w", err)
	}
	return keys, nil
}

func (u *upstreamAgent) sign(key ssh.PublicKey, data []byte, flags sshagent.SignatureFlags) (*ssh.Signature, error) {
	conn, client, err := u.dial()
	if err != nil {
		return nil, err
	}
	defer conn.Close()

	sig, err := client.SignWithFlags(key, data, flags)
	if err != nil {
		return nil, fmt.Errorf("agent: upstream agent sign: %w", err)
	}
	if sig == nil {
		return nil, errors.New("agent: upstream agent returned a nil signature")
	}
	if err := key.Verify(data, sig); err != nil {
		return nil, fmt.Errorf("agent: upstream signature verification failed: %w", err)
	}
	return sig, nil
}

func (u *upstreamAgent) add(key sshagent.AddedKey) error {
	return u.call(func(client sshagent.ExtendedAgent) error {
		return client.Add(key)
	})
}

func (u *upstreamAgent) remove(key ssh.PublicKey) error {
	return u.call(func(client sshagent.ExtendedAgent) error {
		return client.Remove(key)
	})
}

func (u *upstreamAgent) removeAll() error {
	return u.call(func(client sshagent.ExtendedAgent) error {
		return client.RemoveAll()
	})
}

func (u *upstreamAgent) lock(passphrase []byte) error {
	return u.call(func(client sshagent.ExtendedAgent) error {
		return client.Lock(passphrase)
	})
}

func (u *upstreamAgent) unlock(passphrase []byte) error {
	return u.call(func(client sshagent.ExtendedAgent) error {
		return client.Unlock(passphrase)
	})
}

func (u *upstreamAgent) call(fn func(sshagent.ExtendedAgent) error) error {
	conn, client, err := u.dial()
	if err != nil {
		return err
	}
	defer conn.Close()

	if err := fn(client); err != nil {
		return fmt.Errorf("agent: upstream agent: %w", err)
	}
	return nil
}

func (u *upstreamAgent) extension(name string, data []byte) ([]byte, error) {
	conn, client, err := u.dial()
	if err != nil {
		return nil, err
	}
	defer conn.Close()

	out, err := client.Extension(name, data)
	if err != nil {
		if errors.Is(err, sshagent.ErrExtensionUnsupported) {
			return nil, sshagent.ErrExtensionUnsupported
		}
		return nil, fmt.Errorf("agent: upstream agent extension %s: %w", name, err)
	}
	return out, nil
}

// SameSocketPath reports whether a and b resolve to the same Unix socket path or inode.
func SameSocketPath(a, b string) bool {
	a = strings.TrimSpace(a)
	b = strings.TrimSpace(b)
	if a == "" || b == "" {
		return false
	}

	if cleanSocketPath(a) == cleanSocketPath(b) {
		return true
	}

	infoA, errA := os.Stat(a)
	infoB, errB := os.Stat(b)
	return errA == nil && errB == nil && os.SameFile(infoA, infoB)
}

func cleanSocketPath(path string) string {
	abs, err := filepath.Abs(path)
	if err != nil {
		return filepath.Clean(path)
	}
	if resolved, err := filepath.EvalSymlinks(abs); err == nil {
		return filepath.Clean(resolved)
	}
	if info, err := os.Lstat(abs); err == nil && info.Mode()&os.ModeSymlink != 0 {
		if target, err := os.Readlink(abs); err == nil {
			if !filepath.IsAbs(target) {
				target = filepath.Join(filepath.Dir(abs), target)
			}
			abs = filepath.Clean(target)
		}
	}
	if dir, err := filepath.EvalSymlinks(filepath.Dir(abs)); err == nil {
		abs = filepath.Join(dir, filepath.Base(abs))
	}
	return filepath.Clean(abs)
}

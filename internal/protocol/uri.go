// Copyright 2027 Gavin Carothers
// SPDX-License-Identifier: Apache-2.0

package protocol

import (
	"encoding/base64"
	"fmt"
	"net/url"
	"strconv"
)

const (
	pairingURIScheme = "pocketsigner"
	pairingURIHost   = "pair"
	pairingTokenSize = 32
)

// PairingURI contains the parameters encoded in a Mac pairing QR code URI.
// Token is the unpadded base64url encoding of exactly 32 raw bytes.
type PairingURI struct {
	Version int
	Addr    string
	Token   string
	Name    string
}

func validatePairingToken(token string) error {
	raw, err := base64.RawURLEncoding.Strict().DecodeString(token)
	if err != nil {
		return fmt.Errorf("protocol: invalid pairing token encoding: %w", err)
	}
	if len(raw) != pairingTokenSize {
		return fmt.Errorf("protocol: pairing token decoded length %d, want %d", len(raw), pairingTokenSize)
	}
	if base64.RawURLEncoding.EncodeToString(raw) != token {
		return fmt.Errorf("protocol: pairing token must be canonical unpadded base64url")
	}
	return nil
}

// FormatPairingURI encodes p into pocketsigner://pair?v=1&addr=...&token=...&name=...
func FormatPairingURI(p PairingURI) (string, error) {
	if p.Version != Version {
		return "", fmt.Errorf("protocol: unsupported pairing URI version %d (want %d)", p.Version, Version)
	}
	if p.Addr == "" {
		return "", fmt.Errorf("protocol: pairing URI addr must not be empty")
	}
	if err := validatePairingToken(p.Token); err != nil {
		return "", err
	}

	q := url.Values{}
	q.Set("v", strconv.Itoa(p.Version))
	q.Set("addr", p.Addr)
	q.Set("token", p.Token)
	q.Set("name", p.Name)

	u := url.URL{
		Scheme:   pairingURIScheme,
		Host:     pairingURIHost,
		RawQuery: q.Encode(),
	}
	return u.String(), nil
}

// ParsePairingURI parses and validates a pocketsigner://pair URI.
func ParsePairingURI(raw string) (PairingURI, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return PairingURI{}, fmt.Errorf("protocol: parse pairing URI: %w", err)
	}
	if u.Scheme != pairingURIScheme {
		return PairingURI{}, fmt.Errorf("protocol: invalid pairing URI scheme %q (want %q)", u.Scheme, pairingURIScheme)
	}
	if u.Host != pairingURIHost {
		return PairingURI{}, fmt.Errorf("protocol: invalid pairing URI host %q (want %q)", u.Host, pairingURIHost)
	}

	q := u.Query()
	vStr := q.Get("v")
	v, err := strconv.Atoi(vStr)
	if err != nil || v != Version {
		return PairingURI{}, fmt.Errorf("protocol: invalid pairing URI version %q (want %d)", vStr, Version)
	}
	addr := q.Get("addr")
	if addr == "" {
		return PairingURI{}, fmt.Errorf("protocol: pairing URI missing addr")
	}
	token := q.Get("token")
	if err := validatePairingToken(token); err != nil {
		return PairingURI{}, err
	}

	return PairingURI{
		Version: v,
		Addr:    addr,
		Token:   token,
		Name:    q.Get("name"),
	}, nil
}

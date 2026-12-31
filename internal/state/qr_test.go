// Copyright 2027 Gavin Carothers
// SPDX-License-Identifier: Apache-2.0

package state

import (
	"crypto/rand"
	"encoding/base64"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/transpire-dev/pocket-signer/internal/protocol"
)

func TestRenderTerminalQR(t *testing.T) {
	rawToken := make([]byte, 32)
	if _, err := rand.Read(rawToken); err != nil {
		t.Fatal(err)
	}
	uri, err := protocol.FormatPairingURI(protocol.PairingURI{
		Version: protocol.Version,
		Addr:    "100.64.0.42:7745",
		Token:   base64.RawURLEncoding.EncodeToString(rawToken),
		Name:    "Gavins-MacBook-Pro",
	})
	if err != nil {
		t.Fatalf("FormatPairingURI: %v", err)
	}

	out, err := RenderTerminalQR(uri)
	if err != nil {
		t.Fatalf("RenderTerminalQR: %v", err)
	}
	if out == "" {
		t.Fatal("RenderTerminalQR returned empty string")
	}

	lines := strings.Split(strings.TrimSuffix(out, "\n"), "\n")
	if len(lines) < 10 {
		t.Fatalf("expected multi-line QR graphic, got %d lines", len(lines))
	}

	width := utf8.RuneCountInString(lines[0])
	if width > 80 {
		t.Fatalf("QR line width = %d columns, want <= 80", width)
	}

	allowed := map[rune]bool{'█': true, '▀': true, '▄': true, ' ': true}
	hasBlock := false
	hasSpace := false
	for i, line := range lines {
		if got := utf8.RuneCountInString(line); got != width {
			t.Fatalf("line %d width = %d, want uniform %d", i, got, width)
		}
		for _, r := range line {
			if !allowed[r] {
				t.Fatalf("unexpected rune %q in QR output", r)
			}
			if r == '▀' || r == '▄' {
				hasBlock = true
			}
			if r == ' ' {
				hasSpace = true
			}
		}
	}
	if !hasBlock || !hasSpace {
		t.Fatalf("QR output missing expected block/space contrast (hasBlock=%v, hasSpace=%v)", hasBlock, hasSpace)
	}
}

func TestRenderTerminalQREmpty(t *testing.T) {
	if _, err := RenderTerminalQR(""); err == nil {
		t.Fatal("RenderTerminalQR(\"\") succeeded, want error")
	}
}

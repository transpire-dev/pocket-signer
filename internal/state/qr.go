// Copyright 2027 Gavin Carothers
// SPDX-License-Identifier: Apache-2.0

package state

import (
	"errors"
	"fmt"
	"strings"

	"rsc.io/qr"
)

const qrQuietZone = 4

// RenderTerminalQR renders content as a compact UTF-8 half-block QR code
// suitable for dark-background terminals (white/quiet-zone modules use █).
func RenderTerminalQR(content string) (string, error) {
	if content == "" {
		return "", errors.New("state: QR content must not be empty")
	}

	code, err := qr.Encode(content, qr.M)
	if err != nil {
		return "", fmt.Errorf("state: encode QR: %w", err)
	}

	size := code.Size
	total := size + 2*qrQuietZone

	// isLight returns true for white/quiet-zone modules rendered lit on dark terminals.
	isLight := func(x, y int) bool {
		mx := x - qrQuietZone
		my := y - qrQuietZone
		if mx < 0 || my < 0 || mx >= size || my >= size {
			return true
		}
		return !code.Black(mx, my)
	}

	var b strings.Builder
	for y := 0; y < total; y += 2 {
		for x := 0; x < total; x++ {
			top := isLight(x, y)
			bottom := true
			if y+1 < total {
				bottom = isLight(x, y+1)
			}
			switch {
			case top && bottom:
				b.WriteRune('█')
			case top && !bottom:
				b.WriteRune('▀')
			case !top && bottom:
				b.WriteRune('▄')
			default:
				b.WriteRune(' ')
			}
		}
		b.WriteByte('\n')
	}
	return b.String(), nil
}

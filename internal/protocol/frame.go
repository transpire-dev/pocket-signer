// Copyright 2027 Gavin Carothers
// SPDX-License-Identifier: Apache-2.0

package protocol

import (
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
)

// MaxFrameBytes is the maximum allowed JSON payload length for a single frame (1 MiB).
const MaxFrameBytes = 1 << 20

// WriteFrame marshals v as JSON and writes a uint32 big-endian length-prefixed frame.
func WriteFrame(w io.Writer, v any) error {
	payload, err := json.Marshal(v)
	if err != nil {
		return fmt.Errorf("protocol: marshal frame: %w", err)
	}
	if len(payload) == 0 || len(payload) > MaxFrameBytes {
		return fmt.Errorf("protocol: frame length %d out of range [1, %d]", len(payload), MaxFrameBytes)
	}

	var hdr [4]byte
	binary.BigEndian.PutUint32(hdr[:], uint32(len(payload)))
	if _, err := w.Write(hdr[:]); err != nil {
		return fmt.Errorf("protocol: write frame header: %w", err)
	}
	if _, err := w.Write(payload); err != nil {
		return fmt.Errorf("protocol: write frame payload: %w", err)
	}
	return nil
}

// readRawFrame reads one bounded length-prefixed frame payload from r.
// The length header is strictly validated before allocating the payload slice.
func readRawFrame(r io.Reader) ([]byte, error) {
	var hdr [4]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, fmt.Errorf("protocol: read frame header: %w", err)
	}

	length := binary.BigEndian.Uint32(hdr[:])
	if length == 0 || length > MaxFrameBytes {
		return nil, fmt.Errorf("protocol: invalid frame length %d (must be in [1, %d])", length, MaxFrameBytes)
	}

	payload := make([]byte, length)
	if _, err := io.ReadFull(r, payload); err != nil {
		return nil, fmt.Errorf("protocol: read frame payload: %w", err)
	}
	return payload, nil
}

// ReadFrame reads one length-prefixed JSON frame from r and unmarshals it into dst.
func ReadFrame(r io.Reader, dst any) error {
	payload, err := readRawFrame(r)
	if err != nil {
		return err
	}
	if err := json.Unmarshal(payload, dst); err != nil {
		return fmt.Errorf("protocol: unmarshal frame: %w", err)
	}
	return nil
}

// ReadEnvelope reads one bounded frame, verifies v == Version and non-empty type,
// and returns the message type along with the raw JSON payload.
func ReadEnvelope(r io.Reader) (msgType string, raw []byte, err error) {
	payload, err := readRawFrame(r)
	if err != nil {
		return "", nil, err
	}

	var env struct {
		V    int    `json:"v"`
		Type string `json:"type"`
	}
	if err := json.Unmarshal(payload, &env); err != nil {
		return "", nil, fmt.Errorf("protocol: unmarshal envelope: %w", err)
	}
	if env.V != Version {
		return "", nil, fmt.Errorf("protocol: unsupported version %d (want %d)", env.V, Version)
	}
	if env.Type == "" {
		return "", nil, fmt.Errorf("protocol: missing message type")
	}
	return env.Type, payload, nil
}

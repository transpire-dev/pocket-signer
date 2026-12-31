// Copyright 2027 Gavin Carothers
// SPDX-License-Identifier: Apache-2.0

package protocol

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"reflect"
	"strings"
	"testing"
	"time"
)

func testToken(t *testing.T) string {
	t.Helper()
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		t.Fatalf("rand.Read: %v", err)
	}
	return base64.RawURLEncoding.EncodeToString(raw)
}

func TestFrameRoundTripAllMessages(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	tok := testToken(t)
	sampleKey := PublicKeyInfo{
		ID:            "key-1",
		Label:         "laptop",
		Algorithm:     "ssh-ed25519",
		PublicKeyBlob: []byte("fake-public-key-blob"),
		Fingerprint:   "SHA256:abcdef",
	}

	cases := []struct {
		name    string
		msgType string
		msg     any
		newDst  func() any
	}{
		{
			name:    "pair_request",
			msgType: TypePairRequest,
			msg: PairRequest{
				V:               Version,
				Type:            TypePairRequest,
				Token:           tok,
				DeviceName:      "Gavin's iPhone",
				DeviceID:        "dev-1",
				Keys:            []PublicKeyInfo{sampleKey},
				APNsDeviceToken: "apns-hex",
			},
			newDst: func() any { return &PairRequest{} },
		},
		{
			name:    "pair_response",
			msgType: TypePairResponse,
			msg: PairResponse{
				V:           Version,
				Type:        TypePairResponse,
				HostID:      "host-1",
				HostName:    "Gavin's Workstation",
				SigningAddr: "tc://node:7744",
			},
			newDst: func() any { return &PairResponse{} },
		},
		{
			name:    "sync_keys",
			msgType: TypeSyncKeysRequest,
			msg: SyncKeysRequest{
				V:               Version,
				Type:            TypeSyncKeysRequest,
				Keys:            []PublicKeyInfo{sampleKey},
				APNsDeviceToken: "apns-hex-2",
			},
			newDst: func() any { return &SyncKeysRequest{} },
		},
		{
			name:    "sync_keys_ack",
			msgType: TypeSyncKeysResponse,
			msg: SyncKeysResponse{
				V:     Version,
				Type:  TypeSyncKeysResponse,
				Count: 1,
			},
			newDst: func() any { return &SyncKeysResponse{} },
		},
		{
			name:    "poll_pending",
			msgType: TypePollPendingRequest,
			msg: PollPendingRequest{
				V:           Version,
				Type:        TypePollPendingRequest,
				WaitSeconds: 25,
			},
			newDst: func() any { return &PollPendingRequest{} },
		},
		{
			name:    "poll_pending_response",
			msgType: TypePollPendingResponse,
			msg: PollPendingResponse{
				V:    Version,
				Type: TypePollPendingResponse,
				Requests: []SignChallenge{
					{
						RequestID:      "req-1",
						KeyFingerprint: "SHA256:abcdef",
						Algorithm:      "ssh-ed25519",
						Flags:          4,
						ToSign:         []byte("bytes-to-sign"),
						CreatedAt:      now,
						ExpiresAt:      now.Add(60 * time.Second),
						ClientHint:     "git push",
					},
				},
			},
			newDst: func() any { return &PollPendingResponse{} },
		},
		{
			name:    "submit_decision",
			msgType: TypeSubmitDecisionRequest,
			msg: SubmitDecisionRequest{
				V:               Version,
				Type:            TypeSubmitDecisionRequest,
				RequestID:       "req-1",
				Approved:        true,
				SignatureFormat: "ssh-ed25519",
				SignatureBlob:   []byte("signature-bytes"),
			},
			newDst: func() any { return &SubmitDecisionRequest{} },
		},
		{
			name:    "submit_decision_response",
			msgType: TypeSubmitDecisionResponse,
			msg: SubmitDecisionResponse{
				V:         Version,
				Type:      TypeSubmitDecisionResponse,
				RequestID: "req-1",
				Accepted:  true,
			},
			newDst: func() any { return &SubmitDecisionResponse{} },
		},
		{
			name:    "error",
			msgType: TypeError,
			msg: ErrorResponse{
				V:       Version,
				Type:    TypeError,
				Code:    "unauthorized",
				Message: "invalid token",
			},
			newDst: func() any { return &ErrorResponse{} },
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var buf bytes.Buffer
			if err := WriteFrame(&buf, tc.msg); err != nil {
				t.Fatalf("WriteFrame: %v", err)
			}

			// Verify ReadFrame round-trip.
			dst := tc.newDst()
			if err := ReadFrame(bytes.NewReader(buf.Bytes()), dst); err != nil {
				t.Fatalf("ReadFrame: %v", err)
			}
			got := reflect.ValueOf(dst).Elem().Interface()
			if !reflect.DeepEqual(got, tc.msg) {
				t.Fatalf("round-trip mismatch:\ngot:  %#v\nwant: %#v", got, tc.msg)
			}

			// Verify ReadEnvelope extracts type and raw JSON.
			msgType, raw, err := ReadEnvelope(bytes.NewReader(buf.Bytes()))
			if err != nil {
				t.Fatalf("ReadEnvelope: %v", err)
			}
			if msgType != tc.msgType {
				t.Fatalf("ReadEnvelope type = %q, want %q", msgType, tc.msgType)
			}
			dst2 := tc.newDst()
			if err := json.Unmarshal(raw, dst2); err != nil {
				t.Fatalf("json.Unmarshal envelope raw: %v", err)
			}
			got2 := reflect.ValueOf(dst2).Elem().Interface()
			if !reflect.DeepEqual(got2, tc.msg) {
				t.Fatalf("envelope round-trip mismatch:\ngot:  %#v\nwant: %#v", got2, tc.msg)
			}
		})
	}
}

func TestReadFrameRejectsInvalidLengthsWithoutAllocating(t *testing.T) {
	cases := []struct {
		name   string
		length uint32
	}{
		{"zero", 0},
		{"over_max", MaxFrameBytes + 1},
		{"huge_0x7fffffff", 0x7fffffff},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var hdr [4]byte
			binary.BigEndian.PutUint32(hdr[:], tc.length)
			r := bytes.NewReader(hdr[:])

			var dst map[string]any
			if err := ReadFrame(r, &dst); err == nil {
				t.Fatalf("ReadFrame(len=%d) succeeded, want error", tc.length)
			}

			r2 := bytes.NewReader(hdr[:])
			if _, _, err := ReadEnvelope(r2); err == nil {
				t.Fatalf("ReadEnvelope(len=%d) succeeded, want error", tc.length)
			}
		})
	}
}

func TestReadFrameRejectsTruncatedInput(t *testing.T) {
	// Short header.
	var dst map[string]any
	if err := ReadFrame(bytes.NewReader([]byte{0x00, 0x01}), &dst); err == nil {
		t.Fatal("ReadFrame with short header succeeded, want error")
	} else if !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("expected ErrUnexpectedEOF, got %v", err)
	}

	// Valid header claiming 10 bytes, but only 3 bytes of payload.
	var buf bytes.Buffer
	var hdr [4]byte
	binary.BigEndian.PutUint32(hdr[:], 10)
	buf.Write(hdr[:])
	buf.WriteString("{}")
	if err := ReadFrame(&buf, &dst); err == nil {
		t.Fatal("ReadFrame with truncated payload succeeded, want error")
	} else if !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("expected ErrUnexpectedEOF, got %v", err)
	}
}

func TestWriteFrameRejectsOversizePayload(t *testing.T) {
	oversize := ErrorResponse{
		V:       Version,
		Type:    TypeError,
		Code:    "big",
		Message: strings.Repeat("a", MaxFrameBytes),
	}
	var buf bytes.Buffer
	if err := WriteFrame(&buf, oversize); err == nil {
		t.Fatal("WriteFrame with oversize payload succeeded, want error")
	}
	if buf.Len() != 0 {
		t.Fatalf("WriteFrame wrote %d bytes on oversize error, want 0", buf.Len())
	}
}

func TestReadEnvelopeValidation(t *testing.T) {
	cases := []struct {
		name    string
		payload map[string]any
	}{
		{"missing_version", map[string]any{"type": TypeError}},
		{"wrong_version", map[string]any{"v": 2, "type": TypeError}},
		{"missing_type", map[string]any{"v": Version}},
		{"empty_type", map[string]any{"v": Version, "type": ""}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var buf bytes.Buffer
			if err := WriteFrame(&buf, tc.payload); err != nil {
				t.Fatalf("WriteFrame: %v", err)
			}
			if _, _, err := ReadEnvelope(&buf); err == nil {
				t.Fatalf("ReadEnvelope(%v) succeeded, want error", tc.payload)
			}
		})
	}
}

func TestPairingURIRoundTrip(t *testing.T) {
	in := PairingURI{
		Version: Version,
		Addr:    "tailcat-node-123.example:7745",
		Token:   testToken(t),
		Name:    "Gavin's MacBook Pro (Work)",
	}

	raw, err := FormatPairingURI(in)
	if err != nil {
		t.Fatalf("FormatPairingURI: %v", err)
	}
	if !strings.HasPrefix(raw, "pocketsigner://pair?") {
		t.Fatalf("unexpected URI prefix: %q", raw)
	}

	out, err := ParsePairingURI(raw)
	if err != nil {
		t.Fatalf("ParsePairingURI(%q): %v", raw, err)
	}
	if out != in {
		t.Fatalf("round-trip mismatch:\ngot:  %#v\nwant: %#v", out, in)
	}
}

func TestPairingURIRejectsInvalidInputs(t *testing.T) {
	validTok := testToken(t)
	shortTok := base64.RawURLEncoding.EncodeToString(make([]byte, 16))
	paddedTok := base64.URLEncoding.EncodeToString(make([]byte, 32))

	t.Run("format", func(t *testing.T) {
		cases := []struct {
			name string
			in   PairingURI
		}{
			{"wrong_version", PairingURI{Version: 2, Addr: "a:1", Token: validTok, Name: "m"}},
			{"empty_addr", PairingURI{Version: Version, Addr: "", Token: validTok, Name: "m"}},
			{"short_token", PairingURI{Version: Version, Addr: "a:1", Token: shortTok, Name: "m"}},
			{"padded_token", PairingURI{Version: Version, Addr: "a:1", Token: paddedTok, Name: "m"}},
			{"invalid_base64", PairingURI{Version: Version, Addr: "a:1", Token: "not!valid!token", Name: "m"}},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				if _, err := FormatPairingURI(tc.in); err == nil {
					t.Fatalf("FormatPairingURI(%s) succeeded, want error", tc.name)
				}
			})
		}
	})

	t.Run("parse", func(t *testing.T) {
		cases := []struct {
			name string
			raw  string
		}{
			{"wrong_scheme", "https://pair?v=1&addr=a:1&token=" + validTok + "&name=mac"},
			{"wrong_host", "pocketsigner://other?v=1&addr=a:1&token=" + validTok + "&name=mac"},
			{"missing_version", "pocketsigner://pair?addr=a:1&token=" + validTok + "&name=mac"},
			{"wrong_version", "pocketsigner://pair?v=99&addr=a:1&token=" + validTok + "&name=mac"},
			{"missing_addr", "pocketsigner://pair?v=1&token=" + validTok + "&name=mac"},
			{"short_token", "pocketsigner://pair?v=1&addr=a:1&token=" + shortTok + "&name=mac"},
			{"padded_token", "pocketsigner://pair?v=1&addr=a:1&token=" + paddedTok + "&name=mac"},
			{"invalid_token", "pocketsigner://pair?v=1&addr=a:1&token=***&name=mac"},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				if _, err := ParsePairingURI(tc.raw); err == nil {
					t.Fatalf("ParsePairingURI(%q) succeeded, want error", tc.raw)
				}
			})
		}
	})
}

func TestPortConstants(t *testing.T) {
	if SigningPort != 7744 {
		t.Fatalf("SigningPort = %d, want 7744", SigningPort)
	}
	if PairingPort != 7745 {
		t.Fatalf("PairingPort = %d, want 7745", PairingPort)
	}
	if MaxFrameBytes != 1<<20 {
		t.Fatalf("MaxFrameBytes = %d, want %d", MaxFrameBytes, 1<<20)
	}
}

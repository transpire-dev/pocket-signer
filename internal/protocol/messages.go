// Copyright 2027 Gavin Carothers
// SPDX-License-Identifier: Apache-2.0

package protocol

import "time"

const (
	Version            = 1
	SigningPort uint16 = 7744
	PairingPort uint16 = 7745
)

const (
	TypePairRequest            = "pair_request"
	TypePairResponse           = "pair_response"
	TypeSyncKeysRequest        = "sync_keys"
	TypeSyncKeysResponse       = "sync_keys_ack"
	TypePollPendingRequest     = "poll_pending"
	TypePollPendingResponse    = "poll_pending_response"
	TypeSubmitDecisionRequest  = "submit_decision"
	TypeSubmitDecisionResponse = "submit_decision_response"
	TypeError                  = "error"
)

// PublicKeyInfo describes a public key advertised by the iPhone signer.
type PublicKeyInfo struct {
	ID            string `json:"id"`
	Label         string `json:"label"`
	Algorithm     string `json:"algorithm"`
	PublicKeyBlob []byte `json:"public_key_blob"`
	Fingerprint   string `json:"fingerprint"`
}

// PairRequest is sent by the iPhone to pair with a host agent (macOS or Linux).
type PairRequest struct {
	V               int             `json:"v"`
	Type            string          `json:"type"`
	Token           string          `json:"token"`
	DeviceName      string          `json:"device_name"`
	DeviceID        string          `json:"device_id"`
	Keys            []PublicKeyInfo `json:"keys"`
	APNsDeviceToken string          `json:"apns_device_token,omitempty"`
}

// PairResponse is returned by the host agent after accepting a pairing request.
type PairResponse struct {
	V           int    `json:"v"`
	Type        string `json:"type"`
	HostID      string `json:"host_id"`
	HostName    string `json:"host_name"`
	SigningAddr string `json:"signing_addr"`
}

// SyncKeysRequest updates the host agent's view of the iPhone's public keys.
type SyncKeysRequest struct {
	V               int             `json:"v"`
	Type            string          `json:"type"`
	Keys            []PublicKeyInfo `json:"keys"`
	APNsDeviceToken string          `json:"apns_device_token,omitempty"`
}

// SyncKeysResponse acknowledges a SyncKeysRequest.
type SyncKeysResponse struct {
	V     int    `json:"v"`
	Type  string `json:"type"`
	Count int    `json:"count"`
}

// PollPendingRequest long-polls the host agent for pending signing requests.
type PollPendingRequest struct {
	V           int    `json:"v"`
	Type        string `json:"type"`
	WaitSeconds int    `json:"wait_seconds"`
}

// SignChallenge describes a single SSH signing request awaiting user approval.
type SignChallenge struct {
	RequestID      string    `json:"request_id"`
	KeyFingerprint string    `json:"key_fingerprint"`
	Algorithm      string    `json:"algorithm"`
	Flags          uint32    `json:"flags"`
	ToSign         []byte    `json:"to_sign"`
	CreatedAt      time.Time `json:"created_at"`
	ExpiresAt      time.Time `json:"expires_at"`
	ClientHint     string    `json:"client_hint,omitempty"`
}

// PollPendingResponse returns pending signing requests to the iPhone signer.
type PollPendingResponse struct {
	V        int             `json:"v"`
	Type     string          `json:"type"`
	Requests []SignChallenge `json:"requests"`
}

// SubmitDecisionRequest carries the user's approval or rejection for a challenge.
type SubmitDecisionRequest struct {
	V               int    `json:"v"`
	Type            string `json:"type"`
	RequestID       string `json:"request_id"`
	Approved        bool   `json:"approved"`
	RejectReason    string `json:"reject_reason,omitempty"`
	SignatureFormat string `json:"signature_format,omitempty"`
	SignatureBlob   []byte `json:"signature_blob,omitempty"`
}

// SubmitDecisionResponse acknowledges a SubmitDecisionRequest.
type SubmitDecisionResponse struct {
	V         int    `json:"v"`
	Type      string `json:"type"`
	RequestID string `json:"request_id"`
	Accepted  bool   `json:"accepted"`
	Error     string `json:"error,omitempty"`
}

// ErrorResponse reports a protocol or application-level error.
type ErrorResponse struct {
	V       int    `json:"v"`
	Type    string `json:"type"`
	Code    string `json:"code"`
	Message string `json:"message"`
}

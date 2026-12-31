// Copyright 2027 Gavin Carothers
// SPDX-License-Identifier: Apache-2.0

package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"time"

	"github.com/transpire-dev/pocket-signer/internal/protocol"
	"github.com/transpire-dev/pocket-signer/internal/state"
)

const (
	controlMethodStatus                = "status"
	controlMethodStartPair             = "start_pair"
	controlMethodWaitPair              = "wait_pair"
	controlMethodListDevices           = "list_devices"
	controlMethodRevokeDevice          = "revoke_device"
	controlMethodUpdateDevicePush      = "update_device_push"
	controlMethodRegisterEphemeralCert = "register_ephemeral_cert"
	controlMethodListKeys              = "list_keys"

	defaultControlTimeout = 10 * time.Second
)

// StatusInfo summarizes live host daemon state returned by ControlClient.Status.
type StatusInfo struct {
	HostID              string `json:"host_id"`
	HostName            string `json:"host_name"`
	AgentSocketPath     string `json:"agent_socket_path"`
	ControlSocketPath   string `json:"control_socket_path"`
	SigningAddr         string `json:"signing_addr,omitempty"`
	SigningActive       bool   `json:"signing_active"`
	ActiveDeviceCount   int    `json:"active_device_count"`
	TotalDeviceCount    int    `json:"total_device_count"`
	PendingRequestCount int    `json:"pending_request_count"`
	EphemeralCertCount  int    `json:"ephemeral_cert_count"`
}

// PairSessionInfo describes a newly started single-use pairing session.
type PairSessionInfo struct {
	SessionID  string    `json:"session_id"`
	PairingURI string    `json:"pairing_uri"`
	ExpiresAt  time.Time `json:"expires_at"`
}

// KeySummary describes a cached phone public key or an in-memory ephemeral certificate.
type KeySummary struct {
	DeviceID      string     `json:"device_id,omitempty"`
	DeviceName    string     `json:"device_name,omitempty"`
	ID            string     `json:"id,omitempty"`
	Label         string     `json:"label,omitempty"`
	Algorithm     string     `json:"algorithm"`
	Fingerprint   string     `json:"fingerprint"`
	PublicKeyBlob []byte     `json:"public_key_blob"`
	Ephemeral     bool       `json:"ephemeral,omitempty"`
	ValidBefore   *time.Time `json:"valid_before,omitempty"`
}

type controlRequest struct {
	Method string          `json:"method"`
	Params json.RawMessage `json:"params,omitempty"`
}

type controlResponse struct {
	OK     bool            `json:"ok"`
	Result json.RawMessage `json:"result,omitempty"`
	Error  string          `json:"error,omitempty"`
}

type startPairParams struct {
	HostName  string `json:"host_name"`
	TimeoutMS int64  `json:"timeout_ms"`
}

type waitPairParams struct {
	SessionID string `json:"session_id"`
}

type revokeDeviceParams struct {
	ID string `json:"id"`
}

type updateDevicePushParams struct {
	ID   string                 `json:"id"`
	Push state.DevicePushConfig `json:"push"`
}

type registerEphemeralCertParams struct {
	Algorithm       string    `json:"algorithm"`
	PrivateEnvelope []byte    `json:"private_envelope"`
	CertBlob        []byte    `json:"cert_blob"`
	ValidBefore     time.Time `json:"valid_before"`
	Comment         string    `json:"comment,omitempty"`
}

// ControlClient communicates with a running Daemon over control.sock (mode 0600).
type ControlClient struct {
	socketPath string
}

// NewControlClient creates a ControlClient targeting socketPath.
func NewControlClient(socketPath string) *ControlClient {
	return &ControlClient{socketPath: socketPath}
}

func (c *ControlClient) call(ctx context.Context, method string, params any, out any) error {
	if c.socketPath == "" {
		return errors.New("agent: control socket path is empty")
	}
	var rawParams json.RawMessage
	if params != nil {
		b, err := json.Marshal(params)
		if err != nil {
			return fmt.Errorf("agent: marshal control params: %w", err)
		}
		rawParams = b
	}

	dialer := net.Dialer{Timeout: 5 * time.Second}
	conn, err := dialer.DialContext(ctx, "unix", c.socketPath)
	if err != nil {
		return fmt.Errorf("agent: connect control socket %s: %w", c.socketPath, err)
	}
	defer conn.Close()

	// Cancel blocking reads/writes immediately if ctx finishes.
	stopWatch := context.AfterFunc(ctx, func() {
		_ = conn.Close()
	})
	defer stopWatch()

	if err := protocol.WriteFrame(conn, controlRequest{
		Method: method,
		Params: rawParams,
	}); err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return ctxErr
		}
		return fmt.Errorf("agent: send control request %q: %w", method, err)
	}

	var resp controlResponse
	if err := protocol.ReadFrame(conn, &resp); err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return ctxErr
		}
		return fmt.Errorf("agent: read control response %q: %w", method, err)
	}
	if !resp.OK {
		if resp.Error == "" {
			return fmt.Errorf("agent: control request %q failed", method)
		}
		return errors.New(resp.Error)
	}
	if out != nil && len(resp.Result) > 0 {
		if err := json.Unmarshal(resp.Result, out); err != nil {
			return fmt.Errorf("agent: decode control response %q: %w", method, err)
		}
	}
	return nil
}

func (c *ControlClient) Status() (*StatusInfo, error) {
	ctx, cancel := context.WithTimeout(context.Background(), defaultControlTimeout)
	defer cancel()
	var out StatusInfo
	if err := c.call(ctx, controlMethodStatus, nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

func (c *ControlClient) StartPair(ctx context.Context, hostName string, timeout time.Duration) (*PairSessionInfo, error) {
	var out PairSessionInfo
	err := c.call(ctx, controlMethodStartPair, startPairParams{
		HostName:  hostName,
		TimeoutMS: timeout.Milliseconds(),
	}, &out)
	if err != nil {
		return nil, err
	}
	return &out, nil
}

func (c *ControlClient) WaitPair(ctx context.Context, sessionID string) (*state.Device, error) {
	var out state.Device
	err := c.call(ctx, controlMethodWaitPair, waitPairParams{SessionID: sessionID}, &out)
	if err != nil {
		return nil, err
	}
	return &out, nil
}

func (c *ControlClient) ListDevices() ([]state.Device, error) {
	ctx, cancel := context.WithTimeout(context.Background(), defaultControlTimeout)
	defer cancel()
	var out []state.Device
	if err := c.call(ctx, controlMethodListDevices, nil, &out); err != nil {
		return nil, err
	}
	if out == nil {
		out = []state.Device{}
	}
	return out, nil
}

func (c *ControlClient) RevokeDevice(id string) error {
	ctx, cancel := context.WithTimeout(context.Background(), defaultControlTimeout)
	defer cancel()
	return c.call(ctx, controlMethodRevokeDevice, revokeDeviceParams{ID: id}, nil)
}

func (c *ControlClient) UpdateDevicePush(id string, pushCfg state.DevicePushConfig) error {
	ctx, cancel := context.WithTimeout(context.Background(), defaultControlTimeout)
	defer cancel()
	return c.call(ctx, controlMethodUpdateDevicePush, updateDevicePushParams{
		ID:   id,
		Push: pushCfg,
	}, nil)
}

func (c *ControlClient) RegisterEphemeralCert(algo string, privEnvelope, certBlob []byte, validBefore time.Time, comment string) error {
	ctx, cancel := context.WithTimeout(context.Background(), defaultControlTimeout)
	defer cancel()
	return c.call(ctx, controlMethodRegisterEphemeralCert, registerEphemeralCertParams{
		Algorithm:       algo,
		PrivateEnvelope: privEnvelope,
		CertBlob:        certBlob,
		ValidBefore:     validBefore,
		Comment:         comment,
	}, nil)
}

func (c *ControlClient) ListKeys() ([]KeySummary, error) {
	ctx, cancel := context.WithTimeout(context.Background(), defaultControlTimeout)
	defer cancel()
	var out []KeySummary
	if err := c.call(ctx, controlMethodListKeys, nil, &out); err != nil {
		return nil, err
	}
	if out == nil {
		out = []KeySummary{}
	}
	return out, nil
}

func (d *Daemon) handleControlConn(conn net.Conn) {
	defer d.untrackConn(conn)
	defer conn.Close()

	var req controlRequest
	if err := protocol.ReadFrame(conn, &req); err != nil {
		return
	}

	result, err := d.dispatchControl(conn, req)
	if err != nil {
		_ = protocol.WriteFrame(conn, controlResponse{
			OK:    false,
			Error: err.Error(),
		})
		return
	}

	var rawResult json.RawMessage
	if result != nil {
		b, err := json.Marshal(result)
		if err != nil {
			_ = protocol.WriteFrame(conn, controlResponse{
				OK:    false,
				Error: fmt.Sprintf("marshal control result: %v", err),
			})
			return
		}
		rawResult = b
	}
	_ = protocol.WriteFrame(conn, controlResponse{
		OK:     true,
		Result: rawResult,
	})
}

func (d *Daemon) dispatchControl(conn net.Conn, req controlRequest) (any, error) {
	switch req.Method {
	case controlMethodStatus:
		return d.status()

	case controlMethodStartPair:
		var p startPairParams
		if len(req.Params) > 0 {
			if err := json.Unmarshal(req.Params, &p); err != nil {
				return nil, fmt.Errorf("decode start_pair params: %w", err)
			}
		}
		return d.startPair(p.HostName, time.Duration(p.TimeoutMS)*time.Millisecond)

	case controlMethodWaitPair:
		var p waitPairParams
		if err := json.Unmarshal(req.Params, &p); err != nil {
			return nil, fmt.Errorf("decode wait_pair params: %w", err)
		}
		// Detect early client disconnect while waiting on a long-lived WaitPair call.
		clientGone := make(chan struct{})
		if !d.goTracked(func() {
			var b [1]byte
			_, _ = conn.Read(b[:])
			close(clientGone)
		}) {
			close(clientGone)
		}
		return d.waitPair(p.SessionID, clientGone)

	case controlMethodListDevices:
		return d.store.ListDevices()

	case controlMethodRevokeDevice:
		var p revokeDeviceParams
		if err := json.Unmarshal(req.Params, &p); err != nil {
			return nil, fmt.Errorf("decode revoke_device params: %w", err)
		}
		if p.ID == "" {
			return nil, errors.New("device ID must not be empty")
		}
		return nil, d.RevokeDevice(p.ID)

	case controlMethodUpdateDevicePush:
		var p updateDevicePushParams
		if err := json.Unmarshal(req.Params, &p); err != nil {
			return nil, fmt.Errorf("decode update_device_push params: %w", err)
		}
		if p.ID == "" {
			return nil, errors.New("device ID must not be empty")
		}
		return nil, d.store.UpdateDevicePush(p.ID, p.Push)

	case controlMethodRegisterEphemeralCert:
		var p registerEphemeralCertParams
		if err := json.Unmarshal(req.Params, &p); err != nil {
			return nil, fmt.Errorf("decode register_ephemeral_cert params: %w", err)
		}
		defer clear(p.PrivateEnvelope)
		return nil, d.ephemeral.Register(p.Algorithm, p.PrivateEnvelope, p.CertBlob, p.ValidBefore, p.Comment)

	case controlMethodListKeys:
		return d.listKeys()

	default:
		return nil, fmt.Errorf("unknown control method %q", req.Method)
	}
}

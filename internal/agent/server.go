// Copyright 2027 Gavin Carothers
// SPDX-License-Identifier: Apache-2.0

package agent

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"
	sshagent "golang.org/x/crypto/ssh/agent"
	"tailscale.com/types/key"

	"github.com/transpire-dev/pocket-signer/internal/crypto"
	"github.com/transpire-dev/pocket-signer/internal/protocol"
	"github.com/transpire-dev/pocket-signer/internal/push"
	"github.com/transpire-dev/pocket-signer/internal/state"
	"github.com/transpire-dev/pocket-signer/internal/transport"
)

const (
	defaultPairTimeout         = 5 * time.Minute
	defaultPairingDrainTimeout = 3 * time.Second
	pairingTokenBytes          = 32
	pairingConnReadTimeout     = 15 * time.Second
)

// DaemonConfig configures a host pocket-signer Daemon (macOS or Linux).
type DaemonConfig struct {
	Store               *state.Store
	ListenSigning       func(ctx context.Context, allowed []key.NodePublic, onConn func(*transport.PeerConn)) (transport.Listener, error)
	ListenPairing       func(ctx context.Context, onConn func(*transport.PeerConn)) (transport.Listener, error)
	PushFactory         func(state.Config, state.Device) (push.Notifier, error)
	Clock               func() time.Time
	SignTimeout         time.Duration
	PairingDrainTimeout time.Duration
	Logf                func(format string, args ...any)
	HostID              string
	HostName            string
	UpstreamAgentPath   string
}

type pairResult struct {
	dev *state.Device
	err error
}

type pairSession struct {
	id        string
	token     string
	hostName  string
	expiresAt time.Time

	mu       sync.Mutex
	listener transport.Listener
	claimed  bool
	finished bool
	done     chan struct{}
	result   pairResult
	timer    *time.Timer
}

func (s *pairSession) tryClaim() bool {
	var timer *time.Timer
	s.mu.Lock()
	if s.finished || s.claimed {
		s.mu.Unlock()
		return false
	}
	s.claimed = true
	timer = s.timer
	s.timer = nil
	s.mu.Unlock()

	if timer != nil {
		timer.Stop()
	}
	return true
}

func (s *pairSession) expire(err error) {
	var l transport.Listener

	s.mu.Lock()
	if s.finished || s.claimed {
		s.mu.Unlock()
		return
	}
	s.claimed = true
	s.finished = true
	s.result = pairResult{err: err}
	s.timer = nil
	l = s.listener
	s.listener = nil
	s.mu.Unlock()

	if l != nil {
		_ = l.Close()
	}
	close(s.done)
}

func (s *pairSession) finish(dev *state.Device, err error) {
	var timer *time.Timer
	var l transport.Listener

	s.mu.Lock()
	if s.finished {
		s.mu.Unlock()
		return
	}
	s.claimed = true
	s.finished = true
	s.result = pairResult{dev: dev, err: err}
	timer = s.timer
	s.timer = nil
	l = s.listener
	s.listener = nil
	s.mu.Unlock()

	if timer != nil {
		timer.Stop()
	}
	if l != nil {
		_ = l.Close()
	}
	close(s.done)
}

// Daemon runs the host SSH agent socket, control IPC socket, pending signing broker,
// ephemeral certificate store, and tailcat signing/pairing listeners.
type Daemon struct {
	store               *state.Store
	listenSigning       func(ctx context.Context, allowed []key.NodePublic, onConn func(*transport.PeerConn)) (transport.Listener, error)
	listenPairing       func(ctx context.Context, onConn func(*transport.PeerConn)) (transport.Listener, error)
	pushFactory         func(state.Config, state.Device) (push.Notifier, error)
	clock               func() time.Time
	signTimeout         time.Duration
	pairingDrainTimeout time.Duration
	logf                func(format string, args ...any)
	hostID              string
	hostName            string

	agentSocketPath   string
	controlSocketPath string

	broker    *Broker
	ephemeral *ephemeralStore
	sshAgent  *sshAgent
	upstream  *upstreamAgent

	provisionMu sync.Mutex
	provisions  map[string]*provisionCall

	mu              sync.Mutex
	started         bool
	closed          bool
	ctx             context.Context
	cancel          context.CancelFunc
	stopParentCtx   func() bool
	agentListener   net.Listener
	controlListener net.Listener
	activeConns     map[net.Conn]struct{}
	signingConns    map[key.NodePublic]map[net.Conn]context.CancelFunc

	signingMu       sync.Mutex
	signingListener transport.Listener

	pairMu       sync.Mutex
	pairClosed   bool
	pairSessions map[string]*pairSession

	wg sync.WaitGroup
}

// NewDaemon constructs a Daemon from cfg without starting listeners yet.
func NewDaemon(cfg DaemonConfig) (*Daemon, error) {
	if cfg.Store == nil {
		return nil, errors.New("agent: Store must not be nil")
	}
	if cfg.ListenSigning == nil {
		return nil, errors.New("agent: ListenSigning must not be nil")
	}
	if cfg.ListenPairing == nil {
		return nil, errors.New("agent: ListenPairing must not be nil")
	}

	scfg, err := cfg.Store.LoadConfig()
	if err != nil {
		return nil, fmt.Errorf("agent: load store config: %w", err)
	}

	pushFactory := cfg.PushFactory
	if pushFactory == nil {
		pushFactory = push.ForDevice
	}
	clock := cfg.Clock
	if clock == nil {
		clock = time.Now
	}
	logf := cfg.Logf
	if logf == nil {
		logf = log.Printf
	}
	hostID := cfg.HostID
	if hostID == "" {
		id, err := randomID(16)
		if err != nil {
			return nil, err
		}
		hostID = "host-" + id
	}
	hostName := cfg.HostName
	if hostName == "" {
		if h, err := os.Hostname(); err == nil && h != "" {
			hostName = h
		} else {
			hostName = "Host"
		}
	}

	pairingDrainTimeout := cfg.PairingDrainTimeout
	if pairingDrainTimeout <= 0 {
		pairingDrainTimeout = defaultPairingDrainTimeout
	}

	upstreamPath := strings.TrimSpace(cfg.UpstreamAgentPath)
	if upstreamPath == "" {
		upstreamPath = strings.TrimSpace(scfg.UpstreamAgentPath)
	}
	if upstreamPath != "" && SameSocketPath(upstreamPath, scfg.SocketPath) {
		return nil, fmt.Errorf("agent: upstream agent %s must not be the agent socket %s", upstreamPath, scfg.SocketPath)
	}

	d := &Daemon{
		store:               cfg.Store,
		listenSigning:       cfg.ListenSigning,
		listenPairing:       cfg.ListenPairing,
		pushFactory:         pushFactory,
		clock:               clock,
		signTimeout:         cfg.SignTimeout,
		pairingDrainTimeout: pairingDrainTimeout,
		logf:                logf,
		hostID:              hostID,
		hostName:            hostName,
		agentSocketPath:     scfg.SocketPath,
		controlSocketPath:   scfg.ControlSocketPath,
		broker:              newBroker(clock),
		ephemeral:           newEphemeralStore(clock),
		provisions:          make(map[string]*provisionCall),
		activeConns:         make(map[net.Conn]struct{}),
		signingConns:        make(map[key.NodePublic]map[net.Conn]context.CancelFunc),
		pairSessions:        make(map[string]*pairSession),
	}
	d.sshAgent = &sshAgent{daemon: d}
	if upstreamPath != "" {
		d.upstream = newUpstreamAgent(upstreamPath)
	}
	return d, nil
}

func (d *Daemon) AgentSocketPath() string   { return d.agentSocketPath }
func (d *Daemon) ControlSocketPath() string { return d.controlSocketPath }

func (d *Daemon) SigningAddr() string {
	d.signingMu.Lock()
	defer d.signingMu.Unlock()
	if d.signingListener == nil {
		return ""
	}
	return d.signingListener.Addr()
}

func (d *Daemon) runCtx() context.Context {
	d.mu.Lock()
	ctx := d.ctx
	d.mu.Unlock()
	if ctx == nil {
		return context.Background()
	}
	return ctx
}

// Start binds agent.sock (0600) and control.sock (0600), and starts the signing
// listener only if at least one active (non-revoked) paired device exists.
func (d *Daemon) Start(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}

	d.mu.Lock()
	if d.closed {
		d.mu.Unlock()
		return errors.New("agent: daemon is closed")
	}
	if d.started {
		d.mu.Unlock()
		return errors.New("agent: daemon already started")
	}
	runCtx, cancel := context.WithCancel(ctx)
	d.ctx = runCtx
	d.cancel = cancel
	d.started = true
	d.mu.Unlock()

	agentL, err := listenUnix0600(d.agentSocketPath)
	if err != nil {
		cancel()
		return fmt.Errorf("agent: listen %s: %w", d.agentSocketPath, err)
	}
	controlL, err := listenUnix0600(d.controlSocketPath)
	if err != nil {
		_ = agentL.Close()
		_ = os.Remove(d.agentSocketPath)
		cancel()
		return fmt.Errorf("agent: listen %s: %w", d.controlSocketPath, err)
	}

	d.mu.Lock()
	if d.closed {
		d.mu.Unlock()
		_ = agentL.Close()
		_ = controlL.Close()
		_ = os.Remove(d.agentSocketPath)
		_ = os.Remove(d.controlSocketPath)
		return errors.New("agent: daemon closed during startup")
	}
	d.agentListener = agentL
	d.controlListener = controlL
	d.mu.Unlock()

	if _, err := d.syncSigningListener(); err != nil {
		_ = d.Close()
		return fmt.Errorf("agent: start signing listener: %w", err)
	}

	d.mu.Lock()
	if d.closed {
		d.mu.Unlock()
		return errors.New("agent: daemon closed during startup")
	}
	d.wg.Add(2)
	go d.serveUnixLoop(agentL, d.handleAgentConn)
	go d.serveUnixLoop(controlL, d.handleControlConn)
	d.stopParentCtx = context.AfterFunc(ctx, func() { _ = d.Close() })
	d.mu.Unlock()
	return nil
}

func listenUnix0600(path string) (net.Listener, error) {
	if path == "" {
		return nil, errors.New("socket path must not be empty")
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	if info, err := os.Lstat(path); err == nil {
		if info.Mode()&fs.ModeSocket == 0 {
			return nil, fmt.Errorf("%s exists and is not a Unix socket", path)
		}
		if err := os.Remove(path); err != nil {
			return nil, err
		}
	} else if !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}

	l, err := net.Listen("unix", path)
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(path, 0o600); err != nil {
		_ = l.Close()
		_ = os.Remove(path)
		return nil, err
	}
	return l, nil
}

func (d *Daemon) serveUnixLoop(l net.Listener, handler func(net.Conn)) {
	defer d.wg.Done()
	for {
		conn, err := l.Accept()
		if err != nil {
			return
		}
		if !d.trackConn(conn) {
			_ = conn.Close()
			return
		}
		go func(c net.Conn) {
			defer d.wg.Done()
			handler(c)
		}(conn)
	}
}

func (d *Daemon) handleAgentConn(conn net.Conn) {
	defer d.untrackConn(conn)
	defer conn.Close()
	_ = sshagent.ServeAgent(d.sshAgent, conn)
}

func (d *Daemon) goTracked(fn func()) bool {
	d.mu.Lock()
	if d.closed {
		d.mu.Unlock()
		return false
	}
	d.wg.Add(1)
	d.mu.Unlock()

	go func() {
		defer d.wg.Done()
		fn()
	}()
	return true
}

func (d *Daemon) trackConn(c net.Conn) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.closed {
		return false
	}
	d.activeConns[c] = struct{}{}
	d.wg.Add(1)
	return true
}

func (d *Daemon) untrackConn(c net.Conn) {
	d.mu.Lock()
	delete(d.activeConns, c)
	d.mu.Unlock()
}

func (d *Daemon) trackSigningConn(peer key.NodePublic, c net.Conn) (context.Context, context.CancelFunc, bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.closed || d.ctx == nil {
		return nil, nil, false
	}
	connCtx, connCancel := context.WithCancel(d.ctx)
	d.activeConns[c] = struct{}{}
	m := d.signingConns[peer]
	if m == nil {
		m = make(map[net.Conn]context.CancelFunc)
		d.signingConns[peer] = m
	}
	m[c] = connCancel
	d.wg.Add(1)
	return connCtx, connCancel, true
}

func (d *Daemon) untrackSigningConn(peer key.NodePublic, c net.Conn) {
	d.mu.Lock()
	delete(d.activeConns, c)
	if m := d.signingConns[peer]; m != nil {
		delete(m, c)
		if len(m) == 0 {
			delete(d.signingConns, peer)
		}
	}
	d.mu.Unlock()
}

func (d *Daemon) closeSigningConnsForPeer(peer key.NodePublic) {
	type connEntry struct {
		conn   net.Conn
		cancel context.CancelFunc
	}
	d.mu.Lock()
	var entries []connEntry
	if m := d.signingConns[peer]; m != nil {
		for c, cancel := range m {
			entries = append(entries, connEntry{conn: c, cancel: cancel})
		}
		delete(d.signingConns, peer)
	}
	d.mu.Unlock()

	for _, e := range entries {
		e.cancel()
		_ = e.conn.Close()
	}
}

// Close shuts down listeners, wipes ephemeral private keys, cancels pending requests,
// and waits for active handlers to exit.
func (d *Daemon) Close() error {
	d.mu.Lock()
	if d.closed {
		d.mu.Unlock()
		return nil
	}
	d.closed = true
	cancel := d.cancel
	stopParent := d.stopParentCtx
	d.stopParentCtx = nil
	agentL := d.agentListener
	d.agentListener = nil
	controlL := d.controlListener
	d.controlListener = nil
	conns := make([]net.Conn, 0, len(d.activeConns))
	for c := range d.activeConns {
		conns = append(conns, c)
	}
	d.mu.Unlock()

	if stopParent != nil {
		stopParent()
	}
	if cancel != nil {
		cancel()
	}

	d.broker.Close()
	d.ephemeral.Close()

	// Close all active pairing sessions and prevent new ones from registering.
	d.pairMu.Lock()
	d.pairClosed = true
	sessions := make([]*pairSession, 0, len(d.pairSessions))
	for _, s := range d.pairSessions {
		sessions = append(sessions, s)
	}
	d.pairSessions = make(map[string]*pairSession)
	d.pairMu.Unlock()
	for _, s := range sessions {
		s.finish(nil, errors.New("agent: daemon shutting down"))
	}

	// Stop signing listener.
	d.signingMu.Lock()
	signL := d.signingListener
	d.signingListener = nil
	d.signingMu.Unlock()
	if signL != nil {
		_ = signL.Close()
	}

	if agentL != nil {
		_ = agentL.Close()
	}
	if controlL != nil {
		_ = controlL.Close()
	}
	for _, c := range conns {
		_ = c.Close()
	}

	d.wg.Wait()

	if agentL != nil {
		_ = os.Remove(d.agentSocketPath)
	}
	if controlL != nil {
		_ = os.Remove(d.controlSocketPath)
	}
	return nil
}

// syncSigningListener reconciles the tailcat signing listener with active devices.
// If no active devices exist, the signing listener is stopped and nil'd out
// (never left running with an empty allow list).
func (d *Daemon) syncSigningListener() (string, error) {
	d.signingMu.Lock()
	defer d.signingMu.Unlock()

	d.mu.Lock()
	closed := d.closed
	runCtx := d.ctx
	d.mu.Unlock()
	if closed || runCtx == nil {
		if d.signingListener != nil {
			_ = d.signingListener.Close()
			d.signingListener = nil
		}
		return "", errors.New("agent: daemon is not running")
	}

	active, err := d.store.ActiveDevices()
	if err != nil {
		return "", err
	}
	allowed := activeNodePublics(active)

	if len(allowed) == 0 {
		if d.signingListener != nil {
			_ = d.signingListener.Close()
			d.signingListener = nil
		}
		return "", nil
	}

	if d.signingListener == nil {
		l, err := d.listenSigning(runCtx, allowed, d.handleSigningConn)
		if err != nil {
			return "", err
		}
		d.mu.Lock()
		closedNow := d.closed
		d.mu.Unlock()
		if closedNow {
			_ = l.Close()
			return "", errors.New("agent: daemon is not running")
		}
		d.signingListener = l
		return l.Addr(), nil
	}

	d.signingListener.SetAllowedClients(allowed)
	return d.signingListener.Addr(), nil
}

func activeNodePublics(devs []state.Device) []key.NodePublic {
	seen := make(map[key.NodePublic]bool, len(devs))
	out := make([]key.NodePublic, 0, len(devs))
	for _, dev := range devs {
		if dev.RevokedAt != nil || dev.NodePublic.IsZero() || seen[dev.NodePublic] {
			continue
		}
		seen[dev.NodePublic] = true
		out = append(out, dev.NodePublic)
	}
	return out
}

func (d *Daemon) isPeerActive(peer key.NodePublic) bool {
	if peer.IsZero() {
		return false
	}
	active, err := d.store.ActiveDevices()
	if err != nil {
		return false
	}
	for _, dev := range active {
		if dev.NodePublic == peer {
			return true
		}
	}
	return false
}

// RevokeDevice marks a device revoked, cancels its in-flight requests, closes any
// open signing connections for that peer, and updates (or stops) the signing listener.
func (d *Daemon) RevokeDevice(id string) error {
	devs, err := d.store.ListDevices()
	if err != nil {
		return err
	}
	var target *state.Device
	for i := range devs {
		if devs[i].ID == id {
			dev := devs[i]
			target = &dev
			break
		}
	}

	if err := d.store.RevokeDevice(id); err != nil {
		return err
	}
	if target != nil && !target.NodePublic.IsZero() {
		d.broker.CancelForDevice(target.NodePublic, state.ErrDeviceRevoked)
		d.closeSigningConnsForPeer(target.NodePublic)
	}
	_, err = d.syncSigningListener()
	return err
}

func (d *Daemon) handleSigningConn(conn *transport.PeerConn) {
	if conn == nil {
		return
	}
	connCtx, connCancel, ok := d.trackSigningConn(conn.PeerKey, conn)
	if !ok {
		_ = conn.Close()
		return
	}
	defer d.wg.Done()
	defer connCancel()
	defer d.untrackSigningConn(conn.PeerKey, conn)
	defer conn.Close()

	for {
		msgType, raw, err := protocol.ReadEnvelope(conn)
		if err != nil {
			if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, net.ErrClosed) {
				return
			}
			_ = writeProtocolError(conn, "bad_request", err.Error())
			return
		}

		// Re-check device active status on every RPC so revoked peers are rejected immediately.
		if !d.isPeerActive(conn.PeerKey) {
			_ = writeProtocolError(conn, "unauthorized", "device is not paired or has been revoked")
			return
		}

		switch msgType {
		case protocol.TypeSyncKeysRequest:
			var req protocol.SyncKeysRequest
			if err := json.Unmarshal(raw, &req); err != nil {
				_ = writeProtocolError(conn, "bad_request", fmt.Sprintf("decode sync_keys: %v", err))
				return
			}
			keys, err := validatePublicKeys(req.Keys)
			if err != nil {
				_ = writeProtocolError(conn, "invalid_key", err.Error())
				continue
			}
			if err := d.store.UpdateDeviceKeys(conn.PeerKey, keys, req.APNsDeviceToken); err != nil {
				_ = writeProtocolError(conn, "sync_failed", err.Error())
				continue
			}
			if err := protocol.WriteFrame(conn, protocol.SyncKeysResponse{
				V:     protocol.Version,
				Type:  protocol.TypeSyncKeysResponse,
				Count: len(keys),
			}); err != nil {
				return
			}

		case protocol.TypePollPendingRequest:
			var req protocol.PollPendingRequest
			if err := json.Unmarshal(raw, &req); err != nil {
				_ = writeProtocolError(conn, "bad_request", fmt.Sprintf("decode poll_pending: %v", err))
				return
			}
			waitSec := req.WaitSeconds
			if waitSec < 0 {
				waitSec = 0
			}
			if waitSec > 30 {
				waitSec = 30
			}
			challenges, err := d.broker.Poll(connCtx, conn.PeerKey, time.Duration(waitSec)*time.Second)
			if err != nil {
				return
			}
			if !d.isPeerActive(conn.PeerKey) {
				_ = writeProtocolError(conn, "unauthorized", "device has been revoked")
				return
			}
			if challenges == nil {
				challenges = []protocol.SignChallenge{}
			}
			if err := protocol.WriteFrame(conn, protocol.PollPendingResponse{
				V:        protocol.Version,
				Type:     protocol.TypePollPendingResponse,
				Requests: challenges,
			}); err != nil {
				return
			}

		case protocol.TypeSubmitDecisionRequest:
			var req protocol.SubmitDecisionRequest
			if err := json.Unmarshal(raw, &req); err != nil {
				_ = writeProtocolError(conn, "bad_request", fmt.Sprintf("decode submit_decision: %v", err))
				return
			}
			resp := d.broker.SubmitDecision(conn.PeerKey, req)
			if err := protocol.WriteFrame(conn, resp); err != nil {
				return
			}

		default:
			_ = writeProtocolError(conn, "unsupported_type", fmt.Sprintf("message type %q not allowed on signing listener", msgType))
		}
	}
}

func (d *Daemon) startPair(hostName string, timeout time.Duration) (*PairSessionInfo, error) {
	d.mu.Lock()
	closed := d.closed
	runCtx := d.ctx
	d.mu.Unlock()
	if closed || runCtx == nil {
		return nil, errors.New("agent: daemon is not running")
	}

	if hostName == "" {
		hostName = d.hostName
	}
	if timeout <= 0 {
		timeout = defaultPairTimeout
	}

	tokenRaw := make([]byte, pairingTokenBytes)
	if _, err := rand.Read(tokenRaw); err != nil {
		return nil, fmt.Errorf("agent: generate pairing token: %w", err)
	}
	token := base64.RawURLEncoding.EncodeToString(tokenRaw)
	clear(tokenRaw)

	sessionID, err := randomID(16)
	if err != nil {
		return nil, err
	}

	sess := &pairSession{
		id:        sessionID,
		token:     token,
		hostName:  hostName,
		expiresAt: d.clock().UTC().Add(timeout),
		done:      make(chan struct{}),
	}

	listener, err := d.listenPairing(runCtx, func(conn *transport.PeerConn) {
		d.handlePairingConn(sess, conn)
	})
	if err != nil {
		return nil, fmt.Errorf("agent: start pairing listener: %w", err)
	}

	uri, err := protocol.FormatPairingURI(protocol.PairingURI{
		Version: protocol.Version,
		Addr:    listener.Addr(),
		Token:   token,
		Name:    hostName,
	})
	if err != nil {
		_ = listener.Close()
		return nil, err
	}

	d.pairMu.Lock()
	if d.pairClosed {
		d.pairMu.Unlock()
		sess.mu.Lock()
		sess.listener = listener
		sess.mu.Unlock()
		sess.finish(nil, errors.New("agent: daemon shutting down"))
		return nil, errors.New("agent: daemon shutting down")
	}
	sess.mu.Lock()
	sess.listener = listener
	sess.timer = time.AfterFunc(timeout, func() {
		sess.expire(errors.New("agent: pairing session timed out"))
	})
	sess.mu.Unlock()
	d.pairSessions[sessionID] = sess
	d.pairMu.Unlock()

	return &PairSessionInfo{
		SessionID:  sessionID,
		PairingURI: uri,
		ExpiresAt:  sess.expiresAt,
	}, nil
}

func (d *Daemon) waitPair(sessionID string, clientGone <-chan struct{}) (*state.Device, error) {
	if sessionID == "" {
		return nil, errors.New("agent: session_id must not be empty")
	}
	d.pairMu.Lock()
	sess, ok := d.pairSessions[sessionID]
	d.pairMu.Unlock()
	if !ok {
		return nil, fmt.Errorf("agent: unknown pairing session %q", sessionID)
	}

	select {
	case <-sess.done:
		d.pairMu.Lock()
		delete(d.pairSessions, sessionID)
		d.pairMu.Unlock()
		return sess.result.dev, sess.result.err
	case <-clientGone:
		return nil, errors.New("agent: wait_pair client disconnected")
	case <-d.runCtx().Done():
		return nil, errors.New("agent: daemon shutting down")
	}
}

func (d *Daemon) handlePairingConn(sess *pairSession, conn *transport.PeerConn) {
	if conn == nil {
		return
	}
	if !d.trackConn(conn) {
		_ = conn.Close()
		return
	}
	defer d.wg.Done()
	defer d.untrackConn(conn)
	defer conn.Close()

	_ = conn.SetReadDeadline(time.Now().Add(pairingConnReadTimeout))
	msgType, raw, err := protocol.ReadEnvelope(conn)
	if err != nil {
		_ = writeProtocolError(conn, "bad_request", err.Error())
		return
	}

	// Pairing listener ONLY handles pair_request; explicitly refuse all signing RPCs.
	if msgType != protocol.TypePairRequest {
		_ = writeProtocolError(conn, "unsupported_type", fmt.Sprintf("message type %q not allowed on pairing listener", msgType))
		return
	}

	var req protocol.PairRequest
	if err := json.Unmarshal(raw, &req); err != nil {
		_ = writeProtocolError(conn, "bad_request", fmt.Sprintf("decode pair_request: %v", err))
		return
	}

	if subtle.ConstantTimeCompare([]byte(req.Token), []byte(sess.token)) != 1 {
		_ = writeProtocolError(conn, "invalid_token", "invalid pairing token")
		return
	}
	if req.DeviceID == "" {
		_ = writeProtocolError(conn, "invalid_request", "device_id must not be empty")
		return
	}
	if conn.PeerKey.IsZero() {
		_ = writeProtocolError(conn, "unauthorized", "missing peer node key")
		return
	}
	keys, err := validatePublicKeys(req.Keys)
	if err != nil {
		_ = writeProtocolError(conn, "invalid_key", err.Error())
		return
	}

	// Single-use claim: only one pairing request may succeed for this session.
	if !sess.tryClaim() {
		_ = writeProtocolError(conn, "pairing_completed", "pairing session already used or expired")
		return
	}

	pushCfg := state.DevicePushConfig{Mode: state.PushNone}
	if req.APNsDeviceToken != "" {
		pushCfg.APNsDeviceToken = req.APNsDeviceToken
		if cfg, err := d.store.LoadConfig(); err == nil &&
			cfg.APNs.TeamID != "" && cfg.APNs.KeyID != "" && cfg.APNs.KeyPath != "" && cfg.APNs.BundleID != "" {
			pushCfg.Mode = state.PushAPNs
		}
	}

	devName := req.DeviceName
	if devName == "" {
		devName = req.DeviceID
	}
	dev := state.Device{
		ID:         req.DeviceID,
		Name:       devName,
		NodePublic: conn.PeerKey,
		Keys:       keys,
		Push:       pushCfg,
		EnrolledAt: d.clock().UTC(),
	}

	prevDev, err := d.store.UpsertDeviceWithPrev(dev)
	if err != nil {
		code := "internal_error"
		if errors.Is(err, state.ErrKeyAlreadyRegistered) {
			code = "invalid_key"
		}
		if werr := writeProtocolError(conn, code, fmt.Sprintf("persist device: %v", err)); werr == nil {
			waitPeerClose(conn, d.pairingDrainTimeout)
		}
		sess.finish(nil, err)
		return
	}

	// Ensure signing listener is started and allows the new peer BEFORE sending PairResponse.
	signingAddr, err := d.syncSigningListener()
	if err == nil && signingAddr == "" {
		err = errors.New("agent: signing listener unavailable")
	}
	if err != nil {
		if rbErr := d.store.RestoreDevice(dev.ID, prevDev); rbErr != nil {
			d.logf("failed to roll back device %s after signing listener error: %v", dev.ID, rbErr)
		}
		if werr := writeProtocolError(conn, "internal_error", fmt.Sprintf("start signing listener: %v", err)); werr == nil {
			waitPeerClose(conn, d.pairingDrainTimeout)
		}
		sess.finish(nil, err)
		return
	}

	resp := protocol.PairResponse{
		V:           protocol.Version,
		Type:        protocol.TypePairResponse,
		HostID:      d.hostID,
		HostName:    sess.hostName,
		SigningAddr: signingAddr,
	}
	if err := protocol.WriteFrame(conn, resp); err != nil {
		sess.finish(&dev, nil)
		return
	}

	waitPeerClose(conn, d.pairingDrainTimeout)

	// Close pairing listener (single-use) and notify WaitPair.
	sess.finish(&dev, nil)
}

// waitPeerClose half-closes the write direction (when supported) and waits up to
// timeout for the peer to finish reading our response and close its side. On
// userspace TCP transports like tailcat, WriteFrame returns as soon as bytes are
// buffered locally; closing the single-use pairing listener immediately tears
// down the WireGuard engine before the buffered response reaches the phone.
func waitPeerClose(conn *transport.PeerConn, timeout time.Duration) {
	if conn == nil || timeout <= 0 {
		return
	}
	if cw, ok := conn.Conn.(interface{ CloseWrite() error }); ok {
		_ = cw.CloseWrite()
	}
	_ = conn.SetReadDeadline(time.Now().Add(timeout))
	defer func() { _ = conn.SetReadDeadline(time.Time{}) }()
	var buf [1]byte
	_, _ = conn.Read(buf[:])
}

func (d *Daemon) status() (*StatusInfo, error) {
	all, err := d.store.ListDevices()
	if err != nil {
		return nil, err
	}
	activeCount := 0
	for _, dev := range all {
		if dev.RevokedAt == nil {
			activeCount++
		}
	}
	signingAddr := d.SigningAddr()
	upstreamPath := ""
	if d.upstream != nil {
		upstreamPath = d.upstream.path
	}
	return &StatusInfo{
		HostID:              d.hostID,
		HostName:            d.hostName,
		AgentSocketPath:     d.agentSocketPath,
		ControlSocketPath:   d.controlSocketPath,
		UpstreamAgentPath:   upstreamPath,
		SigningAddr:         signingAddr,
		SigningActive:       signingAddr != "",
		ActiveDeviceCount:   activeCount,
		TotalDeviceCount:    len(all),
		PendingRequestCount: d.broker.PendingCount(),
		EphemeralCertCount:  d.ephemeral.Count(),
	}, nil
}

func (d *Daemon) listKeys() ([]KeySummary, error) {
	out := d.ephemeral.ListSummaries()

	active, err := d.store.ActiveDevices()
	if err != nil {
		return nil, err
	}
	for _, dev := range active {
		for _, ki := range dev.Keys {
			out = append(out, KeySummary{
				DeviceID:      dev.ID,
				DeviceName:    dev.Name,
				ID:            ki.ID,
				Label:         ki.Label,
				Algorithm:     ki.Algorithm,
				Fingerprint:   ki.Fingerprint,
				PublicKeyBlob: bytes.Clone(ki.PublicKeyBlob),
				Ephemeral:     false,
			})
		}
	}
	return out, nil
}

func validatePublicKeys(keys []protocol.PublicKeyInfo) ([]protocol.PublicKeyInfo, error) {
	out := make([]protocol.PublicKeyInfo, 0, len(keys))
	for i, k := range keys {
		algo, fp, err := crypto.ParsePublicKeyBlob(k.PublicKeyBlob)
		if err != nil {
			return nil, fmt.Errorf("key[%d]: %w", i, err)
		}
		if crypto.IsCertAlgorithm(algo) {
			return nil, fmt.Errorf("key[%d]: certificate blobs are not allowed as device keys (%q)", i, algo)
		}
		if pub, err := ssh.ParsePublicKey(k.PublicKeyBlob); err == nil {
			if _, isCert := pub.(*ssh.Certificate); isCert {
				return nil, fmt.Errorf("key[%d]: certificate blobs are not allowed as device keys (%q)", i, algo)
			}
		}
		if k.Algorithm != "" && k.Algorithm != algo {
			return nil, fmt.Errorf("key[%d]: algorithm %q does not match blob type %q", i, k.Algorithm, algo)
		}
		if k.Fingerprint != "" && k.Fingerprint != fp {
			return nil, fmt.Errorf("key[%d]: fingerprint %q does not match blob %q", i, k.Fingerprint, fp)
		}
		out = append(out, protocol.PublicKeyInfo{
			ID:            k.ID,
			Label:         k.Label,
			Algorithm:     algo,
			PublicKeyBlob: bytes.Clone(k.PublicKeyBlob),
			Fingerprint:   fp,
		})
	}
	return out, nil
}

func writeProtocolError(w io.Writer, code, message string) error {
	return protocol.WriteFrame(w, protocol.ErrorResponse{
		V:       protocol.Version,
		Type:    protocol.TypeError,
		Code:    code,
		Message: message,
	})
}

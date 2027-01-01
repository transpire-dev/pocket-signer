// Copyright 2027 Gavin Carothers
// SPDX-License-Identifier: Apache-2.0

package transport

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"sync/atomic"

	"github.com/tailscale/tailcat"
	"github.com/transpire-dev/pocket-signer/internal/protocol"
	"tailscale.com/tailcfg"
	"tailscale.com/types/key"
	"tailscale.com/wgengine/filter"
)

// PeerConn is a stream connection paired with the peer's WireGuard node key.
type PeerConn struct {
	net.Conn
	PeerKey key.NodePublic
}

// Dialer opens authenticated connections to a remote listener address and port.
type Dialer interface {
	Dial(ctx context.Context, addr string, port uint16) (*PeerConn, error)
}

// Listener accepts authenticated peer connections and enforces an allow-list.
// For tailcat signing listeners, tailcat.Server has no RemoveAllowedClient and
// treats an empty allow-list as "allow everyone", so SetAllowedClients stops
// the server when given an empty list and restarts it when any peer is removed.
type Listener interface {
	Addr() string
	AllowClient(k key.NodePublic)
	SetAllowedClients(keys []key.NodePublic)
	Close() error
}

// ServerIdentity holds a persisted tailcat server identity and its pinned DERP
// region. PresharedKey is secret; treat the whole identity and derived Addr as
// sensitive.
type ServerIdentity struct {
	Private      key.NodePrivate      `json:"private"`
	PresharedKey tailcat.PresharedKey `json:"preshared_key"`
	Region       *tailcfg.DERPRegion  `json:"region"`
}

func (id *ServerIdentity) valid() bool {
	return id != nil && !id.Private.IsZero() && !id.PresharedKey.IsZero() && id.Region != nil && id.Region.RegionID != 0
}

// ServerConfig configures ListenTailcat.
type ServerConfig struct {
	Identity   *ServerIdentity
	DERPMapURL string
	LogOut     io.Writer
}

type clientKeyFile struct {
	Private key.NodePrivate `json:"private"`
}

// NodeAddr returns the IPv6 address tailcat assigns to node key k inside its
// tunnel: fd7a:115c:a1e0::/48 followed by the first 10 bytes of k.Raw32().
// This reproduces tailcat v0.7.0's unexported tcAddrForKey.
func NodeAddr(k key.NodePublic) netip.Addr {
	var a [16]byte
	a[0], a[1], a[2], a[3], a[4], a[5] = 0xfd, 0x7a, 0x11, 0x5c, 0xa1, 0xe0
	raw := k.Raw32()
	copy(a[6:], raw[:10])
	return netip.AddrFrom16(a)
}

// ListenTailcat starts a tailcat signing listener on protocol.SigningPort
// using cfg.Identity, admitting only the keys in allowed. It refuses to start
// if TS_DEBUG_ADDR is set or if allowed is empty (because tailcat treats an
// empty AllowedClients slice as allowing everyone).
func ListenTailcat(ctx context.Context, cfg ServerConfig, allowed []key.NodePublic, onConn func(*PeerConn)) (Listener, error) {
	if err := RefuseDebugAddr(); err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if len(allowed) == 0 {
		return nil, errors.New("transport: refusing to listen with an empty allow list")
	}
	if !cfg.Identity.valid() {
		return nil, errors.New("transport: invalid or incomplete server identity")
	}
	if onConn == nil {
		return nil, errors.New("transport: onConn callback must not be nil")
	}

	l := &tailcatListener{
		cfg:     cfg,
		onConn:  onConn,
		allowed: make(map[key.NodePublic]bool, len(allowed)),
		byAddr:  make(map[netip.Addr]key.NodePublic, len(allowed)),
	}
	for _, k := range allowed {
		l.allowed[k] = true
		l.byAddr[NodeAddr(k)] = k
	}
	l.logf = redactingLogf(&l.secret, cfg.LogOut)

	srv, err := l.newServer(slices.Clone(allowed))
	if err != nil {
		return nil, err
	}
	addr := string(srv.TailcatAddr())
	l.addr = addr
	l.secret.Store(addr)

	l.mu.Lock()
	l.srv = srv
	// context.AfterFunc runs its callback in a separate goroutine, so calling
	// it under l.mu cannot deadlock and ensures l.stopCtx is set before Close.
	l.stopCtx = context.AfterFunc(ctx, func() { _ = l.Close() })
	l.mu.Unlock()

	l.logf("tailcat signing listener started; address %s", Redact(addr, addr))
	return l, nil
}

type tailcatListener struct {
	cfg    ServerConfig
	onConn func(*PeerConn)
	logf   func(format string, args ...any)
	secret atomic.Value
	addr   string

	// reconfigMu serializes server start/stop/restart so old.Close() never runs
	// while holding mu (which handleConn briefly acquires).
	reconfigMu sync.Mutex

	mu      sync.Mutex
	srv     *tailcat.Server
	stopCtx func() bool
	allowed map[key.NodePublic]bool
	byAddr  map[netip.Addr]key.NodePublic
	closed  bool
}

func (l *tailcatListener) newServer(allowed []key.NodePublic) (*tailcat.Server, error) {
	srv := &tailcat.Server{
		Key:            l.cfg.Identity.Private,
		PresharedKey:   l.cfg.Identity.PresharedKey,
		Region:         l.cfg.Identity.Region,
		DERPMapURL:     l.cfg.DERPMapURL,
		AllowedClients: allowed,
		ServedTCPPorts: []filter.PortRange{{First: protocol.SigningPort, Last: protocol.SigningPort}},
		Logf:           l.logf,
		OnTCP: func(port uint16) func(net.Conn) {
			if port != protocol.SigningPort {
				return nil
			}
			return l.handleConn
		},
	}
	if err := srv.Start(); err != nil {
		return nil, fmt.Errorf("transport: start tailcat server: %w", err)
	}
	return srv, nil
}

func (l *tailcatListener) handleConn(c net.Conn) {
	ap, err := netip.ParseAddrPort(c.RemoteAddr().String())
	if err != nil {
		l.logf("tailcat: dropping connection with unparseable remote addr %q: %v", c.RemoteAddr().String(), err)
		c.Close()
		return
	}
	l.mu.Lock()
	peerKey, ok := l.byAddr[ap.Addr()]
	closed := l.closed
	l.mu.Unlock()
	if !ok || closed {
		c.Close()
		return
	}
	go l.onConn(&PeerConn{Conn: c, PeerKey: peerKey})
}

func (l *tailcatListener) Addr() string {
	return l.addr
}

func (l *tailcatListener) AllowClient(k key.NodePublic) {
	l.reconfigMu.Lock()
	defer l.reconfigMu.Unlock()

	l.mu.Lock()
	if l.closed {
		l.mu.Unlock()
		return
	}
	l.allowed[k] = true
	l.byAddr[NodeAddr(k)] = k
	srv := l.srv
	if srv != nil {
		l.mu.Unlock()
		srv.AddAllowedClient(k)
		return
	}
	keys := l.allowedSliceLocked()
	l.mu.Unlock()

	newSrv, err := l.newServer(keys)
	if err != nil {
		l.logf("tailcat: failed to restart signing listener after allowing client: %v", err)
		return
	}
	l.mu.Lock()
	if l.closed || len(l.allowed) == 0 {
		l.mu.Unlock()
		_ = newSrv.Close()
		return
	}
	l.srv = newSrv
	l.mu.Unlock()
}

func (l *tailcatListener) SetAllowedClients(keys []key.NodePublic) {
	l.reconfigMu.Lock()
	defer l.reconfigMu.Unlock()

	newAllowed := make(map[key.NodePublic]bool, len(keys))
	newByAddr := make(map[netip.Addr]key.NodePublic, len(keys))
	for _, k := range keys {
		newAllowed[k] = true
		newByAddr[NodeAddr(k)] = k
	}

	l.mu.Lock()
	if l.closed {
		l.mu.Unlock()
		return
	}
	removed := false
	for k := range l.allowed {
		if !newAllowed[k] {
			removed = true
			break
		}
	}
	var added []key.NodePublic
	for k := range newAllowed {
		if !l.allowed[k] {
			added = append(added, k)
		}
	}
	l.allowed = newAllowed
	l.byAddr = newByAddr
	oldSrv := l.srv

	// Never leave tailcat running with an empty allow-list.
	if len(newAllowed) == 0 {
		l.srv = nil
		l.mu.Unlock()
		if oldSrv != nil {
			_ = oldSrv.Close()
			l.logf("tailcat: stopped signing listener because allow list is empty")
		}
		return
	}

	if oldSrv != nil && !removed {
		l.mu.Unlock()
		for _, k := range added {
			oldSrv.AddAllowedClient(k)
		}
		return
	}

	l.srv = nil
	desired := l.allowedSliceLocked()
	l.mu.Unlock()

	if oldSrv != nil {
		_ = oldSrv.Close()
	}
	newSrv, err := l.newServer(desired)
	if err != nil {
		// Fail closed: leave l.srv nil so revoked peers cannot connect.
		l.logf("tailcat: failed to restart signing listener after allow-list change: %v", err)
		return
	}
	l.mu.Lock()
	if l.closed || len(l.allowed) == 0 {
		l.mu.Unlock()
		_ = newSrv.Close()
		return
	}
	l.srv = newSrv
	l.mu.Unlock()
}

func (l *tailcatListener) allowedSliceLocked() []key.NodePublic {
	keys := make([]key.NodePublic, 0, len(l.allowed))
	for k := range l.allowed {
		keys = append(keys, k)
	}
	return keys
}

func (l *tailcatListener) Close() error {
	l.reconfigMu.Lock()
	defer l.reconfigMu.Unlock()

	l.mu.Lock()
	if l.closed {
		l.mu.Unlock()
		return nil
	}
	l.closed = true
	srv := l.srv
	l.srv = nil
	stopCtx := l.stopCtx
	l.stopCtx = nil
	l.mu.Unlock()

	if stopCtx != nil {
		stopCtx()
	}
	if srv != nil {
		return srv.Close()
	}
	return nil
}

// ListenTailcatPairing starts a short-lived pairing listener with a fresh
// ephemeral identity (never persisted to disk) serving only
// protocol.PairingPort. The random tailcat address acts as the bearer
// capability for reaching the listener. Incoming peer keys are resolved from
// tailcat's WireGuard peer status via NodeAddr.
func ListenTailcatPairing(ctx context.Context, derpMapURL string, onConn func(*PeerConn)) (Listener, error) {
	if err := RefuseDebugAddr(); err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if onConn == nil {
		return nil, errors.New("transport: onConn callback must not be nil")
	}
	region, err := pickRegion(ctx, derpMapURL)
	if err != nil {
		return nil, err
	}

	l := &pairingListener{onConn: onConn}
	l.logf = redactingLogf(&l.secret, nil)
	srv := &tailcat.Server{
		Key:            key.NewNode(),
		PresharedKey:   tailcat.NewPresharedKey(),
		Region:         region,
		DERPMapURL:     derpMapURL,
		ServedTCPPorts: []filter.PortRange{{First: protocol.PairingPort, Last: protocol.PairingPort}},
		Logf:           l.logf,
		OnTCP: func(port uint16) func(net.Conn) {
			if port != protocol.PairingPort {
				return nil
			}
			return l.handleConn
		},
	}
	l.srv = srv
	if err := srv.Start(); err != nil {
		return nil, fmt.Errorf("transport: start pairing listener: %w", err)
	}
	addr := string(srv.TailcatAddr())
	l.addr = addr
	l.secret.Store(addr)

	l.mu.Lock()
	// context.AfterFunc runs its callback in a separate goroutine, so calling
	// it under l.mu cannot deadlock and ensures l.stopCtx is set before Close.
	l.stopCtx = context.AfterFunc(ctx, func() { _ = l.Close() })
	l.mu.Unlock()
	return l, nil
}

type pairingListener struct {
	onConn func(*PeerConn)
	logf   func(format string, args ...any)
	secret atomic.Value
	addr   string

	mu      sync.Mutex
	srv     *tailcat.Server
	stopCtx func() bool
	closed  bool
}

func (l *pairingListener) handleConn(c net.Conn) {
	l.mu.Lock()
	srv := l.srv
	closed := l.closed
	l.mu.Unlock()
	if closed || srv == nil {
		c.Close()
		return
	}
	peerKey := resolvePeerKey(srv, c.RemoteAddr())
	if peerKey.IsZero() {
		l.logf("tailcat pairing: dropping connection with unresolved peer key from %s", c.RemoteAddr())
		c.Close()
		return
	}
	go l.onConn(&PeerConn{Conn: c, PeerKey: peerKey})
}

// resolvePeerKey finds the WireGuard node public key matching remote by
// checking tailcat's status peer map (populated before the server sends its
// meow ack). magicsock and wgengine key Status.Peer by NodePublic and leave
// TailscaleIPs unset, so matching NodeAddr(pk) against remote's IP is exact.
func resolvePeerKey(srv *tailcat.Server, remote net.Addr) key.NodePublic {
	ap, err := netip.ParseAddrPort(remote.String())
	if err != nil {
		return key.NodePublic{}
	}
	st := srv.Status()
	if st == nil {
		return key.NodePublic{}
	}
	for pk := range st.Peer {
		if NodeAddr(pk) == ap.Addr() {
			return pk
		}
	}
	return key.NodePublic{}
}

func (l *pairingListener) Addr() string { return l.addr }

func (l *pairingListener) AllowClient(key.NodePublic) {}

func (l *pairingListener) SetAllowedClients(keys []key.NodePublic) {
	if len(keys) == 0 {
		_ = l.Close()
	}
}

func (l *pairingListener) Close() error {
	l.mu.Lock()
	if l.closed {
		l.mu.Unlock()
		return nil
	}
	l.closed = true
	srv := l.srv
	l.srv = nil
	stopCtx := l.stopCtx
	l.stopCtx = nil
	l.mu.Unlock()
	if stopCtx != nil {
		stopCtx()
	}
	if srv != nil {
		return srv.Close()
	}
	return nil
}

// NewTailcatDialer returns a Dialer using clientKey as its WireGuard identity.
// It refuses to run if TS_DEBUG_ADDR is set or clientKey is zero.
func NewTailcatDialer(clientKey key.NodePrivate, derpMapURL string, logOut io.Writer) (Dialer, error) {
	if err := RefuseDebugAddr(); err != nil {
		return nil, err
	}
	if clientKey.IsZero() {
		return nil, errors.New("transport: client key must not be zero")
	}
	return &tailcatDialer{
		clientKey:  clientKey,
		derpMapURL: derpMapURL,
		logOut:     logOut,
	}, nil
}

type tailcatDialer struct {
	clientKey  key.NodePrivate
	derpMapURL string
	logOut     io.Writer
}

func (d *tailcatDialer) Dial(ctx context.Context, addr string, port uint16) (*PeerConn, error) {
	if err := RefuseDebugAddr(); err != nil {
		return nil, err
	}
	ci, err := tailcat.ParseAddr(tailcat.Addr(addr))
	if err != nil {
		return nil, fmt.Errorf("transport: parse tailcat address: %w", err)
	}
	client := tailcat.NewClient(tailcat.Addr(addr))
	client.Key = d.clientKey
	client.DERPMapURL = d.derpMapURL
	client.Logf = clientLogf(addr, d.logOut)

	conn, err := client.DialTCPPort(ctx, port)
	if err != nil {
		_ = client.Close()
		return nil, fmt.Errorf("transport: connect over tailcat: %w", err)
	}
	return &PeerConn{
		Conn:    &clientConn{Conn: conn, client: client},
		PeerKey: ci.ServerPublic.NodePublic,
	}, nil
}

type clientConn struct {
	net.Conn
	client *tailcat.Client
}

func (c *clientConn) Close() error {
	err := c.Conn.Close()
	_ = c.client.Close()
	return err
}

func pickRegion(ctx context.Context, derpMapURL string) (*tailcfg.DERPRegion, error) {
	ci := &tailcat.ConnInfo{RegionID: -1}
	opts := []any{tailcat.ExpandForServer}
	if derpMapURL != "" {
		opts = append(opts, tailcat.DERPMapURL(derpMapURL))
	}
	if err := ci.Expand(ctx, opts...); err != nil {
		return nil, fmt.Errorf("transport: pick DERP region: %w", err)
	}
	if len(ci.Region) != 1 {
		return nil, fmt.Errorf("transport: pick DERP region: got %d regions, want 1", len(ci.Region))
	}
	return ci.Region[0], nil
}

// LoadOrCreateServerKey loads the server identity at path, creating and saving
// a new identity with a freshly selected DERP region if the file does not
// exist. Files are written atomically with mode 0600, and any existing file
// accessible to group or others (mode & 0077 != 0) is rejected.
func LoadOrCreateServerKey(ctx context.Context, path string, derpMapURL string) (*ServerIdentity, error) {
	id, err := loadServerKey(path)
	if err != nil || id != nil {
		return id, err
	}
	region, err := pickRegion(ctx, derpMapURL)
	if err != nil {
		return nil, err
	}
	log.Printf("tailcat DERP region %d (%s) chosen for new server identity", region.RegionID, region.RegionName)
	id = &ServerIdentity{
		Private:      key.NewNode(),
		PresharedKey: tailcat.NewPresharedKey(),
		Region:       region,
	}
	err = writeSecretJSON(path, id)
	if errors.Is(err, fs.ErrExist) {
		return loadServerKey(path)
	}
	if err != nil {
		return nil, err
	}
	return id, nil
}

func loadServerKey(path string) (*ServerIdentity, error) {
	var id ServerIdentity
	if err := readSecretJSON(path, &id); err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	if !id.valid() {
		return nil, fmt.Errorf("transport: %s is incomplete; delete it to create a new identity", path)
	}
	return &id, nil
}

// LoadOrCreateClientKey loads the client node private key at path, creating it
// atomically with mode 0600 if absent. Any existing file with group/other
// permissions (mode & 0077 != 0) is rejected.
func LoadOrCreateClientKey(path string) (key.NodePrivate, error) {
	k, err := loadClientKey(path)
	if !errors.Is(err, fs.ErrNotExist) {
		return k, err
	}
	k = key.NewNode()
	err = writeSecretJSON(path, clientKeyFile{Private: k})
	if errors.Is(err, fs.ErrExist) {
		return loadClientKey(path)
	}
	if err != nil {
		return key.NodePrivate{}, err
	}
	return k, nil
}

func loadClientKey(path string) (key.NodePrivate, error) {
	var k clientKeyFile
	if err := readSecretJSON(path, &k); err != nil {
		return key.NodePrivate{}, err
	}
	if k.Private.IsZero() {
		return key.NodePrivate{}, fmt.Errorf("transport: %s holds no private key", path)
	}
	return k.Private, nil
}

func readSecretJSON(path string, v any) error {
	info, err := os.Stat(path)
	if err != nil {
		return err
	}
	if perm := info.Mode().Perm(); perm&0o077 != 0 {
		return fmt.Errorf("transport: %s has mode %04o; must be 0600", path, perm)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	if err := json.Unmarshal(data, v); err != nil {
		return fmt.Errorf("transport: parse %s: %w", path, err)
	}
	return nil
}

// writeSecretJSON creates path with mode 0600 via temp file + hard link so no
// reader observes a partial write and concurrent creators do not clobber each
// other. An existing file causes an error satisfying fs.ErrExist.
func writeSecretJSON(path string, v any) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("transport: create directory %s: %w", dir, err)
	}
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return fmt.Errorf("transport: marshal %s: %w", path, err)
	}
	tmp, err := os.CreateTemp(dir, ".new-*") // always created with mode 0600
	if err != nil {
		return fmt.Errorf("transport: create temp file for %s: %w", path, err)
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)

	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("transport: write %s: %w", path, err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("transport: sync %s: %w", path, err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("transport: close %s: %w", path, err)
	}
	if err := publishSecretFile(tmpName, path); err != nil {
		return fmt.Errorf("transport: publish %s: %w", path, err)
	}
	return nil
}

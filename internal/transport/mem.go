// Copyright 2027 Gavin Carothers
// SPDX-License-Identifier: Apache-2.0

package transport

import (
	"context"
	"errors"
	"fmt"
	"net"
	"sync"

	"github.com/transpire-dev/pocket-signer/internal/protocol"
	"tailscale.com/types/key"
)

// MemNetwork is an in-memory net.Pipe transport implementing Listener and
// Dialer with real key.NodePublic identities and strict AllowedClients
// enforcement for fast deterministic tests.
type MemNetwork struct {
	mu        sync.Mutex
	listeners map[string]*memListener
	nextID    int
}

// NewMemNetwork returns an empty in-memory network.
func NewMemNetwork() *MemNetwork {
	return &MemNetwork{
		listeners: make(map[string]*memListener),
	}
}

// Listen starts an in-memory signing listener on protocol.SigningPort. It
// refuses an empty allowed list, matching ListenTailcat.
func (n *MemNetwork) Listen(allowed []key.NodePublic, onConn func(*PeerConn)) (Listener, error) {
	if len(allowed) == 0 {
		return nil, errors.New("transport: refusing to listen with an empty allow list")
	}
	return n.listen(protocol.SigningPort, false, allowed, onConn)
}

// ListenPairing starts an in-memory pairing listener on protocol.PairingPort
// that admits any peer, matching ListenTailcatPairing.
func (n *MemNetwork) ListenPairing(onConn func(*PeerConn)) (Listener, error) {
	return n.listen(protocol.PairingPort, true, nil, onConn)
}

func (n *MemNetwork) listen(port uint16, open bool, allowed []key.NodePublic, onConn func(*PeerConn)) (Listener, error) {
	if onConn == nil {
		return nil, errors.New("transport: onConn callback must not be nil")
	}
	n.mu.Lock()
	defer n.mu.Unlock()

	n.nextID++
	addr := fmt.Sprintf("mem-%d", n.nextID)
	l := &memListener{
		net:       n,
		addr:      addr,
		port:      port,
		serverPub: key.NewNode().Public(),
		open:      open,
		allowed:   make(map[key.NodePublic]bool, len(allowed)),
		onConn:    onConn,
	}
	for _, k := range allowed {
		l.allowed[k] = true
	}
	n.listeners[addr] = l
	return l, nil
}

// Dialer returns a Dialer authenticated with clientKey.
func (n *MemNetwork) Dialer(clientKey key.NodePrivate) Dialer {
	return &memDialer{
		net:       n,
		clientPub: clientKey.Public(),
	}
}

type memListener struct {
	net       *MemNetwork
	addr      string
	port      uint16
	serverPub key.NodePublic
	onConn    func(*PeerConn)

	mu      sync.Mutex
	open    bool
	allowed map[key.NodePublic]bool
	closed  bool
}

func (l *memListener) Addr() string {
	return l.addr
}

func (l *memListener) AllowClient(k key.NodePublic) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closed {
		return
	}
	l.allowed[k] = true
}

func (l *memListener) SetAllowedClients(keys []key.NodePublic) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closed {
		return
	}
	// Empty list denies all peers, never opens the listener.
	l.open = false
	next := make(map[key.NodePublic]bool, len(keys))
	for _, k := range keys {
		next[k] = true
	}
	l.allowed = next
}

func (l *memListener) Close() error {
	l.mu.Lock()
	if l.closed {
		l.mu.Unlock()
		return nil
	}
	l.closed = true
	l.mu.Unlock()

	l.net.mu.Lock()
	delete(l.net.listeners, l.addr)
	l.net.mu.Unlock()
	return nil
}

type memDialer struct {
	net       *MemNetwork
	clientPub key.NodePublic
}

func (d *memDialer) Dial(ctx context.Context, addr string, port uint16) (*PeerConn, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	d.net.mu.Lock()
	l := d.net.listeners[addr]
	d.net.mu.Unlock()
	if l == nil {
		return nil, fmt.Errorf("transport: no listener at %s", addr)
	}

	l.mu.Lock()
	closed := l.closed
	portOK := l.port == port
	permitted := l.open || l.allowed[d.clientPub]
	l.mu.Unlock()

	if closed {
		return nil, fmt.Errorf("transport: listener %s is closed", addr)
	}
	if !portOK {
		return nil, fmt.Errorf("transport: port %d not served at %s", port, addr)
	}
	if !permitted {
		return nil, fmt.Errorf("transport: peer %s not allowed", Redact(d.clientPub.String(), ""))
	}

	clientConn, serverConn := net.Pipe()
	go l.onConn(&PeerConn{Conn: serverConn, PeerKey: d.clientPub})
	return &PeerConn{Conn: clientConn, PeerKey: l.serverPub}, nil
}

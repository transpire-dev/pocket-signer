// Copyright 2027 Gavin Carothers
// SPDX-License-Identifier: Apache-2.0

package transport

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/tailscale/tailcat"
	"github.com/transpire-dev/pocket-signer/internal/protocol"
	"tailscale.com/tailcfg"
	"tailscale.com/types/key"
)

func TestRedact(t *testing.T) {
	fullAddr := "tcomFwWCABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789abcdefghijklmnopqrstuvwxyz"
	otherAddr := "tcZZYYXX00112233445566778899aabbccddeeff00112233445566778899"
	nodeKey := "nodekey:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	discoKey := "discokey:fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210"
	psk := "psk:aabbccddeeff00112233445566778899aabbccddeeff00112233445566778899"

	tests := []struct {
		name string
		msg  string
		addr string
		want string
	}{
		{
			name: "known address replaced with 12-char prefix",
			msg:  "connecting to " + fullAddr + " (retry " + fullAddr + ")",
			addr: fullAddr,
			want: "connecting to " + fullAddr[:12] + "… (retry " + fullAddr[:12] + "…)",
		},
		{
			name: "short address unchanged",
			msg:  "addr tcshort",
			addr: "tcshort",
			want: "addr tcshort",
		},
		{
			name: "unknown long tailcat address redacted",
			msg:  "leaked " + otherAddr + " in error",
			addr: "",
			want: "leaked " + otherAddr[:12] + "… in error",
		},
		{
			name: "normal tc words untouched",
			msg:  "tcp listener ready in tcptest",
			addr: "",
			want: "tcp listener ready in tcptest",
		},
		{
			name: "nodekey discokey psk redacted to 4 hex chars",
			msg:  "peer " + nodeKey + " disco " + discoKey + " key " + psk,
			addr: "",
			want: "peer nodekey:0123… disco discokey:fedc… key psk:aabb…",
		},
		{
			name: "uppercase hex key tokens redacted",
			msg:  "nodekey:ABCD1234567890",
			addr: "",
			want: "nodekey:ABCD…",
		},
		{
			name: "unrelated prefix untouched",
			msg:  "sha256:0123456789abcdef",
			addr: "",
			want: "sha256:0123456789abcdef",
		},
		{
			name: "combined address and keys redacted",
			msg:  "addr=" + fullAddr + " node=" + nodeKey + " psk=" + psk,
			addr: fullAddr,
			want: "addr=" + fullAddr[:12] + "… node=nodekey:0123… psk=psk:aabb…",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := Redact(tc.msg, tc.addr)
			if got != tc.want {
				t.Errorf("Redact(%q, %q)\n got: %q\nwant: %q", tc.msg, tc.addr, got, tc.want)
			}
		})
	}
}

func TestFilterTailcatLog(t *testing.T) {
	addr := "tcomFwWCABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
	dropped := []string{
		"[v1] verbose detail",
		"wg: [v2] packet dump",
		"magicsock: [warning] failed to force-set UDP read buffer size: operation not permitted",
		"magicsock: [warning] failed to force-set UDP write buffer size: operation not permitted",
		"  NetworkMap: {\"NodeKey\":\"nodekey:0123456789abcdef\"}",
	}
	for _, msg := range dropped {
		if got, ok := filterTailcatLog(msg, addr); ok {
			t.Errorf("filterTailcatLog(%q) kept %q, want dropped", msg, got)
		}
	}

	msg := "derp: connected to " + addr + " with nodekey:0123456789abcdef"
	got, ok := filterTailcatLog(msg, addr)
	if !ok {
		t.Fatalf("filterTailcatLog(%q) dropped message, want kept", msg)
	}
	want := "derp: connected to " + addr[:12] + "… with nodekey:0123…"
	if got != want {
		t.Errorf("got %q, want %q", got, want)
	}
}

func TestRefuseDebugAddr(t *testing.T) {
	t.Setenv("TS_DEBUG_ADDR", "")
	if err := RefuseDebugAddr(); err != nil {
		t.Fatalf("RefuseDebugAddr() with empty env = %v, want nil", err)
	}

	t.Setenv("TS_DEBUG_ADDR", "1")
	if err := RefuseDebugAddr(); err == nil {
		t.Fatal("RefuseDebugAddr() with TS_DEBUG_ADDR=1 returned nil, want error")
	}

	ctx := context.Background()
	id := testServerIdentity()
	peer := key.NewNode().Public()

	if _, err := ListenTailcat(ctx, ServerConfig{Identity: id}, []key.NodePublic{peer}, func(*PeerConn) {}); err == nil {
		t.Error("ListenTailcat with TS_DEBUG_ADDR=1 returned nil, want error")
	}
	if _, err := ListenTailcatPairing(ctx, "", func(*PeerConn) {}); err == nil {
		t.Error("ListenTailcatPairing with TS_DEBUG_ADDR=1 returned nil, want error")
	}
	if _, err := NewTailcatDialer(key.NewNode(), "", nil); err == nil {
		t.Error("NewTailcatDialer with TS_DEBUG_ADDR=1 returned nil, want error")
	}
}

func TestLoadOrCreateClientKey(t *testing.T) {
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "keys", "client.json")

	k1, err := LoadOrCreateClientKey(keyPath)
	if err != nil {
		t.Fatalf("LoadOrCreateClientKey create: %v", err)
	}
	if k1.IsZero() {
		t.Fatal("created client key is zero")
	}

	info, err := os.Stat(keyPath)
	if err != nil {
		t.Fatalf("stat keyPath: %v", err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Errorf("client key mode = %04o, want 0600", perm)
	}

	k2, err := LoadOrCreateClientKey(keyPath)
	if err != nil {
		t.Fatalf("LoadOrCreateClientKey reload: %v", err)
	}
	if k2.Public() != k1.Public() {
		t.Errorf("reloaded key public mismatch: got %v, want %v", k2.Public(), k1.Public())
	}

	for _, badMode := range []os.FileMode{0o644, 0o640, 0o604} {
		if err := os.Chmod(keyPath, badMode); err != nil {
			t.Fatalf("chmod %04o: %v", badMode, err)
		}
		if _, err := LoadOrCreateClientKey(keyPath); err == nil {
			t.Errorf("LoadOrCreateClientKey with mode %04o returned nil, want error", badMode)
		}
	}

	zeroPath := filepath.Join(dir, "zero.json")
	if err := os.WriteFile(zeroPath, []byte(`{}`), 0o600); err != nil {
		t.Fatalf("write zero key: %v", err)
	}
	if _, err := LoadOrCreateClientKey(zeroPath); err == nil {
		t.Error("LoadOrCreateClientKey with zero key returned nil, want error")
	}
}

func TestLoadOrCreateServerKey(t *testing.T) {
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "server.json")

	// Mock DERP map server returning one unreachable region so Expand falls back
	// without hitting the public internet.
	dm := &tailcfg.DERPMap{
		Regions: map[tailcfg.DERPRegionID]*tailcfg.DERPRegion{
			901: {
				RegionID:   901,
				RegionCode: "test",
				RegionName: "Test Region",
				Nodes: []*tailcfg.DERPNode{{
					Name:     "901a",
					RegionID: 901,
					HostName: "127.0.0.1",
					DERPPort: 1,
					STUNPort: -1,
				}},
			},
		},
	}
	dmBytes, err := json.Marshal(dm)
	if err != nil {
		t.Fatalf("marshal derp map: %v", err)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(dmBytes)
	}))
	defer srv.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	id1, err := LoadOrCreateServerKey(ctx, keyPath, srv.URL)
	if err != nil {
		t.Fatalf("LoadOrCreateServerKey create: %v", err)
	}
	if id1.Private.IsZero() || id1.PresharedKey.IsZero() || id1.Region == nil || id1.Region.RegionID != 901 {
		t.Fatalf("unexpected created identity: %+v", id1)
	}

	info, err := os.Stat(keyPath)
	if err != nil {
		t.Fatalf("stat server key: %v", err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Errorf("server key mode = %04o, want 0600", perm)
	}

	// Reload without network access (bad URL proves pinned region is reused).
	id2, err := LoadOrCreateServerKey(ctx, keyPath, "http://127.0.0.1:1/unreachable")
	if err != nil {
		t.Fatalf("LoadOrCreateServerKey reload: %v", err)
	}
	if id2.Private.Public() != id1.Private.Public() {
		t.Errorf("reloaded server public mismatch")
	}
	if !id2.PresharedKey.Equal(id1.PresharedKey) {
		t.Errorf("reloaded server PSK mismatch")
	}
	if id2.Region == nil || id2.Region.RegionID != 901 {
		t.Errorf("reloaded server region = %+v, want region 901", id2.Region)
	}

	if err := os.Chmod(keyPath, 0o644); err != nil {
		t.Fatalf("chmod 0644: %v", err)
	}
	if _, err := LoadOrCreateServerKey(ctx, keyPath, srv.URL); err == nil {
		t.Error("LoadOrCreateServerKey with mode 0644 returned nil, want error")
	}

	incompletePath := filepath.Join(dir, "incomplete.json")
	if err := os.WriteFile(incompletePath, []byte(`{"private":"`+key.NewNode().Public().String()+`"}`), 0o600); err != nil {
		t.Fatalf("write incomplete: %v", err)
	}
	if _, err := LoadOrCreateServerKey(ctx, incompletePath, srv.URL); err == nil {
		t.Error("LoadOrCreateServerKey with incomplete file returned nil, want error")
	}
}

func TestListenTailcatValidation(t *testing.T) {
	t.Setenv("TS_DEBUG_ADDR", "")
	ctx := context.Background()
	id := testServerIdentity()

	if _, err := ListenTailcat(ctx, ServerConfig{Identity: id}, nil, func(*PeerConn) {}); err == nil {
		t.Error("ListenTailcat(nil allowed) returned nil, want error")
	}
	if _, err := ListenTailcat(ctx, ServerConfig{Identity: id}, []key.NodePublic{}, func(*PeerConn) {}); err == nil {
		t.Error("ListenTailcat(empty allowed) returned nil, want error")
	}
	peer := key.NewNode().Public()
	if _, err := ListenTailcat(ctx, ServerConfig{}, []key.NodePublic{peer}, func(*PeerConn) {}); err == nil {
		t.Error("ListenTailcat(nil identity) returned nil, want error")
	}
	if _, err := ListenTailcat(ctx, ServerConfig{Identity: id}, []key.NodePublic{peer}, nil); err == nil {
		t.Error("ListenTailcat(nil onConn) returned nil, want error")
	}

	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := ListenTailcat(canceled, ServerConfig{Identity: id}, []key.NodePublic{peer}, func(*PeerConn) {}); !errors.Is(err, context.Canceled) {
		t.Errorf("ListenTailcat(canceled ctx) = %v, want context.Canceled", err)
	}
	if _, err := ListenTailcatPairing(canceled, "", func(*PeerConn) {}); !errors.Is(err, context.Canceled) {
		t.Errorf("ListenTailcatPairing(canceled ctx) = %v, want context.Canceled", err)
	}
}

func TestListenerCloseReleasesContextHook(t *testing.T) {
	t.Run("tailcatListener", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		var fired atomic.Bool
		var stopped atomic.Bool
		l := &tailcatListener{}
		stop := context.AfterFunc(ctx, func() {
			fired.Store(true)
			_ = l.Close()
		})
		l.stopCtx = func() bool {
			ok := stop()
			stopped.Store(ok)
			return ok
		}

		if err := l.Close(); err != nil {
			t.Fatalf("first Close: %v", err)
		}
		if !stopped.Load() {
			t.Fatal("expected Close to unregister context.AfterFunc hook before cancel")
		}
		// Calling Close again must be idempotent.
		if err := l.Close(); err != nil {
			t.Fatalf("second Close: %v", err)
		}
		cancel()
		time.Sleep(10 * time.Millisecond)
		if fired.Load() {
			t.Fatal("context.AfterFunc callback fired after Close")
		}
	})

	t.Run("pairingListener", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		var fired atomic.Bool
		var stopped atomic.Bool
		l := &pairingListener{}
		stop := context.AfterFunc(ctx, func() {
			fired.Store(true)
			_ = l.Close()
		})
		l.stopCtx = func() bool {
			ok := stop()
			stopped.Store(ok)
			return ok
		}

		if err := l.Close(); err != nil {
			t.Fatalf("first Close: %v", err)
		}
		if !stopped.Load() {
			t.Fatal("expected Close to unregister context.AfterFunc hook before cancel")
		}
		if err := l.Close(); err != nil {
			t.Fatalf("second Close: %v", err)
		}
		cancel()
		time.Sleep(10 * time.Millisecond)
		if fired.Load() {
			t.Fatal("context.AfterFunc callback fired after Close")
		}
	})
}

func TestNewTailcatDialerValidation(t *testing.T) {
	t.Setenv("TS_DEBUG_ADDR", "")
	if _, err := NewTailcatDialer(key.NodePrivate{}, "", nil); err == nil {
		t.Error("NewTailcatDialer(zero key) returned nil, want error")
	}
}

func TestNodeAddr(t *testing.T) {
	k1 := key.NewNode().Public()
	k2 := key.NewNode().Public()

	a1 := NodeAddr(k1)
	a2 := NodeAddr(k2)
	if a1 == a2 {
		t.Fatalf("distinct keys mapped to same NodeAddr %v", a1)
	}
	prefix := netip.MustParsePrefix("fd7a:115c:a1e0::/48")
	if !prefix.Contains(a1) {
		t.Errorf("NodeAddr %v not in %v", a1, prefix)
	}
	raw := k1.Raw32()
	b := a1.As16()
	if !bytes.Equal(b[6:], raw[:10]) {
		t.Errorf("NodeAddr suffix %x != key prefix %x", b[6:], raw[:10])
	}
}

func TestMemNetworkAllowListAndPeerIdentity(t *testing.T) {
	netw := NewMemNetwork()
	peer1 := key.NewNode()
	peer2 := key.NewNode()
	stranger := key.NewNode()

	// Empty allow-list must be rejected just like ListenTailcat.
	if _, err := netw.Listen(nil, func(*PeerConn) {}); err == nil {
		t.Fatal("MemNetwork.Listen(nil allowed) returned nil, want error")
	}

	var mu sync.Mutex
	var seen []key.NodePublic
	ln, err := netw.Listen([]key.NodePublic{peer1.Public()}, func(pc *PeerConn) {
		defer pc.Close()
		mu.Lock()
		seen = append(seen, pc.PeerKey)
		mu.Unlock()
		_, _ = io.Copy(pc, pc)
	})
	if err != nil {
		t.Fatalf("MemNetwork.Listen: %v", err)
	}
	defer ln.Close()

	roundTrip := func(d Dialer, port uint16) error {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		conn, err := d.Dial(ctx, ln.Addr(), port)
		if err != nil {
			return err
		}
		defer conn.Close()
		if conn.PeerKey.IsZero() {
			t.Error("client saw zero server PeerKey")
		}
		msg := []byte("ping")
		errCh := make(chan error, 1)
		go func() {
			_, werr := conn.Write(msg)
			errCh <- werr
		}()
		buf := make([]byte, len(msg))
		if _, err := io.ReadFull(conn, buf); err != nil {
			return err
		}
		if err := <-errCh; err != nil {
			return err
		}
		if !bytes.Equal(buf, msg) {
			t.Errorf("echo got %q, want %q", buf, msg)
		}
		return nil
	}

	d1 := netw.Dialer(peer1)
	d2 := netw.Dialer(peer2)
	dStranger := netw.Dialer(stranger)

	// Allowed peer connects on SigningPort.
	if err := roundTrip(d1, protocol.SigningPort); err != nil {
		t.Fatalf("allowed peer1 dial failed: %v", err)
	}
	// Wrong port rejected.
	if err := roundTrip(d1, protocol.PairingPort); err == nil {
		t.Fatal("dial to wrong port succeeded, want error")
	}
	// Unallowed peer rejected.
	if err := roundTrip(dStranger, protocol.SigningPort); err == nil {
		t.Fatal("unallowed stranger dial succeeded, want error")
	}
	if err := roundTrip(d2, protocol.SigningPort); err == nil {
		t.Fatal("unallowed peer2 dial succeeded, want error")
	}

	// Allow peer2 dynamically.
	ln.AllowClient(peer2.Public())
	if err := roundTrip(d2, protocol.SigningPort); err != nil {
		t.Fatalf("newly allowed peer2 dial failed: %v", err)
	}

	// Replace allow-list to remove peer1, keep peer2.
	ln.SetAllowedClients([]key.NodePublic{peer2.Public()})
	if err := roundTrip(d1, protocol.SigningPort); err == nil {
		t.Fatal("removed peer1 dial succeeded, want error")
	}
	if err := roundTrip(d2, protocol.SigningPort); err != nil {
		t.Fatalf("retained peer2 dial failed: %v", err)
	}

	// Setting empty allow-list must deny everyone, never open up.
	ln.SetAllowedClients(nil)
	if err := roundTrip(d2, protocol.SigningPort); err == nil {
		t.Fatal("peer2 dial after empty SetAllowedClients succeeded, want error")
	}

	// Re-allowing works.
	ln.AllowClient(peer1.Public())
	if err := roundTrip(d1, protocol.SigningPort); err != nil {
		t.Fatalf("re-allowed peer1 dial failed: %v", err)
	}

	// Canceled context rejected.
	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := d1.Dial(canceled, ln.Addr(), protocol.SigningPort); err == nil {
		t.Fatal("dial with canceled context succeeded, want error")
	}

	// Closed listener rejects new dials.
	if err := ln.Close(); err != nil {
		t.Fatalf("ln.Close: %v", err)
	}
	if _, err := d1.Dial(context.Background(), ln.Addr(), protocol.SigningPort); err == nil {
		t.Fatal("dial to closed listener succeeded, want error")
	}

	mu.Lock()
	defer mu.Unlock()
	wantSeen := []key.NodePublic{peer1.Public(), peer2.Public(), peer2.Public(), peer1.Public()}
	if len(seen) != len(wantSeen) {
		t.Fatalf("seen %d peer keys, want %d", len(seen), len(wantSeen))
	}
	for i := range wantSeen {
		if seen[i] != wantSeen[i] {
			t.Errorf("seen[%d] = %v, want %v", i, seen[i], wantSeen[i])
		}
	}
}

func TestMemNetworkPairing(t *testing.T) {
	netw := NewMemNetwork()
	phone := key.NewNode()

	var serverSawPeer key.NodePublic
	done := make(chan struct{})
	ln, err := netw.ListenPairing(func(pc *PeerConn) {
		defer pc.Close()
		serverSawPeer = pc.PeerKey
		_, _ = pc.Write([]byte("ok"))
		close(done)
	})
	if err != nil {
		t.Fatalf("ListenPairing: %v", err)
	}
	defer ln.Close()

	conn, err := netw.Dialer(phone).Dial(context.Background(), ln.Addr(), protocol.PairingPort)
	if err != nil {
		t.Fatalf("dial pairing: %v", err)
	}
	defer conn.Close()

	buf := make([]byte, 2)
	if _, err := io.ReadFull(conn, buf); err != nil {
		t.Fatalf("read pairing reply: %v", err)
	}
	if string(buf) != "ok" {
		t.Fatalf("reply = %q, want ok", buf)
	}
	<-done
	if serverSawPeer != phone.Public() {
		t.Errorf("pairing server saw peer %v, want %v", serverSawPeer, phone.Public())
	}
}

func TestTailcatListenerResolvePeerKey(t *testing.T) {
	// Verify handleConn drops connections whose remote address is not in byAddr.
	allowed := key.NewNode().Public()
	unknown := key.NewNode().Public()

	called := false
	l := &tailcatListener{
		allowed: map[key.NodePublic]bool{allowed: true},
		byAddr:  map[netip.Addr]key.NodePublic{NodeAddr(allowed): allowed},
		onConn: func(pc *PeerConn) {
			called = true
			pc.Close()
		},
	}

	c1, c2 := net.Pipe()
	defer c1.Close()
	l.handleConn(&fakeAddrConn{Conn: c2, remote: &net.TCPAddr{IP: net.IP(NodeAddr(unknown).AsSlice()), Port: 12345}})
	if called {
		t.Fatal("onConn called for unknown peer")
	}

	var gotKey key.NodePublic
	done := make(chan struct{})
	l.onConn = func(pc *PeerConn) {
		gotKey = pc.PeerKey
		pc.Close()
		close(done)
	}
	c3, c4 := net.Pipe()
	defer c3.Close()
	l.handleConn(&fakeAddrConn{Conn: c4, remote: &net.TCPAddr{IP: net.IP(NodeAddr(allowed).AsSlice()), Port: 12345}})
	<-done
	if gotKey != allowed {
		t.Errorf("gotKey = %v, want %v", gotKey, allowed)
	}
}

func TestClientLogfRedactsAndNilDiscards(t *testing.T) {
	addr := "tcomFwWCABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
	// Nil writer must not panic.
	nilLog := clientLogf(addr, nil)
	nilLog("hello %s", addr)

	var buf bytes.Buffer
	logf := clientLogf(addr, &buf)
	logf("[v1] ignored")
	logf("connected %s nodekey:0123456789abcdef", addr)

	out := buf.String()
	if strings.Contains(out, addr) {
		t.Errorf("clientLogf leaked full addr: %q", out)
	}
	if strings.Contains(out, "0123456789abcdef") {
		t.Errorf("clientLogf leaked full nodekey: %q", out)
	}
	if !strings.Contains(out, addr[:12]+"…") || !strings.Contains(out, "nodekey:0123…") {
		t.Errorf("clientLogf output missing redacted prefixes: %q", out)
	}
}

type fakeAddrConn struct {
	net.Conn
	remote net.Addr
}

func (f *fakeAddrConn) RemoteAddr() net.Addr { return f.remote }

func testServerIdentity() *ServerIdentity {
	return &ServerIdentity{
		Private:      key.NewNode(),
		PresharedKey: tailcat.NewPresharedKey(),
		Region: &tailcfg.DERPRegion{
			RegionID:   1,
			RegionCode: "test",
			RegionName: "Test",
			Nodes: []*tailcfg.DERPNode{{
				Name:     "1a",
				RegionID: 1,
				HostName: "127.0.0.1",
			}},
		},
	}
}

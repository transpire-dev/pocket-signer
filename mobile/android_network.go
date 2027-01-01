// Copyright 2027 Pocket Signer contributors
// SPDX-License-Identifier: Apache-2.0

package mobile

import (
	"encoding/json"
	"errors"
	"net"
	"net/netip"
	"strings"

	"tailscale.com/net/netmon"
)

// androidNetworkSnapshot is a read-only copy of the active Android network.
// It contains local interface state, not the pairing token or relay address.
type androidNetworkSnapshot struct {
	name     string
	mtu      int
	prefixes []netip.Prefix
}

func parseAndroidNetworkSnapshot(data []byte) (*androidNetworkSnapshot, error) {
	var wire struct {
		InterfaceName string   `json:"interface_name"`
		MTU           int      `json:"mtu"`
		Addresses     []string `json:"addresses"`
	}
	// JNI-originated input is still bounded and validated. Never return the
	// original input or an error containing local network addresses.
	invalid := errors.New("android: invalid network snapshot")
	if len(data) == 0 || len(data) > 65536 || json.Unmarshal(data, &wire) != nil ||
		len(wire.InterfaceName) == 0 || len(wire.InterfaceName) > 128 ||
		strings.ContainsAny(wire.InterfaceName, "\x00\r\n\t /") ||
		wire.MTU < 0 || wire.MTU > 65535 ||
		len(wire.Addresses) == 0 || len(wire.Addresses) > 128 {
		return nil, invalid
	}
	prefixes := make([]netip.Prefix, 0, len(wire.Addresses))
	for _, address := range wire.Addresses {
		p, err := netip.ParsePrefix(address)
		if err != nil || p.Addr().IsUnspecified() || p.Addr().IsMulticast() {
			return nil, invalid
		}
		prefixes = append(prefixes, p)
	}
	return &androidNetworkSnapshot{
		name:     wire.InterfaceName,
		mtu:      wire.MTU,
		prefixes: prefixes,
	}, nil
}

// interfaces returns fresh objects on every call. AltAddrs MUST be non-nil:
// otherwise netmon.Interface.Addrs falls back to native net.Interface.Addrs,
// which has the same Android restrictions as net.Interfaces.
func (s *androidNetworkSnapshot) interfaces() []netmon.Interface {
	addrs := make([]net.Addr, 0, len(s.prefixes))
	for _, p := range s.prefixes {
		addrs = append(addrs, &net.IPNet{
			IP:   net.IP(p.Addr().AsSlice()),
			Mask: net.CIDRMask(p.Bits(), p.Addr().BitLen()),
		})
	}
	return []netmon.Interface{{
		Interface: &net.Interface{
			Name:  s.name,
			MTU:   s.mtu,
			Flags: net.FlagUp | net.FlagRunning,
		},
		AltAddrs: addrs,
	}}
}

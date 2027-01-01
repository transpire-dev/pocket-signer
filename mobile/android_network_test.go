// Copyright 2027 Pocket Signer contributors
// SPDX-License-Identifier: Apache-2.0

package mobile

import (
	"net"
	"testing"
)

func TestAndroidNetworkSnapshot(t *testing.T) {
	snapshot, err := parseAndroidNetworkSnapshot([]byte(`{"interface_name":"wlan0","mtu":1500,"addresses":["192.0.2.7/24","2001:db8::9/64"]}`))
	if err != nil {
		t.Fatal(err)
	}
	ifaces := snapshot.interfaces()
	if len(ifaces) != 1 || ifaces[0].Name != "wlan0" || ifaces[0].MTU != 1500 ||
		!ifaces[0].IsUp() || ifaces[0].AltAddrs == nil {
		t.Fatal("invalid interface metadata")
	}
	addrs, err := ifaces[0].Addrs()
	if err != nil {
		t.Fatal(err)
	}
	if len(addrs) != 2 || addrs[0].String() != "192.0.2.7/24" ||
		addrs[1].String() != "2001:db8::9/64" {
		t.Fatalf("unexpected addresses: %v", addrs)
	}
	// The caller must not be able to mutate the published snapshot.
	ifaces[0].Name = "changed"
	addrs[0].(*net.IPNet).IP[0] = 0
	again := snapshot.interfaces()
	fresh, err := again[0].Addrs()
	if err != nil || again[0].Name != "wlan0" || fresh[0].String() != "192.0.2.7/24" {
		t.Fatal("snapshot was aliased")
	}
}

func TestAndroidNetworkSnapshotRejectsInvalid(t *testing.T) {
	for _, data := range []string{
		`{}`,
		`null`,
		`{"interface_name":"wlan0","mtu":1500,"addresses":[]}`,
		`{"interface_name":"wlan0","mtu":-1,"addresses":["192.0.2.7/24"]}`,
		`{"interface_name":"wlan0","addresses":["192.0.2.7/33"]}`,
		`{"interface_name":"wlan0","addresses":["fe80::1%wlan0/64"]}`,
		`{"interface_name":"wlan0","addresses":["0.0.0.0/0"]}`,
		`{"interface_name":"wlan0","addresses":["not an address"]}`,
	} {
		if _, err := parseAndroidNetworkSnapshot([]byte(data)); err == nil ||
			err.Error() != "android: invalid network snapshot" {
			t.Fatalf("expected fixed invalid-snapshot error, got %v", err)
		}
	}
}

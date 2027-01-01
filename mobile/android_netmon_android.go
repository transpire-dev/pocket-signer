// Copyright 2027 Pocket Signer contributors
// SPDX-License-Identifier: Apache-2.0

//go:build android

package mobile

import (
	"errors"
	"sync/atomic"

	"tailscale.com/net/netmon"
)

var androidNetwork atomic.Pointer[androidNetworkSnapshot]

func init() {
	// Android disallows native Go interface enumeration for unprivileged
	// targetSdk >= 30 apps. Register the supported Tailscale hook once,
	// before tailcat constructs its first netmon monitor.
	netmon.RegisterInterfaceGetter(func() ([]netmon.Interface, error) {
		snapshot := androidNetwork.Load()
		if snapshot == nil {
			return nil, errors.New("android: network snapshot not initialized")
		}
		return snapshot.interfaces(), nil
	})
}

// SetAndroidNetworkSnapshot receives fresh LinkProperties from Java before
// each tailcat operation. Atomic publication avoids racing netmon's polling.
func SetAndroidNetworkSnapshot(data []byte) error {
	snapshot, err := parseAndroidNetworkSnapshot(data)
	if err != nil {
		return err
	}
	netmon.UpdateLastKnownDefaultRouteInterface(snapshot.name)
	androidNetwork.Store(snapshot)
	return nil
}

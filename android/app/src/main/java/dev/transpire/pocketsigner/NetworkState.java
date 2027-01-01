// Copyright 2027 Pocket Signer contributors
// SPDX-License-Identifier: Apache-2.0

package dev.transpire.pocketsigner;

import android.content.Context;
import android.net.ConnectivityManager;
import android.net.LinkAddress;
import android.net.LinkProperties;
import android.net.Network;

import org.json.JSONArray;
import org.json.JSONObject;

/**
 * Obtain network state through the Android-supported API instead of native
 * NETLINK_ROUTE interface enumeration. Only the application's active/default
 * network is used; we do not bind sockets or bypass an existing VPN.
 */
final class NetworkState {
    static String snapshot(Context context) throws Exception {
        ConnectivityManager manager = context.getSystemService(ConnectivityManager.class);
        if (manager == null) throw new IllegalStateException("android: cannot read network state");
        LinkProperties properties;
        try {
            Network network = manager.getActiveNetwork();
            if (network == null) throw new IllegalStateException("android: no active network");
            properties = manager.getLinkProperties(network);
        } catch (SecurityException e) {
            // Fixed error: do not expose network identifiers or raw exception.
            throw new IllegalStateException("android: cannot read network state");
        }
        if (properties == null || properties.getInterfaceName() == null ||
                properties.getInterfaceName().isEmpty()) {
            throw new IllegalStateException("android: no active network");
        }

        JSONArray addresses = new JSONArray();
        for (LinkAddress link : properties.getLinkAddresses()) {
            String address = link.getAddress().getHostAddress();
            if (address == null) continue;
            // Android may append a zone to scoped IPv6 addresses. netmon uses
            // an IP prefix and an interface name separately.
            int zone = address.indexOf('%');
            if (zone >= 0) address = address.substring(0, zone);
            addresses.put(address + "/" + link.getPrefixLength());
        }
        if (addresses.length() == 0) {
            throw new IllegalStateException("android: no address on active network");
        }
        JSONObject snapshot = new JSONObject();
        snapshot.put("interface_name", properties.getInterfaceName());
        snapshot.put("mtu", properties.getMtu()); // 0 if unknown
        snapshot.put("addresses", addresses);
        return snapshot.toString();
    }

    private NetworkState() {}
}

// Copyright 2027 Pocket Signer contributors
// SPDX-License-Identifier: Apache-2.0

package dev.transpire.pocketsigner;

import java.net.URI;
import java.net.URISyntaxException;
import java.util.Locale;

/** Input guard for manual pairing. The Go parser remains authoritative. */
final class PairingInput {
    private static final String PREFIX = "pocketsigner://pair?";

    static boolean valid(String value) {
        if (value == null || value.length() > 8192 || !value.startsWith(PREFIX) ||
                value.length() == PREFIX.length()) return false;
        if (value.codePoints().anyMatch(c -> Character.isISOControl(c) ||
                Character.isWhitespace(c) || Character.getType(c) == Character.FORMAT)) return false;
        try {
            URI uri = new URI(value);
            return "pocketsigner".equals(uri.getScheme()) && "pair".equals(uri.getHost()) &&
                    uri.getRawUserInfo() == null && uri.getPort() == -1 &&
                    (uri.getRawPath() == null || uri.getRawPath().isEmpty()) &&
                    uri.getRawFragment() == null && uri.getRawQuery() != null;
        } catch (URISyntaxException e) {
            return false;
        }
    }

    /**
     * Never display/log the raw exception: Go errors can contain the complete URI
     * (including its single-use token and secret tailcat address), or untrusted
     * server error text. Return only constant strings, even for unknown failures.
     */
    static String diagnostic(String error) {
        if (error == null) return "Unknown pairing failure.";
        String s = error.toLowerCase(Locale.ROOT);
        if (s.startsWith("signer: remote error [invalid_token]:") ||
                s.startsWith("signer: remote error [pairing_completed]:"))
            return "Host rejected the token or the pairing session has expired. Generate a fresh pairing URI.";
        if (s.startsWith("signer: remote error [invalid_key]:"))
            return "Linux agent rejected the public CA key. Check its agent log.";
        if (s.startsWith("signer: remote error [unauthorized]:"))
            return "Linux agent rejected the peer identity.";
        if (s.startsWith("signer: remote error [internal_error]:"))
            return "Linux agent reported an internal error. Check its agent log.";
        if (s.startsWith("signer: remote error"))
            return "Linux agent rejected the pairing protocol request. Check its agent log.";
        if (s.startsWith("protocol: parse pairing uri") ||
                s.startsWith("protocol: invalid pairing") ||
                s.startsWith("protocol: pairing uri") ||
                s.startsWith("protocol: pairing token"))
            return "Invalid or unsupported pairing URI. Generate a fresh pairing URI.";
        if (s.startsWith("transport: parse tailcat address"))
            return "Invalid tailcat relay address in pairing URI.";
        if (s.startsWith("android: no active network") ||
                s.startsWith("android: no address on active network"))
            return "Android has no active network with an IP address.";
        if (s.startsWith("android: cannot read network state"))
            return "Android network state is unavailable. Check the application's ACCESS_NETWORK_STATE permission.";
        if (s.startsWith("android: invalid network snapshot") ||
                s.startsWith("android: network snapshot not initialized"))
            return "The Go core could not initialize its Android network snapshot.";
        if (s.startsWith("transport: connect over tailcat")) {
            if (s.contains("netmon.new: android: network snapshot not initialized"))
                return "Tailcat network monitor started before Android provided its interface snapshot.";
            if (s.contains("netmon.new:") &&
                    (s.contains("permission denied") || s.contains("operation not permitted")))
                return "Tailcat network monitor (netmon.New) was denied by Android.";
            if (s.contains("createengine:") &&
                    (s.contains("permission denied") || s.contains("operation not permitted")))
                return "Tailcat userspace engine (createEngine) was denied by Android.";
            if (s.contains("newnetstack:") &&
                    (s.contains("permission denied") || s.contains("operation not permitted")))
                return "Tailcat network stack (newNetstack) was denied by Android.";
            if (s.contains("deadline exceeded") || s.contains("timeout") || s.contains("timed out"))
                return "Tailcat connection timed out. Check phone and Linux network connectivity.";
            if (s.contains("no such host") || s.contains("dns") || s.contains("name resolution"))
                return "Tailcat could not resolve a network host (DNS).";
            if (s.contains("permission denied") || s.contains("operation not permitted"))
                return "Tailcat network operation was denied by the OS.";
            if (s.contains("x509") || s.contains("tls") || s.contains("certificate"))
                return "Tailcat TLS connection or certificate validation failed.";
            if (s.contains("connection refused") || s.contains("network is unreachable") ||
                    s.contains("no route to host") || s.contains("connection reset"))
                return "Tailcat network connection could not be established.";
            return "Tailcat connection failed. Check phone and Linux connectivity and agent log.";
        }
        if (s.startsWith("context deadline exceeded"))
            return "Pairing handshake timed out. Generate a fresh code and retry.";
        if (s.equals("eof") || s.equals("unexpected eof") || s.startsWith("read: eof"))
            return "Pairing connection closed before a response arrived.";
        if (s.startsWith("signer: pair response") ||
                s.startsWith("signer: unexpected response") ||
                s.startsWith("signer: decode"))
            return "Invalid pairing response from Linux agent.";
        if (s.startsWith("signer: create temp file") || s.startsWith("signer: rename temp file") ||
                s.startsWith("signer: write temp file") || s.startsWith("signer: sync temp file") ||
                s.startsWith("signer: close temp file") || s.startsWith("signer: chmod temp file"))
            return "Could not save pairing in Android private storage.";
        return "Pairing failed for an unclassified reason. Check Linux agent log.";
    }

    private PairingInput() {}
}

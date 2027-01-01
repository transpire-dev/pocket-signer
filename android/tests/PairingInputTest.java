// Copyright 2027 Pocket Signer contributors
// SPDX-License-Identifier: Apache-2.0

package dev.transpire.pocketsigner;

public final class PairingInputTest {
    private static void expect(boolean accepted, String input) {
        if (PairingInput.valid(input) != accepted) {
            throw new AssertionError("Unexpected URI validation result");
        }
    }

    private static void reason(String error, String expected) {
        if (!PairingInput.diagnostic(error).equals(expected)) {
            throw new AssertionError("Unexpected pairing diagnosis");
        }
    }

    public static void main(String[] args) {
        // Synthetic URI with the same shape as Go's FormatPairingURI.
        String uri = "pocketsigner://pair?addr=tcExample&name=%C3%81rv%C3%ADz+test&token=" +
                "A".repeat(43) + "&v=1";
        expect(true, uri);
        expect(false, null);
        expect(false, "");
        expect(false, "https://example.com");
        expect(false, "pocketsigner://pairing?v=1");
        expect(false, "pocketsigner://pair?");
        expect(false, uri + "#fragment");
        expect(false, uri + "\n");
        expect(false, uri + "\u0000");
        expect(false, uri + "\u202E");
        expect(false, uri + "%zz");
        expect(false, uri + "a".repeat(8192));
        String secret = "unauthorized-secret-marker";
        reason("signer: remote error [invalid_token]: " + secret,
                "Host rejected the token or the pairing session has expired. Generate a fresh pairing URI.");
        reason("transport: connect over tailcat: context deadline exceeded " + secret,
                "Tailcat connection timed out. Check phone and Linux network connectivity.");
        reason("transport: connect over tailcat: lookup " + secret + ": no such host",
                "Tailcat could not resolve a network host (DNS).");
        reason("transport: connect over tailcat: operation not permitted " + secret,
                "Tailcat network operation was denied by the OS.");
        reason("transport: connect over tailcat: netmon.New: route ip+net: netlinkrib: permission denied " + secret,
                "Tailcat network monitor (netmon.New) was denied by Android.");
        reason("transport: connect over tailcat: createEngine: operation not permitted " + secret,
                "Tailcat userspace engine (createEngine) was denied by Android.");
        reason("android: no active network",
                "Android has no active network with an IP address.");
        reason("protocol: parse pairing URI: " + uri,
                "Invalid or unsupported pairing URI. Generate a fresh pairing URI.");
        reason("signer: remote error [" + secret + "]: " + uri,
                "Linux agent rejected the pairing protocol request. Check its agent log.");
        reason(secret + uri,
                "Pairing failed for an unclassified reason. Check Linux agent log.");
        System.out.println("PASS: Manual URI screening and fixed, secret-free pairing diagnostics");
    }
}

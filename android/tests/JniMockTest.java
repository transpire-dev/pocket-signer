// Copyright 2027 Pocket Signer contributors
// SPDX-License-Identifier: Apache-2.0

package dev.transpire.pocketsigner;

import java.nio.charset.StandardCharsets;

// Same JNI class name as production; compiled separately without Android or Go.
final class Core {
    static native byte[] nativeCall(int op, byte[] a, byte[] b, byte[] c);
    static byte[] encode(String s) { return s.getBytes(StandardCharsets.UTF_8); }
    static void check(int op, String a, String b, String c, int status, String expected) {
        byte[] response = nativeCall(op, encode(a), encode(b), encode(c));
        if (response[0] != status || !new String(response, 1, response.length - 1, StandardCharsets.UTF_8).equals(expected)) {
            throw new AssertionError("Unexpected status/body in JNI op " + op);
        }
    }

    public static void main(String[] args) {
        System.load(args[0]);
        check(1, "/test", "", "", 0, "");
        check(2, "key", "alice", "data", 0, "data");
        check(3, "", "", "", 0, "[]");
        String name = "Gergely árvíztűrő tükörfúrógép 🔑";
        check(4, "uri", name, "", 0, name);
        check(5, "", "", "", 0, "[]");
        check(6, "host", "", "", 0, "");
        check(7, "host", "", "", 0, "");
        check(8, "host", "", "", 0, "[]");
        check(9, "host", "req", "alice", 1, "policy refused");
        check(10, "host", "req", "{}", 1, "approval refused");
        check(11, "host", "req", "", 0, "");
        check(12, "key", "", "", 0, "");
        check(4, "uri", "bad\u0000data", "", 1, "Invalid native argument");
        check(13, "test-network-json", "", "", 0, "");
        check(13, "bad", "", "", 1, "invalid network snapshot");
        check(100, "", "", "", 1, "Native operation failed");
        System.out.println("PASS: JNI dispatch, UTF-8/Unicode, embedded NUL rejection and error propagation (stub Go ABI)");
    }
}

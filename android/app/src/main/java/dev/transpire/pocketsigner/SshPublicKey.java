// Copyright 2027 Pocket Signer contributors
// SPDX-License-Identifier: Apache-2.0

package dev.transpire.pocketsigner;

import java.io.ByteArrayOutputStream;
import java.io.DataOutputStream;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.interfaces.ECPublicKey;
import java.util.Base64;

/** Public-only SSH wire encoding; the Go core independently validates it. */
final class SshPublicKey {
    static final String ALGORITHM = "ecdsa-sha2-nistp384";

    static byte[] sec1(ECPublicKey key) {
        if (key.getParams().getCurve().getField().getFieldSize() != 384) {
            throw new IllegalArgumentException("Expected a P-384 public key");
        }
        byte[] point = new byte[97];
        point[0] = 4;
        coordinate(key.getW().getAffineX(), point, 1);
        coordinate(key.getW().getAffineY(), point, 49);
        return point;
    }

    private static void coordinate(BigInteger value, byte[] point, int offset) {
        if (value.signum() < 0 || value.bitLength() > 384) throw new IllegalArgumentException("Invalid coordinate");
        byte[] v = value.toByteArray();
        int start = v.length == 49 ? 1 : 0; // discard only BigInteger's sign octet
        int len = v.length - start;
        System.arraycopy(v, start, point, offset + 48 - len, len);
    }

    private static void sshString(DataOutputStream out, byte[] bytes) throws Exception {
        out.writeInt(bytes.length);
        out.write(bytes);
    }

    static byte[] blob(ECPublicKey publicKey) throws Exception {
        ByteArrayOutputStream bytes = new ByteArrayOutputStream();
        try (DataOutputStream out = new DataOutputStream(bytes)) {
            sshString(out, ALGORITHM.getBytes(StandardCharsets.US_ASCII));
            sshString(out, "nistp384".getBytes(StandardCharsets.US_ASCII));
            sshString(out, sec1(publicKey));
        }
        return bytes.toByteArray();
    }

    static String fingerprint(byte[] blob) throws Exception {
        byte[] digest = MessageDigest.getInstance("SHA-256").digest(blob);
        return "SHA256:" + Base64.getEncoder().withoutPadding().encodeToString(digest);
    }

    static String hexSHA256(byte[] input) throws Exception {
        byte[] digest = MessageDigest.getInstance("SHA-256").digest(input);
        char[] result = new char[digest.length * 2];
        String digits = "0123456789abcdef";
        for (int i = 0; i < digest.length; i++) {
            result[i * 2] = digits.charAt((digest[i] & 0xff) >>> 4);
            result[i * 2 + 1] = digits.charAt(digest[i] & 0x0f);
        }
        return new String(result);
    }

    private SshPublicKey() {}
}

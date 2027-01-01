// Copyright 2027 Pocket Signer contributors
// SPDX-License-Identifier: Apache-2.0

package dev.transpire.pocketsigner;

import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPairGenerator;
import java.security.interfaces.ECPublicKey;
import java.security.spec.ECGenParameterSpec;
import java.util.Base64;

public final class SshPublicKeyTest {
    public static void main(String[] args) throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
        generator.initialize(new ECGenParameterSpec("secp384r1"));
        Path file = Files.createTempFile("pocket-signer-android-", ".pub");
        try {
            // Random samples exercise sign octets and leading zero padding.
            for (int i = 0; i < 32; i++) {
                ECPublicKey key = (ECPublicKey) generator.generateKeyPair().getPublic();
                byte[] point = SshPublicKey.sec1(key);
                if (point.length != 97 || point[0] != 4) throw new AssertionError("Invalid SEC1 point");
                if (!new java.math.BigInteger(1, point, 1, 48).equals(key.getW().getAffineX()) ||
                        !new java.math.BigInteger(1, point, 49, 48).equals(key.getW().getAffineY())) {
                    throw new AssertionError("SEC1 point coordinates differ");
                }
                byte[] blob = SshPublicKey.blob(key);
                Files.writeString(file, SshPublicKey.ALGORITHM + " " + Base64.getEncoder().encodeToString(blob) + "\n");
                Process ssh = new ProcessBuilder("ssh-keygen", "-lf", file.toString()).redirectErrorStream(true).start();
                String output = new String(ssh.getInputStream().readAllBytes(), java.nio.charset.StandardCharsets.UTF_8);
                if (ssh.waitFor() != 0 || !output.contains(SshPublicKey.fingerprint(blob))) {
                    throw new AssertionError("OpenSSH rejected key or fingerprint differed: " + output);
                }
            }
            generator.initialize(new ECGenParameterSpec("secp256r1"));
            try {
                SshPublicKey.sec1((ECPublicKey) generator.generateKeyPair().getPublic());
                throw new AssertionError("Accepted non-P-384 public key");
            } catch (IllegalArgumentException expected) { }
            if (!SshPublicKey.hexSHA256(new byte[0]).equals("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")) {
                throw new AssertionError("Incorrect digest");
            }
        } finally {
            Files.deleteIfExists(file);
        }
        System.out.println("PASS: P-384 SEC1/wire encoding, OpenSSH fingerprints, wrong-curve rejection, and payload SHA-256");
    }
}

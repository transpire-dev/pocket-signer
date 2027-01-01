// Copyright 2027 Pocket Signer contributors
// SPDX-License-Identifier: Apache-2.0

package dev.transpire.pocketsigner;

import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyInfo;
import android.security.keystore.KeyProperties;

import java.security.KeyFactory;
import java.security.KeyPairGenerator;
import java.security.KeyStore;
import java.security.PrivateKey;
import java.security.Signature;
import java.security.interfaces.ECPublicKey;
import java.security.spec.ECGenParameterSpec;
import java.util.Arrays;
import java.util.Base64;
import java.util.UUID;

import org.json.JSONObject;

/** Non-exportable, auth-per-use CA key. No software or passcode fallback. */
final class CaKey {
    private static final String PROVIDER = "AndroidKeyStore";
    private static final String PREFIX = "pocketsigner-";

    static String newId() { return "android-" + UUID.randomUUID().toString().replace("-", ""); }

    private static String alias(String keyId) {
        if (!keyId.matches("android-[a-f0-9]{32}")) throw new IllegalArgumentException("Invalid Android key ID");
        return PREFIX + keyId;
    }

    private static KeyStore store() throws Exception {
        KeyStore store = KeyStore.getInstance(PROVIDER);
        store.load(null);
        return store;
    }

    static void generate(String keyId) throws Exception {
        String alias = alias(keyId);
        if (store().containsAlias(alias)) throw new IllegalStateException("CA alias already exists");
        KeyPairGenerator generator = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, PROVIDER);
        generator.initialize(new KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_SIGN)
                .setAlgorithmParameterSpec(new ECGenParameterSpec("secp384r1"))
                .setDigests(KeyProperties.DIGEST_SHA384)
                .setUserAuthenticationRequired(true)
                .setUserAuthenticationParameters(0, KeyProperties.AUTH_BIOMETRIC_STRONG)
                .setInvalidatedByBiometricEnrollment(true)
                .setUnlockedDeviceRequired(true)
                .build());
        try {
            generator.generateKeyPair();
            // The TEE is the expected P-384 implementation; never request a
            // StrongBox fallback or silently accept a software key.
            securityLevel(keyId);
        } catch (Exception e) {
            try { delete(keyId); } catch (Exception cleanup) { e.addSuppressed(cleanup); }
            throw e;
        }
    }

    private record CheckedKey(PrivateKey key, String level) {}

    private static CheckedKey checkedKey(String id) throws Exception {
        PrivateKey key = (PrivateKey) store().getKey(alias(id), null);
        if (key == null) throw new IllegalStateException("CA key is missing or invalidated");
        KeyInfo info = KeyFactory.getInstance(key.getAlgorithm(), PROVIDER).getKeySpec(key, KeyInfo.class);
        int level = info.getSecurityLevel();
        if (level != KeyProperties.SECURITY_LEVEL_TRUSTED_ENVIRONMENT &&
                level != KeyProperties.SECURITY_LEVEL_STRONGBOX) {
            throw new IllegalStateException("P-384 is not hardware-backed on this device");
        }
        // Android reports -1 (rather than the Builder's 0) for per-operation
        // authentication in some implementations. Reject any positive window.
        if (info.getOrigin() != KeyProperties.ORIGIN_GENERATED || info.getKeySize() != 384 ||
                info.getPurposes() != KeyProperties.PURPOSE_SIGN ||
                !Arrays.equals(info.getDigests(), new String[] {KeyProperties.DIGEST_SHA384}) ||
                !info.isInvalidatedByBiometricEnrollment() ||
                !info.isUserAuthenticationRequired() ||
                !info.isUserAuthenticationRequirementEnforcedBySecureHardware() ||
                info.getUserAuthenticationValidityDurationSeconds() > 0 ||
                info.getUserAuthenticationType() != KeyProperties.AUTH_BIOMETRIC_STRONG) {
            throw new IllegalStateException("CA key does not enforce hardware biometric-per-signature policy");
        }
        return new CheckedKey(key, level == KeyProperties.SECURITY_LEVEL_STRONGBOX ? "StrongBox" : "Trusted execution environment (TEE)");
    }

    static String securityLevel(String id) throws Exception { return checkedKey(id).level(); }

    static ECPublicKey publicKey(String id) throws Exception {
        java.security.cert.Certificate certificate = store().getCertificate(alias(id));
        if (certificate == null) throw new IllegalStateException("CA public key is missing");
        return (ECPublicKey) certificate.getPublicKey();
    }

    static String validateMetadata(JSONObject metadata) throws Exception {
        String id = metadata.getString("id");
        String level = securityLevel(id);
        byte[] blob = SshPublicKey.blob(publicKey(id));
        if (!SshPublicKey.ALGORITHM.equals(metadata.getString("algorithm")) ||
                !Arrays.equals(blob, Base64.getDecoder().decode(metadata.getString("public_key_blob"))) ||
                !SshPublicKey.fingerprint(blob).equals(metadata.getString("fingerprint"))) {
            throw new IllegalStateException("CA metadata does not match Android Keystore");
        }
        return level;
    }

    static Signature newSignature(String id) throws Exception {
        CheckedKey key = checkedKey(id);
        Signature signature = Signature.getInstance("SHA384withECDSA");
        signature.initSign(key.key());
        return signature;
    }

    static void delete(String id) throws Exception { store().deleteEntry(alias(id)); }

    private CaKey() {}
}

// Copyright 2027 Gavin Carothers
// SPDX-License-Identifier: Apache-2.0

import CryptoKit
import Foundation
import LocalAuthentication
import Security

/// Overwrites every byte of `data` with zero.
public func zeroize(_ data: inout Data) {
    guard !data.isEmpty else { return }
    data.withUnsafeMutableBytes { rawBuffer in
        guard let base = rawBuffer.baseAddress else { return }
        memset_s(base, rawBuffer.count, 0, rawBuffer.count)
    }
}

public enum KeyVaultError: Error, LocalizedError, Sendable {
    case accessControlCreationFailed(String)
    case keychainFailure(OSStatus, String)
    case keyNotFound(String)
    case algorithmNotSwiftNative(String)
    case unsupportedOnOSVersion(String)
    case invalidKeyMaterial(String)
    case signingFailed(String)

    public var errorDescription: String? {
        switch self {
        case .accessControlCreationFailed(let detail):
            return "Failed to create biometric Keychain access control: \(detail)"
        case .keychainFailure(let status, let operation):
            return "Keychain \(operation) failed (OSStatus \(status))."
        case .keyNotFound(let keyID):
            return "Private key '\(keyID)' was not found in the device Keychain."
        case .algorithmNotSwiftNative(let algo):
            return "Algorithm '\(algo)' is not handled by SwiftNativeSigner."
        case .unsupportedOnOSVersion(let detail):
            return detail
        case .invalidKeyMaterial(let detail):
            return "Invalid stored key material: \(detail)"
        case .signingFailed(let detail):
            return "Signing failed: \(detail)"
        }
    }
}

/// Pure, testable builder for iOS Keychain and Secure Enclave attribute dictionaries.
/// Enforces `kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly` + biometric protection
/// and NEVER sets `kSecAttrSynchronizable`.
public enum KeychainQueryBuilder {
    public static func makeBiometricAccessControl(
        flags: SecAccessControlCreateFlags = .biometryCurrentSet
    ) throws -> SecAccessControl {
        var cfError: Unmanaged<CFError>?
        guard let ac = SecAccessControlCreateWithFlags(
            kCFAllocatorDefault,
            kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly,
            flags,
            &cfError
        ) else {
            let reason = cfError?.takeRetainedValue().localizedDescription ?? "unknown error"
            throw KeyVaultError.accessControlCreationFailed(reason)
        }
        return ac
    }

    public static func storeGenericPasswordQuery(
        service: String,
        account: String,
        data: Data,
        accessControl: SecAccessControl
    ) -> [String: Any] {
        [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecValueData as String: data,
            kSecAttrAccessControl as String: accessControl,
        ]
    }

    public static func loadGenericPasswordQuery(
        service: String,
        account: String,
        authContext: LAContext?
    ) -> [String: Any] {
        var query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecReturnData as String: true,
            kSecMatchLimit as String: kSecMatchLimitOne,
        ]
        if let authContext {
            query[kSecUseAuthenticationContext as String] = authContext
        }
        return query
    }

    public static func deleteGenericPasswordQuery(
        service: String,
        account: String
    ) -> [String: Any] {
        [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
        ]
    }

    public static func secureEnclaveP384KeyAttributes(
        applicationTag: Data,
        accessControl: SecAccessControl
    ) -> [String: Any] {
        let privateKeyAttrs: [String: Any] = [
            kSecAttrIsPermanent as String: true,
            kSecAttrApplicationTag as String: applicationTag,
            kSecAttrAccessControl as String: accessControl,
        ]
        return [
            kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
            kSecAttrKeySizeInBits as String: 384,
            kSecAttrTokenID as String: kSecAttrTokenIDSecureEnclave,
            kSecPrivateKeyAttrs as String: privateKeyAttrs,
        ]
    }

    public static func loadSecureEnclaveKeyQuery(
        applicationTag: Data,
        authContext: LAContext?
    ) -> [String: Any] {
        var query: [String: Any] = [
            kSecClass as String: kSecClassKey,
            kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
            kSecAttrApplicationTag as String: applicationTag,
            kSecReturnRef as String: true,
            kSecMatchLimit as String: kSecMatchLimitOne,
        ]
        if let authContext {
            query[kSecUseAuthenticationContext as String] = authContext
        }
        return query
    }

    public static func deleteSecureEnclaveKeyQuery(applicationTag: Data) -> [String: Any] {
        [
            kSecClass as String: kSecClassKey,
            kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
            kSecAttrApplicationTag as String: applicationTag,
        ]
    }
}

/// Serial handle wrapping `LAContext` so a single biometric evaluation can be shared
/// between Keychain retrieval and Secure Enclave signing under Swift 6 strict concurrency.
public final class AuthContextHandle: @unchecked Sendable {
    public let raw: LAContext

    public init(reason: String) {
        let context = LAContext()
        context.localizedReason = reason
        self.raw = context
    }

    public init(raw: LAContext) {
        self.raw = raw
    }
}

public protocol KeyVaultProtocol: Sendable {
    func storeSecret(keyID: String, data: Data) async throws
    func loadSecret(keyID: String, prompt: String, authContext: AuthContextHandle?) async throws -> Data
    func deleteSecret(keyID: String) async throws
}

public extension KeyVaultProtocol {
    /// Loads a secret, runs `operation` with a mutable copy, and guarantees the buffer is
    /// overwritten with zeroes before returning (even if `operation` throws).
    func withZeroizedSecret<T: Sendable>(
        keyID: String,
        prompt: String,
        authContext: AuthContextHandle? = nil,
        _ operation: @Sendable (Data) async throws -> T
    ) async throws -> T {
        var secret = try await loadSecret(keyID: keyID, prompt: prompt, authContext: authContext)
        defer { zeroize(&secret) }
        return try await operation(secret)
    }
}

/// Production iOS Keychain vault storing device-only, Face ID / Touch ID protected items.
/// On physical devices, strictly requires `kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly`
/// with `.biometryCurrentSet` and never syncs to iCloud. Simulator-only fallback is isolated
/// under `#if targetEnvironment(simulator)`.
public final class IOSKeychainVault: KeyVaultProtocol, Sendable {
    public let service: String

    public init(service: String = "org.pocketsigner.keys") {
        self.service = service
    }

    public func storeSecret(keyID: String, data: Data) async throws {
        // Delete any stale entry first so updates are atomic.
        let deleteQuery = KeychainQueryBuilder.deleteGenericPasswordQuery(service: service, account: keyID)
        SecItemDelete(deleteQuery as CFDictionary)

        #if targetEnvironment(simulator)
        if let accessControl = try? KeychainQueryBuilder.makeBiometricAccessControl(flags: .biometryCurrentSet) {
            let addQuery = KeychainQueryBuilder.storeGenericPasswordQuery(
                service: service,
                account: keyID,
                data: data,
                accessControl: accessControl
            )
            if SecItemAdd(addQuery as CFDictionary, nil) == errSecSuccess {
                return
            }
        }
        // Simulator environments without biometric enrollment or passcode fall back to
        // non-synchronizable device-only storage on Simulator only.
        let simQuery: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: keyID,
            kSecValueData as String: data,
            kSecAttrAccessible as String: kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly,
        ]
        if SecItemAdd(simQuery as CFDictionary, nil) == errSecSuccess {
            return
        }
        let simNoPasscodeQuery: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: keyID,
            kSecValueData as String: data,
            kSecAttrAccessible as String: kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly,
        ]
        let finalStatus = SecItemAdd(simNoPasscodeQuery as CFDictionary, nil)
        guard finalStatus == errSecSuccess else {
            throw KeyVaultError.keychainFailure(finalStatus, "store")
        }
        #else
        let accessControl = try KeychainQueryBuilder.makeBiometricAccessControl(flags: .biometryCurrentSet)
        let addQuery = KeychainQueryBuilder.storeGenericPasswordQuery(
            service: service,
            account: keyID,
            data: data,
            accessControl: accessControl
        )
        let status = SecItemAdd(addQuery as CFDictionary, nil)
        guard status == errSecSuccess else {
            throw KeyVaultError.keychainFailure(status, "store")
        }
        #endif
    }

    public func loadSecret(keyID: String, prompt: String, authContext: AuthContextHandle?) async throws -> Data {
        let context = authContext?.raw ?? LAContext()
        context.localizedReason = prompt

        let query = KeychainQueryBuilder.loadGenericPasswordQuery(
            service: service,
            account: keyID,
            authContext: context
        )
        var result: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        if status == errSecItemNotFound {
            throw KeyVaultError.keyNotFound(keyID)
        }
        guard status == errSecSuccess, let data = result as? Data else {
            throw KeyVaultError.keychainFailure(status, "load")
        }
        return data
    }

    public func deleteSecret(keyID: String) async throws {
        let query = KeychainQueryBuilder.deleteGenericPasswordQuery(service: service, account: keyID)
        let status = SecItemDelete(query as CFDictionary)
        guard status == errSecSuccess || status == errSecItemNotFound else {
            throw KeyVaultError.keychainFailure(status, "delete")
        }
    }
}

/// Thread-safe in-memory vault for unit tests.
public actor InMemoryKeyVault: KeyVaultProtocol {
    private var storage: [String: Data] = [:]

    public init() {}

    public func storeSecret(keyID: String, data: Data) async throws {
        storage[keyID] = Data(data)
    }

    public func loadSecret(keyID: String, prompt: String, authContext: AuthContextHandle?) async throws -> Data {
        guard let data = storage[keyID] else {
            throw KeyVaultError.keyNotFound(keyID)
        }
        return Data(data)
    }

    public func deleteSecret(keyID: String) async throws {
        if var existing = storage.removeValue(forKey: keyID) {
            zeroize(&existing)
        }
    }

    public func contains(keyID: String) -> Bool {
        storage[keyID] != nil
    }
}

/// Persists non-secret KeyStorageBackend badges (`secure_enclave` vs `keychain_device_only`)
/// so the Keys tab can display accurate hardware badges without triggering Face ID.
public protocol KeyBackendStoreProtocol: Sendable {
    func loadAll() async -> [String: KeyStorageBackend]
    func setBackend(_ backend: KeyStorageBackend, for keyID: String) async
    func removeBackend(for keyID: String) async
}

public actor UserDefaultsKeyBackendStore: KeyBackendStoreProtocol {
    private let defaultsKey: String

    public init(defaultsKey: String = "org.pocketsigner.keyBackends.v1") {
        self.defaultsKey = defaultsKey
    }

    public func loadAll() async -> [String: KeyStorageBackend] {
        guard let dict = UserDefaults.standard.dictionary(forKey: defaultsKey) as? [String: String] else {
            return [:]
        }
        var out: [String: KeyStorageBackend] = [:]
        for (keyID, raw) in dict {
            if let backend = KeyStorageBackend(rawValue: raw) {
                out[keyID] = backend
            }
        }
        return out
    }

    public func setBackend(_ backend: KeyStorageBackend, for keyID: String) async {
        var dict = (UserDefaults.standard.dictionary(forKey: defaultsKey) as? [String: String]) ?? [:]
        dict[keyID] = backend.rawValue
        UserDefaults.standard.set(dict, forKey: defaultsKey)
    }

    public func removeBackend(for keyID: String) async {
        var dict = (UserDefaults.standard.dictionary(forKey: defaultsKey) as? [String: String]) ?? [:]
        dict.removeValue(forKey: keyID)
        UserDefaults.standard.set(dict, forKey: defaultsKey)
    }
}

public actor InMemoryKeyBackendStore: KeyBackendStoreProtocol {
    private var map: [String: KeyStorageBackend] = [:]

    public init() {}

    public func loadAll() async -> [String: KeyStorageBackend] {
        map
    }

    public func setBackend(_ backend: KeyStorageBackend, for keyID: String) async {
        map[keyID] = backend
    }

    public func removeBackend(for keyID: String) async {
        map.removeValue(forKey: keyID)
    }
}

// MARK: - Swift-Native Signing (Secure Enclave + CryptoKit)

/// Internal material record persisted in the device-only biometric Keychain for Swift-native keys.
/// For Secure Enclave keys, this holds only opaque hardware handles/tags — never raw private scalars.
struct SwiftKeyMaterial: Codable, Sendable {
    let version: Int
    let algorithm: KeyAlgorithm
    let backend: KeyStorageBackend
    let provenance: KeyProvenance?
    let ecdsaSETag: Data?
    var ecdsaRawPrivateKey: Data?
    let mldsa87SEDataRepresentation: Data?
    var mldsa87SoftwareSeed: Data?

    var effectiveProvenance: KeyProvenance {
        provenance ?? .generated
    }

    init(
        algorithm: KeyAlgorithm,
        backend: KeyStorageBackend,
        provenance: KeyProvenance? = .generated,
        ecdsaSETag: Data? = nil,
        ecdsaRawPrivateKey: Data? = nil,
        mldsa87SEDataRepresentation: Data? = nil,
        mldsa87SoftwareSeed: Data? = nil
    ) {
        self.version = 1
        self.algorithm = algorithm
        self.backend = backend
        self.provenance = provenance
        self.ecdsaSETag = ecdsaSETag
        self.ecdsaRawPrivateKey = ecdsaRawPrivateKey
        self.mldsa87SEDataRepresentation = mldsa87SEDataRepresentation
        self.mldsa87SoftwareSeed = mldsa87SoftwareSeed
    }

    /// Zeroizes software private key buffers in-place without triggering Data copy-on-write aliasing.
    mutating func zeroize() {
        if var raw = ecdsaRawPrivateKey {
            // Release the struct's reference before mutating so `raw` is uniquely owned.
            ecdsaRawPrivateKey = nil
            PocketSignerKit.zeroize(&raw)
            ecdsaRawPrivateKey = raw
        }
        if var seed = mldsa87SoftwareSeed {
            mldsa87SoftwareSeed = nil
            PocketSignerKit.zeroize(&seed)
            mldsa87SoftwareSeed = seed
        }
    }
}

public struct GeneratedSwiftKey: Sendable {
    public let registerRequest: RegisterRawKeyRequest
    public let backend: KeyStorageBackend
    public var sealedMaterial: Data

    public init(
        registerRequest: RegisterRawKeyRequest,
        backend: KeyStorageBackend,
        sealedMaterial: Data
    ) {
        self.registerRequest = registerRequest
        self.backend = backend
        self.sealedMaterial = sealedMaterial
    }
}

/// Handles Swift-native key generation and signing for `ssh-mldsa87-p384`, `ecdsa-sha2-nistp384`,
/// and `ecdsa-sha2-nistp521` so private keys never cross into Go.
public struct SwiftNativeSigner: Sendable {
    public let preferSecureEnclave: Bool

    public init(preferSecureEnclave: Bool = true) {
        self.preferSecureEnclave = preferSecureEnclave
    }

    public func generateKey(algorithm: KeyAlgorithm, label: String) throws -> GeneratedSwiftKey {
        switch algorithm {
        case .p384:
            return try generateP384(label: label)
        case .p521:
            return try generateP521(label: label)
        case .mldsa87P384:
            return try generateMLDSA87P384(label: label)
        case .mldsa44Ed25519:
            throw KeyVaultError.algorithmNotSwiftNative(algorithm.rawValue)
        }
    }

    public func encodeRecoveredPaperMaterial(
        mldsa87Seed: Data,
        p384Scalar: Data
    ) throws -> Data {
        guard #available(iOS 26.0, macOS 26.0, *) else {
            throw KeyVaultError.unsupportedOnOSVersion(
                "ssh-mldsa87-p384 paper recovery requires iOS 26+ (CryptoKit MLDSA87)."
            )
        }
        guard mldsa87Seed.count == 32 else {
            throw KeyVaultError.invalidKeyMaterial(
                "ML-DSA-87 seed must be 32 bytes (got \(mldsa87Seed.count))."
            )
        }
        guard p384Scalar.count == 48 else {
            throw KeyVaultError.invalidKeyMaterial(
                "P-384 scalar must be 48 bytes (got \(p384Scalar.count))."
            )
        }
        do {
            _ = try MLDSA87.PrivateKey(seedRepresentation: mldsa87Seed, publicKey: nil)
            _ = try P384.Signing.PrivateKey(rawRepresentation: p384Scalar)
        } catch {
            throw KeyVaultError.invalidKeyMaterial(
                "Recovered key material failed validation: \(error.localizedDescription)"
            )
        }

        // Copy into uniquely owned buffers so `material.zeroize()` wipes our copies in-place.
        var material = SwiftKeyMaterial(
            algorithm: .mldsa87P384,
            backend: .keychainDeviceOnly,
            provenance: .paperRecovery,
            ecdsaRawPrivateKey: p384Scalar.withUnsafeBytes { Data($0) },
            mldsa87SoftwareSeed: mldsa87Seed.withUnsafeBytes { Data($0) }
        )
        defer { material.zeroize() }
        return try JSONEncoder().encode(material)
    }

    public func sign(
        prep: SwiftSignPrep,
        storedMaterial: Data,
        expectedProvenance: KeyProvenance = .generated,
        authContext: AuthContextHandle?
    ) throws -> SwiftSignatureSubmission {
        var material = try JSONDecoder().decode(SwiftKeyMaterial.self, from: storedMaterial)
        defer { material.zeroize() }

        let actualProvenance = material.effectiveProvenance
        guard actualProvenance == expectedProvenance else {
            throw KeyVaultError.invalidKeyMaterial(
                "Stored key provenance \(actualProvenance.rawValue) does not match expected \(expectedProvenance.rawValue)"
            )
        }

        guard material.algorithm.rawValue == prep.algorithm else {
            throw KeyVaultError.invalidKeyMaterial(
                "Stored key algorithm \(material.algorithm.rawValue) does not match challenge \(prep.algorithm)"
            )
        }

        switch material.algorithm {
        case .p384:
            let toSign = try prep.toSignData()
            return try signP384(data: toSign, material: material, authContext: authContext?.raw)

        case .p521:
            let toSign = try prep.toSignData()
            guard let rawKey = material.ecdsaRawPrivateKey else {
                throw KeyVaultError.invalidKeyMaterial("Missing P-521 private key bytes")
            }
            let priv = try P521.Signing.PrivateKey(rawRepresentation: rawKey)
            let sig = try priv.signature(for: toSign)
            return SwiftSignatureSubmission(ecdsaRawRSB64: sig.rawRepresentation.base64EncodedString())

        case .mldsa87P384:
            guard let mPrime = try prep.mPrimeData(), !mPrime.isEmpty else {
                throw KeyVaultError.signingFailed("Missing m_prime_b64 for ssh-mldsa87-p384")
            }
            guard let contextStr = prep.mldsaContext, !contextStr.isEmpty else {
                throw KeyVaultError.signingFailed("Missing mldsa_context for ssh-mldsa87-p384")
            }
            let contextData = Data(contextStr.utf8)
            let mldsaSig = try signMLDSA87(
                mPrime: mPrime,
                context: contextData,
                material: material,
                authContext: authContext?.raw
            )
            let ecdsaSub = try signP384(data: mPrime, material: material, authContext: authContext?.raw)
            return SwiftSignatureSubmission(
                ecdsaDERB64: ecdsaSub.ecdsaDERB64,
                ecdsaRawRSB64: ecdsaSub.ecdsaRawRSB64,
                mldsa87SigB64: mldsaSig.base64EncodedString()
            )

        case .mldsa44Ed25519:
            throw KeyVaultError.algorithmNotSwiftNative(material.algorithm.rawValue)
        }
    }

    public func deleteAssociatedHardwareKeys(storedMaterial: Data) {
        guard var material = try? JSONDecoder().decode(SwiftKeyMaterial.self, from: storedMaterial) else {
            return
        }
        defer { material.zeroize() }
        guard let tag = material.ecdsaSETag else {
            return
        }
        let query = KeychainQueryBuilder.deleteSecureEnclaveKeyQuery(applicationTag: tag)
        SecItemDelete(query as CFDictionary)
    }

    // MARK: - Private Generation Helpers

    private func generateP384(label: String) throws -> GeneratedSwiftKey {
        if preferSecureEnclave && SecureEnclave.isAvailable,
           let (tag, sec1) = tryGenerateSecureEnclaveP384() {
            let material = SwiftKeyMaterial(
                algorithm: .p384,
                backend: .secureEnclave,
                ecdsaSETag: tag
            )
            let encoded = try JSONEncoder().encode(material)
            let req = RegisterRawKeyRequest(
                algorithm: KeyAlgorithm.p384.rawValue,
                label: label,
                ecdsaSEC1B64: sec1.base64EncodedString()
            )
            return GeneratedSwiftKey(registerRequest: req, backend: .secureEnclave, sealedMaterial: encoded)
        }

        let priv = P384.Signing.PrivateKey()
        let sec1 = priv.publicKey.x963Representation
        var material = SwiftKeyMaterial(
            algorithm: .p384,
            backend: .keychainDeviceOnly,
            ecdsaRawPrivateKey: priv.rawRepresentation
        )
        defer { material.zeroize() }
        let encoded = try JSONEncoder().encode(material)
        let req = RegisterRawKeyRequest(
            algorithm: KeyAlgorithm.p384.rawValue,
            label: label,
            ecdsaSEC1B64: sec1.base64EncodedString()
        )
        return GeneratedSwiftKey(registerRequest: req, backend: .keychainDeviceOnly, sealedMaterial: encoded)
    }

    private func generateP521(label: String) throws -> GeneratedSwiftKey {
        let priv = P521.Signing.PrivateKey()
        let sec1 = priv.publicKey.x963Representation
        var material = SwiftKeyMaterial(
            algorithm: .p521,
            backend: .keychainDeviceOnly,
            ecdsaRawPrivateKey: priv.rawRepresentation
        )
        defer { material.zeroize() }
        let encoded = try JSONEncoder().encode(material)
        let req = RegisterRawKeyRequest(
            algorithm: KeyAlgorithm.p521.rawValue,
            label: label,
            ecdsaSEC1B64: sec1.base64EncodedString()
        )
        return GeneratedSwiftKey(registerRequest: req, backend: .keychainDeviceOnly, sealedMaterial: encoded)
    }

    private func generateMLDSA87P384(label: String) throws -> GeneratedSwiftKey {
        guard #available(iOS 26.0, macOS 26.0, *) else {
            throw KeyVaultError.unsupportedOnOSVersion(
                "ssh-mldsa87-p384 requires iOS 26+ (CryptoKit MLDSA87)."
            )
        }

        // Prefer full Secure Enclave backing for BOTH halves on hardware.
        var mldsaSEData: Data?
        var mldsaSoftSeed: Data?
        let mldsaPKBytes: Data

        if preferSecureEnclave && SecureEnclave.isAvailable,
           let ac = try? KeychainQueryBuilder.makeBiometricAccessControl(flags: [.privateKeyUsage, .biometryCurrentSet]),
           let seMLDSA = try? SecureEnclave.MLDSA87.PrivateKey(accessControl: ac) {
            mldsaSEData = seMLDSA.dataRepresentation
            mldsaPKBytes = seMLDSA.publicKey.rawRepresentation
        } else {
            let softMLDSA = try MLDSA87.PrivateKey()
            mldsaSoftSeed = softMLDSA.seedRepresentation
            mldsaPKBytes = softMLDSA.publicKey.rawRepresentation
        }

        var ecdsaSETag: Data?
        var ecdsaSoftRaw: Data?
        let ecdsaSEC1: Data

        if preferSecureEnclave && SecureEnclave.isAvailable,
           let (tag, sec1) = tryGenerateSecureEnclaveP384() {
            ecdsaSETag = tag
            ecdsaSEC1 = sec1
        } else {
            let softP384 = P384.Signing.PrivateKey()
            ecdsaSoftRaw = softP384.rawRepresentation
            ecdsaSEC1 = softP384.publicKey.x963Representation
        }

        // Only claim Secure Enclave if BOTH halves are hardware-backed.
        let backend: KeyStorageBackend = (mldsaSEData != nil && ecdsaSETag != nil)
            ? .secureEnclave
            : .keychainDeviceOnly

        // Transfer ownership into `material` and drop local references so `material.zeroize()`
        // overwrites the exact backing buffers in-place without copy-on-write aliasing.
        var material = SwiftKeyMaterial(
            algorithm: .mldsa87P384,
            backend: backend,
            ecdsaSETag: ecdsaSETag,
            ecdsaRawPrivateKey: ecdsaSoftRaw,
            mldsa87SEDataRepresentation: mldsaSEData,
            mldsa87SoftwareSeed: mldsaSoftSeed
        )
        ecdsaSoftRaw = nil
        mldsaSoftSeed = nil
        defer { material.zeroize() }

        let encoded = try JSONEncoder().encode(material)
        let req = RegisterRawKeyRequest(
            algorithm: KeyAlgorithm.mldsa87P384.rawValue,
            label: label,
            ecdsaSEC1B64: ecdsaSEC1.base64EncodedString(),
            mldsa87PKB64: mldsaPKBytes.base64EncodedString()
        )
        return GeneratedSwiftKey(registerRequest: req, backend: backend, sealedMaterial: encoded)
    }

    private func tryGenerateSecureEnclaveP384() -> (tag: Data, sec1PublicKey: Data)? {
        guard let ac = try? KeychainQueryBuilder.makeBiometricAccessControl(
            flags: [.privateKeyUsage, .biometryCurrentSet]
        ) else {
            return nil
        }
        let tag = Data("org.pocketsigner.se.p384.\(UUID().uuidString)".utf8)
        let attrs = KeychainQueryBuilder.secureEnclaveP384KeyAttributes(
            applicationTag: tag,
            accessControl: ac
        )
        var cfError: Unmanaged<CFError>?
        guard let privKey = SecKeyCreateRandomKey(attrs as CFDictionary, &cfError),
              let pubKey = SecKeyCopyPublicKey(privKey),
              let pubData = SecKeyCopyExternalRepresentation(pubKey, &cfError) as Data?,
              pubData.count == 97,
              pubData.first == 0x04 else {
            let cleanup = KeychainQueryBuilder.deleteSecureEnclaveKeyQuery(applicationTag: tag)
            SecItemDelete(cleanup as CFDictionary)
            return nil
        }
        return (tag, pubData)
    }

    // MARK: - Private Signing Helpers

    private func signP384(
        data: Data,
        material: SwiftKeyMaterial,
        authContext: LAContext?
    ) throws -> SwiftSignatureSubmission {
        if let tag = material.ecdsaSETag {
            let query = KeychainQueryBuilder.loadSecureEnclaveKeyQuery(
                applicationTag: tag,
                authContext: authContext
            )
            var ref: CFTypeRef?
            let status = SecItemCopyMatching(query as CFDictionary, &ref)
            guard status == errSecSuccess, let ref, CFGetTypeID(ref) == SecKeyGetTypeID() else {
                throw KeyVaultError.keychainFailure(status, "load Secure Enclave P-384 key")
            }
            let secKey = unsafeDowncast(ref, to: SecKey.self)
            var cfError: Unmanaged<CFError>?
            guard let derSig = SecKeyCreateSignature(
                secKey,
                .ecdsaSignatureMessageX962SHA384,
                data as CFData,
                &cfError
            ) as Data? else {
                let reason = cfError?.takeRetainedValue().localizedDescription ?? "SecKeyCreateSignature failed"
                throw KeyVaultError.signingFailed(reason)
            }
            return SwiftSignatureSubmission(ecdsaDERB64: derSig.base64EncodedString())
        }

        guard let rawKey = material.ecdsaRawPrivateKey else {
            throw KeyVaultError.invalidKeyMaterial("Missing P-384 private key material")
        }
        let priv = try P384.Signing.PrivateKey(rawRepresentation: rawKey)
        let sig = try priv.signature(for: data)
        return SwiftSignatureSubmission(ecdsaRawRSB64: sig.rawRepresentation.base64EncodedString())
    }

    private func signMLDSA87(
        mPrime: Data,
        context: Data,
        material: SwiftKeyMaterial,
        authContext: LAContext?
    ) throws -> Data {
        guard #available(iOS 26.0, macOS 26.0, *) else {
            throw KeyVaultError.unsupportedOnOSVersion(
                "ssh-mldsa87-p384 signing requires iOS 26+ (CryptoKit MLDSA87)."
            )
        }
        if let seData = material.mldsa87SEDataRepresentation {
            let sePriv = try SecureEnclave.MLDSA87.PrivateKey(
                dataRepresentation: seData,
                authenticationContext: authContext
            )
            return try sePriv.signature(for: mPrime, context: context)
        }
        guard let seed = material.mldsa87SoftwareSeed else {
            throw KeyVaultError.invalidKeyMaterial("Missing ML-DSA-87 private key material")
        }
        let priv = try MLDSA87.PrivateKey(seedRepresentation: seed, publicKey: nil)
        return try priv.signature(for: mPrime, context: context)
    }
}

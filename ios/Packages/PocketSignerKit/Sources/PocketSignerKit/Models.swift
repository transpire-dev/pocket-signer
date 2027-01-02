// Copyright 2027 Gavin Carothers
// SPDX-License-Identifier: Apache-2.0

import Foundation

public enum KeyAlgorithm: String, Codable, Sendable, CaseIterable, Identifiable {
    case mldsa87P384 = "ssh-mldsa87-p384"
    case p384 = "ecdsa-sha2-nistp384"
    case p521 = "ecdsa-sha2-nistp521"
    case mldsa44Ed25519 = "ssh-mldsa44-ed25519"

    public var id: String { rawValue }

    public var displayName: String {
        switch self {
        case .mldsa87P384:
            return "ML-DSA-87 + P-384 (Post-Quantum Hybrid)"
        case .p384:
            return "NIST P-384 (ECDSA)"
        case .p521:
            return "NIST P-521 (ECDSA)"
        case .mldsa44Ed25519:
            return "ML-DSA-44 + Ed25519 (OpenSSH 10.6)"
        }
    }

    public var subtitle: String {
        switch self {
        case .mldsa87P384:
            return "Recommended post-quantum hybrid (OpenSSH 10.7+). Uses Apple Secure Enclave on iOS 26+ hardware."
        case .p384:
            return "Broad compatibility for GitHub and OpenSSH < 10.7. Uses Apple Secure Enclave when supported."
        case .p521:
            return "Classical NIST P-521 ECDSA stored in device-only biometric Keychain."
        case .mldsa44Ed25519:
            return "OpenSSH 10.6 compatibility hybrid stored in device-only biometric Keychain."
        }
    }

    /// Primary recommended algorithms shown first in the New Key UI.
    public var isPrimary: Bool {
        switch self {
        case .mldsa87P384, .p384:
            return true
        case .p521, .mldsa44Ed25519:
            return false
        }
    }

    /// Whether private key generation and signing stay purely in Swift / Apple CryptoKit / Secure Enclave.
    public var isSwiftNative: Bool {
        switch self {
        case .mldsa87P384, .p384, .p521:
            return true
        case .mldsa44Ed25519:
            return false
        }
    }

    public var prefersSecureEnclave: Bool {
        switch self {
        case .mldsa87P384, .p384:
            return true
        case .p521, .mldsa44Ed25519:
            return false
        }
    }
}

public enum KeyStorageBackend: String, Codable, Sendable, Equatable {
    case secureEnclave = "secure_enclave"
    case keychainDeviceOnly = "keychain_device_only"

    public var badgeTitle: String {
        switch self {
        case .secureEnclave:
            return "Secure Enclave"
        case .keychainDeviceOnly:
            return "Keychain (Device-Only)"
        }
    }

    public var systemImageName: String {
        switch self {
        case .secureEnclave:
            return "checkmark.shield.fill"
        case .keychainDeviceOnly:
            return "lock.iphone"
        }
    }
}

public enum KeyProvenance: String, Codable, Sendable, Equatable {
    case generated = "generated"
    case paperRecovery = "paper_recovery"
}

public enum RecoveryKeyLifecycleState: String, Codable, Sendable, Equatable {
    case importing = "importing"
    case active = "active"
    case wiping = "wiping"
}

public struct ActiveRecoveryKeyRecord: Codable, Sendable, Equatable {
    public let keyID: String
    public let fingerprint: String
    public var state: RecoveryKeyLifecycleState
    public let loadedAt: Date

    public init(
        keyID: String,
        fingerprint: String,
        state: RecoveryKeyLifecycleState,
        loadedAt: Date
    ) {
        self.keyID = keyID
        self.fingerprint = fingerprint
        self.state = state
        self.loadedAt = loadedAt
    }

    enum CodingKeys: String, CodingKey {
        case keyID = "key_id"
        case fingerprint
        case state
        case loadedAt = "loaded_at"
    }
}

public struct PaperBackupRecord: Codable, Sendable, Equatable, Identifiable {
    public let id: String
    public var label: String
    public let algorithm: String
    public let publicKeyBlob: Data
    public let fingerprint: String
    public let createdAt: Date
    public var lastVerifiedAt: Date

    public init(
        id: String,
        label: String,
        algorithm: String,
        publicKeyBlob: Data,
        fingerprint: String,
        createdAt: Date,
        lastVerifiedAt: Date
    ) {
        self.id = id
        self.label = label
        self.algorithm = algorithm
        self.publicKeyBlob = publicKeyBlob
        self.fingerprint = fingerprint
        self.createdAt = createdAt
        self.lastVerifiedAt = lastVerifiedAt
    }

    enum CodingKeys: String, CodingKey {
        case id
        case label
        case algorithm
        case publicKeyBlob = "public_key_blob"
        case fingerprint
        case createdAt = "created_at"
        case lastVerifiedAt = "last_verified_at"
    }

    public var authorizedKeyLine: String {
        let base64 = publicKeyBlob.base64EncodedString()
        let cleanedLabel = label
            .replacingOccurrences(of: "\r", with: "")
            .replacingOccurrences(of: "\n", with: "")
            .trimmingCharacters(in: .whitespacesAndNewlines)
        if cleanedLabel.isEmpty {
            return "\(algorithm) \(base64)"
        }
        return "\(algorithm) \(base64) \(cleanedLabel)"
    }

    public func certAuthorityLine(principals: String) -> String {
        let cleanedPrincipals = principals
            .replacingOccurrences(of: "\\", with: "")
            .replacingOccurrences(of: "\"", with: "")
            .replacingOccurrences(of: "\r", with: "")
            .replacingOccurrences(of: "\n", with: "")
            .trimmingCharacters(in: .whitespacesAndNewlines)
        return "restrict,pty,cert-authority,principals=\"\(cleanedPrincipals)\" \(authorizedKeyLine)"
    }
}

public enum KeyLabelValidationError: Error, LocalizedError, Equatable, Sendable {
    case empty
    case containsNewline
    case tooLong(max: Int)

    public var errorDescription: String? {
        switch self {
        case .empty:
            return "Key label cannot be empty."
        case .containsNewline:
            return "Key label cannot contain newline characters."
        case .tooLong(let max):
            return "Key label must be at most \(max) characters."
        }
    }
}

public enum KeyLabelValidator {
    public static let maxLength = 64

    public static func validate(_ raw: String) throws -> String {
        // Check unicodeScalars before trimming because "\r\n" is a single Character
        // and trimming would otherwise hide leading/trailing newlines.
        if raw.unicodeScalars.contains(where: { $0 == "\r" || $0 == "\n" }) {
            throw KeyLabelValidationError.containsNewline
        }
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else {
            throw KeyLabelValidationError.empty
        }
        guard trimmed.count <= maxLength else {
            throw KeyLabelValidationError.tooLong(max: maxLength)
        }
        return trimmed
    }
}

public enum AppTab: String, Sendable, Hashable, CaseIterable {
    case approve
    case keys
    case macs
    case settings
}

public struct PublicKeyInfo: Codable, Sendable, Equatable, Identifiable {
    public let id: String
    public let label: String
    public let algorithm: String
    public let publicKeyBlob: Data
    public let fingerprint: String

    public init(
        id: String,
        label: String,
        algorithm: String,
        publicKeyBlob: Data,
        fingerprint: String
    ) {
        self.id = id
        self.label = label
        self.algorithm = algorithm
        self.publicKeyBlob = publicKeyBlob
        self.fingerprint = fingerprint
    }

    enum CodingKeys: String, CodingKey {
        case id
        case label
        case algorithm
        case publicKeyBlob = "public_key_blob"
        case fingerprint
    }

    public var knownAlgorithm: KeyAlgorithm? {
        KeyAlgorithm(rawValue: algorithm)
    }

    public var authorizedKeyLine: String {
        let base64 = publicKeyBlob.base64EncodedString()
        let trimmedLabel = label.trimmingCharacters(in: .whitespacesAndNewlines)
        if trimmedLabel.isEmpty {
            return "\(algorithm) \(base64)"
        }
        return "\(algorithm) \(base64) \(trimmedLabel)"
    }
}

public struct PairedHost: Codable, Sendable, Equatable, Identifiable {
    public let id: String
    public let name: String
    public let signingAddr: String
    public let pairedAt: Date
    public let syncedKeyCount: Int?
    public let lastSyncedAt: Date?

    public init(
        id: String,
        name: String,
        signingAddr: String,
        pairedAt: Date,
        syncedKeyCount: Int? = nil,
        lastSyncedAt: Date? = nil
    ) {
        self.id = id
        self.name = name
        self.signingAddr = signingAddr
        self.pairedAt = pairedAt
        self.syncedKeyCount = syncedKeyCount
        self.lastSyncedAt = lastSyncedAt
    }

    enum CodingKeys: String, CodingKey {
        case id
        case name
        case signingAddr = "signing_addr"
        case pairedAt = "paired_at"
        case syncedKeyCount = "synced_key_count"
        case lastSyncedAt = "last_synced_at"
    }
}

public struct PayloadField: Codable, Sendable, Equatable, Identifiable {
    public let label: String
    public let value: String

    public var id: String { "\(label)=\(value)" }

    public init(label: String, value: String) {
        self.label = label
        self.value = value
    }
}

public struct PayloadSummary: Codable, Sendable, Equatable {
    public let kind: String
    public let title: String
    public let subtitle: String?
    public let highRisk: Bool
    public let warnings: [String]?
    public let fields: [PayloadField]
    public let payloadSHA256: String
    public let payloadBytes: Int

    public var warningList: [String] {
        warnings ?? []
    }

    /// Fields for card rendering, omitting `unknown_raw` entries that duplicate the
    /// card's dedicated `Payload SHA-256 (<N> bytes)` footer.
    public var displayFields: [PayloadField] {
        guard kind == "unknown_raw" else { return fields }
        let byteText = "\(payloadBytes) bytes"
        return fields.filter { field in
            !(field.label == "Size" && field.value == byteText)
                && !(field.label == "SHA-256" && field.value == payloadSHA256)
        }
    }

    public init(
        kind: String,
        title: String,
        subtitle: String?,
        highRisk: Bool,
        warnings: [String]?,
        fields: [PayloadField],
        payloadSHA256: String,
        payloadBytes: Int
    ) {
        self.kind = kind
        self.title = title
        self.subtitle = subtitle
        self.highRisk = highRisk
        self.warnings = warnings
        self.fields = fields
        self.payloadSHA256 = payloadSHA256
        self.payloadBytes = payloadBytes
    }

    enum CodingKeys: String, CodingKey {
        case kind
        case title
        case subtitle
        case highRisk = "high_risk"
        case warnings
        case fields
        case payloadSHA256 = "payload_sha256"
        case payloadBytes = "payload_bytes"
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.kind = try c.decode(String.self, forKey: .kind)
        self.title = try c.decode(String.self, forKey: .title)
        self.subtitle = try c.decodeIfPresent(String.self, forKey: .subtitle)
        self.highRisk = try c.decode(Bool.self, forKey: .highRisk)
        self.warnings = try c.decodeIfPresent([String].self, forKey: .warnings)
        self.fields = try c.decodeIfPresent([PayloadField].self, forKey: .fields) ?? []
        self.payloadSHA256 = try c.decode(String.self, forKey: .payloadSHA256)
        self.payloadBytes = try c.decode(Int.self, forKey: .payloadBytes)
    }
}

public struct SignChallenge: Codable, Sendable, Equatable, Identifiable {
    public let requestID: String
    public let keyFingerprint: String
    public let algorithm: String
    public let flags: UInt32
    public let toSign: Data
    public let createdAt: Date
    public let expiresAt: Date
    public let clientHint: String?

    public var id: String { requestID }

    public init(
        requestID: String,
        keyFingerprint: String,
        algorithm: String,
        flags: UInt32,
        toSign: Data,
        createdAt: Date,
        expiresAt: Date,
        clientHint: String?
    ) {
        self.requestID = requestID
        self.keyFingerprint = keyFingerprint
        self.algorithm = algorithm
        self.flags = flags
        self.toSign = toSign
        self.createdAt = createdAt
        self.expiresAt = expiresAt
        self.clientHint = clientHint
    }

    enum CodingKeys: String, CodingKey {
        case requestID = "request_id"
        case keyFingerprint = "key_fingerprint"
        case algorithm
        case flags
        case toSign = "to_sign"
        case createdAt = "created_at"
        case expiresAt = "expires_at"
        case clientHint = "client_hint"
    }
}

public struct PendingView: Codable, Sendable, Equatable, Identifiable {
    public let challenge: SignChallenge
    public let summary: PayloadSummary
    public let keyLabel: String?
    public let keyID: String?

    public var id: String { challenge.requestID }

    public init(
        challenge: SignChallenge,
        summary: PayloadSummary,
        keyLabel: String?,
        keyID: String?
    ) {
        self.challenge = challenge
        self.summary = summary
        self.keyLabel = keyLabel
        self.keyID = keyID
    }

    enum CodingKeys: String, CodingKey {
        case challenge
        case summary
        case keyLabel = "key_label"
        case keyID = "key_id"
    }
}

public struct SwiftSignPrep: Codable, Sendable, Equatable {
    public let requestID: String
    public let algorithm: String
    public let keyID: String
    public let keyFingerprint: String
    public let toSignB64: String
    public let mPrimeB64: String?
    public let mldsaContext: String?

    public init(
        requestID: String,
        algorithm: String,
        keyID: String,
        keyFingerprint: String,
        toSignB64: String,
        mPrimeB64: String?,
        mldsaContext: String?
    ) {
        self.requestID = requestID
        self.algorithm = algorithm
        self.keyID = keyID
        self.keyFingerprint = keyFingerprint
        self.toSignB64 = toSignB64
        self.mPrimeB64 = mPrimeB64
        self.mldsaContext = mldsaContext
    }

    enum CodingKeys: String, CodingKey {
        case requestID = "request_id"
        case algorithm
        case keyID = "key_id"
        case keyFingerprint = "key_fingerprint"
        case toSignB64 = "to_sign_b64"
        case mPrimeB64 = "m_prime_b64"
        case mldsaContext = "mldsa_context"
    }

    public func toSignData() throws -> Data {
        guard let data = Data(base64Encoded: toSignB64) else {
            throw PocketSignerCoreError.invalidData("Invalid base64 in to_sign_b64")
        }
        return data
    }

    public func mPrimeData() throws -> Data? {
        guard let mPrimeB64, !mPrimeB64.isEmpty else {
            return nil
        }
        guard let data = Data(base64Encoded: mPrimeB64) else {
            throw PocketSignerCoreError.invalidData("Invalid base64 in m_prime_b64")
        }
        return data
    }
}

public struct SwiftSignatureSubmission: Codable, Sendable, Equatable {
    public let ecdsaDERB64: String?
    public let ecdsaRawRSB64: String?
    public let mldsa87SigB64: String?

    public init(
        ecdsaDERB64: String? = nil,
        ecdsaRawRSB64: String? = nil,
        mldsa87SigB64: String? = nil
    ) {
        self.ecdsaDERB64 = ecdsaDERB64
        self.ecdsaRawRSB64 = ecdsaRawRSB64
        self.mldsa87SigB64 = mldsa87SigB64
    }

    enum CodingKeys: String, CodingKey {
        case ecdsaDERB64 = "ecdsa_der_b64"
        case ecdsaRawRSB64 = "ecdsa_raw_rs_b64"
        case mldsa87SigB64 = "mldsa87_sig_b64"
    }
}

public struct GenerateKeyResult: Codable, Sendable, Equatable {
    public let keyInfo: PublicKeyInfo
    public let privateEnvelopeB64: String

    public init(keyInfo: PublicKeyInfo, privateEnvelopeB64: String) {
        self.keyInfo = keyInfo
        self.privateEnvelopeB64 = privateEnvelopeB64
    }

    enum CodingKeys: String, CodingKey {
        case keyInfo = "key_info"
        case privateEnvelopeB64 = "private_envelope_b64"
    }
}

public struct RegisterRawKeyRequest: Codable, Sendable, Equatable {
    public let algorithm: String
    public let label: String
    public let ecdsaSEC1B64: String
    public let mldsa87PKB64: String?

    public init(
        algorithm: String,
        label: String,
        ecdsaSEC1B64: String,
        mldsa87PKB64: String? = nil
    ) {
        self.algorithm = algorithm
        self.label = label
        self.ecdsaSEC1B64 = ecdsaSEC1B64
        self.mldsa87PKB64 = mldsa87PKB64
    }

    enum CodingKeys: String, CodingKey {
        case algorithm
        case label
        case ecdsaSEC1B64 = "ecdsa_sec1_b64"
        case mldsa87PKB64 = "mldsa87_pk_b64"
    }
}

public enum PocketSignerJSON {
    public static func makeDecoder() -> JSONDecoder {
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .custom { decoder in
            let container = try decoder.singleValueContainer()
            let string = try container.decode(String.self)
            let fractional = ISO8601DateFormatter()
            fractional.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
            if let date = fractional.date(from: string) {
                return date
            }
            let standard = ISO8601DateFormatter()
            standard.formatOptions = [.withInternetDateTime]
            if let date = standard.date(from: string) {
                return date
            }
            throw DecodingError.dataCorruptedError(
                in: container,
                debugDescription: "Invalid RFC3339 timestamp: \(string)"
            )
        }
        return decoder
    }

    public static func makeEncoder() -> JSONEncoder {
        let encoder = JSONEncoder()
        encoder.dateEncodingStrategy = .iso8601
        return encoder
    }
}

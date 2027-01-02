// Copyright 2027 Gavin Carothers
// SPDX-License-Identifier: Apache-2.0

import CryptoKit
import Foundation
import Security

public enum PaperRecoveryError: Error, LocalizedError, Equatable, Sendable {
    case invalidCodeChecksum
    case unsupportedFormat(String)
    case invalidPassphrase(String)
    case passphraseMismatch
    case scalarDerivationExhausted
    case unsupportedOSVersion
    case randomGenerationFailed(OSStatus)
    case invalidKeyMaterial(String)

    public var errorDescription: String? {
        switch self {
        case .invalidCodeChecksum:
            return "Typo in recovery code — check the characters and try again."
        case .unsupportedFormat(let detail):
            return "Unsupported recovery code format: \(detail)"
        case .invalidPassphrase(let detail):
            return detail
        case .passphraseMismatch:
            return "Passphrase does not match this recovery sheet."
        case .scalarDerivationExhausted:
            return "Failed to derive a valid P-384 scalar after 256 attempts."
        case .unsupportedOSVersion:
            return "Paper recovery for ssh-mldsa87-p384 requires iOS 26+ (macOS 26+)."
        case .randomGenerationFailed(let status):
            return "Failed to generate secure random bytes (OSStatus \(status))."
        case .invalidKeyMaterial(let detail):
            return "Invalid recovery key material: \(detail)"
        }
    }
}

public struct PaperRecoveryPayload: Sendable, Equatable {
    public let algorithm: UInt8
    public let argon2Time: UInt8
    public let argon2MemLog2KiB: UInt8
    public let argon2Threads: UInt8
    public let pubkeyCheck: Data
    public let paperSeed: Data
    public let encodedString: String

    public var header4: Data {
        Data([algorithm, argon2Time, argon2MemLog2KiB, argon2Threads])
    }

    /// Splits the 70 Bech32m body + checksum characters after `"PSREC1"` into
    /// 5-character space-separated groups across 4 rows (4, 4, 4, 2 groups).
    public var formattedFallbackRows: [String] {
        let prefix = PaperRecoveryDerivationEngine.prefix
        let body = encodedString.hasPrefix(prefix)
            ? String(encodedString.dropFirst(prefix.count))
            : encodedString
        let chars = Array(body)
        let rowGroupCounts = [4, 4, 4, 2]
        let groupSize = 5
        var rows: [String] = []
        rows.reserveCapacity(rowGroupCounts.count)
        var index = 0
        for groupCount in rowGroupCounts {
            var groups: [String] = []
            groups.reserveCapacity(groupCount)
            for _ in 0..<groupCount {
                guard index + groupSize <= chars.count else { break }
                groups.append(String(chars[index..<(index + groupSize)]))
                index += groupSize
            }
            if !groups.isEmpty {
                rows.append(groups.joined(separator: " "))
            }
        }
        return rows
    }

    public init(
        algorithm: UInt8,
        argon2Time: UInt8,
        argon2MemLog2KiB: UInt8,
        argon2Threads: UInt8,
        pubkeyCheck: Data,
        paperSeed: Data
    ) throws {
        try PaperRecoveryDerivationEngine.validateProfile(
            algorithm: algorithm,
            argon2Time: argon2Time,
            argon2MemLog2KiB: argon2MemLog2KiB,
            argon2Threads: argon2Threads,
            pubkeyCheckLength: pubkeyCheck.count,
            paperSeedLength: paperSeed.count
        )
        var raw = Data(capacity: PaperRecoveryDerivationEngine.payloadLength)
        raw.append(contentsOf: [algorithm, argon2Time, argon2MemLog2KiB, argon2Threads])
        raw.append(pubkeyCheck)
        raw.append(paperSeed)
        let encoded = try Bech32m.encode(hrp: PaperRecoveryDerivationEngine.hrp, data: raw)
        self.init(
            algorithm: algorithm,
            argon2Time: argon2Time,
            argon2MemLog2KiB: argon2MemLog2KiB,
            argon2Threads: argon2Threads,
            pubkeyCheck: pubkeyCheck,
            paperSeed: paperSeed,
            encodedString: encoded
        )
    }

    init(
        algorithm: UInt8,
        argon2Time: UInt8,
        argon2MemLog2KiB: UInt8,
        argon2Threads: UInt8,
        pubkeyCheck: Data,
        paperSeed: Data,
        encodedString: String
    ) {
        self.algorithm = algorithm
        self.argon2Time = argon2Time
        self.argon2MemLog2KiB = argon2MemLog2KiB
        self.argon2Threads = argon2Threads
        self.pubkeyCheck = pubkeyCheck
        self.paperSeed = paperSeed
        self.encodedString = encodedString
    }
}

public struct DerivedPaperKey: Sendable {
    public var mldsa87Seed: Data
    public var p384Scalar: Data
    public let publicKeyBlob: Data
    public let fingerprint: String
    public let pubkeyCheck: Data

    public init(
        mldsa87Seed: Data,
        p384Scalar: Data,
        publicKeyBlob: Data,
        fingerprint: String,
        pubkeyCheck: Data
    ) {
        self.mldsa87Seed = mldsa87Seed
        self.p384Scalar = p384Scalar
        self.publicKeyBlob = publicKeyBlob
        self.fingerprint = fingerprint
        self.pubkeyCheck = pubkeyCheck
    }

    public mutating func zeroize() {
        PocketSignerKit.zeroize(&mldsa87Seed)
        PocketSignerKit.zeroize(&p384Scalar)
    }
}

/// Serializes `PSREC1` key derivation so only one 64 MiB Argon2id computation executes at a time.
public actor PaperRecoveryDerivationEngine {
    static let hrp = "psrec"
    static let prefix = "PSREC1"
    static let algorithmMLDSA87P384: UInt8 = 0x01
    static let argon2Time: UInt8 = 3
    static let argon2MemLog2KiB: UInt8 = 16 // 2^16 KiB = 65,536 KiB (64 MiB)
    static let argon2Threads: UInt8 = 4
    static let argon2MemoryKiB: UInt32 = 65_536
    static let stretchedKeyLength = 32
    static let payloadLength = 40
    static let pubkeyCheckLength = 4
    static let paperSeedLength = 32
    static let mldsa87SeedLength = 32
    static let mldsa87PubLength = 2592
    static let p384ScalarLength = 48
    static let p384SEC1PubLength = 97
    static let minCreationPassphraseChars = 12
    static let maxPassphraseBytes = 4096

    private static let saltDomain = Data("PSREC1-SALT".utf8)
    private static let hkdfSalt = Data("PSREC1-HKDF-V1".utf8)
    private static let mldsa87Info = Data("PSREC1-MLDSA87-SEED".utf8)
    private static let p384InfoBase = Data("PSREC1-P384-SCALAR".utf8)
    private static let sshAlgorithmName = Data("ssh-mldsa87-p384".utf8)
    private static let p384OrderBytes: [UInt8] = [
        0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
        0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
        0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
        0xC7, 0x63, 0x4D, 0x81, 0xF4, 0x37, 0x2D, 0xDF,
        0x58, 0x1A, 0x0D, 0xB2, 0x48, 0xB0, 0xA7, 0x7A,
        0xEC, 0xEC, 0x19, 0x6A, 0xCC, 0xC5, 0x29, 0x73,
    ]

    private var kdfBusy = false
    private var kdfWaiters: [CheckedContinuation<Void, Never>] = []

    public init() {}

    /// Generates a random 32-byte `paper_seed`, derives the recovery keypair, builds the `PSREC1`
    /// payload, and immediately zeroizes private key buffers before returning public backup metadata.
    public func createBackup(
        passphrase: String,
        kdf: @Sendable (Data, Data, UInt32, UInt32, UInt8) async throws -> Data
    ) async throws -> (payload: PaperRecoveryPayload, publicKeyBlob: Data, fingerprint: String) {
        guard #available(iOS 26.0, macOS 26.0, *) else {
            throw PaperRecoveryError.unsupportedOSVersion
        }

        let normalized = passphrase.precomposedStringWithCanonicalMapping
        guard normalized.count >= Self.minCreationPassphraseChars else {
            throw PaperRecoveryError.invalidPassphrase(
                "Passphrase must be at least \(Self.minCreationPassphraseChars) characters."
            )
        }
        guard !normalized.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else {
            throw PaperRecoveryError.invalidPassphrase("Passphrase must not be all whitespace.")
        }
        guard normalized.utf8.count <= Self.maxPassphraseBytes else {
            throw PaperRecoveryError.invalidPassphrase(
                "Passphrase must not exceed \(Self.maxPassphraseBytes) UTF-8 bytes."
            )
        }

        var paperSeed = Data(count: Self.paperSeedLength)
        let status = paperSeed.withUnsafeMutableBytes { rawBuffer -> OSStatus in
            guard let base = rawBuffer.baseAddress else { return errSecParam }
            return SecRandomCopyBytes(kSecRandomDefault, rawBuffer.count, base)
        }
        guard status == errSecSuccess else {
            throw PaperRecoveryError.randomGenerationFailed(status)
        }

        let header4 = Data([
            Self.algorithmMLDSA87P384,
            Self.argon2Time,
            Self.argon2MemLog2KiB,
            Self.argon2Threads,
        ])
        var derived = try await deriveKeyMaterial(
            header4: header4,
            paperSeed: paperSeed,
            passphrase: passphrase,
            kdf: kdf
        )
        defer { derived.zeroize() }

        let payload = try PaperRecoveryPayload(
            algorithm: Self.algorithmMLDSA87P384,
            argon2Time: Self.argon2Time,
            argon2MemLog2KiB: Self.argon2MemLog2KiB,
            argon2Threads: Self.argon2Threads,
            pubkeyCheck: derived.pubkeyCheck,
            paperSeed: paperSeed
        )
        return (payload, derived.publicKeyBlob, derived.fingerprint)
    }

    /// Derives the `ssh-mldsa87-p384` private key material from `payload` and `passphrase`,
    /// rejecting out-of-profile parameters before running `kdf` and verifying `pubkey_check`
    /// in constant time.
    public func derive(
        from payload: PaperRecoveryPayload,
        passphrase: String,
        kdf: @Sendable (Data, Data, UInt32, UInt32, UInt8) async throws -> Data
    ) async throws -> DerivedPaperKey {
        guard #available(iOS 26.0, macOS 26.0, *) else {
            throw PaperRecoveryError.unsupportedOSVersion
        }

        try Self.validateProfile(
            algorithm: payload.algorithm,
            argon2Time: payload.argon2Time,
            argon2MemLog2KiB: payload.argon2MemLog2KiB,
            argon2Threads: payload.argon2Threads,
            pubkeyCheckLength: payload.pubkeyCheck.count,
            paperSeedLength: payload.paperSeed.count
        )

        let normalized = passphrase.precomposedStringWithCanonicalMapping
        guard !normalized.isEmpty else {
            throw PaperRecoveryError.invalidPassphrase("Passphrase cannot be empty.")
        }
        guard normalized.utf8.count <= Self.maxPassphraseBytes else {
            throw PaperRecoveryError.invalidPassphrase(
                "Passphrase must not exceed \(Self.maxPassphraseBytes) UTF-8 bytes."
            )
        }

        var derived = try await deriveKeyMaterial(
            header4: payload.header4,
            paperSeed: payload.paperSeed,
            passphrase: passphrase,
            kdf: kdf
        )
        guard Self.constantTimeEqual(derived.pubkeyCheck, payload.pubkeyCheck) else {
            derived.zeroize()
            throw PaperRecoveryError.passphraseMismatch
        }
        return derived
    }

    /// Parses a `PSREC1...` string into a validated v1 payload.
    /// Strict QR mode rejects whitespace, hyphens, invalid characters, and mixed case;
    /// manual entry mode strips ASCII whitespace and hyphens and normalizes ASCII case first.
    public static func parseEncoded(_ raw: String, manualEntry: Bool) throws -> PaperRecoveryPayload {
        let decoded: (hrp: String, data: Data)
        do {
            decoded = try Bech32m.decode(raw, allowManualNormalization: manualEntry)
        } catch Bech32mError.invalidChecksum {
            throw PaperRecoveryError.invalidCodeChecksum
        } catch Bech32mError.invalidCharacter(let byte) where manualEntry {
            throw PaperRecoveryError.unsupportedFormat(Self.describeInvalidManualCharacter(byte))
        } catch let error as Bech32mError {
            throw PaperRecoveryError.unsupportedFormat(error.localizedDescription)
        }

        guard decoded.hrp == hrp else {
            throw PaperRecoveryError.unsupportedFormat("Expected HRP '\(hrp)', got '\(decoded.hrp)'.")
        }
        guard decoded.data.count == payloadLength else {
            throw PaperRecoveryError.unsupportedFormat(
                "Expected \(payloadLength)-byte payload, got \(decoded.data.count)."
            )
        }

        let bytes = Array(decoded.data)
        let algorithm = bytes[0]
        let argon2Time = bytes[1]
        let argon2MemLog2KiB = bytes[2]
        let argon2Threads = bytes[3]
        let pubkeyCheck = Data(bytes[4..<8])
        let paperSeed = Data(bytes[8..<40])

        try validateProfile(
            algorithm: algorithm,
            argon2Time: argon2Time,
            argon2MemLog2KiB: argon2MemLog2KiB,
            argon2Threads: argon2Threads,
            pubkeyCheckLength: pubkeyCheck.count,
            paperSeedLength: paperSeed.count
        )

        let canonical = try Bech32m.encode(hrp: hrp, data: decoded.data)
        return PaperRecoveryPayload(
            algorithm: algorithm,
            argon2Time: argon2Time,
            argon2MemLog2KiB: argon2MemLog2KiB,
            argon2Threads: argon2Threads,
            pubkeyCheck: pubkeyCheck,
            paperSeed: paperSeed,
            encodedString: canonical
        )
    }

    /// Normalizes a passphrase to Unicode NFC and UTF-8 bytes while preserving whitespace verbatim.
    public static func normalizePassphrase(_ raw: String) -> Data {
        Data(raw.precomposedStringWithCanonicalMapping.utf8)
    }

    /// Encodes an OpenSSH wire public key blob (2,717 bytes) for `ssh-mldsa87-p384`.
    public static func buildSSHMLDSA87P384PublicKeyBlob(
        mldsa87Pub: Data,
        p384SEC1: Data
    ) throws -> Data {
        guard mldsa87Pub.count == mldsa87PubLength else {
            throw PaperRecoveryError.invalidKeyMaterial(
                "Expected \(mldsa87PubLength)-byte ML-DSA-87 public key, got \(mldsa87Pub.count)."
            )
        }
        guard p384SEC1.count == p384SEC1PubLength, p384SEC1.first == 0x04 else {
            throw PaperRecoveryError.invalidKeyMaterial(
                "Expected \(p384SEC1PubLength)-byte uncompressed SEC1 P-384 public key."
            )
        }

        var innerPub = Data(capacity: mldsa87PubLength + 4 + p384SEC1PubLength)
        innerPub.append(mldsa87Pub)
        appendUInt32BE(UInt32(p384SEC1PubLength), to: &innerPub)
        innerPub.append(p384SEC1)

        var blob = Data(capacity: 4 + sshAlgorithmName.count + 4 + innerPub.count)
        appendSSHString(sshAlgorithmName, to: &blob)
        appendSSHString(innerPub, to: &blob)
        return blob
    }

    /// Computes the OpenSSH `SHA256:...` fingerprint (unpadded standard Base64).
    public static func sshFingerprintSHA256(publicKeyBlob: Data) -> String {
        let digest = Data(SHA256.hash(data: publicKeyBlob))
        return sshFingerprintSHA256(digest: digest)
    }

    /// Selects the first 48-byte big-endian HKDF output satisfying `1 <= cand < n_P384`.
    internal static func deriveP384Scalar(
        prk: SymmetricKey,
        candidateProvider: ((UInt8) -> Data)? = nil
    ) throws -> Data {
        for counter in 0...UInt8.max {
            var candidate: Data
            if let candidateProvider {
                candidate = candidateProvider(counter)
            } else {
                var info = p384InfoBase
                info.append(counter)
                let derived = HKDF<SHA512>.expand(
                    pseudoRandomKey: prk,
                    info: info,
                    outputByteCount: p384ScalarLength
                )
                candidate = derived.withUnsafeBytes { Data($0) }
            }

            guard candidate.count == p384ScalarLength else {
                zeroize(&candidate)
                throw PaperRecoveryError.invalidKeyMaterial(
                    "Expected \(p384ScalarLength)-byte P-384 scalar candidate, got \(candidate.count)."
                )
            }

            if isValidP384Scalar(candidate) {
                return candidate
            }
            zeroize(&candidate)
        }
        throw PaperRecoveryError.scalarDerivationExhausted
    }

    // MARK: - Internal Helpers

    @available(iOS 26.0, macOS 26.0, *)
    private func deriveKeyMaterial(
        header4: Data,
        paperSeed: Data,
        passphrase: String,
        kdf: @Sendable (Data, Data, UInt32, UInt32, UInt8) async throws -> Data
    ) async throws -> DerivedPaperKey {
        var passphraseBytes = Self.normalizePassphrase(passphrase)
        defer { zeroize(&passphraseBytes) }

        var saltInput = Data(capacity: Self.saltDomain.count + header4.count + paperSeed.count)
        saltInput.append(Self.saltDomain)
        saltInput.append(header4)
        saltInput.append(paperSeed)
        let salt16 = Data(SHA256.hash(data: saltInput).prefix(16))

        let timeCost = UInt32(header4[header4.startIndex + 1])
        let threads = header4[header4.startIndex + 3]

        var stretched = try await withSerializedKDF {
            try await kdf(passphraseBytes, salt16, timeCost, Self.argon2MemoryKiB, threads)
        }
        defer { zeroize(&stretched) }
        zeroize(&passphraseBytes)

        guard stretched.count == Self.stretchedKeyLength else {
            throw PaperRecoveryError.invalidKeyMaterial(
                "Expected \(Self.stretchedKeyLength)-byte Argon2id output, got \(stretched.count)."
            )
        }

        var ikm = Data(capacity: stretched.count + paperSeed.count)
        ikm.append(stretched)
        ikm.append(paperSeed)
        defer { zeroize(&ikm) }
        zeroize(&stretched)

        let extracted = HKDF<SHA512>.extract(
            inputKeyMaterial: SymmetricKey(data: ikm),
            salt: Self.hkdfSalt
        )
        zeroize(&ikm)

        var prkBytes = extracted.withUnsafeBytes { Data($0) }
        defer { zeroize(&prkBytes) }
        let prk = SymmetricKey(data: prkBytes)

        let mldsaDerived = HKDF<SHA512>.expand(
            pseudoRandomKey: prk,
            info: Self.mldsa87Info,
            outputByteCount: Self.mldsa87SeedLength
        )
        var mldsa87Seed = mldsaDerived.withUnsafeBytes { Data($0) }
        var p384Scalar = Data()
        var shouldZeroizeOutput = true
        defer {
            if shouldZeroizeOutput {
                zeroize(&mldsa87Seed)
                zeroize(&p384Scalar)
            }
        }

        p384Scalar = try Self.deriveP384Scalar(prk: prk)

        let mldsaKey = try MLDSA87.PrivateKey(seedRepresentation: mldsa87Seed, publicKey: nil)
        let p384Key = try P384.Signing.PrivateKey(rawRepresentation: p384Scalar)

        let pubKeyBlob = try Self.buildSSHMLDSA87P384PublicKeyBlob(
            mldsa87Pub: mldsaKey.publicKey.rawRepresentation,
            p384SEC1: p384Key.publicKey.x963Representation
        )
        let digest = Data(SHA256.hash(data: pubKeyBlob))
        let pubkeyCheck = Data(digest.prefix(Self.pubkeyCheckLength))
        let fingerprint = Self.sshFingerprintSHA256(digest: digest)

        shouldZeroizeOutput = false
        return DerivedPaperKey(
            mldsa87Seed: mldsa87Seed,
            p384Scalar: p384Scalar,
            publicKeyBlob: pubKeyBlob,
            fingerprint: fingerprint,
            pubkeyCheck: pubkeyCheck
        )
    }

    /// Swift actors allow reentrancy across `await`, so queue overlapping KDF callers explicitly.
    private func withSerializedKDF<T: Sendable>(
        _ operation: () async throws -> T
    ) async throws -> T {
        if kdfBusy {
            await withCheckedContinuation { continuation in
                kdfWaiters.append(continuation)
            }
        } else {
            kdfBusy = true
        }
        defer {
            if !kdfWaiters.isEmpty {
                let next = kdfWaiters.removeFirst()
                next.resume()
            } else {
                kdfBusy = false
            }
        }
        try Task.checkCancellation()
        return try await operation()
    }

    private static func describeInvalidManualCharacter(_ byte: UInt8) -> String {
        let upper = (byte >= 0x61 && byte <= 0x7A) ? (byte - 32) : byte
        if upper == 0x31 || upper == 0x42 || upper == 0x49 || upper == 0x4F {
            let char = String(UnicodeScalar(upper))
            return "Invalid character '\(char)'. The characters 1, B, I, and O are not used in the body after PSREC1."
        }
        if byte >= 33 && byte <= 126 {
            let char = String(UnicodeScalar(byte))
            return "Invalid character '\(char)'. The body after PSREC1 only uses digits 0 and 2-9 and letters A-Z except B, I, and O."
        }
        return "Invalid byte 0x\(String(byte, radix: 16))."
    }

    static func validateProfile(
        algorithm: UInt8,
        argon2Time: UInt8,
        argon2MemLog2KiB: UInt8,
        argon2Threads: UInt8,
        pubkeyCheckLength: Int,
        paperSeedLength: Int
    ) throws {
        guard algorithm == algorithmMLDSA87P384 else {
            throw PaperRecoveryError.unsupportedFormat("Unsupported algorithm byte 0x\(String(algorithm, radix: 16)).")
        }
        guard argon2Time == Self.argon2Time else {
            throw PaperRecoveryError.unsupportedFormat("Unsupported Argon2id time cost \(argon2Time).")
        }
        guard argon2MemLog2KiB == Self.argon2MemLog2KiB else {
            throw PaperRecoveryError.unsupportedFormat("Unsupported Argon2id memory parameter 2^\(argon2MemLog2KiB) KiB.")
        }
        guard argon2Threads == Self.argon2Threads else {
            throw PaperRecoveryError.unsupportedFormat("Unsupported Argon2id thread count \(argon2Threads).")
        }
        guard pubkeyCheckLength == Self.pubkeyCheckLength else {
            throw PaperRecoveryError.unsupportedFormat("Expected \(Self.pubkeyCheckLength)-byte pubkey_check.")
        }
        guard paperSeedLength == Self.paperSeedLength else {
            throw PaperRecoveryError.unsupportedFormat("Expected \(Self.paperSeedLength)-byte paper_seed.")
        }
    }

    private static func isValidP384Scalar(_ candidate: Data) -> Bool {
        guard candidate.contains(where: { $0 != 0 }) else {
            return false
        }
        return candidate.withUnsafeBytes { (raw: UnsafeRawBufferPointer) in
            guard let base = raw.baseAddress?.assumingMemoryBound(to: UInt8.self) else {
                return false
            }
            for i in 0..<p384OrderBytes.count {
                if base[i] < p384OrderBytes[i] { return true }
                if base[i] > p384OrderBytes[i] { return false }
            }
            return false
        }
    }

    private static func constantTimeEqual(_ lhs: Data, _ rhs: Data) -> Bool {
        guard lhs.count == rhs.count else { return false }
        var diff: UInt8 = 0
        lhs.withUnsafeBytes { (lhsRaw: UnsafeRawBufferPointer) in
            rhs.withUnsafeBytes { (rhsRaw: UnsafeRawBufferPointer) in
                for i in 0..<lhs.count {
                    diff |= lhsRaw[i] ^ rhsRaw[i]
                }
            }
        }
        return diff == 0
    }

    private static func sshFingerprintSHA256(digest: Data) -> String {
        "SHA256:" + digest.base64EncodedString().replacingOccurrences(of: "=", with: "")
    }

    private static func appendUInt32BE(_ value: UInt32, to data: inout Data) {
        var big = value.bigEndian
        withUnsafeBytes(of: &big) { data.append(contentsOf: $0) }
    }

    private static func appendSSHString(_ value: Data, to data: inout Data) {
        appendUInt32BE(UInt32(value.count), to: &data)
        data.append(value)
    }
}

// Copyright 2027 Gavin Carothers
// SPDX-License-Identifier: Apache-2.0

import CryptoKit
import Darwin
import Foundation
import XCTest
@testable import PocketSignerKit

final class PaperRecoveryStoreTests: XCTestCase {
    // Canonical Task 1 golden vector seeds/scalars from PaperRecoveryCodecTests.
    private let goldenMLDSA87SeedHex = "1c7fe8931386f6a0254e2e8495d6059eb5bea956c6529b1d564a6e9c4101b5d5"
    private let goldenP384ScalarHex = "7de44575f8bab6abe6a62889d62c7d903e0fac779f5180a97a89aca966eac38f22515b115cb3f6e48bcb689c0b399a44"

    private var tempDir: URL!

    override func setUpWithError() throws {
        try super.setUpWithError()
        tempDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("PocketSignerPaperRecoveryStoreTests-\(UUID().uuidString)", isDirectory: true)
    }

    override func tearDownWithError() throws {
        if let tempDir, FileManager.default.fileExists(atPath: tempDir.path) {
            try FileManager.default.removeItem(at: tempDir)
        }
        try super.tearDownWithError()
    }

    // MARK: - KeyLabelValidator

    func testKeyLabelValidatorRejectsInvalidLabels() {
        let invalid: [(String, String)] = [
            ("empty", ""),
            ("whitespace_only", "   \t  "),
            ("embedded_lf", "Safe\nBackup"),
            ("embedded_cr", "Safe\rBackup"),
            ("embedded_crlf", "Safe\r\nBackup"),
            ("leading_lf", "\nSafe Backup"),
            ("trailing_lf", "Safe Backup\n"),
            ("trailing_cr", "Safe Backup\r"),
            ("too_long_65", String(repeating: "a", count: 65)),
        ]
        for (name, input) in invalid {
            XCTAssertThrowsError(try KeyLabelValidator.validate(input), "expected error for \(name)")
        }
    }

    func testKeyLabelValidatorAcceptsAndTrimsValidLabels() throws {
        XCTAssertEqual(try KeyLabelValidator.validate("  Safe Backup  "), "Safe Backup")
        let maxLabel = String(repeating: "k", count: 64)
        XCTAssertEqual(try KeyLabelValidator.validate("  \(maxLabel)  "), maxLabel)
        XCTAssertEqual(try KeyLabelValidator.validate("Safe Backup (2027)"), "Safe Backup (2027)")
    }

    // MARK: - PaperBackupRecord Formatting

    func testPaperBackupRecordAuthorizedKeyAndCertAuthorityLines() {
        let blob = Data([0x01, 0x02, 0x03, 0x04])
        let b64 = blob.base64EncodedString()
        let now = Date(timeIntervalSince1970: 1_798_761_600)
        let record = PaperBackupRecord(
            id: "rec-1",
            label: "Safe Backup",
            algorithm: KeyAlgorithm.mldsa87P384.rawValue,
            publicKeyBlob: blob,
            fingerprint: "SHA256:test",
            createdAt: now,
            lastVerifiedAt: now
        )

        XCTAssertEqual(
            record.authorizedKeyLine,
            "ssh-mldsa87-p384 \(b64) Safe Backup"
        )
        XCTAssertEqual(
            record.certAuthorityLine(principals: "alice"),
            "restrict,pty,cert-authority,principals=\"alice\" ssh-mldsa87-p384 \(b64) Safe Backup"
        )
        XCTAssertEqual(
            record.certAuthorityLine(principals: "  alice,bob  "),
            "restrict,pty,cert-authority,principals=\"alice,bob\" ssh-mldsa87-p384 \(b64) Safe Backup"
        )
        XCTAssertEqual(
            record.certAuthorityLine(principals: "alice\"\r\n"),
            "restrict,pty,cert-authority,principals=\"alice\" ssh-mldsa87-p384 \(b64) Safe Backup"
        )
        XCTAssertEqual(
            record.certAuthorityLine(principals: "alice\\"),
            "restrict,pty,cert-authority,principals=\"alice\" ssh-mldsa87-p384 \(b64) Safe Backup"
        )
        XCTAssertEqual(
            record.certAuthorityLine(principals: "alice\\\""),
            "restrict,pty,cert-authority,principals=\"alice\" ssh-mldsa87-p384 \(b64) Safe Backup"
        )
    }

    // MARK: - FileKeyProvenanceStore & InMemoryKeyProvenanceStore

    func testFileKeyProvenanceStoreRoundTripOverwriteAndBackupExclusion() async throws {
        let store = FileKeyProvenanceStore(directoryURL: tempDir)

        let initial = try await store.loadActiveRecovery()
        XCTAssertNil(initial)

        let t0 = Date(timeIntervalSince1970: 1_798_761_600)
        let importing = ActiveRecoveryKeyRecord(
            keyID: "key-123",
            fingerprint: "SHA256:abc123",
            state: .importing,
            loadedAt: t0
        )
        try await store.saveActiveRecovery(importing)
        let loadedImporting = try await store.loadActiveRecovery()
        XCTAssertEqual(loadedImporting, importing)
        XCTAssertEqual(store.fileURL.lastPathComponent, "key-provenance.json")

        let importingValues = try store.fileURL.resourceValues(forKeys: [.isExcludedFromBackupKey])
        XCTAssertEqual(importingValues.isExcludedFromBackup, true)

        let active = ActiveRecoveryKeyRecord(
            keyID: "key-123",
            fingerprint: "SHA256:abc123",
            state: .active,
            loadedAt: t0
        )
        try await store.saveActiveRecovery(active)
        let loadedActive = try await store.loadActiveRecovery()
        XCTAssertEqual(loadedActive, active)

        let activeValues = try store.fileURL.resourceValues(forKeys: [.isExcludedFromBackupKey])
        XCTAssertEqual(activeValues.isExcludedFromBackup, true)

        let wiping = ActiveRecoveryKeyRecord(
            keyID: "key-123",
            fingerprint: "SHA256:abc123",
            state: .wiping,
            loadedAt: t0
        )
        try await store.saveActiveRecovery(wiping)
        let loadedWiping = try await store.loadActiveRecovery()
        XCTAssertEqual(loadedWiping, wiping)

        try await store.saveActiveRecovery(nil)
        let cleared = try await store.loadActiveRecovery()
        XCTAssertNil(cleared)
        XCTAssertFalse(FileManager.default.fileExists(atPath: store.fileURL.path))
    }

    func testFileKeyProvenanceStoreThrowsOnCorruptJSON() async throws {
        try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)
        let store = FileKeyProvenanceStore(directoryURL: tempDir)

        for corrupt in ["{not valid json", "", "null", "[]"] {
            try Data(corrupt.utf8).write(to: store.fileURL, options: [.atomic])
            do {
                _ = try await store.loadActiveRecovery()
                XCTFail("Expected loadActiveRecovery() to throw for corrupt payload: \(corrupt.debugDescription)")
            } catch {
                // Expected fail-closed error.
            }
        }
    }

    func testFileStoresFailClosedOnBrokenAndLiveSymlinks() async throws {
        try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)
        let missingTarget = tempDir.appendingPathComponent("does-not-exist.json")
        let fm = FileManager.default

        let provStore = FileKeyProvenanceStore(directoryURL: tempDir)
        let backupStore = FilePaperBackupStore(directoryURL: tempDir)
        let syncStore = FileHostSyncFingerprintStore(directoryURL: tempDir)

        try fm.createSymbolicLink(at: provStore.fileURL, withDestinationURL: missingTarget)
        try fm.createSymbolicLink(at: backupStore.fileURL, withDestinationURL: missingTarget)
        try fm.createSymbolicLink(at: syncStore.fileURL, withDestinationURL: missingTarget)

        do {
            _ = try await provStore.loadActiveRecovery()
            XCTFail("Expected FileKeyProvenanceStore to fail closed on broken symlink")
        } catch {
            // Expected ELOOP failure.
        }
        do {
            _ = try await backupStore.loadAll()
            XCTFail("Expected FilePaperBackupStore to fail closed on broken symlink")
        } catch {
            // Expected ELOOP failure.
        }
        do {
            _ = try await syncStore.loadAll()
            XCTFail("Expected FileHostSyncFingerprintStore to fail closed on broken symlink")
        } catch {
            // Expected ELOOP failure.
        }

        // saveActiveRecovery(nil) must unlink the broken symlink cleanly.
        try await provStore.saveActiveRecovery(nil)
        var statBuf = stat()
        let lstatRC = Darwin.lstat(provStore.fileURL.path, &statBuf)
        let lstatErr = errno
        XCTAssertNotEqual(lstatRC, 0)
        XCTAssertEqual(lstatErr, ENOENT)
        let afterCleanup = try await provStore.loadActiveRecovery()
        XCTAssertNil(afterCleanup)

        // Live symlink pointing to valid JSON must also fail closed.
        let realTarget = tempDir.appendingPathComponent("real-provenance.json")
        let record = ActiveRecoveryKeyRecord(
            keyID: "k-sym",
            fingerprint: "SHA256:sym",
            state: .active,
            loadedAt: Date(timeIntervalSince1970: 1_798_761_600)
        )
        try PocketSignerJSON.makeEncoder().encode(record).write(to: realTarget, options: [.atomic])
        try fm.createSymbolicLink(at: provStore.fileURL, withDestinationURL: realTarget)
        do {
            _ = try await provStore.loadActiveRecovery()
            XCTFail("Expected FileKeyProvenanceStore to fail closed on live symlink")
        } catch {
            // Expected ELOOP failure.
        }
    }

    func testInMemoryKeyProvenanceStoreRoundTrip() async throws {
        let store = InMemoryKeyProvenanceStore()
        let empty = try await store.loadActiveRecovery()
        XCTAssertNil(empty)

        let record = ActiveRecoveryKeyRecord(
            keyID: "k-mem",
            fingerprint: "SHA256:mem",
            state: .active,
            loadedAt: Date(timeIntervalSince1970: 1_798_761_600)
        )
        try await store.saveActiveRecovery(record)
        let loaded = try await store.loadActiveRecovery()
        XCTAssertEqual(loaded, record)

        try await store.saveActiveRecovery(nil)
        let cleared = try await store.loadActiveRecovery()
        XCTAssertNil(cleared)
    }

    // MARK: - FilePaperBackupStore & InMemoryPaperBackupStore

    func testFilePaperBackupStoreRoundTripOverwriteAndBackupExclusion() async throws {
        let store = FilePaperBackupStore(directoryURL: tempDir)

        let empty = try await store.loadAll()
        XCTAssertEqual(empty, [])

        let t0 = Date(timeIntervalSince1970: 1_798_761_600)
        let t1 = Date(timeIntervalSince1970: 1_798_765_200)
        let first = PaperBackupRecord(
            id: "b-1",
            label: "Primary Safe",
            algorithm: KeyAlgorithm.mldsa87P384.rawValue,
            publicKeyBlob: Data([0x10, 0x20, 0x30]),
            fingerprint: "SHA256:first",
            createdAt: t0,
            lastVerifiedAt: t0
        )
        let second = PaperBackupRecord(
            id: "b-2",
            label: "Offsite Safe",
            algorithm: KeyAlgorithm.mldsa87P384.rawValue,
            publicKeyBlob: Data([0x40, 0x50, 0x60]),
            fingerprint: "SHA256:second",
            createdAt: t0,
            lastVerifiedAt: t1
        )

        try await store.saveAll([first])
        XCTAssertEqual(store.fileURL.lastPathComponent, "paper-backups.json")
        let loadedOne = try await store.loadAll()
        XCTAssertEqual(loadedOne, [first])

        let valuesOne = try store.fileURL.resourceValues(forKeys: [.isExcludedFromBackupKey])
        XCTAssertEqual(valuesOne.isExcludedFromBackup, true)

        var updatedFirst = first
        updatedFirst.lastVerifiedAt = t1
        try await store.saveAll([updatedFirst, second])
        let loadedTwo = try await store.loadAll()
        XCTAssertEqual(loadedTwo, [updatedFirst, second])

        let valuesTwo = try store.fileURL.resourceValues(forKeys: [.isExcludedFromBackupKey])
        XCTAssertEqual(valuesTwo.isExcludedFromBackup, true)
    }

    func testFilePaperBackupStoreThrowsOnCorruptJSON() async throws {
        try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)
        let store = FilePaperBackupStore(directoryURL: tempDir)

        for corrupt in ["{bad json", "", "null", "{}"] {
            try Data(corrupt.utf8).write(to: store.fileURL, options: [.atomic])
            do {
                _ = try await store.loadAll()
                XCTFail("Expected loadAll() to throw for corrupt payload: \(corrupt.debugDescription)")
            } catch {
                // Expected fail-closed error.
            }
        }
    }

    func testInMemoryPaperBackupStoreRoundTrip() async throws {
        let store = InMemoryPaperBackupStore()
        let empty = try await store.loadAll()
        XCTAssertEqual(empty, [])

        let now = Date(timeIntervalSince1970: 1_798_761_600)
        let rec = PaperBackupRecord(
            id: "mem-1",
            label: "Mem Backup",
            algorithm: KeyAlgorithm.mldsa87P384.rawValue,
            publicKeyBlob: Data([0xAA, 0xBB]),
            fingerprint: "SHA256:mem",
            createdAt: now,
            lastVerifiedAt: now
        )
        try await store.saveAll([rec])
        let loaded = try await store.loadAll()
        XCTAssertEqual(loaded, [rec])
    }

    // MARK: - SwiftNativeSigner Provenance Cross-Check

    func testRecoveredPaperMaterialEnforcesPaperRecoveryProvenance() throws {
        guard #available(macOS 26.0, iOS 26.0, *) else {
            throw XCTSkip("CryptoKit MLDSA87 requires macOS 26 / iOS 26+")
        }
        let mldsaSeed = try hexData(goldenMLDSA87SeedHex)
        let p384Scalar = try hexData(goldenP384ScalarHex)
        let signer = SwiftNativeSigner(preferSecureEnclave: false)

        let sealed = try signer.encodeRecoveredPaperMaterial(
            mldsa87Seed: mldsaSeed,
            p384Scalar: p384Scalar
        )
        let decoded = try JSONDecoder().decode(SwiftKeyMaterial.self, from: sealed)
        XCTAssertEqual(decoded.algorithm, .mldsa87P384)
        XCTAssertEqual(decoded.backend, .keychainDeviceOnly)
        XCTAssertEqual(decoded.provenance, .paperRecovery)

        let prep = makeHybridPrep()

        // Succeeds when caller expects .paperRecovery.
        let submission = try signer.sign(
            prep: prep,
            storedMaterial: sealed,
            expectedProvenance: .paperRecovery,
            authContext: nil
        )
        let mPrime = try XCTUnwrap(prep.mPrimeData())
        let rawECDSASig = try XCTUnwrap(submission.ecdsaRawRSB64.flatMap { Data(base64Encoded: $0) })
        let mldsaSig = try XCTUnwrap(submission.mldsa87SigB64.flatMap { Data(base64Encoded: $0) })

        let p384Priv = try P384.Signing.PrivateKey(rawRepresentation: p384Scalar)
        let mldsaPriv = try MLDSA87.PrivateKey(seedRepresentation: mldsaSeed, publicKey: nil)
        XCTAssertTrue(
            p384Priv.publicKey.isValidSignature(
                try P384.Signing.ECDSASignature(rawRepresentation: rawECDSASig),
                for: mPrime
            )
        )
        XCTAssertTrue(
            mldsaPriv.publicKey.isValidSignature(
                mldsaSig,
                for: mPrime,
                context: Data("COMPSIG-MLDSA87-ECDSA-P384-SHA512".utf8)
            )
        )

        // Fails closed when caller expects .generated explicitly.
        assertThrowsInvalidKeyMaterial {
            _ = try signer.sign(
                prep: prep,
                storedMaterial: sealed,
                expectedProvenance: .generated,
                authContext: nil
            )
        }

        // Fails closed when caller omits expectedProvenance (defaults to .generated).
        assertThrowsInvalidKeyMaterial {
            _ = try signer.sign(
                prep: prep,
                storedMaterial: sealed,
                authContext: nil
            )
        }
    }

    func testLegacySwiftKeyMaterialWithoutProvenanceDecodesAsGenerated() throws {
        guard #available(macOS 26.0, iOS 26.0, *) else {
            throw XCTSkip("CryptoKit MLDSA87 requires macOS 26 / iOS 26+")
        }
        let mldsaSeed = try hexData(goldenMLDSA87SeedHex)
        let p384Scalar = try hexData(goldenP384ScalarHex)
        let legacyJSON: [String: Any] = [
            "version": 1,
            "algorithm": KeyAlgorithm.mldsa87P384.rawValue,
            "backend": KeyStorageBackend.keychainDeviceOnly.rawValue,
            "ecdsaRawPrivateKey": p384Scalar.base64EncodedString(),
            "mldsa87SoftwareSeed": mldsaSeed.base64EncodedString(),
        ]
        let legacyData = try JSONSerialization.data(withJSONObject: legacyJSON)

        let decoded = try JSONDecoder().decode(SwiftKeyMaterial.self, from: legacyData)
        XCTAssertNil(decoded.provenance)
        XCTAssertEqual(decoded.effectiveProvenance, .generated)

        let signer = SwiftNativeSigner(preferSecureEnclave: false)
        let prep = makeHybridPrep()

        // Succeeds under .generated (default and explicit).
        _ = try signer.sign(prep: prep, storedMaterial: legacyData, authContext: nil)
        _ = try signer.sign(
            prep: prep,
            storedMaterial: legacyData,
            expectedProvenance: .generated,
            authContext: nil
        )

        // Fails closed if caller claims legacy material is .paperRecovery.
        assertThrowsInvalidKeyMaterial {
            _ = try signer.sign(
                prep: prep,
                storedMaterial: legacyData,
                expectedProvenance: .paperRecovery,
                authContext: nil
            )
        }
    }

    func testEncodeRecoveredPaperMaterialRejectsInvalidLengthsAndScalar() throws {
        guard #available(macOS 26.0, iOS 26.0, *) else {
            throw XCTSkip("CryptoKit MLDSA87 requires macOS 26 / iOS 26+")
        }
        let signer = SwiftNativeSigner(preferSecureEnclave: false)
        let validSeed = try hexData(goldenMLDSA87SeedHex)
        let validScalar = try hexData(goldenP384ScalarHex)

        assertThrowsInvalidKeyMaterial {
            _ = try signer.encodeRecoveredPaperMaterial(
                mldsa87Seed: Data(repeating: 1, count: 31),
                p384Scalar: validScalar
            )
        }
        assertThrowsInvalidKeyMaterial {
            _ = try signer.encodeRecoveredPaperMaterial(
                mldsa87Seed: validSeed,
                p384Scalar: Data(repeating: 1, count: 47)
            )
        }
        assertThrowsInvalidKeyMaterial {
            _ = try signer.encodeRecoveredPaperMaterial(
                mldsa87Seed: validSeed,
                p384Scalar: Data(repeating: 0, count: 48)
            )
        }
    }

    func testBiometricPreflightConformsToProtocol() {
        let preflight: any BiometricPreflightProtocol = LAContextBiometricPreflight()
        XCTAssertNotNil(preflight)
    }

    // MARK: - Helpers

    private func makeHybridPrep() -> SwiftSignPrep {
        let msg = Data("paper-recovery-provenance-check".utf8)
        let context = "COMPSIG-MLDSA87-ECDSA-P384-SHA512"
        var mPrime = Data("CompositeAlgorithmSignatures2025".utf8)
        mPrime.append(Data(context.utf8))
        mPrime.append(0x00)
        mPrime.append(Data(SHA512.hash(data: msg)))
        return SwiftSignPrep(
            requestID: "req-prov",
            algorithm: KeyAlgorithm.mldsa87P384.rawValue,
            keyID: "k-prov",
            keyFingerprint: "SHA256:prov",
            toSignB64: msg.base64EncodedString(),
            mPrimeB64: mPrime.base64EncodedString(),
            mldsaContext: context
        )
    }

    private func assertThrowsInvalidKeyMaterial(
        file: StaticString = #filePath,
        line: UInt = #line,
        _ block: () throws -> Void
    ) {
        do {
            try block()
            XCTFail("Expected KeyVaultError.invalidKeyMaterial", file: file, line: line)
        } catch KeyVaultError.invalidKeyMaterial {
            // Expected.
        } catch {
            XCTFail("Expected KeyVaultError.invalidKeyMaterial, got \(error)", file: file, line: line)
        }
    }

    private func hexData(_ hex: String) throws -> Data {
        let chars = Array(hex)
        guard chars.count % 2 == 0 else {
            throw NSError(domain: "HexDecode", code: 1)
        }
        var bytes: [UInt8] = []
        bytes.reserveCapacity(chars.count / 2)
        for i in stride(from: 0, to: chars.count, by: 2) {
            guard let byte = UInt8(String(chars[i...(i + 1)]), radix: 16) else {
                throw NSError(domain: "HexDecode", code: 2)
            }
            bytes.append(byte)
        }
        return Data(bytes)
    }
}

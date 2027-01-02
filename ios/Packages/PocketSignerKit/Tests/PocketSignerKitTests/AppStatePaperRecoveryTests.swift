// Copyright 2027 Gavin Carothers
// SPDX-License-Identifier: Apache-2.0

import CryptoKit
import Foundation
import Security
import XCTest
@testable import PocketSignerKit

final class AppStatePaperRecoveryTests: XCTestCase {
    private let validToken = "AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA"
    private let validPassphrase = "correct horse battery staple"
    private let ownershipConflictMessage =
        "persist device: state: public key already registered to another active device: key \"SHA256:dup\" is already registered to device \"old-iphone-123\""

    private var tempDir: URL!

    override func setUpWithError() throws {
        try super.setUpWithError()
        tempDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("PocketSignerAppStateRecoveryTests-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)
    }

    override func tearDownWithError() throws {
        if let tempDir, FileManager.default.fileExists(atPath: tempDir.path) {
            try FileManager.default.removeItem(at: tempDir)
        }
        try super.tearDownWithError()
    }

    // MARK: - Creation, Scan-Back Verification & Drill

    @MainActor
    func testCreateVerifyAndSavePaperBackupLeavesKeysVaultAndHostsUntouched() async throws {
        guard #available(macOS 26.0, iOS 26.0, *) else {
            throw XCTSkip("CryptoKit MLDSA87 requires macOS 26 / iOS 26+")
        }
        let clock = MutableClock(Date(timeIntervalSince1970: 1_798_761_600))
        let fixture = makeFixture(clock: clock)
        await fixture.state.pair(
            uriString: "pocketsigner://pair?v=1&addr=nodekey:mac1&token=\(validToken)&name=Studio",
            deviceName: "iPhone"
        )
        await fixture.bridge.resetSyncLog()

        let draft = try await fixture.state.createPaperBackupDraft(
            label: "  Safe Backup  ",
            passphrase: validPassphrase
        )
        XCTAssertEqual(draft.label, "Safe Backup")
        XCTAssertEqual(draft.createdAt, clock.now)
        XCTAssertEqual(draft.publicKeyBlob.count, 2717)
        XCTAssertTrue(fixture.state.paperBackups.isEmpty)
        let vaultAfterDraft = await fixture.vault.storedKeyIDs()
        XCTAssertTrue(vaultAfterDraft.isEmpty)
        let keysAfterDraft = try await fixture.bridge.listKeys()
        XCTAssertTrue(keysAfterDraft.isEmpty)

        // Wrong passphrase must fail and save nothing.
        do {
            _ = try await fixture.state.verifyAndSavePaperBackup(
                draft: draft,
                scannedCode: draft.payload.encodedString,
                passphrase: "wrong horse battery staple"
            )
            XCTFail("Expected passphrase mismatch error")
        } catch let error as PaperRecoveryError {
            XCTAssertEqual(error, .passphraseMismatch)
        }
        XCTAssertTrue(fixture.state.paperBackups.isEmpty)
        let savedAfterWrongPass = try await fixture.backupStore.loadAll()
        XCTAssertTrue(savedAfterWrongPass.isEmpty)

        // Valid code for a different draft (wrong fingerprint) must fail and save nothing.
        let otherDraft = try await fixture.state.createPaperBackupDraft(
            label: "Other Safe",
            passphrase: validPassphrase
        )
        do {
            _ = try await fixture.state.verifyAndSavePaperBackup(
                draft: draft,
                scannedCode: otherDraft.payload.encodedString,
                passphrase: validPassphrase
            )
            XCTFail("Expected fingerprint mismatch error")
        } catch {
            // Expected mismatch error.
        }
        XCTAssertTrue(fixture.state.paperBackups.isEmpty)
        let savedAfterWrongFP = try await fixture.backupStore.loadAll()
        XCTAssertTrue(savedAfterWrongFP.isEmpty)

        // Matching scanned code + passphrase saves record locally only.
        clock.advance(by: 120)
        let record = try await fixture.state.verifyAndSavePaperBackup(
            draft: draft,
            scannedCode: draft.payload.encodedString,
            passphrase: validPassphrase
        )
        XCTAssertEqual(record.label, "Safe Backup")
        XCTAssertEqual(record.fingerprint, draft.fingerprint)
        XCTAssertEqual(record.publicKeyBlob, draft.publicKeyBlob)
        XCTAssertEqual(record.algorithm, KeyAlgorithm.mldsa87P384.rawValue)
        XCTAssertEqual(record.createdAt, draft.createdAt)
        XCTAssertEqual(record.lastVerifiedAt, clock.now)

        XCTAssertEqual(fixture.state.paperBackups, [record])
        let persisted = try await fixture.backupStore.loadAll()
        XCTAssertEqual(persisted, [record])
        let coreKeys = try await fixture.bridge.listKeys()
        XCTAssertTrue(coreKeys.isEmpty, "Paper backup must never be added to core.listKeys()")
        let vaultKeys = await fixture.vault.storedKeyIDs()
        XCTAssertTrue(vaultKeys.isEmpty, "Paper backup creation must never write to vault")
        let syncedHosts = await fixture.bridge.syncedHostIDs
        XCTAssertTrue(syncedHosts.isEmpty, "Paper backup creation must never sync to paired hosts")
    }

    @MainActor
    func testTestScanPaperBackupUpdatesLastVerifiedAtAndLeavesVaultEmpty() async throws {
        guard #available(macOS 26.0, iOS 26.0, *) else {
            throw XCTSkip("CryptoKit MLDSA87 requires macOS 26 / iOS 26+")
        }
        let clock = MutableClock(Date(timeIntervalSince1970: 1_798_761_600))
        let fixture = makeFixture(clock: clock)

        let draft = try await fixture.state.createPaperBackupDraft(
            label: "Home Safe",
            passphrase: validPassphrase
        )
        let saved = try await fixture.state.verifyAndSavePaperBackup(
            draft: draft,
            scannedCode: draft.payload.encodedString,
            passphrase: validPassphrase
        )

        clock.advance(by: 3600)
        // Wrong passphrase must fail without modifying lastVerifiedAt.
        do {
            try await fixture.state.testScanPaperBackup(
                saved,
                scannedCode: draft.payload.encodedString,
                passphrase: "wrong passphrase here"
            )
            XCTFail("Expected passphrase mismatch")
        } catch {
            // Expected.
        }
        XCTAssertEqual(fixture.state.paperBackups.first?.lastVerifiedAt, saved.lastVerifiedAt)

        // Successful drill updates lastVerifiedAt and keeps vault empty.
        try await fixture.state.testScanPaperBackup(
            saved,
            scannedCode: draft.payload.encodedString,
            passphrase: validPassphrase
        )
        XCTAssertEqual(fixture.state.paperBackups.first?.lastVerifiedAt, clock.now)
        let reloaded = try await fixture.backupStore.loadAll()
        XCTAssertEqual(reloaded.first?.lastVerifiedAt, clock.now)
        let vaultKeys = await fixture.vault.storedKeyIDs()
        XCTAssertTrue(vaultKeys.isEmpty)

        // Removing reference clears store and published list.
        await fixture.state.removePaperBackupReference(saved)
        XCTAssertNil(fixture.state.lastError)
        XCTAssertTrue(fixture.state.paperBackups.isEmpty)
        let afterRemove = try await fixture.backupStore.loadAll()
        XCTAssertTrue(afterRemove.isEmpty)
    }

    // MARK: - Recovery Happy Path, Single Active Key, Duplicate Check & Signing

    @MainActor
    func testRecoveryPreviewLoadSignSingleActiveLimitAndWipeViaDeleteKey() async throws {
        guard #available(macOS 26.0, iOS 26.0, *) else {
            throw XCTSkip("CryptoKit MLDSA87 requires macOS 26 / iOS 26+")
        }
        let fixture = makeFixture()
        await fixture.state.pair(
            uriString: "pocketsigner://pair?v=1&addr=nodekey:mac1&token=\(validToken)&name=Studio",
            deviceName: "iPhone"
        )
        let draft = try await fixture.state.createPaperBackupDraft(
            label: "Primary Backup",
            passphrase: validPassphrase
        )
        await fixture.bridge.resetSyncLog()

        // Preview leaves vault and keys untouched.
        let manualCode = draft.payload.formattedFallbackRows.joined(separator: " ")
        let preview = try await fixture.state.previewPaperRecovery(
            code: "PSREC1-\(manualCode.lowercased())",
            manualEntry: true,
            passphrase: validPassphrase
        )
        XCTAssertEqual(preview.fingerprint, draft.fingerprint)
        XCTAssertEqual(preview.publicKeyBlob, draft.publicKeyBlob)
        XCTAssertEqual(preview.algorithm, KeyAlgorithm.mldsa87P384.rawValue)
        let vaultAfterPreview = await fixture.vault.storedKeyIDs()
        XCTAssertTrue(vaultAfterPreview.isEmpty)
        XCTAssertFalse(fixture.state.hasActiveRecoveryKey)
        XCTAssertTrue(fixture.state.keys.isEmpty)

        // Load recovered key.
        let recovered = try await fixture.state.loadRecoveredPaperKey(
            code: draft.payload.encodedString,
            manualEntry: false,
            passphrase: validPassphrase,
            label: "Recovered Safe Key"
        )
        XCTAssertEqual(recovered.fingerprint, draft.fingerprint)
        XCTAssertEqual(recovered.algorithm, KeyAlgorithm.mldsa87P384.rawValue)
        XCTAssertEqual(recovered.label, "Recovered Safe Key")
        XCTAssertNotNil(UUID(uuidString: recovered.id), "keyID must be a UUID")

        let registeredMeta = await fixture.bridge.registeredMetadataKeys
        XCTAssertEqual(registeredMeta, [recovered])
        let vaultStored = await fixture.vault.storedKeyIDs()
        XCTAssertEqual(vaultStored, [recovered.id])
        let provRecord = try await fixture.provenanceStore.loadActiveRecovery()
        XCTAssertEqual(provRecord?.keyID, recovered.id)
        XCTAssertEqual(provRecord?.fingerprint, recovered.fingerprint)
        XCTAssertEqual(provRecord?.state, .active)

        XCTAssertTrue(fixture.state.hasActiveRecoveryKey)
        XCTAssertEqual(fixture.state.activeRecoveryKey, recovered)
        XCTAssertFalse(fixture.state.recoveryKeyBroken)
        XCTAssertEqual(fixture.state.provenance(for: recovered), .paperRecovery)
        XCTAssertEqual(fixture.state.storageBackend(for: recovered), .keychainDeviceOnly)

        let syncedAfterLoad = await fixture.bridge.syncedHostIDs
        XCTAssertEqual(syncedAfterLoad, [fixture.state.hosts[0].id])

        // Verify pending provenance & backend lookups even when keyID is nil.
        let pending = makeHybridPending(reqID: "req-rec-1", key: recovered, includeKeyID: true)
        let pendingNoID = makeHybridPending(reqID: "req-rec-2", key: recovered, includeKeyID: false)
        XCTAssertEqual(fixture.state.provenance(for: pending), .paperRecovery)
        XCTAssertEqual(fixture.state.storageBackend(for: pending), .keychainDeviceOnly)
        XCTAssertEqual(fixture.state.provenance(for: pendingNoID), .paperRecovery)
        XCTAssertEqual(fixture.state.storageBackend(for: pendingNoID), .keychainDeviceOnly)

        // Sign a pending ssh-mldsa87-p384 challenge cleanly.
        await fixture.bridge.setPending([pending], for: fixture.state.hosts[0].id)
        await fixture.state.refreshPending(waitSeconds: 0)
        await fixture.state.approve(pending: pending)
        XCTAssertNil(fixture.state.lastError)
        let submission = await fixture.bridge.submittedSwiftSignatures["req-rec-1"]
        XCTAssertNotNil(submission?.ecdsaRawRSB64)
        XCTAssertNotNil(submission?.mldsa87SigB64)
        XCTAssertTrue(fixture.state.pendingRequests.isEmpty)

        // Refuse a second concurrent recovery key in both preview and load.
        let secondDraft = try await fixture.state.createPaperBackupDraft(
            label: "Second Safe",
            passphrase: validPassphrase
        )
        do {
            _ = try await fixture.state.previewPaperRecovery(
                code: secondDraft.payload.encodedString,
                manualEntry: false,
                passphrase: validPassphrase
            )
            XCTFail("Expected refusal when an active recovery key already exists")
        } catch {
            // Expected.
        }
        do {
            _ = try await fixture.state.loadRecoveredPaperKey(
                code: secondDraft.payload.encodedString,
                manualEntry: false,
                passphrase: validPassphrase,
                label: "Second Recovered"
            )
            XCTFail("Expected refusal when loading a second concurrent recovery key")
        } catch {
            // Expected.
        }

        // Deleting a .paperRecovery key routes through wipeActiveRecoveryKey().
        await fixture.bridge.resetSyncLog()
        await fixture.state.deleteKey(recovered)
        XCTAssertNil(fixture.state.lastError)
        XCTAssertFalse(fixture.state.hasActiveRecoveryKey)
        XCTAssertNil(fixture.state.activeRecoveryRecord)
        XCTAssertTrue(fixture.state.keys.isEmpty)
        let vaultAfterWipe = await fixture.vault.storedKeyIDs()
        XCTAssertTrue(vaultAfterWipe.isEmpty)
        let provAfterWipe = try await fixture.provenanceStore.loadActiveRecovery()
        XCTAssertNil(provAfterWipe)
        let syncedAfterWipe = await fixture.bridge.syncedHostIDs
        XCTAssertEqual(syncedAfterWipe, [fixture.state.hosts[0].id])
    }

    @MainActor
    func testRecoveryPreflightDuplicateFingerprintAndImportRollback() async throws {
        guard #available(macOS 26.0, iOS 26.0, *) else {
            throw XCTSkip("CryptoKit MLDSA87 requires macOS 26 / iOS 26+")
        }
        let fixture = makeFixture()
        let draft = try await fixture.state.createPaperBackupDraft(
            label: "Rollback Test",
            passphrase: validPassphrase
        )

        // Biometric preflight failure rejects before writing provenance, vault, or Go metadata.
        fixture.preflight.errorToThrow = BiometricPreflightError.biometricsUnavailable("No Face ID")
        do {
            _ = try await fixture.state.loadRecoveredPaperKey(
                code: draft.payload.encodedString,
                manualEntry: false,
                passphrase: validPassphrase,
                label: "Blocked Key"
            )
            XCTFail("Expected biometric preflight failure")
        } catch let error as BiometricPreflightError {
            if case .biometricsUnavailable = error {
                // Expected.
            } else {
                XCTFail("Unexpected error: \(error)")
            }
        }
        fixture.preflight.errorToThrow = nil
        let provAfterPreflight = try await fixture.provenanceStore.loadActiveRecovery()
        XCTAssertNil(provAfterPreflight)
        let vaultAfterPreflight = await fixture.vault.storedKeyIDs()
        XCTAssertTrue(vaultAfterPreflight.isEmpty)

        // Duplicate fingerprint already in keys is rejected by preview and load.
        let existingKey = PublicKeyInfo(
            id: "existing-id",
            label: "Already Present",
            algorithm: KeyAlgorithm.mldsa87P384.rawValue,
            publicKeyBlob: draft.publicKeyBlob,
            fingerprint: draft.fingerprint
        )
        await fixture.bridge.seedKeys([existingKey])
        await fixture.state.bootstrap()
        do {
            _ = try await fixture.state.previewPaperRecovery(
                code: draft.payload.encodedString,
                manualEntry: false,
                passphrase: validPassphrase
            )
            XCTFail("Expected duplicate fingerprint rejection in preview")
        } catch {
            // Expected.
        }
        do {
            _ = try await fixture.state.loadRecoveredPaperKey(
                code: draft.payload.encodedString,
                manualEntry: false,
                passphrase: validPassphrase,
                label: "Dup Key"
            )
            XCTFail("Expected duplicate fingerprint rejection in load")
        } catch {
            // Expected.
        }
        try await fixture.bridge.deleteKeyMetadata(keyID: "existing-id")
        await fixture.state.bootstrap()

        // Failure in core.registerKeyMetadata rolls back vault secret and .importing provenance record.
        await fixture.bridge.setRegisterKeyMetadataError(PocketSignerCoreError.bridgeFailure("disk full"))
        do {
            _ = try await fixture.state.loadRecoveredPaperKey(
                code: draft.payload.encodedString,
                manualEntry: false,
                passphrase: validPassphrase,
                label: "Rollback Key"
            )
            XCTFail("Expected registerKeyMetadata error")
        } catch {
            // Expected.
        }
        let vaultAfterRollback = await fixture.vault.storedKeyIDs()
        XCTAssertTrue(vaultAfterRollback.isEmpty)
        let provAfterRollback = try await fixture.provenanceStore.loadActiveRecovery()
        XCTAssertNil(provAfterRollback)
        XCTAssertFalse(fixture.state.hasActiveRecoveryKey)
        XCTAssertFalse(fixture.state.recoveryKeyBroken)
    }

    @MainActor
    func testLoadRecoveredPaperKeyRollbackStep5Step7AndFailingCleanup() async throws {
        guard #available(macOS 26.0, iOS 26.0, *) else {
            throw XCTSkip("CryptoKit MLDSA87 requires macOS 26 / iOS 26+")
        }

        // 1. Step 5 failure (vault.storeSecret fails) cleanly rolls back `.importing` record.
        let step5Fixture = makeFixture()
        let draft = try await step5Fixture.state.createPaperBackupDraft(
            label: "Rollback Matrix",
            passphrase: validPassphrase
        )
        await step5Fixture.vault.setStoreError(KeyVaultError.keychainFailure(errSecIO, "store"))
        do {
            _ = try await step5Fixture.state.loadRecoveredPaperKey(
                code: draft.payload.encodedString,
                manualEntry: false,
                passphrase: validPassphrase,
                label: "Step 5 Fail"
            )
            XCTFail("Expected vault store error")
        } catch {
            // Expected.
        }
        await step5Fixture.vault.setStoreError(nil)
        let step5Vault = await step5Fixture.vault.storedKeyIDs()
        XCTAssertTrue(step5Vault.isEmpty)
        XCTAssertTrue(step5Fixture.state.keys.isEmpty)
        let step5Prov = try await step5Fixture.provenanceStore.loadActiveRecovery()
        XCTAssertNil(step5Prov)
        XCTAssertNil(step5Fixture.state.activeRecoveryRecord)
        XCTAssertFalse(step5Fixture.state.recoveryKeyBroken)

        // 2. Step 7 failure (provenance transition .importing -> .active fails) rolls back vault,
        // Go metadata, backendStore, and clears `.importing` record.
        let step7ProvStore = FailingActiveTransitionProvenanceStore()
        let step7Bridge = RecoveryTestBridge()
        let step7Vault = RecoveryTestVault()
        let step7BackendStore = InMemoryKeyBackendStore()
        let step7State = AppState(
            core: step7Bridge,
            vault: step7Vault,
            backendStore: step7BackendStore,
            nativeSigner: SwiftNativeSigner(preferSecureEnclave: false),
            provenanceStore: step7ProvStore,
            paperBackupStore: InMemoryPaperBackupStore(),
            hostSyncFingerprintStore: InMemoryHostSyncFingerprintStore(),
            biometricPreflight: MockBiometricPreflight(),
            derivationEngine: PaperRecoveryDerivationEngine()
        )
        do {
            _ = try await step7State.loadRecoveredPaperKey(
                code: draft.payload.encodedString,
                manualEntry: false,
                passphrase: validPassphrase,
                label: "Step 7 Fail"
            )
            XCTFail("Expected provenance transition failure")
        } catch {
            // Expected.
        }
        let step7VaultKeys = await step7Vault.storedKeyIDs()
        XCTAssertTrue(step7VaultKeys.isEmpty)
        let step7CoreKeys = try await step7Bridge.listKeys()
        XCTAssertTrue(step7CoreKeys.isEmpty)
        let step7Backends = await step7BackendStore.loadAll()
        XCTAssertTrue(step7Backends.isEmpty)
        let step7Prov = try await step7ProvStore.loadActiveRecovery()
        XCTAssertNil(step7Prov)
        XCTAssertNil(step7State.activeRecoveryRecord)
        XCTAssertFalse(step7State.recoveryKeyBroken)

        // 3. Failing deletion during rollback (Step 6 registerKeyMetadata fails AND vault.deleteSecret fails)
        // preserves `.importing` provenance record so bootstrap() retries cleanup on next launch.
        let failedCleanupFixture = makeFixture()
        await failedCleanupFixture.bridge.setRegisterKeyMetadataError(
            PocketSignerCoreError.bridgeFailure("register failed")
        )
        await failedCleanupFixture.vault.setDeleteError(
            KeyVaultError.keychainFailure(errSecIO, "delete")
        )
        do {
            _ = try await failedCleanupFixture.state.loadRecoveredPaperKey(
                code: draft.payload.encodedString,
                manualEntry: false,
                passphrase: validPassphrase,
                label: "Rollback Delete Fail"
            )
            XCTFail("Expected registerKeyMetadata error")
        } catch {
            // Expected.
        }
        let retainedRecord = try await failedCleanupFixture.provenanceStore.loadActiveRecovery()
        XCTAssertEqual(retainedRecord?.state, .importing)
        XCTAssertEqual(failedCleanupFixture.state.activeRecoveryRecord?.state, .importing)
        XCTAssertTrue(failedCleanupFixture.state.recoveryKeyBroken)
        XCTAssertNotNil(failedCleanupFixture.state.lastError)
        let orphanedVaultKeys = await failedCleanupFixture.vault.storedKeyIDs()
        XCTAssertEqual(orphanedVaultKeys.count, 1)

        // Once vault deletion succeeds again, bootstrap() finishes cleanup cleanly.
        await failedCleanupFixture.vault.setDeleteError(nil)
        await failedCleanupFixture.bridge.setRegisterKeyMetadataError(nil)
        await failedCleanupFixture.state.bootstrap()
        let clearedAfterBootstrap = try await failedCleanupFixture.provenanceStore.loadActiveRecovery()
        XCTAssertNil(clearedAfterBootstrap)
        XCTAssertNil(failedCleanupFixture.state.activeRecoveryRecord)
        XCTAssertFalse(failedCleanupFixture.state.recoveryKeyBroken)
        let vaultAfterBootstrap = await failedCleanupFixture.vault.storedKeyIDs()
        XCTAssertTrue(vaultAfterBootstrap.isEmpty)
    }

    @MainActor
    func testConcurrentLoadRecoveredPaperKeyIsRejectedWhileImportInFlight() async throws {
        guard #available(macOS 26.0, iOS 26.0, *) else {
            throw XCTSkip("CryptoKit MLDSA87 requires macOS 26 / iOS 26+")
        }
        let fixture = makeFixture()
        let draft1 = try await fixture.state.createPaperBackupDraft(
            label: "First Sheet",
            passphrase: validPassphrase
        )
        let draft2 = try await fixture.state.createPaperBackupDraft(
            label: "Second Sheet",
            passphrase: validPassphrase
        )

        await fixture.bridge.enableKDFGate()
        let task1 = Task { @MainActor in
            try await fixture.state.loadRecoveredPaperKey(
                code: draft1.payload.encodedString,
                manualEntry: false,
                passphrase: validPassphrase,
                label: "First Imported"
            )
        }
        await fixture.bridge.waitForFirstKDFEntry()

        do {
            _ = try await fixture.state.loadRecoveredPaperKey(
                code: draft2.payload.encodedString,
                manualEntry: false,
                passphrase: validPassphrase,
                label: "Second Concurrent"
            )
            XCTFail("Expected concurrent loadRecoveredPaperKey to be rejected")
        } catch let error as PaperRecoveryError {
            XCTAssertEqual(
                error,
                .invalidKeyMaterial("A paper recovery import is already in progress.")
            )
        }
        let kdfEntries = await fixture.bridge.kdfEntryCount
        XCTAssertEqual(kdfEntries, 1, "Second concurrent import must fail before entering KDF")

        await fixture.bridge.releaseKDFGate()
        let loaded = try await task1.value
        XCTAssertEqual(loaded.fingerprint, draft1.fingerprint)
        XCTAssertEqual(fixture.state.keys.count, 1)
        let vaultIDs = await fixture.vault.storedKeyIDs()
        XCTAssertEqual(vaultIDs, [loaded.id])
        let prov = try await fixture.provenanceStore.loadActiveRecovery()
        XCTAssertEqual(prov?.keyID, loaded.id)
        XCTAssertEqual(prov?.state, .active)
    }

    @MainActor
    func testOverlappingIsBusyRefcountingAndWipeBlockedDuringImport() async throws {
        guard #available(macOS 26.0, iOS 26.0, *) else {
            throw XCTSkip("CryptoKit MLDSA87 requires macOS 26 / iOS 26+")
        }
        let fixture = makeFixture()
        await fixture.state.pair(
            uriString: "pocketsigner://pair?v=1&addr=nodekey:mac1&token=\(validToken)&name=Studio",
            deviceName: "iPhone"
        )
        let draft = try await fixture.state.createPaperBackupDraft(
            label: "Busy Sheet",
            passphrase: validPassphrase
        )

        await fixture.bridge.enableKDFGate()
        let importTask = Task { @MainActor in
            try await fixture.state.loadRecoveredPaperKey(
                code: draft.payload.encodedString,
                manualEntry: false,
                passphrase: validPassphrase,
                label: "Busy Imported"
            )
        }
        await fixture.bridge.waitForFirstKDFEntry()
        XCTAssertTrue(fixture.state.isBusy)

        // A shorter overlapping operation must not drop isBusy while import is still active.
        await fixture.state.refreshPending(waitSeconds: 0)
        XCTAssertTrue(fixture.state.isBusy, "isBusy must stay true until all overlapping operations finish")

        // Wiping must be blocked while an import is in flight.
        await fixture.state.wipeActiveRecoveryKey()
        XCTAssertEqual(
            fixture.state.lastError,
            "Cannot wipe recovery key while a paper recovery import is in progress."
        )

        await fixture.bridge.releaseKDFGate()
        let loaded = try await importTask.value
        XCTAssertFalse(fixture.state.isBusy)
        XCTAssertTrue(fixture.state.hasActiveRecoveryKey)
        XCTAssertEqual(fixture.state.activeRecoveryKey?.id, loaded.id)
    }

    @MainActor
    func testCancelledVerifyTestScanAndLoadLeaveStoresAndKeychainUnchanged() async throws {
        guard #available(macOS 26.0, iOS 26.0, *) else {
            throw XCTSkip("CryptoKit MLDSA87 requires macOS 26 / iOS 26+")
        }
        let clock = MutableClock(Date(timeIntervalSince1970: 1_798_761_600))
        let fixture = makeFixture(clock: clock)
        let draft = try await fixture.state.createPaperBackupDraft(
            label: "Cancel Sheet",
            passphrase: validPassphrase
        )

        // 1. Cancel verifyAndSavePaperBackup while KDF is in flight.
        await fixture.bridge.enableKDFGate()
        let verifyTask = Task { @MainActor in
            try await fixture.state.verifyAndSavePaperBackup(
                draft: draft,
                scannedCode: draft.payload.encodedString,
                passphrase: validPassphrase
            )
        }
        await fixture.bridge.waitForFirstKDFEntry()
        verifyTask.cancel()
        await fixture.bridge.releaseKDFGate()
        do {
            _ = try await verifyTask.value
            XCTFail("Expected CancellationError from verifyAndSavePaperBackup")
        } catch is CancellationError {
            // Expected.
        }
        XCTAssertTrue(fixture.state.paperBackups.isEmpty)
        let backupsAfterVerifyCancel = try await fixture.backupStore.loadAll()
        XCTAssertTrue(backupsAfterVerifyCancel.isEmpty)
        XCTAssertFalse(fixture.state.isBusy)

        // Seed a saved backup for testScan cancellation check.
        await fixture.bridge.disableKDFGate()
        let saved = try await fixture.state.verifyAndSavePaperBackup(
            draft: draft,
            scannedCode: draft.payload.encodedString,
            passphrase: validPassphrase
        )
        let initialVerifiedAt = saved.lastVerifiedAt
        clock.advance(by: 600)

        // 2. Cancel testScanPaperBackup while KDF is in flight.
        await fixture.bridge.enableKDFGate()
        let drillTask = Task { @MainActor in
            try await fixture.state.testScanPaperBackup(
                saved,
                scannedCode: draft.payload.encodedString,
                passphrase: validPassphrase
            )
        }
        await fixture.bridge.waitForFirstKDFEntry()
        drillTask.cancel()
        await fixture.bridge.releaseKDFGate()
        do {
            try await drillTask.value
            XCTFail("Expected CancellationError from testScanPaperBackup")
        } catch is CancellationError {
            // Expected.
        }
        XCTAssertEqual(fixture.state.paperBackups.first?.lastVerifiedAt, initialVerifiedAt)
        let backupsAfterDrillCancel = try await fixture.backupStore.loadAll()
        XCTAssertEqual(backupsAfterDrillCancel.first?.lastVerifiedAt, initialVerifiedAt)
        XCTAssertFalse(fixture.state.isBusy)

        // 3. Cancel loadRecoveredPaperKey while KDF is in flight.
        await fixture.bridge.enableKDFGate()
        let loadTask = Task { @MainActor in
            try await fixture.state.loadRecoveredPaperKey(
                code: draft.payload.encodedString,
                manualEntry: false,
                passphrase: validPassphrase,
                label: "Cancelled Import"
            )
        }
        await fixture.bridge.waitForFirstKDFEntry()
        loadTask.cancel()
        await fixture.bridge.releaseKDFGate()
        do {
            _ = try await loadTask.value
            XCTFail("Expected CancellationError from loadRecoveredPaperKey")
        } catch is CancellationError {
            // Expected.
        }
        let provAfterLoadCancel = try await fixture.provenanceStore.loadActiveRecovery()
        XCTAssertNil(provAfterLoadCancel)
        XCTAssertNil(fixture.state.activeRecoveryRecord)
        let vaultAfterLoadCancel = await fixture.vault.storedKeyIDs()
        XCTAssertTrue(vaultAfterLoadCancel.isEmpty)
        let coreKeysAfterLoadCancel = try await fixture.bridge.listKeys()
        XCTAssertTrue(coreKeysAfterLoadCancel.isEmpty)
        XCTAssertTrue(fixture.state.keys.isEmpty)
        XCTAssertFalse(fixture.state.isBusy)
    }

    @MainActor
    func testLastErrorPreservedAcrossHostSyncPersistenceFailureAndBootstrapWipe() async throws {
        // 1. pair(), syncKeys(), and unpairHost() preserve persistHostSyncFingerprints errors.
        let bridge = RecoveryTestBridge()
        let vault = RecoveryTestVault()
        let syncStore = FailingHostSyncFingerprintStore()
        let state = AppState(
            core: bridge,
            vault: vault,
            backendStore: InMemoryKeyBackendStore(),
            nativeSigner: SwiftNativeSigner(preferSecureEnclave: false),
            provenanceStore: InMemoryKeyProvenanceStore(),
            paperBackupStore: InMemoryPaperBackupStore(),
            hostSyncFingerprintStore: syncStore,
            biometricPreflight: MockBiometricPreflight(),
            derivationEngine: PaperRecoveryDerivationEngine()
        )
        let saveErr = NSError(
            domain: NSPOSIXErrorDomain,
            code: Int(ENOSPC),
            userInfo: [NSLocalizedDescriptionKey: "disk full"]
        )
        await syncStore.setSaveError(saveErr)

        await state.pair(
            uriString: "pocketsigner://pair?v=1&addr=nodekey:host1&token=\(validToken)&name=Host1",
            deviceName: "iPhone"
        )
        let host = try XCTUnwrap(state.hosts.first)
        XCTAssertTrue(state.lastError?.contains("Failed to save host sync state") == true)

        state.lastError = nil
        await state.syncKeys(hostID: host.id)
        XCTAssertTrue(state.lastError?.contains("Failed to save host sync state") == true)

        state.lastError = nil
        await state.unpairHost(host)
        XCTAssertTrue(state.lastError?.contains("Failed to save host sync state") == true)

        // 2. bootstrap() preserves paperBackupStore load error across .wiping reconciliation.
        let wipeProvStore = InMemoryKeyProvenanceStore(
            initial: ActiveRecoveryKeyRecord(
                keyID: "wiping-err-1",
                fingerprint: "SHA256:wiping-err-1",
                state: .wiping,
                loadedAt: Date(timeIntervalSince1970: 1_798_761_600)
            )
        )
        let failingBackupStore = FailingPaperBackupStore(
            loadError: NSError(
                domain: NSPOSIXErrorDomain,
                code: Int(EACCES),
                userInfo: [NSLocalizedDescriptionKey: "permission denied"]
            )
        )
        let stateBackupErr = AppState(
            core: RecoveryTestBridge(),
            vault: RecoveryTestVault(),
            backendStore: InMemoryKeyBackendStore(),
            nativeSigner: SwiftNativeSigner(preferSecureEnclave: false),
            provenanceStore: wipeProvStore,
            paperBackupStore: failingBackupStore,
            hostSyncFingerprintStore: InMemoryHostSyncFingerprintStore(),
            biometricPreflight: MockBiometricPreflight()
        )
        await stateBackupErr.bootstrap()
        let clearedBackupProv = try await wipeProvStore.loadActiveRecovery()
        XCTAssertNil(clearedBackupProv)
        XCTAssertTrue(
            stateBackupErr.lastError?.contains("Failed to load paper backup references") == true,
            "Got lastError: \(String(describing: stateBackupErr.lastError))"
        )

        // 3. bootstrap() preserves hostSyncFingerprintStore load error across .wiping reconciliation.
        let wipeProvStore2 = InMemoryKeyProvenanceStore(
            initial: ActiveRecoveryKeyRecord(
                keyID: "wiping-err-2",
                fingerprint: "SHA256:wiping-err-2",
                state: .wiping,
                loadedAt: Date(timeIntervalSince1970: 1_798_761_600)
            )
        )
        let failingSyncLoadStore = FailingHostSyncFingerprintStore()
        await failingSyncLoadStore.setLoadError(
            NSError(
                domain: NSPOSIXErrorDomain,
                code: Int(EIO),
                userInfo: [NSLocalizedDescriptionKey: "I/O error"]
            )
        )
        let stateSyncErr = AppState(
            core: RecoveryTestBridge(),
            vault: RecoveryTestVault(),
            backendStore: InMemoryKeyBackendStore(),
            nativeSigner: SwiftNativeSigner(preferSecureEnclave: false),
            provenanceStore: wipeProvStore2,
            paperBackupStore: InMemoryPaperBackupStore(),
            hostSyncFingerprintStore: failingSyncLoadStore,
            biometricPreflight: MockBiometricPreflight()
        )
        await stateSyncErr.bootstrap()
        let clearedSyncProv = try await wipeProvStore2.loadActiveRecovery()
        XCTAssertNil(clearedSyncProv)
        XCTAssertTrue(
            stateSyncErr.lastError?.contains("Failed to load host sync state") == true,
            "Got lastError: \(String(describing: stateSyncErr.lastError))"
        )
    }

    // MARK: - Review Focus #3: Crash Reconciliation, Corrupt Provenance & Invalidated Keychain

    @MainActor
    func testBootstrapReconcilesInterruptedImportingState() async throws {
        let fixture = makeFixture()
        let orphanKey = PublicKeyInfo(
            id: "orphan-import-id",
            label: "Interrupted Import",
            algorithm: KeyAlgorithm.mldsa87P384.rawValue,
            publicKeyBlob: Data([0x01, 0x02]),
            fingerprint: "SHA256:orphan-import"
        )
        try await fixture.vault.storeSecret(keyID: orphanKey.id, data: Data([0xAA, 0xBB]))
        await fixture.bridge.seedKeys([orphanKey])
        await fixture.backendStore.setBackend(.keychainDeviceOnly, for: orphanKey.id)
        try await fixture.provenanceStore.saveActiveRecovery(
            ActiveRecoveryKeyRecord(
                keyID: orphanKey.id,
                fingerprint: orphanKey.fingerprint,
                state: .importing,
                loadedAt: Date(timeIntervalSince1970: 1_798_761_600)
            )
        )

        await fixture.state.bootstrap()

        XCTAssertNil(fixture.state.activeRecoveryRecord)
        XCTAssertFalse(fixture.state.hasActiveRecoveryKey)
        XCTAssertFalse(fixture.state.recoveryKeyBroken)
        XCTAssertTrue(fixture.state.keys.isEmpty)
        XCTAssertNil(fixture.state.keyBackends[orphanKey.id])
        let vaultKeys = await fixture.vault.storedKeyIDs()
        XCTAssertTrue(vaultKeys.isEmpty)
        let provRecord = try await fixture.provenanceStore.loadActiveRecovery()
        XCTAssertNil(provRecord)
        XCTAssertNotNil(fixture.state.statusMessage)
    }

    @MainActor
    func testBootstrapReconcilesInterruptedWipingStateAndSyncsHosts() async throws {
        let fixture = makeFixture()
        await fixture.state.pair(
            uriString: "pocketsigner://pair?v=1&addr=nodekey:mac1&token=\(validToken)&name=Studio",
            deviceName: "iPhone"
        )
        let wipingKey = PublicKeyInfo(
            id: "wiping-id",
            label: "Interrupted Wipe",
            algorithm: KeyAlgorithm.mldsa87P384.rawValue,
            publicKeyBlob: Data([0x03, 0x04]),
            fingerprint: "SHA256:wiping"
        )
        try await fixture.vault.storeSecret(keyID: wipingKey.id, data: Data([0xCC, 0xDD]))
        await fixture.bridge.seedKeys([wipingKey])
        await fixture.backendStore.setBackend(.keychainDeviceOnly, for: wipingKey.id)
        try await fixture.provenanceStore.saveActiveRecovery(
            ActiveRecoveryKeyRecord(
                keyID: wipingKey.id,
                fingerprint: wipingKey.fingerprint,
                state: .wiping,
                loadedAt: Date(timeIntervalSince1970: 1_798_761_600)
            )
        )
        await fixture.bridge.resetSyncLog()

        await fixture.state.bootstrap()

        XCTAssertNil(fixture.state.activeRecoveryRecord)
        XCTAssertFalse(fixture.state.hasActiveRecoveryKey)
        XCTAssertTrue(fixture.state.keys.isEmpty)
        let vaultKeys = await fixture.vault.storedKeyIDs()
        XCTAssertTrue(vaultKeys.isEmpty)
        let provRecord = try await fixture.provenanceStore.loadActiveRecovery()
        XCTAssertNil(provRecord)
        let syncedHosts = await fixture.bridge.syncedHostIDs
        XCTAssertEqual(syncedHosts, [fixture.state.hosts[0].id])
    }

    @MainActor
    func testCorruptProvenanceFileFailsClosedAndBlocksApprove() async throws {
        let fileProvenanceStore = FileKeyProvenanceStore(directoryURL: tempDir)
        try Data("{corrupt-json".utf8).write(to: fileProvenanceStore.fileURL, options: [.atomic])

        let bridge = RecoveryTestBridge()
        let vault = RecoveryTestVault()
        let state = AppState(
            core: bridge,
            vault: vault,
            backendStore: InMemoryKeyBackendStore(),
            nativeSigner: SwiftNativeSigner(preferSecureEnclave: false),
            provenanceStore: fileProvenanceStore,
            paperBackupStore: InMemoryPaperBackupStore(),
            biometricPreflight: MockBiometricPreflight()
        )

        await state.generateKey(algorithm: .p384, label: "Normal Key")
        let key = try XCTUnwrap(state.keys.first)
        await state.pair(
            uriString: "pocketsigner://pair?v=1&addr=nodekey:mac1&token=\(validToken)&name=Studio",
            deviceName: "iPhone"
        )
        let pending = makeP384Pending(reqID: "req-fail-closed", key: key)
        await bridge.setPending([pending], for: state.hosts[0].id)

        await state.bootstrap()
        XCTAssertNotNil(state.provenanceLoadError)

        await state.refreshPending(waitSeconds: 0)
        await vault.resetCounters()
        await state.approve(pending: pending)

        XCTAssertNotNil(state.lastError)
        let vaultLoads = await vault.loadCount
        let prepareCalls = await bridge.prepareSwiftSignCalls
        XCTAssertEqual(vaultLoads, 0, "approve must fail closed before accessing vault when provenanceLoadError != nil")
        XCTAssertEqual(prepareCalls, 0, "approve must fail closed before calling prepareSwiftSign")
        XCTAssertEqual(state.pendingRequests.count, 1)
    }

    @MainActor
    func testMissingKeychainItemMarksRecoveryKeyBrokenAndWipeEnablesReimport() async throws {
        guard #available(macOS 26.0, iOS 26.0, *) else {
            throw XCTSkip("CryptoKit MLDSA87 requires macOS 26 / iOS 26+")
        }
        let fixture = makeFixture()
        let draft = try await fixture.state.createPaperBackupDraft(
            label: "Breakable Backup",
            passphrase: validPassphrase
        )
        let recovered = try await fixture.state.loadRecoveredPaperKey(
            code: draft.payload.encodedString,
            manualEntry: false,
            passphrase: validPassphrase,
            label: "Loaded Recovery"
        )

        // Simulate biometry change / passcode removal dropping the Keychain item.
        try await fixture.vault.deleteSecret(keyID: recovered.id)
        await fixture.state.bootstrap()

        XCTAssertTrue(fixture.state.hasActiveRecoveryKey)
        XCTAssertTrue(fixture.state.recoveryKeyBroken)
        XCTAssertEqual(fixture.state.provenance(for: recovered), .paperRecovery)

        // Wipe cleans up stale Go metadata and provenance record.
        await fixture.state.wipeActiveRecoveryKey()
        XCTAssertNil(fixture.state.activeRecoveryRecord)
        XCTAssertFalse(fixture.state.recoveryKeyBroken)
        XCTAssertTrue(fixture.state.keys.isEmpty)

        // Re-import now succeeds cleanly.
        let reimported = try await fixture.state.loadRecoveredPaperKey(
            code: draft.payload.encodedString,
            manualEntry: false,
            passphrase: validPassphrase,
            label: "Reloaded Recovery"
        )
        XCTAssertEqual(reimported.fingerprint, draft.fingerprint)
        XCTAssertTrue(fixture.state.hasActiveRecoveryKey)
        XCTAssertFalse(fixture.state.recoveryKeyBroken)
    }

    @MainActor
    func testBootstrapDistinguishesInteractionNotAllowedFromInvalidatedKeychain() async throws {
        let fixture = makeFixture()
        let key = PublicKeyInfo(
            id: "active-rec-id",
            label: "Active Recovery",
            algorithm: KeyAlgorithm.mldsa87P384.rawValue,
            publicKeyBlob: Data([0x05, 0x06]),
            fingerprint: "SHA256:active-rec"
        )
        await fixture.bridge.seedKeys([key])
        try await fixture.provenanceStore.saveActiveRecovery(
            ActiveRecoveryKeyRecord(
                keyID: key.id,
                fingerprint: key.fingerprint,
                state: .active,
                loadedAt: Date(timeIntervalSince1970: 1_798_761_600)
            )
        )

        // errSecInteractionNotAllowed means the item exists and merely needs Face ID.
        await fixture.vault.setLoadError(KeyVaultError.keychainFailure(errSecInteractionNotAllowed, "load"))
        await fixture.state.bootstrap()
        XCTAssertFalse(fixture.state.recoveryKeyBroken)

        // errSecAuthFailed / invalidation marks the recovery key broken.
        await fixture.vault.setLoadError(KeyVaultError.keychainFailure(errSecAuthFailed, "load"))
        await fixture.state.bootstrap()
        XCTAssertTrue(fixture.state.recoveryKeyBroken)

        // Missing Go metadata also marks the recovery key broken.
        await fixture.vault.setLoadError(nil)
        try await fixture.vault.storeSecret(keyID: key.id, data: Data([0x01]))
        try await fixture.bridge.deleteKeyMetadata(keyID: key.id)
        await fixture.state.bootstrap()
        XCTAssertTrue(fixture.state.recoveryKeyBroken)
    }

    // MARK: - Review Focus #5: Offline Host Wipe, Fingerprint Set Tracking & Ownership Conflict

    @MainActor
    func testWipeWithOfflineHostTracksFingerprintMismatchAcrossCountCollisionAndRetries() async throws {
        guard #available(macOS 26.0, iOS 26.0, *) else {
            throw XCTSkip("CryptoKit MLDSA87 requires macOS 26 / iOS 26+")
        }
        let fixture = makeFixture()

        // Start with 1 normal key + 1 recovery key (total = 2 keys).
        await fixture.state.generateKey(algorithm: .p384, label: "Normal Key 1")
        let draft = try await fixture.state.createPaperBackupDraft(
            label: "Safe Recovery",
            passphrase: validPassphrase
        )
        _ = try await fixture.state.loadRecoveredPaperKey(
            code: draft.payload.encodedString,
            manualEntry: false,
            passphrase: validPassphrase,
            label: "Recovery Key"
        )
        XCTAssertEqual(fixture.state.keys.count, 2)

        // Pair Host A and Host B (both start synced with {Normal Key 1, Recovery Key}, count = 2).
        await fixture.state.pair(
            uriString: "pocketsigner://pair?v=1&addr=nodekey:hostA&token=\(validToken)&name=HostA",
            deviceName: "iPhone"
        )
        await fixture.state.pair(
            uriString: "pocketsigner://pair?v=1&addr=nodekey:hostB&token=\(validToken)&name=HostB",
            deviceName: "iPhone"
        )
        let hostA = fixture.state.hosts[0]
        let hostB = fixture.state.hosts[1]

        // Take Host B offline and wipe the recovery key.
        await fixture.bridge.setSyncError(
            PocketSignerCoreError.bridgeFailure("host unreachable: connection timed out"),
            for: hostB.id
        )
        await fixture.state.wipeActiveRecoveryKey()
        XCTAssertFalse(fixture.state.hasActiveRecoveryKey)
        XCTAssertEqual(fixture.state.keys.count, 1)
        XCTAssertFalse(fixture.state.hostsNeedingSync.contains(hostA.id))
        XCTAssertTrue(fixture.state.hostsNeedingSync.contains(hostB.id))
        XCTAssertNotNil(fixture.state.hostSyncErrors[hostB.id])

        // Generate a brand-new key so total key count equals 2 again (matches Host B's old count!).
        await fixture.state.generateKey(algorithm: .p384, label: "Normal Key 2")
        XCTAssertEqual(fixture.state.keys.count, 2)
        XCTAssertFalse(fixture.state.hostsNeedingSync.contains(hostA.id))
        XCTAssertTrue(
            fixture.state.hostsNeedingSync.contains(hostB.id),
            "Host B must remain flagged even when total key count collides with its previous synced count"
        )

        // Bring Host B back online and retry pending syncs.
        await fixture.bridge.setSyncError(nil, for: hostB.id)
        await fixture.state.retryPendingHostSyncs()
        XCTAssertTrue(fixture.state.hostsNeedingSync.isEmpty)
        XCTAssertNil(fixture.state.hostSyncErrors[hostB.id])
        XCTAssertNil(fixture.state.lastError)
    }

    @MainActor
    func testHostSyncFingerprintsSurviveColdRelaunchAcrossCountCollision() async throws {
        guard #available(macOS 26.0, iOS 26.0, *) else {
            throw XCTSkip("CryptoKit MLDSA87 requires macOS 26 / iOS 26+")
        }
        let bridge = RecoveryTestBridge()
        let vault = RecoveryTestVault()
        let backendStore = InMemoryKeyBackendStore()
        let provStore = FileKeyProvenanceStore(directoryURL: tempDir)
        let backupStore = FilePaperBackupStore(directoryURL: tempDir)
        let hostSyncStore = FileHostSyncFingerprintStore(directoryURL: tempDir)

        let state1 = AppState(
            core: bridge,
            vault: vault,
            backendStore: backendStore,
            nativeSigner: SwiftNativeSigner(preferSecureEnclave: false),
            provenanceStore: provStore,
            paperBackupStore: backupStore,
            hostSyncFingerprintStore: hostSyncStore,
            biometricPreflight: MockBiometricPreflight(),
            derivationEngine: PaperRecoveryDerivationEngine()
        )

        await state1.generateKey(algorithm: .p384, label: "Normal Key 1")
        let draft = try await state1.createPaperBackupDraft(
            label: "Safe Recovery",
            passphrase: validPassphrase
        )
        _ = try await state1.loadRecoveredPaperKey(
            code: draft.payload.encodedString,
            manualEntry: false,
            passphrase: validPassphrase,
            label: "Recovery Key"
        )
        await state1.pair(
            uriString: "pocketsigner://pair?v=1&addr=nodekey:hostA&token=\(validToken)&name=HostA",
            deviceName: "iPhone"
        )
        await state1.pair(
            uriString: "pocketsigner://pair?v=1&addr=nodekey:hostB&token=\(validToken)&name=HostB",
            deviceName: "iPhone"
        )
        let hostA = state1.hosts[0]
        let hostB = state1.hosts[1]

        // Wipe while Host B is offline, then add Normal Key 2 so total count returns to 2.
        await bridge.setSyncError(
            PocketSignerCoreError.bridgeFailure("host unreachable"),
            for: hostB.id
        )
        await state1.wipeActiveRecoveryKey()
        await state1.generateKey(algorithm: .p384, label: "Normal Key 2")
        XCTAssertEqual(state1.keys.count, 2)
        XCTAssertEqual(hostB.syncedKeyCount, 2)

        // Verify persisted file excludes iCloud backup.
        let fileValues = try hostSyncStore.fileURL.resourceValues(forKeys: [.isExcludedFromBackupKey])
        XCTAssertEqual(fileValues.isExcludedFromBackup, true)

        // Simulate cold relaunch with a brand-new AppState and fresh FileHostSyncFingerprintStore.
        let state2 = AppState(
            core: bridge,
            vault: vault,
            backendStore: backendStore,
            nativeSigner: SwiftNativeSigner(preferSecureEnclave: false),
            provenanceStore: FileKeyProvenanceStore(directoryURL: tempDir),
            paperBackupStore: FilePaperBackupStore(directoryURL: tempDir),
            hostSyncFingerprintStore: FileHostSyncFingerprintStore(directoryURL: tempDir),
            biometricPreflight: MockBiometricPreflight(),
            derivationEngine: PaperRecoveryDerivationEngine()
        )
        await state2.bootstrap()
        XCTAssertFalse(state2.hostsNeedingSync.contains(hostA.id))
        XCTAssertTrue(
            state2.hostsNeedingSync.contains(hostB.id),
            "Host B must remain flagged after cold relaunch despite matching key count"
        )

        // Bringing Host B online and retrying clears it persistently across another relaunch.
        await bridge.setSyncError(nil, for: hostB.id)
        await state2.retryPendingHostSyncs()
        XCTAssertTrue(state2.hostsNeedingSync.isEmpty)

        let state3 = AppState(
            core: bridge,
            vault: vault,
            backendStore: backendStore,
            nativeSigner: SwiftNativeSigner(preferSecureEnclave: false),
            provenanceStore: FileKeyProvenanceStore(directoryURL: tempDir),
            paperBackupStore: FilePaperBackupStore(directoryURL: tempDir),
            hostSyncFingerprintStore: FileHostSyncFingerprintStore(directoryURL: tempDir),
            biometricPreflight: MockBiometricPreflight(),
            derivationEngine: PaperRecoveryDerivationEngine()
        )
        await state3.bootstrap()
        XCTAssertTrue(state3.hostsNeedingSync.isEmpty)
    }

    @MainActor
    func testOwnershipConflictOnPairAndSyncSurfacesDevicesRevokeGuidance() async throws {
        let fixture = makeFixture()
        await fixture.state.pair(
            uriString: "pocketsigner://pair?v=1&addr=nodekey:hostA&token=\(validToken)&name=HostA",
            deviceName: "iPhone"
        )
        let hostA = fixture.state.hosts[0]

        // Sync ownership conflict.
        await fixture.bridge.setSyncError(
            PocketSignerCoreError.bridgeFailure(ownershipConflictMessage),
            for: hostA.id
        )
        await fixture.state.syncKeys(hostID: hostA.id)
        let syncErr = try XCTUnwrap(fixture.state.hostSyncErrors[hostA.id])
        XCTAssertTrue(syncErr.contains("pocket-signer devices list"))
        XCTAssertTrue(syncErr.contains("pocket-signer devices revoke"))
        XCTAssertEqual(fixture.state.lastError, syncErr)
        XCTAssertTrue(fixture.state.hostsNeedingSync.contains(hostA.id))

        // Pair ownership conflict.
        await fixture.bridge.setPairError(PocketSignerCoreError.bridgeFailure(ownershipConflictMessage))
        await fixture.state.pair(
            uriString: "pocketsigner://pair?v=1&addr=nodekey:hostB&token=\(validToken)&name=HostB",
            deviceName: "New iPhone"
        )
        let pairErr = try XCTUnwrap(fixture.state.lastError)
        XCTAssertTrue(pairErr.contains("pocket-signer devices list"))
        XCTAssertTrue(pairErr.contains("pocket-signer devices revoke"))
    }

    // MARK: - Serialized Per-Host Sync & Shared Label Validation

    @MainActor
    func testOverlappingSyncKeysForSameHostExecuteSerially() async throws {
        let fixture = makeFixture()
        await fixture.state.pair(
            uriString: "pocketsigner://pair?v=1&addr=nodekey:hostA&token=\(validToken)&name=HostA",
            deviceName: "iPhone"
        )
        let hostID = fixture.state.hosts[0].id
        await fixture.bridge.enableSyncSerializationProbe(for: hostID)

        let task1 = Task { @MainActor in
            await fixture.state.syncKeys(hostID: hostID)
        }
        // Wait until call 1 has entered core.syncKeys and is suspended on the gate.
        await fixture.bridge.waitForFirstSyncEntry()

        let task2 = Task { @MainActor in
            await fixture.state.syncKeys(hostID: hostID)
        }
        // Allow task2 to queue behind task1 if serialization is working (or erroneously enter concurrently).
        try await Task.sleep(for: .milliseconds(50))
        let maxConcurrentBeforeRelease = await fixture.bridge.maxConcurrentSyncs(for: hostID)
        XCTAssertEqual(maxConcurrentBeforeRelease, 1, "Overlapping syncKeys calls for the same host must never run concurrently")

        await fixture.bridge.releaseFirstSyncGate()
        await task1.value
        await task2.value

        let events = await fixture.bridge.syncEvents(for: hostID)
        XCTAssertEqual(events, ["enter-1", "exit-1", "enter-2", "exit-2"])
    }

    @MainActor
    func testKeyLabelValidatorEnforcedAcrossGenerateRenameCreateAndRecover() async throws {
        guard #available(macOS 26.0, iOS 26.0, *) else {
            throw XCTSkip("CryptoKit MLDSA87 requires macOS 26 / iOS 26+")
        }
        let fixture = makeFixture()
        let tooLong = String(repeating: "a", count: 65)

        // generateKey rejects too-long and newline labels.
        for bad in ["", "bad\nlabel", tooLong] {
            await fixture.state.generateKey(algorithm: .p384, label: bad)
            XCTAssertNotNil(fixture.state.lastError)
            XCTAssertTrue(fixture.state.keys.isEmpty)
        }

        // createPaperBackupDraft rejects invalid labels.
        for bad in ["", "bad\r\nlabel", tooLong] {
            do {
                _ = try await fixture.state.createPaperBackupDraft(label: bad, passphrase: validPassphrase)
                XCTFail("Expected label validation error for \(bad.debugDescription)")
            } catch is KeyLabelValidationError {
                // Expected.
            }
        }

        // loadRecoveredPaperKey rejects invalid labels.
        let draft = try await fixture.state.createPaperBackupDraft(label: "Valid", passphrase: validPassphrase)
        for bad in ["", "bad\nlabel", tooLong] {
            do {
                _ = try await fixture.state.loadRecoveredPaperKey(
                    code: draft.payload.encodedString,
                    manualEntry: false,
                    passphrase: validPassphrase,
                    label: bad
                )
                XCTFail("Expected label validation error for \(bad.debugDescription)")
            } catch is KeyLabelValidationError {
                // Expected.
            }
        }

        // renameKey rejects >64 chars.
        await fixture.state.generateKey(algorithm: .p384, label: "Valid Key")
        let key = try XCTUnwrap(fixture.state.keys.first)
        await fixture.state.renameKey(key, to: tooLong)
        XCTAssertNotNil(fixture.state.lastError)
        XCTAssertEqual(fixture.state.keys.first?.label, "Valid Key")
    }

    // MARK: - Helpers

    private struct Fixture {
        let state: AppState
        let bridge: RecoveryTestBridge
        let vault: RecoveryTestVault
        let backendStore: InMemoryKeyBackendStore
        let provenanceStore: InMemoryKeyProvenanceStore
        let backupStore: InMemoryPaperBackupStore
        let hostSyncStore: InMemoryHostSyncFingerprintStore
        let preflight: MockBiometricPreflight
    }

    @MainActor
    private func makeFixture(clock: MutableClock = MutableClock(Date(timeIntervalSince1970: 1_798_761_600))) -> Fixture {
        let bridge = RecoveryTestBridge()
        let vault = RecoveryTestVault()
        let backendStore = InMemoryKeyBackendStore()
        let provenanceStore = InMemoryKeyProvenanceStore()
        let backupStore = InMemoryPaperBackupStore()
        let hostSyncStore = InMemoryHostSyncFingerprintStore()
        let preflight = MockBiometricPreflight()
        let state = AppState(
            core: bridge,
            vault: vault,
            backendStore: backendStore,
            nativeSigner: SwiftNativeSigner(preferSecureEnclave: false),
            provenanceStore: provenanceStore,
            paperBackupStore: backupStore,
            hostSyncFingerprintStore: hostSyncStore,
            biometricPreflight: preflight,
            derivationEngine: PaperRecoveryDerivationEngine(),
            now: { clock.now }
        )
        return Fixture(
            state: state,
            bridge: bridge,
            vault: vault,
            backendStore: backendStore,
            provenanceStore: provenanceStore,
            backupStore: backupStore,
            hostSyncStore: hostSyncStore,
            preflight: preflight
        )
    }

    private func makeHybridPending(reqID: String, key: PublicKeyInfo, includeKeyID: Bool) -> PendingView {
        let challenge = SignChallenge(
            requestID: reqID,
            keyFingerprint: key.fingerprint,
            algorithm: KeyAlgorithm.mldsa87P384.rawValue,
            flags: 0,
            toSign: Data("hybrid-challenge-\(reqID)".utf8),
            createdAt: Date(),
            expiresAt: Date().addingTimeInterval(90),
            clientHint: "ssh example"
        )
        return PendingView(
            challenge: challenge,
            summary: PayloadSummary(
                kind: "ssh_userauth",
                title: "SSH login as gavin",
                subtitle: key.algorithm,
                highRisk: false,
                warnings: nil,
                fields: [],
                payloadSHA256: "deadbeef",
                payloadBytes: challenge.toSign.count
            ),
            keyLabel: key.label,
            keyID: includeKeyID ? key.id : nil
        )
    }

    private func makeP384Pending(reqID: String, key: PublicKeyInfo) -> PendingView {
        let challenge = SignChallenge(
            requestID: reqID,
            keyFingerprint: key.fingerprint,
            algorithm: key.algorithm,
            flags: 0,
            toSign: Data("p384-challenge-\(reqID)".utf8),
            createdAt: Date(),
            expiresAt: Date().addingTimeInterval(90),
            clientHint: "ssh example"
        )
        return PendingView(
            challenge: challenge,
            summary: PayloadSummary(
                kind: "ssh_userauth",
                title: "SSH login as gavin",
                subtitle: key.algorithm,
                highRisk: false,
                warnings: nil,
                fields: [],
                payloadSHA256: "abcd1234",
                payloadBytes: challenge.toSign.count
            ),
            keyLabel: key.label,
            keyID: key.id
        )
    }
}

final class MockBiometricPreflight: BiometricPreflightProtocol, @unchecked Sendable {
    private let lock = NSLock()
    private var _errorToThrow: Error?

    var errorToThrow: Error? {
        get {
            lock.lock()
            defer { lock.unlock() }
            return _errorToThrow
        }
        set {
            lock.lock()
            _errorToThrow = newValue
            lock.unlock()
        }
    }

    func checkBiometricPasscodeReady() throws {
        if let err = errorToThrow {
            throw err
        }
    }
}

actor FailingHostSyncFingerprintStore: HostSyncFingerprintStoreProtocol {
    private var map: [String: Set<String>] = [:]
    private var loadError: Error?
    private var saveError: Error?

    func setLoadError(_ error: Error?) {
        loadError = error
    }

    func setSaveError(_ error: Error?) {
        saveError = error
    }

    func loadAll() async throws -> [String: Set<String>] {
        if let loadError {
            throw loadError
        }
        return map
    }

    func saveAll(_ map: [String: Set<String>]) async throws {
        if let saveError {
            throw saveError
        }
        self.map = map
    }
}

actor FailingPaperBackupStore: PaperBackupStoreProtocol {
    private let loadError: Error

    init(loadError: Error) {
        self.loadError = loadError
    }

    func loadAll() async throws -> [PaperBackupRecord] {
        throw loadError
    }

    func saveAll(_ records: [PaperBackupRecord]) async throws {}
}

actor FailingActiveTransitionProvenanceStore: KeyProvenanceStoreProtocol {
    private var activeRecovery: ActiveRecoveryKeyRecord?

    func loadActiveRecovery() async throws -> ActiveRecoveryKeyRecord? {
        activeRecovery
    }

    func saveActiveRecovery(_ record: ActiveRecoveryKeyRecord?) async throws {
        if record?.state == .active {
            throw NSError(
                domain: NSPOSIXErrorDomain,
                code: Int(EIO),
                userInfo: [NSLocalizedDescriptionKey: "Simulated provenance write failure on .active"]
            )
        }
        activeRecovery = record
    }
}

actor RecoveryTestVault: KeyVaultProtocol {
    private var storage: [String: Data] = [:]
    private(set) var loadCount: Int = 0
    private var injectedStoreError: Error?
    private var injectedLoadError: Error?
    private var injectedDeleteError: Error?

    func setStoreError(_ error: Error?) {
        injectedStoreError = error
    }

    func setLoadError(_ error: Error?) {
        injectedLoadError = error
    }

    func setDeleteError(_ error: Error?) {
        injectedDeleteError = error
    }

    func resetCounters() {
        loadCount = 0
    }

    func storedKeyIDs() -> [String] {
        Array(storage.keys).sorted()
    }

    func storeSecret(keyID: String, data: Data) async throws {
        if let injectedStoreError {
            throw injectedStoreError
        }
        storage[keyID] = Data(data)
    }

    func loadSecret(keyID: String, prompt: String, authContext: AuthContextHandle?) async throws -> Data {
        loadCount += 1
        if let injectedLoadError {
            throw injectedLoadError
        }
        guard let data = storage[keyID] else {
            throw KeyVaultError.keyNotFound(keyID)
        }
        return Data(data)
    }

    func deleteSecret(keyID: String) async throws {
        if let injectedDeleteError {
            throw injectedDeleteError
        }
        if var existing = storage.removeValue(forKey: keyID) {
            zeroize(&existing)
        }
    }
}

actor RecoveryTestBridge: PocketSignerCoreProtocol {
    private var keys: [PublicKeyInfo] = []
    private var hosts: [PairedHost] = []
    private var pendingByHost: [String: [PendingView]] = [:]
    private(set) var registeredMetadataKeys: [PublicKeyInfo] = []
    private(set) var submittedSwiftSignatures: [String: SwiftSignatureSubmission] = [:]
    private(set) var syncedHostIDs: [String] = []
    private(set) var prepareSwiftSignCalls: Int = 0

    private var registerKeyMetadataError: Error?
    private var pairError: Error?
    private var syncErrorByHost: [String: Error] = [:]

    private var probeHostID: String?
    private var activeSyncsByHost: [String: Int] = [:]
    private var maxConcurrentByHost: [String: Int] = [:]
    private var syncCallSeqByHost: [String: Int] = [:]
    private var syncEventsByHost: [String: [String]] = [:]
    private var firstSyncEntered = false
    private var firstSyncEnteredWaiters: [CheckedContinuation<Void, Never>] = []
    private var firstSyncReleaseWaiters: [CheckedContinuation<Void, Never>] = []
    private var firstSyncReleased = false

    private var kdfGateEnabled = false
    private(set) var kdfEntryCount = 0
    private var firstKDFEnteredWaiters: [CheckedContinuation<Void, Never>] = []
    private var kdfReleaseWaiters: [CheckedContinuation<Void, Never>] = []
    private var kdfReleased = false

    func seedKeys(_ seeded: [PublicKeyInfo]) {
        keys = seeded
    }

    func setPending(_ items: [PendingView], for hostID: String) {
        pendingByHost[hostID] = items
    }

    func setRegisterKeyMetadataError(_ error: Error?) {
        registerKeyMetadataError = error
    }

    func setPairError(_ error: Error?) {
        pairError = error
    }

    func setSyncError(_ error: Error?, for hostID: String) {
        syncErrorByHost[hostID] = error
    }

    func resetSyncLog() {
        syncedHostIDs = []
    }

    func enableSyncSerializationProbe(for hostID: String) {
        probeHostID = hostID
        activeSyncsByHost[hostID] = 0
        maxConcurrentByHost[hostID] = 0
        syncCallSeqByHost[hostID] = 0
        syncEventsByHost[hostID] = []
        firstSyncEntered = false
        firstSyncReleased = false
    }

    func waitForFirstSyncEntry() async {
        if firstSyncEntered { return }
        await withCheckedContinuation { continuation in
            firstSyncEnteredWaiters.append(continuation)
        }
    }

    func releaseFirstSyncGate() {
        firstSyncReleased = true
        let waiters = firstSyncReleaseWaiters
        firstSyncReleaseWaiters.removeAll()
        for waiter in waiters {
            waiter.resume()
        }
    }

    func maxConcurrentSyncs(for hostID: String) -> Int {
        maxConcurrentByHost[hostID] ?? 0
    }

    func syncEvents(for hostID: String) -> [String] {
        syncEventsByHost[hostID] ?? []
    }

    func enableKDFGate() {
        kdfGateEnabled = true
        kdfEntryCount = 0
        kdfReleased = false
    }

    func disableKDFGate() {
        kdfGateEnabled = false
        kdfEntryCount = 0
        kdfReleased = true
    }

    func waitForFirstKDFEntry() async {
        if kdfEntryCount >= 1 { return }
        await withCheckedContinuation { continuation in
            firstKDFEnteredWaiters.append(continuation)
        }
    }

    func releaseKDFGate() {
        kdfReleased = true
        let waiters = kdfReleaseWaiters
        kdfReleaseWaiters.removeAll()
        for waiter in waiters {
            waiter.resume()
        }
    }

    func initialize(stateDir: String, derpMapURL: String?) async throws {}

    func generateKey(algorithm: String, label: String) async throws -> GenerateKeyResult {
        let id = "k-go-\(keys.count + 1)"
        let info = PublicKeyInfo(
            id: id,
            label: label,
            algorithm: algorithm,
            publicKeyBlob: Data("pub-\(id)".utf8),
            fingerprint: "SHA256:fp-\(id)"
        )
        keys.append(info)
        return GenerateKeyResult(keyInfo: info, privateEnvelopeB64: Data(repeating: 0xAB, count: 64).base64EncodedString())
    }

    func registerRawPublicKey(_ request: RegisterRawKeyRequest) async throws -> PublicKeyInfo {
        let id = "k-swift-\(keys.count + 1)"
        let info = PublicKeyInfo(
            id: id,
            label: request.label,
            algorithm: request.algorithm,
            publicKeyBlob: Data("pub-\(id)-\(request.label)".utf8),
            fingerprint: "SHA256:fp-\(id)"
        )
        keys.append(info)
        return info
    }

    func registerKeyMetadata(_ keyInfo: PublicKeyInfo) async throws {
        if let registerKeyMetadataError {
            throw registerKeyMetadataError
        }
        registeredMetadataKeys.append(keyInfo)
        keys.append(keyInfo)
    }

    func deleteKeyMetadata(keyID: String) async throws {
        guard let idx = keys.firstIndex(where: { $0.id == keyID }) else {
            throw PocketSignerCoreError.bridgeFailure("signer: key not found: \(keyID)")
        }
        keys.remove(at: idx)
    }

    func renameKey(keyID: String, newLabel: String) async throws -> PublicKeyInfo {
        let trimmed = try KeyLabelValidator.validate(newLabel)
        guard let idx = keys.firstIndex(where: { $0.id == keyID }) else {
            throw PocketSignerCoreError.bridgeFailure("signer: key not found: \(keyID)")
        }
        let old = keys[idx]
        let updated = PublicKeyInfo(
            id: old.id,
            label: trimmed,
            algorithm: old.algorithm,
            publicKeyBlob: old.publicKeyBlob,
            fingerprint: old.fingerprint
        )
        keys[idx] = updated
        return updated
    }

    func listKeys() async throws -> [PublicKeyInfo] {
        keys
    }

    func pair(uri: String, deviceName: String, apnsToken: String?) async throws -> PairedHost {
        if let pairError {
            throw pairError
        }
        let parsed = try PairingURI.parse(uri)
        let now = Date()
        let host = PairedHost(
            id: "host-\(hosts.count + 1)",
            name: parsed.name.isEmpty ? "Host" : parsed.name,
            signingAddr: parsed.addr,
            pairedAt: now,
            syncedKeyCount: keys.count,
            lastSyncedAt: now
        )
        hosts.append(host)
        return host
    }

    func listHosts() async throws -> [PairedHost] {
        hosts
    }

    func unpairHost(hostID: String) async throws {
        hosts.removeAll { $0.id == hostID }
        pendingByHost.removeValue(forKey: hostID)
    }

    func syncKeys(hostID: String, apnsToken: String?) async throws {
        if probeHostID == hostID {
            let seq = (syncCallSeqByHost[hostID] ?? 0) + 1
            syncCallSeqByHost[hostID] = seq
            let active = (activeSyncsByHost[hostID] ?? 0) + 1
            activeSyncsByHost[hostID] = active
            maxConcurrentByHost[hostID] = max(maxConcurrentByHost[hostID] ?? 0, active)
            syncEventsByHost[hostID, default: []].append("enter-\(seq)")

            if seq == 1 && !firstSyncReleased {
                firstSyncEntered = true
                let waiters = firstSyncEnteredWaiters
                firstSyncEnteredWaiters.removeAll()
                for waiter in waiters {
                    waiter.resume()
                }
                await withCheckedContinuation { continuation in
                    firstSyncReleaseWaiters.append(continuation)
                }
            }

            syncEventsByHost[hostID, default: []].append("exit-\(seq)")
            activeSyncsByHost[hostID] = (activeSyncsByHost[hostID] ?? 1) - 1
        }

        if let err = syncErrorByHost[hostID] {
            throw err
        }
        syncedHostIDs.append(hostID)
        if let idx = hosts.firstIndex(where: { $0.id == hostID }) {
            let old = hosts[idx]
            hosts[idx] = PairedHost(
                id: old.id,
                name: old.name,
                signingAddr: old.signingAddr,
                pairedAt: old.pairedAt,
                syncedKeyCount: keys.count,
                lastSyncedAt: Date()
            )
        }
    }

    func pollPending(hostID: String, waitSeconds: Int) async throws -> [PendingView] {
        pendingByHost[hostID] ?? []
    }

    func prepareSwiftSign(hostID: String, reqID: String) async throws -> SwiftSignPrep {
        prepareSwiftSignCalls += 1
        let items = pendingByHost[hostID] ?? []
        guard let item = items.first(where: { $0.challenge.requestID == reqID }) else {
            throw PocketSignerCoreError.bridgeFailure("request not found")
        }
        let toSign = item.challenge.toSign
        if item.challenge.algorithm == KeyAlgorithm.mldsa87P384.rawValue {
            let context = "COMPSIG-MLDSA87-ECDSA-P384-SHA512"
            var mPrime = Data("CompositeAlgorithmSignatures2025".utf8)
            mPrime.append(Data(context.utf8))
            mPrime.append(0x00)
            mPrime.append(Data(SHA512.hash(data: toSign)))
            return SwiftSignPrep(
                requestID: reqID,
                algorithm: item.challenge.algorithm,
                keyID: item.keyID ?? "",
                keyFingerprint: item.challenge.keyFingerprint,
                toSignB64: toSign.base64EncodedString(),
                mPrimeB64: mPrime.base64EncodedString(),
                mldsaContext: context
            )
        }
        return SwiftSignPrep(
            requestID: reqID,
            algorithm: item.challenge.algorithm,
            keyID: item.keyID ?? "",
            keyFingerprint: item.challenge.keyFingerprint,
            toSignB64: toSign.base64EncodedString(),
            mPrimeB64: nil,
            mldsaContext: nil
        )
    }

    func approveWithSwiftSignature(hostID: String, reqID: String, submission: SwiftSignatureSubmission) async throws {
        submittedSwiftSignatures[reqID] = submission
        pendingByHost[hostID]?.removeAll { $0.challenge.requestID == reqID }
    }

    func approveWithKey(hostID: String, reqID: String, keyID: String, privateEnvelope: Data) async throws {}

    func reject(hostID: String, reqID: String, reason: String) async throws {}

    func inspectPayload(toSign: Data, algorithm: String, fingerprint: String) async throws -> PayloadSummary {
        PayloadSummary(
            kind: "unknown_raw",
            title: "Unknown",
            subtitle: nil,
            highRisk: true,
            warnings: nil,
            fields: [],
            payloadSHA256: "00",
            payloadBytes: toSign.count
        )
    }

    func deriveArgon2idKey(
        passphrase: Data,
        salt: Data,
        time: UInt32,
        memoryKiB: UInt32,
        threads: UInt8
    ) async throws -> Data {
        if kdfGateEnabled {
            kdfEntryCount += 1
            if kdfEntryCount == 1 && !kdfReleased {
                let waiters = firstKDFEnteredWaiters
                firstKDFEnteredWaiters.removeAll()
                for waiter in waiters {
                    waiter.resume()
                }
                await withCheckedContinuation { continuation in
                    kdfReleaseWaiters.append(continuation)
                }
            }
        }
        var combined = Data(capacity: passphrase.count + salt.count)
        combined.append(passphrase)
        combined.append(salt)
        return Data(SHA256.hash(data: combined))
    }
}

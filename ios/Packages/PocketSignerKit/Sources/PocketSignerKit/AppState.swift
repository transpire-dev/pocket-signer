// Copyright 2027 Gavin Carothers
// SPDX-License-Identifier: Apache-2.0

import Foundation
import LocalAuthentication
import Observation
import Security

public struct PaperBackupDraft: Sendable, Equatable {
    public let label: String
    public let payload: PaperRecoveryPayload
    public let publicKeyBlob: Data
    public let fingerprint: String
    public let createdAt: Date

    public init(
        label: String,
        payload: PaperRecoveryPayload,
        publicKeyBlob: Data,
        fingerprint: String,
        createdAt: Date
    ) {
        self.label = label
        self.payload = payload
        self.publicKeyBlob = publicKeyBlob
        self.fingerprint = fingerprint
        self.createdAt = createdAt
    }
}

public struct PaperRecoveryPreview: Sendable, Equatable {
    public let fingerprint: String
    public let publicKeyBlob: Data
    public let algorithm: String

    public init(
        fingerprint: String,
        publicKeyBlob: Data,
        algorithm: String
    ) {
        self.fingerprint = fingerprint
        self.publicKeyBlob = publicKeyBlob
        self.algorithm = algorithm
    }
}

/// Serializes host key syncs per host ID (FIFO) because Swift actors are reentrant across `await`.
private actor HostSyncQueue {
    private var busyHosts: Set<String> = []
    private var waiters: [String: [CheckedContinuation<Void, Never>]] = [:]

    func acquire(hostID: String) async {
        if busyHosts.contains(hostID) {
            await withCheckedContinuation { continuation in
                waiters[hostID, default: []].append(continuation)
            }
        } else {
            busyHosts.insert(hostID)
        }
    }

    func release(hostID: String) {
        if var queue = waiters[hostID], !queue.isEmpty {
            let next = queue.removeFirst()
            if queue.isEmpty {
                waiters.removeValue(forKey: hostID)
            } else {
                waiters[hostID] = queue
            }
            next.resume()
        } else {
            busyHosts.remove(hostID)
        }
    }
}

@MainActor
@Observable
public final class AppState {
    public var keys: [PublicKeyInfo] = []
    public var keyBackends: [String: KeyStorageBackend] = [:]
    public var hosts: [PairedHost] = []
    public var selectedHostID: String?
    public var pendingRequests: [PendingView] = []
    public private(set) var history: [ApprovalHistoryEntry] = []
    public private(set) var historyRetention: HistoryRetention
    public private(set) var paperBackups: [PaperBackupRecord] = []
    public private(set) var activeRecoveryRecord: ActiveRecoveryKeyRecord?
    public private(set) var recoveryKeyBroken: Bool = false
    public private(set) var provenanceLoadError: String?
    public private(set) var hostSyncErrors: [String: String] = [:]
    public private(set) var hostsNeedingSync: Set<String> = []
    public var highlightedRequestID: String?
    public var pendingPairingURI: PairingURI?
    public var selectedTab: AppTab = .approve
    public var apnsDeviceToken: String?
    public var apnsStatusMessage: String = "Not registered (push notifications optional)"
    public var statusMessage: String?
    public var lastError: String?
    private var busyCount: Int = 0
    public var isBusy: Bool { busyCount > 0 }

    private let core: PocketSignerCoreProtocol
    private let vault: KeyVaultProtocol
    private let backendStore: KeyBackendStoreProtocol
    private let nativeSigner: SwiftNativeSigner
    private let historyStore: HistoryStoreProtocol
    private let provenanceStore: KeyProvenanceStoreProtocol
    private let paperBackupStore: PaperBackupStoreProtocol
    private let hostSyncFingerprintStore: HostSyncFingerprintStoreProtocol
    private let biometricPreflight: BiometricPreflightProtocol
    private let derivationEngine: PaperRecoveryDerivationEngine
    private let now: @Sendable () -> Date
    private let onGoEnvelopeZeroized: (@Sendable (Bool) -> Void)?
    private let hostSyncQueue = HostSyncQueue()
    private var isRecoveryImportInFlight = false
    private var syncedFingerprintsByHost: [String: Set<String>] = [:]
    private var pendingHostIDs: [String: String] = [:]

    public init(
        core: PocketSignerCoreProtocol,
        vault: KeyVaultProtocol,
        backendStore: KeyBackendStoreProtocol = UserDefaultsKeyBackendStore(),
        nativeSigner: SwiftNativeSigner = SwiftNativeSigner(),
        historyStore: HistoryStoreProtocol = InMemoryHistoryStore(),
        provenanceStore: KeyProvenanceStoreProtocol = FileKeyProvenanceStore(
            directoryURL: AppState.defaultPaperStateDirectoryURL()
        ),
        paperBackupStore: PaperBackupStoreProtocol = FilePaperBackupStore(
            directoryURL: AppState.defaultPaperStateDirectoryURL()
        ),
        hostSyncFingerprintStore: HostSyncFingerprintStoreProtocol = FileHostSyncFingerprintStore(
            directoryURL: AppState.defaultPaperStateDirectoryURL()
        ),
        biometricPreflight: BiometricPreflightProtocol = LAContextBiometricPreflight(),
        derivationEngine: PaperRecoveryDerivationEngine = PaperRecoveryDerivationEngine(),
        now: @escaping @Sendable () -> Date = Date.init,
        onGoEnvelopeZeroized: (@Sendable (Bool) -> Void)? = nil
    ) {
        self.core = core
        self.vault = vault
        self.backendStore = backendStore
        self.nativeSigner = nativeSigner
        self.historyStore = historyStore
        self.provenanceStore = provenanceStore
        self.paperBackupStore = paperBackupStore
        self.hostSyncFingerprintStore = hostSyncFingerprintStore
        self.biometricPreflight = biometricPreflight
        self.derivationEngine = derivationEngine
        self.now = now
        self.onGoEnvelopeZeroized = onGoEnvelopeZeroized
        self.historyRetention = historyStore.loadRetention()
    }

    public nonisolated static func defaultPaperStateDirectoryURL() -> URL {
        let base = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first
            ?? FileManager.default.temporaryDirectory
        return base.appendingPathComponent("PocketSigner", isDirectory: true)
    }

    public var selectedHost: PairedHost? {
        guard let selectedHostID else { return hosts.first }
        return hosts.first(where: { $0.id == selectedHostID }) ?? hosts.first
    }

    public var hasActiveRecoveryKey: Bool {
        activeRecoveryRecord?.state == .active
    }

    public var activeRecoveryKey: PublicKeyInfo? {
        guard let record = activeRecoveryRecord, record.state == .active else { return nil }
        return keys.first(where: { $0.id == record.keyID })
            ?? keys.first(where: { $0.fingerprint == record.fingerprint })
    }

    public func provenance(for key: PublicKeyInfo) -> KeyProvenance {
        if let record = activeRecoveryRecord,
           record.keyID == key.id || record.fingerprint == key.fingerprint {
            return .paperRecovery
        }
        return .generated
    }

    public func provenance(for pending: PendingView) -> KeyProvenance {
        if let record = activeRecoveryRecord {
            if let pendingKeyID = pending.keyID, !pendingKeyID.isEmpty, pendingKeyID == record.keyID {
                return .paperRecovery
            }
            if pending.challenge.keyFingerprint == record.fingerprint {
                return .paperRecovery
            }
        }
        if let localKey = resolveLocalKey(for: pending) {
            return provenance(for: localKey)
        }
        return .generated
    }

    public func storageBackend(for key: PublicKeyInfo) -> KeyStorageBackend {
        if provenance(for: key) == .paperRecovery {
            return .keychainDeviceOnly
        }
        return keyBackends[key.id] ?? .keychainDeviceOnly
    }

    public func storageBackend(for pending: PendingView) -> KeyStorageBackend {
        if provenance(for: pending) == .paperRecovery {
            return .keychainDeviceOnly
        }
        if let localKey = resolveLocalKey(for: pending) {
            return storageBackend(for: localKey)
        }
        return .keychainDeviceOnly
    }

    private func resolveLocalKey(for pending: PendingView) -> PublicKeyInfo? {
        if let pendingKeyID = pending.keyID, !pendingKeyID.isEmpty,
           let byID = keys.first(where: { $0.id == pendingKeyID }) {
            return byID
        }
        return keys.first(where: { $0.fingerprint == pending.challenge.keyFingerprint })
    }

    private func beginBusy() {
        busyCount += 1
    }

    private func endBusy() {
        busyCount = max(0, busyCount - 1)
    }

    public func bootstrap() async {
        beginBusy()
        defer { endBusy() }
        do {
            async let loadedKeys = core.listKeys()
            async let loadedHosts = core.listHosts()
            async let loadedBackends = backendStore.loadAll()

            keys = try await loadedKeys
            hosts = try await loadedHosts
            keyBackends = await loadedBackends
            if selectedHostID == nil || !hosts.contains(where: { $0.id == selectedHostID }) {
                selectedHostID = hosts.first?.id
            }
            lastError = nil

            do {
                paperBackups = try await paperBackupStore.loadAll()
            } catch {
                lastError = "Failed to load paper backup references: \(error.localizedDescription)"
            }

            do {
                syncedFingerprintsByHost = try await hostSyncFingerprintStore.loadAll()
            } catch {
                lastError = "Failed to load host sync state: \(error.localizedDescription)"
            }

            do {
                if let record = try await provenanceStore.loadActiveRecovery() {
                    provenanceLoadError = nil
                    await reconcileRecoveryRecord(record)
                } else {
                    provenanceLoadError = nil
                    activeRecoveryRecord = nil
                    recoveryKeyBroken = false
                }
            } catch {
                provenanceLoadError = "Failed to load key provenance: \(error.localizedDescription). Signing is disabled until resolved."
                activeRecoveryRecord = nil
                recoveryKeyBroken = false
                lastError = provenanceLoadError
            }

            recomputeHostsNeedingSync()
            reloadHistory()
        } catch {
            lastError = error.localizedDescription
        }
    }

    // MARK: - Paper Backup Creation, Drills & Recovery Lifecycle

    /// Generates a new `PSREC1` draft and immediately zeroizes derived private key buffers
    /// inside `PaperRecoveryDerivationEngine` before returning public backup metadata.
    public func createPaperBackupDraft(label: String, passphrase: String) async throws -> PaperBackupDraft {
        let validatedLabel = try KeyLabelValidator.validate(label)
        beginBusy()
        defer { endBusy() }

        let created = try await derivationEngine.createBackup(
            passphrase: passphrase,
            kdf: makeKDF()
        )
        return PaperBackupDraft(
            label: validatedLabel,
            payload: created.payload,
            publicKeyBlob: created.publicKeyBlob,
            fingerprint: created.fingerprint,
            createdAt: now()
        )
    }

    /// Strictly decodes a scanned `PSREC1` QR code, verifies the full 256-bit fingerprint matches
    /// `draft`, zeroizes derived secrets, and saves only the public `PaperBackupRecord` locally.
    public func verifyAndSavePaperBackup(
        draft: PaperBackupDraft,
        scannedCode: String,
        passphrase: String
    ) async throws -> PaperBackupRecord {
        let validatedLabel = try KeyLabelValidator.validate(draft.label)
        beginBusy()
        defer { endBusy() }

        let payload = try PaperRecoveryDerivationEngine.parseEncoded(scannedCode, manualEntry: false)
        var derived = try await derivationEngine.derive(
            from: payload,
            passphrase: passphrase,
            kdf: makeKDF()
        )
        defer { derived.zeroize() }

        guard derived.fingerprint == draft.fingerprint,
              derived.publicKeyBlob == draft.publicKeyBlob else {
            throw PaperRecoveryError.invalidKeyMaterial(
                "Scanned recovery sheet fingerprint does not match this backup draft."
            )
        }
        derived.zeroize()

        try Task.checkCancellation()

        let record = PaperBackupRecord(
            id: UUID().uuidString,
            label: validatedLabel,
            algorithm: KeyAlgorithm.mldsa87P384.rawValue,
            publicKeyBlob: draft.publicKeyBlob,
            fingerprint: draft.fingerprint,
            createdAt: draft.createdAt,
            lastVerifiedAt: now()
        )
        var updated = paperBackups
        updated.append(record)
        try await paperBackupStore.saveAll(updated)
        paperBackups = updated
        return record
    }

    /// Re-verifies an off-device paper backup via strict QR scan without touching Keychain or hosts.
    public func testScanPaperBackup(
        _ record: PaperBackupRecord,
        scannedCode: String,
        passphrase: String
    ) async throws {
        beginBusy()
        defer { endBusy() }

        let payload = try PaperRecoveryDerivationEngine.parseEncoded(scannedCode, manualEntry: false)
        var derived = try await derivationEngine.derive(
            from: payload,
            passphrase: passphrase,
            kdf: makeKDF()
        )
        defer { derived.zeroize() }

        guard derived.fingerprint == record.fingerprint,
              derived.publicKeyBlob == record.publicKeyBlob else {
            throw PaperRecoveryError.invalidKeyMaterial(
                "Scanned recovery sheet fingerprint does not match '\(record.label)'."
            )
        }
        derived.zeroize()

        try Task.checkCancellation()

        guard let idx = paperBackups.firstIndex(where: { $0.id == record.id }) else {
            throw PaperRecoveryError.invalidKeyMaterial("Paper backup reference '\(record.label)' was not found.")
        }
        var updated = paperBackups
        updated[idx].lastVerifiedAt = now()
        try await paperBackupStore.saveAll(updated)
        paperBackups = updated
    }

    public func removePaperBackupReference(_ record: PaperBackupRecord) async {
        beginBusy()
        defer { endBusy() }

        do {
            let updated = paperBackups.filter { $0.id != record.id }
            try await paperBackupStore.saveAll(updated)
            paperBackups = updated
            statusMessage = "Removed paper backup reference '\(record.label)'."
            lastError = nil
        } catch {
            lastError = error.localizedDescription
        }
    }

    /// Parses a recovery code, verifies `pubkey_check`, enforces single-active-key and duplicate-fingerprint
    /// rules, and zeroizes derived private key buffers before returning the preview.
    public func previewPaperRecovery(
        code: String,
        manualEntry: Bool,
        passphrase: String
    ) async throws -> PaperRecoveryPreview {
        try ensureRecoveryImportAllowed()
        beginBusy()
        defer { endBusy() }

        let payload = try PaperRecoveryDerivationEngine.parseEncoded(code, manualEntry: manualEntry)
        var derived = try await derivationEngine.derive(
            from: payload,
            passphrase: passphrase,
            kdf: makeKDF()
        )
        defer { derived.zeroize() }

        guard !keys.contains(where: { $0.fingerprint == derived.fingerprint }) else {
            throw PaperRecoveryError.invalidKeyMaterial(
                "A key with this fingerprint is already loaded on this device."
            )
        }

        let preview = PaperRecoveryPreview(
            fingerprint: derived.fingerprint,
            publicKeyBlob: derived.publicKeyBlob,
            algorithm: KeyAlgorithm.mldsa87P384.rawValue
        )
        derived.zeroize()
        return preview
    }

    /// Preflights biometrics, validates label and single-active/duplicate rules, and runs the
    /// crash-safe 8-step recovery import via `core.registerKeyMetadata`.
    public func loadRecoveredPaperKey(
        code: String,
        manualEntry: Bool,
        passphrase: String,
        label: String
    ) async throws -> PublicKeyInfo {
        try ensureRecoveryImportAllowed()
        let validatedLabel = try KeyLabelValidator.validate(label)
        isRecoveryImportInFlight = true
        defer { isRecoveryImportInFlight = false }
        beginBusy()
        defer { endBusy() }

        // Step 1: Preflight Keychain/biometric readiness.
        try biometricPreflight.checkBiometricPasscodeReady()

        // Step 2: Derive keypair to check duplicate fingerprints before writing any `.importing` record.
        let payload = try PaperRecoveryDerivationEngine.parseEncoded(code, manualEntry: manualEntry)
        var derived = try await derivationEngine.derive(
            from: payload,
            passphrase: passphrase,
            kdf: makeKDF()
        )
        defer { derived.zeroize() }

        guard !keys.contains(where: { $0.fingerprint == derived.fingerprint }) else {
            throw PaperRecoveryError.invalidKeyMaterial(
                "A key with this fingerprint is already loaded on this device."
            )
        }

        // Check cancellation before committing any persistent `.importing` state or Keychain item.
        try Task.checkCancellation()

        // Step 3: Assign caller-owned UUID keyID and build PublicKeyInfo.
        let keyID = UUID().uuidString
        let keyInfo = PublicKeyInfo(
            id: keyID,
            label: validatedLabel,
            algorithm: KeyAlgorithm.mldsa87P384.rawValue,
            publicKeyBlob: derived.publicKeyBlob,
            fingerprint: derived.fingerprint
        )

        // Step 4: Persist `.importing` provenance record before touching Keychain or Go metadata.
        let record = ActiveRecoveryKeyRecord(
            keyID: keyID,
            fingerprint: derived.fingerprint,
            state: .importing,
            loadedAt: now()
        )
        try await provenanceStore.saveActiveRecovery(record)
        activeRecoveryRecord = record

        // Step 5: Encode and store `.paperRecovery` material in Keychain, zeroizing buffers promptly.
        do {
            var sealed = try nativeSigner.encodeRecoveredPaperMaterial(
                mldsa87Seed: derived.mldsa87Seed,
                p384Scalar: derived.p384Scalar
            )
            defer { zeroize(&sealed) }
            derived.zeroize()

            try await vault.storeSecret(keyID: keyID, data: sealed)
            zeroize(&sealed)
        } catch {
            derived.zeroize()
            await rollbackImportingRecovery(record: record, deleteMetadata: false)
            throw error
        }

        // Step 6: Register public metadata in Go using the Swift-generated keyID.
        do {
            try await core.registerKeyMetadata(keyInfo)
        } catch {
            await rollbackImportingRecovery(record: record, deleteMetadata: true)
            throw error
        }

        // Step 7: Mark backend and atomically transition provenance to `.active`.
        await backendStore.setBackend(.keychainDeviceOnly, for: keyID)
        keyBackends[keyID] = .keychainDeviceOnly
        var activeRecord = record
        activeRecord.state = .active
        do {
            try await provenanceStore.saveActiveRecovery(activeRecord)
        } catch {
            await rollbackImportingRecovery(record: record, deleteMetadata: true)
            throw error
        }

        activeRecoveryRecord = activeRecord
        recoveryKeyBroken = false
        if let refreshed = try? await core.listKeys() {
            keys = refreshed
        } else if !keys.contains(where: { $0.id == keyInfo.id }) {
            keys.append(keyInfo)
        }
        statusMessage = "Loaded temporary paper recovery key '\(validatedLabel)'."
        lastError = nil

        // Step 8: Enqueue serialized key sync to all paired hosts.
        await syncAllHosts()
        return keyInfo
    }

    private func rollbackImportingRecovery(record: ActiveRecoveryKeyRecord, deleteMetadata: Bool) async {
        var cleanupSucceeded = true
        do {
            try await deleteVaultSecretIdempotently(keyID: record.keyID)
        } catch {
            cleanupSucceeded = false
            lastError = "Failed to roll back recovery Keychain item: \(error.localizedDescription)"
        }
        if deleteMetadata {
            do {
                try await deleteKeyMetadataIdempotently(keyID: record.keyID)
            } catch {
                cleanupSucceeded = false
                lastError = "Failed to roll back recovery key metadata: \(error.localizedDescription)"
            }
        }
        guard cleanupSucceeded else {
            // Keep the `.importing` provenance record so bootstrap() retries cleanup on next launch.
            activeRecoveryRecord = record
            recoveryKeyBroken = true
            return
        }
        await backendStore.removeBackend(for: record.keyID)
        keyBackends.removeValue(forKey: record.keyID)
        do {
            try await provenanceStore.saveActiveRecovery(nil)
            activeRecoveryRecord = nil
            recoveryKeyBroken = false
        } catch {
            activeRecoveryRecord = record
            recoveryKeyBroken = true
            lastError = "Failed to clear interrupted recovery record: \(error.localizedDescription)"
        }
    }

    /// Runs the crash-safe 5-step wipe sequence for the active (or broken/interrupted) recovery key.
    public func wipeActiveRecoveryKey() async {
        guard !isRecoveryImportInFlight else {
            lastError = "Cannot wipe recovery key while a paper recovery import is in progress."
            return
        }
        guard let record = activeRecoveryRecord else {
            return
        }
        beginBusy()
        defer { endBusy() }

        await completeWipe(record: record)
    }

    public func retryPendingHostSyncs() async {
        beginBusy()
        defer { endBusy() }

        let targets = hosts.filter { hostsNeedingSync.contains($0.id) }.map(\.id)
        guard !targets.isEmpty else {
            recomputeHostsNeedingSync()
            return
        }
        await syncHosts(targets)
        if !hosts.isEmpty, let updatedHosts = try? await core.listHosts() {
            hosts = updatedHosts
        }
        recomputeHostsNeedingSync()
        if hostsNeedingSync.isEmpty {
            statusMessage = "Synced all paired Macs."
            lastError = nil
        } else {
            statusMessage = "Some paired Macs still need sync."
        }
    }

    private func ensureRecoveryImportAllowed() throws {
        if let provenanceLoadError {
            throw PaperRecoveryError.invalidKeyMaterial(provenanceLoadError)
        }
        if isRecoveryImportInFlight {
            throw PaperRecoveryError.invalidKeyMaterial(
                "A paper recovery import is already in progress."
            )
        }
        if activeRecoveryRecord != nil {
            if recoveryKeyBroken {
                throw PaperRecoveryError.invalidKeyMaterial(
                    "A broken recovery key is still registered. Clean up the broken recovery key before importing another."
                )
            }
            throw PaperRecoveryError.invalidKeyMaterial(
                "A paper recovery key is already active on this device. Wipe it before importing another."
            )
        }
    }

    private func reconcileRecoveryRecord(_ record: ActiveRecoveryKeyRecord) async {
        switch record.state {
        case .importing:
            do {
                try await deleteVaultSecretIdempotently(keyID: record.keyID)
                try await deleteKeyMetadataIdempotently(keyID: record.keyID)
                await backendStore.removeBackend(for: record.keyID)
                keyBackends.removeValue(forKey: record.keyID)
                try await provenanceStore.saveActiveRecovery(nil)
                activeRecoveryRecord = nil
                recoveryKeyBroken = false
                keys.removeAll { $0.id == record.keyID }
                if let refreshed = try? await core.listKeys() {
                    keys = refreshed
                }
                statusMessage = "Cleaned up an interrupted paper recovery import. You can retry recovery."
            } catch {
                activeRecoveryRecord = record
                lastError = "Failed to clean up interrupted recovery import: \(error.localizedDescription)"
            }
        case .wiping:
            await completeWipe(record: record, clearLastError: false)
        case .active:
            activeRecoveryRecord = record
            let metadataExists = keys.contains(where: { $0.id == record.keyID })
            if !metadataExists {
                recoveryKeyBroken = true
            } else {
                recoveryKeyBroken = !(await isVaultItemHealthy(keyID: record.keyID))
            }
        }
    }

    private func completeWipe(record: ActiveRecoveryKeyRecord, clearLastError: Bool = true) async {
        do {
            // Step 1: Persist `.wiping` before deleting Keychain or Go metadata.
            var wipingRecord = record
            if wipingRecord.state != .wiping {
                wipingRecord.state = .wiping
                try await provenanceStore.saveActiveRecovery(wipingRecord)
                activeRecoveryRecord = wipingRecord
            }

            // Step 2: Idempotently delete Keychain secret.
            try await deleteVaultSecretIdempotently(keyID: wipingRecord.keyID)

            // Step 3: Idempotently delete Go key metadata and backend badge.
            try await deleteKeyMetadataIdempotently(keyID: wipingRecord.keyID)
            await backendStore.removeBackend(for: wipingRecord.keyID)
            keyBackends.removeValue(forKey: wipingRecord.keyID)

            // Step 4: Remove provenance record only after both local deletions succeed.
            try await provenanceStore.saveActiveRecovery(nil)
            activeRecoveryRecord = nil
            recoveryKeyBroken = false
            keys.removeAll { $0.id == wipingRecord.keyID }
            if let refreshed = try? await core.listKeys() {
                keys = refreshed
            }
            recomputeHostsNeedingSync()

            // Step 5: Enqueue serialized sync to every paired host.
            await syncAllHosts()

            if hostsNeedingSync.isEmpty {
                statusMessage = "Wiped temporary recovery key from this device. Remote servers continue trusting its public key until removed from authorized_keys or TrustedUserCAKeys."
            } else {
                statusMessage = "Wiped temporary recovery key locally. Some paired Macs still need sync — retry when online. Remote servers continue trusting its public key until removed from authorized_keys or TrustedUserCAKeys."
            }
            if clearLastError {
                lastError = nil
            }
        } catch {
            lastError = error.localizedDescription
        }
    }

    private func isVaultItemHealthy(keyID: String) async -> Bool {
        // Use interactionNotAllowed so launch reconciliation never triggers Face ID / Touch ID.
        let probeContext = LAContext()
        probeContext.interactionNotAllowed = true
        let handle = AuthContextHandle(raw: probeContext)
        do {
            var secret = try await vault.loadSecret(
                keyID: keyID,
                prompt: "Verify recovery key availability",
                authContext: handle
            )
            zeroize(&secret)
            return true
        } catch KeyVaultError.keyNotFound {
            return false
        } catch KeyVaultError.keychainFailure(let status, _) {
            return status == errSecInteractionNotAllowed
        } catch {
            return false
        }
    }

    private func deleteVaultSecretIdempotently(keyID: String) async throws {
        do {
            try await vault.deleteSecret(keyID: keyID)
        } catch KeyVaultError.keyNotFound {
            return
        }
    }

    private func deleteKeyMetadataIdempotently(keyID: String) async throws {
        do {
            try await core.deleteKeyMetadata(keyID: keyID)
        } catch let error as PocketSignerCoreError {
            if case .bridgeFailure(let message) = error,
               message.localizedCaseInsensitiveContains("signer: key not found")
                || message.localizedCaseInsensitiveContains("key not found") {
                return
            }
            throw error
        }
    }

    private func makeKDF() -> @Sendable (Data, Data, UInt32, UInt32, UInt8) async throws -> Data {
        let core = self.core
        return { passphrase, salt, time, memoryKiB, threads in
            try await core.deriveArgon2idKey(
                passphrase: passphrase,
                salt: salt,
                time: time,
                memoryKiB: memoryKiB,
                threads: threads
            )
        }
    }

    public func setHistoryRetention(_ retention: HistoryRetention) {
        historyRetention = retention
        historyStore.saveRetention(retention)
        do {
            if retention == .off {
                try historyStore.clear()
                history = []
            } else {
                history = try historyStore.loadEntries(now: now(), retention: retention)
            }
            lastError = nil
        } catch {
            lastError = error.localizedDescription
        }
    }

    public func clearHistory() {
        do {
            try historyStore.clear()
            history = []
            statusMessage = "Cleared approval history."
            lastError = nil
        } catch {
            lastError = error.localizedDescription
        }
    }

    private func reloadHistory() {
        do {
            history = try historyStore.loadEntries(now: now(), retention: historyRetention)
        } catch {
            lastError = "Failed to load approval history: \(error.localizedDescription)"
        }
    }

    private func recordHistory(pending: PendingView, decision: ApprovalDecision, hostID: String, keyLabel: String) {
        let hostName = hosts.first(where: { $0.id == hostID })?.name ?? selectedHost?.name ?? hostID
        let entry = ApprovalHistoryEntry.from(
            pending: pending,
            decision: decision,
            hostName: hostName,
            keyLabel: keyLabel,
            timestamp: now()
        )
        do {
            history = try historyStore.record(entry, now: now(), retention: historyRetention)
        } catch {
            lastError = "Failed to save approval history: \(error.localizedDescription)"
        }
    }

    public func generateKey(algorithm: KeyAlgorithm, label: String) async {
        let trimmedLabel: String
        do {
            trimmedLabel = try KeyLabelValidator.validate(label)
        } catch {
            lastError = error.localizedDescription
            return
        }

        beginBusy()
        defer { endBusy() }

        do {
            if algorithm.isSwiftNative {
                var generated = try nativeSigner.generateKey(algorithm: algorithm, label: trimmedLabel)
                defer { zeroize(&generated.sealedMaterial) }

                let info = try await core.registerRawPublicKey(generated.registerRequest)
                do {
                    try await vault.storeSecret(keyID: info.id, data: generated.sealedMaterial)
                } catch {
                    nativeSigner.deleteAssociatedHardwareKeys(storedMaterial: generated.sealedMaterial)
                    try? await core.deleteKeyMetadata(keyID: info.id)
                    throw error
                }
                await backendStore.setBackend(generated.backend, for: info.id)
                keyBackends[info.id] = generated.backend
                keys = try await core.listKeys()
                statusMessage = "Created \(algorithm.displayName) key (\(generated.backend.badgeTitle))."
            } else {
                let result = try await core.generateKey(algorithm: algorithm.rawValue, label: trimmedLabel)
                guard var envelope = Data(base64Encoded: result.privateEnvelopeB64) else {
                    try? await core.deleteKeyMetadata(keyID: result.keyInfo.id)
                    throw PocketSignerCoreError.invalidData("Invalid private_envelope_b64 from Go core")
                }
                defer { zeroize(&envelope) }

                do {
                    try await vault.storeSecret(keyID: result.keyInfo.id, data: envelope)
                } catch {
                    try? await core.deleteKeyMetadata(keyID: result.keyInfo.id)
                    throw error
                }
                await backendStore.setBackend(.keychainDeviceOnly, for: result.keyInfo.id)
                keyBackends[result.keyInfo.id] = .keychainDeviceOnly
                keys = try await core.listKeys()
                statusMessage = "Created \(algorithm.displayName) key (Keychain Device-Only)."
            }
            lastError = nil

            await syncAllHosts()
        } catch {
            lastError = error.localizedDescription
        }
    }

    public func deleteKey(_ key: PublicKeyInfo) async {
        if provenance(for: key) == .paperRecovery {
            await wipeActiveRecoveryKey()
            return
        }

        beginBusy()
        defer { endBusy() }

        do {
            // Best-effort removal of any associated Secure Enclave SecKey handle before removing the vault item.
            let signer = self.nativeSigner
            try? await vault.withZeroizedSecret(
                keyID: key.id,
                prompt: "Authenticate to delete key \(key.label)"
            ) { storedMaterial in
                signer.deleteAssociatedHardwareKeys(storedMaterial: storedMaterial)
            }
            try await vault.deleteSecret(keyID: key.id)
            try await core.deleteKeyMetadata(keyID: key.id)
            await backendStore.removeBackend(for: key.id)
            keyBackends.removeValue(forKey: key.id)
            keys = try await core.listKeys()
            statusMessage = "Deleted key '\(key.label)'."
            lastError = nil

            await syncAllHosts()
        } catch {
            lastError = error.localizedDescription
        }
    }

    public func renameKey(_ key: PublicKeyInfo, to newLabel: String) async {
        let trimmedLabel: String
        do {
            trimmedLabel = try KeyLabelValidator.validate(newLabel)
        } catch {
            lastError = error.localizedDescription
            return
        }

        beginBusy()
        defer { endBusy() }

        do {
            let updated = try await core.renameKey(keyID: key.id, newLabel: trimmedLabel)
            keys = try await core.listKeys()
            statusMessage = "Renamed key to '\(updated.label)'."
            lastError = nil

            await syncAllHosts()
        } catch {
            lastError = error.localizedDescription
        }
    }

    public func pair(uriString: String, deviceName: String) async {
        beginBusy()
        defer { endBusy() }

        let currentFingerprints = Set(keys.map(\.fingerprint))
        do {
            let parsed = try PairingURI.parse(uriString)
            let paired = try await core.pair(
                uri: parsed.rawURI,
                deviceName: deviceName,
                apnsToken: apnsDeviceToken
            )
            hosts = try await core.listHosts()
            syncedFingerprintsByHost[paired.id] = currentFingerprints
            let persistedSync = await persistHostSyncFingerprints()
            hostSyncErrors.removeValue(forKey: paired.id)
            recomputeHostsNeedingSync()
            if selectedHostID != paired.id {
                selectedHostID = paired.id
                pendingRequests = []
            }
            pendingPairingURI = nil
            statusMessage = "Paired with \(paired.name)."
            if persistedSync {
                lastError = nil
            }
        } catch {
            lastError = Self.formatHostSyncError(error)
        }
    }

    public func unpairHost(_ host: PairedHost) async {
        beginBusy()
        defer { endBusy() }

        do {
            try await core.unpairHost(hostID: host.id)
            hosts = try await core.listHosts()
            pendingHostIDs = pendingHostIDs.filter { $0.value != host.id }
            syncedFingerprintsByHost.removeValue(forKey: host.id)
            let persistedSync = await persistHostSyncFingerprints()
            hostSyncErrors.removeValue(forKey: host.id)
            recomputeHostsNeedingSync()
            if selectedHostID == host.id {
                selectedHostID = hosts.first?.id
                pendingRequests = []
            }
            statusMessage = "Unpaired \(host.name)."
            if persistedSync {
                lastError = nil
            }
        } catch {
            lastError = error.localizedDescription
        }
    }

    public func selectHost(_ hostID: String) async {
        selectedHostID = hostID
        pendingRequests = []
        await refreshPending(waitSeconds: 0)
    }

    public func syncKeys(hostID: String? = nil) async {
        guard let targetID = hostID ?? selectedHost?.id else {
            lastError = "No paired Mac selected."
            return
        }
        beginBusy()
        defer { endBusy() }

        let outcome = await performSerializedHostSync(hostID: targetID)
        if let error = outcome.error {
            lastError = Self.formatHostSyncError(error)
        } else {
            if let updatedHosts = try? await core.listHosts() {
                hosts = updatedHosts
            }
            recomputeHostsNeedingSync()
            statusMessage = "Synced \(keys.count) key(s)."
            if outcome.didPersist {
                lastError = nil
            }
        }
    }

    private func syncAllHosts(apnsToken: String? = nil) async {
        guard !hosts.isEmpty else {
            recomputeHostsNeedingSync()
            return
        }
        await syncHosts(hosts.map(\.id), apnsToken: apnsToken)
        if !hosts.isEmpty, let updatedHosts = try? await core.listHosts() {
            hosts = updatedHosts
        }
        recomputeHostsNeedingSync()
    }

    private func syncHosts(_ hostIDs: [String], apnsToken: String? = nil) async {
        for hostID in hostIDs {
            _ = await performSerializedHostSync(hostID: hostID, apnsToken: apnsToken)
        }
    }

    private func performSerializedHostSync(hostID: String, apnsToken: String? = nil) async -> (error: Error?, didPersist: Bool) {
        await hostSyncQueue.acquire(hostID: hostID)
        let currentFingerprints = Set(keys.map(\.fingerprint))
        let tokenToUse = apnsToken ?? apnsDeviceToken
        do {
            try await core.syncKeys(hostID: hostID, apnsToken: tokenToUse)
            var didPersist = true
            if hosts.contains(where: { $0.id == hostID }) {
                syncedFingerprintsByHost[hostID] = currentFingerprints
                didPersist = await persistHostSyncFingerprints()
                hostSyncErrors.removeValue(forKey: hostID)
            }
            recomputeHostsNeedingSync()
            await hostSyncQueue.release(hostID: hostID)
            return (nil, didPersist)
        } catch {
            if hosts.contains(where: { $0.id == hostID }) {
                hostSyncErrors[hostID] = Self.formatHostSyncError(error)
                hostsNeedingSync.insert(hostID)
            }
            await hostSyncQueue.release(hostID: hostID)
            return (error, true)
        }
    }

    @discardableResult
    private func persistHostSyncFingerprints() async -> Bool {
        do {
            try await hostSyncFingerprintStore.saveAll(syncedFingerprintsByHost)
            return true
        } catch {
            lastError = "Failed to save host sync state: \(error.localizedDescription)"
            return false
        }
    }

    private func recomputeHostsNeedingSync() {
        let currentFingerprints = Set(keys.map(\.fingerprint))
        var pending: Set<String> = []
        for host in hosts {
            if hostSyncErrors[host.id] != nil {
                pending.insert(host.id)
            } else if let synced = syncedFingerprintsByHost[host.id] {
                if synced != currentFingerprints {
                    pending.insert(host.id)
                }
            } else if let count = host.syncedKeyCount, count != currentFingerprints.count {
                pending.insert(host.id)
            }
        }
        hostsNeedingSync = pending
    }

    private static func formatHostSyncError(_ error: Error) -> String {
        let raw = error.localizedDescription
        let lower = raw.lowercased()
        if lower.contains("already registered to another active device")
            || lower.contains("is already registered to device") {
            return "\(raw)\nIf this key belonged to a previous or lost device, run `pocket-signer devices list` and `pocket-signer devices revoke <old-device-id>` on that Mac, then retry syncing."
        }
        return raw
    }

    public func refreshPending(waitSeconds: Int = 0) async {
        guard let targetID = selectedHost?.id else {
            pendingRequests = []
            pendingHostIDs = [:]
            reloadHistory()
            return
        }
        beginBusy()
        defer { endBusy() }

        do {
            let polled = try await core.pollPending(hostID: targetID, waitSeconds: waitSeconds)
            guard selectedHost?.id == targetID else { return }
            pendingRequests = polled
            updatePendingHostIDs(for: targetID, items: polled)
            lastError = nil
            reloadHistory()
        } catch {
            lastError = error.localizedDescription
        }
    }

    public func approve(pending: PendingView) async {
        // Fail closed when key provenance cannot be loaded so unknown recovery keys
        // are never signed silently without warnings.
        if let provenanceLoadError {
            lastError = provenanceLoadError
            return
        }

        let reqID = pending.challenge.requestID
        guard let hostID = pendingHostIDs[reqID] ?? selectedHost?.id else {
            lastError = "No paired Mac selected."
            return
        }

        // Resolve the authoritative local key metadata by fingerprint BEFORE touching
        // Face ID, Keychain, or the Go bridge. Never trust pending.challenge.algorithm.
        guard let localKey = keys.first(where: { $0.fingerprint == pending.challenge.keyFingerprint }) else {
            lastError = KeyVaultError.keyNotFound(pending.challenge.keyFingerprint).localizedDescription
            return
        }
        guard localKey.algorithm == pending.challenge.algorithm else {
            lastError = PocketSignerCoreError.invalidData(
                "Challenge algorithm '\(pending.challenge.algorithm)' does not match local key '\(localKey.label)' algorithm '\(localKey.algorithm)'."
            ).localizedDescription
            return
        }
        if let pendingKeyID = pending.keyID, !pendingKeyID.isEmpty, pendingKeyID != localKey.id {
            lastError = PocketSignerCoreError.invalidData(
                "Challenge key ID '\(pendingKeyID)' does not match local key ID '\(localKey.id)'."
            ).localizedDescription
            return
        }

        let expectedProvenance = provenance(for: pending)
        if let record = activeRecoveryRecord,
           record.keyID == localKey.id || record.fingerprint == localKey.fingerprint {
            if record.state != .active {
                lastError = "Recovery key is not active (\(record.state.rawValue)). Resolve or wipe it before signing."
                return
            }
            if recoveryKeyBroken {
                lastError = "Recovery key is broken or missing from Keychain. Wipe the recovery key and re-import from paper."
                return
            }
        }

        beginBusy()
        defer { endBusy() }

        let prompt = "Approve: \(pending.summary.title)"

        do {
            if localKey.knownAlgorithm?.isSwiftNative == true {
                let prep = try await core.prepareSwiftSign(hostID: hostID, reqID: reqID)
                guard prep.keyID == localKey.id, prep.algorithm == localKey.algorithm else {
                    throw PocketSignerCoreError.invalidData(
                        "Prepared signing metadata (\(prep.keyID), \(prep.algorithm)) does not match local key (\(localKey.id), \(localKey.algorithm))."
                    )
                }
                let authContext = AuthContextHandle(reason: prompt)
                let signer = self.nativeSigner

                let submission: SwiftSignatureSubmission = try await vault.withZeroizedSecret(
                    keyID: localKey.id,
                    prompt: prompt,
                    authContext: authContext
                ) { storedMaterial in
                    try signer.sign(
                        prep: prep,
                        storedMaterial: storedMaterial,
                        expectedProvenance: expectedProvenance,
                        authContext: authContext
                    )
                }

                try await core.approveWithSwiftSignature(
                    hostID: hostID,
                    reqID: reqID,
                    submission: submission
                )
            } else {
                var envelope = try await vault.loadSecret(
                    keyID: localKey.id,
                    prompt: prompt,
                    authContext: nil
                )
                defer {
                    zeroize(&envelope)
                    let allZero = envelope.allSatisfy { $0 == 0 }
                    onGoEnvelopeZeroized?(allZero)
                }
                try await core.approveWithKey(
                    hostID: hostID,
                    reqID: reqID,
                    keyID: localKey.id,
                    privateEnvelope: envelope
                )
            }

            pendingRequests.removeAll { $0.challenge.requestID == reqID }
            pendingHostIDs.removeValue(forKey: reqID)
            if highlightedRequestID == reqID {
                highlightedRequestID = nil
            }
            let effectiveKeyLabel = localKey.label.isEmpty ? (pending.keyLabel ?? localKey.algorithm) : localKey.label
            statusMessage = "Approved '\(pending.summary.title)'."
            lastError = nil
            recordHistory(pending: pending, decision: .approved, hostID: hostID, keyLabel: effectiveKeyLabel)
        } catch {
            lastError = error.localizedDescription
        }
    }

    public func reject(pending: PendingView, reason: String = "Rejected on iPhone") async {
        let reqID = pending.challenge.requestID
        guard let hostID = pendingHostIDs[reqID] ?? selectedHost?.id else {
            lastError = "No paired Mac selected."
            return
        }
        beginBusy()
        defer { endBusy() }

        do {
            try await core.reject(hostID: hostID, reqID: reqID, reason: reason)
            pendingRequests.removeAll { $0.challenge.requestID == reqID }
            pendingHostIDs.removeValue(forKey: reqID)
            if highlightedRequestID == reqID {
                highlightedRequestID = nil
            }
            let localLabel = keys.first(where: { $0.fingerprint == pending.challenge.keyFingerprint })?.label
            let effectiveKeyLabel = (localLabel?.isEmpty == false ? localLabel : nil)
                ?? (pending.keyLabel?.isEmpty == false ? pending.keyLabel : nil)
                ?? pending.challenge.algorithm
            statusMessage = "Rejected request."
            lastError = nil
            recordHistory(pending: pending, decision: .rejected, hostID: hostID, keyLabel: effectiveKeyLabel)
        } catch {
            lastError = error.localizedDescription
        }
    }

    public func handleDeepLink(url: URL) async {
        do {
            let link = try DeepLink.parse(url)
            lastError = nil
            switch link {
            case .approve(let requestID):
                selectedTab = .approve
                highlightedRequestID = requestID
                await refreshPendingForDeepLink(requestID: requestID)
            case .pair(let uri):
                selectedTab = .macs
                pendingPairingURI = uri
            }
        } catch {
            lastError = error.localizedDescription
        }
    }

    private func refreshPendingForDeepLink(requestID: String) async {
        guard !hosts.isEmpty else {
            pendingRequests = []
            pendingHostIDs = [:]
            return
        }
        let initialHostID = selectedHost?.id
        if initialHostID != nil {
            await refreshPending(waitSeconds: 0)
            if pendingRequests.contains(where: { $0.challenge.requestID == requestID }) {
                return
            }
        }

        beginBusy()
        defer { endBusy() }

        for host in hosts where host.id != initialHostID {
            do {
                let polled = try await core.pollPending(hostID: host.id, waitSeconds: 0)
                if polled.contains(where: { $0.challenge.requestID == requestID }) {
                    selectedHostID = host.id
                    pendingRequests = polled
                    updatePendingHostIDs(for: host.id, items: polled)
                    lastError = nil
                    return
                }
            } catch {
                continue
            }
        }
    }

    private func updatePendingHostIDs(for hostID: String, items: [PendingView]) {
        let activeIDs = Set(items.map(\.challenge.requestID))
        pendingHostIDs = pendingHostIDs.filter { key, value in
            value != hostID || activeIDs.contains(key)
        }
        for item in items {
            pendingHostIDs[item.challenge.requestID] = hostID
        }
    }

    public func updateAPNsToken(_ tokenHex: String) async {
        apnsDeviceToken = tokenHex
        apnsStatusMessage = "Registered for APNs wake-up alerts."
        await syncAllHosts(apnsToken: tokenHex)
    }

    public func recordAPNsUnavailable(reason: String) {
        apnsDeviceToken = nil
        apnsStatusMessage = reason
    }
}

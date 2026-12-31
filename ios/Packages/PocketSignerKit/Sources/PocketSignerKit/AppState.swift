import Foundation
import LocalAuthentication
import Observation

@MainActor
@Observable
public final class AppState {
    public var keys: [PublicKeyInfo] = []
    public var keyBackends: [String: KeyStorageBackend] = [:]
    public var macs: [PairedMac] = []
    public var selectedMacID: String?
    public var pendingRequests: [PendingView] = []
    public private(set) var history: [ApprovalHistoryEntry] = []
    public private(set) var historyRetention: HistoryRetention
    public var highlightedRequestID: String?
    public var pendingPairingURI: PairingURI?
    public var selectedTab: AppTab = .approve
    public var apnsDeviceToken: String?
    public var apnsStatusMessage: String = "Not registered (push notifications optional)"
    public var statusMessage: String?
    public var lastError: String?
    public var isBusy: Bool = false

    private let core: PocketSignerCoreProtocol
    private let vault: KeyVaultProtocol
    private let backendStore: KeyBackendStoreProtocol
    private let nativeSigner: SwiftNativeSigner
    private let historyStore: HistoryStoreProtocol
    private let now: @Sendable () -> Date
    private let onGoEnvelopeZeroized: (@Sendable (Bool) -> Void)?
    private var pendingMacIDs: [String: String] = [:]

    public init(
        core: PocketSignerCoreProtocol,
        vault: KeyVaultProtocol,
        backendStore: KeyBackendStoreProtocol = UserDefaultsKeyBackendStore(),
        nativeSigner: SwiftNativeSigner = SwiftNativeSigner(),
        historyStore: HistoryStoreProtocol = InMemoryHistoryStore(),
        now: @escaping @Sendable () -> Date = Date.init,
        onGoEnvelopeZeroized: (@Sendable (Bool) -> Void)? = nil
    ) {
        self.core = core
        self.vault = vault
        self.backendStore = backendStore
        self.nativeSigner = nativeSigner
        self.historyStore = historyStore
        self.now = now
        self.onGoEnvelopeZeroized = onGoEnvelopeZeroized
        self.historyRetention = historyStore.loadRetention()
    }

    public var selectedMac: PairedMac? {
        guard let selectedMacID else { return macs.first }
        return macs.first(where: { $0.id == selectedMacID }) ?? macs.first
    }

    public func storageBackend(for key: PublicKeyInfo) -> KeyStorageBackend {
        keyBackends[key.id] ?? .keychainDeviceOnly
    }

    public func bootstrap() async {
        isBusy = true
        defer { isBusy = false }
        do {
            async let loadedKeys = core.listKeys()
            async let loadedMacs = core.listMacs()
            async let loadedBackends = backendStore.loadAll()

            keys = try await loadedKeys
            macs = try await loadedMacs
            keyBackends = await loadedBackends
            if selectedMacID == nil || !macs.contains(where: { $0.id == selectedMacID }) {
                selectedMacID = macs.first?.id
            }
            lastError = nil
            reloadHistory()
        } catch {
            lastError = error.localizedDescription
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

    private func recordHistory(pending: PendingView, decision: ApprovalDecision, macID: String, keyLabel: String) {
        let macName = macs.first(where: { $0.id == macID })?.name ?? selectedMac?.name ?? macID
        let entry = ApprovalHistoryEntry.from(
            pending: pending,
            decision: decision,
            macName: macName,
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
        let trimmedLabel = label.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmedLabel.isEmpty else {
            lastError = "Key label must not be empty."
            return
        }

        isBusy = true
        defer { isBusy = false }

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

            // Best-effort sync to all paired Macs after generating a key.
            for mac in macs {
                try? await core.syncKeys(macID: mac.id, apnsToken: apnsDeviceToken)
            }
            if !macs.isEmpty, let updatedMacs = try? await core.listMacs() {
                macs = updatedMacs
            }
        } catch {
            lastError = error.localizedDescription
        }
    }

    public func deleteKey(_ key: PublicKeyInfo) async {
        isBusy = true
        defer { isBusy = false }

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

            // Best-effort sync to all paired Macs after deleting a key.
            for mac in macs {
                try? await core.syncKeys(macID: mac.id, apnsToken: apnsDeviceToken)
            }
            if !macs.isEmpty, let updatedMacs = try? await core.listMacs() {
                macs = updatedMacs
            }
        } catch {
            lastError = error.localizedDescription
        }
    }

    public func renameKey(_ key: PublicKeyInfo, to newLabel: String) async {
        if newLabel.unicodeScalars.contains(where: { $0 == "\r" || $0 == "\n" }) {
            lastError = "Key label must not contain newline characters."
            return
        }
        let trimmedLabel = newLabel.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmedLabel.isEmpty else {
            lastError = "Key label must not be empty."
            return
        }

        isBusy = true
        defer { isBusy = false }

        do {
            let updated = try await core.renameKey(keyID: key.id, newLabel: trimmedLabel)
            keys = try await core.listKeys()
            statusMessage = "Renamed key to '\(updated.label)'."
            lastError = nil

            // Best-effort sync to all paired Macs so ssh-add -l / pocket-signer keys reflect the new label.
            for mac in macs {
                try? await core.syncKeys(macID: mac.id, apnsToken: apnsDeviceToken)
            }
            if !macs.isEmpty, let updatedMacs = try? await core.listMacs() {
                macs = updatedMacs
            }
        } catch {
            lastError = error.localizedDescription
        }
    }

    public func pair(uriString: String, deviceName: String) async {
        isBusy = true
        defer { isBusy = false }

        do {
            let parsed = try PairingURI.parse(uriString)
            let paired = try await core.pair(
                uri: parsed.rawURI,
                deviceName: deviceName,
                apnsToken: apnsDeviceToken
            )
            macs = try await core.listMacs()
            if selectedMacID != paired.id {
                selectedMacID = paired.id
                pendingRequests = []
            }
            pendingPairingURI = nil
            statusMessage = "Paired with \(paired.name)."
            lastError = nil
        } catch {
            lastError = error.localizedDescription
        }
    }

    public func unpairMac(_ mac: PairedMac) async {
        isBusy = true
        defer { isBusy = false }

        do {
            try await core.unpairMac(macID: mac.id)
            macs = try await core.listMacs()
            pendingMacIDs = pendingMacIDs.filter { $0.value != mac.id }
            if selectedMacID == mac.id {
                selectedMacID = macs.first?.id
                pendingRequests = []
            }
            statusMessage = "Unpaired \(mac.name)."
            lastError = nil
        } catch {
            lastError = error.localizedDescription
        }
    }

    public func selectMac(_ macID: String) async {
        selectedMacID = macID
        pendingRequests = []
        await refreshPending(waitSeconds: 0)
    }

    public func syncKeys(macID: String? = nil) async {
        guard let targetID = macID ?? selectedMac?.id else {
            lastError = "No paired Mac selected."
            return
        }
        isBusy = true
        defer { isBusy = false }

        do {
            try await core.syncKeys(macID: targetID, apnsToken: apnsDeviceToken)
            macs = try await core.listMacs()
            statusMessage = "Synced \(keys.count) key(s) to Mac."
            lastError = nil
        } catch {
            lastError = error.localizedDescription
        }
    }

    public func refreshPending(waitSeconds: Int = 0) async {
        guard let targetID = selectedMac?.id else {
            pendingRequests = []
            pendingMacIDs = [:]
            reloadHistory()
            return
        }
        isBusy = true
        defer { isBusy = false }

        do {
            let polled = try await core.pollPending(macID: targetID, waitSeconds: waitSeconds)
            guard selectedMac?.id == targetID else { return }
            pendingRequests = polled
            updatePendingMacIDs(for: targetID, items: polled)
            lastError = nil
            reloadHistory()
        } catch {
            lastError = error.localizedDescription
        }
    }

    public func approve(pending: PendingView) async {
        let reqID = pending.challenge.requestID
        guard let macID = pendingMacIDs[reqID] ?? selectedMac?.id else {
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

        isBusy = true
        defer { isBusy = false }

        let prompt = "Approve: \(pending.summary.title)"

        do {
            if localKey.knownAlgorithm?.isSwiftNative == true {
                let prep = try await core.prepareSwiftSign(macID: macID, reqID: reqID)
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
                        authContext: authContext
                    )
                }

                try await core.approveWithSwiftSignature(
                    macID: macID,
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
                    macID: macID,
                    reqID: reqID,
                    keyID: localKey.id,
                    privateEnvelope: envelope
                )
            }

            pendingRequests.removeAll { $0.challenge.requestID == reqID }
            pendingMacIDs.removeValue(forKey: reqID)
            if highlightedRequestID == reqID {
                highlightedRequestID = nil
            }
            let effectiveKeyLabel = localKey.label.isEmpty ? (pending.keyLabel ?? localKey.algorithm) : localKey.label
            statusMessage = "Approved '\(pending.summary.title)'."
            lastError = nil
            recordHistory(pending: pending, decision: .approved, macID: macID, keyLabel: effectiveKeyLabel)
        } catch {
            lastError = error.localizedDescription
        }
    }

    public func reject(pending: PendingView, reason: String = "Rejected on iPhone") async {
        let reqID = pending.challenge.requestID
        guard let macID = pendingMacIDs[reqID] ?? selectedMac?.id else {
            lastError = "No paired Mac selected."
            return
        }
        isBusy = true
        defer { isBusy = false }

        do {
            try await core.reject(macID: macID, reqID: reqID, reason: reason)
            pendingRequests.removeAll { $0.challenge.requestID == reqID }
            pendingMacIDs.removeValue(forKey: reqID)
            if highlightedRequestID == reqID {
                highlightedRequestID = nil
            }
            let localLabel = keys.first(where: { $0.fingerprint == pending.challenge.keyFingerprint })?.label
            let effectiveKeyLabel = (localLabel?.isEmpty == false ? localLabel : nil)
                ?? (pending.keyLabel?.isEmpty == false ? pending.keyLabel : nil)
                ?? pending.challenge.algorithm
            statusMessage = "Rejected request."
            lastError = nil
            recordHistory(pending: pending, decision: .rejected, macID: macID, keyLabel: effectiveKeyLabel)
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
        guard !macs.isEmpty else {
            pendingRequests = []
            pendingMacIDs = [:]
            return
        }
        let initialMacID = selectedMac?.id
        if initialMacID != nil {
            await refreshPending(waitSeconds: 0)
            if pendingRequests.contains(where: { $0.challenge.requestID == requestID }) {
                return
            }
        }

        isBusy = true
        defer { isBusy = false }

        for mac in macs where mac.id != initialMacID {
            do {
                let polled = try await core.pollPending(macID: mac.id, waitSeconds: 0)
                if polled.contains(where: { $0.challenge.requestID == requestID }) {
                    selectedMacID = mac.id
                    pendingRequests = polled
                    updatePendingMacIDs(for: mac.id, items: polled)
                    lastError = nil
                    return
                }
            } catch {
                continue
            }
        }
    }

    private func updatePendingMacIDs(for macID: String, items: [PendingView]) {
        let activeIDs = Set(items.map(\.challenge.requestID))
        pendingMacIDs = pendingMacIDs.filter { key, value in
            value != macID || activeIDs.contains(key)
        }
        for item in items {
            pendingMacIDs[item.challenge.requestID] = macID
        }
    }

    public func updateAPNsToken(_ tokenHex: String) async {
        apnsDeviceToken = tokenHex
        apnsStatusMessage = "Registered for APNs wake-up alerts."
        for mac in macs {
            try? await core.syncKeys(macID: mac.id, apnsToken: tokenHex)
        }
        if !macs.isEmpty, let updatedMacs = try? await core.listMacs() {
            macs = updatedMacs
        }
    }

    public func recordAPNsUnavailable(reason: String) {
        apnsDeviceToken = nil
        apnsStatusMessage = reason
    }
}

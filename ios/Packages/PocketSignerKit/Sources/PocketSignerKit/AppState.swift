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
    private let onGoEnvelopeZeroized: (@Sendable (Bool) -> Void)?

    public init(
        core: PocketSignerCoreProtocol,
        vault: KeyVaultProtocol,
        backendStore: KeyBackendStoreProtocol = UserDefaultsKeyBackendStore(),
        nativeSigner: SwiftNativeSigner = SwiftNativeSigner(),
        onGoEnvelopeZeroized: (@Sendable (Bool) -> Void)? = nil
    ) {
        self.core = core
        self.vault = vault
        self.backendStore = backendStore
        self.nativeSigner = nativeSigner
        self.onGoEnvelopeZeroized = onGoEnvelopeZeroized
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
        } catch {
            lastError = error.localizedDescription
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
                let generated = try nativeSigner.generateKey(algorithm: algorithm, label: trimmedLabel)
                var material = generated.sealedMaterial
                defer { zeroize(&material) }

                let info = try await core.registerRawPublicKey(generated.registerRequest)
                do {
                    try await vault.storeSecret(keyID: info.id, data: material)
                } catch {
                    nativeSigner.deleteAssociatedHardwareKeys(storedMaterial: material)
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
        } catch {
            lastError = error.localizedDescription
        }
    }

    public func deleteKey(_ key: PublicKeyInfo) async {
        isBusy = true
        defer { isBusy = false }

        do {
            // Best-effort removal of any associated Secure Enclave SecKey handle before removing the vault item.
            if let existing = try? await vault.loadSecret(
                keyID: key.id,
                prompt: "Authenticate to delete key \(key.label)",
                authContext: nil
            ) {
                var copy = existing
                nativeSigner.deleteAssociatedHardwareKeys(storedMaterial: copy)
                zeroize(&copy)
            }
            try await vault.deleteSecret(keyID: key.id)
            try await core.deleteKeyMetadata(keyID: key.id)
            await backendStore.removeBackend(for: key.id)
            keyBackends.removeValue(forKey: key.id)
            keys = try await core.listKeys()
            statusMessage = "Deleted key '\(key.label)'."
            lastError = nil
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
            selectedMacID = paired.id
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

    public func syncKeys(macID: String? = nil) async {
        guard let targetID = macID ?? selectedMac?.id else {
            lastError = "No paired Mac selected."
            return
        }
        isBusy = true
        defer { isBusy = false }

        do {
            try await core.syncKeys(macID: targetID, apnsToken: apnsDeviceToken)
            statusMessage = "Synced \(keys.count) key(s) to Mac."
            lastError = nil
        } catch {
            lastError = error.localizedDescription
        }
    }

    public func refreshPending(waitSeconds: Int = 0) async {
        guard let targetID = selectedMac?.id else {
            pendingRequests = []
            return
        }
        isBusy = true
        defer { isBusy = false }

        do {
            pendingRequests = try await core.pollPending(macID: targetID, waitSeconds: waitSeconds)
            lastError = nil
        } catch {
            lastError = error.localizedDescription
        }
    }

    public func approve(pending: PendingView) async {
        guard let macID = selectedMac?.id else {
            lastError = "No paired Mac selected."
            return
        }
        isBusy = true
        defer { isBusy = false }

        let reqID = pending.challenge.requestID
        let prompt = "Approve: \(pending.summary.title)"
        let algo = KeyAlgorithm(rawValue: pending.challenge.algorithm)

        do {
            if let algo, algo.isSwiftNative {
                let prep = try await core.prepareSwiftSign(macID: macID, reqID: reqID)
                let authContext = AuthContextHandle(reason: prompt)
                let signer = self.nativeSigner

                let submission: SwiftSignatureSubmission = try await vault.withZeroizedSecret(
                    keyID: prep.keyID,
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
                guard let keyID = pending.keyID, !keyID.isEmpty else {
                    throw KeyVaultError.keyNotFound(pending.challenge.keyFingerprint)
                }
                var envelope = try await vault.loadSecret(
                    keyID: keyID,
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
                    keyID: keyID,
                    privateEnvelope: envelope
                )
            }

            pendingRequests.removeAll { $0.challenge.requestID == reqID }
            if highlightedRequestID == reqID {
                highlightedRequestID = nil
            }
            statusMessage = "Approved '\(pending.summary.title)'."
            lastError = nil
        } catch {
            lastError = error.localizedDescription
        }
    }

    public func reject(pending: PendingView, reason: String = "Rejected on iPhone") async {
        guard let macID = selectedMac?.id else {
            lastError = "No paired Mac selected."
            return
        }
        isBusy = true
        defer { isBusy = false }

        let reqID = pending.challenge.requestID
        do {
            try await core.reject(macID: macID, reqID: reqID, reason: reason)
            pendingRequests.removeAll { $0.challenge.requestID == reqID }
            if highlightedRequestID == reqID {
                highlightedRequestID = nil
            }
            statusMessage = "Rejected request."
            lastError = nil
        } catch {
            lastError = error.localizedDescription
        }
    }

    public func handleDeepLink(url: URL) async {
        do {
            let link = try DeepLink.parse(url)
            switch link {
            case .approve(let requestID):
                selectedTab = .approve
                highlightedRequestID = requestID
                await refreshPending(waitSeconds: 0)
            case .pair(let uri):
                selectedTab = .macs
                pendingPairingURI = uri
            }
            lastError = nil
        } catch {
            lastError = error.localizedDescription
        }
    }

    public func updateAPNsToken(_ tokenHex: String) async {
        apnsDeviceToken = tokenHex
        apnsStatusMessage = "Registered for APNs wake-up alerts."
        for mac in macs {
            try? await core.syncKeys(macID: mac.id, apnsToken: tokenHex)
        }
    }

    public func recordAPNsUnavailable(reason: String) {
        apnsDeviceToken = nil
        apnsStatusMessage = reason
    }
}

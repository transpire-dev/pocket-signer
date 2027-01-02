// Copyright 2027 Gavin Carothers
// SPDX-License-Identifier: Apache-2.0

import Foundation

public enum PocketSignerCoreError: Error, LocalizedError, Equatable, Sendable {
    case notInitialized
    case bridgeFailure(String)
    case invalidData(String)

    public var errorDescription: String? {
        switch self {
        case .notInitialized:
            return "Pocket Signer core is not initialized."
        case .bridgeFailure(let message):
            return message
        case .invalidData(let message):
            return "Invalid bridge payload: \(message)"
        }
    }
}

/// Async Swift interface matching the C ABI in `mobile/cbridge/include/pocketsigner.h`.
public protocol PocketSignerCoreProtocol: Sendable {
    func initialize(stateDir: String, derpMapURL: String?) async throws

    func generateKey(algorithm: String, label: String) async throws -> GenerateKeyResult
    func registerRawPublicKey(_ request: RegisterRawKeyRequest) async throws -> PublicKeyInfo
    func registerKeyMetadata(_ keyInfo: PublicKeyInfo) async throws
    func deleteKeyMetadata(keyID: String) async throws
    func renameKey(keyID: String, newLabel: String) async throws -> PublicKeyInfo
    func listKeys() async throws -> [PublicKeyInfo]

    func pair(uri: String, deviceName: String, apnsToken: String?) async throws -> PairedHost
    func listHosts() async throws -> [PairedHost]
    func unpairHost(hostID: String) async throws
    func syncKeys(hostID: String, apnsToken: String?) async throws

    func pollPending(hostID: String, waitSeconds: Int) async throws -> [PendingView]
    func prepareSwiftSign(hostID: String, reqID: String) async throws -> SwiftSignPrep
    func approveWithSwiftSignature(hostID: String, reqID: String, submission: SwiftSignatureSubmission) async throws
    func approveWithKey(hostID: String, reqID: String, keyID: String, privateEnvelope: Data) async throws
    func reject(hostID: String, reqID: String, reason: String) async throws
    func inspectPayload(toSign: Data, algorithm: String, fingerprint: String) async throws -> PayloadSummary

    func deriveArgon2idKey(
        passphrase: Data,
        salt: Data,
        time: UInt32,
        memoryKiB: UInt32,
        threads: UInt8
    ) async throws -> Data
}

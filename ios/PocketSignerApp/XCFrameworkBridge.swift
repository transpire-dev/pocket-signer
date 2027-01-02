// Copyright 2027 Gavin Carothers
// SPDX-License-Identifier: Apache-2.0

import Foundation
import PocketSignerCore
import PocketSignerKit

/// Live `PocketSignerCoreProtocol` backed by the static Go `PocketSignerCore.xcframework`.
/// Runs CGo calls on a concurrent background dispatch queue (`mobile/bridge.go` and `signer.Engine`
/// are internally mutex-protected; `initialize` runs with a `.barrier` flag so long-poll requests
/// never head-of-line block approvals, rejections, or key syncs), isolates `ps_argon2id_derive` on
/// a dedicated serial `kdfQueue` so 64 MiB Argon2id derivations never overlap, always frees C
/// strings with `ps_free_string`, and wipes transient passphrase and private envelope buffers
/// immediately after CGo calls return.
final class XCFrameworkBridge: PocketSignerCoreProtocol, @unchecked Sendable {
    private let queue = DispatchQueue(
        label: "org.pocketsigner.cbridge",
        qos: .userInitiated,
        attributes: .concurrent
    )
    private let kdfQueue = DispatchQueue(
        label: "org.pocketsigner.cbridge.kdf",
        qos: .userInitiated
    )

    func initialize(stateDir: String, derpMapURL: String?) async throws {
        try await runIntCall(barrier: true) { errOut in
            stateDir.withCString { dirPtr in
                if let derpMapURL, !derpMapURL.isEmpty {
                    return derpMapURL.withCString { urlPtr in
                        ps_init(dirPtr, urlPtr, errOut)
                    }
                }
                return ps_init(dirPtr, nil, errOut)
            }
        }
    }

    func generateKey(algorithm: String, label: String) async throws -> GenerateKeyResult {
        let jsonData = try await runJSONCall { errOut in
            algorithm.withCString { algoPtr in
                label.withCString { labelPtr in
                    ps_generate_key(algoPtr, labelPtr, errOut)
                }
            }
        }
        return try PocketSignerJSON.makeDecoder().decode(GenerateKeyResult.self, from: jsonData)
    }

    func registerRawPublicKey(_ request: RegisterRawKeyRequest) async throws -> PublicKeyInfo {
        let reqData = try PocketSignerJSON.makeEncoder().encode(request)
        guard let reqString = String(data: reqData, encoding: .utf8) else {
            throw PocketSignerCoreError.invalidData("Failed to encode RegisterRawKeyRequest as UTF-8")
        }
        let jsonData = try await runJSONCall { errOut in
            reqString.withCString { reqPtr in
                ps_register_raw_public_key(reqPtr, errOut)
            }
        }
        return try PocketSignerJSON.makeDecoder().decode(PublicKeyInfo.self, from: jsonData)
    }

    func registerKeyMetadata(_ keyInfo: PublicKeyInfo) async throws {
        let data = try PocketSignerJSON.makeEncoder().encode(keyInfo)
        guard let jsonString = String(data: data, encoding: .utf8) else {
            throw PocketSignerCoreError.invalidData("Failed to encode PublicKeyInfo as UTF-8")
        }
        try await runIntCall { errOut in
            jsonString.withCString { ptr in
                ps_register_key_metadata(ptr, errOut)
            }
        }
    }

    func deleteKeyMetadata(keyID: String) async throws {
        try await runIntCall { errOut in
            keyID.withCString { ptr in
                ps_delete_key_metadata(ptr, errOut)
            }
        }
    }

    func renameKey(keyID: String, newLabel: String) async throws -> PublicKeyInfo {
        let jsonData = try await runJSONCall { errOut in
            keyID.withCString { keyPtr in
                newLabel.withCString { labelPtr in
                    ps_rename_key(keyPtr, labelPtr, errOut)
                }
            }
        }
        return try PocketSignerJSON.makeDecoder().decode(PublicKeyInfo.self, from: jsonData)
    }

    func listKeys() async throws -> [PublicKeyInfo] {
        let jsonData = try await runJSONCall { errOut in
            ps_list_keys(errOut)
        }
        return try PocketSignerJSON.makeDecoder().decode([PublicKeyInfo].self, from: jsonData)
    }

    func pair(uri: String, deviceName: String, apnsToken: String?) async throws -> PairedHost {
        let jsonData = try await runJSONCall { errOut in
            uri.withCString { uriPtr in
                deviceName.withCString { namePtr in
                    if let apnsToken, !apnsToken.isEmpty {
                        return apnsToken.withCString { tokPtr in
                            ps_pair(uriPtr, namePtr, tokPtr, errOut)
                        }
                    }
                    return ps_pair(uriPtr, namePtr, nil, errOut)
                }
            }
        }
        return try PocketSignerJSON.makeDecoder().decode(PairedHost.self, from: jsonData)
    }

    func listHosts() async throws -> [PairedHost] {
        let jsonData = try await runJSONCall { errOut in
            ps_list_hosts(errOut)
        }
        return try PocketSignerJSON.makeDecoder().decode([PairedHost].self, from: jsonData)
    }

    func unpairHost(hostID: String) async throws {
        try await runIntCall { errOut in
            hostID.withCString { ptr in
                ps_unpair_host(ptr, errOut)
            }
        }
    }

    func syncKeys(hostID: String, apnsToken: String?) async throws {
        try await runIntCall { errOut in
            hostID.withCString { hostPtr in
                if let apnsToken, !apnsToken.isEmpty {
                    return apnsToken.withCString { tokPtr in
                        ps_sync_keys(hostPtr, tokPtr, errOut)
                    }
                }
                return ps_sync_keys(hostPtr, nil, errOut)
            }
        }
    }

    func pollPending(hostID: String, waitSeconds: Int) async throws -> [PendingView] {
        let clamped = Int32(max(0, min(waitSeconds, 300)))
        let jsonData = try await runJSONCall { errOut in
            hostID.withCString { hostPtr in
                ps_poll_pending(hostPtr, clamped, errOut)
            }
        }
        return try PocketSignerJSON.makeDecoder().decode([PendingView].self, from: jsonData)
    }

    func prepareSwiftSign(hostID: String, reqID: String) async throws -> SwiftSignPrep {
        let jsonData = try await runJSONCall { errOut in
            hostID.withCString { hostPtr in
                reqID.withCString { reqPtr in
                    ps_prepare_swift_sign(hostPtr, reqPtr, errOut)
                }
            }
        }
        return try PocketSignerJSON.makeDecoder().decode(SwiftSignPrep.self, from: jsonData)
    }

    func approveWithSwiftSignature(
        hostID: String,
        reqID: String,
        submission: SwiftSignatureSubmission
    ) async throws {
        let data = try PocketSignerJSON.makeEncoder().encode(submission)
        guard let sigJSON = String(data: data, encoding: .utf8) else {
            throw PocketSignerCoreError.invalidData("Failed to encode SwiftSignatureSubmission as UTF-8")
        }
        try await runIntCall { errOut in
            hostID.withCString { hostPtr in
                reqID.withCString { reqPtr in
                    sigJSON.withCString { sigPtr in
                        ps_approve_with_swift_signature(hostPtr, reqPtr, sigPtr, errOut)
                    }
                }
            }
        }
    }

    func approveWithKey(
        hostID: String,
        reqID: String,
        keyID: String,
        privateEnvelope: Data
    ) async throws {
        try await runIntCall { errOut in
            var copy = Data(privateEnvelope)
            defer { zeroize(&copy) }
            return hostID.withCString { hostPtr in
                reqID.withCString { reqPtr in
                    keyID.withCString { keyPtr in
                        copy.withUnsafeBytes { rawBuf in
                            let bytePtr = rawBuf.bindMemory(to: UInt8.self).baseAddress
                            return ps_approve_with_key(
                                hostPtr,
                                reqPtr,
                                keyPtr,
                                bytePtr,
                                Int32(copy.count),
                                errOut
                            )
                        }
                    }
                }
            }
        }
    }

    func reject(hostID: String, reqID: String, reason: String) async throws {
        try await runIntCall { errOut in
            hostID.withCString { hostPtr in
                reqID.withCString { reqPtr in
                    reason.withCString { reasonPtr in
                        ps_reject(hostPtr, reqPtr, reasonPtr, errOut)
                    }
                }
            }
        }
    }

    func inspectPayload(
        toSign: Data,
        algorithm: String,
        fingerprint: String
    ) async throws -> PayloadSummary {
        let jsonData = try await runJSONCall { errOut in
            algorithm.withCString { algoPtr in
                fingerprint.withCString { fpPtr in
                    toSign.withUnsafeBytes { rawBuf in
                        let bytePtr = rawBuf.bindMemory(to: UInt8.self).baseAddress
                        return ps_inspect_payload(bytePtr, Int32(toSign.count), algoPtr, fpPtr, errOut)
                    }
                }
            }
        }
        return try PocketSignerJSON.makeDecoder().decode(PayloadSummary.self, from: jsonData)
    }

    func deriveArgon2idKey(
        passphrase: Data,
        salt: Data,
        time: UInt32,
        memoryKiB: UInt32,
        threads: UInt8
    ) async throws -> Data {
        guard let passphraseLen = Int32(exactly: passphrase.count),
              let saltLen = Int32(exactly: salt.count) else {
            throw PocketSignerCoreError.invalidData("Argon2id input buffer length exceeds Int32 range")
        }
        return try await withCheckedThrowingContinuation { continuation in
            kdfQueue.async {
                var passphraseCopy = passphrase.withUnsafeBytes { Data($0) }
                defer { zeroize(&passphraseCopy) }

                var outKey = Data(count: 32)
                var succeeded = false
                defer {
                    if !succeeded {
                        zeroize(&outKey)
                    }
                }

                var errPtr: UnsafeMutablePointer<CChar>?
                defer {
                    if let errPtr {
                        ps_free_string(errPtr)
                    }
                }

                let rc = passphraseCopy.withUnsafeBytes { (passRaw: UnsafeRawBufferPointer) in
                    let passPtr = passRaw.bindMemory(to: UInt8.self).baseAddress
                    return salt.withUnsafeBytes { (saltRaw: UnsafeRawBufferPointer) in
                        let saltPtr = saltRaw.bindMemory(to: UInt8.self).baseAddress
                        return outKey.withUnsafeMutableBytes { outRaw in
                            let outPtr = outRaw.bindMemory(to: UInt8.self).baseAddress
                            return ps_argon2id_derive(
                                passPtr,
                                passphraseLen,
                                saltPtr,
                                saltLen,
                                time,
                                memoryKiB,
                                threads,
                                outPtr,
                                Int32(outRaw.count),
                                &errPtr
                            )
                        }
                    }
                }

                if rc == 0 {
                    succeeded = true
                    continuation.resume(returning: outKey)
                } else {
                    let message = errPtr.map { String(cString: $0) } ?? "PocketSignerCore error (code \(rc))"
                    continuation.resume(throwing: PocketSignerCoreError.bridgeFailure(message))
                }
            }
        }
    }

    // MARK: - C ABI Helpers

    private func runIntCall(
        barrier: Bool = false,
        _ body: @escaping @Sendable (UnsafeMutablePointer<UnsafeMutablePointer<CChar>?>) -> Int32
    ) async throws {
        try await withCheckedThrowingContinuation { continuation in
            queue.async(flags: barrier ? .barrier : []) {
                var errPtr: UnsafeMutablePointer<CChar>?
                defer {
                    if let errPtr {
                        ps_free_string(errPtr)
                    }
                }
                let rc = body(&errPtr)
                if rc == 0 {
                    continuation.resume()
                } else {
                    let message = errPtr.map { String(cString: $0) } ?? "PocketSignerCore error (code \(rc))"
                    continuation.resume(throwing: PocketSignerCoreError.bridgeFailure(message))
                }
            }
        }
    }

    private func runJSONCall(
        _ body: @escaping @Sendable (UnsafeMutablePointer<UnsafeMutablePointer<CChar>?>) -> UnsafeMutablePointer<CChar>?
    ) async throws -> Data {
        try await withCheckedThrowingContinuation { continuation in
            queue.async {
                var errPtr: UnsafeMutablePointer<CChar>?
                defer {
                    if let errPtr {
                        ps_free_string(errPtr)
                    }
                }
                guard let resultPtr = body(&errPtr) else {
                    let message = errPtr.map { String(cString: $0) } ?? "PocketSignerCore returned NULL"
                    continuation.resume(throwing: PocketSignerCoreError.bridgeFailure(message))
                    return
                }
                defer { ps_free_string(resultPtr) }
                let str = String(cString: resultPtr)
                continuation.resume(returning: Data(str.utf8))
            }
        }
    }
}

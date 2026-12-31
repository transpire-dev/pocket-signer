import Foundation
import PocketSignerCore
import PocketSignerKit

/// Live `PocketSignerCoreProtocol` backed by the static Go `PocketSignerCore.xcframework`.
/// Runs CGo calls on a concurrent background dispatch queue (`mobile/bridge.go` and `signer.Engine`
/// are internally mutex-protected; `initialize` runs with a `.barrier` flag so long-poll requests
/// never head-of-line block approvals, rejections, or key syncs), always frees C strings with
/// `ps_free_string`, and wipes transient private envelope buffers immediately after `ps_approve_with_key`.
final class XCFrameworkBridge: PocketSignerCoreProtocol, @unchecked Sendable {
    private let queue = DispatchQueue(
        label: "org.pocketsigner.cbridge",
        qos: .userInitiated,
        attributes: .concurrent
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

    func pair(uri: String, deviceName: String, apnsToken: String?) async throws -> PairedMac {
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
        return try PocketSignerJSON.makeDecoder().decode(PairedMac.self, from: jsonData)
    }

    func listMacs() async throws -> [PairedMac] {
        let jsonData = try await runJSONCall { errOut in
            ps_list_macs(errOut)
        }
        return try PocketSignerJSON.makeDecoder().decode([PairedMac].self, from: jsonData)
    }

    func unpairMac(macID: String) async throws {
        try await runIntCall { errOut in
            macID.withCString { ptr in
                ps_unpair_mac(ptr, errOut)
            }
        }
    }

    func syncKeys(macID: String, apnsToken: String?) async throws {
        try await runIntCall { errOut in
            macID.withCString { macPtr in
                if let apnsToken, !apnsToken.isEmpty {
                    return apnsToken.withCString { tokPtr in
                        ps_sync_keys(macPtr, tokPtr, errOut)
                    }
                }
                return ps_sync_keys(macPtr, nil, errOut)
            }
        }
    }

    func pollPending(macID: String, waitSeconds: Int) async throws -> [PendingView] {
        let clamped = Int32(max(0, min(waitSeconds, 300)))
        let jsonData = try await runJSONCall { errOut in
            macID.withCString { macPtr in
                ps_poll_pending(macPtr, clamped, errOut)
            }
        }
        return try PocketSignerJSON.makeDecoder().decode([PendingView].self, from: jsonData)
    }

    func prepareSwiftSign(macID: String, reqID: String) async throws -> SwiftSignPrep {
        let jsonData = try await runJSONCall { errOut in
            macID.withCString { macPtr in
                reqID.withCString { reqPtr in
                    ps_prepare_swift_sign(macPtr, reqPtr, errOut)
                }
            }
        }
        return try PocketSignerJSON.makeDecoder().decode(SwiftSignPrep.self, from: jsonData)
    }

    func approveWithSwiftSignature(
        macID: String,
        reqID: String,
        submission: SwiftSignatureSubmission
    ) async throws {
        let data = try PocketSignerJSON.makeEncoder().encode(submission)
        guard let sigJSON = String(data: data, encoding: .utf8) else {
            throw PocketSignerCoreError.invalidData("Failed to encode SwiftSignatureSubmission as UTF-8")
        }
        try await runIntCall { errOut in
            macID.withCString { macPtr in
                reqID.withCString { reqPtr in
                    sigJSON.withCString { sigPtr in
                        ps_approve_with_swift_signature(macPtr, reqPtr, sigPtr, errOut)
                    }
                }
            }
        }
    }

    func approveWithKey(
        macID: String,
        reqID: String,
        keyID: String,
        privateEnvelope: Data
    ) async throws {
        try await runIntCall { errOut in
            var copy = Data(privateEnvelope)
            defer { zeroize(&copy) }
            return macID.withCString { macPtr in
                reqID.withCString { reqPtr in
                    keyID.withCString { keyPtr in
                        copy.withUnsafeBytes { rawBuf in
                            let bytePtr = rawBuf.bindMemory(to: UInt8.self).baseAddress
                            return ps_approve_with_key(
                                macPtr,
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

    func reject(macID: String, reqID: String, reason: String) async throws {
        try await runIntCall { errOut in
            macID.withCString { macPtr in
                reqID.withCString { reqPtr in
                    reason.withCString { reasonPtr in
                        ps_reject(macPtr, reqPtr, reasonPtr, errOut)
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

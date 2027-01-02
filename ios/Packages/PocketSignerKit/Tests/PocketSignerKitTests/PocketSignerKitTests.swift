// Copyright 2027 Gavin Carothers
// SPDX-License-Identifier: Apache-2.0

import CryptoKit
import Foundation
import LocalAuthentication
import Security
import XCTest
@testable import PocketSignerKit

final class PocketSignerKitTests: XCTestCase {
    // 32 raw bytes of 0x01..0x20 encoded as canonical unpadded base64url.
    private let validToken = "AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA"

    // MARK: - PairingURI & DeepLink

    func testParseValidPairingURI() throws {
        let raw = "pocketsigner://pair?v=1&addr=nodekey:abc123&token=\(validToken)&name=Gavin%20MacBook"
        let parsed = try PairingURI.parse(raw)
        XCTAssertEqual(parsed.version, 1)
        XCTAssertEqual(parsed.addr, "nodekey:abc123")
        XCTAssertEqual(parsed.token, validToken)
        XCTAssertEqual(parsed.name, "Gavin MacBook")
        XCTAssertEqual(parsed.rawURI, raw)
    }

    func testRejectInvalidPairingURIs() {
        let badCases: [String] = [
            "https://pair?v=1&addr=a&token=\(validToken)",
            "pocketsigner://wrong?v=1&addr=a&token=\(validToken)",
            "pocketsigner://pair?v=2&addr=a&token=\(validToken)",
            "pocketsigner://pair?addr=a&token=\(validToken)",
            "pocketsigner://pair?v=1&token=\(validToken)",
            "pocketsigner://pair?v=1&addr=a&token=short",
            "pocketsigner://pair?v=1&addr=a&token=\(validToken)=",
            "pocketsigner://pair?v=1&addr=a&token=AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyB", // non-canonical trailing bit
            "pocketsigner://pair?v=1&addr=a&token=+++++++++++++++++++++++++++++++++++++++++++",
        ]
        for raw in badCases {
            XCTAssertThrowsError(try PairingURI.parse(raw), "Expected parse error for \(raw)")
        }
    }

    func testParseDeepLinks() throws {
        let approveURL = try XCTUnwrap(URL(string: "pocketsigner://approve?req=req-9988"))
        XCTAssertEqual(try DeepLink.parse(approveURL), .approve(requestID: "req-9988"))

        let pairURL = try XCTUnwrap(URL(string: "pocketsigner://pair?v=1&addr=100.64.0.1&token=\(validToken)&name=Work"))
        let link = try DeepLink.parse(pairURL)
        guard case .pair(let uri) = link else {
            return XCTFail("Expected .pair deep link")
        }
        XCTAssertEqual(uri.name, "Work")

        let missingReq = try XCTUnwrap(URL(string: "pocketsigner://approve"))
        XCTAssertThrowsError(try DeepLink.parse(missingReq))
    }

    // MARK: - Go JSON Fixture Decoding (all 7 inspect.Summary kinds)

    func testDecodeAllSevenInspectSummaryFixtures() throws {
        let decoder = PocketSignerJSON.makeDecoder()
        let fixtures: [(kind: String, highRisk: Bool, json: String)] = [
            (
                "ssh_userauth", false,
                """
                {
                  "kind": "ssh_userauth",
                  "title": "SSH login as gavin",
                  "subtitle": "ecdsa-sha2-nistp384",
                  "high_risk": false,
                  "fields": [
                    {"label": "Username", "value": "gavin"},
                    {"label": "Service", "value": "ssh-connection"},
                    {"label": "Method", "value": "publickey"},
                    {"label": "Algorithm", "value": "ecdsa-sha2-nistp384"},
                    {"label": "Key fingerprint", "value": "SHA256:abc123"},
                    {"label": "Session ID SHA-256", "value": "deadbeef"}
                  ],
                  "payload_sha256": "0123456789abcdef",
                  "payload_bytes": 182
                }
                """
            ),
            (
                "ssh_sig", false,
                """
                {
                  "kind": "ssh_sig",
                  "title": "Sign git commit/tag (SSHSIG)",
                  "subtitle": "git",
                  "high_risk": false,
                  "fields": [
                    {"label": "Namespace", "value": "git"},
                    {"label": "Hash algorithm", "value": "sha512"},
                    {"label": "Digest", "value": "cafebabe"}
                  ],
                  "payload_sha256": "11112222",
                  "payload_bytes": 96
                }
                """
            ),
            (
                "ssh_certificate", false,
                """
                {
                  "kind": "ssh_certificate",
                  "title": "Sign allmyram day key certificate",
                  "subtitle": "allmyram day key",
                  "high_risk": false,
                  "fields": [
                    {"label": "Certificate type", "value": "User"},
                    {"label": "Cert algorithm", "value": "ssh-ed25519-cert-v01@openssh.com"},
                    {"label": "Key ID", "value": "allmyram day key"},
                    {"label": "Serial", "value": "42"},
                    {"label": "Principals", "value": "gavin"},
                    {"label": "Duration", "value": "12h0m0s"}
                  ],
                  "payload_sha256": "33334444",
                  "payload_bytes": 248
                }
                """
            ),
            (
                "allmyram_approval", false,
                """
                {
                  "kind": "allmyram_approval",
                  "title": "Approve allmyram client key",
                  "subtitle": "ssh-ed25519",
                  "high_risk": false,
                  "fields": [
                    {"label": "Owner algorithm", "value": "ssh-mldsa87-p384"},
                    {"label": "Owner fingerprint", "value": "SHA256:owner"},
                    {"label": "Client key algorithm", "value": "ssh-ed25519"},
                    {"label": "Client key fingerprint", "value": "SHA256:client"}
                  ],
                  "payload_sha256": "55556666",
                  "payload_bytes": 320
                }
                """
            ),
            (
                "allmyram_revocation", true,
                """
                {
                  "kind": "allmyram_revocation",
                  "title": "Revoke allmyram client key",
                  "subtitle": "ssh-ed25519",
                  "high_risk": true,
                  "warnings": ["Owner key fingerprint does not match signing key"],
                  "fields": [
                    {"label": "Owner algorithm", "value": "ssh-mldsa87-p384"},
                    {"label": "Owner fingerprint", "value": "SHA256:owner"},
                    {"label": "Revoked key algorithm", "value": "ssh-ed25519"},
                    {"label": "Revoked key fingerprint", "value": "SHA256:revoked"}
                  ],
                  "payload_sha256": "77778888",
                  "payload_bytes": 320
                }
                """
            ),
            (
                "allmyram_sink_record", false,
                """
                {
                  "kind": "allmyram_sink_record",
                  "title": "Update allmyram sink record",
                  "subtitle": "00112233",
                  "high_risk": false,
                  "fields": [
                    {"label": "Owner algorithm", "value": "ecdsa-sha2-nistp384"},
                    {"label": "Signed at", "value": "2026-12-30T21:00:00Z"},
                    {"label": "Node key", "value": "00112233"}
                  ],
                  "payload_sha256": "9999aaaa",
                  "payload_bytes": 160
                }
                """
            ),
            (
                "unknown_raw", true,
                """
                {
                  "kind": "unknown_raw",
                  "title": "Unknown signing payload",
                  "high_risk": true,
                  "warnings": ["Unrecognized signing payload — verify before approving"],
                  "fields": [
                    {"label": "Size", "value": "16 bytes"},
                    {"label": "SHA-256", "value": "bbbbcccc"}
                  ],
                  "payload_sha256": "bbbbcccc",
                  "payload_bytes": 16
                }
                """
            ),
        ]

        for fixture in fixtures {
            let summary = try decoder.decode(PayloadSummary.self, from: Data(fixture.json.utf8))
            XCTAssertEqual(summary.kind, fixture.kind)
            XCTAssertEqual(summary.highRisk, fixture.highRisk)
            XCTAssertFalse(summary.fields.isEmpty)
            XCTAssertFalse(summary.payloadSHA256.isEmpty)
            XCTAssertGreaterThan(summary.payloadBytes, 0)
        }
    }

    func testDecodePendingViewWithGoFractionalTimestamps() throws {
        let json = """
        {
          "challenge": {
            "request_id": "req-abc",
            "key_fingerprint": "SHA256:fp123",
            "algorithm": "ecdsa-sha2-nistp384",
            "flags": 0,
            "to_sign": "aGVsbG8=",
            "created_at": "2026-12-30T21:15:02.987654Z",
            "expires_at": "2026-12-30T21:16:32Z",
            "client_hint": "ssh prod-web-01"
          },
          "summary": {
            "kind": "ssh_userauth",
            "title": "SSH login as gavin",
            "high_risk": false,
            "fields": [{"label": "Username", "value": "gavin"}],
            "payload_sha256": "abcd",
            "payload_bytes": 5
          },
          "key_label": "Primary P-384",
          "key_id": "k-1234"
        }
        """
        let view = try PocketSignerJSON.makeDecoder().decode(PendingView.self, from: Data(json.utf8))
        XCTAssertEqual(view.challenge.requestID, "req-abc")
        XCTAssertEqual(view.challenge.toSign, Data("hello".utf8))
        XCTAssertEqual(view.challenge.clientHint, "ssh prod-web-01")
        XCTAssertEqual(view.keyLabel, "Primary P-384")
        XCTAssertEqual(view.keyID, "k-1234")
    }

    // MARK: - KeychainQueryBuilder Security Invariants

    func testKeychainQueryBuilderEnforcesDeviceOnlyBiometricAndNeverSynchronizable() throws {
        let ac = try KeychainQueryBuilder.makeBiometricAccessControl()
        let storeQuery = KeychainQueryBuilder.storeGenericPasswordQuery(
            service: "org.pocketsigner.keys",
            account: "k-test",
            data: Data([1, 2, 3]),
            accessControl: ac
        )
        XCTAssertEqual(storeQuery[kSecClass as String] as? String, kSecClassGenericPassword as String)
        XCTAssertEqual(storeQuery[kSecAttrService as String] as? String, "org.pocketsigner.keys")
        XCTAssertEqual(storeQuery[kSecAttrAccount as String] as? String, "k-test")
        XCTAssertNotNil(storeQuery[kSecAttrAccessControl as String])
        XCTAssertNil(storeQuery[kSecAttrSynchronizable as String], "Keychain query MUST NEVER set kSecAttrSynchronizable")
        XCTAssertNil(storeQuery[kSecAttrAccessible as String], "Access control object carries kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly")

        let ctx = LAContext()
        ctx.localizedReason = "Approve SSH login"
        let loadQuery = KeychainQueryBuilder.loadGenericPasswordQuery(
            service: "org.pocketsigner.keys",
            account: "k-test",
            authContext: ctx
        )
        XCTAssertNil(loadQuery[kSecAttrSynchronizable as String])
        XCTAssertEqual(loadQuery[kSecReturnData as String] as? Bool, true)
        XCTAssertEqual(loadQuery[kSecMatchLimit as String] as? String, kSecMatchLimitOne as String)
        XCTAssertTrue(loadQuery[kSecUseAuthenticationContext as String] as? LAContext === ctx)

        let seAC = try KeychainQueryBuilder.makeBiometricAccessControl(flags: [.privateKeyUsage, .biometryCurrentSet])
        let seAttrs = KeychainQueryBuilder.secureEnclaveP384KeyAttributes(
            applicationTag: Data("org.pocketsigner.se.k-test".utf8),
            accessControl: seAC
        )
        XCTAssertEqual(seAttrs[kSecAttrTokenID as String] as? String, kSecAttrTokenIDSecureEnclave as String)
        XCTAssertEqual(seAttrs[kSecAttrKeyType as String] as? String, kSecAttrKeyTypeECSECPrimeRandom as String)
        XCTAssertEqual(seAttrs[kSecAttrKeySizeInBits as String] as? Int, 384)
        XCTAssertNil(seAttrs[kSecAttrSynchronizable as String])
        let privAttrs = try XCTUnwrap(seAttrs[kSecPrivateKeyAttrs as String] as? [String: Any])
        XCTAssertEqual(privAttrs[kSecAttrIsPermanent as String] as? Bool, true)
        XCTAssertNotNil(privAttrs[kSecAttrAccessControl as String])
        XCTAssertNil(privAttrs[kSecAttrSynchronizable as String])
    }

    func testZeroizeClearsAllBytes() {
        var secret = Data([0xDE, 0xAD, 0xBE, 0xEF, 0x42, 0x99])
        zeroize(&secret)
        XCTAssertEqual(secret, Data(repeating: 0, count: 6))
    }

    func testSwiftKeyMaterialZeroizeClearsSecretBuffersInPlace() throws {
        // Use buffers larger than Swift Data's 14-byte inline storage so they are heap-backed
        // and we can verify the exact backing allocation is zeroed without CoW copying.
        var material = SwiftKeyMaterial(
            algorithm: .mldsa87P384,
            backend: .keychainDeviceOnly,
            ecdsaRawPrivateKey: Data(repeating: 0xA5, count: 48),
            mldsa87SoftwareSeed: Data(repeating: 0x5A, count: 32)
        )

        let rawAddressBefore = material.ecdsaRawPrivateKey?.withUnsafeBytes { $0.baseAddress }
        let seedAddressBefore = material.mldsa87SoftwareSeed?.withUnsafeBytes { $0.baseAddress }
        XCTAssertNotNil(rawAddressBefore)
        XCTAssertNotNil(seedAddressBefore)

        material.zeroize()

        let rawAfter = try XCTUnwrap(material.ecdsaRawPrivateKey)
        let seedAfter = try XCTUnwrap(material.mldsa87SoftwareSeed)
        XCTAssertEqual(rawAfter, Data(repeating: 0, count: 48))
        XCTAssertEqual(seedAfter, Data(repeating: 0, count: 32))

        // Confirm zeroize mutated the original backing storage in-place (no copy-on-write reallocation).
        let rawAddressAfter = rawAfter.withUnsafeBytes { $0.baseAddress }
        let seedAddressAfter = seedAfter.withUnsafeBytes { $0.baseAddress }
        XCTAssertEqual(rawAddressAfter, rawAddressBefore)
        XCTAssertEqual(seedAddressAfter, seedAddressBefore)
    }

    func testGeneratedSwiftKeySealedMaterialZeroizesInPlace() throws {
        let signer = SwiftNativeSigner(preferSecureEnclave: false)
        var generated = try signer.generateKey(algorithm: .p384, label: "Zeroize Test")
        let addrBefore = generated.sealedMaterial.withUnsafeBytes { $0.baseAddress }
        XCTAssertTrue(generated.sealedMaterial.contains(where: { $0 != 0 }))

        zeroize(&generated.sealedMaterial)

        XCTAssertTrue(generated.sealedMaterial.allSatisfy { $0 == 0 })
        let addrAfter = generated.sealedMaterial.withUnsafeBytes { $0.baseAddress }
        XCTAssertEqual(addrAfter, addrBefore)
    }

    // MARK: - Real CryptoKit Native Signing (P-384, P-521, ML-DSA-87 + P-384)

    func testSwiftNativeSignerRealP384SignAndVerify() throws {
        let signer = SwiftNativeSigner(preferSecureEnclave: false)
        let generated = try signer.generateKey(algorithm: .p384, label: "Test P-384")
        XCTAssertEqual(generated.backend, .keychainDeviceOnly)
        let sec1 = try XCTUnwrap(Data(base64Encoded: generated.registerRequest.ecdsaSEC1B64))
        XCTAssertEqual(sec1.count, 97)
        XCTAssertEqual(sec1.first, 0x04)
        XCTAssertNil(generated.registerRequest.mldsa87PKB64)

        let msg = Data("openssh-p384-test-payload".utf8)
        let prep = SwiftSignPrep(
            requestID: "req-p384",
            algorithm: KeyAlgorithm.p384.rawValue,
            keyID: "k-p384",
            keyFingerprint: "SHA256:test",
            toSignB64: msg.base64EncodedString(),
            mPrimeB64: nil,
            mldsaContext: nil
        )
        let submission = try signer.sign(prep: prep, storedMaterial: generated.sealedMaterial, authContext: nil)
        let rawSig = try XCTUnwrap(submission.ecdsaRawRSB64.flatMap { Data(base64Encoded: $0) })
        XCTAssertEqual(rawSig.count, 96)

        let pubKey = try P384.Signing.PublicKey(x963Representation: sec1)
        let ecdsaSig = try P384.Signing.ECDSASignature(rawRepresentation: rawSig)
        XCTAssertTrue(pubKey.isValidSignature(ecdsaSig, for: msg))
    }

    func testSwiftNativeSignerRealP521SignAndVerify() throws {
        let signer = SwiftNativeSigner(preferSecureEnclave: false)
        let generated = try signer.generateKey(algorithm: .p521, label: "Test P-521")
        XCTAssertEqual(generated.backend, .keychainDeviceOnly)
        let sec1 = try XCTUnwrap(Data(base64Encoded: generated.registerRequest.ecdsaSEC1B64))
        XCTAssertEqual(sec1.count, 133)
        XCTAssertEqual(sec1.first, 0x04)

        let msg = Data("openssh-p521-test-payload".utf8)
        let prep = SwiftSignPrep(
            requestID: "req-p521",
            algorithm: KeyAlgorithm.p521.rawValue,
            keyID: "k-p521",
            keyFingerprint: "SHA256:test",
            toSignB64: msg.base64EncodedString(),
            mPrimeB64: nil,
            mldsaContext: nil
        )
        let submission = try signer.sign(prep: prep, storedMaterial: generated.sealedMaterial, authContext: nil)
        let rawSig = try XCTUnwrap(submission.ecdsaRawRSB64.flatMap { Data(base64Encoded: $0) })
        XCTAssertEqual(rawSig.count, 132)

        let pubKey = try P521.Signing.PublicKey(x963Representation: sec1)
        let ecdsaSig = try P521.Signing.ECDSASignature(rawRepresentation: rawSig)
        XCTAssertTrue(pubKey.isValidSignature(ecdsaSig, for: msg))
    }

    func testSwiftNativeSignerRealMLDSA87P384SignAndVerify() throws {
        guard #available(macOS 26.0, iOS 26.0, *) else {
            throw XCTSkip("CryptoKit MLDSA87 requires macOS 26 / iOS 26+")
        }
        let signer = SwiftNativeSigner(preferSecureEnclave: false)
        let generated = try signer.generateKey(algorithm: .mldsa87P384, label: "Test Hybrid PQ")
        XCTAssertEqual(generated.backend, .keychainDeviceOnly)

        let sec1 = try XCTUnwrap(Data(base64Encoded: generated.registerRequest.ecdsaSEC1B64))
        let mldsaPKBytes = try XCTUnwrap(generated.registerRequest.mldsa87PKB64.flatMap { Data(base64Encoded: $0) })
        XCTAssertEqual(sec1.count, 97)
        XCTAssertEqual(mldsaPKBytes.count, 2592)

        // OpenSSH 10.7 composite representative M' = CompositePrefix || Label || 0x00 || SHA-512(msg)
        let msg = Data("openssh-mldsa87-p384-test".utf8)
        let context = "COMPSIG-MLDSA87-ECDSA-P384-SHA512"
        let prefix = Data("CompositeAlgorithmSignatures2025".utf8)
        var mPrime = Data()
        mPrime.append(prefix)
        mPrime.append(Data(context.utf8))
        mPrime.append(0x00)
        mPrime.append(Data(SHA512.hash(data: msg)))

        let prep = SwiftSignPrep(
            requestID: "req-hybrid",
            algorithm: KeyAlgorithm.mldsa87P384.rawValue,
            keyID: "k-hybrid",
            keyFingerprint: "SHA256:hybrid",
            toSignB64: msg.base64EncodedString(),
            mPrimeB64: mPrime.base64EncodedString(),
            mldsaContext: context
        )
        let submission = try signer.sign(prep: prep, storedMaterial: generated.sealedMaterial, authContext: nil)
        let rawECDSASig = try XCTUnwrap(submission.ecdsaRawRSB64.flatMap { Data(base64Encoded: $0) })
        let mldsaSig = try XCTUnwrap(submission.mldsa87SigB64.flatMap { Data(base64Encoded: $0) })
        XCTAssertEqual(rawECDSASig.count, 96)
        XCTAssertEqual(mldsaSig.count, 4627)

        let p384Pub = try P384.Signing.PublicKey(x963Representation: sec1)
        let ecdsaSig = try P384.Signing.ECDSASignature(rawRepresentation: rawECDSASig)
        XCTAssertTrue(p384Pub.isValidSignature(ecdsaSig, for: mPrime))

        let mldsaPub = try MLDSA87.PublicKey(rawRepresentation: mldsaPKBytes)
        XCTAssertTrue(mldsaPub.isValidSignature(mldsaSig, for: mPrime, context: Data(context.utf8)))
    }

    // MARK: - AppState Workflow & Zeroization Tests

    @MainActor
    func testAppStateKeyGenPairApproveSwiftNativeAndGoZeroization() async throws {
        let bridge = InMemoryCoreBridge()
        let vault = InMemoryKeyVault()
        let backendStore = InMemoryKeyBackendStore()
        let signer = SwiftNativeSigner(preferSecureEnclave: false)
        let zeroizedTracker = ZeroizedFlag()
        let state = AppState(
            core: bridge,
            vault: vault,
            backendStore: backendStore,
            nativeSigner: signer,
            onGoEnvelopeZeroized: { allZero in
                zeroizedTracker.record(allZero)
            }
        )

        // 1. Generate Swift-native P-384 key
        await state.generateKey(algorithm: .p384, label: "Work P-384")
        XCTAssertNil(state.lastError)
        XCTAssertEqual(state.keys.count, 1)
        let p384Key = try XCTUnwrap(state.keys.first)
        XCTAssertEqual(state.keyBackends[p384Key.id], .keychainDeviceOnly)

        // 2. Generate Go-backed ssh-mldsa44-ed25519 key
        await state.generateKey(algorithm: .mldsa44Ed25519, label: "Compat Hybrid")
        XCTAssertNil(state.lastError)
        XCTAssertEqual(state.keys.count, 2)
        let compatKey = try XCTUnwrap(state.keys.last)
        XCTAssertEqual(state.keyBackends[compatKey.id], .keychainDeviceOnly)

        // 3. Pair with a Mac
        let uri = "pocketsigner://pair?v=1&addr=nodekey:mac1&token=\(validToken)&name=Studio"
        await state.pair(uriString: uri, deviceName: "Gavin iPhone")
        XCTAssertNil(state.lastError)
        XCTAssertEqual(state.hosts.count, 1)
        XCTAssertEqual(state.selectedHostID, state.hosts.first?.id)

        // 4. Enqueue two pending challenges (one P-384 Swift-native, one high-risk mldsa44-ed25519 revocation)
        let p384Pending = makePending(
            reqID: "req-1",
            key: p384Key,
            kind: "ssh_userauth",
            title: "SSH login as gavin",
            highRisk: false
        )
        let compatPending = makePending(
            reqID: "req-2",
            key: compatKey,
            kind: "allmyram_revocation",
            title: "Revoke allmyram client key",
            highRisk: true
        )
        await bridge.setPending([p384Pending, compatPending])

        await state.refreshPending(waitSeconds: 0)
        XCTAssertEqual(state.pendingRequests.count, 2)
        XCTAssertTrue(state.pendingRequests[1].summary.highRisk)

        // 5. Approve Swift-native P-384 request
        await state.approve(pending: p384Pending)
        XCTAssertNil(state.lastError)
        let submittedSwift = await bridge.submittedSwiftSignatures["req-1"]
        XCTAssertNotNil(submittedSwift?.ecdsaRawRSB64)
        XCTAssertEqual(state.pendingRequests.map(\.id), ["req-2"])

        // 6. Approve Go-backed ssh-mldsa44-ed25519 request and verify zeroization of passed envelope
        await state.approve(pending: compatPending)
        XCTAssertNil(state.lastError)
        let approvedWithKey = await bridge.approvedWithKeyRequests
        XCTAssertTrue(approvedWithKey.contains("req-2"))
        let zeroedAfterCall = zeroizedTracker.value
        XCTAssertTrue(zeroedAfterCall, "AppState must zeroize private envelope buffer immediately after approveWithKey")
        XCTAssertTrue(state.pendingRequests.isEmpty)

        // 7. Reject workflow
        let rejectPending = makePending(
            reqID: "req-3",
            key: p384Key,
            kind: "unknown_raw",
            title: "Unknown signing payload",
            highRisk: true
        )
        await bridge.setPending([rejectPending])
        await state.refreshPending(waitSeconds: 0)
        await state.reject(pending: rejectPending, reason: "Unexpected host")
        XCTAssertNil(state.lastError)
        let rejected = await bridge.rejectedRequests["req-3"]
        XCTAssertEqual(rejected, "Unexpected host")
        XCTAssertTrue(state.pendingRequests.isEmpty)

        // 8. Deep link handling
        let approveURL = try XCTUnwrap(URL(string: "pocketsigner://approve?req=req-deep"))
        await state.handleDeepLink(url: approveURL)
        XCTAssertEqual(state.selectedTab, .approve)
        XCTAssertEqual(state.highlightedRequestID, "req-deep")

        // 9. Delete key and verify paired Macs are synced
        await bridge.resetSyncLog()
        await state.deleteKey(p384Key)
        XCTAssertNil(state.lastError)
        XCTAssertEqual(state.keys.map(\.id), [compatKey.id])
        XCTAssertNil(state.keyBackends[p384Key.id])
        let syncedAfterDelete = await bridge.syncedHostIDs
        XCTAssertEqual(syncedAfterDelete, [state.hosts[0].id], "deleteKey must sync paired hosts")
    }

    @MainActor
    func testAppStateApproveFailsClosedOnSpoofedAlgorithmBeforeVaultOrBridgeAccess() async throws {
        let bridge = InMemoryCoreBridge()
        let vault = SpyKeyVault()
        let backendStore = InMemoryKeyBackendStore()
        let signer = SwiftNativeSigner(preferSecureEnclave: false)
        let state = AppState(
            core: bridge,
            vault: vault,
            backendStore: backendStore,
            nativeSigner: signer
        )

        // Generate a Swift-native P-384 key and pair a Mac.
        await state.generateKey(algorithm: .p384, label: "Hardware P-384")
        XCTAssertNil(state.lastError)
        let localP384 = try XCTUnwrap(state.keys.first)

        let uri = "pocketsigner://pair?v=1&addr=nodekey:rogue&token=\(validToken)&name=RogueMac"
        await state.pair(uriString: uri, deviceName: "iPhone")
        XCTAssertNil(state.lastError)

        // Compromised Mac sends a challenge whose fingerprint matches our Swift-native P-384 key,
        // but spoofs algorithm as Go-backed ssh-mldsa44-ed25519!
        let spoofedChallenge = SignChallenge(
            requestID: "req-spoof-swift-to-go",
            keyFingerprint: localP384.fingerprint,
            algorithm: KeyAlgorithm.mldsa44Ed25519.rawValue,
            flags: 0,
            toSign: Data("spoofed".utf8),
            createdAt: Date(),
            expiresAt: Date().addingTimeInterval(90),
            clientHint: "ssh victim"
        )
        let spoofedPending = PendingView(
            challenge: spoofedChallenge,
            summary: PayloadSummary(
                kind: "ssh_userauth",
                title: "SSH login as gavin",
                subtitle: KeyAlgorithm.p384.rawValue,
                highRisk: true,
                warnings: ["Algorithm mismatch"],
                fields: [],
                payloadSHA256: "deadbeef",
                payloadBytes: 7
            ),
            keyLabel: localP384.label,
            keyID: localP384.id
        )
        await bridge.setPending([spoofedPending], for: state.hosts[0].id)
        await state.refreshPending(waitSeconds: 0)

        await vault.resetCounters()
        await state.approve(pending: spoofedPending)

        XCTAssertNotNil(state.lastError, "AppState.approve must fail closed when challenge algorithm mismatches local key")
        let vaultLoads = await vault.loadCount
        let prepareCalls = await bridge.prepareSwiftSignCalls
        let goApprovals = await bridge.approvedWithKeyRequests
        let swiftApprovals = await bridge.submittedSwiftSignatures
        XCTAssertEqual(vaultLoads, 0, "AppState.approve must fail BEFORE Keychain / Face ID access")
        XCTAssertEqual(prepareCalls, 0, "AppState.approve must fail BEFORE calling prepareSwiftSign")
        XCTAssertTrue(goApprovals.isEmpty, "AppState.approve must NEVER route a Swift-native key to approveWithKey")
        XCTAssertTrue(swiftApprovals.isEmpty)
        XCTAssertEqual(state.pendingRequests.count, 1)
    }

    @MainActor
    func testAppStateMultiMacSelectionAndDeepLinkResolution() async throws {
        let bridge = InMemoryCoreBridge()
        let vault = InMemoryKeyVault()
        let backendStore = InMemoryKeyBackendStore()
        let signer = SwiftNativeSigner(preferSecureEnclave: false)
        let state = AppState(
            core: bridge,
            vault: vault,
            backendStore: backendStore,
            nativeSigner: signer
        )

        await state.generateKey(algorithm: .p384, label: "Primary P-384")
        let p384Key = try XCTUnwrap(state.keys.first)

        // Pair two Macs: Studio (mac-1) and Mini (mac-2).
        await state.pair(
            uriString: "pocketsigner://pair?v=1&addr=nodekey:mac1&token=\(validToken)&name=Studio",
            deviceName: "iPhone"
        )
        await state.pair(
            uriString: "pocketsigner://pair?v=1&addr=nodekey:mac2&token=\(validToken)&name=Mini",
            deviceName: "iPhone"
        )
        XCTAssertEqual(state.hosts.count, 2)
        let mac1 = state.hosts[0]
        let mac2 = state.hosts[1]

        let req1 = makePending(reqID: "req-mac1", key: p384Key, kind: "ssh_userauth", title: "Studio login", highRisk: false)
        let req2 = makePending(reqID: "req-mac2", key: p384Key, kind: "ssh_userauth", title: "Mini login", highRisk: false)
        await bridge.setPending([req1], for: mac1.id)
        await bridge.setPending([req2], for: mac2.id)

        // Select mac1 via selectHost -> loads only mac1's pending request.
        await state.selectHost(mac1.id)
        XCTAssertEqual(state.selectedHostID, mac1.id)
        XCTAssertEqual(state.pendingRequests.map(\.id), ["req-mac1"])

        // Switch to mac2 when mac2 has no pending requests -> stale mac1 items are cleared.
        await bridge.setPending([], for: mac2.id)
        await state.selectHost(mac2.id)
        XCTAssertEqual(state.selectedHostID, mac2.id)
        XCTAssertTrue(state.pendingRequests.isEmpty, "Switching hosts must clear stale pending requests from previous host")

        // Restore req2 on mac2, keep mac1 selected, then open deep link for req-mac2.
        await bridge.setPending([req2], for: mac2.id)
        await state.selectHost(mac1.id)
        XCTAssertEqual(state.selectedHostID, mac1.id)
        XCTAssertEqual(state.pendingRequests.map(\.id), ["req-mac1"])

        let deepLinkURL = try XCTUnwrap(URL(string: "pocketsigner://approve?req=req-mac2"))
        await state.handleDeepLink(url: deepLinkURL)
        XCTAssertEqual(state.selectedTab, .approve)
        XCTAssertEqual(state.selectedHostID, mac2.id, "Deep link must switch to the host owning the requested challenge")
        XCTAssertEqual(state.highlightedRequestID, "req-mac2")
        XCTAssertEqual(state.pendingRequests.map(\.id), ["req-mac2"])

        // Even if selectedHostID changes before approve runs, approving req2 must target mac2 (its originating host).
        state.selectedHostID = mac1.id
        await state.approve(pending: req2)
        XCTAssertNil(state.lastError)
        let approvedHost = await bridge.approvedHostByRequestID["req-mac2"]
        XCTAssertEqual(approvedHost, mac2.id, "approve(pending:) must target the host that issued the challenge")

        // Deleting a key must sync BOTH paired hosts.
        await bridge.resetSyncLog()
        await state.deleteKey(p384Key)
        XCTAssertNil(state.lastError)
        let syncedHosts = await bridge.syncedHostIDs
        XCTAssertEqual(Set(syncedHosts), Set([mac1.id, mac2.id]), "deleteKey must sync all paired hosts")
    }

    func testPublicKeyAuthorizedKeyLineAndModelRoundTrips() throws {
        let blob = Data([0x00, 0x00, 0x00, 0x04, 0x74, 0x65, 0x73, 0x74])
        let info = PublicKeyInfo(
            id: "k-1",
            label: "iPhone Primary",
            algorithm: KeyAlgorithm.mldsa87P384.rawValue,
            publicKeyBlob: blob,
            fingerprint: "SHA256:testfp"
        )
        XCTAssertEqual(
            info.authorizedKeyLine,
            "ssh-mldsa87-p384 \(blob.base64EncodedString()) iPhone Primary"
        )

        let req = RegisterRawKeyRequest(
            algorithm: KeyAlgorithm.mldsa87P384.rawValue,
            label: "PQ Key",
            ecdsaSEC1B64: "BA==",
            mldsa87PKB64: "AQ=="
        )
        let encoded = try PocketSignerJSON.makeEncoder().encode(req)
        let jsonStr = try XCTUnwrap(String(data: encoded, encoding: .utf8))
        XCTAssertTrue(jsonStr.contains("\"ecdsa_sec1_b64\""))
        XCTAssertTrue(jsonStr.contains("\"mldsa87_pk_b64\""))
        let decoded = try PocketSignerJSON.makeDecoder().decode(RegisterRawKeyRequest.self, from: encoded)
        XCTAssertEqual(decoded, req)
    }

    // MARK: - Approval History Store & Retention Tests

    func testInMemoryHistoryStoreRingBufferCapAndTimeExpiry() throws {
        let store = InMemoryHistoryStore()
        XCTAssertEqual(store.loadRetention(), .days7)
        let base = Date(timeIntervalSince1970: 1_700_000_000)

        // Record 55 entries spaced 1 minute apart; cap must remain 50 newest-first.
        var latest: [ApprovalHistoryEntry] = []
        for i in 0..<55 {
            let ts = base.addingTimeInterval(TimeInterval(i * 60))
            let entry = ApprovalHistoryEntry(
                id: "req-\(i)",
                timestamp: ts,
                decision: i % 2 == 0 ? .approved : .rejected,
                hostName: "Studio",
                keyLabel: "Work P-384",
                keyFingerprint: "SHA256:fp1",
                kind: "ssh_userauth",
                title: "SSH login #\(i)",
                subtitle: "ecdsa-sha2-nistp384",
                payloadSHA256: "abcdef0123456789",
                highRisk: false,
                certValidBefore: nil
            )
            latest = try store.record(entry, now: ts, retention: .days7)
        }
        XCTAssertEqual(latest.count, 50)
        XCTAssertEqual(latest.first?.id, "req-54")
        XCTAssertEqual(latest.last?.id, "req-5")

        // Advance clock past 24h for older entries (req-5 is at base + 5m, req-54 is at base + 54m).
        let after24hPlus20m = base.addingTimeInterval(TimeInterval(HistoryRetention.hours24.rawValue) + 20 * 60)
        let pruned24h = try store.loadEntries(now: after24hPlus20m, retention: .hours24)
        XCTAssertEqual(pruned24h.first?.id, "req-54")
        XCTAssertEqual(pruned24h.last?.id, "req-20")
        XCTAssertEqual(pruned24h.count, 35)

        // Advance clock past 7 days -> all entries expire.
        let after8Days = base.addingTimeInterval(8 * 86400)
        let prunedAll = try store.loadEntries(now: after8Days, retention: .days7)
        XCTAssertTrue(prunedAll.isEmpty)
    }

    func testFileHistoryStorePermissionsBackupExclusionPruningAndOffClearsDisk() throws {
        let dir = FileManager.default.temporaryDirectory
            .appendingPathComponent("ps-history-test-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: dir) }

        let store = FileHistoryStore(directoryURL: dir)
        XCTAssertEqual(store.loadRetention(), .days7)
        store.saveRetention(.hours24)
        XCTAssertEqual(FileHistoryStore(directoryURL: dir).loadRetention(), .hours24)

        let t0 = Date(timeIntervalSince1970: 1_750_000_000)
        let rawPayloadSecret = "SUPER-SECRET-RAW-TO-SIGN-BYTES"
        let entry1 = ApprovalHistoryEntry(
            id: "req-old",
            timestamp: t0,
            decision: .approved,
            hostName: "Gavin MacBook",
            keyLabel: "Primary P-384",
            keyFingerprint: "SHA256:fp-primary",
            kind: "ssh_userauth",
            title: "SSH login as gavin",
            subtitle: "ecdsa-sha2-nistp384",
            payloadSHA256: "0123456789abcdef0123456789abcdef",
            highRisk: false,
            certValidBefore: nil
        )
        let entry2 = ApprovalHistoryEntry(
            id: "req-new",
            timestamp: t0.addingTimeInterval(3600),
            decision: .rejected,
            hostName: "Gavin MacBook",
            keyLabel: "Primary P-384",
            keyFingerprint: "SHA256:fp-primary",
            kind: "unknown_raw",
            title: "Unknown signing payload",
            subtitle: nil,
            payloadSHA256: "fedcba9876543210fedcba9876543210",
            highRisk: true,
            certValidBefore: nil
        )

        _ = try store.record(entry1, now: t0, retention: .hours24)
        let afterTwo = try store.record(entry2, now: t0.addingTimeInterval(3600), retention: .hours24)
        XCTAssertEqual(afterTwo.map(\.id), ["req-new", "req-old"])

        // Verify backup exclusion on directory, history file, and settings file.
        let dirValues = try dir.resourceValues(forKeys: [.isExcludedFromBackupKey])
        XCTAssertEqual(dirValues.isExcludedFromBackup, true)
        let fileValues = try store.fileURL.resourceValues(forKeys: [.isExcludedFromBackupKey])
        XCTAssertEqual(fileValues.isExcludedFromBackup, true)
        let settingsValues = try store.settingsURL.resourceValues(forKeys: [.isExcludedFromBackupKey])
        XCTAssertEqual(settingsValues.isExcludedFromBackup, true)

        // Verify POSIX 0600 permissions on history and settings files.
        let historyAttrs = try FileManager.default.attributesOfItem(atPath: store.fileURL.path)
        let historyPerm = (historyAttrs[.posixPermissions] as? NSNumber)?.intValue
        XCTAssertEqual(historyPerm, 0o600)
        let settingsAttrs = try FileManager.default.attributesOfItem(atPath: store.settingsURL.path)
        let settingsPerm = (settingsAttrs[.posixPermissions] as? NSNumber)?.intValue
        XCTAssertEqual(settingsPerm, 0o600)

        // Verify file on disk stores ONLY summary metadata (never raw toSign or signatures).
        let rawDisk = try String(contentsOf: store.fileURL, encoding: .utf8)
        XCTAssertFalse(rawDisk.contains(rawPayloadSecret))
        XCTAssertFalse(rawDisk.contains("to_sign"))
        XCTAssertFalse(rawDisk.contains("signature"))
        XCTAssertTrue(rawDisk.contains("SSH login as gavin"))

        // Advance clock so entry1 expires (>24h old) while entry2 remains valid; verify disk file is rewritten.
        let tPrune = t0.addingTimeInterval(TimeInterval(HistoryRetention.hours24.rawValue) + 60)
        let remaining = try store.prune(now: tPrune, retention: .hours24)
        XCTAssertEqual(remaining.map(\.id), ["req-new"])
        let diskAfterPrune = try String(contentsOf: store.fileURL, encoding: .utf8)
        XCTAssertFalse(diskAfterPrune.contains("req-old"), "Expired entry must be removed from disk file")
        XCTAssertTrue(diskAfterPrune.contains("req-new"))

        // Switching retention to .off must immediately remove the history file from disk.
        let afterOff = try store.prune(now: tPrune, retention: .off)
        XCTAssertTrue(afterOff.isEmpty)
        XCTAssertFalse(FileManager.default.fileExists(atPath: store.fileURL.path), "Retention .off must remove history file from disk")

        // Recording while retention == .off must be a no-op and leave no file on disk.
        let recordedWhileOff = try store.record(entry2, now: tPrune, retention: .off)
        XCTAssertTrue(recordedWhileOff.isEmpty)
        XCTAssertFalse(FileManager.default.fileExists(atPath: store.fileURL.path))
    }

    func testFileHistoryStoreRecoversFromCorruptJSONAndLeavesNoTempFiles() throws {
        let dir = FileManager.default.temporaryDirectory
            .appendingPathComponent("ps-history-corrupt-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: dir) }
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)

        let store = FileHistoryStore(directoryURL: dir)
        let t0 = Date(timeIntervalSince1970: 1_755_000_000)

        // 1. Corrupt file on loadEntries recovers cleanly and deletes the corrupt file.
        try Data("{truncated-json".utf8).write(to: store.fileURL)
        let loaded = try store.loadEntries(now: t0, retention: .days7)
        XCTAssertTrue(loaded.isEmpty)
        XCTAssertFalse(FileManager.default.fileExists(atPath: store.fileURL.path))

        // 2. Corrupt file on record recovers cleanly and persists the new entry with 0600 + backup exclusion.
        try Data("not-json-at-all!!!".utf8).write(to: store.fileURL)
        let entry = ApprovalHistoryEntry(
            id: "req-recovered",
            timestamp: t0,
            decision: .approved,
            hostName: "Studio",
            keyLabel: "Work P-384",
            keyFingerprint: "SHA256:fp-rec",
            kind: "ssh_userauth",
            title: "SSH login as gavin",
            subtitle: "ecdsa-sha2-nistp384",
            payloadSHA256: "abcdef0123456789",
            highRisk: false,
            certValidBefore: nil
        )
        let recorded = try store.record(entry, now: t0, retention: .days7)
        XCTAssertEqual(recorded, [entry])

        let reloaded = try store.loadEntries(now: t0, retention: .days7)
        XCTAssertEqual(reloaded, [entry])

        let attrs = try FileManager.default.attributesOfItem(atPath: store.fileURL.path)
        XCTAssertEqual((attrs[.posixPermissions] as? NSNumber)?.intValue, 0o600)
        let dirAttrs = try FileManager.default.attributesOfItem(atPath: dir.path)
        XCTAssertEqual((dirAttrs[.posixPermissions] as? NSNumber)?.intValue, 0o700)
        let fileValues = try store.fileURL.resourceValues(forKeys: [.isExcludedFromBackupKey])
        XCTAssertEqual(fileValues.isExcludedFromBackup, true)

        // Verify no leftover temp files in directory.
        let contents = try FileManager.default.contentsOfDirectory(atPath: dir.path)
        XCTAssertEqual(contents, [store.fileURL.lastPathComponent])
    }

    @MainActor
    func testAppStateSurfacesHistoryIOErrorsInsteadOfSwallowing() async throws {
        let bridge = InMemoryCoreBridge()
        let vault = InMemoryKeyVault()
        let backendStore = InMemoryKeyBackendStore()
        let signer = SwiftNativeSigner(preferSecureEnclave: false)
        let failingStore = FailingHistoryStore()
        let state = AppState(
            core: bridge,
            vault: vault,
            backendStore: backendStore,
            nativeSigner: signer,
            historyStore: failingStore
        )

        // bootstrap() must surface history load I/O error via lastError.
        await state.bootstrap()
        XCTAssertNotNil(state.lastError)

        await state.generateKey(algorithm: .p384, label: "Primary P-384")
        let key = try XCTUnwrap(state.keys.first)
        await state.pair(
            uriString: "pocketsigner://pair?v=1&addr=nodekey:mac1&token=\(validToken)&name=Studio",
            deviceName: "iPhone"
        )
        let pending = makePending(
            reqID: "req-io-err",
            key: key,
            kind: "ssh_userauth",
            title: "SSH login as gavin",
            highRisk: false
        )
        await bridge.setPending([pending])
        await state.refreshPending(waitSeconds: 0)
        XCTAssertNotNil(state.lastError, "refreshPending must surface history load I/O error")

        // approve() must surface history write I/O error instead of silently swallowing it.
        await state.approve(pending: pending)
        XCTAssertTrue(state.pendingRequests.isEmpty, "Approval itself still completes")
        XCTAssertNotNil(state.lastError, "approve must surface history record I/O error")
    }

    func testCertValidBeforeExtractionForBothFieldFormats() {
        let summaryValidBefore = PayloadSummary(
            kind: "ssh_certificate",
            title: "Sign allmyram day key certificate",
            subtitle: "allmyram day key",
            highRisk: false,
            warnings: nil,
            fields: [
                PayloadField(label: "Valid after", value: "2026-12-31T08:00:00Z"),
                PayloadField(label: "Valid before", value: "2026-12-31T20:00:00Z"),
            ],
            payloadSHA256: "aaaa",
            payloadBytes: 200
        )
        let parsed1 = ApprovalHistoryEntry.extractCertValidBefore(from: summaryValidBefore)
        XCTAssertNotNil(parsed1)
        XCTAssertEqual(parsed1?.timeIntervalSince1970, ISO8601DateFormatter().date(from: "2026-12-31T20:00:00Z")?.timeIntervalSince1970)

        let summaryValidRange = PayloadSummary(
            kind: "ssh_certificate",
            title: "Sign SSH user certificate",
            subtitle: "daily",
            highRisk: false,
            warnings: nil,
            fields: [
                PayloadField(label: "Valid", value: "2026-12-31T08:00:00Z -> 2026-12-31T22:30:00Z"),
            ],
            payloadSHA256: "bbbb",
            payloadBytes: 200
        )
        let parsed2 = ApprovalHistoryEntry.extractCertValidBefore(from: summaryValidRange)
        XCTAssertNotNil(parsed2)
        XCTAssertEqual(parsed2?.timeIntervalSince1970, ISO8601DateFormatter().date(from: "2026-12-31T22:30:00Z")?.timeIntervalSince1970)

        let nonCert = PayloadSummary(
            kind: "ssh_userauth",
            title: "SSH login as gavin",
            subtitle: nil,
            highRisk: false,
            warnings: nil,
            fields: [PayloadField(label: "Valid before", value: "2026-12-31T20:00:00Z")],
            payloadSHA256: "cccc",
            payloadBytes: 100
        )
        XCTAssertNil(ApprovalHistoryEntry.extractCertValidBefore(from: nonCert))
    }

    @MainActor
    func testAppStateRecordsHistoryPrunesOnClockAdvanceAndClearsOnRetentionOff() async throws {
        let dir = FileManager.default.temporaryDirectory
            .appendingPathComponent("ps-appstate-history-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: dir) }

        let clock = MutableClock(Date(timeIntervalSince1970: 1_760_000_000))
        let historyStore = FileHistoryStore(directoryURL: dir)
        let bridge = InMemoryCoreBridge()
        let vault = InMemoryKeyVault()
        let backendStore = InMemoryKeyBackendStore()
        let signer = SwiftNativeSigner(preferSecureEnclave: false)
        let state = AppState(
            core: bridge,
            vault: vault,
            backendStore: backendStore,
            nativeSigner: signer,
            historyStore: historyStore,
            now: { clock.now }
        )

        await state.generateKey(algorithm: .p384, label: "Daily CA")
        let key = try XCTUnwrap(state.keys.first)
        await state.pair(
            uriString: "pocketsigner://pair?v=1&addr=nodekey:mac1&token=\(validToken)&name=Studio",
            deviceName: "iPhone"
        )

        let certSummary = PayloadSummary(
            kind: "ssh_certificate",
            title: "Sign allmyram day key certificate",
            subtitle: "allmyram day key",
            highRisk: false,
            warnings: nil,
            fields: [
                PayloadField(label: "Valid after", value: "2026-12-31T08:00:00Z"),
                PayloadField(label: "Valid before", value: "2026-12-31T20:00:00Z"),
            ],
            payloadSHA256: "0123456789abcdef",
            payloadBytes: 180
        )
        let certChallenge = SignChallenge(
            requestID: "req-cert-1",
            keyFingerprint: key.fingerprint,
            algorithm: key.algorithm,
            flags: 0,
            toSign: Data("raw-cert-bytes-never-saved".utf8),
            createdAt: clock.now,
            expiresAt: clock.now.addingTimeInterval(90),
            clientHint: "pocket-signer cert mint"
        )
        let certPending = PendingView(
            challenge: certChallenge,
            summary: certSummary,
            keyLabel: key.label,
            keyID: key.id
        )
        let rejectPending = makePending(
            reqID: "req-rej-1",
            key: key,
            kind: "unknown_raw",
            title: "Unknown signing payload",
            highRisk: true
        )

        await bridge.setPending([certPending, rejectPending])
        await state.refreshPending(waitSeconds: 0)

        await state.approve(pending: certPending)
        XCTAssertNil(state.lastError)
        XCTAssertEqual(state.history.count, 1)
        XCTAssertEqual(state.history[0].id, "req-cert-1")
        XCTAssertEqual(state.history[0].decision, .approved)
        XCTAssertEqual(state.history[0].hostName, "Studio")
        XCTAssertEqual(state.history[0].keyLabel, "Daily CA")
        XCTAssertNotNil(state.history[0].certValidBefore)

        clock.advance(by: 120)
        await state.reject(pending: rejectPending, reason: "Denied")
        XCTAssertNil(state.lastError)
        XCTAssertEqual(state.history.map(\.id), ["req-rej-1", "req-cert-1"])
        XCTAssertEqual(state.history[0].decision, .rejected)
        XCTAssertTrue(state.history[0].highRisk)

        // Ensure raw toSign bytes were never written to history.json.
        let diskRaw = try String(contentsOf: historyStore.fileURL, encoding: .utf8)
        XCTAssertFalse(diskRaw.contains("raw-cert-bytes-never-saved"))

        // Advance clock past 7 days -> refreshPending prunes expired history.
        clock.advance(by: 8 * 86400)
        await state.refreshPending(waitSeconds: 0)
        XCTAssertTrue(state.history.isEmpty)

        // Record a fresh entry, verify fresh AppState.bootstrap() loads it, then clearHistory() removes it from disk.
        let freshPending = makePending(
            reqID: "req-fresh",
            key: key,
            kind: "ssh_userauth",
            title: "SSH login as gavin",
            highRisk: false
        )
        await bridge.setPending([freshPending])
        await state.refreshPending(waitSeconds: 0)
        await state.approve(pending: freshPending)
        XCTAssertEqual(state.history.count, 1)
        XCTAssertTrue(FileManager.default.fileExists(atPath: historyStore.fileURL.path))

        let reloadedState = AppState(
            core: bridge,
            vault: vault,
            backendStore: backendStore,
            nativeSigner: signer,
            historyStore: historyStore,
            now: { clock.now }
        )
        await reloadedState.bootstrap()
        XCTAssertEqual(reloadedState.history.map(\.id), ["req-fresh"])

        reloadedState.clearHistory()
        XCTAssertTrue(reloadedState.history.isEmpty)
        XCTAssertFalse(FileManager.default.fileExists(atPath: historyStore.fileURL.path))

        // Record again, then switch retention to .off -> clears memory & disk file.
        let secondFresh = makePending(
            reqID: "req-fresh-2",
            key: key,
            kind: "ssh_userauth",
            title: "SSH login as gavin",
            highRisk: false
        )
        await bridge.setPending([secondFresh])
        await state.refreshPending(waitSeconds: 0)
        await state.approve(pending: secondFresh)
        XCTAssertEqual(state.history.count, 1)
        XCTAssertTrue(FileManager.default.fileExists(atPath: historyStore.fileURL.path))

        state.setHistoryRetention(.off)
        XCTAssertEqual(state.historyRetention, .off)
        XCTAssertTrue(state.history.isEmpty)
        XCTAssertFalse(FileManager.default.fileExists(atPath: historyStore.fileURL.path))
    }

    // MARK: - AppState Key Rename Tests

    @MainActor
    func testAppStateRenameKeyUpdatesLabelSyncsPairedMacsAndRejectsInvalidLabels() async throws {
        let bridge = InMemoryCoreBridge()
        let vault = InMemoryKeyVault()
        let backendStore = InMemoryKeyBackendStore()
        let signer = SwiftNativeSigner(preferSecureEnclave: false)
        let state = AppState(
            core: bridge,
            vault: vault,
            backendStore: backendStore,
            nativeSigner: signer
        )

        await state.generateKey(algorithm: .p384, label: "Old Key Name")
        let key = try XCTUnwrap(state.keys.first)

        await state.pair(
            uriString: "pocketsigner://pair?v=1&addr=nodekey:mac1&token=\(validToken)&name=Studio",
            deviceName: "iPhone"
        )
        await state.pair(
            uriString: "pocketsigner://pair?v=1&addr=nodekey:mac2&token=\(validToken)&name=Mini",
            deviceName: "iPhone"
        )
        let mac1 = state.hosts[0]
        let mac2 = state.hosts[1]

        // Reject empty and CR/LF labels without hitting bridge or syncing hosts.
        await bridge.resetSyncLog()
        for bad in ["", "   ", "bad\nline", "bad\rline", "bad\r\nline"] {
            await state.renameKey(key, to: bad)
            XCTAssertNotNil(state.lastError, "Expected error for invalid label \(bad.debugDescription)")
            XCTAssertEqual(state.keys.first?.label, "Old Key Name")
        }
        let syncedAfterBad = await bridge.syncedHostIDs
        XCTAssertTrue(syncedAfterBad.isEmpty)

        // Valid rename trims whitespace, updates keys, and syncs all paired hosts.
        await state.renameKey(key, to: "  Production Work Key  ")
        XCTAssertNil(state.lastError)
        XCTAssertEqual(state.keys.first?.label, "Production Work Key")
        XCTAssertEqual(state.keys.first?.id, key.id)
        XCTAssertEqual(state.keys.first?.fingerprint, key.fingerprint)

        let syncedAfterRename = await bridge.syncedHostIDs
        XCTAssertEqual(Set(syncedAfterRename), Set([mac1.id, mac2.id]), "renameKey must sync all paired hosts")
    }

    func testPairedHostDecodesSyncedKeyCountAndLegacyJSONWithoutSyncMetadata() throws {
        let decoder = PocketSignerJSON.makeDecoder()
        let withSyncJSON = """
        {
          "id": "host-1",
          "name": "Gavin Workstation",
          "signing_addr": "tcpGFw...",
          "paired_at": "2026-12-31T18:35:15.123456Z",
          "synced_key_count": 3,
          "last_synced_at": "2026-12-31T18:36:22.987654Z"
        }
        """
        let host = try decoder.decode(PairedHost.self, from: Data(withSyncJSON.utf8))
        XCTAssertEqual(host.syncedKeyCount, 3)
        XCTAssertNotNil(host.lastSyncedAt)

        let legacyJSON = """
        {
          "id": "host-legacy",
          "name": "Older Host",
          "signing_addr": "tcpGFw...",
          "paired_at": "2026-12-31T17:00:00Z"
        }
        """
        let legacy = try decoder.decode(PairedHost.self, from: Data(legacyJSON.utf8))
        XCTAssertNil(legacy.syncedKeyCount)
        XCTAssertNil(legacy.lastSyncedAt)
    }

    @MainActor
    func testAppStateRefreshesHostSyncedKeyCountOnPairSyncGenerateAndDelete() async throws {
        let bridge = InMemoryCoreBridge()
        let vault = InMemoryKeyVault()
        let backendStore = InMemoryKeyBackendStore()
        let signer = SwiftNativeSigner(preferSecureEnclave: false)
        let state = AppState(
            core: bridge,
            vault: vault,
            backendStore: backendStore,
            nativeSigner: signer
        )

        await state.generateKey(algorithm: .p384, label: "Key One")
        await state.pair(
            uriString: "pocketsigner://pair?v=1&addr=nodekey:host1&token=\(validToken)&name=GavinMBP",
            deviceName: "iPhone"
        )
        XCTAssertEqual(state.hosts.first?.syncedKeyCount, 1)
        XCTAssertNotNil(state.hosts.first?.lastSyncedAt)

        // Generating a second key auto-syncs and updates hosts.syncedKeyCount to 2.
        await state.generateKey(algorithm: .mldsa87P384, label: "Key Two")
        XCTAssertEqual(state.hosts.first?.syncedKeyCount, 2)

        // Deleting a key auto-syncs and updates hosts.syncedKeyCount back to 1.
        let secondKey = try XCTUnwrap(state.keys.last)
        await state.deleteKey(secondKey)
        XCTAssertEqual(state.hosts.first?.syncedKeyCount, 1)

        // Explicit syncKeys refreshes hosts from core.
        let hostID = try XCTUnwrap(state.hosts.first?.id)
        await state.syncKeys(hostID: hostID)
        XCTAssertEqual(state.hosts.first?.syncedKeyCount, 1)
        XCTAssertNotNil(state.hosts.first?.lastSyncedAt)
    }

    func testPayloadSummaryDisplayFieldsOmitsDuplicateUnknownRawDigestFields() {
        let hash = "5b2f2e9f4d43debcac17827fc3daeb6b9dbaf7f162d1cb8765e50b8927269167"
        let unknown = PayloadSummary(
            kind: "unknown_raw",
            title: "Unknown signing payload",
            subtitle: nil,
            highRisk: true,
            warnings: ["Unrecognized signing payload"],
            fields: [
                PayloadField(label: "Size", value: "33 bytes"),
                PayloadField(label: "SHA-256", value: hash),
                PayloadField(label: "Signing key algorithm", value: "ssh-mldsa87-p384"),
                PayloadField(label: "Signing key fingerprint", value: "SHA256:abc"),
            ],
            payloadSHA256: hash,
            payloadBytes: 33
        )
        XCTAssertEqual(
            unknown.displayFields.map(\.label),
            ["Signing key algorithm", "Signing key fingerprint"],
            "unknown_raw displayFields must omit Size and SHA-256 already shown in the card footer"
        )

        // Non-unknown summaries preserve all fields unchanged.
        let sshsig = PayloadSummary(
            kind: "ssh_sig",
            title: "Sign git commit/tag (SSHSIG)",
            subtitle: "git",
            highRisk: false,
            warnings: nil,
            fields: [
                PayloadField(label: "Namespace", value: "git"),
                PayloadField(label: "SHA-256", value: hash),
            ],
            payloadSHA256: hash,
            payloadBytes: 95
        )
        XCTAssertEqual(sshsig.displayFields, sshsig.fields)
    }

    private func makePending(
        reqID: String,
        key: PublicKeyInfo,
        kind: String,
        title: String,
        highRisk: Bool
    ) -> PendingView {
        let challenge = SignChallenge(
            requestID: reqID,
            keyFingerprint: key.fingerprint,
            algorithm: key.algorithm,
            flags: 0,
            toSign: Data("payload-\(reqID)".utf8),
            createdAt: Date(),
            expiresAt: Date().addingTimeInterval(90),
            clientHint: "ssh example-host"
        )
        let summary = PayloadSummary(
            kind: kind,
            title: title,
            subtitle: key.algorithm,
            highRisk: highRisk,
            warnings: highRisk ? ["High risk operation"] : nil,
            fields: [PayloadField(label: "Key fingerprint", value: key.fingerprint)],
            payloadSHA256: "deadbeef",
            payloadBytes: challenge.toSign.count
        )
        return PendingView(
            challenge: challenge,
            summary: summary,
            keyLabel: key.label,
            keyID: key.id
        )
    }
}

final class ZeroizedFlag: @unchecked Sendable {
    private let lock = NSLock()
    private var _value = false

    func record(_ v: Bool) {
        lock.lock()
        _value = v
        lock.unlock()
    }

    var value: Bool {
        lock.lock()
        defer { lock.unlock() }
        return _value
    }
}

final class MutableClock: @unchecked Sendable {
    private let lock = NSLock()
    private var _now: Date

    init(_ initial: Date) {
        self._now = initial
    }

    var now: Date {
        lock.lock()
        defer { lock.unlock() }
        return _now
    }

    func advance(by seconds: TimeInterval) {
        lock.lock()
        _now = _now.addingTimeInterval(seconds)
        lock.unlock()
    }
}

final class FailingHistoryStore: HistoryStoreProtocol, @unchecked Sendable {
    private let ioError = NSError(
        domain: NSPOSIXErrorDomain,
        code: Int(EACCES),
        userInfo: [NSLocalizedDescriptionKey: "Simulated disk I/O permission error"]
    )

    func loadEntries(now: Date, retention: HistoryRetention) throws -> [ApprovalHistoryEntry] {
        throw ioError
    }

    func record(_ entry: ApprovalHistoryEntry, now: Date, retention: HistoryRetention) throws -> [ApprovalHistoryEntry] {
        throw ioError
    }

    func clear() throws {
        throw ioError
    }

    func loadRetention() -> HistoryRetention {
        .days7
    }

    func saveRetention(_ retention: HistoryRetention) {}
}

actor SpyKeyVault: KeyVaultProtocol {
    private var storage: [String: Data] = [:]
    private(set) var loadCount: Int = 0

    func resetCounters() {
        loadCount = 0
    }

    func storeSecret(keyID: String, data: Data) async throws {
        storage[keyID] = Data(data)
    }

    func loadSecret(keyID: String, prompt: String, authContext: AuthContextHandle?) async throws -> Data {
        loadCount += 1
        guard let data = storage[keyID] else {
            throw KeyVaultError.keyNotFound(keyID)
        }
        return Data(data)
    }

    func deleteSecret(keyID: String) async throws {
        if var existing = storage.removeValue(forKey: keyID) {
            zeroize(&existing)
        }
    }
}

// MARK: - Protocol-Conforming In-Memory Core Bridge for AppState Unit Tests

actor InMemoryCoreBridge: PocketSignerCoreProtocol {
    private var keys: [PublicKeyInfo] = []
    private var hosts: [PairedHost] = []
    private var pendingByHost: [String: [PendingView]] = [:]
    private var defaultPending: [PendingView] = []
    private(set) var submittedSwiftSignatures: [String: SwiftSignatureSubmission] = [:]
    private(set) var approvedWithKeyRequests: [String] = []
    private(set) var approvedHostByRequestID: [String: String] = [:]
    private(set) var rejectedRequests: [String: String] = [:]
    private(set) var syncedHostIDs: [String] = []
    private(set) var prepareSwiftSignCalls: Int = 0
    private(set) var lastPrivateEnvelopeWasZeroedByCaller: Bool = false

    func setPending(_ items: [PendingView]) {
        defaultPending = items
        if let firstHost = hosts.first {
            pendingByHost[firstHost.id] = items
        }
    }

    func setPending(_ items: [PendingView], for hostID: String) {
        pendingByHost[hostID] = items
    }

    func resetSyncLog() {
        syncedHostIDs = []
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
        let envelope = Data(repeating: 0xAB, count: 64)
        return GenerateKeyResult(keyInfo: info, privateEnvelopeB64: envelope.base64EncodedString())
    }

    func registerRawPublicKey(_ request: RegisterRawKeyRequest) async throws -> PublicKeyInfo {
        let id = "k-swift-\(keys.count + 1)"
        let info = PublicKeyInfo(
            id: id,
            label: request.label,
            algorithm: request.algorithm,
            publicKeyBlob: Data("pub-\(id)".utf8),
            fingerprint: "SHA256:fp-\(id)"
        )
        keys.append(info)
        return info
    }

    func registerKeyMetadata(_ keyInfo: PublicKeyInfo) async throws {
        keys.append(keyInfo)
    }

    func deleteKeyMetadata(keyID: String) async throws {
        keys.removeAll { $0.id == keyID }
    }

    func renameKey(keyID: String, newLabel: String) async throws -> PublicKeyInfo {
        if newLabel.unicodeScalars.contains(where: { $0 == "\r" || $0 == "\n" }) {
            throw PocketSignerCoreError.bridgeFailure("key label must not contain newline characters")
        }
        let trimmed = newLabel.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else {
            throw PocketSignerCoreError.bridgeFailure("key label must not be empty")
        }
        guard let idx = keys.firstIndex(where: { $0.id == keyID }) else {
            throw PocketSignerCoreError.bridgeFailure("key not found")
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
        pendingByHost[hostID] ?? defaultPending
    }

    func prepareSwiftSign(hostID: String, reqID: String) async throws -> SwiftSignPrep {
        prepareSwiftSignCalls += 1
        let items = pendingByHost[hostID] ?? defaultPending
        guard let item = items.first(where: { $0.challenge.requestID == reqID }) else {
            throw PocketSignerCoreError.bridgeFailure("request not found")
        }
        return SwiftSignPrep(
            requestID: reqID,
            algorithm: item.challenge.algorithm,
            keyID: item.keyID ?? "",
            keyFingerprint: item.challenge.keyFingerprint,
            toSignB64: item.challenge.toSign.base64EncodedString(),
            mPrimeB64: nil,
            mldsaContext: nil
        )
    }

    func approveWithSwiftSignature(hostID: String, reqID: String, submission: SwiftSignatureSubmission) async throws {
        submittedSwiftSignatures[reqID] = submission
        approvedHostByRequestID[reqID] = hostID
        pendingByHost[hostID]?.removeAll { $0.challenge.requestID == reqID }
        defaultPending.removeAll { $0.challenge.requestID == reqID }
    }

    func approveWithKey(hostID: String, reqID: String, keyID: String, privateEnvelope: Data) async throws {
        guard privateEnvelope.contains(where: { $0 != 0 }) else {
            throw PocketSignerCoreError.bridgeFailure("received all-zero envelope")
        }
        approvedWithKeyRequests.append(reqID)
        approvedHostByRequestID[reqID] = hostID
        pendingByHost[hostID]?.removeAll { $0.challenge.requestID == reqID }
        defaultPending.removeAll { $0.challenge.requestID == reqID }
    }

    func markEnvelopeZeroed(_ wasZeroed: Bool) {
        lastPrivateEnvelopeWasZeroedByCaller = wasZeroed
    }

    func reject(hostID: String, reqID: String, reason: String) async throws {
        rejectedRequests[reqID] = reason
        pendingByHost[hostID]?.removeAll { $0.challenge.requestID == reqID }
        defaultPending.removeAll { $0.challenge.requestID == reqID }
    }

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
        guard !passphrase.isEmpty, passphrase.count <= 4096 else {
            throw PocketSignerCoreError.invalidData("passphrase length out of bounds")
        }
        guard salt.count == 16 else {
            throw PocketSignerCoreError.invalidData("salt must be 16 bytes")
        }
        guard time == 3, memoryKiB == 65_536, threads == 4 else {
            throw PocketSignerCoreError.invalidData("unsupported Argon2id profile")
        }
        // Deterministic stand-in for AppState unit tests; codec tests inject Task 1's golden vector directly.
        var combined = Data(capacity: passphrase.count + salt.count)
        combined.append(passphrase)
        combined.append(salt)
        return Data(SHA256.hash(data: combined))
    }
}

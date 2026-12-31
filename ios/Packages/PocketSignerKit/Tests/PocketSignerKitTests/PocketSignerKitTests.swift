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
        XCTAssertEqual(state.macs.count, 1)
        XCTAssertEqual(state.selectedMacID, state.macs.first?.id)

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

        // 9. Delete key
        await state.deleteKey(p384Key)
        XCTAssertNil(state.lastError)
        XCTAssertEqual(state.keys.map(\.id), [compatKey.id])
        XCTAssertNil(state.keyBackends[p384Key.id])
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

// MARK: - Protocol-Conforming In-Memory Core Bridge for AppState Unit Tests

actor InMemoryCoreBridge: PocketSignerCoreProtocol {
    private var keys: [PublicKeyInfo] = []
    private var macs: [PairedMac] = []
    private var pending: [PendingView] = []
    private(set) var submittedSwiftSignatures: [String: SwiftSignatureSubmission] = [:]
    private(set) var approvedWithKeyRequests: [String] = []
    private(set) var rejectedRequests: [String: String] = [:]
    private(set) var lastPrivateEnvelopeWasZeroedByCaller: Bool = false

    func setPending(_ items: [PendingView]) {
        pending = items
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

    func listKeys() async throws -> [PublicKeyInfo] {
        keys
    }

    func pair(uri: String, deviceName: String, apnsToken: String?) async throws -> PairedMac {
        let parsed = try PairingURI.parse(uri)
        let mac = PairedMac(
            id: "mac-\(macs.count + 1)",
            name: parsed.name.isEmpty ? "Mac" : parsed.name,
            signingAddr: parsed.addr,
            pairedAt: Date()
        )
        macs.append(mac)
        return mac
    }

    func listMacs() async throws -> [PairedMac] {
        macs
    }

    func unpairMac(macID: String) async throws {
        macs.removeAll { $0.id == macID }
    }

    func syncKeys(macID: String, apnsToken: String?) async throws {}

    func pollPending(macID: String, waitSeconds: Int) async throws -> [PendingView] {
        pending
    }

    func prepareSwiftSign(macID: String, reqID: String) async throws -> SwiftSignPrep {
        guard let item = pending.first(where: { $0.challenge.requestID == reqID }) else {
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

    func approveWithSwiftSignature(macID: String, reqID: String, submission: SwiftSignatureSubmission) async throws {
        submittedSwiftSignatures[reqID] = submission
        pending.removeAll { $0.challenge.requestID == reqID }
    }

    func approveWithKey(macID: String, reqID: String, keyID: String, privateEnvelope: Data) async throws {
        guard privateEnvelope.contains(where: { $0 != 0 }) else {
            throw PocketSignerCoreError.bridgeFailure("received all-zero envelope")
        }
        approvedWithKeyRequests.append(reqID)
        pending.removeAll { $0.challenge.requestID == reqID }
    }

    func markEnvelopeZeroed(_ wasZeroed: Bool) {
        lastPrivateEnvelopeWasZeroedByCaller = wasZeroed
    }

    func reject(macID: String, reqID: String, reason: String) async throws {
        rejectedRequests[reqID] = reason
        pending.removeAll { $0.challenge.requestID == reqID }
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
}

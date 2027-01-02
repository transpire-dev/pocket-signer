// Copyright 2027 Gavin Carothers
// SPDX-License-Identifier: Apache-2.0

import CryptoKit
import Foundation
import XCTest
@testable import PocketSignerKit

final class PaperRecoveryCodecTests: XCTestCase {
    // Canonical Task 1 golden vector constants from internal/crypto/paper_recovery_vector_test.go.
    private let wantPaperSeedHex = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
    private let goldenPassphrase = "correct horse battery staple"
    private let wantHeader4Hex = "01031004"
    private let wantSalt16Hex = "95f756a130e8dfe2e3c6387db7d3ef81"
    private let wantStretched32Hex = "6bb2085a9ea8a1513fa946f5c54368cfe5030932a663d9fbcc8829f4f86ae299"
    private let wantMLDSA87SeedHex = "1c7fe8931386f6a0254e2e8495d6059eb5bea956c6529b1d564a6e9c4101b5d5"
    private let wantP384ScalarHex = "7de44575f8bab6abe6a62889d62c7d903e0fac779f5180a97a89aca966eac38f22515b115cb3f6e48bcb689c0b399a44"
    private let wantPubKeyCheckHex = "0d1c5317"
    private let wantPSREC1 = "PSREC1QYP3QPQDR3F3WQQPQGPSGPGXQUYQJZSTPSXSURCSZYFPX9Q4ZCT3SXG6RVWP68SLXZ68QW"
    private let wantPubKeyBlobLen = 2717
    private let wantPubBlobSHA256Hex = "0d1c53178d208ffcb39c4456fa5f898ae896683918133a64409d6d1c35549858"
    private let wantFingerprint = "SHA256:DRxTF40gj/yznERW+l+JiuiWaDkYEzpkQJ1tHDVUmFg"

    private let p384OrderHex = "ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973"
    private let p384OrderMinusOneHex = "ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52972"

    // MARK: - BIP-350 Bech32m Vectors

    func testBech32mBIP350ValidVectors() throws {
        let valid = [
            "A1LQFN3A",
            "a1lqfn3a",
            "an83characterlonghumanreadablepartthatcontainsthetheexcludedcharactersbioandnumber11sg7hg6",
            "abcdef1l7aum6echk45nj3s0wdvt2fg8x9yrzpqzd3ryx",
            "11llllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllludsr8",
            "split1checkupstagehandshakeupstreamerranterredcaperredlc445v",
            "?1v759aa",
        ]
        for vec in valid {
            let (hrp, data5) = try Bech32m.decodeFiveBit(vec, allowManualNormalization: false)
            let reencoded = try Bech32m.encodeFiveBit(hrp: hrp, data5: data5)
            XCTAssertEqual(reencoded, vec.uppercased(), "round-trip mismatch for \(vec)")
        }
    }

    func testBech32mBIP350InvalidVectors() {
        let invalid: [(String, String)] = [
            ("hrp_space", "\u{20}1xj0phk"),
            ("hrp_del", "\u{7f}1g6xzxy"),
            ("hrp_high_bit", "\u{80}1vctc34"),
            ("too_long", "an84characterslonghumanreadablepartthatcontainsthetheexcludedcharactersbioandnumber11d6pts4"),
            ("no_separator", "qyrz8wqd2c9m"),
            ("empty_hrp", "1qyrz8wqd2c9m"),
            ("invalid_char_b", "y1b0jsk6g"),
            ("invalid_char_i", "lt1igcx5c0"),
            ("invalid_char_o", "in1muywd"),
            ("bech32_const_lower", "a12uel5l"),
            ("bech32_const_upper", "A12UEL5L"),
            ("mixed_case_short", "A1lqfn3a"),
            ("mixed_case_long", "Abcdef1l7aum6echk45nj3s0wdvt2fg8x9yrzpqzd3ryx"),
            ("bad_checksum", "a1lqfn3p"),
            ("too_short", "a1lqfn3"),
            ("empty", ""),
        ]
        for (name, vec) in invalid {
            XCTAssertThrowsError(
                try Bech32m.decodeFiveBit(vec, allowManualNormalization: false),
                "expected error for \(name)"
            )
        }
    }

    func testBech32mByteEncodeDecodeAndNonZeroPaddingRejected() throws {
        let payload = Data((0..<40).map { UInt8($0) })
        let encoded = try Bech32m.encode(hrp: "psrec", data: payload)
        XCTAssertEqual(encoded, encoded.uppercased())
        XCTAssertTrue(encoded.hasPrefix("PSREC1"))
        let (hrp, decoded) = try Bech32m.decode(encoded, allowManualNormalization: false)
        XCTAssertEqual(hrp, "psrec")
        XCTAssertEqual(decoded, payload)

        // 21-byte payload tests non-zero-length trailing pad bits (168 bits -> 34 5-bit values, 2 zero pad bits).
        let oddPayload = Data((0..<21).map { UInt8($0 ^ 0x5A) })
        let oddEncoded = try Bech32m.encode(hrp: "test", data: oddPayload)
        let (oddHRP, oddDecoded) = try Bech32m.decode(oddEncoded, allowManualNormalization: false)
        XCTAssertEqual(oddHRP, "test")
        XCTAssertEqual(oddDecoded, oddPayload)

        // Non-zero trailing padding bits must be rejected by 5->8 decode.
        let nonZeroPad = "11llllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllludsr8"
        XCTAssertThrowsError(try Bech32m.decode(nonZeroPad, allowManualNormalization: false)) { error in
            XCTAssertEqual(error as? Bech32mError, .invalidPadding)
        }

        // Uppercase HRP rejected by encode.
        XCTAssertThrowsError(try Bech32m.encode(hrp: "PSREC", data: payload))
    }

    func testBech32mSingleCharTypoAndTranspositionRejected() {
        var chars = Array(wantPSREC1)
        // Single-char substitution in body.
        let orig = chars[10]
        chars[10] = (orig == "Q") ? "P" : "Q"
        XCTAssertThrowsError(try Bech32m.decode(String(chars), allowManualNormalization: false)) { error in
            XCTAssertEqual(error as? Bech32mError, .invalidChecksum)
        }

        // Adjacent transposition of two distinct body characters.
        var swapped = Array(wantPSREC1)
        XCTAssertNotEqual(swapped[10], swapped[11])
        swapped.swapAt(10, 11)
        XCTAssertThrowsError(try Bech32m.decode(String(swapped), allowManualNormalization: false)) { error in
            XCTAssertEqual(error as? Bech32mError, .invalidChecksum)
        }
    }

    // MARK: - Strict QR vs Manual Entry Parsing & Profile Validation

    func testStrictQRRejectsWhitespaceHyphensAndMixedCaseWhileManualNormalizes() throws {
        let lowercase = wantPSREC1.lowercased()
        let mixed = "PsReC1" + String(wantPSREC1.dropFirst(6)).lowercased()
        let withSpaces = "PSREC1 " + String(wantPSREC1.dropFirst(6))
        let withHyphens = "PSREC1-" + String(wantPSREC1.dropFirst(6)).prefix(5) + "-" + String(wantPSREC1.dropFirst(11))

        // Strict QR mode rejects whitespace, hyphens, and mixed case.
        for bad in [withSpaces, withHyphens, mixed] {
            XCTAssertThrowsError(
                try PaperRecoveryDerivationEngine.parseEncoded(bad, manualEntry: false),
                "strict QR mode must reject \(bad)"
            )
        }
        // Strict QR mode accepts canonical uppercase (and single-case lowercase per BIP-350).
        let strictParsed = try PaperRecoveryDerivationEngine.parseEncoded(wantPSREC1, manualEntry: false)
        XCTAssertEqual(strictParsed.encodedString, wantPSREC1)
        let strictLower = try PaperRecoveryDerivationEngine.parseEncoded(lowercase, manualEntry: false)
        XCTAssertEqual(strictLower.encodedString, wantPSREC1)

        // Manual entry strips ASCII whitespace/hyphens and normalizes case.
        let messyManual = "  psrec1\n\t" + withHyphens.dropFirst(7).lowercased() + "  \r\n"
        let manualParsed = try PaperRecoveryDerivationEngine.parseEncoded(messyManual, manualEntry: true)
        XCTAssertEqual(manualParsed, strictParsed)

        // Manual entry still rejects non-ASCII whitespace (NBSP) and checksum errors.
        let withNBSP = wantPSREC1.replacingOccurrences(of: "PSREC1", with: "PSREC1\u{00A0}")
        XCTAssertThrowsError(try PaperRecoveryDerivationEngine.parseEncoded(withNBSP, manualEntry: true))

        var typo = Array(wantPSREC1)
        typo[15] = (typo[15] == "Q") ? "P" : "Q"
        let typoWithHyphen = "psrec1-" + String(typo.dropFirst(6)).lowercased()
        XCTAssertThrowsError(try PaperRecoveryDerivationEngine.parseEncoded(typoWithHyphen, manualEntry: true)) { error in
            XCTAssertEqual(error as? PaperRecoveryError, .invalidCodeChecksum)
        }
    }

    func testInvalidChecksumAndOutOfProfileParamsRejectedBeforeKDF() async throws {
        let kdfTracker = KDFCallTracker()

        // Checksum error in manual entry must reject before KDF is ever called.
        var typo = Array(wantPSREC1)
        typo[12] = (typo[12] == "Q") ? "P" : "Q"
        do {
            let payload = try PaperRecoveryDerivationEngine.parseEncoded(String(typo), manualEntry: true)
            _ = try await PaperRecoveryDerivationEngine().derive(
                from: payload,
                passphrase: goldenPassphrase,
                kdf: kdfTracker.makeKDF(returning: Data(repeating: 0x11, count: 32))
            )
            XCTFail("expected invalidCodeChecksum error")
        } catch let error as PaperRecoveryError {
            XCTAssertEqual(error, .invalidCodeChecksum)
        }
        let callsAfterChecksum = await kdfTracker.callCount
        XCTAssertEqual(callsAfterChecksum, 0)

        // Out-of-profile v1 params rejected both in parseEncoded and in derive before KDF runs.
        let seed = try hexData(wantPaperSeedHex)
        let check = try hexData(wantPubKeyCheckHex)
        let badProfiles: [(String, UInt8, UInt8, UInt8, UInt8)] = [
            ("algorithm", 2, 3, 16, 4),
            ("time", 1, 4, 16, 4),
            ("memLog2KiB", 1, 3, 17, 4),
            ("threads", 1, 3, 16, 8),
        ]
        let engine = PaperRecoveryDerivationEngine()
        for (label, algo, time, memLog2, threads) in badProfiles {
            var raw = Data([algo, time, memLog2, threads])
            raw.append(check)
            raw.append(seed)
            let encoded = try Bech32m.encode(hrp: "psrec", data: raw)
            XCTAssertThrowsError(
                try PaperRecoveryDerivationEngine.parseEncoded(encoded, manualEntry: false),
                "parseEncoded should reject out-of-profile \(label)"
            ) { error in
                guard case .unsupportedFormat = error as? PaperRecoveryError else {
                    return XCTFail("expected .unsupportedFormat for \(label), got \(error)")
                }
            }

            XCTAssertThrowsError(
                try PaperRecoveryPayload(
                    algorithm: algo,
                    argon2Time: time,
                    argon2MemLog2KiB: memLog2,
                    argon2Threads: threads,
                    pubkeyCheck: check,
                    paperSeed: seed
                ),
                "PaperRecoveryPayload.init should reject out-of-profile \(label)"
            ) { error in
                guard case .unsupportedFormat = error as? PaperRecoveryError else {
                    return XCTFail("expected .unsupportedFormat for \(label), got \(error)")
                }
            }

            let directPayload = PaperRecoveryPayload(
                algorithm: algo,
                argon2Time: time,
                argon2MemLog2KiB: memLog2,
                argon2Threads: threads,
                pubkeyCheck: check,
                paperSeed: seed,
                encodedString: encoded
            )
            do {
                _ = try await engine.derive(
                    from: directPayload,
                    passphrase: goldenPassphrase,
                    kdf: kdfTracker.makeKDF(returning: Data(repeating: 0x22, count: 32))
                )
                XCTFail("derive should reject out-of-profile \(label)")
            } catch let error as PaperRecoveryError {
                guard case .unsupportedFormat = error else {
                    return XCTFail("expected .unsupportedFormat for \(label), got \(error)")
                }
            }
        }

        // Wrong HRP and wrong payload length rejected.
        let wrongHRPEncoded = try Bech32m.encode(hrp: "other", data: Data(repeating: 0x01, count: 40))
        XCTAssertThrowsError(try PaperRecoveryDerivationEngine.parseEncoded(wrongHRPEncoded, manualEntry: false)) { error in
            guard case .unsupportedFormat = error as? PaperRecoveryError else {
                return XCTFail("expected .unsupportedFormat for wrong HRP, got \(error)")
            }
        }
        let wrongLenEncoded = try Bech32m.encode(hrp: "psrec", data: Data(repeating: 0x01, count: 39))
        XCTAssertThrowsError(try PaperRecoveryDerivationEngine.parseEncoded(wrongLenEncoded, manualEntry: false)) { error in
            guard case .unsupportedFormat = error as? PaperRecoveryError else {
                return XCTFail("expected .unsupportedFormat for wrong length, got \(error)")
            }
        }

        let callsAfterProfiles = await kdfTracker.callCount
        XCTAssertEqual(callsAfterProfiles, 0)
    }

    func testManualEntryInvalidCharacterReportsReadableMessageWithoutKDF() async throws {
        let kdfTracker = KDFCallTracker()
        let baseBody = Array(wantPSREC1.dropFirst(6))

        for badChar in [Character("O"), Character("B"), Character("I")] {
            var mutated = baseBody
            mutated[4] = badChar
            let candidate = "PSREC1-" + String(mutated)
            do {
                let payload = try PaperRecoveryDerivationEngine.parseEncoded(candidate, manualEntry: true)
                _ = try await PaperRecoveryDerivationEngine().derive(
                    from: payload,
                    passphrase: goldenPassphrase,
                    kdf: kdfTracker.makeKDF(returning: Data(repeating: 0x33, count: 32))
                )
                XCTFail("Expected unsupportedFormat for excluded character '\(badChar)'")
            } catch let error as PaperRecoveryError {
                guard case .unsupportedFormat(let detail) = error else {
                    return XCTFail("Expected .unsupportedFormat for '\(badChar)', got \(error)")
                }
                XCTAssertTrue(
                    detail.contains("'\(badChar)'") && detail.contains("1, B, I, and O"),
                    "Expected clear character guidance for '\(badChar)', got: \(detail)"
                )
            }
        }

        // Strict QR mode also formats printable ASCII characters rather than raw hex bytes.
        var strictMutated = Array(wantPSREC1.lowercased().dropFirst(6))
        strictMutated[4] = "b"
        let strictCandidate = "psrec1" + String(strictMutated)
        XCTAssertThrowsError(try PaperRecoveryDerivationEngine.parseEncoded(strictCandidate, manualEntry: false)) { error in
            guard case .unsupportedFormat(let detail) = error as? PaperRecoveryError else {
                return XCTFail("Expected .unsupportedFormat, got \(error)")
            }
            XCTAssertTrue(detail.contains("'b'"), "Expected readable char 'b', got: \(detail)")
            XCTAssertFalse(detail.contains("0x62"), "Must not expose raw hex byte: \(detail)")
        }

        let calls = await kdfTracker.callCount
        XCTAssertEqual(calls, 0)
    }

    // MARK: - Review Focus #1: Passphrase Normalization & Whitespace Preservation

    func testPassphraseNormalizationNFCAndPreservesWhitespace() {
        let padded = PaperRecoveryDerivationEngine.normalizePassphrase("  padded  ")
        let trimmed = PaperRecoveryDerivationEngine.normalizePassphrase("padded")
        XCTAssertEqual(padded, Data("  padded  ".utf8))
        XCTAssertNotEqual(padded, trimmed)

        let nfd = PaperRecoveryDerivationEngine.normalizePassphrase("cafe\u{0301}")
        let nfc = PaperRecoveryDerivationEngine.normalizePassphrase("caf\u{00E9}")
        XCTAssertEqual(nfd, nfc)
        XCTAssertEqual(nfc, Data("caf\u{00E9}".utf8))
    }

    // MARK: - P-384 Counter Rejection Boundaries

    func testP384ScalarCounterRejectionBoundaries() throws {
        let prk = SymmetricKey(data: Data(repeating: 0x42, count: 32))
        let zero48 = Data(repeating: 0x00, count: 48)
        let one48 = Data(repeating: 0x00, count: 47) + Data([0x01])
        let order48 = try hexData(p384OrderHex)
        let orderMinusOne48 = try hexData(p384OrderMinusOneHex)
        let leadingZero48 = Data([0x00]) + Data((1..<48).map { UInt8($0) })

        // Rejects 0 and n_P384, accepts 1 on counter 2.
        let scalarOne = try PaperRecoveryDerivationEngine.deriveP384Scalar(prk: prk) { counter in
            switch counter {
            case 0: return zero48
            case 1: return order48
            default: return one48
            }
        }
        XCTAssertEqual(scalarOne, one48)
        XCTAssertEqual(scalarOne.count, 48)

        // Accepts n_P384 - 1.
        let scalarMax = try PaperRecoveryDerivationEngine.deriveP384Scalar(prk: prk) { counter in
            counter == 0 ? order48 : orderMinusOne48
        }
        XCTAssertEqual(scalarMax, orderMinusOne48)
        XCTAssertEqual(scalarMax.count, 48)

        // Preserves leading zero byte so length stays 48 bytes.
        let scalarLeadingZero = try PaperRecoveryDerivationEngine.deriveP384Scalar(prk: prk) { _ in
            leadingZero48
        }
        XCTAssertEqual(scalarLeadingZero, leadingZero48)
        XCTAssertEqual(scalarLeadingZero.count, 48)
        XCTAssertEqual(scalarLeadingZero.first, 0x00)

        // Exhausting all 256 counters throws .scalarDerivationExhausted.
        XCTAssertThrowsError(
            try PaperRecoveryDerivationEngine.deriveP384Scalar(prk: prk) { counter in
                counter % 2 == 0 ? zero48 : order48
            }
        ) { error in
            XCTAssertEqual(error as? PaperRecoveryError, .scalarDerivationExhausted)
        }
    }

    // MARK: - Canonical Task 1 Golden Vector

    func testPSREC1GoldenVectorAndWrongPassphraseRejection() async throws {
        guard #available(iOS 26.0, macOS 26.0, *) else {
            throw XCTSkip("Requires macOS 26+ / iOS 26+ CryptoKit MLDSA87")
        }

        let wantPaperSeed = try hexData(wantPaperSeedHex)
        let wantHeader4 = try hexData(wantHeader4Hex)
        let wantSalt16 = try hexData(wantSalt16Hex)
        let wantStretched32 = try hexData(wantStretched32Hex)
        let wantMLDSA87Seed = try hexData(wantMLDSA87SeedHex)
        let wantP384Scalar = try hexData(wantP384ScalarHex)
        let wantPubKeyCheck = try hexData(wantPubKeyCheckHex)
        let wantPubBlobSHA256 = try hexData(wantPubBlobSHA256Hex)
        let expectedPassphraseBytes = Data(goldenPassphrase.utf8)

        let payload = try PaperRecoveryDerivationEngine.parseEncoded(wantPSREC1, manualEntry: false)
        XCTAssertEqual(payload.algorithm, 1)
        XCTAssertEqual(payload.argon2Time, 3)
        XCTAssertEqual(payload.argon2MemLog2KiB, 16)
        XCTAssertEqual(payload.argon2Threads, 4)
        XCTAssertEqual(payload.header4, wantHeader4)
        XCTAssertEqual(payload.pubkeyCheck, wantPubKeyCheck)
        XCTAssertEqual(payload.paperSeed, wantPaperSeed)
        XCTAssertEqual(payload.encodedString, wantPSREC1)
        XCTAssertEqual(payload.encodedString.count, 76)

        // Check fallback row grouping: 4, 4, 4, 2 groups of 5 chars with no 1/B/I/O.
        let rows = payload.formattedFallbackRows
        XCTAssertEqual(rows.count, 4)
        XCTAssertEqual(rows.map { $0.split(separator: " ").count }, [4, 4, 4, 2])
        let rejoinedBody = rows.joined().replacingOccurrences(of: " ", with: "")
        XCTAssertEqual("PSREC1" + rejoinedBody, wantPSREC1)
        for ch in ["1", "B", "I", "O"] {
            XCTAssertFalse(rejoinedBody.contains(ch), "fallback rows must not contain \(ch)")
        }

        let engine = PaperRecoveryDerivationEngine()
        var derived = try await engine.derive(from: payload, passphrase: goldenPassphrase) { pw, salt, time, memKiB, threads in
            XCTAssertEqual(pw, expectedPassphraseBytes)
            XCTAssertEqual(salt, wantSalt16)
            XCTAssertEqual(time, 3)
            XCTAssertEqual(memKiB, 65_536)
            XCTAssertEqual(threads, 4)
            return wantStretched32
        }

        XCTAssertEqual(derived.mldsa87Seed, wantMLDSA87Seed)
        XCTAssertEqual(derived.p384Scalar, wantP384Scalar)
        XCTAssertEqual(derived.pubkeyCheck, wantPubKeyCheck)
        XCTAssertEqual(derived.publicKeyBlob.count, wantPubKeyBlobLen)
        XCTAssertEqual(Data(SHA256.hash(data: derived.publicKeyBlob)), wantPubBlobSHA256)
        XCTAssertEqual(derived.fingerprint, wantFingerprint)
        XCTAssertEqual(
            PaperRecoveryDerivationEngine.sshFingerprintSHA256(publicKeyBlob: derived.publicKeyBlob),
            wantFingerprint
        )

        // Verify zeroize overwrites both private buffers.
        derived.zeroize()
        XCTAssertTrue(derived.mldsa87Seed.allSatisfy { $0 == 0 })
        XCTAssertTrue(derived.p384Scalar.allSatisfy { $0 == 0 })

        // Wrong passphrase yields a different stretched key and fails constant-time pubkey_check.
        var mutableWrong = wantStretched32
        mutableWrong[0] ^= 0xFF
        let wrongStretched = mutableWrong
        do {
            _ = try await engine.derive(from: payload, passphrase: "wrong passphrase") { _, salt, _, _, _ in
                XCTAssertEqual(salt, wantSalt16)
                return wrongStretched
            }
            XCTFail("expected passphraseMismatch")
        } catch let error as PaperRecoveryError {
            XCTAssertEqual(error, .passphraseMismatch)
        }

        // Empty passphrase rejected before calling kdf; whitespace-only passphrase is accepted (never trimmed).
        let emptyTracker = KDFCallTracker()
        do {
            _ = try await engine.derive(
                from: payload,
                passphrase: "",
                kdf: emptyTracker.makeKDF(returning: wantStretched32)
            )
            XCTFail("expected invalidPassphrase for empty passphrase")
        } catch let error as PaperRecoveryError {
            guard case .invalidPassphrase = error else {
                return XCTFail("expected .invalidPassphrase, got \(error)")
            }
        }
        let emptyCalls = await emptyTracker.callCount
        XCTAssertEqual(emptyCalls, 0)

        let whitespaceTracker = KDFCallTracker()
        var wsDerived = try await engine.derive(from: payload, passphrase: "   ") { pw, _, _, _, _ in
            XCTAssertEqual(pw, Data("   ".utf8))
            await whitespaceTracker.record()
            return wantStretched32
        }
        defer { wsDerived.zeroize() }
        let wsCalls = await whitespaceTracker.callCount
        XCTAssertEqual(wsCalls, 1)
        XCTAssertEqual(wsDerived.fingerprint, wantFingerprint)
    }

    // MARK: - CreateBackup Validation & Round-Trip

    func testCreateBackupPassphraseValidationAndRoundTrip() async throws {
        guard #available(iOS 26.0, macOS 26.0, *) else {
            throw XCTSkip("Requires macOS 26+ / iOS 26+ CryptoKit MLDSA87")
        }

        let engine = PaperRecoveryDerivationEngine()
        let kdf: @Sendable (Data, Data, UInt32, UInt32, UInt8) async throws -> Data = { pw, salt, _, _, _ in
            Data(SHA256.hash(data: pw + salt))
        }

        // Too short (<12 chars) and whitespace-only (>=12 chars) rejected before KDF.
        let tracker = KDFCallTracker()
        for bad in ["short", "           ", "                "] {
            do {
                _ = try await engine.createBackup(passphrase: bad, kdf: tracker.makeKDF(returning: Data(repeating: 0x01, count: 32)))
                XCTFail("expected invalidPassphrase for \(String(reflecting: bad))")
            } catch let error as PaperRecoveryError {
                guard case .invalidPassphrase = error else {
                    return XCTFail("expected .invalidPassphrase, got \(error)")
                }
            }
        }
        let callCount = await tracker.callCount
        XCTAssertEqual(callCount, 0)

        // Valid backup round-trips cleanly through parseEncoded + derive.
        let passphrase = "  twelve+ chars with spaces  "
        let created = try await engine.createBackup(passphrase: passphrase, kdf: kdf)
        XCTAssertEqual(created.payload.encodedString.count, 76)
        XCTAssertEqual(created.publicKeyBlob.count, wantPubKeyBlobLen)

        let reparsed = try PaperRecoveryDerivationEngine.parseEncoded(created.payload.encodedString, manualEntry: false)
        var recovered = try await engine.derive(from: reparsed, passphrase: passphrase, kdf: kdf)
        defer { recovered.zeroize() }
        XCTAssertEqual(recovered.publicKeyBlob, created.publicKeyBlob)
        XCTAssertEqual(recovered.fingerprint, created.fingerprint)

        // Trimmed version does NOT match because whitespace is preserved verbatim.
        do {
            _ = try await engine.derive(
                from: reparsed,
                passphrase: passphrase.trimmingCharacters(in: .whitespaces),
                kdf: kdf
            )
            XCTFail("trimmed passphrase should fail pubkey_check")
        } catch let error as PaperRecoveryError {
            XCTAssertEqual(error, .passphraseMismatch)
        }
    }

    func testBuildSSHMLDSA87P384PublicKeyBlobRejectsInvalidInputs() {
        let validMLDSA = Data(repeating: 0x11, count: 2592)
        let validSEC1 = Data([0x04]) + Data(repeating: 0x22, count: 96)

        XCTAssertThrowsError(
            try PaperRecoveryDerivationEngine.buildSSHMLDSA87P384PublicKeyBlob(
                mldsa87Pub: Data(repeating: 0x11, count: 100),
                p384SEC1: validSEC1
            )
        )
        XCTAssertThrowsError(
            try PaperRecoveryDerivationEngine.buildSSHMLDSA87P384PublicKeyBlob(
                mldsa87Pub: validMLDSA,
                p384SEC1: Data([0x02]) + Data(repeating: 0x22, count: 96)
            )
        )
        XCTAssertThrowsError(
            try PaperRecoveryDerivationEngine.buildSSHMLDSA87P384PublicKeyBlob(
                mldsa87Pub: validMLDSA,
                p384SEC1: Data([0x04]) + Data(repeating: 0x22, count: 32)
            )
        )
    }

    // MARK: - Serialized KDF Execution

    func testConcurrentDeriveCallsNeverOverlapKDF() async throws {
        guard #available(iOS 26.0, macOS 26.0, *) else {
            throw XCTSkip("Requires macOS 26+ / iOS 26+ CryptoKit MLDSA87")
        }

        let payload = try PaperRecoveryDerivationEngine.parseEncoded(wantPSREC1, manualEntry: false)
        let wantStretched32 = try hexData(wantStretched32Hex)
        let passphrase = goldenPassphrase
        let engine = PaperRecoveryDerivationEngine()
        let concurrencyMonitor = KDFConcurrencyMonitor()

        try await withThrowingTaskGroup(of: String.self) { group in
            for _ in 0..<5 {
                group.addTask {
                    var derived = try await engine.derive(
                        from: payload,
                        passphrase: passphrase
                    ) { _, _, _, _, _ in
                        await concurrencyMonitor.enter()
                        do {
                            try await Task.sleep(for: .milliseconds(25))
                            await concurrencyMonitor.exit()
                        } catch {
                            await concurrencyMonitor.exit()
                            throw error
                        }
                        return wantStretched32
                    }
                    defer { derived.zeroize() }
                    return derived.fingerprint
                }
            }
            for try await fp in group {
                XCTAssertEqual(fp, wantFingerprint)
            }
        }

        let maxConcurrent = await concurrencyMonitor.maxConcurrent
        let totalCalls = await concurrencyMonitor.totalCalls
        XCTAssertEqual(totalCalls, 5)
        XCTAssertEqual(maxConcurrent, 1, "KDF calls must never overlap")
    }

    func testCancelledQueuedKDFSkipsRunningKDFAndUnblocksQueue() async throws {
        guard #available(iOS 26.0, macOS 26.0, *) else {
            throw XCTSkip("Requires macOS 26+ / iOS 26+ CryptoKit MLDSA87")
        }

        let payload = try PaperRecoveryDerivationEngine.parseEncoded(wantPSREC1, manualEntry: false)
        let wantStretched32 = try hexData(wantStretched32Hex)
        let passphrase = goldenPassphrase
        let engine = PaperRecoveryDerivationEngine()
        let gate = KDFGate()

        let task1 = Task {
            var derived = try await engine.derive(from: payload, passphrase: passphrase) { _, _, _, _, _ in
                await gate.enterAndWait()
                return wantStretched32
            }
            defer { derived.zeroize() }
            return derived.fingerprint
        }
        await gate.waitForFirstEntry()

        // Queue task2 behind task1, then cancel task2 before task1 finishes.
        let task2 = Task {
            var derived = try await engine.derive(from: payload, passphrase: passphrase) { _, _, _, _, _ in
                await gate.recordCall()
                return wantStretched32
            }
            defer { derived.zeroize() }
            return derived.fingerprint
        }
        try await Task.sleep(for: .milliseconds(30))
        task2.cancel()

        await gate.release()
        let fp1 = try await task1.value
        XCTAssertEqual(fp1, wantFingerprint)

        do {
            _ = try await task2.value
            XCTFail("Expected CancellationError for cancelled queued KDF task")
        } catch is CancellationError {
            // Expected.
        }
        let callsAfterCancel = await gate.totalCalls
        XCTAssertEqual(callsAfterCancel, 1, "Cancelled queued caller must skip running kdf")

        // Verify the KDF queue is healthy for subsequent callers.
        var derived3 = try await engine.derive(from: payload, passphrase: passphrase) { _, _, _, _, _ in
            await gate.recordCall()
            return wantStretched32
        }
        defer { derived3.zeroize() }
        XCTAssertEqual(derived3.fingerprint, wantFingerprint)
        let callsAfterThird = await gate.totalCalls
        XCTAssertEqual(callsAfterThird, 2)
    }

    // MARK: - Helpers

    private func hexData(_ hex: String) throws -> Data {
        let chars = Array(hex)
        guard chars.count % 2 == 0 else {
            throw NSError(domain: "PaperRecoveryCodecTests", code: 1)
        }
        var out = Data(capacity: chars.count / 2)
        var i = 0
        while i < chars.count {
            let pair = String(chars[i..<(i + 2)])
            guard let byte = UInt8(pair, radix: 16) else {
                throw NSError(domain: "PaperRecoveryCodecTests", code: 2)
            }
            out.append(byte)
            i += 2
        }
        return out
    }
}

private actor KDFCallTracker {
    private(set) var callCount = 0

    func makeKDF(returning value: Data) -> @Sendable (Data, Data, UInt32, UInt32, UInt8) async throws -> Data {
        { _, _, _, _, _ in
            await self.record()
            return value
        }
    }

    func record() {
        callCount += 1
    }
}

private actor KDFGate {
    private(set) var totalCalls = 0
    private var released = false
    private var entryWaiters: [CheckedContinuation<Void, Never>] = []
    private var releaseWaiters: [CheckedContinuation<Void, Never>] = []

    func enterAndWait() async {
        totalCalls += 1
        let entries = entryWaiters
        entryWaiters.removeAll()
        for waiter in entries {
            waiter.resume()
        }
        if !released {
            await withCheckedContinuation { continuation in
                releaseWaiters.append(continuation)
            }
        }
    }

    func waitForFirstEntry() async {
        if totalCalls >= 1 { return }
        await withCheckedContinuation { continuation in
            entryWaiters.append(continuation)
        }
    }

    func release() {
        released = true
        let waiters = releaseWaiters
        releaseWaiters.removeAll()
        for waiter in waiters {
            waiter.resume()
        }
    }

    func recordCall() {
        totalCalls += 1
    }
}

private actor KDFConcurrencyMonitor {
    private var active = 0
    private(set) var maxConcurrent = 0
    private(set) var totalCalls = 0

    func enter() {
        active += 1
        totalCalls += 1
        if active > maxConcurrent {
            maxConcurrent = active
        }
    }

    func exit() {
        active -= 1
    }
}

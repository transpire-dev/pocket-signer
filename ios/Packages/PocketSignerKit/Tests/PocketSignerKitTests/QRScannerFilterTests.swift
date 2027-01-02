// Copyright 2027 Gavin Carothers
// SPDX-License-Identifier: Apache-2.0

import Foundation
import XCTest
@testable import PocketSignerKit

final class QRScannerFilterTests: XCTestCase {
    // Canonical Task 1 golden vector from internal/crypto/paper_recovery_vector_test.go.
    private let validPSREC1 = "PSREC1QYP3QPQDR3F3WQQPQGPSGPGXQUYQJZSTPSXSURCSZYFPX9Q4ZCT3SXG6RVWP68SLXZ68QW"
    private let validToken = "AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA"

    private var validPairingURI: String {
        "pocketsigner://pair?v=1&addr=nodekey:abc123&token=\(validToken)&name=Gavin%20MacBook"
    }

    // MARK: - Mode Isolation (Review Focus #2)

    func testRecoveryCodeRejectedInPairingMode() {
        let candidates = [
            validPSREC1,
            validPSREC1.lowercased(),
            "  \(validPSREC1)\n",
            "PSREC1...",
            "psrec1invalid",
        ]

        for candidate in candidates {
            let result = QRScannerFilter.accept(candidate, mode: .pairing)
            XCTAssertEqual(
                result,
                .failure(.wrongCodeTypeForPairing),
                "expected wrongCodeTypeForPairing for \(candidate)"
            )
            if case .failure(let error) = result {
                let message = error.localizedDescription
                XCTAssertFalse(message.isEmpty)
                XCTAssertFalse(message.contains(validPSREC1), "error message must not echo raw recovery code")
                XCTAssertFalse(message.contains("PSREC1"), "error message must not echo raw recovery code prefix")
            }
        }
    }

    func testPairingURIRejectedInPaperRecoveryMode() {
        let candidates = [
            validPairingURI,
            "  \(validPairingURI)\n",
            "pocketsigner://pair?...",
            "pocketsigner://approve?req=req-123",
            "POCKETSIGNER://pair?v=1&addr=nodekey:abc123&token=\(validToken)",
        ]

        for candidate in candidates {
            let result = QRScannerFilter.accept(candidate, mode: .paperRecovery)
            XCTAssertEqual(
                result,
                .failure(.wrongCodeTypeForRecovery),
                "expected wrongCodeTypeForRecovery for \(candidate)"
            )
            if case .failure(let error) = result {
                XCTAssertFalse(error.localizedDescription.isEmpty)
            }
        }
    }

    // MARK: - Accepted Valid Inputs

    func testValidPairingURIAcceptedInPairingMode() {
        XCTAssertEqual(
            QRScannerFilter.accept(validPairingURI, mode: .pairing),
            .success(validPairingURI)
        )
        XCTAssertEqual(
            QRScannerFilter.accept("  \(validPairingURI)\n", mode: .pairing),
            .success(validPairingURI)
        )
    }

    func testValidRecoveryCodeAcceptedInPaperRecoveryMode() {
        XCTAssertEqual(
            QRScannerFilter.accept(validPSREC1, mode: .paperRecovery),
            .success(validPSREC1)
        )
        // Strict BIP-350 permits uniform lowercase and canonicalizes output to uppercase.
        XCTAssertEqual(
            QRScannerFilter.accept(validPSREC1.lowercased(), mode: .paperRecovery),
            .success(validPSREC1)
        )
    }

    // MARK: - Strict QR Validation & Unrelated Inputs

    func testPaperRecoveryModeUsesStrictQRDecoding() {
        var mixedCase = Array(validPSREC1)
        mixedCase[mixedCase.count - 1] = Character(String(mixedCase[mixedCase.count - 1]).lowercased())

        let nonStrictInputs = [
            " \(validPSREC1)",
            "\(validPSREC1)\n",
            "PSREC1-\(validPSREC1.dropFirst(6))",
            String(mixedCase),
        ]

        for input in nonStrictInputs {
            let result = QRScannerFilter.accept(input, mode: .paperRecovery)
            guard case .failure(.invalidRecoveryCode(let message)) = result else {
                return XCTFail("expected invalidRecoveryCode for non-strict QR input \(input), got \(result)")
            }
            XCTAssertFalse(message.isEmpty)
            XCTAssertFalse(message.contains(validPSREC1), "error message must not echo raw recovery code")
        }
    }

    func testRecoveryCodeChecksumErrorRejectedInPaperRecoveryMode() {
        var typo = Array(validPSREC1)
        typo[10] = (typo[10] == "Q") ? "P" : "Q"
        let typoString = String(typo)

        let result = QRScannerFilter.accept(typoString, mode: .paperRecovery)
        guard case .failure(.invalidRecoveryCode(let message)) = result else {
            return XCTFail("expected invalidRecoveryCode for checksum typo, got \(result)")
        }
        XCTAssertEqual(message, PaperRecoveryError.invalidCodeChecksum.localizedDescription)
        XCTAssertFalse(message.contains(typoString))
    }

    func testUnrelatedInputsRejectedInBothModes() {
        let unrelated = [
            "https://example.com",
            "https://example.com/pocketsigner://pair?v=1",
            "otpauth://totp/Example:alice@example.com?secret=JBSWY3DPEHPK3PXP",
            "hello world",
            "",
            "   ",
        ]

        for input in unrelated {
            let pairingResult = QRScannerFilter.accept(input, mode: .pairing)
            guard case .failure(.invalidPairingURI(let pairingMsg)) = pairingResult else {
                return XCTFail("expected invalidPairingURI for '\(input)', got \(pairingResult)")
            }
            XCTAssertFalse(pairingMsg.isEmpty)

            let recoveryResult = QRScannerFilter.accept(input, mode: .paperRecovery)
            guard case .failure(.invalidRecoveryCode(let recoveryMsg)) = recoveryResult else {
                return XCTFail("expected invalidRecoveryCode for '\(input)', got \(recoveryResult)")
            }
            XCTAssertFalse(recoveryMsg.isEmpty)
        }
    }

    func testMalformedPairingURIReturnsInvalidPairingURIInPairingMode() {
        let malformed = [
            "pocketsigner://pair?v=2&addr=a&token=\(validToken)",
            "pocketsigner://pair?v=1&addr=a&token=short",
            "pocketsigner://approve?req=req-123",
        ]

        for input in malformed {
            let result = QRScannerFilter.accept(input, mode: .pairing)
            guard case .failure(.invalidPairingURI(let message)) = result else {
                return XCTFail("expected invalidPairingURI for '\(input)', got \(result)")
            }
            XCTAssertFalse(message.isEmpty)
        }
    }
}

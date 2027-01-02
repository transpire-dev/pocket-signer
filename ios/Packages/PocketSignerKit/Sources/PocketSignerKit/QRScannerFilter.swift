// Copyright 2027 Gavin Carothers
// SPDX-License-Identifier: Apache-2.0

import Foundation

public enum QRScannerMode: Sendable, Equatable {
    case pairing
    case paperRecovery
}

public enum QRScannerFilterError: Error, LocalizedError, Equatable, Sendable {
    case wrongCodeTypeForPairing
    case wrongCodeTypeForRecovery
    case invalidPairingURI(String)
    case invalidRecoveryCode(String)

    public var errorDescription: String? {
        switch self {
        case .wrongCodeTypeForPairing:
            return "That is a paper recovery code, not a Mac pairing QR code. Open Keys to recover or verify a paper backup."
        case .wrongCodeTypeForRecovery:
            return "That is a Mac pairing QR code, not a paper recovery code. Open Macs to pair with your Mac."
        case .invalidPairingURI(let detail):
            return detail
        case .invalidRecoveryCode(let detail):
            return detail
        }
    }
}

/// Validates scanned QR strings against the active scanner mode so recovery codes
/// never leak into Mac pairing flows and pairing URIs never enter recovery flows.
public enum QRScannerFilter {
    public static func accept(_ raw: String, mode: QRScannerMode) -> Result<String, QRScannerFilterError> {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)

        switch mode {
        case .pairing:
            if trimmed.uppercased().hasPrefix(PaperRecoveryDerivationEngine.prefix) {
                return .failure(.wrongCodeTypeForPairing)
            }
            do {
                let parsed = try PairingURI.parse(raw)
                return .success(parsed.rawURI)
            } catch {
                return .failure(.invalidPairingURI(error.localizedDescription))
            }

        case .paperRecovery:
            if trimmed.lowercased().hasPrefix("\(PairingURI.scheme)://") {
                return .failure(.wrongCodeTypeForRecovery)
            }
            do {
                let payload = try PaperRecoveryDerivationEngine.parseEncoded(raw, manualEntry: false)
                return .success(payload.encodedString)
            } catch {
                return .failure(.invalidRecoveryCode(error.localizedDescription))
            }
        }
    }
}

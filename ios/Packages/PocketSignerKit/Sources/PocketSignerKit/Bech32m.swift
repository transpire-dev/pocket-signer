// Copyright 2027 Gavin Carothers
// SPDX-License-Identifier: Apache-2.0

import Foundation

public enum Bech32mError: Error, LocalizedError, Equatable, Sendable {
    case emptyHRP
    case invalidHRPCharacter(UInt8)
    case invalidLength(Int)
    case invalidCharacter(UInt8)
    case mixedCase
    case invalidSeparator
    case invalidChecksum
    case invalidPadding
    case invalidDataValue(UInt8)

    public var errorDescription: String? {
        switch self {
        case .emptyHRP:
            return "Bech32m human-readable part must not be empty."
        case .invalidHRPCharacter(let byte):
            return "Bech32m human-readable part contains invalid byte 0x\(String(byte, radix: 16))."
        case .invalidLength(let length):
            return "Bech32m string length \(length) is outside valid range 8...90."
        case .invalidCharacter(let byte):
            if byte >= 33 && byte <= 126 {
                let char = String(UnicodeScalar(byte))
                return "Bech32m string contains invalid character '\(char)'."
            }
            return "Bech32m string contains invalid byte 0x\(String(byte, radix: 16))."
        case .mixedCase:
            return "Bech32m string must not mix uppercase and lowercase letters."
        case .invalidSeparator:
            return "Bech32m separator '1' is missing or misplaced."
        case .invalidChecksum:
            return "Bech32m checksum verification failed."
        case .invalidPadding:
            return "Bech32m data contains invalid trailing padding bits."
        case .invalidDataValue(let value):
            return "Bech32m 5-bit value \(value) is out of range."
        }
    }
}

/// Pure BIP-350 Bech32m encoder and decoder (`BECH32M_CONST = 0x2bc830a3`).
public enum Bech32m {
    private static let checksumConstant: UInt32 = 0x2bc8_30a3
    private static let generators: [UInt32] = [
        0x3b6a_57b2,
        0x2650_8e6d,
        0x1ea1_19fa,
        0x3d42_33dd,
        0x2a14_62b3,
    ]
    private static let alphabetBytes: [UInt8] = Array("qpzry9x8gf2tvdw0s3jn54khce6mua7l".utf8)
    private static let alphabetLookup: [UInt8: UInt8] = {
        var table: [UInt8: UInt8] = [:]
        for (index, byte) in alphabetBytes.enumerated() {
            table[byte] = UInt8(index)
        }
        return table
    }()

    /// Encodes 8-bit `data` with a lowercase ASCII `hrp` and returns an uppercase Bech32m string.
    public static func encode(hrp: String, data: Data) throws -> String {
        let data5 = try convertBits(Array(data), fromBits: 8, toBits: 5, pad: true)
        return try encodeFiveBit(hrp: hrp, data5: data5)
    }

    /// Decodes a Bech32m string into a lowercase `hrp` and 8-bit `data`.
    /// When `allowManualNormalization` is `true`, ASCII whitespace and hyphens are stripped
    /// and ASCII case is normalized before strict BIP-350 validation.
    public static func decode(
        _ input: String,
        allowManualNormalization: Bool = false
    ) throws -> (hrp: String, data: Data) {
        let (hrp, data5) = try decodeFiveBit(input, allowManualNormalization: allowManualNormalization)
        let bytes = try convertBits(data5, fromBits: 5, toBits: 8, pad: false)
        return (hrp, Data(bytes))
    }

    static func encodeFiveBit(hrp: String, data5: [UInt8]) throws -> String {
        let hrpBytes = Array(hrp.utf8)
        guard !hrpBytes.isEmpty else {
            throw Bech32mError.emptyHRP
        }
        for byte in hrpBytes {
            guard byte >= 33 && byte <= 126 && !(byte >= 0x41 && byte <= 0x5A) else {
                throw Bech32mError.invalidHRPCharacter(byte)
            }
        }
        let totalLength = hrpBytes.count + 1 + data5.count + 6
        guard totalLength <= 90 else {
            throw Bech32mError.invalidLength(totalLength)
        }

        var values = expandHRP(hrpBytes)
        values.reserveCapacity(values.count + data5.count + 6)
        for value in data5 {
            guard value < 32 else {
                throw Bech32mError.invalidDataValue(value)
            }
            values.append(value)
        }
        values.append(contentsOf: repeatElement(UInt8(0), count: 6))

        let checksum = polymod(values) ^ checksumConstant

        var out: [UInt8] = []
        out.reserveCapacity(totalLength)
        for byte in hrpBytes {
            out.append(asciiUpper(byte))
        }
        out.append(0x31) // '1'
        for value in data5 {
            out.append(asciiUpper(alphabetBytes[Int(value)]))
        }
        for i in 0..<6 {
            let index = Int((checksum >> UInt32(5 * (5 - i))) & 31)
            out.append(asciiUpper(alphabetBytes[index]))
        }
        return String(decoding: out, as: UTF8.self)
    }

    static func decodeFiveBit(
        _ input: String,
        allowManualNormalization: Bool = false
    ) throws -> (hrp: String, data5: [UInt8]) {
        var bytes = Array(input.utf8)
        if allowManualNormalization {
            bytes = bytes.compactMap { byte in
                if isASCIIWhitespace(byte) || byte == 0x2D { // '-'
                    return nil
                }
                return asciiLower(byte)
            }
        }

        guard bytes.count >= 8 && bytes.count <= 90 else {
            throw Bech32mError.invalidLength(bytes.count)
        }

        var hasLower = false
        var hasUpper = false
        for byte in bytes {
            guard byte >= 33 && byte <= 126 else {
                throw Bech32mError.invalidCharacter(byte)
            }
            if byte >= 0x61 && byte <= 0x7A {
                hasLower = true
            } else if byte >= 0x41 && byte <= 0x5A {
                hasUpper = true
            }
        }
        if hasLower && hasUpper {
            throw Bech32mError.mixedCase
        }

        let lower = bytes.map(asciiLower)
        guard let sepIndex = lower.lastIndex(of: 0x31), // '1'
              sepIndex >= 1,
              sepIndex + 7 <= lower.count else {
            throw Bech32mError.invalidSeparator
        }

        let hrpBytes = Array(lower[..<sepIndex])
        let dataBytes = lower[(sepIndex + 1)...]
        var values: [UInt8] = []
        values.reserveCapacity(dataBytes.count)
        for byte in dataBytes {
            guard let idx = alphabetLookup[byte] else {
                throw Bech32mError.invalidCharacter(byte)
            }
            values.append(idx)
        }

        var combined = expandHRP(hrpBytes)
        combined.append(contentsOf: values)
        guard polymod(combined) == checksumConstant else {
            throw Bech32mError.invalidChecksum
        }

        let hrp = String(decoding: hrpBytes, as: UTF8.self)
        return (hrp, Array(values.dropLast(6)))
    }

    static func convertBits(
        _ data: [UInt8],
        fromBits: Int,
        toBits: Int,
        pad: Bool
    ) throws -> [UInt8] {
        var acc: UInt32 = 0
        var bits = 0
        let maxv = UInt32((1 << toBits) - 1)
        let maxAcc = UInt32((1 << (fromBits + toBits - 1)) - 1)
        var out: [UInt8] = []
        out.reserveCapacity((data.count * fromBits + toBits - 1) / toBits)

        for value in data {
            if (UInt32(value) >> fromBits) != 0 {
                throw Bech32mError.invalidDataValue(value)
            }
            acc = ((acc << fromBits) | UInt32(value)) & maxAcc
            bits += fromBits
            while bits >= toBits {
                bits -= toBits
                out.append(UInt8((acc >> bits) & maxv))
            }
        }

        if pad {
            if bits > 0 {
                out.append(UInt8((acc << (toBits - bits)) & maxv))
            }
        } else if bits >= fromBits || ((acc << (toBits - bits)) & maxv) != 0 {
            throw Bech32mError.invalidPadding
        }

        return out
    }

    private static func polymod(_ values: [UInt8]) -> UInt32 {
        var chk: UInt32 = 1
        for value in values {
            let top = chk >> 25
            chk = ((chk & 0x01ff_ffff) << 5) ^ UInt32(value)
            for i in 0..<5 {
                if ((top >> i) & 1) == 1 {
                    chk ^= generators[i]
                }
            }
        }
        return chk
    }

    private static func expandHRP(_ hrp: [UInt8]) -> [UInt8] {
        var out: [UInt8] = []
        out.reserveCapacity(hrp.count * 2 + 1)
        for byte in hrp {
            out.append(byte >> 5)
        }
        out.append(0)
        for byte in hrp {
            out.append(byte & 31)
        }
        return out
    }

    private static func isASCIIWhitespace(_ byte: UInt8) -> Bool {
        byte == 0x20 || byte == 0x09 || byte == 0x0A || byte == 0x0B || byte == 0x0C || byte == 0x0D
    }

    private static func asciiLower(_ byte: UInt8) -> UInt8 {
        (byte >= 0x41 && byte <= 0x5A) ? (byte + 32) : byte
    }

    private static func asciiUpper(_ byte: UInt8) -> UInt8 {
        (byte >= 0x61 && byte <= 0x7A) ? (byte - 32) : byte
    }
}

// Copyright 2027 Gavin Carothers
// SPDX-License-Identifier: Apache-2.0

import Foundation

public enum PairingURIError: Error, LocalizedError, Equatable, Sendable {
    case invalidURL
    case invalidScheme(String)
    case invalidHost(String)
    case unsupportedVersion(String?)
    case missingAddress
    case invalidToken(String)
    case missingRequestID

    public var errorDescription: String? {
        switch self {
        case .invalidURL:
            return "Malformed pocketsigner:// URL."
        case .invalidScheme(let scheme):
            return "Invalid URL scheme '\(scheme)' (expected 'pocketsigner')."
        case .invalidHost(let host):
            return "Unsupported pocketsigner:// action '\(host)'."
        case .unsupportedVersion(let version):
            return "Unsupported pairing URI version '\(version ?? "")' (expected 1)."
        case .missingAddress:
            return "Pairing URI is missing the Mac signing address."
        case .invalidToken(let reason):
            return "Invalid pairing token: \(reason)."
        case .missingRequestID:
            return "Approval link is missing a request ID ('req')."
        }
    }
}

public struct PairingURI: Equatable, Sendable {
    public static let scheme = "pocketsigner"
    public static let host = "pair"
    public static let supportedVersion = 1
    public static let tokenByteCount = 32

    public let version: Int
    public let addr: String
    public let token: String
    public let name: String
    public let rawURI: String

    public init(version: Int, addr: String, token: String, name: String, rawURI: String) {
        self.version = version
        self.addr = addr
        self.token = token
        self.name = name
        self.rawURI = rawURI
    }

    public static func parse(_ raw: String) throws -> PairingURI {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard let components = URLComponents(string: trimmed) else {
            throw PairingURIError.invalidURL
        }
        return try parse(components: components, rawURI: trimmed)
    }

    public static func parse(_ url: URL) throws -> PairingURI {
        guard let components = URLComponents(url: url, resolvingAgainstBaseURL: false) else {
            throw PairingURIError.invalidURL
        }
        return try parse(components: components, rawURI: url.absoluteString)
    }

    private static func parse(components: URLComponents, rawURI: String) throws -> PairingURI {
        let scheme = components.scheme ?? ""
        guard scheme == Self.scheme else {
            throw PairingURIError.invalidScheme(scheme)
        }
        let host = components.host ?? ""
        guard host == Self.host else {
            throw PairingURIError.invalidHost(host)
        }

        let items = components.queryItems ?? []
        func queryValue(_ name: String) -> String? {
            items.first(where: { $0.name == name })?.value
        }

        let versionString = queryValue("v")
        guard let versionString, let version = Int(versionString), version == Self.supportedVersion else {
            throw PairingURIError.unsupportedVersion(versionString)
        }

        guard let addr = queryValue("addr"), !addr.isEmpty else {
            throw PairingURIError.missingAddress
        }

        let token = queryValue("token") ?? ""
        try validateCanonicalBase64URLToken(token)

        let name = queryValue("name") ?? ""
        return PairingURI(
            version: version,
            addr: addr,
            token: token,
            name: name,
            rawURI: rawURI
        )
    }

    /// Validates that `token` is the canonical unpadded base64url encoding of exactly 32 bytes,
    /// matching Go's `base64.RawURLEncoding.Strict()` validation in `internal/protocol/uri.go`.
    private static func validateCanonicalBase64URLToken(_ token: String) throws {
        guard !token.isEmpty else {
            throw PairingURIError.invalidToken("missing token")
        }
        // 32 bytes unpadded base64url is always 43 characters.
        guard token.count == 43 else {
            throw PairingURIError.invalidToken("expected 43 base64url characters for 32 bytes")
        }
        for scalar in token.unicodeScalars {
            let v = scalar.value
            let isAlphaNum = (v >= 0x41 && v <= 0x5A) || (v >= 0x61 && v <= 0x7A) || (v >= 0x30 && v <= 0x39)
            let isURLSafe = (v == 0x2D || v == 0x5F) // '-' or '_'
            guard isAlphaNum || isURLSafe else {
                throw PairingURIError.invalidToken("contains non-base64url character")
            }
        }

        var standard = token
            .replacingOccurrences(of: "-", with: "+")
            .replacingOccurrences(of: "_", with: "/")
        standard.append("=")

        guard let decoded = Data(base64Encoded: standard), decoded.count == Self.tokenByteCount else {
            throw PairingURIError.invalidToken("failed to decode 32 raw bytes")
        }

        let canonical = decoded
            .base64EncodedString()
            .replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")
        guard canonical == token else {
            throw PairingURIError.invalidToken("must be canonical unpadded base64url")
        }
    }
}

public enum DeepLink: Equatable, Sendable {
    case pair(PairingURI)
    case approve(requestID: String)

    public static func parse(_ url: URL) throws -> DeepLink {
        guard let components = URLComponents(url: url, resolvingAgainstBaseURL: false) else {
            throw PairingURIError.invalidURL
        }
        let scheme = components.scheme ?? ""
        guard scheme == PairingURI.scheme else {
            throw PairingURIError.invalidScheme(scheme)
        }
        let host = components.host ?? ""
        switch host {
        case PairingURI.host:
            return .pair(try PairingURI.parse(url))
        case "approve":
            let req = components.queryItems?.first(where: { $0.name == "req" })?.value?
                .trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
            guard !req.isEmpty else {
                throw PairingURIError.missingRequestID
            }
            return .approve(requestID: req)
        default:
            throw PairingURIError.invalidHost(host)
        }
    }
}

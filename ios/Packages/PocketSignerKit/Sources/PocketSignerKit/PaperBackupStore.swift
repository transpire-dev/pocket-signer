// Copyright 2027 Gavin Carothers
// SPDX-License-Identifier: Apache-2.0

import Darwin
import Foundation
import LocalAuthentication

public protocol KeyProvenanceStoreProtocol: Sendable {
    func loadActiveRecovery() async throws -> ActiveRecoveryKeyRecord?
    func saveActiveRecovery(_ record: ActiveRecoveryKeyRecord?) async throws
}

/// File-backed authoritative store for the active paper recovery key record.
/// Writes atomically (`fsync` + `rename`) with `isExcludedFromBackup = true` and
/// `.completeUntilFirstUserAuthentication` on iOS. Corrupt files throw so callers
/// fail closed instead of treating unknown provenance as a generated key.
public actor FileKeyProvenanceStore: KeyProvenanceStoreProtocol {
    public nonisolated let fileURL: URL

    public init(directoryURL: URL) {
        self.fileURL = directoryURL.appendingPathComponent("key-provenance.json", isDirectory: false)
    }

    public init(fileURL: URL) {
        self.fileURL = fileURL
    }

    public func loadActiveRecovery() async throws -> ActiveRecoveryKeyRecord? {
        guard let data = try readFileIfPresent(at: fileURL) else {
            return nil
        }
        return try PocketSignerJSON.makeDecoder().decode(ActiveRecoveryKeyRecord.self, from: data)
    }

    public func saveActiveRecovery(_ record: ActiveRecoveryKeyRecord?) async throws {
        guard let record else {
            if Darwin.unlink(fileURL.path) != 0 && errno != ENOENT {
                throw posixFileError("unlink file", code: errno)
            }
            return
        }
        let data = try PocketSignerJSON.makeEncoder().encode(record)
        try writeProtectedJSONAtomically(data, to: fileURL)
    }
}

public actor InMemoryKeyProvenanceStore: KeyProvenanceStoreProtocol {
    private var activeRecovery: ActiveRecoveryKeyRecord?

    public init(initial: ActiveRecoveryKeyRecord? = nil) {
        self.activeRecovery = initial
    }

    public func loadActiveRecovery() async throws -> ActiveRecoveryKeyRecord? {
        activeRecovery
    }

    public func saveActiveRecovery(_ record: ActiveRecoveryKeyRecord?) async throws {
        activeRecovery = record
    }
}

public protocol PaperBackupStoreProtocol: Sendable {
    func loadAll() async throws -> [PaperBackupRecord]
    func saveAll(_ records: [PaperBackupRecord]) async throws
}

/// File-backed store for public-only off-device paper backup references.
/// Kept separate from `core.listKeys()` so offline paper keys are never synced
/// to paired Macs or advertised by `ssh-agent`.
public actor FilePaperBackupStore: PaperBackupStoreProtocol {
    public nonisolated let fileURL: URL

    public init(directoryURL: URL) {
        self.fileURL = directoryURL.appendingPathComponent("paper-backups.json", isDirectory: false)
    }

    public init(fileURL: URL) {
        self.fileURL = fileURL
    }

    public func loadAll() async throws -> [PaperBackupRecord] {
        guard let data = try readFileIfPresent(at: fileURL) else {
            return []
        }
        return try PocketSignerJSON.makeDecoder().decode([PaperBackupRecord].self, from: data)
    }

    public func saveAll(_ records: [PaperBackupRecord]) async throws {
        let data = try PocketSignerJSON.makeEncoder().encode(records)
        try writeProtectedJSONAtomically(data, to: fileURL)
    }
}

public actor InMemoryPaperBackupStore: PaperBackupStoreProtocol {
    private var records: [PaperBackupRecord]

    public init(initial: [PaperBackupRecord] = []) {
        self.records = initial
    }

    public func loadAll() async throws -> [PaperBackupRecord] {
        records
    }

    public func saveAll(_ records: [PaperBackupRecord]) async throws {
        self.records = records
    }
}

public protocol HostSyncFingerprintStoreProtocol: Sendable {
    func loadAll() async throws -> [String: Set<String>]
    func saveAll(_ map: [String: Set<String>]) async throws
}

/// File-backed store tracking the last synced key fingerprint set per paired host.
/// Persisted atomically with `isExcludedFromBackup = true` so count collisions after
/// an offline wipe still flag out-of-sync hosts across cold app relaunches.
public actor FileHostSyncFingerprintStore: HostSyncFingerprintStoreProtocol {
    public nonisolated let fileURL: URL

    public init(directoryURL: URL) {
        self.fileURL = directoryURL.appendingPathComponent("host-sync-fingerprints.json", isDirectory: false)
    }

    public init(fileURL: URL) {
        self.fileURL = fileURL
    }

    public func loadAll() async throws -> [String: Set<String>] {
        guard let data = try readFileIfPresent(at: fileURL) else {
            return [:]
        }
        let decoded = try PocketSignerJSON.makeDecoder().decode([String: [String]].self, from: data)
        return decoded.mapValues(Set.init)
    }

    public func saveAll(_ map: [String: Set<String>]) async throws {
        let sorted = map.mapValues { $0.sorted() }
        let data = try PocketSignerJSON.makeEncoder().encode(sorted)
        try writeProtectedJSONAtomically(data, to: fileURL)
    }
}

public actor InMemoryHostSyncFingerprintStore: HostSyncFingerprintStoreProtocol {
    private var map: [String: Set<String>]

    public init(initial: [String: Set<String>] = [:]) {
        self.map = initial
    }

    public func loadAll() async throws -> [String: Set<String>] {
        map
    }

    public func saveAll(_ map: [String: Set<String>]) async throws {
        self.map = map
    }
}

public enum BiometricPreflightError: Error, LocalizedError, Equatable, Sendable {
    case passcodeNotSet(String)
    case biometricsUnavailable(String)

    public var errorDescription: String? {
        switch self {
        case .passcodeNotSet(let detail):
            return "Set a device passcode in Settings before loading a recovery key. \(detail)"
        case .biometricsUnavailable(let detail):
            return "Biometric authentication (Face ID / Touch ID) is required to protect the recovered key in the device Keychain. \(detail)"
        }
    }
}

public protocol BiometricPreflightProtocol: Sendable {
    func checkBiometricPasscodeReady() throws
}

public struct LAContextBiometricPreflight: BiometricPreflightProtocol, Sendable {
    public init() {}

    public func checkBiometricPasscodeReady() throws {
        let context = LAContext()
        var error: NSError?
        guard context.canEvaluatePolicy(.deviceOwnerAuthentication, error: &error) else {
            throw mapLAError(error, fallback: "Device authentication is unavailable.")
        }
        error = nil
        guard context.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: &error) else {
            throw mapLAError(error, fallback: "Enroll Face ID or Touch ID in Settings.")
        }
    }

    private func mapLAError(_ error: NSError?, fallback: String) -> BiometricPreflightError {
        if let laError = error as? LAError {
            switch laError.code {
            case .passcodeNotSet:
                return .passcodeNotSet(laError.localizedDescription)
            case .biometryNotEnrolled:
                return .biometricsUnavailable("Enroll Face ID or Touch ID in Settings.")
            case .biometryLockout:
                return .biometricsUnavailable("Biometrics are locked out. Unlock with your passcode and try again.")
            case .biometryNotAvailable:
                return .biometricsUnavailable("Biometrics are not available on this device.")
            default:
                return .biometricsUnavailable(laError.localizedDescription)
            }
        }
        return .biometricsUnavailable(error?.localizedDescription ?? fallback)
    }
}

/// Opens without following symlinks (`O_NOFOLLOW`) so broken or redirected symlinks
/// fail closed instead of silently reporting an empty store via `fileExists` or `ENOENT`.
private func readFileIfPresent(at fileURL: URL) throws -> Data? {
    let fd = Darwin.open(fileURL.path, O_RDONLY | O_NOFOLLOW)
    guard fd >= 0 else {
        if errno == ENOENT {
            return nil
        }
        throw posixFileError("open file", code: errno)
    }
    defer { _ = Darwin.close(fd) }

    var data = Data()
    var buffer = [UInt8](repeating: 0, count: 16_384)
    while true {
        let count = Darwin.read(fd, &buffer, buffer.count)
        if count < 0 {
            if errno == EINTR {
                continue
            }
            throw posixFileError("read file", code: errno)
        }
        if count == 0 {
            break
        }
        data.append(buffer, count: count)
    }
    return data
}

private func writeProtectedJSONAtomically(_ data: Data, to targetURL: URL) throws {
    let fm = FileManager.default
    var dirURL = targetURL.deletingLastPathComponent()
    if !fm.fileExists(atPath: dirURL.path) {
        try fm.createDirectory(
            at: dirURL,
            withIntermediateDirectories: true,
            attributes: [.posixPermissions: 0o700]
        )
        var dirValues = URLResourceValues()
        dirValues.isExcludedFromBackup = true
        try dirURL.setResourceValues(dirValues)
    }

    // Write attributes (0600, backup exclusion, iOS file protection) onto the temp file
    // before fsync and rename so the target path never exposes an unprotected inode.
    var tmpURL = dirURL.appendingPathComponent(
        ".\(targetURL.lastPathComponent).tmp-\(UUID().uuidString)",
        isDirectory: false
    )
    let fd = Darwin.open(tmpURL.path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, mode_t(0o600))
    guard fd >= 0 else {
        throw posixFileError("open temp file", code: errno)
    }

    var fdOpen = true
    var cleanupTemp = true
    defer {
        if fdOpen {
            _ = Darwin.close(fd)
        }
        if cleanupTemp {
            _ = Darwin.unlink(tmpURL.path)
        }
    }

    if Darwin.fchmod(fd, mode_t(0o600)) != 0 {
        throw posixFileError("fchmod temp file", code: errno)
    }

    #if os(iOS)
    try fm.setAttributes(
        [.protectionKey: FileProtectionType.completeUntilFirstUserAuthentication],
        ofItemAtPath: tmpURL.path
    )
    #endif

    var tmpValues = URLResourceValues()
    tmpValues.isExcludedFromBackup = true
    try tmpURL.setResourceValues(tmpValues)

    try data.withUnsafeBytes { rawBuf in
        guard let base = rawBuf.baseAddress else { return }
        var totalWritten = 0
        while totalWritten < rawBuf.count {
            let written = Darwin.write(fd, base.advanced(by: totalWritten), rawBuf.count - totalWritten)
            if written < 0 {
                if errno == EINTR {
                    continue
                }
                throw posixFileError("write temp file", code: errno)
            }
            totalWritten += written
        }
    }

    if Darwin.fsync(fd) != 0 {
        throw posixFileError("fsync temp file", code: errno)
    }
    if Darwin.close(fd) != 0 {
        fdOpen = false
        throw posixFileError("close temp file", code: errno)
    }
    fdOpen = false

    if Darwin.rename(tmpURL.path, targetURL.path) != 0 {
        throw posixFileError("rename temp file", code: errno)
    }
    cleanupTemp = false
}

private func posixFileError(_ operation: String, code: Int32) -> NSError {
    let message = String(cString: strerror(code))
    return NSError(
        domain: NSPOSIXErrorDomain,
        code: Int(code),
        userInfo: [NSLocalizedDescriptionKey: "\(operation): \(message)"]
    )
}

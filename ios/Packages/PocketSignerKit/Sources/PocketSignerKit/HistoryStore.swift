// Copyright 2027 Gavin Carothers
// SPDX-License-Identifier: Apache-2.0

import Darwin
import Foundation

public enum ApprovalDecision: String, Codable, Sendable, Equatable {
    case approved
    case rejected
}

public enum HistoryRetention: Int, CaseIterable, Codable, Sendable, Identifiable, Equatable {
    case off = 0
    case hours24 = 86_400
    case days7 = 604_800
    case days30 = 2_592_000

    public var id: Int { rawValue }

    public var displayName: String {
        switch self {
        case .off:
            return "Off"
        case .hours24:
            return "24 Hours"
        case .days7:
            return "7 Days"
        case .days30:
            return "30 Days"
        }
    }

    public var timeInterval: TimeInterval? {
        rawValue > 0 ? TimeInterval(rawValue) : nil
    }
}

/// Summary-only record of a completed approval or rejection.
/// Never stores raw `to_sign` payload bytes, signatures, or private key material.
public struct ApprovalHistoryEntry: Codable, Sendable, Equatable, Identifiable {
    public let id: String
    public let timestamp: Date
    public let decision: ApprovalDecision
    public let hostName: String
    public let keyLabel: String
    public let keyFingerprint: String
    public let kind: String
    public let title: String
    public let subtitle: String?
    public let payloadSHA256: String
    public let highRisk: Bool
    public let certValidBefore: Date?

    public init(
        id: String,
        timestamp: Date,
        decision: ApprovalDecision,
        hostName: String,
        keyLabel: String,
        keyFingerprint: String,
        kind: String,
        title: String,
        subtitle: String?,
        payloadSHA256: String,
        highRisk: Bool,
        certValidBefore: Date? = nil
    ) {
        self.id = id
        self.timestamp = timestamp
        self.decision = decision
        self.hostName = hostName
        self.keyLabel = keyLabel
        self.keyFingerprint = keyFingerprint
        self.kind = kind
        self.title = title
        self.subtitle = subtitle
        self.payloadSHA256 = payloadSHA256
        self.highRisk = highRisk
        self.certValidBefore = certValidBefore
    }

    enum CodingKeys: String, CodingKey {
        case id
        case timestamp
        case decision
        case hostName = "host_name"
        case keyLabel = "key_label"
        case keyFingerprint = "key_fingerprint"
        case kind
        case title
        case subtitle
        case payloadSHA256 = "payload_sha256"
        case highRisk = "high_risk"
        case certValidBefore = "cert_valid_before"
    }

    public var shortPayloadSHA256: String {
        String(payloadSHA256.prefix(12))
    }

    public static func from(
        pending: PendingView,
        decision: ApprovalDecision,
        hostName: String,
        keyLabel: String,
        timestamp: Date
    ) -> ApprovalHistoryEntry {
        let entryID = pending.challenge.requestID.isEmpty ? UUID().uuidString : pending.challenge.requestID
        return ApprovalHistoryEntry(
            id: entryID,
            timestamp: timestamp,
            decision: decision,
            hostName: hostName,
            keyLabel: keyLabel,
            keyFingerprint: pending.challenge.keyFingerprint,
            kind: pending.summary.kind,
            title: pending.summary.title,
            subtitle: pending.summary.subtitle,
            payloadSHA256: pending.summary.payloadSHA256,
            highRisk: pending.summary.highRisk,
            certValidBefore: extractCertValidBefore(from: pending.summary)
        )
    }

    /// Extracts certificate expiry timestamp from `summary.fields` when `summary.kind == "ssh_certificate"`.
    /// Supports both `"Valid before": "<RFC3339>"` (emitted by `internal/inspect`) and `"Valid": "<start> -> <end>"`.
    public static func extractCertValidBefore(from summary: PayloadSummary) -> Date? {
        guard summary.kind == "ssh_certificate" else {
            return nil
        }
        for field in summary.fields {
            let label = field.label.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
            let value = field.value.trimmingCharacters(in: .whitespacesAndNewlines)
            if label == "valid before" {
                if let parsed = parseRFC3339(value) {
                    return parsed
                }
            } else if label == "valid" {
                if let range = value.range(of: "->") {
                    let rhs = value[range.upperBound...].trimmingCharacters(in: .whitespacesAndNewlines)
                    if let parsed = parseRFC3339(rhs) {
                        return parsed
                    }
                } else if let range = value.range(of: "→") {
                    let rhs = value[range.upperBound...].trimmingCharacters(in: .whitespacesAndNewlines)
                    if let parsed = parseRFC3339(rhs) {
                        return parsed
                    }
                } else if let parsed = parseRFC3339(value) {
                    return parsed
                }
            }
        }
        return nil
    }

    private static func parseRFC3339(_ raw: String) -> Date? {
        let fractional = ISO8601DateFormatter()
        fractional.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
        if let date = fractional.date(from: raw) {
            return date
        }
        let standard = ISO8601DateFormatter()
        standard.formatOptions = [.withInternetDateTime]
        return standard.date(from: raw)
    }
}

public protocol HistoryStoreProtocol: Sendable {
    func loadEntries(now: Date, retention: HistoryRetention) throws -> [ApprovalHistoryEntry]
    func record(_ entry: ApprovalHistoryEntry, now: Date, retention: HistoryRetention) throws -> [ApprovalHistoryEntry]
    func clear() throws
    func loadRetention() -> HistoryRetention
    func saveRetention(_ retention: HistoryRetention)
}

private struct HistorySettingsFile: Codable {
    let retentionSeconds: Int

    enum CodingKeys: String, CodingKey {
        case retentionSeconds = "retention_seconds"
    }
}

private func filterAndCapEntries(
    _ entries: [ApprovalHistoryEntry],
    now: Date,
    retention: HistoryRetention,
    maxEntries: Int
) -> [ApprovalHistoryEntry] {
    guard let interval = retention.timeInterval else {
        return []
    }
    let cutoff = now.addingTimeInterval(-interval)
    let valid = entries.filter { $0.timestamp >= cutoff }
    return Array(valid.prefix(maxEntries))
}

/// File-backed bounded, backup-excluded, time-expiring history store.
/// Persists JSON atomically with `.completeFileProtection` on iOS, POSIX `0600` file
/// permissions, and `isExcludedFromBackup = true` on both directory and files.
public final class FileHistoryStore: HistoryStoreProtocol, @unchecked Sendable {
    public static let defaultMaxEntries = 50

    public let fileURL: URL
    public let settingsURL: URL
    public let maxEntries: Int

    private let lock = NSLock()

    public init(
        directoryURL: URL,
        maxEntries: Int = FileHistoryStore.defaultMaxEntries
    ) {
        self.fileURL = directoryURL.appendingPathComponent("approval-history.json", isDirectory: false)
        self.settingsURL = directoryURL.appendingPathComponent("approval-history-settings.json", isDirectory: false)
        self.maxEntries = max(1, maxEntries)
    }

    public init(
        fileURL: URL,
        settingsURL: URL? = nil,
        maxEntries: Int = FileHistoryStore.defaultMaxEntries
    ) {
        self.fileURL = fileURL
        self.settingsURL = settingsURL ?? fileURL.deletingLastPathComponent()
            .appendingPathComponent("approval-history-settings.json", isDirectory: false)
        self.maxEntries = max(1, maxEntries)
    }

    public func loadEntries(now: Date, retention: HistoryRetention) throws -> [ApprovalHistoryEntry] {
        try prune(now: now, retention: retention)
    }

    @discardableResult
    public func prune(now: Date, retention: HistoryRetention) throws -> [ApprovalHistoryEntry] {
        lock.lock()
        defer { lock.unlock() }
        return try pruneLocked(now: now, retention: retention)
    }

    public func record(
        _ entry: ApprovalHistoryEntry,
        now: Date,
        retention: HistoryRetention
    ) throws -> [ApprovalHistoryEntry] {
        lock.lock()
        defer { lock.unlock() }

        if retention == .off {
            try removeIfExistsLocked(fileURL)
            return []
        }

        let existing = try readEntriesLocked()
        var combined: [ApprovalHistoryEntry] = [entry]
        combined.append(contentsOf: existing)
        let pruned = filterAndCapEntries(combined, now: now, retention: retention, maxEntries: maxEntries)

        if pruned.isEmpty {
            try removeIfExistsLocked(fileURL)
            return []
        }
        try writeEntriesLocked(pruned)
        return pruned
    }

    public func clear() throws {
        lock.lock()
        defer { lock.unlock() }
        try removeIfExistsLocked(fileURL)
    }

    public func loadRetention() -> HistoryRetention {
        lock.lock()
        defer { lock.unlock() }

        guard FileManager.default.fileExists(atPath: settingsURL.path),
              let data = try? Data(contentsOf: settingsURL),
              let decoded = try? PocketSignerJSON.makeDecoder().decode(HistorySettingsFile.self, from: data),
              let retention = HistoryRetention(rawValue: decoded.retentionSeconds) else {
            return .days7
        }
        return retention
    }

    public func saveRetention(_ retention: HistoryRetention) {
        lock.lock()
        defer { lock.unlock() }

        let payload = HistorySettingsFile(retentionSeconds: retention.rawValue)
        guard let data = try? PocketSignerJSON.makeEncoder().encode(payload) else {
            return
        }
        try? writeProtectedDataLocked(data, to: settingsURL)
    }

    // MARK: - Locked File Helpers

    private func pruneLocked(now: Date, retention: HistoryRetention) throws -> [ApprovalHistoryEntry] {
        if retention == .off {
            try removeIfExistsLocked(fileURL)
            return []
        }
        guard FileManager.default.fileExists(atPath: fileURL.path) else {
            return []
        }
        let existing = try readEntriesLocked()
        let pruned = filterAndCapEntries(existing, now: now, retention: retention, maxEntries: maxEntries)

        if pruned.count != existing.count {
            if pruned.isEmpty {
                try removeIfExistsLocked(fileURL)
            } else {
                try writeEntriesLocked(pruned)
            }
        }
        return pruned
    }

    private func readEntriesLocked() throws -> [ApprovalHistoryEntry] {
        guard FileManager.default.fileExists(atPath: fileURL.path) else {
            return []
        }
        let data = try Data(contentsOf: fileURL)
        do {
            return try PocketSignerJSON.makeDecoder().decode([ApprovalHistoryEntry].self, from: data)
        } catch is DecodingError {
            // Recover cleanly from truncated or corrupted JSON so history recording never stalls.
            try? removeIfExistsLocked(fileURL)
            return []
        }
    }

    private func writeEntriesLocked(_ entries: [ApprovalHistoryEntry]) throws {
        let data = try PocketSignerJSON.makeEncoder().encode(entries)
        try writeProtectedDataLocked(data, to: fileURL)
    }

    private func writeProtectedDataLocked(_ data: Data, to targetURL: URL) throws {
        let fm = FileManager.default
        var dirURL = targetURL.deletingLastPathComponent()
        if !fm.fileExists(atPath: dirURL.path) {
            try fm.createDirectory(
                at: dirURL,
                withIntermediateDirectories: true,
                attributes: [.posixPermissions: 0o700]
            )
        } else {
            try fm.setAttributes([.posixPermissions: 0o700], ofItemAtPath: dirURL.path)
        }
        var dirValues = URLResourceValues()
        dirValues.isExcludedFromBackup = true
        try dirURL.setResourceValues(dirValues)

        var tmpURL = dirURL.appendingPathComponent(
            ".\(targetURL.lastPathComponent).tmp-\(UUID().uuidString)",
            isDirectory: false
        )
        let fd = Darwin.open(tmpURL.path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, mode_t(0o600))
        guard fd >= 0 else {
            throw posixError("open temp history file", code: errno)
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
            throw posixError("fchmod temp history file", code: errno)
        }

        #if os(iOS)
        try fm.setAttributes([.protectionKey: FileProtectionType.complete], ofItemAtPath: tmpURL.path)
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
                    throw posixError("write temp history file", code: errno)
                }
                totalWritten += written
            }
        }

        if Darwin.fsync(fd) != 0 {
            throw posixError("fsync temp history file", code: errno)
        }
        if Darwin.close(fd) != 0 {
            fdOpen = false
            throw posixError("close temp history file", code: errno)
        }
        fdOpen = false

        if Darwin.rename(tmpURL.path, targetURL.path) != 0 {
            throw posixError("rename temp history file", code: errno)
        }
        cleanupTemp = false
    }

    private func posixError(_ operation: String, code: Int32) -> NSError {
        let message = String(cString: strerror(code))
        return NSError(
            domain: NSPOSIXErrorDomain,
            code: Int(code),
            userInfo: [NSLocalizedDescriptionKey: "\(operation): \(message)"]
        )
    }

    private func removeIfExistsLocked(_ targetURL: URL) throws {
        let fm = FileManager.default
        if fm.fileExists(atPath: targetURL.path) {
            try fm.removeItem(at: targetURL)
        }
    }
}

/// Deterministic in-memory history store for unit tests and SwiftUI previews.
public final class InMemoryHistoryStore: HistoryStoreProtocol, @unchecked Sendable {
    public let maxEntries: Int

    private let lock = NSLock()
    private var entries: [ApprovalHistoryEntry] = []
    private var retention: HistoryRetention

    public init(
        initialRetention: HistoryRetention = .days7,
        maxEntries: Int = FileHistoryStore.defaultMaxEntries
    ) {
        self.retention = initialRetention
        self.maxEntries = max(1, maxEntries)
    }

    public func loadEntries(now: Date, retention: HistoryRetention) throws -> [ApprovalHistoryEntry] {
        lock.lock()
        defer { lock.unlock() }
        if retention == .off {
            entries = []
            return []
        }
        entries = filterAndCapEntries(entries, now: now, retention: retention, maxEntries: maxEntries)
        return entries
    }

    public func record(
        _ entry: ApprovalHistoryEntry,
        now: Date,
        retention: HistoryRetention
    ) throws -> [ApprovalHistoryEntry] {
        lock.lock()
        defer { lock.unlock() }
        if retention == .off {
            entries = []
            return []
        }
        entries.insert(entry, at: 0)
        entries = filterAndCapEntries(entries, now: now, retention: retention, maxEntries: maxEntries)
        return entries
    }

    public func clear() throws {
        lock.lock()
        defer { lock.unlock() }
        entries = []
    }

    public func loadRetention() -> HistoryRetention {
        lock.lock()
        defer { lock.unlock() }
        return retention
    }

    public func saveRetention(_ retention: HistoryRetention) {
        lock.lock()
        defer { lock.unlock() }
        self.retention = retention
    }
}

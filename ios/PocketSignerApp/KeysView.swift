// Copyright 2027 Gavin Carothers
// SPDX-License-Identifier: Apache-2.0

import PocketSignerKit
import SwiftUI
import UIKit

struct KeysView: View {
    @Bindable var appState: AppState
    let onShowNewKey: () -> Void
    let onShowCreatePaperRecovery: () -> Void
    let onShowRecoverPaperBackup: () -> Void
    let onTestPaperBackup: (PaperBackupRecord) -> Void
    let onRequestRemovePaperBackup: (PaperBackupRecord) -> Void
    let onRequestRename: (PublicKeyInfo) -> Void
    let onRequestDelete: (PublicKeyInfo) -> Void
    @State private var copiedKeyID: String?
    @State private var copiedBackupToken: String?

    var body: some View {
        NavigationStack {
            Group {
                if appState.keys.isEmpty && appState.paperBackups.isEmpty {
                    ScrollView {
                        VStack(spacing: 16) {
                            if RecoveryDragonsBanner.shouldShow(for: appState) {
                                RecoveryDragonsBanner(appState: appState)
                            }
                            ContentUnavailableView {
                                Label("No Signing Keys", systemImage: "key.fill")
                            } description: {
                                Text("Generate an ML-DSA-87 + P-384 or P-384 key to get started. Private keys never leave this device.")
                            } actions: {
                                Button("New Signing Key", action: onShowNewKey)
                                    .buttonStyle(.borderedProminent)
                                    .disabled(appState.isBusy)
                                Button("Recover from Paper Backup…", action: onShowRecoverPaperBackup)
                                    .buttonStyle(.bordered)
                                    .disabled(appState.isBusy)
                            }
                        }
                        .padding()
                    }
                } else {
                    List {
                        if RecoveryDragonsBanner.shouldShow(for: appState) {
                            Section {
                                RecoveryDragonsBanner(appState: appState)
                                    .listRowInsets(EdgeInsets())
                                    .listRowBackground(Color.clear)
                            }
                        }

                        Section {
                            if appState.keys.isEmpty {
                                VStack(alignment: .leading, spacing: 8) {
                                    Text("No Active Signing Keys")
                                        .font(.subheadline.weight(.semibold))
                                    Text("Generate a signing key or recover an off-device paper backup onto this device.")
                                        .font(.caption)
                                        .foregroundStyle(.secondary)
                                    Button("Recover from Paper Backup…", action: onShowRecoverPaperBackup)
                                        .font(.caption)
                                        .buttonStyle(.bordered)
                                        .disabled(appState.isBusy)
                                }
                                .padding(.vertical, 4)
                            } else {
                                ForEach(appState.keys) { key in
                                    let provenance = appState.provenance(for: key)
                                    KeyRowView(
                                        key: key,
                                        backend: appState.storageBackend(for: key),
                                        provenance: provenance,
                                        isCopied: copiedKeyID == key.id,
                                        onCopyPublicKey: {
                                            UIPasteboard.general.string = key.authorizedKeyLine
                                            copiedKeyID = key.id
                                            Task {
                                                try? await Task.sleep(for: .seconds(2))
                                                if copiedKeyID == key.id {
                                                    copiedKeyID = nil
                                                }
                                            }
                                        },
                                        onRename: { onRequestRename(key) },
                                        onDelete: { onRequestDelete(key) }
                                    )
                                    .swipeActions(edge: .trailing, allowsFullSwipe: false) {
                                        Button(role: .destructive) {
                                            onRequestDelete(key)
                                        } label: {
                                            Label(
                                                provenance == .paperRecovery ? "Wipe" : "Delete",
                                                systemImage: "trash"
                                            )
                                        }
                                    }
                                }
                            }
                        }

                        if !appState.paperBackups.isEmpty {
                            Section("Paper Recovery Backups") {
                                ForEach(appState.paperBackups) { record in
                                    PaperBackupRowView(
                                        record: record,
                                        copiedToken: copiedBackupToken,
                                        onCopyDirectKey: {
                                            copyBackupLine(record.authorizedKeyLine, token: "\(record.id):direct")
                                        },
                                        onCopyCALine: {
                                            copyBackupLine(
                                                record.certAuthorityLine(principals: "<user>"),
                                                token: "\(record.id):ca"
                                            )
                                        },
                                        onTestScan: { onTestPaperBackup(record) },
                                        onRemove: { onRequestRemovePaperBackup(record) }
                                    )
                                    .swipeActions(edge: .trailing, allowsFullSwipe: false) {
                                        Button(role: .destructive) {
                                            onRequestRemovePaperBackup(record)
                                        } label: {
                                            Label("Remove", systemImage: "trash")
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
            .navigationTitle("Keys")
            .toolbar {
                ToolbarItem(placement: .topBarTrailing) {
                    KeysAddMenu(
                        isDisabled: appState.isBusy,
                        onShowNewKey: onShowNewKey,
                        onShowCreatePaperRecovery: onShowCreatePaperRecovery,
                        onShowRecoverPaperBackup: onShowRecoverPaperBackup
                    ) {
                        Label("Add Key", systemImage: "plus")
                    }
                }
            }
        }
    }

    private func copyBackupLine(_ value: String, token: String) {
        UIPasteboard.general.string = value
        copiedBackupToken = token
        Task {
            try? await Task.sleep(for: .seconds(2))
            if copiedBackupToken == token {
                copiedBackupToken = nil
            }
        }
    }
}

struct KeysAddMenu<LabelContent: View>: View {
    let isDisabled: Bool
    let onShowNewKey: () -> Void
    let onShowCreatePaperRecovery: () -> Void
    let onShowRecoverPaperBackup: () -> Void
    @ViewBuilder let label: () -> LabelContent

    var body: some View {
        Menu {
            Button(action: onShowNewKey) {
                Label("New Signing Key", systemImage: "key.fill")
            }
            Button(action: onShowCreatePaperRecovery) {
                Label("Create Paper Recovery Key…", systemImage: PaperRecoveryIcon.symbolName)
            }
            Button(action: onShowRecoverPaperBackup) {
                Label("Recover from Paper Backup…", systemImage: "qrcode.viewfinder")
            }
        } label: {
            label()
        }
        .disabled(isDisabled)
    }
}

struct KeyRowView: View {
    let key: PublicKeyInfo
    let backend: KeyStorageBackend
    let provenance: KeyProvenance
    let isCopied: Bool
    let onCopyPublicKey: () -> Void
    let onRename: () -> Void
    let onDelete: () -> Void

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            HStack(spacing: 8) {
                Text(key.label)
                    .font(.headline)
                Spacer()
                if provenance != .paperRecovery {
                    StorageBackendBadge(backend: backend)
                }
                Menu {
                    Button(action: onRename) {
                        Label("Rename Key…", systemImage: "pencil")
                    }
                    Divider()
                    Button(role: .destructive, action: onDelete) {
                        Label(
                            provenance == .paperRecovery ? "Wipe Recovery Key…" : "Delete Key…",
                            systemImage: "trash"
                        )
                    }
                } label: {
                    Image(systemName: "ellipsis.circle")
                        .font(.title3)
                        .foregroundStyle(.secondary)
                        .accessibilityLabel("Key Actions")
                }
                .buttonStyle(.borderless)
            }

            if provenance == .paperRecovery {
                VStack(alignment: .leading, spacing: 4) {
                    PaperRecoveryBadge(title: "Paper Recovery (Temp)", color: .red)
                    Label(backend.badgeTitle, systemImage: backend.systemImageName)
                        .font(.caption2.weight(.medium))
                        .foregroundStyle(.red)
                }
            }

            Text(key.algorithm)
                .font(.caption.monospaced())
                .foregroundStyle(.secondary)

            Text(key.fingerprint)
                .font(.caption2.monospaced())
                .foregroundStyle(.secondary)
                .textSelection(.enabled)

            HStack {
                Button(action: onCopyPublicKey) {
                    Label(
                        isCopied ? "Copied OpenSSH Public Key" : "Copy authorized_keys Line",
                        systemImage: isCopied ? "checkmark" : "doc.on.doc"
                    )
                    .font(.caption)
                }
                .buttonStyle(.bordered)
                Spacer()
            }
            .padding(.top, 2)
        }
        .padding(.vertical, 4)
    }
}

struct PaperBackupRowView: View {
    let record: PaperBackupRecord
    let copiedToken: String?
    let onCopyDirectKey: () -> Void
    let onCopyCALine: () -> Void
    let onTestScan: () -> Void
    let onRemove: () -> Void

    private var copiedDirect: Bool {
        copiedToken == "\(record.id):direct"
    }

    private var copiedCA: Bool {
        copiedToken == "\(record.id):ca"
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            HStack(spacing: 8) {
                Text(record.label)
                    .font(.headline)
                Spacer()
                Menu {
                    Button(action: onTestScan) {
                        Label("Test Scan Backup…", systemImage: "qrcode.viewfinder")
                    }
                    Divider()
                    Button(role: .destructive, action: onRemove) {
                        Label("Remove Reference…", systemImage: "trash")
                    }
                } label: {
                    Image(systemName: "ellipsis.circle")
                        .font(.title3)
                        .foregroundStyle(.secondary)
                        .accessibilityLabel("Paper Backup Actions")
                }
                .buttonStyle(.borderless)
            }

            PaperRecoveryBadge(title: "Paper Backup (Off-Device)", color: .orange)

            Text("Sheet Verified — Enroll & Test · Verified \(record.lastVerifiedAt.formatted(date: .abbreviated, time: .shortened))")
                .font(.caption)
                .foregroundStyle(.orange)

            Text(record.algorithm)
                .font(.caption.monospaced())
                .foregroundStyle(.secondary)

            Text(record.fingerprint)
                .font(.caption2.monospaced())
                .foregroundStyle(.secondary)
                .textSelection(.enabled)

            VStack(alignment: .leading, spacing: 8) {
                HStack(spacing: 8) {
                    copyDirectButton
                    copyCAButton
                    Spacer(minLength: 0)
                }

                HStack(spacing: 8) {
                    testScanButton
                    Spacer(minLength: 0)
                }

                Text("Replace <user> with SSH username(s) for CA lines.")
                    .font(.caption2)
                    .foregroundStyle(.secondary)
            }
            .padding(.top, 2)
        }
        .padding(.vertical, 4)
    }

    private var copyDirectButton: some View {
        Button(action: onCopyDirectKey) {
            Label(
                copiedDirect ? "Copied Direct" : "Copy Direct Key",
                systemImage: copiedDirect ? "checkmark" : "doc.on.doc"
            )
            .font(.caption)
            .lineLimit(1)
        }
        .buttonStyle(.bordered)
        .controlSize(.small)
    }

    private var copyCAButton: some View {
        Button(action: onCopyCALine) {
            Label(
                copiedCA ? "Copied CA" : "Copy CA Line",
                systemImage: copiedCA ? "checkmark" : "doc.on.doc"
            )
            .font(.caption)
            .lineLimit(1)
        }
        .buttonStyle(.bordered)
        .controlSize(.small)
    }

    private var testScanButton: some View {
        Button(action: onTestScan) {
            Label("Test Scan Backup…", systemImage: "qrcode.viewfinder")
                .font(.caption)
                .lineLimit(1)
        }
        .buttonStyle(.bordered)
        .controlSize(.small)
        .accessibilityLabel("Test Scan Paper Backup")
    }
}

struct PaperRecoveryBadge: View {
    let title: String
    let color: Color

    var body: some View {
        Label(title, systemImage: PaperRecoveryIcon.symbolName)
            .font(.caption2.weight(.semibold))
            .padding(.horizontal, 8)
            .padding(.vertical, 4)
            .foregroundStyle(color)
            .background(
                Capsule()
                    .fill(color.opacity(0.14))
            )
    }
}

private struct StorageBackendBadge: View {
    let backend: KeyStorageBackend

    var body: some View {
        Label(backend.badgeTitle, systemImage: backend.systemImageName)
            .font(.caption2.weight(.semibold))
            .padding(.horizontal, 8)
            .padding(.vertical, 4)
            .foregroundStyle(backend == .secureEnclave ? Color.green : Color.orange)
            .background(
                Capsule()
                    .fill(backend == .secureEnclave ? Color.green.opacity(0.14) : Color.orange.opacity(0.14))
            )
    }
}

struct NewKeySheet: View {
    @Environment(\.dismiss) private var dismiss
    @Bindable var appState: AppState
    @State private var label: String = UIDevice.current.userInterfaceIdiom == .pad ? "iPad Primary" : "iPhone Primary"
    @State private var selectedAlgorithm: KeyAlgorithm = Self.defaultAlgorithm

    private static var defaultAlgorithm: KeyAlgorithm {
        if #available(iOS 26.0, *) {
            return .mldsa87P384
        }
        return .p384
    }

    private static func isAlgorithmSupported(_ algo: KeyAlgorithm) -> Bool {
        switch algo {
        case .mldsa87P384:
            if #available(iOS 26.0, *) {
                return true
            }
            return false
        case .p384, .p521, .mldsa44Ed25519:
            return true
        }
    }

    var body: some View {
        NavigationStack {
            Form {
                if let errorMessage = appState.lastError {
                    Section {
                        Label {
                            Text(errorMessage)
                                .font(.subheadline)
                                .textSelection(.enabled)
                        } icon: {
                            Image(systemName: "exclamationmark.triangle.fill")
                        }
                        .foregroundStyle(.red)
                    }
                }

                Section("Key Label") {
                    TextField("e.g. iPhone Primary, iPad Primary, Work CA", text: $label)
                        .autocorrectionDisabled()
                }

                Section {
                    ForEach(KeyAlgorithm.allCases.filter(\.isPrimary)) { algo in
                        algorithmRow(algo)
                    }
                } header: {
                    Text("Recommended (Secure Enclave Preferred)")
                } footer: {
                    Text("ML-DSA-87 + P-384 is the recommended post-quantum hybrid (requires iOS 26+ and OpenSSH 10.7+). Use NIST P-384 for GitHub and servers running older OpenSSH. Both use Secure Enclave on supported hardware and fall back to device-only biometric Keychain otherwise — each key shows its actual storage badge.")
                }

                Section {
                    ForEach(KeyAlgorithm.allCases.filter { !$0.isPrimary }) { algo in
                        algorithmRow(algo)
                    }
                } header: {
                    Text("Compatibility (Keychain Device-Only)")
                } footer: {
                    Text("Stored in device-only biometric Keychain (ThisDeviceOnly + biometryCurrentSet, never iCloud-synced). Resetting Face ID or restoring from iCloud will not preserve these keys; private key bytes are zeroed immediately after signing.")
                }
            }
            .navigationTitle("New Signing Key")
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Cancel") { dismiss() }
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button("Create") {
                        Task {
                            appState.lastError = nil
                            await appState.generateKey(algorithm: selectedAlgorithm, label: label)
                            if appState.lastError == nil {
                                dismiss()
                            }
                        }
                    }
                    .disabled(
                        !Self.isAlgorithmSupported(selectedAlgorithm)
                            || label.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
                            || appState.isBusy
                    )
                }
            }
            .onChange(of: label) { _, _ in
                appState.lastError = nil
            }
            .onChange(of: selectedAlgorithm) { _, _ in
                appState.lastError = nil
            }
            .onDisappear {
                appState.lastError = nil
            }
        }
    }

    private func algorithmRow(_ algo: KeyAlgorithm) -> some View {
        let supported = Self.isAlgorithmSupported(algo)
        return Button {
            selectedAlgorithm = algo
        } label: {
            HStack(alignment: .top, spacing: 10) {
                Image(systemName: selectedAlgorithm == algo ? "checkmark.circle.fill" : "circle")
                    .foregroundStyle(selectedAlgorithm == algo ? Color.accentColor : .secondary)
                    .padding(.top, 2)
                VStack(alignment: .leading, spacing: 3) {
                    Text(algo.displayName)
                        .font(.subheadline.weight(.semibold))
                        .foregroundStyle(.primary)
                    Text(algo.rawValue)
                        .font(.caption2.monospaced())
                        .foregroundStyle(.secondary)
                    Text(algo.subtitle)
                        .font(.caption)
                        .foregroundStyle(.secondary)
                    if !supported {
                        Text("Requires iOS 26 or later on this device.")
                            .font(.caption2.weight(.medium))
                            .foregroundStyle(.orange)
                    }
                }
            }
            .opacity(supported ? 1 : 0.5)
        }
        .buttonStyle(.plain)
        .disabled(!supported)
    }
}

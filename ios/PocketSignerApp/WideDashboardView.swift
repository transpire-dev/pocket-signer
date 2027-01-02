// Copyright 2027 Gavin Carothers
// SPDX-License-Identifier: Apache-2.0

import PocketSignerKit
import SwiftUI
import UIKit

/// Single-screen desk-companion layout for wide iPad windows (no tab bar):
/// Approve + Recent Activity on the left, Keys + Paired Macs on the right,
/// and Settings in a toolbar sheet.
struct WideDashboardView: View {
    @Bindable var appState: AppState
    let onShowSettings: () -> Void
    let onShowNewKey: () -> Void
    let onShowCreatePaperRecovery: () -> Void
    let onShowRecoverPaperBackup: () -> Void
    let onTestPaperBackup: (PaperBackupRecord) -> Void
    let onRequestRemovePaperBackup: (PaperBackupRecord) -> Void
    let onShowPair: () -> Void
    let onRequestRename: (PublicKeyInfo) -> Void
    let onRequestDelete: (PublicKeyInfo) -> Void

    @State private var copiedKeyID: String?
    @State private var copiedBackupToken: String?

    var body: some View {
        NavigationStack {
            VStack(spacing: 0) {
                if RecoveryDragonsBanner.shouldShow(for: appState) {
                    ViewThatFits(in: .vertical) {
                        RecoveryDragonsBanner(appState: appState)
                            .padding(.horizontal, 16)
                            .padding(.vertical, 10)
                        ScrollView {
                            RecoveryDragonsBanner(appState: appState)
                                .padding(.horizontal, 16)
                                .padding(.vertical, 10)
                        }
                    }
                    .frame(maxHeight: 220)
                    Divider()
                }

                GeometryReader { proxy in
                    let rightWidth = min(max(proxy.size.width * 0.42, 340), 460)
                    HStack(alignment: .top, spacing: 0) {
                        ApproveContentView(
                            appState: appState,
                            hasBottomTabBar: false,
                            showDragonsBanner: false
                        )
                        .frame(maxWidth: .infinity, maxHeight: .infinity)

                        Divider()

                        sideColumn
                            .frame(width: rightWidth)
                            .frame(maxHeight: .infinity)
                    }
                }
            }
            .navigationTitle("Pocket Signer")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItemGroup(placement: .topBarTrailing) {
                    Button {
                        Task { await appState.refreshPending(waitSeconds: 0) }
                    } label: {
                        if appState.isBusy {
                            ProgressView()
                        } else {
                            Image(systemName: "arrow.clockwise")
                        }
                    }
                    .accessibilityLabel("Refresh Pending Requests")
                    .disabled(appState.isBusy || appState.selectedHost == nil)

                    Button(action: onShowSettings) {
                        Image(systemName: "gear")
                    }
                    .accessibilityLabel("Settings")
                }
            }
        }
    }

    private var sideColumn: some View {
        List {
            Section {
                if appState.keys.isEmpty {
                    VStack(alignment: .leading, spacing: 6) {
                        Text("No Signing Keys")
                            .font(.subheadline.weight(.semibold))
                        Text("Generate an ML-DSA-87 + P-384 or P-384 key to get started. Private keys never leave this device.")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                        Button("Recover from Paper Backup…", action: onShowRecoverPaperBackup)
                            .font(.caption)
                            .buttonStyle(.bordered)
                            .disabled(appState.isBusy)
                            .padding(.top, 2)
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
            } header: {
                HStack {
                    Text("Keys")
                        .font(.headline)
                        .foregroundStyle(.primary)
                    Spacer()
                    KeysAddMenu(
                        isDisabled: appState.isBusy,
                        onShowNewKey: onShowNewKey,
                        onShowCreatePaperRecovery: onShowCreatePaperRecovery,
                        onShowRecoverPaperBackup: onShowRecoverPaperBackup
                    ) {
                        Label("Add Key", systemImage: "plus")
                            .font(.subheadline)
                    }
                }
                .textCase(nil)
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

            Section {
                if appState.hosts.isEmpty {
                    VStack(alignment: .leading, spacing: 6) {
                        Text("No Paired Macs")
                            .font(.subheadline.weight(.semibold))
                        Text("Run 'pocket-signer pair' on your Mac or Linux host and scan the QR code or paste the pocketsigner://pair URI. Connects over tailcat (WireGuard) — no Tailscale account required.")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                        Link(destination: PocketSignerDocs.installHostCLIURL) {
                            Label("How to Install Host CLI", systemImage: "arrow.up.right.square")
                                .font(.caption)
                        }
                        .buttonStyle(.bordered)
                        .padding(.top, 2)
                    }
                    .padding(.vertical, 4)
                } else {
                    ForEach(appState.hosts) { host in
                        PairedHostRowView(
                            host: host,
                            isSelected: host.id == appState.selectedHostID,
                            localKeyCount: appState.keys.count,
                            needsSync: appState.hostsNeedingSync.contains(host.id),
                            syncError: appState.hostSyncErrors[host.id],
                            isBusy: appState.isBusy,
                            onSync: {
                                Task { await appState.syncKeys(hostID: host.id) }
                            },
                            onSelect: {
                                Task { await appState.selectHost(host.id) }
                            }
                        )
                        .swipeActions(edge: .trailing, allowsFullSwipe: false) {
                            Button(role: .destructive) {
                                Task { await appState.unpairHost(host) }
                            } label: {
                                Label("Unpair", systemImage: "trash")
                            }
                        }
                    }
                }
            } header: {
                HStack {
                    Text("Macs")
                        .font(.headline)
                        .foregroundStyle(.primary)
                    Spacer()
                    Button(action: onShowPair) {
                        Label("Pair", systemImage: "qrcode.viewfinder")
                            .font(.subheadline)
                    }
                    .disabled(appState.isBusy)
                }
                .textCase(nil)
            }
        }
        .listStyle(.insetGrouped)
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

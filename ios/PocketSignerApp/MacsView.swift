// Copyright 2027 Gavin Carothers
// SPDX-License-Identifier: Apache-2.0

import PocketSignerKit
import SwiftUI
import UIKit

struct MacsView: View {
    @Bindable var appState: AppState
    let onShowPair: () -> Void

    var body: some View {
        NavigationStack {
            Group {
                if appState.hosts.isEmpty {
                    ContentUnavailableView {
                        Label("No Paired Macs", systemImage: "desktopcomputer")
                    } description: {
                        Text("Run 'pocket-signer pair' on your Mac or Linux host and scan the QR code or paste the pocketsigner://pair URI. Connects over tailcat (WireGuard) — no Tailscale account required.")
                    } actions: {
                        Button("Pair Mac or Linux Host", action: onShowPair)
                            .buttonStyle(.borderedProminent)
                            .disabled(appState.isBusy)
                        Link(destination: PocketSignerDocs.installHostCLIURL) {
                            Label("How to Install Host CLI", systemImage: "arrow.up.right.square")
                        }
                        .buttonStyle(.bordered)
                    }
                } else {
                    List {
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
                }
            }
            .navigationTitle("Macs")
            .toolbar {
                ToolbarItem(placement: .topBarTrailing) {
                    Button(action: onShowPair) {
                        Label("Pair Mac", systemImage: "qrcode.viewfinder")
                    }
                    .disabled(appState.isBusy)
                }
            }
        }
    }
}

struct PairedHostRowView: View {
    let host: PairedHost
    let isSelected: Bool
    let localKeyCount: Int
    let needsSync: Bool
    let syncError: String?
    let isBusy: Bool
    let onSync: () -> Void
    let onSelect: () -> Void

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            HStack {
                Text(host.name)
                    .font(.headline)
                if isSelected {
                    Text("Active")
                        .font(.caption2.weight(.semibold))
                        .padding(.horizontal, 6)
                        .padding(.vertical, 2)
                        .background(Color.accentColor.opacity(0.15))
                        .foregroundStyle(Color.accentColor)
                        .clipShape(Capsule())
                }
                Spacer()
            }

            Text("ID: \(host.id)")
                .font(.caption2.monospaced())
                .foregroundStyle(.secondary)

            Text("Paired \(host.pairedAt.formatted(date: .abbreviated, time: .shortened))")
                .font(.caption)
                .foregroundStyle(.secondary)

            HostSyncStatusLabel(
                syncedKeyCount: host.syncedKeyCount,
                localKeyCount: localKeyCount,
                lastSyncedAt: host.lastSyncedAt,
                needsSync: needsSync
            )

            if let syncError, !syncError.isEmpty {
                Label {
                    Text(syncError)
                        .font(.caption2)
                        .foregroundStyle(.primary)
                        .textSelection(.enabled)
                } icon: {
                    Image(systemName: "exclamationmark.triangle.fill")
                        .foregroundStyle(.orange)
                }
                .padding(8)
                .frame(maxWidth: .infinity, alignment: .leading)
                .background(Color.orange.opacity(0.12))
                .clipShape(RoundedRectangle(cornerRadius: 8))
            }

            HStack(spacing: 10) {
                Button(action: onSync) {
                    Label("Sync Keys", systemImage: "arrow.triangle.2.circlepath")
                        .font(.caption)
                }
                .buttonStyle(.bordered)
                .disabled(isBusy)

                if !isSelected {
                    Button("Select", action: onSelect)
                        .font(.caption)
                        .buttonStyle(.bordered)
                        .disabled(isBusy)
                }
            }
            .padding(.top, 2)
        }
        .padding(.vertical, 4)
    }
}

struct PairMacSheet: View {
    @Environment(\.dismiss) private var dismiss
    @Bindable var appState: AppState
    @State private var uriText: String
    @State private var scannerWarning: String?
    @State private var scannerResetToken = UUID()
    @State private var hasScannedPairingQR = false
    @Binding var deviceName: String

    init(appState: AppState, initialURI: String, deviceName: Binding<String>) {
        self.appState = appState
        _uriText = State(initialValue: initialURI)
        _deviceName = deviceName
    }

    var body: some View {
        NavigationStack {
            ScrollView {
                VStack(spacing: 16) {
                    QRScannerView(
                        mode: .pairing,
                        resetToken: scannerResetToken,
                        onScan: { scanned in
                            scannerWarning = nil
                            hasScannedPairingQR = true
                            uriText = scanned
                        },
                        onRejectedScan: { message in
                            scannerWarning = message
                        }
                    )
                    .frame(height: 260)
                    .clipShape(RoundedRectangle(cornerRadius: 16))

                    if let scannerWarning {
                        Label(scannerWarning, systemImage: "exclamationmark.triangle.fill")
                            .font(.caption)
                            .foregroundStyle(.orange)
                            .frame(maxWidth: .infinity, alignment: .leading)
                    }

                    if hasScannedPairingQR {
                        Button {
                            hasScannedPairingQR = false
                            scannerWarning = nil
                            scannerResetToken = UUID()
                        } label: {
                            Label("Scan Again", systemImage: "qrcode.viewfinder")
                                .font(.caption)
                        }
                        .buttonStyle(.bordered)
                        .frame(maxWidth: .infinity, alignment: .leading)
                    }

                    VStack(alignment: .leading, spacing: 8) {
                        Text("Device Name (shown on Mac)")
                            .font(.caption.weight(.semibold))
                            .foregroundStyle(.secondary)
                        TextField("iPhone / iPad", text: $deviceName)
                            .textFieldStyle(.roundedBorder)
                            .autocorrectionDisabled()
                    }

                    VStack(alignment: .leading, spacing: 8) {
                        Text("Pairing URI (scan QR above or paste manually)")
                            .font(.caption.weight(.semibold))
                            .foregroundStyle(.secondary)
                        TextField("pocketsigner://pair?v=1&addr=...&token=...", text: $uriText, axis: .vertical)
                            .lineLimit(3...5)
                            .font(.caption.monospaced())
                            .textFieldStyle(.roundedBorder)
                            .autocorrectionDisabled()
                            .textInputAutocapitalization(.never)
                    }

                    if let errorMessage = appState.lastError {
                        Label {
                            Text(errorMessage)
                                .font(.caption)
                                .foregroundStyle(.primary)
                                .textSelection(.enabled)
                        } icon: {
                            Image(systemName: "exclamationmark.triangle.fill")
                                .foregroundStyle(.red)
                        }
                        .padding(10)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .background(Color.red.opacity(0.12))
                        .clipShape(RoundedRectangle(cornerRadius: 10))
                    }

                    Button {
                        Task {
                            appState.lastError = nil
                            await appState.pair(
                                uriString: uriText,
                                deviceName: deviceName.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
                                    ? UIDevice.current.name
                                    : deviceName
                            )
                            if appState.lastError == nil {
                                dismiss()
                            }
                        }
                    } label: {
                        Label("Pair with Mac", systemImage: "link.badge.plus")
                            .frame(maxWidth: .infinity)
                    }
                    .buttonStyle(.borderedProminent)
                    .disabled(uriText.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty || appState.isBusy)

                    Link(destination: PocketSignerDocs.installHostCLIURL) {
                        Label("Need the host CLI? See Install Guide", systemImage: "arrow.up.right.square")
                            .font(.caption)
                    }
                    .padding(.top, 2)
                }
                .padding()
            }
            .navigationTitle("Pair Mac")
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Cancel") {
                        appState.pendingPairingURI = nil
                        dismiss()
                    }
                }
            }
            .onChange(of: uriText) { _, _ in
                scannerWarning = nil
                appState.lastError = nil
            }
            .onChange(of: appState.pendingPairingURI) { _, newValue in
                if let newValue {
                    scannerWarning = nil
                    appState.lastError = nil
                    uriText = newValue.rawURI
                }
            }
            .onDisappear {
                appState.lastError = nil
            }
        }
    }
}

struct HostSyncStatusLabel: View {
    let syncedKeyCount: Int?
    let localKeyCount: Int
    let lastSyncedAt: Date?
    let needsSync: Bool

    var body: some View {
        let state = displayState
        Label(state.text, systemImage: state.symbol)
            .font(.caption)
            .foregroundStyle(state.color)
    }

    private var displayState: (text: String, symbol: String, color: Color) {
        if needsSync {
            if let syncedKeyCount {
                if syncedKeyCount > localKeyCount {
                    return ("Needs sync (Mac has \(syncedKeyCount), device has \(localKeyCount))", "exclamationmark.triangle.fill", .orange)
                }
                if syncedKeyCount < localKeyCount {
                    let localUnit = localKeyCount == 1 ? "key" : "keys"
                    return ("Needs sync (\(syncedKeyCount) of \(localKeyCount) \(localUnit))", "exclamationmark.triangle.fill", .orange)
                }
            }
            return ("Needs sync", "exclamationmark.triangle.fill", .orange)
        }
        guard let syncedKeyCount else {
            return ("Sync status unknown", "arrow.triangle.2.circlepath", .secondary)
        }
        let unit = syncedKeyCount == 1 ? "key" : "keys"
        let timeSuffix = lastSyncedAt.map { " · \($0.formatted(date: .omitted, time: .shortened))" } ?? ""
        if syncedKeyCount == localKeyCount {
            return ("\(syncedKeyCount) \(unit) synced\(timeSuffix)", "checkmark.circle.fill", .secondary)
        }
        if syncedKeyCount < localKeyCount {
            let localUnit = localKeyCount == 1 ? "key" : "keys"
            return ("\(syncedKeyCount) of \(localKeyCount) \(localUnit) synced", "exclamationmark.triangle.fill", .orange)
        }
        return ("\(syncedKeyCount) synced · \(localKeyCount) on device", "exclamationmark.triangle.fill", .orange)
    }
}

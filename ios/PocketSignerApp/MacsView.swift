// Copyright 2027 Gavin Carothers
// SPDX-License-Identifier: Apache-2.0

import PocketSignerKit
import SwiftUI
import UIKit

struct MacsView: View {
    @Bindable var appState: AppState
    @State private var showingPairSheet = false
    @State private var manualURI: String = ""
    @State private var deviceName: String = UIDevice.current.name

    var body: some View {
        NavigationStack {
            Group {
                if appState.hosts.isEmpty {
                    ContentUnavailableView(
                        "No Paired Macs",
                        systemImage: "desktopcomputer",
                        description: Text("Run 'pocket-signer pair' on your Mac and scan the QR code or paste the pocketsigner://pair URI.")
                    )
                } else {
                    List {
                        ForEach(appState.hosts) { host in
                            VStack(alignment: .leading, spacing: 6) {
                                HStack {
                                    Text(host.name)
                                        .font(.headline)
                                    if host.id == appState.selectedHostID {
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
                                    localKeyCount: appState.keys.count,
                                    lastSyncedAt: host.lastSyncedAt
                                )

                                HStack(spacing: 10) {
                                    Button {
                                        Task { await appState.syncKeys(hostID: host.id) }
                                    } label: {
                                        Label("Sync Keys", systemImage: "arrow.triangle.2.circlepath")
                                            .font(.caption)
                                    }
                                    .buttonStyle(.bordered)
                                    .disabled(appState.isBusy)

                                    if host.id != appState.selectedHostID {
                                        Button("Select") {
                                            Task { await appState.selectHost(host.id) }
                                        }
                                        .font(.caption)
                                        .buttonStyle(.bordered)
                                        .disabled(appState.isBusy)
                                    }
                                }
                                .padding(.top, 2)
                            }
                            .padding(.vertical, 4)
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
                    Button {
                        showingPairSheet = true
                    } label: {
                        Label("Pair Mac", systemImage: "qrcode.viewfinder")
                    }
                    .disabled(appState.isBusy)
                }
            }
            .sheet(isPresented: $showingPairSheet) {
                PairMacSheet(
                    appState: appState,
                    initialURI: appState.pendingPairingURI?.rawURI ?? manualURI,
                    deviceName: $deviceName
                )
            }
            .onChange(of: appState.pendingPairingURI) { _, newValue in
                if let newValue {
                    manualURI = newValue.rawURI
                    showingPairSheet = true
                }
            }
        }
    }
}

private struct PairMacSheet: View {
    @Environment(\.dismiss) private var dismiss
    @Bindable var appState: AppState
    @State private var uriText: String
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
                    QRScannerView { scanned in
                        uriText = scanned
                    }
                    .frame(height: 260)
                    .clipShape(RoundedRectangle(cornerRadius: 16))

                    VStack(alignment: .leading, spacing: 8) {
                        Text("Device Name (shown on Mac)")
                            .font(.caption.weight(.semibold))
                            .foregroundStyle(.secondary)
                        TextField("iPhone", text: $deviceName)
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

                    Button {
                        Task {
                            await appState.pair(
                                uriString: uriText,
                                deviceName: deviceName.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
                                    ? "iPhone"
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
        }
    }
}

private struct HostSyncStatusLabel: View {
    let syncedKeyCount: Int?
    let localKeyCount: Int
    let lastSyncedAt: Date?

    var body: some View {
        let state = displayState
        Label(state.text, systemImage: state.symbol)
            .font(.caption)
            .foregroundStyle(state.color)
    }

    private var displayState: (text: String, symbol: String, color: Color) {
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

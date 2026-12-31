// Copyright 2027 Gavin Carothers
// SPDX-License-Identifier: Apache-2.0

import PocketSignerKit
import SwiftUI
import UIKit

enum ActiveSheet: String, Identifiable {
    case settings
    case newKey
    case pair

    var id: String { rawValue }
}

struct ContentView: View {
    @Environment(\.verticalSizeClass) private var verticalSizeClass
    @Bindable var appState: AppState

    /// Threshold for switching from the compact 4-tab layout (iPhone / narrow iPad Split View)
    /// to the single-screen wide dashboard (iPad landscape / wide windows).
    private static let wideDashboardMinWidth: CGFloat = 840

    // Hoisted modal/dialog state stays alive across compact <-> wide layout transitions
    // (for example, rotating an iPad across 840pt while scanning a pairing QR code).
    @State private var activeSheet: ActiveSheet?
    @State private var deviceName: String = UIDevice.current.name
    @State private var keyToDelete: PublicKeyInfo?
    @State private var keyToRename: PublicKeyInfo?
    @State private var renameDraft: String = ""

    var body: some View {
        GeometryReader { proxy in
            if verticalSizeClass == .regular && proxy.size.width >= Self.wideDashboardMinWidth {
                WideDashboardView(
                    appState: appState,
                    onShowSettings: { activeSheet = .settings },
                    onShowNewKey: { activeSheet = .newKey },
                    onShowPair: { activeSheet = .pair },
                    onRequestRename: startRename,
                    onRequestDelete: { keyToDelete = $0 }
                )
            } else {
                compactTabView
            }
        }
        .sheet(item: $activeSheet, onDismiss: {
            if activeSheet != .pair && appState.pendingPairingURI != nil {
                appState.pendingPairingURI = nil
            }
        }) { sheet in
            switch sheet {
            case .settings:
                SettingsView(appState: appState, showDoneButton: true)
            case .newKey:
                NewKeySheet(appState: appState)
            case .pair:
                PairMacSheet(
                    appState: appState,
                    initialURI: appState.pendingPairingURI?.rawURI ?? "",
                    deviceName: $deviceName
                )
            }
        }
        .confirmationDialog(
            "Delete Key?",
            isPresented: Binding(
                get: { keyToDelete != nil },
                set: { if !$0 { keyToDelete = nil } }
            ),
            presenting: keyToDelete
        ) { key in
            Button("Delete '\(key.label)'", role: .destructive) {
                Task { await appState.deleteKey(key) }
            }
        } message: { _ in
            Text("This permanently removes the private key from this device. It cannot be recovered.")
        }
        .alert(
            "Rename Key",
            isPresented: Binding(
                get: { keyToRename != nil },
                set: { if !$0 { keyToRename = nil } }
            ),
            presenting: keyToRename
        ) { key in
            TextField("Key Label", text: $renameDraft)
                .autocorrectionDisabled()
            Button("Save") {
                let target = key
                let draft = renameDraft
                keyToRename = nil
                Task { await appState.renameKey(target, to: draft) }
            }
            .disabled(renameDraft.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty || appState.isBusy)
            Button("Cancel", role: .cancel) {
                keyToRename = nil
            }
        } message: { _ in
            Text("Updates this key's label locally and syncs it to paired Macs.")
        }
        .alert(
            "Pocket Signer",
            isPresented: Binding(
                get: { appState.lastError != nil },
                set: { if !$0 { appState.lastError = nil } }
            )
        ) {
            Button("OK", role: .cancel) {
                appState.lastError = nil
            }
        } message: {
            Text(appState.lastError ?? "")
        }
        .onAppear {
            if appState.pendingPairingURI != nil {
                activeSheet = .pair
            }
        }
        .onChange(of: appState.pendingPairingURI) { _, newValue in
            if newValue != nil {
                activeSheet = .pair
            }
        }
        .onChange(of: appState.highlightedRequestID) { _, newValue in
            if newValue != nil && activeSheet != nil {
                activeSheet = nil
            }
        }
    }

    private func startRename(_ key: PublicKeyInfo) {
        renameDraft = key.label
        keyToRename = key
    }

    private var compactTabView: some View {
        TabView(selection: $appState.selectedTab) {
            ApproveView(appState: appState)
                .tabItem {
                    Label("Approve", systemImage: "checkmark.shield")
                }
                .badge(appState.pendingRequests.count)
                .tag(AppTab.approve)

            KeysView(
                appState: appState,
                onShowNewKey: { activeSheet = .newKey },
                onRequestRename: startRename,
                onRequestDelete: { keyToDelete = $0 }
            )
                .tabItem {
                    Label("Keys", systemImage: "key.fill")
                }
                .tag(AppTab.keys)

            MacsView(
                appState: appState,
                onShowPair: { activeSheet = .pair }
            )
                .tabItem {
                    Label("Macs", systemImage: "desktopcomputer")
                }
                .tag(AppTab.macs)

            SettingsView(appState: appState)
                .tabItem {
                    Label("Settings", systemImage: "gear")
                }
                .tag(AppTab.settings)
        }
    }
}

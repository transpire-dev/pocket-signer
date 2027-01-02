// Copyright 2027 Gavin Carothers
// SPDX-License-Identifier: Apache-2.0

import PocketSignerKit
import SwiftUI
import UIKit

enum ActiveSheet: Identifiable {
    case settings
    case newKey
    case pair
    case createPaperRecovery
    case recoverPaperBackup
    case testPaperBackup(PaperBackupRecord)

    var id: String {
        switch self {
        case .settings:
            return "settings"
        case .newKey:
            return "newKey"
        case .pair:
            return "pair"
        case .createPaperRecovery:
            return "createPaperRecovery"
        case .recoverPaperBackup:
            return "recoverPaperBackup"
        case .testPaperBackup(let record):
            return "testPaperBackup:\(record.id)"
        }
    }

    var isPaperRecoveryWizard: Bool {
        switch self {
        case .createPaperRecovery, .recoverPaperBackup, .testPaperBackup:
            return true
        case .settings, .newKey, .pair:
            return false
        }
    }

    var displaysLastErrorInline: Bool {
        switch self {
        case .newKey, .pair:
            return true
        case .settings, .createPaperRecovery, .recoverPaperBackup, .testPaperBackup:
            return false
        }
    }
}

private enum DeferredDeepLink {
    case pair
    case approve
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
    @State private var deferredDeepLink: DeferredDeepLink?
    @State private var deviceName: String = UIDevice.current.name
    @State private var keyToDelete: PublicKeyInfo?
    @State private var paperBackupToRemove: PaperBackupRecord?
    @State private var keyToRename: PublicKeyInfo?
    @State private var renameDraft: String = ""

    private var isDeletingPaperRecovery: Bool {
        keyToDelete.map { appState.provenance(for: $0) == .paperRecovery } ?? false
    }

    var body: some View {
        GeometryReader { proxy in
            if verticalSizeClass == .regular && proxy.size.width >= Self.wideDashboardMinWidth {
                WideDashboardView(
                    appState: appState,
                    onShowSettings: { activeSheet = .settings },
                    onShowNewKey: { activeSheet = .newKey },
                    onShowCreatePaperRecovery: { activeSheet = .createPaperRecovery },
                    onShowRecoverPaperBackup: { activeSheet = .recoverPaperBackup },
                    onTestPaperBackup: { activeSheet = .testPaperBackup($0) },
                    onRequestRemovePaperBackup: { paperBackupToRemove = $0 },
                    onShowPair: { activeSheet = .pair },
                    onRequestRename: startRename,
                    onRequestDelete: { keyToDelete = $0 }
                )
            } else {
                compactTabView
            }
        }
        .sheet(item: $activeSheet, onDismiss: handleSheetDismiss) { sheet in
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
            case .createPaperRecovery:
                PaperRecoveryCreateSheet(appState: appState)
            case .recoverPaperBackup:
                PaperRecoveryRestoreSheet(appState: appState)
            case .testPaperBackup(let record):
                PaperRecoveryDrillSheet(appState: appState, record: record)
            }
        }
        .confirmationDialog(
            isDeletingPaperRecovery ? RecoveryWipeCopy.title : "Delete Key?",
            isPresented: Binding(
                get: { keyToDelete != nil },
                set: { if !$0 { keyToDelete = nil } }
            ),
            presenting: keyToDelete
        ) { key in
            if appState.provenance(for: key) == .paperRecovery {
                Button(RecoveryWipeCopy.confirmButton, role: .destructive) {
                    Task { await appState.wipeActiveRecoveryKey() }
                }
            } else {
                Button("Delete '\(key.label)'", role: .destructive) {
                    Task { await appState.deleteKey(key) }
                }
            }
        } message: { key in
            if appState.provenance(for: key) == .paperRecovery {
                Text(RecoveryWipeCopy.message)
            } else {
                Text("This permanently removes the private key from this device. It cannot be recovered.")
            }
        }
        .confirmationDialog(
            "Remove Paper Backup Reference?",
            isPresented: Binding(
                get: { paperBackupToRemove != nil },
                set: { if !$0 { paperBackupToRemove = nil } }
            ),
            presenting: paperBackupToRemove
        ) { record in
            Button("Remove '\(record.label)'", role: .destructive) {
                Task { await appState.removePaperBackupReference(record) }
            }
        } message: { _ in
            Text("This only removes the local public-key reference from this device. Your printed paper sheet and any server enrollment remain valid.")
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
                get: { appState.lastError != nil && activeSheet?.displaysLastErrorInline != true },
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
            if appState.pendingPairingURI != nil && activeSheet?.isPaperRecoveryWizard != true {
                activeSheet = .pair
            }
        }
        .onChange(of: appState.pendingPairingURI) { _, newValue in
            guard newValue != nil else { return }
            if activeSheet?.isPaperRecoveryWizard == true {
                deferredDeepLink = .pair
            } else {
                activeSheet = .pair
            }
        }
        .onChange(of: appState.highlightedRequestID) { _, newValue in
            guard newValue != nil else { return }
            if activeSheet?.isPaperRecoveryWizard == true {
                deferredDeepLink = .approve
            } else if activeSheet != nil {
                activeSheet = nil
            }
        }
    }

    private func handleSheetDismiss() {
        // Wait until the sheet is actually gone before handling queued deep links or clearing URIs.
        guard activeSheet == nil else { return }
        if let deferred = deferredDeepLink {
            deferredDeepLink = nil
            switch deferred {
            case .pair:
                if appState.pendingPairingURI != nil {
                    activeSheet = .pair
                }
            case .approve:
                if appState.highlightedRequestID != nil {
                    appState.selectedTab = .approve
                }
                if appState.pendingPairingURI != nil {
                    appState.pendingPairingURI = nil
                }
            }
            return
        }
        if appState.pendingPairingURI != nil {
            appState.pendingPairingURI = nil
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
                onShowCreatePaperRecovery: { activeSheet = .createPaperRecovery },
                onShowRecoverPaperBackup: { activeSheet = .recoverPaperBackup },
                onTestPaperBackup: { activeSheet = .testPaperBackup($0) },
                onRequestRemovePaperBackup: { paperBackupToRemove = $0 },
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

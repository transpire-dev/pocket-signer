// Copyright 2027 Gavin Carothers
// SPDX-License-Identifier: Apache-2.0

import PocketSignerKit
import SwiftUI

struct ContentView: View {
    @Bindable var appState: AppState

    /// Threshold for switching from the compact 4-tab layout (iPhone / narrow iPad Split View)
    /// to the single-screen wide dashboard (iPad landscape / wide windows).
    private static let wideDashboardMinWidth: CGFloat = 840

    var body: some View {
        GeometryReader { proxy in
            if proxy.size.width >= Self.wideDashboardMinWidth {
                WideDashboardView(appState: appState)
            } else {
                compactTabView
            }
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
    }

    private var compactTabView: some View {
        TabView(selection: $appState.selectedTab) {
            ApproveView(appState: appState)
                .tabItem {
                    Label("Approve", systemImage: "checkmark.shield")
                }
                .badge(appState.pendingRequests.count)
                .tag(AppTab.approve)

            KeysView(appState: appState)
                .tabItem {
                    Label("Keys", systemImage: "key.fill")
                }
                .tag(AppTab.keys)

            MacsView(appState: appState)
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

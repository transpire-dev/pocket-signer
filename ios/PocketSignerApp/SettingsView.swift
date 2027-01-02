// Copyright 2027 Gavin Carothers
// SPDX-License-Identifier: Apache-2.0

import PocketSignerKit
import SwiftUI
import UIKit

struct SettingsView: View {
    @Environment(\.dismiss) private var dismiss
    @Bindable var appState: AppState
    var showDoneButton: Bool = false
    @State private var copiedToken = false
    @State private var navigationPath: [PocketSignerDocs.Guide] = []
    @ScaledMetric(relativeTo: .body) private var guideIconWidth: CGFloat = 22

    var body: some View {
        NavigationStack(path: $navigationPath) {
            List {
                Section {
                    Picker("Retention", selection: Binding(
                        get: { appState.historyRetention },
                        set: { appState.setHistoryRetention($0) }
                    )) {
                        ForEach(HistoryRetention.allCases) { retention in
                            Text(retention.displayName).tag(retention)
                        }
                    }

                    LabeledContent("Stored Entries", value: "\(appState.history.count)")

                    Button("Clear History Now", role: .destructive) {
                        appState.clearHistory()
                    }
                    .disabled(appState.history.isEmpty)
                } header: {
                    Text("History")
                } footer: {
                    Text("Stores summary metadata only (never raw payloads or keys), stays device-only (excluded from backups), and auto-expires.")
                }

                Section("APNs Push Status") {
                    Text(appState.apnsStatusMessage)
                        .font(.caption)
                        .foregroundStyle(.secondary)

                    if let token = appState.apnsDeviceToken {
                        VStack(alignment: .leading, spacing: 6) {
                            Text("APNs Device Token")
                                .font(.caption.weight(.semibold))
                            Text(token)
                                .font(.caption2.monospaced())
                                .textSelection(.enabled)
                            Button {
                                UIPasteboard.general.string = token
                                copiedToken = true
                            } label: {
                                Label(
                                    copiedToken ? "Copied Token" : "Copy APNs Token",
                                    systemImage: copiedToken ? "checkmark" : "doc.on.doc"
                                )
                                .font(.caption)
                            }
                            .buttonStyle(.bordered)
                        }
                        .padding(.vertical, 4)
                    } else {
                        Text("Public TestFlight runs no hosted push relay — use '--mode none', 'ntfy', or 'webhook'. Self-builders with a paid Apple Developer team can enable direct APNs via ios/Local.xcconfig and PocketSignerPush.entitlements.")
                            .font(.caption2)
                            .foregroundStyle(.tertiary)
                    }
                }

                Section {
                    ForEach(PocketSignerDocs.inAppGuides) { guide in
                        NavigationLink(value: guide) {
                            guideRowLabel(guide)
                        }
                    }
                } header: {
                    Text("In-App Guides")
                } footer: {
                    Text("Bundled offline from the Pocket Signer documentation.")
                }

                Section {
                    ForEach(PocketSignerDocs.onlineGuides) { guide in
                        Link(destination: guide.url) {
                            HStack(spacing: 12) {
                                guideRowLabel(guide)
                                Spacer()
                                Image(systemName: "arrow.up.right")
                                    .font(.caption2)
                                    .foregroundStyle(.tertiary)
                                    .accessibilityHidden(true)
                            }
                        }
                    }
                } header: {
                    Text("Online Documentation")
                } footer: {
                    Text("Opens in Safari at pocket-signer.readthedocs.io.")
                }
            }
            .navigationTitle("Settings")
            .navigationDestination(for: PocketSignerDocs.Guide.self) { guide in
                InAppGuideView(guide: guide) { linkedGuide in
                    navigationPath.append(linkedGuide)
                }
            }
            .toolbar {
                if showDoneButton {
                    ToolbarItem(placement: .confirmationAction) {
                        Button("Done") { dismiss() }
                    }
                }
            }
        }
    }

    private func guideRowLabel(_ guide: PocketSignerDocs.Guide) -> some View {
        HStack(spacing: 12) {
            Image(systemName: guide.systemImage)
                .foregroundStyle(Color.accentColor)
                .frame(width: guideIconWidth)
                .accessibilityHidden(true)
            VStack(alignment: .leading, spacing: 2) {
                Text(guide.title)
                    .font(.subheadline.weight(.medium))
                    .foregroundStyle(.primary)
                Text(guide.subtitle)
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
        }
        .padding(.vertical, 2)
    }
}

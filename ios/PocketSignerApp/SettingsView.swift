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

    var body: some View {
        NavigationStack {
            List {
                Section("Workflows") {
                    VStack(alignment: .leading, spacing: 6) {
                        Text("Daily Short-Lived Certificates (Recommended)")
                            .font(.subheadline.weight(.semibold))
                        Text("Run 'pocket-signer cert mint' once each morning and approve in this app. Zero push servers, zero third-party wake-up metadata, and your Mac only holds a short-lived ephemeral cert.")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                    .padding(.vertical, 2)

                    VStack(alignment: .leading, spacing: 6) {
                        Text("Per-Connection Signing + Wake-Up Push")
                            .font(.subheadline.weight(.semibold))
                        Text("Configure 'pocket-signer devices set-push' with none, ntfy, direct APNs (.p8), or webhook. Push payloads contain only a dumb request_id wake-up ping — never hosts, keys, or challenges.")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                    .padding(.vertical, 2)
                }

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
                        Text("Self-builders with a paid Apple Developer team can enable direct APNs via ios/Local.xcconfig and PocketSignerPush.entitlements.")
                            .font(.caption2)
                            .foregroundStyle(.tertiary)
                    }
                }

                Section("Security Model") {
                    VStack(alignment: .leading, spacing: 8) {
                        Text("Secure Enclave vs Device-Only Keychain")
                            .font(.subheadline.weight(.semibold))
                        Text("• ssh-mldsa87-p384 and ecdsa-sha2-nistp384 use Apple Secure Enclave when supported by hardware and OS (badged 'Secure Enclave'). Private keys never leave hardware or cross into Go.\n• Compatibility keys (P-521, ssh-mldsa44-ed25519) and Simulator/older-OS fallbacks are stored in device-only biometric Keychain (WhenPasscodeSetThisDeviceOnly + BiometryCurrentSet, never iCloud-synced) and badged 'Keychain (Device-Only)'. Private bytes exist briefly in RAM during signing and are zeroed immediately after.")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                    .padding(.vertical, 2)

                    VStack(alignment: .leading, spacing: 8) {
                        Text("Transport & DERP Relay Metadata")
                            .font(.subheadline.weight(.semibold))
                        Text("Mac-to-phone traffic uses tailcat (WireGuard/Noise, end-to-end encrypted and mutually authenticated by paired node keys). When NAT traversal relays traffic through public Tailscale DERP servers, those relays cannot read signing challenges or signatures, but they can observe connection timing and IP addresses. You can pass --derp-map-url to use your own private DERP relay.")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                    .padding(.vertical, 2)

                    VStack(alignment: .leading, spacing: 8) {
                        Text("Post-Quantum Implementation Roadmap")
                            .font(.subheadline.weight(.semibold))
                        Text("Native iOS 26+ ssh-mldsa87-p384 signing uses Apple CryptoKit / Secure Enclave. For Go-backed fallback/compatibility ML-DSA paths (ssh-mldsa44-ed25519), adopting formally verified constant-time implementations such as pq-code-package/mldsa-native is tracked as a future hardening milestone.")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                    .padding(.vertical, 2)
                }
            }
            .navigationTitle("Settings")
            .toolbar {
                if showDoneButton {
                    ToolbarItem(placement: .confirmationAction) {
                        Button("Done") { dismiss() }
                    }
                }
            }
        }
    }
}

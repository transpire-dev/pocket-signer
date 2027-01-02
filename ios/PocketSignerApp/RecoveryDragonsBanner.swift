// Copyright 2027 Gavin Carothers
// SPDX-License-Identifier: Apache-2.0

import PocketSignerKit
import SwiftUI

enum RecoveryWipeCopy {
    static let title = "Wipe Recovery Key?"
    static let message = "This removes the temporary recovery key from this device and syncs removal to paired Macs. Your printed paper sheet remains valid until you remove its public key from your servers."
    static let confirmButton = "Wipe Recovery Key"

    static let cleanupTitle = "Clean Up Broken Recovery Key?"
    static let cleanupMessage = "Removes the stale or incomplete recovery key registration and Keychain entry from this device, then syncs removal to paired Macs. Your printed paper sheet remains valid."
    static let cleanupConfirmButton = "Clean Up Broken Recovery Key"
}

/// Shared warning banner surfaced at the top of `KeysView`, `ApproveContentView`,
/// and `WideDashboardView` whenever a paper recovery key is active/broken/incomplete,
/// provenance loading fails, or paired Macs still need key sync confirmation.
struct RecoveryDragonsBanner: View {
    @Bindable var appState: AppState
    @State private var showWipeConfirmation = false
    @State private var showCleanupConfirmation = false

    static func shouldShow(for appState: AppState) -> Bool {
        appState.hasActiveRecoveryKey
            || appState.activeRecoveryRecord != nil
            || appState.recoveryKeyBroken
            || appState.provenanceLoadError != nil
            || !appState.hostsNeedingSync.isEmpty
    }

    private var hasIncompleteOrBrokenRecovery: Bool {
        appState.recoveryKeyBroken
            || (appState.activeRecoveryRecord != nil && !appState.hasActiveRecoveryKey)
    }

    private var hostsPendingSync: [PairedHost] {
        appState.hosts.filter { appState.hostsNeedingSync.contains($0.id) }
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            if let provenanceLoadError = appState.provenanceLoadError {
                provenanceErrorCard(message: provenanceLoadError)
            }

            if hasIncompleteOrBrokenRecovery {
                brokenRecoveryCard
            } else if appState.hasActiveRecoveryKey {
                activeRecoveryCard
            }

            if !hostsPendingSync.isEmpty {
                hostsNeedingSyncCard
            }
        }
        .confirmationDialog(
            RecoveryWipeCopy.title,
            isPresented: $showWipeConfirmation
        ) {
            Button(RecoveryWipeCopy.confirmButton, role: .destructive) {
                Task { await appState.wipeActiveRecoveryKey() }
            }
        } message: {
            Text(RecoveryWipeCopy.message)
        }
        .confirmationDialog(
            RecoveryWipeCopy.cleanupTitle,
            isPresented: $showCleanupConfirmation
        ) {
            Button(RecoveryWipeCopy.cleanupConfirmButton, role: .destructive) {
                Task { await appState.wipeActiveRecoveryKey() }
            }
        } message: {
            Text(RecoveryWipeCopy.cleanupMessage)
        }
    }

    private var activeRecoveryCard: some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack(alignment: .top, spacing: 8) {
                Image(systemName: "exclamationmark.triangle.fill")
                    .foregroundStyle(.red)
                    .padding(.top, 1)
                Text("PAPER RECOVERY KEY LOADED — HERE BE DRAGONS. Stored in software Keychain for emergency recovery. Enroll a new Secure Enclave key, then wipe this key.")
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(.primary)
            }

            if let key = appState.activeRecoveryKey {
                Text("\(key.label) · \(key.fingerprint)")
                    .font(.caption2.monospaced())
                    .foregroundStyle(.secondary)
                    .textSelection(.enabled)
            }

            Button(role: .destructive) {
                showWipeConfirmation = true
            } label: {
                Label("Wipe Recovery Key", systemImage: "trash")
                    .font(.caption.weight(.semibold))
            }
            .buttonStyle(.borderedProminent)
            .tint(.red)
            .disabled(appState.isBusy)
        }
        .padding(12)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(Color.red.opacity(0.12))
        .overlay(
            RoundedRectangle(cornerRadius: 12)
                .stroke(Color.red.opacity(0.45), lineWidth: 1)
        )
        .clipShape(RoundedRectangle(cornerRadius: 12))
    }

    private var brokenRecoveryCard: some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack(alignment: .top, spacing: 8) {
                Image(systemName: "exclamationmark.triangle.fill")
                    .foregroundStyle(.red)
                    .padding(.top, 1)
                VStack(alignment: .leading, spacing: 3) {
                    Text(
                        appState.recoveryKeyBroken
                            ? "Recovery Key Broken — Clean Up Required"
                            : "Incomplete Recovery Key State — Clean Up Required"
                    )
                    .font(.caption.weight(.bold))
                    .foregroundStyle(.red)
                    Text("The recovery key's Keychain entry or metadata is missing or incomplete (for example after biometrics changed or an interrupted import or wipe). Clean it up before signing or importing another key.")
                        .font(.caption)
                        .foregroundStyle(.primary)
                }
            }

            if let record = appState.activeRecoveryRecord {
                let statusText = appState.recoveryKeyBroken ? "Status: broken" : "State: \(record.state.rawValue)"
                Text("\(statusText) · \(record.fingerprint)")
                    .font(.caption2.monospaced())
                    .foregroundStyle(.secondary)
                    .textSelection(.enabled)
            }

            Button(role: .destructive) {
                showCleanupConfirmation = true
            } label: {
                Label("Clean Up Broken Recovery Key", systemImage: "trash")
                    .font(.caption.weight(.semibold))
            }
            .buttonStyle(.borderedProminent)
            .tint(.red)
            .disabled(appState.isBusy)
        }
        .padding(12)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(Color.red.opacity(0.12))
        .overlay(
            RoundedRectangle(cornerRadius: 12)
                .stroke(Color.red.opacity(0.45), lineWidth: 1)
        )
        .clipShape(RoundedRectangle(cornerRadius: 12))
    }

    private func provenanceErrorCard(message: String) -> some View {
        HStack(alignment: .top, spacing: 8) {
            Image(systemName: "exclamationmark.octagon.fill")
                .foregroundStyle(.red)
                .padding(.top, 1)
            VStack(alignment: .leading, spacing: 3) {
                Text("Key Provenance Error — Signing Disabled")
                    .font(.caption.weight(.bold))
                    .foregroundStyle(.red)
                Text(message)
                    .font(.caption)
                    .foregroundStyle(.primary)
                    .textSelection(.enabled)
            }
        }
        .padding(12)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(Color.red.opacity(0.12))
        .overlay(
            RoundedRectangle(cornerRadius: 12)
                .stroke(Color.red.opacity(0.45), lineWidth: 1)
        )
        .clipShape(RoundedRectangle(cornerRadius: 12))
    }

    private var hostsNeedingSyncCard: some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack(spacing: 6) {
                Image(systemName: "exclamationmark.triangle.fill")
                    .foregroundStyle(.orange)
                Text("Hosts Still Need Sync")
                    .font(.caption.weight(.bold))
                    .foregroundStyle(.orange)
            }

            ForEach(hostsPendingSync) { host in
                VStack(alignment: .leading, spacing: 2) {
                    Text(host.name)
                        .font(.caption.weight(.semibold))
                    if let syncError = appState.hostSyncErrors[host.id], !syncError.isEmpty {
                        Text(syncError)
                            .font(.caption2)
                            .foregroundStyle(.primary)
                            .textSelection(.enabled)
                    } else {
                        Text("Key changes have not been confirmed on this Mac yet.")
                            .font(.caption2)
                            .foregroundStyle(.secondary)
                    }
                }
            }

            Button {
                Task { await appState.retryPendingHostSyncs() }
            } label: {
                Label("Retry Sync", systemImage: "arrow.triangle.2.circlepath")
                    .font(.caption.weight(.semibold))
            }
            .buttonStyle(.bordered)
            .tint(.orange)
            .disabled(appState.isBusy)
        }
        .padding(12)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(Color.orange.opacity(0.12))
        .overlay(
            RoundedRectangle(cornerRadius: 12)
                .stroke(Color.orange.opacity(0.45), lineWidth: 1)
        )
        .clipShape(RoundedRectangle(cornerRadius: 12))
    }
}

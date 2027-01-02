// Copyright 2027 Gavin Carothers
// SPDX-License-Identifier: Apache-2.0

import PocketSignerKit
import SwiftUI

/// Non-destructive test drill that re-scans an existing `PaperBackupRecord`
/// and verifies the full 256-bit fingerprint match without writing to Keychain.
struct PaperRecoveryDrillSheet: View {
    @Environment(\.dismiss) private var dismiss
    @Bindable var appState: AppState
    let record: PaperBackupRecord

    @State private var scannedCode: String = ""
    @State private var passphrase: String = ""
    #if targetEnvironment(simulator)
    @State private var simulatorManualCode: String = ""
    #endif
    @State private var scannerWarning: String?
    @State private var scannerResetToken = UUID()
    @State private var isWorking = false
    @State private var errorMessage: String?
    @State private var verified = false
    @State private var sessionID = UUID()
    @State private var activeTask: Task<Void, Never>?

    var body: some View {
        NavigationStack {
            Group {
                if verified {
                    verifiedView
                } else {
                    drillFormView
                }
            }
            .navigationTitle("Test Scan Backup")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                if verified {
                    ToolbarItem(placement: .confirmationAction) {
                        Button("Done") {
                            clearSensitiveState()
                            dismiss()
                        }
                    }
                } else {
                    ToolbarItem(placement: .cancellationAction) {
                        Button("Cancel") {
                            clearSensitiveState()
                            dismiss()
                        }
                        .disabled(isWorking)
                    }
                }
            }
        }
        .interactiveDismissDisabled(isWorking)
        .recoveryPrivacyShield {
            if !verified {
                let shouldShowClearedNotice = hasSensitiveOrInProgressState
                clearSensitiveState()
                if shouldShowClearedNotice {
                    errorMessage = "Test drill cleared when Pocket Signer moved to the background."
                }
            } else {
                clearSensitiveState()
            }
        }
        .onDisappear {
            clearSensitiveState()
        }
    }

    private var isOSSupported: Bool {
        if #available(iOS 26.0, *) {
            return true
        }
        return false
    }

    private var activeCode: String {
        #if targetEnvironment(simulator)
        if !scannedCode.isEmpty {
            return scannedCode
        }
        return simulatorManualCode
        #else
        return scannedCode
        #endif
    }

    private var drillFormView: some View {
        ScrollView {
            VStack(spacing: 16) {
                if !isOSSupported {
                    Label(PaperRecoveryError.unsupportedOSVersion.localizedDescription, systemImage: "exclamationmark.triangle.fill")
                        .font(.subheadline)
                        .foregroundStyle(.orange)
                        .padding(12)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .background(Color.orange.opacity(0.12))
                        .clipShape(RoundedRectangle(cornerRadius: 10))
                }

                VStack(alignment: .leading, spacing: 6) {
                    HStack(spacing: 8) {
                        Image(systemName: PaperRecoveryIcon.symbolName)
                            .foregroundStyle(.orange)
                        Text(record.label)
                            .font(.headline)
                    }
                    Text(record.fingerprint)
                        .font(.caption.monospaced())
                        .foregroundStyle(.secondary)
                        .textSelection(.enabled)
                    Text("Scan this sheet and enter its passphrase to confirm it is readable. No private key is loaded or saved to Keychain.")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
                .padding(12)
                .frame(maxWidth: .infinity, alignment: .leading)
                .background(Color(.secondarySystemBackground))
                .clipShape(RoundedRectangle(cornerRadius: 10))

                QRScannerView(
                    mode: .paperRecovery,
                    resetToken: scannerResetToken,
                    onScan: { accepted in
                        scannerWarning = nil
                        errorMessage = nil
                        scannedCode = accepted
                    },
                    onRejectedScan: { message in
                        scannerWarning = message
                    }
                )
                .frame(height: 240)
                .clipShape(RoundedRectangle(cornerRadius: 16))

                if !scannedCode.isEmpty {
                    HStack {
                        Label("Recovery QR scanned (checksum valid)", systemImage: "checkmark.circle.fill")
                            .font(.subheadline.weight(.medium))
                            .foregroundStyle(.green)
                        Spacer()
                        Button("Scan Again") {
                            scannedCode = ""
                            scannerWarning = nil
                            errorMessage = nil
                            scannerResetToken = UUID()
                        }
                        .font(.caption)
                        .buttonStyle(.bordered)
                    }
                }

                if let scannerWarning {
                    Label(scannerWarning, systemImage: "exclamationmark.triangle.fill")
                        .font(.caption)
                        .foregroundStyle(.orange)
                        .frame(maxWidth: .infinity, alignment: .leading)
                }

                #if targetEnvironment(simulator)
                VStack(alignment: .leading, spacing: 6) {
                    Text("Simulator Only: Paste Exact Recovery Code")
                        .font(.caption.weight(.semibold))
                        .foregroundStyle(.secondary)
                    TextEditor(text: $simulatorManualCode)
                        .font(.caption.monospaced())
                        .autocorrectionDisabled()
                        .textInputAutocapitalization(.never)
                        .frame(height: 84)
                        .padding(4)
                        .overlay(
                            RoundedRectangle(cornerRadius: 8)
                                .stroke(Color(.separator), lineWidth: 1)
                        )
                    Text("Strict QR mode: uppercase PSREC1… with no spaces, hyphens, or trailing newline.")
                        .font(.caption2)
                        .foregroundStyle(.secondary)
                }
                #endif

                VStack(alignment: .leading, spacing: 6) {
                    Text("Recovery Passphrase")
                        .font(.caption.weight(.semibold))
                        .foregroundStyle(.secondary)
                    SecureField("Enter recovery passphrase", text: $passphrase)
                        .textFieldStyle(.roundedBorder)
                        .autocorrectionDisabled()
                        .textInputAutocapitalization(.never)
                        .textContentType(.none)
                }

                if let errorMessage {
                    Label(errorMessage, systemImage: "exclamationmark.triangle.fill")
                        .font(.subheadline)
                        .foregroundStyle(.red)
                        .frame(maxWidth: .infinity, alignment: .leading)
                }

                Button {
                    runTestDrill()
                } label: {
                    if isWorking {
                        HStack(spacing: 8) {
                            ProgressView()
                            Text("Verifying…")
                        }
                        .frame(maxWidth: .infinity)
                    } else {
                        Label("Verify Backup Sheet", systemImage: "checkmark.shield.fill")
                            .frame(maxWidth: .infinity)
                    }
                }
                .buttonStyle(.borderedProminent)
                .disabled(
                    !isOSSupported
                        || activeCode.isEmpty
                        || passphrase.isEmpty
                        || isWorking
                        || appState.isBusy
                )
            }
            .padding()
        }
    }

    private var verifiedView: some View {
        VStack(spacing: 16) {
            Image(systemName: "checkmark.seal.fill")
                .font(.system(size: 56))
                .foregroundStyle(.green)

            Text("Backup Verified — Private Key Not Loaded")
                .font(.title3.weight(.semibold))
                .multilineTextAlignment(.center)

            Text("The scanned sheet matched \(record.label) and its full fingerprint. The Keychain was untouched and no paired Macs were notified.")
                .font(.subheadline)
                .foregroundStyle(.secondary)
                .multilineTextAlignment(.center)

            Text(record.fingerprint)
                .font(.caption.monospaced())
                .foregroundStyle(.secondary)
                .textSelection(.enabled)
                .padding(10)
                .background(Color(.secondarySystemBackground))
                .clipShape(RoundedRectangle(cornerRadius: 8))

            Button("Done") {
                clearSensitiveState()
                dismiss()
            }
            .buttonStyle(.borderedProminent)
            .tint(.green)
            .padding(.top, 8)
        }
        .padding(24)
        .frame(maxWidth: .infinity, maxHeight: .infinity)
    }

    private func runTestDrill() {
        guard isOSSupported, !isWorking else { return }
        errorMessage = nil
        isWorking = true

        let currentSession = sessionID
        let codeSnapshot = activeCode
        let passphraseSnapshot = passphrase
        activeTask?.cancel()
        activeTask = Task {
            defer {
                if sessionID == currentSession {
                    isWorking = false
                    activeTask = nil
                }
            }
            do {
                try await appState.testScanPaperBackup(
                    record,
                    scannedCode: codeSnapshot,
                    passphrase: passphraseSnapshot
                )
                guard sessionID == currentSession, !Task.isCancelled else { return }
                clearSensitiveState()
                verified = true
            } catch {
                guard sessionID == currentSession, !Task.isCancelled else { return }
                errorMessage = error.localizedDescription
            }
        }
    }

    private var hasSensitiveOrInProgressState: Bool {
        if !scannedCode.isEmpty || !passphrase.isEmpty || isWorking {
            return true
        }
        #if targetEnvironment(simulator)
        if !simulatorManualCode.isEmpty {
            return true
        }
        #endif
        return false
    }

    private func clearSensitiveState() {
        activeTask?.cancel()
        activeTask = nil
        sessionID = UUID()
        isWorking = false
        scannedCode = ""
        passphrase = ""
        #if targetEnvironment(simulator)
        simulatorManualCode = ""
        #endif
        scannerWarning = nil
        scannerResetToken = UUID()
        errorMessage = nil
    }
}

// Copyright 2027 Gavin Carothers
// SPDX-License-Identifier: Apache-2.0

import PocketSignerKit
import SwiftUI

/// Wizard to scan or manually enter a `PSREC1` paper backup, preview its full
/// fingerprint without retaining private key bytes, and load it temporarily
/// into `Keychain (Device-Only)` behind prominent "Here Be Dragons" warnings.
struct PaperRecoveryRestoreSheet: View {
    private enum Step {
        case input
        case confirm
    }

    private enum InputMode: String, CaseIterable, Identifiable {
        case scan = "Scan QR"
        case manual = "Enter Code Manually"

        var id: String { rawValue }
    }

    @Environment(\.dismiss) private var dismiss
    @Bindable var appState: AppState

    @State private var step: Step = .input
    @State private var inputMode: InputMode = .scan
    @State private var scannedCode: String = ""
    @State private var manualCode: String = ""
    @State private var passphrase: String = ""
    @State private var scannerWarning: String?
    @State private var scannerResetToken = UUID()
    @State private var preview: PaperRecoveryPreview?
    @State private var recoveryLabel: String = "Paper Recovery (Temp)"
    @State private var isWorking = false
    @State private var errorMessage: String?
    @State private var showCleanupBrokenAlert = false
    @State private var sessionID = UUID()
    @State private var activeTask: Task<Void, Never>?

    var body: some View {
        NavigationStack {
            Group {
                switch step {
                case .input:
                    inputStepView
                case .confirm:
                    confirmStepView
                }
            }
            .navigationTitle(step == .input ? "Recover from Paper" : "Here Be Dragons")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Cancel") {
                        clearSensitiveState()
                        dismiss()
                    }
                    .disabled(isWorking)
                }
            }
            .confirmationDialog(
                "Clean Up Broken Recovery Key?",
                isPresented: $showCleanupBrokenAlert
            ) {
                Button("Clean Up Broken Recovery Key", role: .destructive) {
                    cleanupBrokenRecoveryKey()
                }
            } message: {
                Text("Removes the stale recovery key registration and Keychain entry from this device. Your printed paper sheet remains valid.")
            }
        }
        .interactiveDismissDisabled(isWorking)
        .recoveryPrivacyShield {
            let shouldShowClearedNotice = hasSensitiveOrInProgressState
            clearSensitiveState()
            step = .input
            if shouldShowClearedNotice {
                errorMessage = "Recovery session cleared when Pocket Signer moved to the background."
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

    private var isImportBlocked: Bool {
        !isOSSupported || appState.provenanceLoadError != nil || appState.activeRecoveryRecord != nil
    }

    private var activeCode: String {
        inputMode == .manual ? manualCode : scannedCode
    }

    private var labelValidationError: String? {
        do {
            _ = try KeyLabelValidator.validate(recoveryLabel)
            return nil
        } catch {
            return error.localizedDescription
        }
    }

    // MARK: - Step 1: Scan or Manual Entry + Passphrase

    private var inputStepView: some View {
        ScrollView {
            VStack(spacing: 16) {
                preflightBanners

                Picker("Recovery Code Input", selection: $inputMode) {
                    ForEach(InputMode.allCases) { mode in
                        Text(mode.rawValue).tag(mode)
                    }
                }
                .pickerStyle(.segmented)
                .disabled(isWorking)

                if inputMode == .scan {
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
                } else {
                    VStack(alignment: .leading, spacing: 6) {
                        Text("PSREC1 Fallback Code")
                            .font(.caption.weight(.semibold))
                            .foregroundStyle(.secondary)
                        TextEditor(text: $manualCode)
                            .font(.body.monospaced())
                            .autocorrectionDisabled()
                            .textInputAutocapitalization(.never)
                            .frame(height: 112)
                            .padding(6)
                            .overlay(
                                RoundedRectangle(cornerRadius: 10)
                                    .stroke(Color(.separator), lineWidth: 1)
                            )
                        Text("Spaces, hyphens, and letter case are normalized automatically. The Bech32m checksum is checked before Argon2id runs.")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                }

                VStack(alignment: .leading, spacing: 6) {
                    Text("Recovery Passphrase")
                        .font(.caption.weight(.semibold))
                        .foregroundStyle(.secondary)
                    SecureField("Enter recovery passphrase", text: $passphrase)
                        .textFieldStyle(.roundedBorder)
                        .autocorrectionDisabled()
                        .textInputAutocapitalization(.never)
                        .textContentType(.none)
                    Text("Whitespace is preserved verbatim and never trimmed.")
                        .font(.caption2)
                        .foregroundStyle(.secondary)
                }

                if let errorMessage {
                    Label(errorMessage, systemImage: "exclamationmark.triangle.fill")
                        .font(.subheadline)
                        .foregroundStyle(.red)
                        .frame(maxWidth: .infinity, alignment: .leading)
                }

                Button {
                    previewRecoveryKey()
                } label: {
                    if isWorking {
                        HStack(spacing: 8) {
                            ProgressView()
                            Text("Verifying…")
                        }
                        .frame(maxWidth: .infinity)
                    } else {
                        Label("Verify & Preview Key", systemImage: "magnifyingglass")
                            .frame(maxWidth: .infinity)
                    }
                }
                .buttonStyle(.borderedProminent)
                .disabled(
                    isImportBlocked
                        || activeCode.isEmpty
                        || passphrase.isEmpty
                        || isWorking
                        || appState.isBusy
                )
            }
            .padding()
        }
    }

    @ViewBuilder
    private var preflightBanners: some View {
        if !isOSSupported {
            Label(PaperRecoveryError.unsupportedOSVersion.localizedDescription, systemImage: "exclamationmark.triangle.fill")
                .font(.subheadline)
                .foregroundStyle(.orange)
                .padding(12)
                .frame(maxWidth: .infinity, alignment: .leading)
                .background(Color.orange.opacity(0.12))
                .clipShape(RoundedRectangle(cornerRadius: 10))
        }

        if let provenanceLoadError = appState.provenanceLoadError {
            Label(provenanceLoadError, systemImage: "exclamationmark.octagon.fill")
                .font(.subheadline)
                .foregroundStyle(.red)
                .padding(12)
                .frame(maxWidth: .infinity, alignment: .leading)
                .background(Color.red.opacity(0.12))
                .clipShape(RoundedRectangle(cornerRadius: 10))
        } else if appState.activeRecoveryRecord != nil {
            VStack(alignment: .leading, spacing: 10) {
                Label(
                    appState.recoveryKeyBroken
                        ? "A broken recovery key is still registered on this device. Clean it up before importing another."
                        : "A paper recovery key is already active on this device. Wipe it before importing another.",
                    systemImage: "exclamationmark.triangle.fill"
                )
                .font(.subheadline)
                .foregroundStyle(.red)

                if appState.recoveryKeyBroken {
                    Button(role: .destructive) {
                        showCleanupBrokenAlert = true
                    } label: {
                        Label("Clean Up Broken Recovery Key", systemImage: "trash")
                            .frame(maxWidth: .infinity)
                    }
                    .buttonStyle(.borderedProminent)
                    .tint(.red)
                    .disabled(isWorking || appState.isBusy)
                }
            }
            .padding(12)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(Color.red.opacity(0.12))
            .clipShape(RoundedRectangle(cornerRadius: 10))
        }
    }

    // MARK: - Step 2: Here Be Dragons Confirmation

    private var confirmStepView: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 16) {
                VStack(alignment: .leading, spacing: 8) {
                    Label("Here Be Dragons — Temporary Recovery Key", systemImage: "exclamationmark.triangle.fill")
                        .font(.headline)
                        .foregroundStyle(.red)
                    Text("This key will be stored in Keychain (Device-Only) behind biometrics, not the Secure Enclave. Persistent red warnings stay visible across Pocket Signer until you wipe it. Verify the fingerprint below matches your printed sheet, enroll a new Secure Enclave key, and tap Wipe Recovery Key when finished.")
                        .font(.subheadline)
                        .foregroundStyle(.primary)
                }
                .padding(14)
                .frame(maxWidth: .infinity, alignment: .leading)
                .background(Color.red.opacity(0.12))
                .overlay(
                    RoundedRectangle(cornerRadius: 12)
                        .stroke(Color.red.opacity(0.45), lineWidth: 1)
                )
                .clipShape(RoundedRectangle(cornerRadius: 12))

                if let preview {
                    VStack(alignment: .leading, spacing: 8) {
                        HStack {
                            Image(systemName: PaperRecoveryIcon.symbolName)
                                .foregroundStyle(.red)
                            Text("Paper Recovery (Temp)")
                                .font(.caption.weight(.semibold))
                                .foregroundStyle(.red)
                            Spacer()
                            Label("Keychain (Device-Only)", systemImage: "lock.iphone")
                                .font(.caption2.weight(.semibold))
                                .foregroundStyle(.orange)
                        }
                        Text("FINGERPRINT (COMPARE WITH PRINTED SHEET)")
                            .font(.caption2.weight(.bold))
                            .foregroundStyle(.secondary)
                        Text(preview.fingerprint)
                            .font(.callout.monospaced().weight(.semibold))
                            .textSelection(.enabled)
                        Text("\(preview.algorithm) · requires OpenSSH 10.7+ on client and servers")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                    .padding(12)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .background(Color(.secondarySystemBackground))
                    .clipShape(RoundedRectangle(cornerRadius: 10))
                }

                VStack(alignment: .leading, spacing: 6) {
                    Text("Key Label")
                        .font(.caption.weight(.semibold))
                        .foregroundStyle(.secondary)
                    TextField("Paper Recovery (Temp)", text: $recoveryLabel)
                        .textFieldStyle(.roundedBorder)
                        .autocorrectionDisabled()
                    if let labelValidationError {
                        Text(labelValidationError)
                            .font(.caption)
                            .foregroundStyle(.red)
                    }
                }

                if let errorMessage {
                    Label(errorMessage, systemImage: "exclamationmark.triangle.fill")
                        .font(.subheadline)
                        .foregroundStyle(.red)
                        .frame(maxWidth: .infinity, alignment: .leading)
                }

                Button(role: .destructive) {
                    loadRecoveryKey()
                } label: {
                    if isWorking {
                        HStack(spacing: 8) {
                            ProgressView()
                            Text("Loading Recovery Key…")
                        }
                        .frame(maxWidth: .infinity)
                    } else {
                        Label("Load Recovery Key", systemImage: "exclamationmark.triangle.fill")
                            .frame(maxWidth: .infinity)
                    }
                }
                .buttonStyle(.borderedProminent)
                .tint(.red)
                .disabled(labelValidationError != nil || preview == nil || isWorking || appState.isBusy)

                Button {
                    errorMessage = nil
                    preview = nil
                    step = .input
                } label: {
                    Text("Back")
                        .frame(maxWidth: .infinity)
                }
                .buttonStyle(.bordered)
                .disabled(isWorking)
            }
            .padding()
        }
    }

    // MARK: - Actions

    private func previewRecoveryKey() {
        guard !isWorking, !isImportBlocked else { return }
        errorMessage = nil
        isWorking = true

        let currentSession = sessionID
        let codeSnapshot = activeCode
        let isManual = inputMode == .manual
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
                let result = try await appState.previewPaperRecovery(
                    code: codeSnapshot,
                    manualEntry: isManual,
                    passphrase: passphraseSnapshot
                )
                guard sessionID == currentSession, !Task.isCancelled else { return }
                preview = result
                step = .confirm
            } catch {
                guard sessionID == currentSession, !Task.isCancelled else { return }
                errorMessage = error.localizedDescription
            }
        }
    }

    private func loadRecoveryKey() {
        guard !isWorking, labelValidationError == nil else { return }
        errorMessage = nil
        isWorking = true

        let currentSession = sessionID
        let codeSnapshot = activeCode
        let isManual = inputMode == .manual
        let passphraseSnapshot = passphrase
        let labelSnapshot = recoveryLabel
        activeTask?.cancel()
        activeTask = Task {
            defer {
                if sessionID == currentSession {
                    isWorking = false
                    activeTask = nil
                }
            }
            do {
                _ = try await appState.loadRecoveredPaperKey(
                    code: codeSnapshot,
                    manualEntry: isManual,
                    passphrase: passphraseSnapshot,
                    label: labelSnapshot
                )
                guard sessionID == currentSession, !Task.isCancelled else { return }
                clearSensitiveState()
                dismiss()
            } catch {
                guard sessionID == currentSession, !Task.isCancelled else { return }
                errorMessage = error.localizedDescription
            }
        }
    }

    private func cleanupBrokenRecoveryKey() {
        guard !isWorking else { return }
        errorMessage = nil
        isWorking = true
        let currentSession = sessionID
        activeTask?.cancel()
        activeTask = Task {
            defer {
                if sessionID == currentSession {
                    isWorking = false
                    activeTask = nil
                }
            }
            await appState.wipeActiveRecoveryKey()
            guard sessionID == currentSession, !Task.isCancelled else { return }
            if let lastError = appState.lastError {
                errorMessage = lastError
            }
        }
    }

    private var hasSensitiveOrInProgressState: Bool {
        step != .input
            || !scannedCode.isEmpty
            || !manualCode.isEmpty
            || !passphrase.isEmpty
            || preview != nil
            || isWorking
    }

    private func clearSensitiveState() {
        activeTask?.cancel()
        activeTask = nil
        sessionID = UUID()
        isWorking = false
        scannedCode = ""
        manualCode = ""
        passphrase = ""
        scannerWarning = nil
        scannerResetToken = UUID()
        preview = nil
        errorMessage = nil
    }
}

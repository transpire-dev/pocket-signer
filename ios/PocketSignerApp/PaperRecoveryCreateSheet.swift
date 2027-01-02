// Copyright 2027 Gavin Carothers
// SPDX-License-Identifier: Apache-2.0

import AVFoundation
import CoreGraphics
import PocketSignerKit
import SwiftUI
import UIKit

enum PaperRecoveryIcon {
    /// `checkmark.seal.text.page` requires iOS 18+; fall back to `checkmark.seal` on iOS 17.
    static var symbolName: String {
        if #available(iOS 18.0, *) {
            return "checkmark.seal.text.page"
        }
        return "checkmark.seal"
    }
}

/// Five-step wizard to configure, generate, print, scan-verify, and enroll a
/// `PSREC1` (`ssh-mldsa87-p384`) offline paper recovery sheet.
struct PaperRecoveryCreateSheet: View {
    private enum Step: Int {
        case configure = 1
        case generate = 2
        case print = 3
        case verify = 4
        case enroll = 5
    }

    private enum CopiedKind {
        case directKey
        case caLine
    }

    private struct ExportPDFItem: Identifiable {
        let id = UUID()
        let url: URL
    }

    private static let exportFilename = "pocket-signer-paper-recovery.pdf"
    private static let minPassphraseChars = 12
    private static let maxPassphraseBytes = 4096

    @Environment(\.dismiss) private var dismiss
    @Environment(\.openURL) private var openURL
    @Environment(\.scenePhase) private var scenePhase
    @Bindable var appState: AppState

    @State private var step: Step = .configure
    @State private var label: String = "Paper Recovery Key"
    @State private var passphrase: String = ""
    @State private var confirmPassphrase: String = ""
    @State private var cameraStatus: AVAuthorizationStatus = AVCaptureDevice.authorizationStatus(for: .video)
    @State private var isWorking = false
    @State private var errorMessage: String?
    @State private var draft: PaperBackupDraft?
    @State private var pdfData: Data?
    @State private var previewImage: UIImage?
    @State private var printStatusMessage: String?
    @State private var showExportWarningAlert = false
    @State private var exportItem: ExportPDFItem?
    @State private var pendingExportFileURL: URL?
    @State private var scannedCode: String = ""
    @State private var scannerWarning: String?
    @State private var scannerResetToken = UUID()
    @State private var verifyPassphrase: String = ""
    #if targetEnvironment(simulator)
    @State private var simulatorManualCode: String = ""
    #endif
    @State private var savedRecord: PaperBackupRecord?
    @State private var caPrincipals: String = ""
    @State private var copiedKind: CopiedKind?
    @State private var sessionID = UUID()
    @State private var activeTask: Task<Void, Never>?

    var body: some View {
        NavigationStack {
            Group {
                switch step {
                case .configure:
                    configureStepView
                case .generate:
                    generateStepView
                case .print:
                    printStepView
                case .verify:
                    verifyStepView
                case .enroll:
                    enrollStepView
                }
            }
            .navigationTitle(navigationTitle)
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                if step == .enroll {
                    ToolbarItem(placement: .confirmationAction) {
                        Button("Done") {
                            wipeTransientState(clearSavedRecord: true)
                            dismiss()
                        }
                    }
                } else {
                    ToolbarItem(placement: .cancellationAction) {
                        Button("Cancel") {
                            wipeTransientState(clearSavedRecord: true)
                            dismiss()
                        }
                        .disabled(step == .generate && isWorking)
                    }
                }
            }
            .alert("Export Unencrypted PDF?", isPresented: $showExportWarningAlert) {
                Button("Cancel", role: .cancel) {}
                Button("Export PDF", role: .destructive) {
                    presentPDFExport()
                }
            } message: {
                Text("The PDF file itself is not PDF-encrypted — anyone with the file can see your fingerprint and paper seed (though deriving the key still requires your passphrase). Do not save to iCloud Drive, Photos, or cloud storage; send directly to your printer and delete the file after printing.")
            }
            .sheet(item: $exportItem, onDismiss: {
                cleanupPendingExportFile()
            }) { item in
                RecoveryActivityViewController(activityItems: [item.url]) {
                    cleanupPendingExportFile()
                    exportItem = nil
                }
                .ignoresSafeArea()
            }
        }
        .interactiveDismissDisabled(isWorking || step == .print || step == .verify)
        .recoveryPrivacyShield {
            handleBackground()
        }
        .onAppear {
            cameraStatus = AVCaptureDevice.authorizationStatus(for: .video)
        }
        .onDisappear {
            if exportItem == nil {
                wipeTransientState(clearSavedRecord: true)
            }
        }
        .onChange(of: scenePhase) { _, newPhase in
            if newPhase == .active {
                cameraStatus = AVCaptureDevice.authorizationStatus(for: .video)
            }
        }
    }

    private var navigationTitle: String {
        switch step {
        case .configure:
            return "Paper Recovery (1/5)"
        case .generate:
            return "Generating Sheet (2/5)"
        case .print:
            return "Print Sheet (3/5)"
        case .verify:
            return "Verify Sheet (4/5)"
        case .enroll:
            return "Enroll Key (5/5)"
        }
    }

    private var isOSSupported: Bool {
        if #available(iOS 26.0, *) {
            return true
        }
        return false
    }

    private var isCameraReady: Bool {
        #if targetEnvironment(simulator)
        return true
        #else
        return cameraStatus == .authorized
        #endif
    }

    private var normalizedPassphrase: String {
        passphrase.precomposedStringWithCanonicalMapping
    }

    private var configurationValidationError: String? {
        do {
            _ = try KeyLabelValidator.validate(label)
        } catch {
            return error.localizedDescription
        }
        let normalized = normalizedPassphrase
        if normalized.count < Self.minPassphraseChars {
            return "Passphrase must be at least \(Self.minPassphraseChars) characters."
        }
        if normalized.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            return "Passphrase must not be all whitespace."
        }
        if normalized.utf8.count > Self.maxPassphraseBytes {
            return "Passphrase must not exceed \(Self.maxPassphraseBytes) UTF-8 bytes."
        }
        if PaperRecoveryDerivationEngine.normalizePassphrase(passphrase)
            != PaperRecoveryDerivationEngine.normalizePassphrase(confirmPassphrase) {
            return "Passphrase confirmation does not match."
        }
        return nil
    }

    private var activeVerifyCode: String {
        #if targetEnvironment(simulator)
        if !scannedCode.isEmpty {
            return scannedCode
        }
        return simulatorManualCode
        #else
        return scannedCode
        #endif
    }

    // MARK: - Step 1: Preflight & Configure

    private var configureStepView: some View {
        Form {
            if !isOSSupported {
                Section {
                    Label {
                        Text(PaperRecoveryError.unsupportedOSVersion.localizedDescription)
                            .font(.subheadline)
                    } icon: {
                        Image(systemName: "exclamationmark.triangle.fill")
                            .foregroundStyle(.orange)
                    }
                }
            }

            Section {
                cameraPreflightRow
            } header: {
                Text("Camera Preflight")
            } footer: {
                Text("Setup requires scanning the printed QR code back in to verify legibility before saving.")
            }

            Section {
                TextField("Paper Recovery Key", text: $label)
                    .autocorrectionDisabled()
                if let labelError = labelValidationError {
                    Text(labelError)
                        .font(.caption)
                        .foregroundStyle(.red)
                }
            } header: {
                Text("Backup Label")
            } footer: {
                Text("1–\(KeyLabelValidator.maxLength) characters, single line. Printed on the sheet and included in your SSH public key comment.")
            }

            Section {
                SecureField("Passphrase (min \(Self.minPassphraseChars) characters)", text: $passphrase)
                    .autocorrectionDisabled()
                    .textInputAutocapitalization(.never)
                    .textContentType(.none)
                SecureField("Confirm Passphrase", text: $confirmPassphrase)
                    .autocorrectionDisabled()
                    .textInputAutocapitalization(.never)
                    .textContentType(.none)
                if !passphrase.isEmpty || !confirmPassphrase.isEmpty,
                   let passphraseError = passphraseValidationError {
                    Text(passphraseError)
                        .font(.caption)
                        .foregroundStyle(.red)
                }
            } header: {
                Text("Recovery Passphrase")
            } footer: {
                Text("Use a strong, unique passphrase generated by a password manager and stored separately from this phone and printed sheet. Passphrases are never trimmed; whitespace counts verbatim.")
            }

            if let errorMessage {
                Section {
                    Label(errorMessage, systemImage: "exclamationmark.triangle.fill")
                        .font(.subheadline)
                        .foregroundStyle(.red)
                }
            }

            Section {
                Button {
                    generateDraftAndPDF()
                } label: {
                    Label("Generate Recovery Sheet", systemImage: PaperRecoveryIcon.symbolName)
                        .frame(maxWidth: .infinity)
                }
                .disabled(!isOSSupported || !isCameraReady || configurationValidationError != nil || isWorking || appState.isBusy)
            } footer: {
                Text("Creates an independent ssh-mldsa87-p384 keypair (requires OpenSSH 10.7+ on client and servers). Private key material is never saved during creation.")
            }
        }
    }

    @ViewBuilder
    private var cameraPreflightRow: some View {
        #if targetEnvironment(simulator)
        Label("Simulator detected — manual paste fallback is available in Step 4.", systemImage: "info.circle.fill")
            .font(.subheadline)
            .foregroundStyle(.secondary)
        #else
        switch cameraStatus {
        case .authorized:
            Label("Camera access ready for scan-back verification.", systemImage: "checkmark.circle.fill")
                .font(.subheadline)
                .foregroundStyle(.green)
        case .notDetermined:
            VStack(alignment: .leading, spacing: 8) {
                Label("Grant camera access before printing so you can verify the printed sheet.", systemImage: "camera.fill")
                    .font(.subheadline)
                    .foregroundStyle(.orange)
                Button("Allow Camera Access") {
                    AVCaptureDevice.requestAccess(for: .video) { granted in
                        Task { @MainActor in
                            cameraStatus = granted ? .authorized : AVCaptureDevice.authorizationStatus(for: .video)
                        }
                    }
                }
                .buttonStyle(.borderedProminent)
            }
            .padding(.vertical, 2)
        default:
            VStack(alignment: .leading, spacing: 8) {
                Label("Camera access is denied or restricted. Enable Camera in iOS Settings before creating a paper backup.", systemImage: "camera.fill")
                    .font(.subheadline)
                    .foregroundStyle(.red)
                Button("Open Settings") {
                    if let url = URL(string: UIApplication.openSettingsURLString) {
                        openURL(url)
                    }
                }
                .buttonStyle(.bordered)
            }
            .padding(.vertical, 2)
        }
        #endif
    }

    private var labelValidationError: String? {
        do {
            _ = try KeyLabelValidator.validate(label)
            return nil
        } catch {
            return error.localizedDescription
        }
    }

    private var passphraseValidationError: String? {
        let normalized = normalizedPassphrase
        if normalized.count < Self.minPassphraseChars {
            return "Passphrase must be at least \(Self.minPassphraseChars) characters."
        }
        if normalized.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            return "Passphrase must not be all whitespace."
        }
        if normalized.utf8.count > Self.maxPassphraseBytes {
            return "Passphrase must not exceed \(Self.maxPassphraseBytes) UTF-8 bytes."
        }
        if !confirmPassphrase.isEmpty &&
            PaperRecoveryDerivationEngine.normalizePassphrase(passphrase)
            != PaperRecoveryDerivationEngine.normalizePassphrase(confirmPassphrase) {
            return "Passphrase confirmation does not match."
        }
        return nil
    }

    // MARK: - Step 2: Generate

    private var generateStepView: some View {
        VStack(spacing: 16) {
            ProgressView()
                .controlSize(.large)
            Text("Deriving Recovery Key & Rendering PDF…")
                .font(.headline)
            Text("Argon2id (64 MiB) runs entirely on-device. Derived private key buffers are cleared before the print screen opens.")
                .font(.subheadline)
                .foregroundStyle(.secondary)
                .multilineTextAlignment(.center)
                .padding(.horizontal, 24)
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
    }

    // MARK: - Step 3: Print

    private var printStepView: some View {
        ScrollView {
            VStack(spacing: 16) {
                if let previewImage {
                    Image(uiImage: previewImage)
                        .resizable()
                        .scaledToFit()
                        .frame(maxHeight: 360)
                        .background(Color.white)
                        .clipShape(RoundedRectangle(cornerRadius: 8))
                        .overlay(
                            RoundedRectangle(cornerRadius: 8)
                                .stroke(Color(.separator), lineWidth: 1)
                        )
                        .shadow(color: .black.opacity(0.08), radius: 6, y: 2)
                        .accessibilityLabel("Preview of the generated paper recovery PDF sheet")
                }

                if let draft {
                    VStack(alignment: .leading, spacing: 6) {
                        Text("FINGERPRINT")
                            .font(.caption2.weight(.bold))
                            .foregroundStyle(.secondary)
                        Text(draft.fingerprint)
                            .font(.caption.monospaced())
                            .textSelection(.enabled)
                            .frame(maxWidth: .infinity, alignment: .leading)
                    }
                    .padding(12)
                    .background(Color(.secondarySystemBackground))
                    .clipShape(RoundedRectangle(cornerRadius: 10))
                }

                if let printStatusMessage {
                    Label(printStatusMessage, systemImage: "info.circle.fill")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .frame(maxWidth: .infinity, alignment: .leading)
                }

                if let errorMessage {
                    Label(errorMessage, systemImage: "exclamationmark.triangle.fill")
                        .font(.caption)
                        .foregroundStyle(.red)
                        .frame(maxWidth: .infinity, alignment: .leading)
                }

                VStack(spacing: 10) {
                    Button {
                        printRecoverySheet()
                    } label: {
                        Label("Print Recovery Sheet", systemImage: "printer.fill")
                            .frame(maxWidth: .infinity)
                    }
                    .buttonStyle(.borderedProminent)
                    .disabled(pdfData == nil || !UIPrintInteractionController.isPrintingAvailable)

                    if !UIPrintInteractionController.isPrintingAvailable {
                        Text("AirPrint is unavailable on this device. Use Export Recovery Sheet PDF… to transfer the file directly to your printer.")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                            .frame(maxWidth: .infinity, alignment: .leading)
                    }

                    Button {
                        showExportWarningAlert = true
                    } label: {
                        Label("Export Recovery Sheet PDF…", systemImage: "square.and.arrow.up")
                            .frame(maxWidth: .infinity)
                    }
                    .buttonStyle(.bordered)
                    .disabled(pdfData == nil)

                    Text("Printer spoolers and local networks are outside Pocket Signer’s control; AirPrint TLS depends on your printer and network configuration.")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .frame(maxWidth: .infinity, alignment: .leading)
                }

                Divider()
                    .padding(.vertical, 4)

                Button {
                    errorMessage = nil
                    scannerWarning = nil
                    scannedCode = ""
                    verifyPassphrase = ""
                    scannerResetToken = UUID()
                    step = .verify
                } label: {
                    Label("Verify Printed Sheet", systemImage: "qrcode.viewfinder")
                        .frame(maxWidth: .infinity)
                }
                .buttonStyle(.borderedProminent)
                .tint(.orange)
            }
            .padding()
        }
    }

    // MARK: - Step 4: Mandatory Scan-Back Verification

    private var verifyStepView: some View {
        ScrollView {
            VStack(spacing: 16) {
                Text("Scan the QR code on your printed sheet and re-enter your passphrase. Nothing is saved until the full fingerprint matches.")
                    .font(.subheadline)
                    .foregroundStyle(.secondary)
                    .frame(maxWidth: .infinity, alignment: .leading)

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
                        Label("Printed QR scanned (checksum valid)", systemImage: "checkmark.circle.fill")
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
                    SecureField("Re-enter passphrase", text: $verifyPassphrase)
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
                    verifyPrintedSheet()
                } label: {
                    if isWorking {
                        HStack(spacing: 8) {
                            ProgressView()
                            Text("Verifying…")
                        }
                        .frame(maxWidth: .infinity)
                    } else {
                        Label("Verify & Save Reference", systemImage: "checkmark.shield.fill")
                            .frame(maxWidth: .infinity)
                    }
                }
                .buttonStyle(.borderedProminent)
                .disabled(
                    activeVerifyCode.isEmpty
                        || verifyPassphrase.isEmpty
                        || isWorking
                        || appState.isBusy
                )

                Button {
                    errorMessage = nil
                    scannerWarning = nil
                    verifyPassphrase = ""
                    step = .print
                } label: {
                    Text("Back to Print Sheet")
                        .frame(maxWidth: .infinity)
                }
                .buttonStyle(.bordered)
                .disabled(isWorking)
            }
            .padding()
        }
    }

    // MARK: - Step 5: Enroll Public Key

    private var enrollStepView: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 16) {
                HStack(spacing: 12) {
                    Image(systemName: PaperRecoveryIcon.symbolName)
                        .font(.largeTitle)
                        .foregroundStyle(.orange)
                    VStack(alignment: .leading, spacing: 2) {
                        Text("Sheet Verified — Still Needs Server Enrollment & Drill")
                            .font(.headline)
                        Text("Paper Backup (Off-Device) · Private key not saved on this device")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                }

                if let record = savedRecord {
                    VStack(alignment: .leading, spacing: 6) {
                        Text(record.label)
                            .font(.subheadline.weight(.semibold))
                        Text(record.fingerprint)
                            .font(.caption.monospaced())
                            .foregroundStyle(.secondary)
                            .textSelection(.enabled)
                    }
                    .padding(12)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .background(Color(.secondarySystemBackground))
                    .clipShape(RoundedRectangle(cornerRadius: 10))

                    VStack(alignment: .leading, spacing: 8) {
                        Text("Direct SSH Key (authorized_keys)")
                            .font(.subheadline.weight(.semibold))
                        Text(record.authorizedKeyLine)
                            .font(.caption2.monospaced())
                            .lineLimit(3)
                            .foregroundStyle(.secondary)
                            .textSelection(.enabled)
                        Button {
                            copyLine(record.authorizedKeyLine, kind: .directKey)
                        } label: {
                            Label(
                                copiedKind == .directKey ? "Copied Direct SSH Key" : "Copy Direct SSH Key",
                                systemImage: copiedKind == .directKey ? "checkmark" : "doc.on.doc"
                            )
                            .frame(maxWidth: .infinity)
                        }
                        .buttonStyle(.borderedProminent)
                    }

                    Divider()

                    VStack(alignment: .leading, spacing: 8) {
                        Text("SSH User CA (TrustedUserCAKeys / cert-authority)")
                            .font(.subheadline.weight(.semibold))
                        TextField("Principals (e.g. alice,admin)", text: $caPrincipals)
                            .textFieldStyle(.roundedBorder)
                            .autocorrectionDisabled()
                            .textInputAutocapitalization(.never)
                        let principals = caPrincipals.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
                            ? "<user>"
                            : caPrincipals
                        let caLine = record.certAuthorityLine(principals: principals)
                        Text(caLine)
                            .font(.caption2.monospaced())
                            .lineLimit(4)
                            .foregroundStyle(.secondary)
                            .textSelection(.enabled)
                        Button {
                            copyLine(caLine, kind: .caLine)
                        } label: {
                            Label(
                                copiedKind == .caLine ? "Copied SSH User CA Line" : "Copy SSH User CA Line",
                                systemImage: copiedKind == .caLine ? "checkmark" : "doc.on.doc"
                            )
                            .frame(maxWidth: .infinity)
                        }
                        .buttonStyle(.bordered)
                    }
                }

                VStack(alignment: .leading, spacing: 8) {
                    Label("Requires OpenSSH 10.7+", systemImage: "exclamationmark.triangle.fill")
                        .font(.subheadline.weight(.semibold))
                        .foregroundStyle(.orange)
                    Text("ssh-mldsa87-p384 requires OpenSSH 10.7 or newer on both client and target servers. macOS ships /usr/bin/ssh 10.6p1; Homebrew provides OpenSSH 10.7p2.")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                    Text("Run a real recovery drill before relying on this backup: use Test Scan Backup… on this device and test recovering onto a spare device when possible.")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
                .padding(12)
                .frame(maxWidth: .infinity, alignment: .leading)
                .background(Color.orange.opacity(0.1))
                .clipShape(RoundedRectangle(cornerRadius: 10))
            }
            .padding()
        }
    }

    // MARK: - Actions

    private func generateDraftAndPDF() {
        guard isOSSupported else {
            errorMessage = PaperRecoveryError.unsupportedOSVersion.localizedDescription
            return
        }
        if let validationError = configurationValidationError {
            errorMessage = validationError
            return
        }
        guard !isWorking else { return }

        errorMessage = nil
        isWorking = true
        step = .generate

        let currentSession = sessionID
        let labelSnapshot = label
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
                let createdDraft = try await appState.createPaperBackupDraft(
                    label: labelSnapshot,
                    passphrase: passphraseSnapshot
                )
                guard sessionID == currentSession, !Task.isCancelled else { return }
                let renderedPDF = try PaperRecoveryPDFRenderer.renderPDF(
                    label: createdDraft.label,
                    fingerprint: createdDraft.fingerprint,
                    payload: createdDraft.payload,
                    createdAt: createdDraft.createdAt
                )
                guard sessionID == currentSession, !Task.isCancelled else { return }
                let thumb = renderFirstPageThumbnail(from: renderedPDF)
                draft = createdDraft
                pdfData = renderedPDF
                previewImage = thumb
                passphrase = ""
                confirmPassphrase = ""
                printStatusMessage = nil
                step = .print
            } catch {
                guard sessionID == currentSession, !Task.isCancelled else { return }
                errorMessage = error.localizedDescription
                step = .configure
            }
        }
    }

    private func printRecoverySheet() {
        guard let pdfData else { return }
        errorMessage = nil
        guard UIPrintInteractionController.isPrintingAvailable,
              UIPrintInteractionController.canPrint(pdfData) else {
            errorMessage = "AirPrint is unavailable for this document. Use Export Recovery Sheet PDF… instead."
            return
        }

        let controller = UIPrintInteractionController.shared
        let info = UIPrintInfo(dictionary: nil)
        info.outputType = .grayscale
        info.jobName = "Pocket Signer Paper Recovery"
        controller.printInfo = info
        controller.printingItem = pdfData

        let completion: UIPrintInteractionController.CompletionHandler = { printController, completed, error in
            Task { @MainActor in
                printController.printingItem = nil
                if let error {
                    errorMessage = "Printing failed: \(error.localizedDescription)"
                } else if completed {
                    printStatusMessage = "Print job handed to AirPrint. Next, scan the printed sheet to verify it."
                }
            }
        }

        let presented: Bool
        if UIDevice.current.userInterfaceIdiom == .pad, let topView = activeTopViewControllerView() {
            let rect = CGRect(x: topView.bounds.midX, y: topView.bounds.midY, width: 1, height: 1)
            presented = controller.present(from: rect, in: topView, animated: true, completionHandler: completion)
        } else {
            presented = controller.present(animated: true, completionHandler: completion)
        }
        if !presented {
            controller.printingItem = nil
            errorMessage = "Could not open the print dialog. Use Export Recovery Sheet PDF… instead."
        }
    }

    private func presentPDFExport() {
        guard let pdfData else { return }
        errorMessage = nil
        cleanupPendingExportFile()

        let dirURL = FileManager.default.temporaryDirectory
            .appendingPathComponent("psrec-export-\(UUID().uuidString)", isDirectory: true)
        let fileURL = dirURL.appendingPathComponent(Self.exportFilename, isDirectory: false)
        do {
            try FileManager.default.createDirectory(at: dirURL, withIntermediateDirectories: true)
            try pdfData.write(to: fileURL, options: [.atomic, .completeFileProtection])
            pendingExportFileURL = fileURL
            exportItem = ExportPDFItem(url: fileURL)
        } catch {
            try? FileManager.default.removeItem(at: dirURL)
            errorMessage = "Failed to prepare PDF export: \(error.localizedDescription)"
        }
    }

    private func cleanupPendingExportFile() {
        guard let targetURL = pendingExportFileURL ?? exportItem?.url else { return }
        pendingExportFileURL = nil
        let parentDir = targetURL.deletingLastPathComponent()
        try? FileManager.default.removeItem(at: targetURL)
        if parentDir.lastPathComponent.hasPrefix("psrec-export-") {
            try? FileManager.default.removeItem(at: parentDir)
        }
    }

    private func verifyPrintedSheet() {
        guard let draft else {
            errorMessage = "No recovery draft is active. Start over to generate a sheet."
            return
        }
        guard !isWorking else { return }

        errorMessage = nil
        isWorking = true

        let currentSession = sessionID
        let codeSnapshot = activeVerifyCode
        let passphraseSnapshot = verifyPassphrase
        activeTask?.cancel()
        activeTask = Task {
            defer {
                if sessionID == currentSession {
                    isWorking = false
                    activeTask = nil
                }
            }
            do {
                let record = try await appState.verifyAndSavePaperBackup(
                    draft: draft,
                    scannedCode: codeSnapshot,
                    passphrase: passphraseSnapshot
                )
                guard sessionID == currentSession, !Task.isCancelled else { return }
                savedRecord = record
                wipeTransientState(clearSavedRecord: false)
                step = .enroll
            } catch {
                guard sessionID == currentSession, !Task.isCancelled else { return }
                errorMessage = error.localizedDescription
            }
        }
    }

    private func copyLine(_ value: String, kind: CopiedKind) {
        UIPasteboard.general.string = value
        copiedKind = kind
        Task {
            try? await Task.sleep(for: .seconds(2))
            if copiedKind == kind {
                copiedKind = nil
            }
        }
    }

    private var hasSensitiveOrInProgressState: Bool {
        if step != .configure
            || !passphrase.isEmpty
            || !confirmPassphrase.isEmpty
            || !verifyPassphrase.isEmpty
            || !scannedCode.isEmpty
            || draft != nil
            || pdfData != nil
            || isWorking {
            return true
        }
        #if targetEnvironment(simulator)
        if !simulatorManualCode.isEmpty {
            return true
        }
        #endif
        return false
    }

    private func handleBackground() {
        let shouldShowClearedNotice = step != .enroll && hasSensitiveOrInProgressState
        wipeTransientState(clearSavedRecord: false)
        if step != .enroll {
            step = .configure
            if shouldShowClearedNotice {
                errorMessage = "Session cleared when Pocket Signer moved to the background. Please start again."
            }
        }
    }

    private func wipeTransientState(clearSavedRecord: Bool) {
        activeTask?.cancel()
        activeTask = nil
        sessionID = UUID()
        isWorking = false
        passphrase = ""
        confirmPassphrase = ""
        verifyPassphrase = ""
        scannedCode = ""
        scannerWarning = nil
        scannerResetToken = UUID()
        #if targetEnvironment(simulator)
        simulatorManualCode = ""
        #endif
        draft = nil
        // Release both the print singleton and @State references before zeroizing so
        // `memset_s` mutates the buffer in place instead of triggering copy-on-write.
        UIPrintInteractionController.shared.printingItem = nil
        if var existingPDF = pdfData {
            pdfData = nil
            zeroize(&existingPDF)
        }
        previewImage = nil
        printStatusMessage = nil
        showExportWarningAlert = false
        cleanupPendingExportFile()
        exportItem = nil
        if clearSavedRecord {
            savedRecord = nil
            caPrincipals = ""
            copiedKind = nil
        }
    }

    private func renderFirstPageThumbnail(from data: Data) -> UIImage? {
        guard let provider = CGDataProvider(data: data as CFData),
              let document = CGPDFDocument(provider),
              let page = document.page(at: 1) else {
            return nil
        }
        let mediaBox = page.getBoxRect(.mediaBox)
        guard mediaBox.width > 0, mediaBox.height > 0 else { return nil }

        let targetWidth: CGFloat = 600
        let scale = targetWidth / mediaBox.width
        let targetSize = CGSize(width: targetWidth, height: mediaBox.height * scale)

        let format = UIGraphicsImageRendererFormat.default()
        format.scale = 1
        format.opaque = true
        let renderer = UIGraphicsImageRenderer(size: targetSize, format: format)
        return renderer.image { context in
            let cg = context.cgContext
            cg.setFillColor(UIColor.white.cgColor)
            cg.fill(CGRect(origin: .zero, size: targetSize))
            cg.translateBy(x: 0, y: targetSize.height)
            cg.scaleBy(x: scale, y: -scale)
            cg.drawPDFPage(page)
        }
    }

    private func activeTopViewControllerView() -> UIView? {
        var controller = UIApplication.shared.connectedScenes
            .compactMap { $0 as? UIWindowScene }
            .first(where: { $0.activationState == .foregroundActive })?
            .windows
            .first(where: \.isKeyWindow)?
            .rootViewController
        while let presented = controller?.presentedViewController {
            controller = presented
        }
        return controller?.view
    }
}

private struct RecoveryActivityViewController: UIViewControllerRepresentable {
    let activityItems: [Any]
    let onComplete: () -> Void

    func makeUIViewController(context: Context) -> UIActivityViewController {
        let controller = UIActivityViewController(activityItems: activityItems, applicationActivities: nil)
        controller.completionWithItemsHandler = { _, _, _, _ in
            Task { @MainActor in
                onComplete()
            }
        }
        return controller
    }

    func updateUIViewController(_ uiViewController: UIActivityViewController, context: Context) {}
}

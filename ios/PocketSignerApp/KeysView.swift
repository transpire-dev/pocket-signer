import PocketSignerKit
import SwiftUI
import UIKit

struct KeysView: View {
    @Bindable var appState: AppState
    @State private var showingNewKeySheet = false
    @State private var copiedKeyID: String?
    @State private var keyToDelete: PublicKeyInfo?

    var body: some View {
        NavigationStack {
            Group {
                if appState.keys.isEmpty {
                    ContentUnavailableView(
                        "No Signing Keys",
                        systemImage: "key.fill",
                        description: Text("Generate an ML-DSA-87 + P-384 or P-384 key to get started. Private keys never leave your iPhone.")
                    )
                } else {
                    List {
                        ForEach(appState.keys) { key in
                            KeyRowView(
                                key: key,
                                backend: appState.storageBackend(for: key),
                                isCopied: copiedKeyID == key.id,
                                onCopyPublicKey: {
                                    UIPasteboard.general.string = key.authorizedKeyLine
                                    copiedKeyID = key.id
                                    Task {
                                        try? await Task.sleep(for: .seconds(2))
                                        if copiedKeyID == key.id {
                                            copiedKeyID = nil
                                        }
                                    }
                                }
                            )
                            .swipeActions(edge: .trailing, allowsFullSwipe: false) {
                                Button(role: .destructive) {
                                    keyToDelete = key
                                } label: {
                                    Label("Delete", systemImage: "trash")
                                }
                            }
                        }
                    }
                }
            }
            .navigationTitle("Keys")
            .toolbar {
                ToolbarItem(placement: .topBarTrailing) {
                    Button {
                        showingNewKeySheet = true
                    } label: {
                        Label("New Key", systemImage: "plus")
                    }
                    .disabled(appState.isBusy)
                }
            }
            .sheet(isPresented: $showingNewKeySheet) {
                NewKeySheet(appState: appState)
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
            } message: { key in
                Text("This permanently removes the private key from this device. It cannot be recovered.")
            }
        }
    }
}

private struct KeyRowView: View {
    let key: PublicKeyInfo
    let backend: KeyStorageBackend
    let isCopied: Bool
    let onCopyPublicKey: () -> Void

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            HStack {
                Text(key.label)
                    .font(.headline)
                Spacer()
                StorageBackendBadge(backend: backend)
            }

            Text(key.algorithm)
                .font(.caption.monospaced())
                .foregroundStyle(.secondary)

            Text(key.fingerprint)
                .font(.caption2.monospaced())
                .foregroundStyle(.secondary)
                .textSelection(.enabled)

            HStack {
                Button(action: onCopyPublicKey) {
                    Label(
                        isCopied ? "Copied OpenSSH Public Key" : "Copy authorized_keys Line",
                        systemImage: isCopied ? "checkmark" : "doc.on.doc"
                    )
                    .font(.caption)
                }
                .buttonStyle(.bordered)
                Spacer()
            }
            .padding(.top, 2)
        }
        .padding(.vertical, 4)
    }
}

private struct StorageBackendBadge: View {
    let backend: KeyStorageBackend

    var body: some View {
        Label(backend.badgeTitle, systemImage: backend.systemImageName)
            .font(.caption2.weight(.semibold))
            .padding(.horizontal, 8)
            .padding(.vertical, 4)
            .foregroundStyle(backend == .secureEnclave ? Color.green : Color.orange)
            .background(
                Capsule()
                    .fill(backend == .secureEnclave ? Color.green.opacity(0.14) : Color.orange.opacity(0.14))
            )
    }
}

private struct NewKeySheet: View {
    @Environment(\.dismiss) private var dismiss
    @Bindable var appState: AppState
    @State private var label: String = "iPhone Primary"
    @State private var selectedAlgorithm: KeyAlgorithm = .mldsa87P384

    var body: some View {
        NavigationStack {
            Form {
                Section("Key Label") {
                    TextField("e.g. iPhone Primary, Work CA", text: $label)
                        .autocorrectionDisabled()
                }

                Section {
                    ForEach(KeyAlgorithm.allCases.filter(\.isPrimary)) { algo in
                        algorithmRow(algo)
                    }
                } header: {
                    Text("Primary (Secure Enclave Preferred)")
                } footer: {
                    Text("On iOS 26+ hardware, ML-DSA-87 + P-384 and P-384 use Secure Enclave when available. On Simulator or older devices, Pocket Signer falls back to device-only biometric Keychain and badges keys honestly.")
                }

                Section {
                    ForEach(KeyAlgorithm.allCases.filter { !$0.isPrimary }) { algo in
                        algorithmRow(algo)
                    }
                } header: {
                    Text("Compatibility (Keychain Device-Only)")
                } footer: {
                    Text("Stored in device-only biometric Keychain (WhenPasscodeSetThisDeviceOnly, never iCloud-synced). Private key bytes are zeroed immediately after signing.")
                }
            }
            .navigationTitle("New Signing Key")
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Cancel") { dismiss() }
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button("Create") {
                        Task {
                            await appState.generateKey(algorithm: selectedAlgorithm, label: label)
                            if appState.lastError == nil {
                                dismiss()
                            }
                        }
                    }
                    .disabled(label.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty || appState.isBusy)
                }
            }
        }
    }

    private func algorithmRow(_ algo: KeyAlgorithm) -> some View {
        Button {
            selectedAlgorithm = algo
        } label: {
            HStack(alignment: .top, spacing: 10) {
                Image(systemName: selectedAlgorithm == algo ? "checkmark.circle.fill" : "circle")
                    .foregroundStyle(selectedAlgorithm == algo ? Color.accentColor : .secondary)
                    .padding(.top, 2)
                VStack(alignment: .leading, spacing: 3) {
                    Text(algo.displayName)
                        .font(.subheadline.weight(.semibold))
                        .foregroundStyle(.primary)
                    Text(algo.rawValue)
                        .font(.caption2.monospaced())
                        .foregroundStyle(.secondary)
                    Text(algo.subtitle)
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
            }
        }
        .buttonStyle(.plain)
    }
}

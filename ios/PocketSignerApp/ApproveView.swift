import PocketSignerKit
import SwiftUI

struct ApproveView: View {
    @Bindable var appState: AppState

    var body: some View {
        NavigationStack {
            Group {
                if appState.macs.isEmpty {
                    ContentUnavailableView(
                        "No Paired Macs",
                        systemImage: "desktopcomputer.trianglebadge.exclamationmark",
                        description: Text("Pair with your Mac in the Macs tab to receive SSH and certificate signing requests.")
                    )
                } else if appState.pendingRequests.isEmpty {
                    ScrollView {
                        VStack(spacing: 16) {
                            macPickerBar
                            ContentUnavailableView(
                                "No Pending Requests",
                                systemImage: "checkmark.shield",
                                description: Text("Pull down or tap Poll to check \(appState.selectedMac?.name ?? "your Mac") for pending signing challenges.")
                            )
                            Button {
                                Task { await appState.refreshPending(waitSeconds: 15) }
                            } label: {
                                Label("Wait for Request (15s)", systemImage: "antenna.radiowaves.left.and.right")
                            }
                            .buttonStyle(.borderedProminent)
                            .disabled(appState.isBusy)
                        }
                        .padding()
                    }
                    .refreshable {
                        await appState.refreshPending(waitSeconds: 0)
                    }
                } else {
                    ScrollView {
                        VStack(spacing: 16) {
                            macPickerBar
                            ForEach(orderedPending) { pending in
                                ApprovalCard(
                                    pending: pending,
                                    isHighlighted: pending.challenge.requestID == appState.highlightedRequestID,
                                    storageBackend: storageBackend(for: pending),
                                    isBusy: appState.isBusy,
                                    onApprove: {
                                        Task { await appState.approve(pending: pending) }
                                    },
                                    onReject: {
                                        Task { await appState.reject(pending: pending) }
                                    }
                                )
                            }
                        }
                        .padding()
                    }
                    .refreshable {
                        await appState.refreshPending(waitSeconds: 0)
                    }
                }
            }
            .navigationTitle("Approve")
            .toolbar {
                ToolbarItem(placement: .topBarTrailing) {
                    Button {
                        Task { await appState.refreshPending(waitSeconds: 0) }
                    } label: {
                        if appState.isBusy {
                            ProgressView()
                        } else {
                            Image(systemName: "arrow.clockwise")
                        }
                    }
                    .disabled(appState.isBusy || appState.selectedMac == nil)
                }
            }
        }
    }

    private var orderedPending: [PendingView] {
        guard let highlighted = appState.highlightedRequestID else {
            return appState.pendingRequests
        }
        return appState.pendingRequests.sorted { lhs, rhs in
            if lhs.challenge.requestID == highlighted { return true }
            if rhs.challenge.requestID == highlighted { return false }
            return lhs.challenge.createdAt > rhs.challenge.createdAt
        }
    }

    @ViewBuilder
    private var macPickerBar: some View {
        if appState.macs.count > 1 {
            HStack {
                Text("Mac:")
                    .font(.subheadline)
                    .foregroundStyle(.secondary)
                Picker("Mac", selection: Binding(
                    get: { appState.selectedMacID },
                    set: { newID in
                        guard let newID, newID != appState.selectedMacID else { return }
                        Task { await appState.selectMac(newID) }
                    }
                )) {
                    ForEach(appState.macs) { mac in
                        Text(mac.name).tag(Optional(mac.id))
                    }
                }
                .pickerStyle(.menu)
                Spacer()
            }
        } else if let mac = appState.selectedMac {
            HStack {
                Label(mac.name, systemImage: "desktopcomputer")
                    .font(.subheadline)
                    .foregroundStyle(.secondary)
                Spacer()
                if let status = appState.statusMessage {
                    Text(status)
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .lineLimit(1)
                }
            }
        }
    }

    private func storageBackend(for pending: PendingView) -> KeyStorageBackend {
        if let keyID = pending.keyID, let backend = appState.keyBackends[keyID] {
            return backend
        }
        return .keychainDeviceOnly
    }
}

private struct ApprovalCard: View {
    let pending: PendingView
    let isHighlighted: Bool
    let storageBackend: KeyStorageBackend
    let isBusy: Bool
    let onApprove: () -> Void
    let onReject: () -> Void

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            if pending.summary.highRisk {
                highRiskBanner
            }

            // Visually distinct section 1: Phone-Verified Payload parsed directly from `to_sign`.
            VStack(alignment: .leading, spacing: 10) {
                HStack(spacing: 6) {
                    Image(systemName: "checkmark.seal.fill")
                        .foregroundStyle(pending.summary.highRisk ? .red : .green)
                    Text("PHONE-VERIFIED PAYLOAD")
                        .font(.caption.weight(.bold))
                        .foregroundStyle(pending.summary.highRisk ? .red : .green)
                    Spacer()
                    Text(pending.summary.kind)
                        .font(.caption2.monospaced())
                        .padding(.horizontal, 6)
                        .padding(.vertical, 2)
                        .background(Color.secondary.opacity(0.15))
                        .clipShape(Capsule())
                }

                Text(pending.summary.title)
                    .font(.title3.weight(.semibold))

                if let subtitle = pending.summary.subtitle, !subtitle.isEmpty {
                    Text(subtitle)
                        .font(.subheadline)
                        .foregroundStyle(.secondary)
                }

                Divider()

                ForEach(Array(pending.summary.fields.enumerated()), id: \.offset) { _, field in
                    VStack(alignment: .leading, spacing: 2) {
                        Text(field.label)
                            .font(.caption.weight(.medium))
                            .foregroundStyle(.secondary)
                        Text(field.value)
                            .font(.footnote.monospaced())
                            .textSelection(.enabled)
                    }
                }

                Divider()

                VStack(alignment: .leading, spacing: 2) {
                    Text("Payload SHA-256 (\(pending.summary.payloadBytes) bytes)")
                        .font(.caption2.weight(.medium))
                        .foregroundStyle(.secondary)
                    Text(pending.summary.payloadSHA256)
                        .font(.caption2.monospaced())
                        .foregroundStyle(.secondary)
                        .textSelection(.enabled)
                }
            }
            .padding(12)
            .background(
                RoundedRectangle(cornerRadius: 12)
                    .fill(pending.summary.highRisk ? Color.red.opacity(0.06) : Color.green.opacity(0.06))
            )
            .overlay(
                RoundedRectangle(cornerRadius: 12)
                    .stroke(pending.summary.highRisk ? Color.red.opacity(0.35) : Color.green.opacity(0.3), lineWidth: 1)
            )

            // Visually distinct section 2: Untrusted Mac Hint (muted box, clearly labeled unverified).
            if let hint = pending.challenge.clientHint, !hint.isEmpty {
                VStack(alignment: .leading, spacing: 4) {
                    HStack(spacing: 5) {
                        Image(systemName: "info.circle")
                            .foregroundStyle(.secondary)
                        Text("Mac hint (unverified)")
                            .font(.caption.weight(.semibold))
                            .foregroundStyle(.secondary)
                    }
                    Text(hint)
                        .font(.footnote.monospaced())
                        .foregroundStyle(.secondary)
                        .textSelection(.enabled)
                    Text("Reported by the Mac agent; not cryptographically bound to the signed bytes.")
                        .font(.caption2)
                        .foregroundStyle(.tertiary)
                }
                .padding(10)
                .frame(maxWidth: .infinity, alignment: .leading)
                .background(
                    RoundedRectangle(cornerRadius: 10)
                        .fill(Color(.secondarySystemBackground))
                )
            }

            // Key & expiry metadata
            HStack {
                VStack(alignment: .leading, spacing: 2) {
                    Text(pending.keyLabel ?? pending.challenge.algorithm)
                        .font(.caption.weight(.semibold))
                    Label(storageBackend.badgeTitle, systemImage: storageBackend.systemImageName)
                        .font(.caption2)
                        .foregroundStyle(storageBackend == .secureEnclave ? .green : .secondary)
                }
                Spacer()
                if pending.challenge.expiresAt <= Date() {
                    Text("Expired")
                        .font(.caption.weight(.semibold))
                        .foregroundStyle(.red)
                } else {
                    Text("Expires \(pending.challenge.expiresAt, style: .relative)")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
            }

            HStack(spacing: 12) {
                Button(role: .destructive, action: onReject) {
                    Label("Reject", systemImage: "xmark.circle")
                        .frame(maxWidth: .infinity)
                }
                .buttonStyle(.bordered)
                .disabled(isBusy)

                Button(action: onApprove) {
                    Label(
                        pending.summary.highRisk ? "Approve High-Risk" : "Approve with Face ID",
                        systemImage: "faceid"
                    )
                    .frame(maxWidth: .infinity)
                }
                .buttonStyle(.borderedProminent)
                .tint(pending.summary.highRisk ? .red : .accentColor)
                .disabled(isBusy)
            }
        }
        .padding()
        .background(
            RoundedRectangle(cornerRadius: 16)
                .fill(Color(.systemBackground))
                .shadow(color: Color.black.opacity(0.08), radius: 6, y: 2)
        )
        .overlay(
            RoundedRectangle(cornerRadius: 16)
                .stroke(
                    isHighlighted
                        ? Color.accentColor
                        : (pending.summary.highRisk ? Color.red : Color.secondary.opacity(0.2)),
                    lineWidth: isHighlighted || pending.summary.highRisk ? 2 : 1
                )
        )
    }

    private var highRiskBanner: some View {
        VStack(alignment: .leading, spacing: 6) {
            HStack(spacing: 8) {
                Image(systemName: "exclamationmark.triangle.fill")
                    .font(.title3)
                Text("HIGH-RISK SIGNING REQUEST")
                    .font(.subheadline.weight(.bold))
            }
            if pending.summary.warningList.isEmpty {
                Text("Verify every detail below carefully before authenticating with Face ID.")
                    .font(.caption)
            } else {
                ForEach(pending.summary.warningList, id: \.self) { warning in
                    Text("• \(warning)")
                        .font(.caption.weight(.medium))
                }
            }
        }
        .foregroundStyle(.white)
        .padding(12)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(RoundedRectangle(cornerRadius: 12).fill(Color.red))
    }
}

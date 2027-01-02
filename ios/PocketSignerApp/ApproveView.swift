// Copyright 2027 Gavin Carothers
// SPDX-License-Identifier: Apache-2.0

import PocketSignerKit
import SwiftUI

struct ApproveView: View {
    @Bindable var appState: AppState

    var body: some View {
        NavigationStack {
            ApproveContentView(appState: appState, hasBottomTabBar: true)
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
                        .accessibilityLabel("Refresh Pending Requests")
                        .disabled(appState.isBusy || appState.selectedHost == nil)
                    }
                }
        }
    }
}

struct ApproveContentView: View {
    @Bindable var appState: AppState
    var hasBottomTabBar: Bool = true
    var showDragonsBanner: Bool = true

    var body: some View {
        Group {
            if appState.hosts.isEmpty {
                if appState.history.isEmpty && !(showDragonsBanner && RecoveryDragonsBanner.shouldShow(for: appState)) {
                    ContentUnavailableView(
                        "No Paired Macs",
                        systemImage: "desktopcomputer.trianglebadge.exclamationmark",
                        description: Text(emptyHostsDescription)
                    )
                } else {
                    ScrollView {
                        VStack(spacing: 16) {
                            if showDragonsBanner && RecoveryDragonsBanner.shouldShow(for: appState) {
                                RecoveryDragonsBanner(appState: appState)
                            }
                            ContentUnavailableView(
                                "No Paired Macs",
                                systemImage: "desktopcomputer.trianglebadge.exclamationmark",
                                description: Text(emptyHostsDescription)
                            )
                            if !appState.history.isEmpty {
                                Divider()
                                recentActivitySection
                            }
                        }
                        .padding()
                    }
                }
            } else {
                ScrollView {
                    VStack(spacing: 12) {
                        if showDragonsBanner && RecoveryDragonsBanner.shouldShow(for: appState) {
                            RecoveryDragonsBanner(appState: appState)
                        }
                        hostPickerBar
                        if appState.pendingRequests.isEmpty {
                            ContentUnavailableView(
                                "No Pending Requests",
                                systemImage: "checkmark.shield",
                                description: Text("Pull down or tap Refresh to check \(appState.selectedHost?.name ?? "your Mac") for pending signing requests (requests expire after 90s by default).")
                            )
                            Button {
                                Task { await appState.refreshPending(waitSeconds: 15) }
                            } label: {
                                Label("Wait for Request (15s)", systemImage: "antenna.radiowaves.left.and.right")
                            }
                            .buttonStyle(.borderedProminent)
                            .disabled(appState.isBusy)
                        } else {
                            ForEach(orderedPending) { pending in
                                ApprovalCard(
                                    pending: pending,
                                    isHighlighted: pending.challenge.requestID == appState.highlightedRequestID,
                                    storageBackend: appState.storageBackend(for: pending),
                                    provenance: appState.provenance(for: pending),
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

                        Divider()
                            .padding(.top, 4)

                        recentActivitySection
                    }
                    .padding(.horizontal, 16)
                    .padding(.top, hasBottomTabBar ? 4 : 12)
                    .padding(.bottom, hasBottomTabBar ? 28 : 20)
                }
                .contentMargins(.bottom, hasBottomTabBar ? 16 : 0, for: .scrollContent)
                .refreshable {
                    await appState.refreshPending(waitSeconds: 0)
                }
            }
        }
    }

    private var emptyHostsDescription: String {
        if hasBottomTabBar {
            return "Pair with your Mac in the Macs tab to receive SSH and certificate signing requests."
        }
        return "Pair with your Mac in the Macs panel to receive SSH and certificate signing requests."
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
    private var hostPickerBar: some View {
        if appState.hosts.count > 1 {
            HStack {
                Text("Mac:")
                    .font(.subheadline)
                    .foregroundStyle(.secondary)
                Picker("Mac", selection: Binding(
                    get: { appState.selectedHostID },
                    set: { newID in
                        guard let newID, newID != appState.selectedHostID else { return }
                        Task { await appState.selectHost(newID) }
                    }
                )) {
                    ForEach(appState.hosts) { host in
                        Text(host.name).tag(Optional(host.id))
                    }
                }
                .pickerStyle(.menu)
                Spacer()
            }
        } else if let host = appState.selectedHost {
            VStack(alignment: .leading, spacing: 2) {
                Label(host.name, systemImage: "desktopcomputer")
                    .font(.subheadline)
                    .foregroundStyle(.secondary)
                    .lineLimit(1)
                    .truncationMode(.middle)
                if appState.pendingRequests.isEmpty, let status = appState.statusMessage {
                    Text(status)
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .lineLimit(1)
                        .truncationMode(.tail)
                }
            }
            .frame(maxWidth: .infinity, alignment: .leading)
        }
    }

    private var recentActivitySection: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack {
                Text("Recent Activity")
                    .font(.headline)
                Spacer()
                if !appState.history.isEmpty {
                    Button("Clear", role: .destructive) {
                        appState.clearHistory()
                    }
                    .font(.subheadline)
                }
            }

            if appState.history.isEmpty {
                Text(
                    appState.historyRetention == .off
                        ? "Approval history is turned off in Settings."
                        : "No recent activity in the last \(appState.historyRetention.displayName.lowercased())."
                )
                .font(.caption)
                .foregroundStyle(.secondary)
                .frame(maxWidth: .infinity, alignment: .leading)
            } else {
                LazyVStack(spacing: 10) {
                    ForEach(appState.history) { entry in
                        HistoryRowCard(entry: entry)
                    }
                }
            }
        }
    }
}

private struct HistoryRowCard: View {
    let entry: ApprovalHistoryEntry

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack(spacing: 6) {
                decisionBadge
                if entry.highRisk {
                    Label("High Risk", systemImage: "exclamationmark.triangle.fill")
                        .font(.caption2.weight(.semibold))
                        .padding(.horizontal, 7)
                        .padding(.vertical, 3)
                        .foregroundStyle(.white)
                        .background(Capsule().fill(Color.red))
                }
                Spacer()
                Text(entry.timestamp, format: .relative(presentation: .named))
                    .font(.caption2)
                    .foregroundStyle(.secondary)
            }

            Text(entry.title)
                .font(.subheadline.weight(.semibold))

            if let subtitle = entry.subtitle, !subtitle.isEmpty {
                Text(subtitle)
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }

            if let certValidBefore = entry.certValidBefore {
                certStatusView(validBefore: certValidBefore)
            }

            HStack(spacing: 10) {
                Label(entry.hostName, systemImage: "desktopcomputer")
                    .lineLimit(1)
                Label(entry.keyLabel, systemImage: "key")
                    .lineLimit(1)
                Spacer()
                Text(entry.shortPayloadSHA256)
                    .font(.caption2.monospaced())
                    .foregroundStyle(.tertiary)
            }
            .font(.caption2)
            .foregroundStyle(.secondary)
        }
        .padding(12)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(
            RoundedRectangle(cornerRadius: 12)
                .fill(Color(.secondarySystemBackground))
        )
        .overlay(
            RoundedRectangle(cornerRadius: 12)
                .stroke(entry.highRisk ? Color.red.opacity(0.35) : Color.secondary.opacity(0.15), lineWidth: 1)
        )
    }

    private var decisionBadge: some View {
        let isApproved = entry.decision == .approved
        return Label(
            isApproved ? "Approved" : "Rejected",
            systemImage: isApproved ? "checkmark.circle.fill" : "xmark.circle.fill"
        )
        .font(.caption2.weight(.semibold))
        .padding(.horizontal, 7)
        .padding(.vertical, 3)
        .foregroundStyle(isApproved ? Color.green : Color.red)
        .background(
            Capsule()
                .fill(isApproved ? Color.green.opacity(0.14) : Color.red.opacity(0.14))
        )
    }

    @ViewBuilder
    private func certStatusView(validBefore: Date) -> some View {
        let now = Date()
        if validBefore > now {
            let formatted = validBefore.timeIntervalSince(now) > 86_400
                ? validBefore.formatted(date: .abbreviated, time: .shortened)
                : validBefore.formatted(date: .omitted, time: .shortened)
            Label("Cert valid until \(formatted)", systemImage: "checkmark.seal.fill")
                .font(.caption2.weight(.medium))
                .foregroundStyle(.green)
        } else {
            Label("Cert expired", systemImage: "clock.badge.xmark")
                .font(.caption2.weight(.medium))
                .foregroundStyle(.secondary)
        }
    }
}

private struct ApprovalCard: View {
    let pending: PendingView
    let isHighlighted: Bool
    let storageBackend: KeyStorageBackend
    let provenance: KeyProvenance
    let isBusy: Bool
    let onApprove: () -> Void
    let onReject: () -> Void

    private var isPaperRecovery: Bool {
        provenance == .paperRecovery
    }

    var body: some View {
        let fields = pending.summary.displayFields
        VStack(alignment: .leading, spacing: 10) {
            if isPaperRecovery {
                paperRecoveryWarningStrip
            }

            if pending.summary.highRisk {
                highRiskBanner
            }

            // Visually distinct section 1: Phone-Verified Payload parsed directly from `to_sign`.
            VStack(alignment: .leading, spacing: 7) {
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
                    .font(.headline)

                if let subtitle = pending.summary.subtitle, !subtitle.isEmpty {
                    Text(subtitle)
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }

                if !fields.isEmpty {
                    Divider()

                    ForEach(Array(fields.enumerated()), id: \.offset) { _, field in
                        VStack(alignment: .leading, spacing: 1) {
                            Text(field.label)
                                .font(.caption2.weight(.medium))
                                .foregroundStyle(.secondary)
                            Text(field.value)
                                .font(.caption.monospaced())
                                .textSelection(.enabled)
                        }
                    }
                }

                Divider()

                VStack(alignment: .leading, spacing: 1) {
                    Text("Payload SHA-256 (\(pending.summary.payloadBytes) bytes)")
                        .font(.caption2.weight(.medium))
                        .foregroundStyle(.secondary)
                    Text(pending.summary.payloadSHA256)
                        .font(.caption2.monospaced())
                        .foregroundStyle(.secondary)
                        .textSelection(.enabled)
                }
            }
            .padding(10)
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
                    if isPaperRecovery {
                        Label("Paper Recovery (Temp)", systemImage: PaperRecoveryIcon.symbolName)
                            .font(.caption2.weight(.semibold))
                            .foregroundStyle(.red)
                    }
                    Label(storageBackend.badgeTitle, systemImage: storageBackend.systemImageName)
                        .font(.caption2)
                        .foregroundStyle(isPaperRecovery ? .red : (storageBackend == .secureEnclave ? .green : .secondary))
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
                        .lineLimit(1)
                        .frame(maxWidth: .infinity)
                }
                .buttonStyle(.bordered)
                .disabled(isBusy)

                Button(action: onApprove) {
                    Label("Approve", systemImage: "faceid")
                        .lineLimit(1)
                        .frame(maxWidth: .infinity)
                }
                .buttonStyle(.borderedProminent)
                .tint((pending.summary.highRisk || isPaperRecovery) ? .red : .accentColor)
                .accessibilityLabel(approveAccessibilityLabel)
                .disabled(isBusy)
            }
        }
        .padding(12)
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
                        : ((pending.summary.highRisk || isPaperRecovery) ? Color.red : Color.secondary.opacity(0.2)),
                    lineWidth: (isHighlighted || pending.summary.highRisk || isPaperRecovery) ? 2 : 1
                )
        )
    }

    private var approveAccessibilityLabel: String {
        if pending.summary.highRisk && isPaperRecovery {
            return "Approve High-Risk Request with Temporary Paper Recovery Key and Face ID"
        }
        if isPaperRecovery {
            return "Approve with Temporary Paper Recovery Key and Face ID"
        }
        return pending.summary.highRisk ? "Approve High-Risk Request with Face ID" : "Approve with Face ID"
    }

    private var paperRecoveryWarningStrip: some View {
        HStack(spacing: 8) {
            Image(systemName: PaperRecoveryIcon.symbolName)
                .font(.subheadline)
            Text("Signing with Temporary Paper Recovery Key (Keychain Device-Only)")
                .font(.caption.weight(.bold))
        }
        .foregroundStyle(.white)
        .padding(10)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(RoundedRectangle(cornerRadius: 10).fill(Color.red))
    }

    private var highRiskBanner: some View {
        VStack(alignment: .leading, spacing: 4) {
            HStack(spacing: 6) {
                Image(systemName: "exclamationmark.triangle.fill")
                    .font(.subheadline)
                Text("HIGH-RISK SIGNING REQUEST")
                    .font(.caption.weight(.bold))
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
        .padding(10)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(RoundedRectangle(cornerRadius: 10).fill(Color.red))
    }
}

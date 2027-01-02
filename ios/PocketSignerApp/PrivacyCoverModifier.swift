// Copyright 2027 Gavin Carothers
// SPDX-License-Identifier: Apache-2.0

import SwiftUI

/// Covers sensitive recovery views with a solid opaque shield whenever the scene
/// leaves `.active` so app-switcher snapshots never capture secrets, and invokes
/// `onBackground` only when entering `.background` so transient `.inactive`
/// system prompts (Face ID, AirPrint, Share sheets) do not wipe an active wizard.
private struct RecoveryPrivacyShieldModifier: ViewModifier {
    @Environment(\.scenePhase) private var scenePhase
    @State private var didNotifyForBackgroundCycle = false
    let onBackground: () -> Void

    func body(content: Content) -> some View {
        ZStack {
            content
                .accessibilityHidden(scenePhase != .active)

            if scenePhase != .active {
                shieldView
                    .zIndex(1)
            }
        }
        .animation(nil, value: scenePhase)
        .onChange(of: scenePhase, initial: true) { _, newPhase in
            switch newPhase {
            case .background:
                if !didNotifyForBackgroundCycle {
                    didNotifyForBackgroundCycle = true
                    onBackground()
                }
            case .active:
                didNotifyForBackgroundCycle = false
            case .inactive:
                break
            @unknown default:
                break
            }
        }
    }

    private var shieldView: some View {
        ZStack {
            Color(.systemBackground)
                .ignoresSafeArea()
            VStack(spacing: 12) {
                Image(systemName: "lock.shield.fill")
                    .font(.system(size: 44))
                    .foregroundStyle(.secondary)
                Text("Pocket Signer")
                    .font(.title3.weight(.semibold))
                Text("Hidden while inactive")
                    .font(.subheadline)
                    .foregroundStyle(.secondary)
            }
            .padding()
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
        .accessibilityElement(children: .combine)
        .accessibilityAddTraits(.isModal)
    }
}

extension View {
    func recoveryPrivacyShield(onBackground: @escaping () -> Void) -> some View {
        modifier(RecoveryPrivacyShieldModifier(onBackground: onBackground))
    }
}

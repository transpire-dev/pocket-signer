// Copyright 2027 Gavin Carothers
// SPDX-License-Identifier: Apache-2.0

import Foundation
import PocketSignerKit
import SwiftUI
import UIKit
import UserNotifications

@MainActor
final class AppDelegate: NSObject, UIApplicationDelegate, UNUserNotificationCenterDelegate {
    private var cachedAPNsToken: String?
    private var cachedAPNsUnavailable: String?
    private var cachedDeepLinkURL: URL?

    var onAPNsToken: (@MainActor (String) -> Void)? {
        didSet {
            if let token = cachedAPNsToken, let handler = onAPNsToken {
                handler(token)
            }
        }
    }

    var onAPNsUnavailable: (@MainActor (String) -> Void)? {
        didSet {
            if cachedAPNsToken == nil, let reason = cachedAPNsUnavailable, let handler = onAPNsUnavailable {
                handler(reason)
            }
        }
    }

    var onDeepLinkURL: (@MainActor (URL) -> Void)? {
        didSet {
            if let url = cachedDeepLinkURL, let handler = onDeepLinkURL {
                cachedDeepLinkURL = nil
                handler(url)
            }
        }
    }

    private func deliverAPNsToken(_ tokenHex: String) {
        cachedAPNsToken = tokenHex
        cachedAPNsUnavailable = nil
        onAPNsToken?(tokenHex)
    }

    private func deliverAPNsUnavailable(_ reason: String) {
        cachedAPNsToken = nil
        cachedAPNsUnavailable = reason
        onAPNsUnavailable?(reason)
    }

    private func deliverDeepLink(_ url: URL) {
        if let onDeepLinkURL {
            onDeepLinkURL(url)
        } else {
            cachedDeepLinkURL = url
        }
    }

    func application(
        _ application: UIApplication,
        didFinishLaunchingWithOptions launchOptions: [UIApplication.LaunchOptionsKey: Any]? = nil
    ) -> Bool {
        let center = UNUserNotificationCenter.current()
        center.delegate = self

        #if targetEnvironment(simulator)
        deliverAPNsUnavailable("Simulator build: APNs push unavailable (use manual Refresh or daily certs).")
        #else
        // Register with APNs before requesting notification authorization so builds
        // without the aps-environment entitlement fail quietly without prompting the user.
        application.registerForRemoteNotifications()
        #endif
        return true
    }

    func application(
        _ application: UIApplication,
        didRegisterForRemoteNotificationsWithDeviceToken deviceToken: Data
    ) {
        let tokenHex = deviceToken.map { String(format: "%02x", $0) }.joined()
        UNUserNotificationCenter.current().requestAuthorization(options: [.alert, .sound]) { granted, error in
            Task { @MainActor in
                if let error {
                    self.deliverAPNsUnavailable("Notification authorization failed: \(error.localizedDescription)")
                    return
                }
                if granted {
                    self.deliverAPNsToken(tokenHex)
                } else {
                    self.deliverAPNsUnavailable("Push notifications disabled in iOS Settings (pull-based refresh still works).")
                }
            }
        }
    }

    func application(
        _ application: UIApplication,
        didFailToRegisterForRemoteNotificationsWithError error: Error
    ) {
        let nsError = error as NSError
        if nsError.domain == NSCocoaErrorDomain && nsError.code == 3000 {
            deliverAPNsUnavailable(
                "APNs is not enabled on this build. Pull-based refresh and daily certs work normally."
            )
        } else {
            deliverAPNsUnavailable(
                "APNs registration unavailable (\(error.localizedDescription)). Pull-based refresh and daily certs work normally."
            )
        }
    }

    nonisolated func userNotificationCenter(
        _ center: UNUserNotificationCenter,
        didReceive response: UNNotificationResponse,
        withCompletionHandler completionHandler: @escaping () -> Void
    ) {
        let reqID = response.notification.request.content.userInfo["req_id"] as? String
        if let reqID, !reqID.isEmpty,
           let url = URL(string: "pocketsigner://approve?req=\(reqID)") {
            Task { @MainActor in
                self.deliverDeepLink(url)
            }
        }
        completionHandler()
    }

    nonisolated func userNotificationCenter(
        _ center: UNUserNotificationCenter,
        willPresent notification: UNNotification,
        withCompletionHandler completionHandler: @escaping (UNNotificationPresentationOptions) -> Void
    ) {
        completionHandler([.banner, .sound])
    }
}

@main
struct PocketSignerApp: App {
    @UIApplicationDelegateAdaptor(AppDelegate.self) private var appDelegate
    @State private var appState: AppState
    @State private var bootstrapTask: Task<Void, Never>?
    private let bridge: XCFrameworkBridge

    init() {
        let bridge = XCFrameworkBridge()
        self.bridge = bridge
        let vault = IOSKeychainVault()
        let historyStore: HistoryStoreProtocol
        if let stateDirURL = try? Self.preparePrivateStateDirectoryURL() {
            historyStore = FileHistoryStore(directoryURL: stateDirURL)
        } else {
            historyStore = InMemoryHistoryStore()
        }
        let state = AppState(
            core: bridge,
            vault: vault,
            backendStore: UserDefaultsKeyBackendStore(),
            nativeSigner: SwiftNativeSigner(preferSecureEnclave: true),
            historyStore: historyStore
        )
        _appState = State(initialValue: state)
    }

    var body: some Scene {
        WindowGroup {
            ContentView(appState: appState)
                .task {
                    await ensureBootstrapped()
                    wireDelegateCallbacks()
                }
                .onOpenURL { url in
                    Task {
                        await ensureBootstrapped()
                        await appState.handleDeepLink(url: url)
                    }
                }
        }
    }

    @MainActor
    private func ensureBootstrapped() async {
        if let existing = bootstrapTask {
            await existing.value
            return
        }
        let task = Task { @MainActor in
            await initializeCoreAndBootstrap()
        }
        bootstrapTask = task
        await task.value
    }

    @MainActor
    private func wireDelegateCallbacks() {
        appDelegate.onAPNsToken = { tokenHex in
            Task {
                await appState.updateAPNsToken(tokenHex)
            }
        }
        appDelegate.onAPNsUnavailable = { reason in
            appState.recordAPNsUnavailable(reason: reason)
        }
        appDelegate.onDeepLinkURL = { url in
            Task {
                await appState.handleDeepLink(url: url)
            }
        }
    }

    @MainActor
    private func initializeCoreAndBootstrap() async {
        do {
            let stateDir = try Self.preparePrivateStateDirectoryURL().path
            try await bridge.initialize(stateDir: stateDir, derpMapURL: nil)
            await appState.bootstrap()
            if appState.selectedHost != nil {
                await appState.refreshPending(waitSeconds: 0)
            }
        } catch {
            appState.lastError = "Failed to initialize signer core: \(error.localizedDescription)"
        }
    }

    private static func preparePrivateStateDirectoryURL() throws -> URL {
        let fm = FileManager.default
        let base = try fm.url(
            for: .applicationSupportDirectory,
            in: .userDomainMask,
            appropriateFor: nil,
            create: true
        )
        var dirURL = base.appendingPathComponent("PocketSigner", isDirectory: true)
        if !fm.fileExists(atPath: dirURL.path) {
            try fm.createDirectory(
                at: dirURL,
                withIntermediateDirectories: true,
                attributes: [.posixPermissions: 0o700]
            )
        } else {
            try fm.setAttributes([.posixPermissions: 0o700], ofItemAtPath: dirURL.path)
        }
        var resourceValues = URLResourceValues()
        resourceValues.isExcludedFromBackup = true
        try dirURL.setResourceValues(resourceValues)
        return dirURL
    }
}

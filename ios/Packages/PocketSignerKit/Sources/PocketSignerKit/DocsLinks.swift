// Copyright 2027 Gavin Carothers
// SPDX-License-Identifier: Apache-2.0

import Foundation

/// Canonical links and bundled offline metadata for the Pocket Signer docs.
public enum PocketSignerDocs {
    public struct Guide: Identifiable, Sendable, Equatable, Hashable {
        public let id: String
        public let title: String
        public let subtitle: String
        public let systemImage: String
        public let url: URL
        /// Non-nil when this guide's Markdown source is bundled in the iOS app for offline reading.
        public let bundledResourceName: String?
        /// Repo-relative Markdown source path under `docs/` (e.g. `explanation/security-model.md`).
        public let docRelativePath: String

        public var isBundledOffline: Bool {
            bundledResourceName != nil
        }

        public init(
            id: String,
            title: String,
            subtitle: String,
            systemImage: String,
            url: URL,
            bundledResourceName: String? = nil,
            docRelativePath: String
        ) {
            self.id = id
            self.title = title
            self.subtitle = subtitle
            self.systemImage = systemImage
            self.url = url
            self.bundledResourceName = bundledResourceName
            self.docRelativePath = docRelativePath
        }
    }

    public static let baseURLString = "https://pocket-signer.readthedocs.io/en/latest/"

    private static func page(_ relativeHTML: String) -> URL {
        URL(string: baseURLString + relativeHTML)!
    }

    public static let homeURL = page("index.html")
    public static let setupURL = page("how-to/set-up-pocket-signer.html")
    public static let configureMacOSURL = page("how-to/configure-macos.html")
    public static let installHostCLIURL = page("how-to/set-up-pocket-signer.html#2-install-the-host-cli")
    public static let shortLivedCertsURL = page("how-to/short-lived-certificates.html")
    public static let gitSigningURL = page("how-to/sign-git-commits.html")
    public static let wakeUpPushURL = page("how-to/wake-up-notifications.html")
    public static let backupRecoveryURL = page("how-to/backup-and-recovery.html")
    public static let algorithmsURL = page("reference/algorithms.html")
    public static let cliReferenceURL = page("reference/cli.html")
    public static let paperRecoveryFormatURL = page("reference/paper-recovery-format.html")
    public static let howItWorksURL = page("explanation/how-pocket-signer-works.html")
    public static let securityModelURL = page("explanation/security-model.html")

    /// Offline guides bundled directly from `docs/` into the iOS app.
    public static let inAppGuides: [Guide] = [
        Guide(
            id: "how-it-works",
            title: "How Pocket Signer Works",
            subtitle: "Architecture, tailcat, short-lived certs, and YubiKey trade-offs",
            systemImage: "point.3.connected.trianglepath.dotted",
            url: howItWorksURL,
            bundledResourceName: "how-pocket-signer-works",
            docRelativePath: "explanation/how-pocket-signer-works.md"
        ),
        Guide(
            id: "security",
            title: "Security Model",
            subtitle: "Secure Enclave, phone-verified payloads, DERP, and paper recovery",
            systemImage: "lock.shield",
            url: securityModelURL,
            bundledResourceName: "security-model",
            docRelativePath: "explanation/security-model.md"
        ),
        Guide(
            id: "backup",
            title: "Back Up & Recover Keys",
            subtitle: "Offline PSREC1 paper sheets, backup keys, and lost-phone recovery",
            systemImage: "doc.text.magnifyingglass",
            url: backupRecoveryURL,
            bundledResourceName: "backup-and-recovery",
            docRelativePath: "how-to/backup-and-recovery.md"
        ),
        Guide(
            id: "algorithms",
            title: "Algorithms & Compatibility",
            subtitle: "OpenSSH 10.7+, iOS versions, Secure Enclave, and GitHub support",
            systemImage: "cpu",
            url: algorithmsURL,
            bundledResourceName: "algorithms",
            docRelativePath: "reference/algorithms.md"
        ),
    ]

    /// Host-side and CLI guides opened in Safari on Read the Docs (disjoint from `inAppGuides`).
    public static let onlineGuides: [Guide] = [
        Guide(
            id: "setup",
            title: "Set Up Pocket Signer",
            subtitle: "Install the host CLI, pair, and test your first SSH or GitHub login",
            systemImage: "checklist",
            url: setupURL,
            docRelativePath: "how-to/set-up-pocket-signer.md"
        ),
        Guide(
            id: "configure-macos",
            title: "Configure macOS",
            subtitle: "Homebrew or launchd agent, IdentityAgent, and OpenSSH 10.7+",
            systemImage: "laptopcomputer",
            url: configureMacOSURL,
            docRelativePath: "how-to/configure-macos.md"
        ),
        Guide(
            id: "certs",
            title: "Short-Lived Certificates",
            subtitle: "Trust your phone as an SSH CA and mint 12-hour daily badges",
            systemImage: "checkmark.seal",
            url: shortLivedCertsURL,
            docRelativePath: "how-to/short-lived-certificates.md"
        ),
        Guide(
            id: "git",
            title: "Sign Git Commits",
            subtitle: "Sign commits and tags with Face ID and verify on GitHub",
            systemImage: "signature",
            url: gitSigningURL,
            docRelativePath: "how-to/sign-git-commits.md"
        ),
        Guide(
            id: "push",
            title: "Wake-Up Notifications",
            subtitle: "Optional payload-free wake-up via ntfy, webhook, or APNs",
            systemImage: "bell.badge",
            url: wakeUpPushURL,
            docRelativePath: "how-to/wake-up-notifications.md"
        ),
        Guide(
            id: "cli",
            title: "CLI & Configuration",
            subtitle: "Subcommands, flags, config.json, and webhook HTTP payloads",
            systemImage: "terminal",
            url: cliReferenceURL,
            docRelativePath: "reference/cli.md"
        ),
    ]

    /// All guides across both in-app and online sections.
    public static var allGuides: [Guide] {
        inAppGuides + onlineGuides
    }

    /// Match a Read the Docs URL (ignoring any `#fragment`) to a bundled in-app guide.
    public static func inAppGuide(matching url: URL) -> Guide? {
        guard var components = URLComponents(url: url.absoluteURL.standardized, resolvingAgainstBaseURL: true) else {
            return nil
        }
        components.fragment = nil
        components.query = nil
        guard let normalized = components.url?.absoluteString else { return nil }
        return inAppGuides.first { $0.url.absoluteString == normalized }
    }
}

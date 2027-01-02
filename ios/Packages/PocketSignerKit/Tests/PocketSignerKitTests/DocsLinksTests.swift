// Copyright 2027 Gavin Carothers
// SPDX-License-Identifier: Apache-2.0

import Foundation
import XCTest
@testable import PocketSignerKit

final class DocsLinksTests: XCTestCase {
    func testInAppAndOnlineGuidesAreDisjointAndMatchExistingDocs() throws {
        let basePrefix = "https://pocket-signer.readthedocs.io/en/latest/"
        let repoRoot = Self.repoRootURL
        let docsDir = repoRoot.appendingPathComponent("docs", isDirectory: true)

        XCTAssertFalse(PocketSignerDocs.inAppGuides.isEmpty)
        XCTAssertFalse(PocketSignerDocs.onlineGuides.isEmpty)

        let inAppIDs = Set(PocketSignerDocs.inAppGuides.map(\.id))
        let onlineIDs = Set(PocketSignerDocs.onlineGuides.map(\.id))
        XCTAssertEqual(
            inAppIDs.count,
            PocketSignerDocs.inAppGuides.count,
            "In-app guide IDs must be unique"
        )
        XCTAssertEqual(
            onlineIDs.count,
            PocketSignerDocs.onlineGuides.count,
            "Online guide IDs must be unique"
        )
        XCTAssertTrue(
            inAppIDs.isDisjoint(with: onlineIDs),
            "In-app and online guides must not duplicate topics"
        )

        let inAppURLs = Set(PocketSignerDocs.inAppGuides.map(\.url))
        let onlineURLs = Set(PocketSignerDocs.onlineGuides.map(\.url))
        XCTAssertEqual(
            inAppURLs.count,
            PocketSignerDocs.inAppGuides.count,
            "In-app guide URLs must be unique"
        )
        XCTAssertEqual(
            onlineURLs.count,
            PocketSignerDocs.onlineGuides.count,
            "Online guide URLs must be unique"
        )
        XCTAssertTrue(
            inAppURLs.isDisjoint(with: onlineURLs),
            "In-app and online guides must not point to duplicate URLs"
        )

        let bundledNames = PocketSignerDocs.inAppGuides.compactMap(\.bundledResourceName)
        XCTAssertEqual(bundledNames.count, PocketSignerDocs.inAppGuides.count)
        XCTAssertEqual(
            Set(bundledNames).count,
            bundledNames.count,
            "Bundled resource names must be unique"
        )

        XCTAssertGreaterThanOrEqual(PocketSignerDocs.onlineGuides.count, 2)
        XCTAssertEqual(PocketSignerDocs.onlineGuides[0].id, "setup")
        XCTAssertEqual(PocketSignerDocs.onlineGuides[1].id, "configure-macos")
        XCTAssertEqual(PocketSignerDocs.onlineGuides[1].title, "Configure macOS")
        XCTAssertEqual(PocketSignerDocs.onlineGuides[1].url, PocketSignerDocs.configureMacOSURL)

        for guide in PocketSignerDocs.inAppGuides {
            XCTAssertTrue(guide.isBundledOffline, "\(guide.title) must be marked bundled offline")
            XCTAssertNotNil(guide.bundledResourceName)
            XCTAssertEqual(PocketSignerDocs.inAppGuide(matching: guide.url), guide)
            let withFragment = URL(string: guide.url.absoluteString + "#section-anchor")!
            XCTAssertEqual(PocketSignerDocs.inAppGuide(matching: withFragment), guide)
        }

        for guide in PocketSignerDocs.onlineGuides {
            XCTAssertFalse(guide.isBundledOffline, "\(guide.title) must not be marked bundled offline")
            XCTAssertNil(guide.bundledResourceName)
            XCTAssertNil(PocketSignerDocs.inAppGuide(matching: guide.url))
        }

        for guide in PocketSignerDocs.allGuides {
            XCTAssertFalse(guide.title.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
            let absolute = guide.url.absoluteString
            XCTAssertTrue(
                absolute.hasPrefix(basePrefix),
                "Guide \(guide.title) URL \(absolute) must start with \(basePrefix)"
            )
            let relativePath = String(absolute.dropFirst(basePrefix.count))
                .split(separator: "#", maxSplits: 1)
                .first
                .map(String.init) ?? ""
            XCTAssertTrue(
                relativePath.hasSuffix(".html"),
                "Guide \(guide.title) must use flat .html URL matching use_directory_urls=false: \(relativePath)"
            )
            let relativeMD = String(relativePath.dropLast(5)) + ".md"
            XCTAssertEqual(guide.docRelativePath, relativeMD)
            let mdURL = docsDir.appendingPathComponent(relativeMD)
            XCTAssertTrue(
                FileManager.default.fileExists(atPath: mdURL.path),
                "Guide \(guide.title) points to missing doc source \(relativeMD)"
            )
            if let resourceName = guide.bundledResourceName {
                XCTAssertEqual(mdURL.deletingPathExtension().lastPathComponent, resourceName)
            }
        }
    }

    func testStandaloneURLConstantsMatchExistingDocs() {
        let basePrefix = PocketSignerDocs.baseURLString
        let docsDir = Self.repoRootURL.appendingPathComponent("docs", isDirectory: true)
        let standaloneURLs: [(String, URL)] = [
            ("homeURL", PocketSignerDocs.homeURL),
            ("paperRecoveryFormatURL", PocketSignerDocs.paperRecoveryFormatURL),
            ("configureMacOSURL", PocketSignerDocs.configureMacOSURL),
        ]

        for (name, url) in standaloneURLs {
            let absolute = url.absoluteString
            XCTAssertTrue(
                absolute.hasPrefix(basePrefix),
                "\(name) URL \(absolute) must start with \(basePrefix)"
            )
            let relativePath = String(absolute.dropFirst(basePrefix.count))
                .split(separator: "#", maxSplits: 1)
                .first
                .map(String.init) ?? ""
            XCTAssertTrue(
                relativePath.hasSuffix(".html"),
                "\(name) must use flat .html URL: \(relativePath)"
            )
            let relativeMD = String(relativePath.dropLast(5)) + ".md"
            let mdURL = docsDir.appendingPathComponent(relativeMD)
            XCTAssertTrue(
                FileManager.default.fileExists(atPath: mdURL.path),
                "\(name) points to missing doc source \(relativeMD)"
            )
        }
    }

    func testInAppGuideMatchingNormalizesQueryDotSegmentsAndRejectsExternalHosts() throws {
        let securityGuide = try XCTUnwrap(PocketSignerDocs.inAppGuides.first { $0.id == "security" })

        let withQuery = URL(string: securityGuide.url.absoluteString + "?utm_source=app&mode=offline")!
        XCTAssertEqual(PocketSignerDocs.inAppGuide(matching: withQuery), securityGuide)

        let withQueryAndFragment = URL(string: securityGuide.url.absoluteString + "?ref=ios#hardware")!
        XCTAssertEqual(PocketSignerDocs.inAppGuide(matching: withQueryAndFragment), securityGuide)

        let withDotSegments = URL(string: "https://pocket-signer.readthedocs.io/en/latest/how-to/../explanation/security-model.html")!
        XCTAssertEqual(PocketSignerDocs.inAppGuide(matching: withDotSegments), securityGuide)

        let relativeWithParent = URL(
            string: "../explanation/security-model.html#derp",
            relativeTo: URL(string: "https://pocket-signer.readthedocs.io/en/latest/how-to/backup-and-recovery.html")!
        )!
        XCTAssertEqual(PocketSignerDocs.inAppGuide(matching: relativeWithParent), securityGuide)

        let wrongHost = URL(string: "https://example.com/en/latest/explanation/security-model.html")!
        XCTAssertNil(PocketSignerDocs.inAppGuide(matching: wrongHost))

        let githubURL = URL(string: "https://github.com/transpire-dev/pocket-signer")!
        XCTAssertNil(PocketSignerDocs.inAppGuide(matching: githubURL))
    }

    func testBundledGuidesDeclaredInXcodeGenProject() throws {
        let projectYML = Self.repoRootURL.appendingPathComponent("ios/project.yml")
        let contents = try String(contentsOf: projectYML, encoding: .utf8)
        let lines = contents.components(separatedBy: .newlines)

        var declaredResourceDocs: [String] = []
        for index in lines.indices {
            let trimmed = lines[index].trimmingCharacters(in: .whitespaces)
            guard trimmed.hasPrefix("- path: ../docs/"), trimmed.hasSuffix(".md") else {
                continue
            }
            let declaredPath = String(trimmed.dropFirst("- path: ".count))
            declaredResourceDocs.append(declaredPath)

            let nextNonEmpty = lines[(index + 1)...]
                .map { $0.trimmingCharacters(in: .whitespaces) }
                .first { !$0.isEmpty }
            XCTAssertEqual(
                nextNonEmpty,
                "buildPhase: resources",
                "ios/project.yml entry \(declaredPath) must set buildPhase: resources"
            )
        }

        let expectedPaths = PocketSignerDocs.inAppGuides.map { "../docs/\($0.docRelativePath)" }
        XCTAssertEqual(
            declaredResourceDocs.count,
            Set(declaredResourceDocs).count,
            "ios/project.yml must not contain duplicate ../docs/*.md resource entries"
        )
        XCTAssertEqual(
            Set(declaredResourceDocs),
            Set(expectedPaths),
            "ios/project.yml ../docs/*.md resource entries must exactly match PocketSignerDocs.inAppGuides (no missing or stale entries)"
        )
    }

    private static var repoRootURL: URL {
        URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent() // PocketSignerKitTests
            .deletingLastPathComponent() // Tests
            .deletingLastPathComponent() // PocketSignerKit
            .deletingLastPathComponent() // Packages
            .deletingLastPathComponent() // ios
            .deletingLastPathComponent() // repo root
    }

    func testAlgorithmDisplayCopyMatchesPublishedDocs() {
        for algo in KeyAlgorithm.allCases {
            XCTAssertFalse(algo.displayName.isEmpty)
            XCTAssertFalse(algo.subtitle.isEmpty)
            XCTAssertFalse(
                algo.displayName.contains(" PQ"),
                "\(algo.rawValue) displayName should spell out Post-Quantum instead of bare PQ: \(algo.displayName)"
            )
        }

        XCTAssertTrue(KeyAlgorithm.mldsa87P384.displayName.contains("Post-Quantum Hybrid"))
        XCTAssertTrue(KeyAlgorithm.mldsa87P384.subtitle.contains("OpenSSH 10.7+"))
        XCTAssertTrue(KeyAlgorithm.p384.subtitle.contains("GitHub"))
    }

    func testInstallHostCLIAnchorMatchesSetupDoc() throws {
        let url = PocketSignerDocs.installHostCLIURL
        XCTAssertEqual(
            url.absoluteString,
            "https://pocket-signer.readthedocs.io/en/latest/how-to/set-up-pocket-signer.html#2-install-the-host-cli"
        )
        let setupDoc = Self.repoRootURL.appendingPathComponent("docs/how-to/set-up-pocket-signer.md")
        let contents = try String(contentsOf: setupDoc, encoding: .utf8)
        XCTAssertTrue(contents.contains("## 2. Install the host CLI"))
    }
}

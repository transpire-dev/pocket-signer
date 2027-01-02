// Copyright 2027 Gavin Carothers
// SPDX-License-Identifier: Apache-2.0

import Foundation
import XCTest
@testable import PocketSignerKit

final class MarkdownDocParserTests: XCTestCase {
    private static var repoRootURL: URL {
        URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent() // PocketSignerKitTests
            .deletingLastPathComponent() // Tests
            .deletingLastPathComponent() // PocketSignerKit
            .deletingLastPathComponent() // Packages
            .deletingLastPathComponent() // ios
            .deletingLastPathComponent() // repo root
    }

    func testParsesHeadingsParagraphsListsCodeBlocksTablesAndStripsHTML() {
        let md = """
        # Sample Guide

        Intro paragraph with **bold** and [relative link](../how-to/short-lived-certificates.md) and `inline [not](a.md)`.

        <figure class="ps-diagram">
          <img src="../images/example.svg" alt="diagram" />
          <figcaption>Caption ignored in app</figcaption>
        </figure>

        ## Section One

        - Top bullet
          - Nested bullet
        1. First step
        2. Second step

        <div class="ps-screenshots">
          <figure>
            <dialog id="d1">
              <img src="../images/a.png" />
            </dialog>
          </figure>
        </div>

        ```bash
        ssh -V
        ```

        | Algorithm | Role |
        | :--- | :--- |
        | **ML-DSA-87** | `ssh-mldsa87-p384` |
        """

        let baseURL = URL(string: "https://pocket-signer.readthedocs.io/en/latest/explanation/security-model.html")!
        let doc = MarkdownDocParser.parse(md, baseURL: baseURL)

        XCTAssertEqual(doc.title, "Sample Guide")
        XCTAssertEqual(doc.blocks, [
            .paragraph(text: "Intro paragraph with **bold** and [relative link](https://pocket-signer.readthedocs.io/en/latest/how-to/short-lived-certificates.html) and `inline [not](a.md)`."),
            .heading(level: 2, text: "Section One"),
            .bulletItem(indent: 0, text: "Top bullet"),
            .bulletItem(indent: 1, text: "Nested bullet"),
            .numberedItem(number: "1", text: "First step"),
            .numberedItem(number: "2", text: "Second step"),
            .codeBlock(language: "bash", code: "ssh -V"),
            .table(headers: ["Algorithm", "Role"], rows: [["**ML-DSA-87**", "`ssh-mldsa87-p384`"]]),
        ])
    }

    func testRewritesRelativeLinksWithFragmentsAndPreservesExternalURLs() {
        let baseURL = URL(string: "https://pocket-signer.readthedocs.io/en/latest/explanation/how-pocket-signer-works.html")!
        let input = "See [Security](security-model.md#tailcat-and-derp-relay-metadata-transparency), [Certs](../how-to/short-lived-certificates.md), [Home](../index.md), [Nested](../../latest/reference/cli.md?v=1#agent), and [`tailcat`](https://github.com/tailscale/tailcat)."
        let rewritten = MarkdownDocParser.rewriteRelativeLinks(in: input, baseURL: baseURL)

        XCTAssertEqual(
            rewritten,
            "See [Security](https://pocket-signer.readthedocs.io/en/latest/explanation/security-model.html#tailcat-and-derp-relay-metadata-transparency), [Certs](https://pocket-signer.readthedocs.io/en/latest/how-to/short-lived-certificates.html), [Home](https://pocket-signer.readthedocs.io/en/latest/index.html), [Nested](https://pocket-signer.readthedocs.io/en/latest/reference/cli.html?v=1#agent), and [`tailcat`](https://github.com/tailscale/tailcat)."
        )
    }

    func testSkipsSingleLineAndMultiLineHTMLComments() {
        let md = """
        # Title

        <!-- single line comment -->

        Before comment.

        <!--
        multi-line comment
        still hidden
        -->

        <!-- inline start
        middle line
        inline end -->

        After comment.
        """
        let baseURL = URL(string: "https://pocket-signer.readthedocs.io/en/latest/index.html")!
        let doc = MarkdownDocParser.parse(md, baseURL: baseURL)

        XCTAssertEqual(doc.title, "Title")
        XCTAssertEqual(doc.blocks, [
            .paragraph(text: "Before comment."),
            .paragraph(text: "After comment."),
        ])
    }

    func testFencedCodeBlocksRespectFenceLengthAndIgnoreInlineTripleBackticks() {
        let md = """
        ```inline``` on its own line.

        ````markdown
        ```bash
        echo "nested"
        ```
        ````   

        ```
        plain code
        ```
        """
        let baseURL = URL(string: "https://pocket-signer.readthedocs.io/en/latest/index.html")!
        let doc = MarkdownDocParser.parse(md, baseURL: baseURL)

        XCTAssertEqual(doc.blocks, [
            .paragraph(text: "```inline``` on its own line."),
            .codeBlock(language: "markdown", code: "```bash\necho \"nested\"\n```"),
            .codeBlock(language: nil, code: "plain code"),
        ])
    }

    func testMultiBacktickInlineCodeSpansInLinksAndTables() {
        let baseURL = URL(string: "https://pocket-signer.readthedocs.io/en/latest/explanation/security-model.html")!
        let text = "Keep ``[not](a.md)`` and ``a ` [still-not](b.md)`` untouched, rewrite [yes](other.md)."
        let rewritten = MarkdownDocParser.rewriteRelativeLinks(in: text, baseURL: baseURL)
        XCTAssertEqual(
            rewritten,
            "Keep ``[not](a.md)`` and ``a ` [still-not](b.md)`` untouched, rewrite [yes](https://pocket-signer.readthedocs.io/en/latest/explanation/other.html)."
        )

        let tableMD = """
        | Syntax | Meaning |
        | --- | --- |
        | ``a|b`` | pipe inside double backticks |
        | ``x ` y | z`` | mixed backticks and pipe |
        """
        let doc = MarkdownDocParser.parse(tableMD, baseURL: baseURL)
        XCTAssertEqual(doc.blocks, [
            .table(
                headers: ["Syntax", "Meaning"],
                rows: [
                    ["``a|b``", "pipe inside double backticks"],
                    ["``x ` y | z``", "mixed backticks and pipe"],
                ]
            ),
        ])
    }

    func testFragmentLinksMailtoAndBalancedParentheses() {
        let baseWithFragment = URL(string: "https://pocket-signer.readthedocs.io/en/latest/explanation/security-model.html#old-anchor")!
        let input = "See [Top](#), [Section](#new-anchor), [Email](mailto:security@example.com), [Wiki](https://en.wikipedia.org/wiki/SSH_(protocol)), and [Local](guide_(v1).md)."
        let rewritten = MarkdownDocParser.rewriteRelativeLinks(in: input, baseURL: baseWithFragment)

        XCTAssertEqual(
            rewritten,
            "See [Top](https://pocket-signer.readthedocs.io/en/latest/explanation/security-model.html), [Section](https://pocket-signer.readthedocs.io/en/latest/explanation/security-model.html#new-anchor), [Email](mailto:security@example.com), [Wiki](https://en.wikipedia.org/wiki/SSH_(protocol)), and [Local](https://pocket-signer.readthedocs.io/en/latest/explanation/guide_(v1).html)."
        )
    }

    func testCRLFNormalizationMultiLineParagraphsAndSecondH1() {
        let md = "# First Title\r\n\r\nLine one\r\nline two.\r\n\r\n# Second H1\r\n\r\n```sh\r\necho a\r\necho b\r\n```\r\n"
        let baseURL = URL(string: "https://pocket-signer.readthedocs.io/en/latest/index.html")!
        let doc = MarkdownDocParser.parse(md, baseURL: baseURL)

        XCTAssertEqual(doc.title, "First Title")
        XCTAssertEqual(doc.blocks, [
            .paragraph(text: "Line one line two."),
            .heading(level: 1, text: "Second H1"),
            .codeBlock(language: "sh", code: "echo a\necho b"),
        ])
    }

    func testMalformedAndEOFInputsDoNotCrash() {
        let baseURL = URL(string: "https://pocket-signer.readthedocs.io/en/latest/index.html")!

        XCTAssertEqual(MarkdownDocParser.parse("", baseURL: baseURL), MarkdownDocument(title: nil, blocks: []))
        XCTAssertEqual(
            MarkdownDocParser.parse("|", baseURL: baseURL),
            MarkdownDocument(title: nil, blocks: [.paragraph(text: "|")])
        )
        XCTAssertEqual(
            MarkdownDocParser.rewriteRelativeLinks(in: "Unclosed [bracket", baseURL: baseURL),
            "Unclosed [bracket"
        )
        XCTAssertEqual(
            MarkdownDocParser.rewriteRelativeLinks(in: "Unclosed [label](https://example.com", baseURL: baseURL),
            "Unclosed [label](https://example.com"
        )
        XCTAssertEqual(
            MarkdownDocParser.parse("Before\n\n<figure>\n<img src=\"x.png\">", baseURL: baseURL),
            MarkdownDocument(title: nil, blocks: [.paragraph(text: "Before")])
        )
        XCTAssertEqual(
            MarkdownDocParser.parse("Before\n\n<!-- unclosed\nhidden", baseURL: baseURL),
            MarkdownDocument(title: nil, blocks: [.paragraph(text: "Before")])
        )
        XCTAssertEqual(
            MarkdownDocParser.parse("```bash\necho unclosed", baseURL: baseURL),
            MarkdownDocument(title: nil, blocks: [.codeBlock(language: "bash", code: "echo unclosed")])
        )
    }

    func testAllBundledRepoMarkdownDocsParseCleanlyWithoutHTMLOrRelativeMarkdownLinks() throws {
        let docsDir = Self.repoRootURL.appendingPathComponent("docs", isDirectory: true)

        for guide in PocketSignerDocs.inAppGuides {
            let fileURL = docsDir.appendingPathComponent(guide.docRelativePath)
            let raw = try String(contentsOf: fileURL, encoding: .utf8)
            let parsed = MarkdownDocParser.parse(raw, baseURL: guide.url)

            XCTAssertNotNil(parsed.title, "\(guide.docRelativePath) should have an H1 title")
            XCTAssertFalse(parsed.blocks.isEmpty, "\(guide.docRelativePath) should parse into blocks")

            for block in parsed.blocks {
                let textFields: [String]
                switch block {
                case .heading(_, let text), .paragraph(let text), .bulletItem(_, let text), .numberedItem(_, let text):
                    textFields = [text]
                case .codeBlock:
                    textFields = []
                case .table(let headers, let rows):
                    textFields = headers + rows.flatMap { $0 }
                }

                for text in textFields {
                    XCTAssertFalse(text.contains("<figure"), "\(guide.docRelativePath) leaked <figure: \(text)")
                    XCTAssertFalse(text.contains("<div"), "\(guide.docRelativePath) leaked <div: \(text)")
                    XCTAssertFalse(text.contains("<dialog"), "\(guide.docRelativePath) leaked <dialog: \(text)")
                    XCTAssertFalse(text.contains("<img"), "\(guide.docRelativePath) leaked <img: \(text)")
                    for target in Self.extractLinkTargets(from: text) {
                        XCTAssertTrue(
                            target.hasPrefix("https://") || target.hasPrefix("http://"),
                            "\(guide.docRelativePath) has non-absolute link target \(target) in: \(text)"
                        )
                        if target.hasPrefix(PocketSignerDocs.baseURLString) {
                            XCTAssertFalse(
                                target.contains(".md"),
                                "\(guide.docRelativePath) Read the Docs link still ends in .md: \(target)"
                            )
                        }
                    }
                }
            }
        }
    }

    private static func extractLinkTargets(from markdown: String) -> [String] {
        let pattern = #"\]\(([^)]+)\)"#
        guard let regex = try? NSRegularExpression(pattern: pattern) else { return [] }
        let range = NSRange(markdown.startIndex..., in: markdown)
        return regex.matches(in: markdown, range: range).compactMap { match in
            guard let targetRange = Range(match.range(at: 1), in: markdown) else { return nil }
            return String(markdown[targetRange])
        }
    }
}

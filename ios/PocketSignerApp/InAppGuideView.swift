// Copyright 2027 Gavin Carothers
// SPDX-License-Identifier: Apache-2.0

import PocketSignerKit
import SwiftUI

struct InAppGuideView: View {
    let guide: PocketSignerDocs.Guide
    let onOpenInAppGuide: (PocketSignerDocs.Guide) -> Void
    private let document: MarkdownDocument?

    init(
        guide: PocketSignerDocs.Guide,
        onOpenInAppGuide: @escaping (PocketSignerDocs.Guide) -> Void
    ) {
        self.guide = guide
        self.onOpenInAppGuide = onOpenInAppGuide
        self.document = Self.loadDocument(for: guide)
    }

    private static func loadDocument(for guide: PocketSignerDocs.Guide) -> MarkdownDocument? {
        guard let resourceName = guide.bundledResourceName,
              let url = Bundle.main.url(forResource: resourceName, withExtension: "md"),
              let raw = try? String(contentsOf: url, encoding: .utf8)
        else {
            return nil
        }
        return MarkdownDocParser.parse(raw, baseURL: guide.url)
    }

    var body: some View {
        ScrollView {
            if let document {
                VStack(alignment: .leading, spacing: 12) {
                    ForEach(Array(document.blocks.enumerated()), id: \.offset) { _, block in
                        blockView(block)
                    }
                }
                .frame(maxWidth: .infinity, alignment: .leading)
                .padding()
            } else {
                ContentUnavailableView {
                    Label("Guide Unavailable Offline", systemImage: "doc.questionmark")
                } description: {
                    Text("This bundled guide could not be loaded from the app bundle.")
                } actions: {
                    Link(destination: guide.url) {
                        Label("Open on Web", systemImage: "safari")
                    }
                    .buttonStyle(.borderedProminent)
                }
                .padding()
            }
        }
        .navigationTitle(guide.title)
        .navigationBarTitleDisplayMode(.inline)
        .toolbar {
            ToolbarItem(placement: .topBarTrailing) {
                Link(destination: guide.url) {
                    Label("Open on Web", systemImage: "safari")
                }
            }
        }
        .environment(\.openURL, OpenURLAction { url in
            if let target = PocketSignerDocs.inAppGuide(matching: url), target != guide {
                onOpenInAppGuide(target)
                return .handled
            }
            return .systemAction
        })
    }

    @ViewBuilder
    private func blockView(_ block: MarkdownBlock) -> some View {
        switch block {
        case .heading(let level, let text):
            inlineText(text)
                .font(level <= 2 ? .title3.weight(.semibold) : .headline)
                .padding(.top, level <= 2 ? 10 : 4)
                .fixedSize(horizontal: false, vertical: true)
                .accessibilityAddTraits(.isHeader)

        case .paragraph(let text):
            inlineText(text)
                .font(.subheadline)
                .foregroundStyle(.primary)
                .fixedSize(horizontal: false, vertical: true)

        case .bulletItem(let indent, let text):
            HStack(alignment: .top, spacing: 8) {
                Text(indent == 0 ? "•" : "◦")
                    .font(.subheadline.weight(.semibold))
                    .foregroundStyle(.secondary)
                    .accessibilityHidden(true)
                inlineText(text)
                    .font(.subheadline)
                    .foregroundStyle(.primary)
                    .fixedSize(horizontal: false, vertical: true)
            }
            .padding(.leading, CGFloat(indent) * 14)

        case .numberedItem(let number, let text):
            HStack(alignment: .top, spacing: 8) {
                Text("\(number).")
                    .font(.subheadline.monospacedDigit().weight(.semibold))
                    .foregroundStyle(.secondary)
                    .frame(minWidth: 20, alignment: .trailing)
                inlineText(text)
                    .font(.subheadline)
                    .foregroundStyle(.primary)
                    .fixedSize(horizontal: false, vertical: true)
            }

        case .codeBlock(_, let code):
            ScrollView(.horizontal, showsIndicators: true) {
                Text(code)
                    .font(.caption.monospaced())
                    .foregroundStyle(.primary)
                    .textSelection(.enabled)
                    .frame(maxWidth: .infinity, alignment: .leading)
            }
            .padding(10)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(
                RoundedRectangle(cornerRadius: 10)
                    .fill(Color(.secondarySystemBackground))
            )

        case .table(let headers, let rows):
            VStack(alignment: .leading, spacing: 8) {
                ForEach(Array(rows.enumerated()), id: \.offset) { _, row in
                    tableRowCard(headers: headers, row: row)
                }
            }
        }
    }

    private func tableRowCard(headers: [String], row: [String]) -> some View {
        VStack(alignment: .leading, spacing: 6) {
            if let firstCell = row.first {
                inlineText(firstCell)
                    .font(.subheadline.weight(.semibold))
                    .foregroundStyle(.primary)
                    .fixedSize(horizontal: false, vertical: true)
            }
            let columnCount = min(headers.count, row.count)
            if columnCount > 1 {
                ForEach(1..<columnCount, id: \.self) { index in
                    VStack(alignment: .leading, spacing: 1) {
                        inlineText(headers[index])
                            .font(.caption2.weight(.semibold))
                            .foregroundStyle(.secondary)
                        inlineText(row[index])
                            .font(.caption)
                            .foregroundStyle(.primary)
                            .fixedSize(horizontal: false, vertical: true)
                    }
                }
            }
        }
        .padding(10)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(
            RoundedRectangle(cornerRadius: 10)
                .fill(Color(.secondarySystemBackground))
        )
    }

    private func inlineText(_ markdown: String) -> Text {
        if let attributed = try? AttributedString(
            markdown: markdown,
            options: AttributedString.MarkdownParsingOptions(
                interpretedSyntax: .inlineOnlyPreservingWhitespace
            )
        ) {
            return Text(attributed)
        }
        return Text(markdown)
    }
}

// Copyright 2027 Gavin Carothers
// SPDX-License-Identifier: Apache-2.0

import Foundation

public struct MarkdownDocument: Sendable, Equatable {
    public let title: String?
    public let blocks: [MarkdownBlock]

    public init(title: String?, blocks: [MarkdownBlock]) {
        self.title = title
        self.blocks = blocks
    }
}

public enum MarkdownBlock: Sendable, Equatable {
    case heading(level: Int, text: String)
    case paragraph(text: String)
    case bulletItem(indent: Int, text: String)
    case numberedItem(number: String, text: String)
    case codeBlock(language: String?, code: String)
    case table(headers: [String], rows: [[String]])
}

/// Lightweight parser for Pocket Signer's bundled Markdown documentation.
/// Strips web-only HTML figure/lightbox blocks and rewrites relative `.md` links
/// against the guide's canonical Read the Docs URL.
public enum MarkdownDocParser {
    public static func parse(_ markdown: String, baseURL: URL) -> MarkdownDocument {
        let normalized = markdown.replacingOccurrences(of: "\r\n", with: "\n")
        let lines = normalized.components(separatedBy: "\n")

        var title: String?
        var blocks: [MarkdownBlock] = []
        var paragraphBuffer: [String] = []

        func flushParagraph() {
            guard !paragraphBuffer.isEmpty else { return }
            let joined = paragraphBuffer.joined(separator: " ")
            blocks.append(.paragraph(text: rewriteRelativeLinks(in: joined, baseURL: baseURL)))
            paragraphBuffer.removeAll(keepingCapacity: true)
        }

        var index = 0
        while index < lines.count {
            let rawLine = lines[index]
            let trimmed = rawLine.trimmingCharacters(in: .whitespaces)

            // Blank line closes any active paragraph.
            if trimmed.isEmpty {
                flushParagraph()
                index += 1
                continue
            }

            // Skip web-only raw HTML blocks (<figure>, <div ...>, or HTML comments).
            if let htmlTag = htmlBlockOpeningTag(trimmed) {
                flushParagraph()
                index = skipHTMLBlock(lines: lines, startIndex: index, tag: htmlTag)
                continue
            }
            if trimmed.hasPrefix("<!--") {
                flushParagraph()
                index = skipHTMLComment(lines: lines, startIndex: index)
                continue
            }

            // Fenced code block (3+ backticks with no backticks in info string).
            if let (fenceLength, language) = parseOpeningFence(trimmed) {
                flushParagraph()
                var codeLines: [String] = []
                index += 1
                while index < lines.count {
                    let candidate = lines[index]
                    if isClosingFence(candidate, minLength: fenceLength) {
                        index += 1
                        break
                    }
                    codeLines.append(candidate)
                    index += 1
                }
                blocks.append(.codeBlock(
                    language: language,
                    code: codeLines.joined(separator: "\n")
                ))
                continue
            }

            // ATX headings (#, ##, ###, ...).
            if let (level, headingText) = parseHeading(trimmed) {
                flushParagraph()
                let rewritten = rewriteRelativeLinks(in: headingText, baseURL: baseURL)
                if level == 1 && title == nil {
                    title = rewritten
                } else {
                    blocks.append(.heading(level: level, text: rewritten))
                }
                index += 1
                continue
            }

            // Markdown pipe tables.
            if trimmed.hasPrefix("|"),
               index + 1 < lines.count,
               isTableSeparator(lines[index + 1])
            {
                flushParagraph()
                let headers = parseTableRow(trimmed).map { rewriteRelativeLinks(in: $0, baseURL: baseURL) }
                index += 2
                var rows: [[String]] = []
                while index < lines.count {
                    let rowTrimmed = lines[index].trimmingCharacters(in: .whitespaces)
                    guard rowTrimmed.hasPrefix("|") else { break }
                    let cells = parseTableRow(rowTrimmed).map { rewriteRelativeLinks(in: $0, baseURL: baseURL) }
                    rows.append(cells)
                    index += 1
                }
                blocks.append(.table(headers: headers, rows: rows))
                continue
            }

            // Unordered list items (- or *).
            if let (indent, text) = parseBulletItem(rawLine) {
                flushParagraph()
                blocks.append(.bulletItem(indent: indent, text: rewriteRelativeLinks(in: text, baseURL: baseURL)))
                index += 1
                continue
            }

            // Ordered list items (1. , 2. , ...).
            if let (number, text) = parseNumberedItem(rawLine) {
                flushParagraph()
                blocks.append(.numberedItem(number: number, text: rewriteRelativeLinks(in: text, baseURL: baseURL)))
                index += 1
                continue
            }

            // Regular paragraph text (or indented continuation after a blank line).
            paragraphBuffer.append(trimmed)
            index += 1
        }

        flushParagraph()
        return MarkdownDocument(title: title, blocks: blocks)
    }

    /// Rewrite relative `.md` links outside backtick code spans into canonical Read the Docs `.html` URLs.
    public static func rewriteRelativeLinks(in text: String, baseURL: URL) -> String {
        let chars = Array(text)
        var out = ""
        out.reserveCapacity(text.count)

        var i = 0
        while i < chars.count {
            let ch = chars[i]
            if ch == "`" {
                let end = findCodeSpanEnd(in: chars, from: i) ?? backtickRunEnd(in: chars, from: i)
                out.append(contentsOf: chars[i..<end])
                i = end
                continue
            }

            if ch == "[" {
                if let match = parseMarkdownLink(chars: chars, start: i) {
                    let resolved = resolveLinkTarget(match.target, baseURL: baseURL)
                    out.append("[")
                    out.append(match.label)
                    out.append("](")
                    out.append(resolved)
                    out.append(")")
                    i = match.nextIndex
                    continue
                }
            }

            out.append(ch)
            i += 1
        }

        return out
    }

    private struct LinkMatch {
        let label: String
        let target: String
        let nextIndex: Int
    }

    private static func backtickRunEnd(in chars: [Character], from start: Int) -> Int {
        var end = start
        while end < chars.count, chars[end] == "`" {
            end += 1
        }
        return end
    }

    /// If `chars[start]` opens a backtick run of length `N` that has a matching closing run of
    /// exact length `N`, returns the index immediately after that closing run; otherwise `nil`.
    private static func findCodeSpanEnd(in chars: [Character], from start: Int) -> Int? {
        guard start < chars.count, chars[start] == "`" else { return nil }
        let runEnd = backtickRunEnd(in: chars, from: start)
        let targetLength = runEnd - start

        var j = runEnd
        while j < chars.count {
            if chars[j] == "`" {
                let closeEnd = backtickRunEnd(in: chars, from: j)
                if closeEnd - j == targetLength {
                    return closeEnd
                }
                j = closeEnd
            } else {
                j += 1
            }
        }
        return nil
    }

    private static func parseMarkdownLink(chars: [Character], start: Int) -> LinkMatch? {
        guard start < chars.count, chars[start] == "[" else { return nil }
        var i = start + 1
        var bracketDepth = 1
        while i < chars.count {
            let c = chars[i]
            if c == "`" {
                i = findCodeSpanEnd(in: chars, from: i) ?? backtickRunEnd(in: chars, from: i)
                continue
            }
            if c == "[" {
                bracketDepth += 1
            } else if c == "]" {
                bracketDepth -= 1
                if bracketDepth == 0 {
                    break
                }
            }
            i += 1
        }
        guard i < chars.count, chars[i] == "]" else { return nil }
        let labelEnd = i
        let openParen = labelEnd + 1
        guard openParen < chars.count, chars[openParen] == "(" else { return nil }

        var j = openParen + 1
        var parenDepth = 1
        while j < chars.count {
            let c = chars[j]
            if c == "(" {
                parenDepth += 1
            } else if c == ")" {
                parenDepth -= 1
                if parenDepth == 0 {
                    break
                }
            }
            j += 1
        }
        guard j < chars.count, chars[j] == ")" else { return nil }

        let label = String(chars[(start + 1)..<labelEnd])
        let target = String(chars[(openParen + 1)..<j]).trimmingCharacters(in: .whitespaces)
        return LinkMatch(label: label, target: target, nextIndex: j + 1)
    }

    private static func strippingFragment(from url: URL) -> URL {
        guard var components = URLComponents(url: url, resolvingAgainstBaseURL: true) else {
            return url
        }
        components.fragment = nil
        return components.url ?? url
    }

    private static func resolveLinkTarget(_ rawTarget: String, baseURL: URL) -> String {
        if rawTarget.isEmpty
            || rawTarget.hasPrefix("http://")
            || rawTarget.hasPrefix("https://")
            || rawTarget.hasPrefix("mailto:")
        {
            return rawTarget
        }

        let cleanBase = strippingFragment(from: baseURL)
        let parts = rawTarget.split(separator: "#", maxSplits: 1, omittingEmptySubsequences: false)
        let rawPath = String(parts[0])
        let fragment = parts.count > 1 ? String(parts[1]) : nil

        if rawPath.isEmpty {
            if let fragment, !fragment.isEmpty {
                return cleanBase.absoluteString + "#" + fragment
            }
            return cleanBase.absoluteString
        }

        let queryParts = rawPath.split(separator: "?", maxSplits: 1, omittingEmptySubsequences: false)
        let pathPart = String(queryParts[0])
        let queryPart = queryParts.count > 1 ? String(queryParts[1]) : nil

        let htmlPath: String
        if pathPart.hasSuffix(".md") {
            htmlPath = String(pathPart.dropLast(3)) + ".html"
        } else {
            htmlPath = pathPart
        }

        // Resolve relative path segments explicitly rather than calling
        // URL(string:relativeTo:)?.standardized: on macOS 15 / iOS 17-18,
        // URL.standardized normalizes leading `../` against the relative path
        // before applying baseURL, dropping parent traversal.
        guard var components = URLComponents(url: cleanBase, resolvingAgainstBaseURL: true) else {
            return rawTarget
        }

        var segments: [String]
        if htmlPath.hasPrefix("/") {
            segments = []
        } else {
            let basePath = components.path
            let baseDir: Substring
            if let lastSlash = basePath.lastIndex(of: "/") {
                baseDir = basePath[..<lastSlash]
            } else {
                baseDir = ""
            }
            segments = baseDir.split(separator: "/").map(String.init)
        }

        for part in htmlPath.split(separator: "/") {
            if part.isEmpty || part == "." {
                continue
            }
            if part == ".." {
                if !segments.isEmpty {
                    segments.removeLast()
                }
                continue
            }
            segments.append(String(part))
        }

        let trailingSlash = htmlPath.hasSuffix("/") && !segments.isEmpty ? "/" : ""
        components.path = "/" + segments.joined(separator: "/") + trailingSlash
        components.query = queryPart
        components.fragment = (fragment?.isEmpty == false) ? fragment : nil

        guard let resolved = components.url else {
            return rawTarget
        }
        return resolved.absoluteString
    }

    private static func skipHTMLComment(lines: [String], startIndex: Int) -> Int {
        let firstTrimmed = lines[startIndex].trimmingCharacters(in: .whitespaces)
        if firstTrimmed.dropFirst(4).contains("-->") {
            return startIndex + 1
        }
        var index = startIndex + 1
        while index < lines.count {
            let line = lines[index]
            index += 1
            if line.contains("-->") {
                break
            }
        }
        return index
    }

    private static func parseOpeningFence(_ trimmed: String) -> (fenceLength: Int, language: String?)? {
        var fenceLength = 0
        var idx = trimmed.startIndex
        while idx < trimmed.endIndex, trimmed[idx] == "`" {
            fenceLength += 1
            idx = trimmed.index(after: idx)
        }
        guard fenceLength >= 3 else { return nil }
        let rest = trimmed[idx...]
        // Info strings on backtick code fences cannot contain backticks (prevents inline spans from opening fences).
        guard !rest.contains("`") else { return nil }
        let language = rest.trimmingCharacters(in: .whitespaces)
        return (fenceLength, language.isEmpty ? nil : language)
    }

    private static func isClosingFence(_ line: String, minLength: Int) -> Bool {
        let trimmed = line.trimmingCharacters(in: .whitespaces)
        guard trimmed.count >= minLength else { return false }
        return trimmed.allSatisfy { $0 == "`" }
    }

    private static func htmlBlockOpeningTag(_ trimmed: String) -> String? {
        for tag in ["figure", "div"] {
            if trimmed.hasPrefix("<\(tag)>") || trimmed.hasPrefix("<\(tag) ") {
                return tag
            }
        }
        return nil
    }

    private static func skipHTMLBlock(lines: [String], startIndex: Int, tag: String) -> Int {
        var depth = 0
        var index = startIndex
        let openTokenA = "<\(tag)>"
        let openTokenB = "<\(tag) "
        let closeToken = "</\(tag)>"

        while index < lines.count {
            let line = lines[index]
            depth += occurrences(of: openTokenA, in: line)
            depth += occurrences(of: openTokenB, in: line)
            depth -= occurrences(of: closeToken, in: line)
            index += 1
            if depth <= 0 {
                break
            }
        }
        return index
    }

    private static func occurrences(of needle: String, in haystack: String) -> Int {
        guard !needle.isEmpty else { return 0 }
        var count = 0
        var start = haystack.startIndex
        while let range = haystack.range(of: needle, range: start..<haystack.endIndex) {
            count += 1
            start = range.upperBound
        }
        return count
    }

    private static func parseHeading(_ trimmed: String) -> (Int, String)? {
        var level = 0
        var idx = trimmed.startIndex
        while idx < trimmed.endIndex, trimmed[idx] == "#" {
            level += 1
            idx = trimmed.index(after: idx)
        }
        guard level >= 1, level <= 6, idx < trimmed.endIndex, trimmed[idx] == " " else {
            return nil
        }
        let text = trimmed[trimmed.index(after: idx)...].trimmingCharacters(in: .whitespaces)
        return text.isEmpty ? nil : (level, text)
    }

    private static func parseBulletItem(_ rawLine: String) -> (Int, String)? {
        var spaces = 0
        var idx = rawLine.startIndex
        while idx < rawLine.endIndex, rawLine[idx] == " " {
            spaces += 1
            idx = rawLine.index(after: idx)
        }
        guard idx < rawLine.endIndex else { return nil }
        let marker = rawLine[idx]
        guard marker == "-" || marker == "*" else { return nil }
        let afterMarker = rawLine.index(after: idx)
        guard afterMarker < rawLine.endIndex, rawLine[afterMarker] == " " else { return nil }
        let text = rawLine[rawLine.index(after: afterMarker)...].trimmingCharacters(in: .whitespaces)
        return text.isEmpty ? nil : (spaces / 2, text)
    }

    private static func parseNumberedItem(_ rawLine: String) -> (String, String)? {
        var idx = rawLine.startIndex
        while idx < rawLine.endIndex, rawLine[idx] == " " {
            idx = rawLine.index(after: idx)
        }
        let numStart = idx
        while idx < rawLine.endIndex, rawLine[idx].isASCII, rawLine[idx].isNumber {
            idx = rawLine.index(after: idx)
        }
        guard idx > numStart, idx < rawLine.endIndex, rawLine[idx] == "." else { return nil }
        let afterDot = rawLine.index(after: idx)
        guard afterDot < rawLine.endIndex, rawLine[afterDot] == " " else { return nil }
        let number = String(rawLine[numStart..<idx])
        let text = rawLine[rawLine.index(after: afterDot)...].trimmingCharacters(in: .whitespaces)
        return text.isEmpty ? nil : (number, text)
    }

    private static func isTableSeparator(_ line: String) -> Bool {
        let trimmed = line.trimmingCharacters(in: .whitespaces)
        guard trimmed.hasPrefix("|") else { return false }
        let cells = parseTableRow(trimmed)
        guard !cells.isEmpty else { return false }
        return cells.allSatisfy { cell in
            let stripped = cell.replacingOccurrences(of: ":", with: "")
                .replacingOccurrences(of: "-", with: "")
                .trimmingCharacters(in: .whitespaces)
            return stripped.isEmpty && cell.contains("-")
        }
    }

    private static func parseTableRow(_ trimmedLine: String) -> [String] {
        var inner = trimmedLine
        if inner.hasPrefix("|") {
            inner.removeFirst()
        }
        if inner.hasSuffix("|") {
            inner.removeLast()
        }

        let chars = Array(inner)
        var cells: [String] = []
        var current = ""
        var i = 0
        while i < chars.count {
            let ch = chars[i]
            if ch == "`" {
                let end = findCodeSpanEnd(in: chars, from: i) ?? backtickRunEnd(in: chars, from: i)
                current.append(contentsOf: chars[i..<end])
                i = end
            } else if ch == "|" {
                cells.append(current.trimmingCharacters(in: .whitespaces))
                current.removeAll(keepingCapacity: true)
                i += 1
            } else {
                current.append(ch)
                i += 1
            }
        }
        cells.append(current.trimmingCharacters(in: .whitespaces))
        return cells
    }
}

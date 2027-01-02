// Copyright 2027 Gavin Carothers
// SPDX-License-Identifier: Apache-2.0

#if canImport(SwiftUI) && canImport(CoreGraphics)
import CoreGraphics
import Foundation
import SwiftUI

public enum PaperRecoverySheetFormatting {
    /// Formats `date` in `timeZone` with both timezone abbreviation and explicit UTC offset,
    /// e.g. `"2027-01-01 16:10 PST (UTC-08:00)"`.
    public static func formatLocal(_ date: Date, timeZone: TimeZone = .current) -> String {
        let formatter = makeDateFormatter(timeZone: timeZone, format: "yyyy-MM-dd HH:mm")
        let timestamp = formatter.string(from: date)
        let offset = formatUTCOffset(seconds: timeZone.secondsFromGMT(for: date))
        if let abbreviation = timeZone.abbreviation(for: date), !abbreviation.isEmpty {
            return "\(timestamp) \(abbreviation) (\(offset))"
        }
        return "\(timestamp) (\(offset))"
    }

    /// Formats `date` in UTC, e.g. `"2027-01-02 00:10 UTC"`.
    public static func formatUTC(_ date: Date) -> String {
        let utc = TimeZone(secondsFromGMT: 0) ?? .gmt
        let formatter = makeDateFormatter(timeZone: utc, format: "yyyy-MM-dd HH:mm")
        return "\(formatter.string(from: date)) UTC"
    }

    private static func makeDateFormatter(timeZone: TimeZone, format: String) -> DateFormatter {
        let formatter = DateFormatter()
        formatter.locale = Locale(identifier: "en_US_POSIX")
        formatter.calendar = Calendar(identifier: .gregorian)
        formatter.timeZone = timeZone
        formatter.dateFormat = format
        return formatter
    }

    private static func formatUTCOffset(seconds: Int) -> String {
        let sign = seconds >= 0 ? "+" : "-"
        let absolute = abs(seconds)
        let hours = absolute / 3600
        let minutes = (absolute % 3600) / 60
        return String(format: "UTC%@%02d:%02d", sign, hours, minutes)
    }
}

/// Archival monochrome (`#000000` on `#FFFFFF`) single-page recovery sheet sized at
/// `595 × 792 pt` — the safe intersection of US Letter (`612 × 792 pt`) and A4 (`595 × 842 pt`).
public struct PaperRecoverySheetView: View {
    public nonisolated static let canvasWidth: CGFloat = 595
    public nonisolated static let canvasHeight: CGFloat = 792
    public nonisolated static let margin: CGFloat = 36
    public nonisolated static let qrDisplaySize: CGFloat = 180

    private let label: String
    private let fingerprint: String
    private let payload: PaperRecoveryPayload
    private let createdAt: Date
    private let timeZone: TimeZone
    private let qrImage: CGImage

    public init(
        label: String,
        fingerprint: String,
        payload: PaperRecoveryPayload,
        createdAt: Date,
        timeZone: TimeZone = .current,
        qrImage: CGImage
    ) {
        self.label = label
        self.fingerprint = fingerprint
        self.payload = payload
        self.createdAt = createdAt
        self.timeZone = timeZone
        self.qrImage = qrImage
    }

    public var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            headerSection
                .padding(.bottom, 6)

            rule(height: 1.5)
                .padding(.bottom, 10)

            identitySection
                .padding(.bottom, 10)

            passphraseLocationBox
                .padding(.bottom, 12)

            qrAndFallbackSection
                .padding(.bottom, 12)

            checklistSection

            Spacer(minLength: 6)

            footerSection
        }
        .padding(Self.margin)
        .frame(width: Self.canvasWidth, height: Self.canvasHeight, alignment: .top)
        .clipped()
        .background(Color.white)
        .foregroundStyle(Color.black)
        .environment(\.colorScheme, .light)
    }

    private var headerSection: some View {
        HStack(alignment: .center, spacing: 10) {
            Image(systemName: "checkmark.seal.text.page")
                .font(.system(size: 22, weight: .semibold))
                .foregroundStyle(Color.black)

            VStack(alignment: .leading, spacing: 1) {
                Text("POCKET SIGNER")
                    .font(.system(size: 8, weight: .bold))
                    .tracking(1.6)
                Text("Offline Paper Recovery Key")
                    .font(.system(size: 17, weight: .bold))
            }

            Spacer()

            Text("PSREC1")
                .font(.system(size: 10, weight: .bold, design: .monospaced))
                .tracking(1.0)
                .padding(.horizontal, 8)
                .padding(.vertical, 4)
                .overlay(
                    Rectangle()
                        .stroke(Color.black, lineWidth: 1.0)
                )
        }
    }

    private var identitySection: some View {
        VStack(alignment: .leading, spacing: 4) {
            metadataRow(title: "LABEL") {
                Text(label)
                    .font(.system(size: 11, weight: .semibold))
                    .lineLimit(2)
                    .fixedSize(horizontal: false, vertical: true)
            }

            metadataRow(title: "ALGORITHM") {
                Text(algorithmLine)
                    .fixedSize(horizontal: false, vertical: true)
            }

            metadataRow(title: "CREATED (LOCAL)") {
                Text(PaperRecoverySheetFormatting.formatLocal(createdAt, timeZone: timeZone))
                    .font(.system(size: 9.5, weight: .regular, design: .monospaced))
                    .lineLimit(1)
                    .minimumScaleFactor(0.85)
            }

            metadataRow(title: "CREATED (UTC)") {
                Text(PaperRecoverySheetFormatting.formatUTC(createdAt))
                    .font(.system(size: 9.5, weight: .regular, design: .monospaced))
                    .lineLimit(1)
            }

            metadataRow(title: "FINGERPRINT") {
                Text(fingerprint)
                    .font(.system(size: 9.5, weight: .medium, design: .monospaced))
                    .lineLimit(1)
                    .minimumScaleFactor(0.7)
            }
        }
    }

    private var algorithmLine: AttributedString {
        var result = AttributedString("ssh-mldsa87-p384")
        result.font = .system(size: 10, weight: .semibold, design: .monospaced)
        var detail = AttributedString("  (ML-DSA-87 + NIST P-384; requires OpenSSH 10.7+)")
        detail.font = .system(size: 9, weight: .regular)
        result.append(detail)
        return result
    }

    private func metadataRow<Value: View>(
        title: String,
        @ViewBuilder value: () -> Value
    ) -> some View {
        HStack(alignment: .firstTextBaseline, spacing: 12) {
            Text(title)
                .font(.system(size: 7.5, weight: .bold))
                .tracking(0.8)
                .frame(width: 96, alignment: .leading)
            value()
                .frame(maxWidth: .infinity, alignment: .leading)
        }
    }

    private var passphraseLocationBox: some View {
        VStack(alignment: .leading, spacing: 5) {
            HStack(alignment: .bottom, spacing: 8) {
                Text("Passphrase stored in:")
                    .font(.system(size: 9.5, weight: .semibold))
                Rectangle()
                    .fill(Color.black)
                    .frame(height: 0.75)
                    .padding(.bottom, 1.5)
            }
            Text("Never write the passphrase itself on this sheet. Store it separately (e.g., password manager or separate sealed envelope).")
                .font(.system(size: 7.75, weight: .regular))
        }
        .padding(.horizontal, 12)
        .padding(.vertical, 8)
        .overlay(
            Rectangle()
                .stroke(Color.black, lineWidth: 0.75)
        )
    }

    private var qrAndFallbackSection: some View {
        VStack(spacing: 8) {
            // The generated CGImage already embeds a 4-module (16 pt) white quiet zone;
            // box padding keeps hairline borders comfortably outside it.
            Image(decorative: qrImage, scale: 1.0)
                .interpolation(.none)
                .antialiased(false)
                .resizable()
                .frame(width: Self.qrDisplaySize, height: Self.qrDisplaySize)
                .background(Color.white)

            VStack(spacing: 3) {
                Text("MANUAL ENTRY FALLBACK · BECH32M")
                    .font(.system(size: 7.5, weight: .bold))
                    .tracking(1.2)
                    .padding(.bottom, 1)

                Text("PSREC1")
                    .font(.system(size: 11.5, weight: .bold, design: .monospaced))
                    .tracking(2.4)
                    .padding(.bottom, 1)

                ForEach(Array(payload.formattedFallbackRows.enumerated()), id: \.offset) { _, row in
                    Text(row)
                        .font(.system(size: 12.5, weight: .medium, design: .monospaced))
                        .tracking(1.1)
                        .lineLimit(1)
                }

                Text("Body alphabet excludes 1, B, I, and O — checksum catches typos automatically.")
                    .font(.system(size: 7.5, weight: .regular))
                    .padding(.top, 3)
            }
        }
        .frame(maxWidth: .infinity)
        .padding(.vertical, 10)
        .overlay(
            Rectangle()
                .stroke(Color.black, lineWidth: 0.75)
        )
    }

    private var checklistSection: some View {
        VStack(alignment: .leading, spacing: 5) {
            Text("ON A BAD DAY")
                .font(.system(size: 8.5, weight: .bold))
                .tracking(1.3)

            rule(height: 1.0)
                .padding(.bottom, 1)

            ForEach(Array(checklistItems.enumerated()), id: \.offset) { index, item in
                HStack(alignment: .firstTextBaseline, spacing: 8) {
                    Text("\(index + 1).")
                        .font(.system(size: 8.5, weight: .bold, design: .monospaced))
                        .frame(width: 14, alignment: .leading)
                    Text(item)
                        .lineSpacing(1.2)
                        .fixedSize(horizontal: false, vertical: true)
                    Spacer(minLength: 0)
                }
            }
        }
    }

    private var checklistItems: [AttributedString] {
        [
            styledSegments([
                (.bold, "Install Pocket Signer"),
                (.regular, " on a replacement iPhone or iPad (iOS 26+), then open "),
                (.bold, "Keys → Recover from Paper Backup"),
                (.regular, "."),
            ]),
            styledSegments([
                (.bold, "Scan the QR code above"),
                (.regular, " (or enter the "),
                (.mono, "PSREC1"),
                (.regular, " fallback code manually) and enter your recovery passphrase. Confirm the displayed fingerprint matches this sheet."),
            ]),
            styledSegments([
                (.bold, "Pair your Mac."),
                (.regular, " If your Mac still associates this key with a lost device, run "),
                (.mono, "pocket-signer devices list"),
                (.regular, " and "),
                (.mono, "pocket-signer devices revoke <old-id>"),
                (.regular, " first."),
            ]),
            styledSegments([
                (.bold, "Regain access & rotate."),
                (.regular, " For direct-key login use "),
                (.mono, "ssh"),
                (.regular, " ("),
                (.bold, "OpenSSH 10.7+"),
                (.regular, " on client and server); for a CA enrollment run "),
                (.mono, "pocket-signer cert mint --ca <fingerprint> --principals <user> --load-agent"),
                (.regular, ". Enroll a "),
                (.bold, "new"),
                (.regular, " Secure Enclave key on your servers and test it before removing old keys."),
            ]),
            styledSegments([
                (.bold, "Tap Wipe Recovery Key"),
                (.regular, " in Pocket Signer once done. "),
                (.italic, "If this sheet is ever exposed, remove its public key from every server’s "),
                (.monoItalic, "authorized_keys"),
                (.italic, " / "),
                (.monoItalic, "TrustedUserCAKeys"),
                (.italic, "."),
            ]),
        ]
    }

    private enum SegmentStyle {
        case regular
        case bold
        case italic
        case mono
        case monoItalic
    }

    private func styledSegments(_ segments: [(SegmentStyle, String)]) -> AttributedString {
        var combined = AttributedString()
        for (style, text) in segments {
            var part = AttributedString(text)
            switch style {
            case .regular:
                part.font = .system(size: 8.75, weight: .regular)
            case .bold:
                part.font = .system(size: 8.75, weight: .semibold)
            case .italic:
                part.font = .system(size: 8.5, weight: .regular).italic()
            case .mono:
                part.font = .system(size: 8.25, weight: .medium, design: .monospaced)
            case .monoItalic:
                part.font = .system(size: 8.0, weight: .regular, design: .monospaced).italic()
            }
            combined.append(part)
        }
        return combined
    }

    private var footerSection: some View {
        VStack(spacing: 4) {
            rule(height: 0.75)
            HStack {
                Text("Pocket Signer Offline Paper Recovery Sheet · Keep offline & dry")
                    .font(.system(size: 7.5, weight: .regular))
                Spacer()
                Text("Page 1 of 1 · 595 × 792 pt")
                    .font(.system(size: 7.5, weight: .regular, design: .monospaced))
            }
        }
    }

    private func rule(height: CGFloat) -> some View {
        Rectangle()
            .fill(Color.black)
            .frame(maxWidth: .infinity)
            .frame(height: height)
    }
}
#endif

// Copyright 2027 Gavin Carothers
// SPDX-License-Identifier: Apache-2.0

import CoreGraphics
import CoreImage
import Foundation
import PDFKit
import XCTest
@testable import PocketSignerKit

final class PaperRecoveryQRTests: XCTestCase {
    // Canonical Task 1 golden vector from internal/crypto/paper_recovery_vector_test.go.
    private let goldenPSREC1 = "PSREC1QYP3QPQDR3F3WQQPQGPSGPGXQUYQJZSTPSXSURCSZYFPX9Q4ZCT3SXG6RVWP68SLXZ68QW"
    private let goldenFingerprint = "SHA256:DRxTF40gj/yznERW+l+JiuiWaDkYEzpkQJ1tHDVUmFg"

    func testGenerateQRVersion5QDimensionsQuietZoneAndDecode() throws {
        let moduleSize = 8
        let quietZone = 4
        let expectedSide = (37 + 2 * quietZone) * moduleSize // 360 px

        let cgImage = try PaperRecoveryQR.generateCGImage(
            for: goldenPSREC1,
            modulePixelSize: moduleSize,
            quietZoneModules: quietZone
        )

        XCTAssertEqual(cgImage.width, cgImage.height, "QR image must be square")
        XCTAssertGreaterThanOrEqual(cgImage.width, expectedSide)
        XCTAssertEqual(cgImage.width, expectedSide, "76-char PSREC1 must encode as Version 5-Q (37x37) with 4-module quiet zone")

        let pixels = try renderRGBA(cgImage)
        let width = cgImage.width
        let height = cgImage.height
        let border = quietZone * moduleSize

        // Verify the entire outer 4-module border is pure white (#FFFFFF).
        for y in 0..<height {
            for x in 0..<width {
                let inBorder = x < border || x >= width - border || y < border || y >= height - border
                if inBorder {
                    let offset = (y * width + x) * 4
                    XCTAssertEqual(pixels[offset], 255, "non-white R at (\(x), \(y))")
                    XCTAssertEqual(pixels[offset + 1], 255, "non-white G at (\(x), \(y))")
                    XCTAssertEqual(pixels[offset + 2], 255, "non-white B at (\(x), \(y))")
                }
            }
        }

        // Top-left finder corner module (border, border) must be pure black (#000000),
        // proving the quiet zone is exactly 4 modules rather than over-padded.
        let cornerOffset = (border * width + border) * 4
        XCTAssertEqual(pixels[cornerOffset], 0)
        XCTAssertEqual(pixels[cornerOffset + 1], 0)
        XCTAssertEqual(pixels[cornerOffset + 2], 0)

        let decoded = try decodeQRCodes(from: cgImage)
        XCTAssertEqual(decoded, [goldenPSREC1])
    }

    func testGenerateQRCustomScalingAndQuietZone() throws {
        let cgImage = try PaperRecoveryQR.generateCGImage(
            for: goldenPSREC1,
            modulePixelSize: 10,
            quietZoneModules: 5
        )
        XCTAssertEqual(cgImage.width, (37 + 10) * 10)
        XCTAssertEqual(cgImage.height, (37 + 10) * 10)
        let decoded = try decodeQRCodes(from: cgImage)
        XCTAssertEqual(decoded, [goldenPSREC1])
    }

    func testGenerateQRRejectsInvalidInputs() {
        XCTAssertThrowsError(try PaperRecoveryQR.generateCGImage(for: "", modulePixelSize: 8, quietZoneModules: 4))
        XCTAssertThrowsError(try PaperRecoveryQR.generateCGImage(for: "PSREC1\u{00E9}", modulePixelSize: 8, quietZoneModules: 4))
        XCTAssertThrowsError(try PaperRecoveryQR.generateCGImage(for: goldenPSREC1, modulePixelSize: 0, quietZoneModules: 4))
        XCTAssertThrowsError(try PaperRecoveryQR.generateCGImage(for: goldenPSREC1, modulePixelSize: 8, quietZoneModules: 3))
        XCTAssertThrowsError(try PaperRecoveryQR.generateCGImage(for: goldenPSREC1, modulePixelSize: 1024, quietZoneModules: 4))
    }

    func testSheetDateFormattingLocalAndUTC() throws {
        let date = Date(timeIntervalSince1970: 1_798_848_600) // 2027-01-02 00:10:00 UTC
        let laZone = try XCTUnwrap(TimeZone(identifier: "America/Los_Angeles"))
        let local = PaperRecoverySheetFormatting.formatLocal(date, timeZone: laZone)
        let utc = PaperRecoverySheetFormatting.formatUTC(date)

        XCTAssertEqual(local, "2027-01-01 16:10 PST (UTC-08:00)")
        XCTAssertEqual(utc, "2027-01-02 00:10 UTC")
    }

    @MainActor
    func testRenderPDFProducesSingle595x792PageWithDecodableQRAndContent() throws {
        let payload = try PaperRecoveryDerivationEngine.parseEncoded(goldenPSREC1, manualEntry: false)
        let createdAt = Date(timeIntervalSince1970: 1_798_848_600) // 2027-01-02 00:10:00 UTC
        let laZone = try XCTUnwrap(TimeZone(identifier: "America/Los_Angeles"))
        let label = "Safe Offline CA — Primary Backup"

        let pdfData = try PaperRecoveryPDFRenderer.renderPDF(
            label: label,
            fingerprint: goldenFingerprint,
            payload: payload,
            createdAt: createdAt,
            timeZone: laZone
        )

        let pdfDocument = try XCTUnwrap(PDFDocument(data: pdfData))
        XCTAssertEqual(pdfDocument.pageCount, 1)

        let page = try XCTUnwrap(pdfDocument.page(at: 0))
        let mediaBox = page.bounds(for: .mediaBox)
        XCTAssertEqual(mediaBox.origin.x, 0, accuracy: 0.01)
        XCTAssertEqual(mediaBox.origin.y, 0, accuracy: 0.01)
        XCTAssertEqual(mediaBox.width, 595, accuracy: 0.01)
        XCTAssertEqual(mediaBox.height, 792, accuracy: 0.01)

        // Rasterize the rendered PDF page at 3x and decode the QR code via CIDetector.
        let rasterized = try rasterizePDFPage(page, scale: 3.0)
        let decoded = try decodeQRCodes(from: rasterized)
        XCTAssertEqual(decoded, [goldenPSREC1])

        // Verify archival sheet vector text includes all required fields and instructions.
        let text = try XCTUnwrap(page.string)
        let expectedSubstrings = [
            "Pocket Signer",
            "Offline Paper Recovery Key",
            "PSREC1",
            label,
            "ssh-mldsa87-p384",
            "OpenSSH 10.7+",
            "2027-01-01 16:10 PST (UTC-08:00)",
            "2027-01-02 00:10 UTC",
            goldenFingerprint,
            "Passphrase stored in:",
            "Body alphabet excludes 1, B, I, and O",
            "pocket-signer cert mint --ca <fingerprint> --principals <user> --load-agent",
            "pocket-signer devices list",
            "pocket-signer devices revoke",
            "Wipe Recovery Key",
            "Keep offline & dry",
            "Page 1 of 1",
        ] + payload.formattedFallbackRows

        for expected in expectedSubstrings {
            XCTAssertTrue(
                text.contains(expected),
                "PDF text missing expected string \(expected.debugDescription)\nActual PDF text:\n\(text)"
            )
        }
    }

    @MainActor
    func testRenderPDFHandlesMax64CharLabel() throws {
        let payload = try PaperRecoveryDerivationEngine.parseEncoded(goldenPSREC1, manualEntry: false)
        let maxLabel = "Home Safe Offline Recovery Key — Primary Backup Copy Number 2027"
        XCTAssertEqual(maxLabel.count, 64)
        let createdAt = Date(timeIntervalSince1970: 1_798_848_600)
        let utcZone = try XCTUnwrap(TimeZone(secondsFromGMT: 0))

        let pdfData = try PaperRecoveryPDFRenderer.renderPDF(
            label: maxLabel,
            fingerprint: goldenFingerprint,
            payload: payload,
            createdAt: createdAt,
            timeZone: utcZone
        )

        let pdfDocument = try XCTUnwrap(PDFDocument(data: pdfData))
        XCTAssertEqual(pdfDocument.pageCount, 1)
        let page = try XCTUnwrap(pdfDocument.page(at: 0))
        XCTAssertEqual(page.bounds(for: .mediaBox), CGRect(x: 0, y: 0, width: 595, height: 792))

        let rasterized = try rasterizePDFPage(page, scale: 3.0)
        XCTAssertEqual(try decodeQRCodes(from: rasterized), [goldenPSREC1])

        let text = try XCTUnwrap(page.string)
        XCTAssertTrue(text.contains(maxLabel), "Max 64-char label should appear untruncated in PDF text")
        XCTAssertTrue(text.contains(goldenFingerprint))
    }

    // MARK: - Helpers

    private func decodeQRCodes(from cgImage: CGImage) throws -> [String] {
        let detector = try XCTUnwrap(
            CIDetector(
                ofType: CIDetectorTypeQRCode,
                context: nil,
                options: [CIDetectorAccuracy: CIDetectorAccuracyHigh]
            )
        )
        let ciImage = CIImage(cgImage: cgImage)
        let features = detector.features(in: ciImage)
        return features
            .compactMap { $0 as? CIQRCodeFeature }
            .compactMap(\.messageString)
    }

    private func renderRGBA(_ cgImage: CGImage) throws -> [UInt8] {
        let width = cgImage.width
        let height = cgImage.height
        let bytesPerRow = width * 4
        var buffer = [UInt8](repeating: 0, count: bytesPerRow * height)
        let colorSpace = try XCTUnwrap(CGColorSpace(name: CGColorSpace.sRGB))
        let bitmapInfo = CGImageAlphaInfo.premultipliedLast.rawValue
        guard let context = CGContext(
            data: &buffer,
            width: width,
            height: height,
            bitsPerComponent: 8,
            bytesPerRow: bytesPerRow,
            space: colorSpace,
            bitmapInfo: bitmapInfo
        ) else {
            throw NSError(domain: "PaperRecoveryQRTests", code: 1)
        }
        context.interpolationQuality = .none
        context.draw(cgImage, in: CGRect(x: 0, y: 0, width: width, height: height))
        return buffer
    }

    private func rasterizePDFPage(_ page: PDFPage, scale: CGFloat) throws -> CGImage {
        let bounds = page.bounds(for: .mediaBox)
        let width = Int((bounds.width * scale).rounded())
        let height = Int((bounds.height * scale).rounded())
        let colorSpace = try XCTUnwrap(CGColorSpace(name: CGColorSpace.sRGB))
        let bitmapInfo = CGImageAlphaInfo.premultipliedLast.rawValue
        guard let context = CGContext(
            data: nil,
            width: width,
            height: height,
            bitsPerComponent: 8,
            bytesPerRow: width * 4,
            space: colorSpace,
            bitmapInfo: bitmapInfo
        ) else {
            throw NSError(domain: "PaperRecoveryQRTests", code: 2)
        }
        context.setFillColor(red: 1, green: 1, blue: 1, alpha: 1)
        context.fill(CGRect(x: 0, y: 0, width: width, height: height))
        context.scaleBy(x: scale, y: scale)
        page.draw(with: .mediaBox, to: context)
        return try XCTUnwrap(context.makeImage())
    }
}

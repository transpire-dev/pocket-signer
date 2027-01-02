// Copyright 2027 Gavin Carothers
// SPDX-License-Identifier: Apache-2.0

#if canImport(CoreGraphics) && canImport(CoreImage)
import CoreGraphics
import CoreImage
import Foundation

public enum PaperRecoveryQRError: Error, LocalizedError, Equatable, Sendable {
    case invalidEncodedString(String)
    case invalidParameters(String)
    case generatorUnavailable
    case renderFailed(String)

    public var errorDescription: String? {
        switch self {
        case .invalidEncodedString(let detail):
            return "Invalid QR payload: \(detail)"
        case .invalidParameters(let detail):
            return "Invalid QR rendering parameters: \(detail)"
        case .generatorUnavailable:
            return "CoreImage QR code generator is unavailable on this platform."
        case .renderFailed(let detail):
            return "Failed to render paper recovery output: \(detail)"
        }
    }
}

public enum PaperRecoveryQR {
    public static let minimumQuietZoneModules = 4
    public static let version5SymbolModules = 37
    private static let maximumPixelDimension = 8192

    /// Generates a crisp monochrome (`#000000` on `#FFFFFF`) QR `CGImage` at error correction
    /// level `"Q"` with an explicit integer quiet zone around the trimmed QR symbol matrix.
    /// For a 76-character uppercase `PSREC1...` string, CoreImage emits Version 5-Q (`37 × 37`).
    public static func generateCGImage(
        for encodedString: String,
        modulePixelSize: Int = 8,
        quietZoneModules: Int = 4
    ) throws -> CGImage {
        guard !encodedString.isEmpty, encodedString.allSatisfy(\.isASCII),
              let messageData = encodedString.data(using: .ascii)
        else {
            throw PaperRecoveryQRError.invalidEncodedString("Expected a non-empty ASCII string.")
        }
        guard modulePixelSize >= 1 else {
            throw PaperRecoveryQRError.invalidParameters("modulePixelSize must be at least 1.")
        }
        guard quietZoneModules >= minimumQuietZoneModules else {
            throw PaperRecoveryQRError.invalidParameters(
                "quietZoneModules must be at least \(minimumQuietZoneModules)."
            )
        }

        guard let filter = CIFilter(name: "CIQRCodeGenerator") else {
            throw PaperRecoveryQRError.generatorUnavailable
        }
        filter.setValue(messageData, forKey: "inputMessage")
        filter.setValue("Q", forKey: "inputCorrectionLevel")

        guard let outputImage = filter.outputImage else {
            throw PaperRecoveryQRError.renderFailed("CIQRCodeGenerator returned no output image.")
        }
        let extent = outputImage.extent.integral
        let rawWidth = Int(extent.width)
        let rawHeight = Int(extent.height)
        guard rawWidth > 0, rawHeight > 0 else {
            throw PaperRecoveryQRError.renderFailed("CIQRCodeGenerator produced an empty extent.")
        }

        let ciContext = CIContext(options: [
            .workingColorSpace: NSNull(),
            .outputColorSpace: NSNull(),
        ])
        guard let rawCGImage = ciContext.createCGImage(outputImage, from: extent) else {
            throw PaperRecoveryQRError.renderFailed("Unable to materialize CIQRCodeGenerator output.")
        }

        let graySpace = CGColorSpaceCreateDeviceGray()
        var grayPixels = [UInt8](repeating: 255, count: rawWidth * rawHeight)
        guard let grayContext = CGContext(
            data: &grayPixels,
            width: rawWidth,
            height: rawHeight,
            bitsPerComponent: 8,
            bytesPerRow: rawWidth,
            space: graySpace,
            bitmapInfo: CGImageAlphaInfo.none.rawValue
        ) else {
            throw PaperRecoveryQRError.renderFailed("Unable to create grayscale sampling context.")
        }
        grayContext.interpolationQuality = .none
        grayContext.setShouldAntialias(false)
        grayContext.draw(rawCGImage, in: CGRect(x: 0, y: 0, width: rawWidth, height: rawHeight))

        // Trim CoreImage's default padding to the exact dark module bounding box so the
        // requested quiet zone is guaranteed regardless of CoreImage padding behavior.
        var minX = rawWidth
        var minY = rawHeight
        var maxX = -1
        var maxY = -1
        for y in 0..<rawHeight {
            let rowOffset = y * rawWidth
            for x in 0..<rawWidth {
                if grayPixels[rowOffset + x] < 128 {
                    if x < minX { minX = x }
                    if x > maxX { maxX = x }
                    if y < minY { minY = y }
                    if y > maxY { maxY = y }
                }
            }
        }
        guard maxX >= minX, maxY >= minY else {
            throw PaperRecoveryQRError.renderFailed("Generated QR image contained no dark modules.")
        }

        let symbolWidth = maxX - minX + 1
        let symbolHeight = maxY - minY + 1
        guard symbolWidth == symbolHeight, symbolWidth >= 21, (symbolWidth - 17) % 4 == 0 else {
            throw PaperRecoveryQRError.renderFailed(
                "Unexpected QR symbol dimensions \(symbolWidth)x\(symbolHeight)."
            )
        }

        let (doubleQuiet, qzOverflow) = quietZoneModules.multipliedReportingOverflow(by: 2)
        let (totalModules, totalOverflow) = symbolWidth.addingReportingOverflow(doubleQuiet)
        let (pixelSide, sideOverflow) = totalModules.multipliedReportingOverflow(by: modulePixelSize)
        guard !qzOverflow, !totalOverflow, !sideOverflow,
              pixelSide > 0, pixelSide <= maximumPixelDimension
        else {
            throw PaperRecoveryQRError.invalidParameters(
                "Output pixel dimensions exceed limit (\(maximumPixelDimension) px)."
            )
        }

        guard let srgbSpace = CGColorSpace(name: CGColorSpace.sRGB),
              let outContext = CGContext(
                  data: nil,
                  width: pixelSide,
                  height: pixelSide,
                  bitsPerComponent: 8,
                  bytesPerRow: pixelSide * 4,
                  space: srgbSpace,
                  bitmapInfo: CGImageAlphaInfo.premultipliedLast.rawValue
              )
        else {
            throw PaperRecoveryQRError.renderFailed("Unable to create RGB output context.")
        }

        outContext.interpolationQuality = .none
        outContext.setShouldAntialias(false)
        outContext.setFillColor(red: 1, green: 1, blue: 1, alpha: 1)
        outContext.fill(CGRect(x: 0, y: 0, width: pixelSide, height: pixelSide))

        outContext.setFillColor(red: 0, green: 0, blue: 0, alpha: 1)
        for row in 0..<symbolHeight {
            let srcY = minY + row
            // Bitmap row 0 is the top edge, while CoreGraphics y = 0 is the bottom edge.
            let dstY = (quietZoneModules + (symbolHeight - 1 - row)) * modulePixelSize
            for col in 0..<symbolWidth {
                let srcX = minX + col
                if grayPixels[srcY * rawWidth + srcX] < 128 {
                    let dstX = (quietZoneModules + col) * modulePixelSize
                    outContext.fill(
                        CGRect(
                            x: dstX,
                            y: dstY,
                            width: modulePixelSize,
                            height: modulePixelSize
                        )
                    )
                }
            }
        }

        guard let image = outContext.makeImage() else {
            throw PaperRecoveryQRError.renderFailed("Unable to finalize QR CGImage.")
        }
        return image
    }
}
#endif

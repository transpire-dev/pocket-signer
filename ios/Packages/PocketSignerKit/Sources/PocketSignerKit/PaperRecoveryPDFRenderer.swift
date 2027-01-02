// Copyright 2027 Gavin Carothers
// SPDX-License-Identifier: Apache-2.0

#if canImport(SwiftUI) && canImport(CoreGraphics) && canImport(CoreImage)
import CoreGraphics
import Foundation
import SwiftUI

/// Renders `PaperRecoverySheetView` into a single-page `595 × 792 pt` vector PDF via `ImageRenderer`.
public enum PaperRecoveryPDFRenderer {
    public static let pageWidth: CGFloat = PaperRecoverySheetView.canvasWidth
    public static let pageHeight: CGFloat = PaperRecoverySheetView.canvasHeight
    public static let pageRect = CGRect(x: 0, y: 0, width: pageWidth, height: pageHeight)

    @MainActor
    public static func renderPDF(
        label: String,
        fingerprint: String,
        payload: PaperRecoveryPayload,
        createdAt: Date,
        timeZone: TimeZone = .current
    ) throws -> Data {
        let qrImage = try PaperRecoveryQR.generateCGImage(
            for: payload.encodedString,
            modulePixelSize: 8,
            quietZoneModules: PaperRecoveryQR.minimumQuietZoneModules
        )
        let view = PaperRecoverySheetView(
            label: label,
            fingerprint: fingerprint,
            payload: payload,
            createdAt: createdAt,
            timeZone: timeZone,
            qrImage: qrImage
        )

        let renderer = ImageRenderer(content: view)
        renderer.proposedSize = ProposedViewSize(width: pageWidth, height: pageHeight)

        let pdfData = NSMutableData()
        var mediaBox = pageRect
        guard let consumer = CGDataConsumer(data: pdfData as CFMutableData),
              let pdfContext = CGContext(consumer: consumer, mediaBox: &mediaBox, nil)
        else {
            throw PaperRecoveryQRError.renderFailed("Unable to create PDF graphics context.")
        }

        var rendered = false
        renderer.render { size, draw in
            rendered = true
            var box = pageRect
            pdfContext.beginPage(mediaBox: &box)
            pdfContext.saveGState()
            if size.height < pageHeight {
                pdfContext.translateBy(x: 0, y: pageHeight - size.height)
            }
            draw(pdfContext)
            pdfContext.restoreGState()
            pdfContext.endPage()
        }
        pdfContext.closePDF()

        guard rendered, pdfData.length > 0 else {
            throw PaperRecoveryQRError.renderFailed("ImageRenderer produced an empty PDF.")
        }
        return pdfData as Data
    }
}
#endif

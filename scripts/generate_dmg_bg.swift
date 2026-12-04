#!/usr/bin/env swift
import Foundation
import AppKit
import CoreGraphics

guard CommandLine.arguments.count >= 2 else {
    fputs("Usage: generate_dmg_bg.swift <output.png> [version]\n", stderr)
    exit(1)
}

let outputURL = URL(fileURLWithPath: CommandLine.arguments[1])
let versionLabel = CommandLine.arguments.count >= 3 ? CommandLine.arguments[2] : "1.1.0"

// Logical Finder window size: 660 x 420 pt, rendered at 2x Retina (1320 x 840 px)
// Note: Finder maps 144 DPI PNGs to logical 660x420 pt cleanly!
let logicalW: CGFloat = 660
let logicalH: CGFloat = 420
let scale: CGFloat = 2.0
let pixelW = Int(logicalW * scale)
let pixelH = Int(logicalH * scale)

let rep = NSBitmapImageRep(
    bitmapDataPlanes: nil,
    pixelsWide: pixelW,
    pixelsHigh: pixelH,
    bitsPerSample: 8,
    samplesPerPixel: 4,
    hasAlpha: true,
    isPlanar: false,
    colorSpaceName: .deviceRGB,
    bytesPerRow: 0,
    bitsPerPixel: 0
)!
rep.size = NSSize(width: logicalW, height: logicalH)

NSGraphicsContext.saveGraphicsState()
guard let nsCtx = NSGraphicsContext(bitmapImageRep: rep) else {
    fatalError("Failed to create NSGraphicsContext")
}
NSGraphicsContext.current = nsCtx
let ctx = nsCtx.cgContext
ctx.setAllowsAntialiasing(true)
ctx.setShouldAntialias(true)
ctx.interpolationQuality = .high

let colorSpace = CGColorSpaceCreateDeviceRGB()

// 1. Deep Security Midnight Gradient Background
let bgColors = [
    CGColor(red: 0.055, green: 0.085, blue: 0.145, alpha: 1.0),
    CGColor(red: 0.075, green: 0.135, blue: 0.235, alpha: 1.0),
    CGColor(red: 0.055, green: 0.105, blue: 0.190, alpha: 1.0)
] as CFArray
if let bgGrad = CGGradient(colorsSpace: colorSpace, colors: bgColors, locations: [0.0, 0.5, 1.0]) {
    ctx.drawLinearGradient(
        bgGrad,
        start: CGPoint(x: 0, y: logicalH),
        end: CGPoint(x: logicalW, y: 0),
        options: []
    )
}

// 2. Soft Radial Ambient Glows (Top-center cyan & right emerald)
let topGlowColors = [
    CGColor(red: 0.14, green: 0.56, blue: 0.88, alpha: 0.24),
    CGColor(red: 0.14, green: 0.56, blue: 0.88, alpha: 0.0)
] as CFArray
if let glow = CGGradient(colorsSpace: colorSpace, colors: topGlowColors, locations: [0.0, 1.0]) {
    ctx.drawRadialGradient(
        glow,
        startCenter: CGPoint(x: logicalW * 0.5, y: logicalH * 0.86),
        startRadius: 0,
        endCenter: CGPoint(x: logicalW * 0.5, y: logicalH * 0.86),
        endRadius: 360,
        options: [.drawsBeforeStartLocation]
    )
}

let rightGlowColors = [
    CGColor(red: 0.08, green: 0.72, blue: 0.52, alpha: 0.16),
    CGColor(red: 0.08, green: 0.72, blue: 0.52, alpha: 0.0)
] as CFArray
if let rGlow = CGGradient(colorsSpace: colorSpace, colors: rightGlowColors, locations: [0.0, 1.0]) {
    ctx.drawRadialGradient(
        rGlow,
        startCenter: CGPoint(x: 480, y: logicalH - 220),
        startRadius: 0,
        endCenter: CGPoint(x: 480, y: logicalH - 220),
        endRadius: 190,
        options: [.drawsBeforeStartLocation]
    )
}

// 3. Subtle Geometric Security Grid Pattern (very low opacity)
ctx.saveGState()
ctx.setStrokeColor(CGColor(red: 1, green: 1, blue: 1, alpha: 0.03))
ctx.setLineWidth(1.0)
var gx: CGFloat = 30
while gx < logicalW {
    ctx.move(to: CGPoint(x: gx, y: 0))
    ctx.addLine(to: CGPoint(x: gx, y: logicalH))
    gx += 30
}
var gy: CGFloat = 30
while gy < logicalH {
    ctx.move(to: CGPoint(x: 0, y: gy))
    ctx.addLine(to: CGPoint(x: logicalW, y: gy))
    gy += 30
}
ctx.strokePath()
ctx.restoreGState()

// 4. Header Title & Subtitle (Note: AppKit y=0 is bottom, Finder y=0 is top!)
// Finder top header area: top 0..95 pt -> AppKit y = 325..420
func drawCenteredText(
    _ text: String,
    centerX: CGFloat,
    baselineY: CGFloat,
    font: NSFont,
    color: NSColor,
    kern: CGFloat = 0
) {
    let attrs: [NSAttributedString.Key: Any] = [
        .font: font,
        .foregroundColor: color,
        .kern: kern
    ]
    let str = NSAttributedString(string: text, attributes: attrs)
    let size = str.size()
    str.draw(at: NSPoint(x: centerX - size.width / 2.0, y: baselineY))
}

// Version pill at top-right
let pillText = "v\(versionLabel)  ·  Apple Silicon"
let pillAttrs: [NSAttributedString.Key: Any] = [
    .font: NSFont.systemFont(ofSize: 10.5, weight: .semibold),
    .foregroundColor: NSColor(calibratedRed: 0.65, green: 0.88, blue: 1.0, alpha: 0.95)
]
let pillStr = NSAttributedString(string: pillText, attributes: pillAttrs)
let pillSize = pillStr.size()
let pillRect = CGRect(x: logicalW - pillSize.width - 42, y: logicalH - 42, width: pillSize.width + 20, height: 22)
let pillPath = CGPath(roundedRect: pillRect, cornerWidth: 11, cornerHeight: 11, transform: nil)
ctx.saveGState()
ctx.addPath(pillPath)
ctx.setFillColor(CGColor(red: 0.14, green: 0.45, blue: 0.72, alpha: 0.25))
ctx.fillPath()
ctx.addPath(pillPath)
ctx.setStrokeColor(CGColor(red: 0.40, green: 0.78, blue: 1.0, alpha: 0.35))
ctx.setLineWidth(1.0)
ctx.strokePath()
ctx.restoreGState()
pillStr.draw(at: NSPoint(x: pillRect.minX + 10, y: pillRect.minY + 4))

// Main Title
drawCenteredText(
    "MacShield",
    centerX: logicalW / 2,
    baselineY: logicalH - 64,
    font: NSFont.systemFont(ofSize: 28, weight: .bold),
    color: NSColor.white,
    kern: -0.4
)

drawCenteredText(
    "MacShield.app을 Applications 폴더로 드래그해 설치하세요",
    centerX: logicalW / 2,
    baselineY: logicalH - 90,
    font: NSFont.systemFont(ofSize: 13, weight: .medium),
    color: NSColor(calibratedRed: 0.78, green: 0.86, blue: 0.95, alpha: 0.92)
)

// 5. Two Frosted Drop-Zone Cards aligned with Finder icon positions:
// Finder icon coordinates:
//   Left  (MacShield.app): (180, 222)  -> AppKit center y = 420 - 222 = 198
//   Right (Applications):  (480, 222)  -> AppKit center y = 420 - 222 = 198
let cardW: CGFloat = 178
let cardH: CGFloat = 186
let cardCenterY: CGFloat = logicalH - 224

func drawDropCard(centerX: CGFloat, isTarget: Bool) {
    let rect = CGRect(x: centerX - cardW / 2, y: cardCenterY - cardH / 2, width: cardW, height: cardH)
    let path = CGPath(roundedRect: rect, cornerWidth: 22, cornerHeight: 22, transform: nil)

    ctx.saveGState()
    ctx.setShadow(offset: CGSize(width: 0, height: -6), blur: 18, color: CGColor(red: 0, green: 0, blue: 0, alpha: 0.28))
    ctx.addPath(path)
    ctx.setFillColor(isTarget
        ? CGColor(red: 0.07, green: 0.24, blue: 0.26, alpha: 0.42)
        : CGColor(red: 1.0, green: 1.0, blue: 1.0, alpha: 0.065)
    )
    ctx.fillPath()
    ctx.restoreGState()

    ctx.saveGState()
    ctx.addPath(path)
    if isTarget {
        ctx.setLineDash(phase: 0, lengths: [6, 5])
        ctx.setStrokeColor(CGColor(red: 0.20, green: 0.84, blue: 0.64, alpha: 0.60))
        ctx.setLineWidth(1.6)
    } else {
        ctx.setStrokeColor(CGColor(red: 1.0, green: 1.0, blue: 1.0, alpha: 0.16))
        ctx.setLineWidth(1.2)
    }
    ctx.strokePath()
    ctx.restoreGState()
}

drawDropCard(centerX: 180, isTarget: false)
drawDropCard(centerX: 480, isTarget: true)

// Subtle top tags above the icon zone so the bottom remains 100% clear for Finder's icon labels
drawCenteredText(
    "설치 파일",
    centerX: 180,
    baselineY: cardCenterY + cardH / 2 - 22,
    font: NSFont.systemFont(ofSize: 10.5, weight: .semibold),
    color: NSColor(calibratedRed: 0.75, green: 0.84, blue: 0.94, alpha: 0.75)
)
drawCenteredText(
    "여기에 드래그",
    centerX: 480,
    baselineY: cardCenterY + cardH / 2 - 22,
    font: NSFont.systemFont(ofSize: 10.5, weight: .semibold),
    color: NSColor(calibratedRed: 0.35, green: 0.92, blue: 0.74, alpha: 0.90)
)

// 6. Luminous Drag-Arrow centered between the two cards (x = 330, y = cardCenterY + 6)
let arrowY = cardCenterY + 8
let arrowLeft: CGFloat = 290
let arrowRight: CGFloat = 370

ctx.saveGState()
// Subtle circle halo behind arrow
let haloRect = CGRect(x: 330 - 30, y: arrowY - 30, width: 60, height: 60)
ctx.setFillColor(CGColor(red: 0.16, green: 0.76, blue: 0.88, alpha: 0.12))
ctx.fillEllipse(in: haloRect)
ctx.setStrokeColor(CGColor(red: 0.30, green: 0.85, blue: 0.95, alpha: 0.28))
ctx.setLineWidth(1.0)
ctx.strokeEllipse(in: haloRect)

// Animated-style triple chevron + shaft
ctx.setShadow(offset: .zero, blur: 10, color: CGColor(red: 0.20, green: 0.85, blue: 0.95, alpha: 0.65))
ctx.setLineCap(.round)
ctx.setLineJoin(.round)

// Shaft
ctx.setStrokeColor(CGColor(red: 0.45, green: 0.92, blue: 0.98, alpha: 0.95))
ctx.setLineWidth(3.2)
ctx.move(to: CGPoint(x: arrowLeft + 14, y: arrowY))
ctx.addLine(to: CGPoint(x: arrowRight - 14, y: arrowY))
ctx.strokePath()

// Arrowhead
ctx.move(to: CGPoint(x: arrowRight - 26, y: arrowY + 12))
ctx.addLine(to: CGPoint(x: arrowRight - 13, y: arrowY))
ctx.addLine(to: CGPoint(x: arrowRight - 26, y: arrowY - 12))
ctx.strokePath()
ctx.restoreGState()

drawCenteredText(
    "DRAG",
    centerX: 330,
    baselineY: arrowY - 46,
    font: NSFont.systemFont(ofSize: 9.5, weight: .bold),
    color: NSColor(calibratedRed: 0.55, green: 0.88, blue: 0.96, alpha: 0.75),
    kern: 1.8
)

// 7. Bottom Footer Feature Strip
let footerLineY: CGFloat = 56
ctx.saveGState()
ctx.setStrokeColor(CGColor(red: 1, green: 1, blue: 1, alpha: 0.08))
ctx.setLineWidth(1.0)
ctx.move(to: CGPoint(x: 48, y: footerLineY))
ctx.addLine(to: CGPoint(x: logicalW - 48, y: footerLineY))
ctx.strokePath()
ctx.restoreGState()

drawCenteredText(
    "PF 커널 방화벽   ·   해킹·백도어 진단   ·   YARA & ClamAV   ·   인앱 자동 업데이트",
    centerX: logicalW / 2,
    baselineY: 32,
    font: NSFont.systemFont(ofSize: 11, weight: .medium),
    color: NSColor(calibratedRed: 0.66, green: 0.76, blue: 0.86, alpha: 0.82)
)

drawCenteredText(
    "Drag MacShield.app to Applications to install",
    centerX: logicalW / 2,
    baselineY: 14,
    font: NSFont.systemFont(ofSize: 10, weight: .regular),
    color: NSColor(calibratedRed: 0.52, green: 0.62, blue: 0.74, alpha: 0.70)
)

NSGraphicsContext.restoreGraphicsState()

guard let pngData = rep.representation(using: .png, properties: [:]) else {
    fatalError("Failed to encode PNG")
}
try FileManager.default.createDirectory(at: outputURL.deletingLastPathComponent(), withIntermediateDirectories: true)
try pngData.write(to: outputURL)
print("Generated DMG background at \(outputURL.path) (\(pixelW)x\(pixelH)px)")

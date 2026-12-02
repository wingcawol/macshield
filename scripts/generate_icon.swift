#!/usr/bin/env swift
import Foundation
import AppKit
import CoreGraphics

guard CommandLine.arguments.count >= 2 else {
    fputs("Usage: generate_icon.swift <output.iconset>\n", stderr)
    exit(1)
}

let iconsetURL = URL(fileURLWithPath: CommandLine.arguments[1])
try FileManager.default.createDirectory(at: iconsetURL, withIntermediateDirectories: true)

func renderIcon(pixelSize: Int) -> Data {
    let size = CGFloat(pixelSize)
    let colorSpace = CGColorSpaceCreateDeviceRGB()
    guard let ctx = CGContext(
        data: nil,
        width: pixelSize,
        height: pixelSize,
        bitsPerComponent: 8,
        bytesPerRow: 0,
        space: colorSpace,
        bitmapInfo: CGImageAlphaInfo.premultipliedLast.rawValue
    ) else {
        fatalError("Failed to create CGContext")
    }

    ctx.setAllowsAntialiasing(true)
    ctx.setShouldAntialias(true)
    ctx.interpolationQuality = .high

    // macOS Big Sur / Sonoma / Sequoia style squircle inset (~9.8% margin)
    let inset = size * 0.098
    let rect = CGRect(x: inset, y: inset, width: size - inset * 2, height: size - inset * 2)
    let cornerRadius = rect.width * 0.225

    // Subtle outer drop shadow
    ctx.saveGState()
    ctx.setShadow(offset: CGSize(width: 0, height: -size * 0.015), blur: size * 0.035, color: CGColor(red: 0, green: 0, blue: 0, alpha: 0.32))
    let bgPath = CGPath(roundedRect: rect, cornerWidth: cornerRadius, cornerHeight: cornerRadius, transform: nil)
    ctx.addPath(bgPath)
    ctx.setFillColor(CGColor(red: 0.05, green: 0.13, blue: 0.28, alpha: 1.0))
    ctx.fillPath()
    ctx.restoreGState()

    // Background deep security gradient
    ctx.saveGState()
    ctx.addPath(bgPath)
    ctx.clip()

    let bgColors = [
        CGColor(red: 0.04, green: 0.11, blue: 0.25, alpha: 1.0),
        CGColor(red: 0.06, green: 0.27, blue: 0.56, alpha: 1.0),
        CGColor(red: 0.05, green: 0.49, blue: 0.68, alpha: 1.0)
    ] as CFArray
    if let grad = CGGradient(colorsSpace: colorSpace, colors: bgColors, locations: [0.0, 0.55, 1.0]) {
        ctx.drawLinearGradient(
            grad,
            start: CGPoint(x: rect.minX, y: rect.minY),
            end: CGPoint(x: rect.maxX, y: rect.maxY),
            options: []
        )
    }

    // Subtle top ambient highlight glow
    let glowColors = [
        CGColor(red: 0.35, green: 0.85, blue: 1.0, alpha: 0.28),
        CGColor(red: 0.35, green: 0.85, blue: 1.0, alpha: 0.0)
    ] as CFArray
    if let radial = CGGradient(colorsSpace: colorSpace, colors: glowColors, locations: [0.0, 1.0]) {
        ctx.drawRadialGradient(
            radial,
            startCenter: CGPoint(x: rect.midX, y: rect.maxY * 0.92),
            startRadius: 0,
            endCenter: CGPoint(x: rect.midX, y: rect.maxY * 0.92),
            endRadius: rect.width * 0.65,
            options: []
        )
    }

    // Fine inner border stroke
    ctx.addPath(bgPath)
    ctx.setStrokeColor(CGColor(red: 1, green: 1, blue: 1, alpha: 0.18))
    ctx.setLineWidth(max(1.0, size * 0.01))
    ctx.strokePath()
    ctx.restoreGState()

    // Shield path centered in squircle
    let cx = size * 0.5
    let topY = size * 0.77
    let shoulderY = size * 0.69
    let midY = size * 0.48
    let bottomY = size * 0.22
    let halfW = size * 0.255

    let shieldPath = CGMutablePath()
    shieldPath.move(to: CGPoint(x: cx, y: topY))
    shieldPath.addCurve(
        to: CGPoint(x: cx + halfW, y: shoulderY),
        control1: CGPoint(x: cx + halfW * 0.45, y: topY - size * 0.015),
        control2: CGPoint(x: cx + halfW * 0.82, y: shoulderY + size * 0.03)
    )
    shieldPath.addLine(to: CGPoint(x: cx + halfW, y: midY))
    shieldPath.addCurve(
        to: CGPoint(x: cx, y: bottomY),
        control1: CGPoint(x: cx + halfW, y: size * 0.34),
        control2: CGPoint(x: cx + halfW * 0.48, y: bottomY + size * 0.045)
    )
    shieldPath.addCurve(
        to: CGPoint(x: cx - halfW, y: midY),
        control1: CGPoint(x: cx - halfW * 0.48, y: bottomY + size * 0.045),
        control2: CGPoint(x: cx - halfW, y: size * 0.34)
    )
    shieldPath.addLine(to: CGPoint(x: cx - halfW, y: shoulderY))
    shieldPath.addCurve(
        to: CGPoint(x: cx, y: topY),
        control1: CGPoint(x: cx - halfW * 0.82, y: shoulderY + size * 0.03),
        control2: CGPoint(x: cx - halfW * 0.45, y: topY - size * 0.015)
    )
    shieldPath.closeSubpath()

    // Shield drop shadow
    ctx.saveGState()
    ctx.setShadow(offset: CGSize(width: 0, height: -size * 0.018), blur: size * 0.035, color: CGColor(red: 0, green: 0.05, blue: 0.14, alpha: 0.45))
    ctx.addPath(shieldPath)
    ctx.setFillColor(CGColor(red: 0.96, green: 0.99, blue: 1.0, alpha: 1.0))
    ctx.fillPath()
    ctx.restoreGState()

    // Shield crisp silver-white vertical gradient
    ctx.saveGState()
    ctx.addPath(shieldPath)
    ctx.clip()
    let shieldColors = [
        CGColor(red: 0.84, green: 0.94, blue: 1.0, alpha: 1.0),
        CGColor(red: 1.0, green: 1.0, blue: 1.0, alpha: 1.0)
    ] as CFArray
    if let sGrad = CGGradient(colorsSpace: colorSpace, colors: shieldColors, locations: [0.0, 1.0]) {
        ctx.drawLinearGradient(
            sGrad,
            start: CGPoint(x: cx, y: bottomY),
            end: CGPoint(x: cx, y: topY),
            options: []
        )
    }

    // Right half subtle faceted sheen
    ctx.setFillColor(CGColor(red: 0.12, green: 0.45, blue: 0.78, alpha: 0.12))
    ctx.fill(CGRect(x: cx, y: bottomY, width: halfW + 10, height: topY - bottomY + 10))
    ctx.restoreGState()

    // Bold emerald checkmark inside shield
    let checkPath = CGMutablePath()
    checkPath.move(to: CGPoint(x: cx - size * 0.105, y: size * 0.50))
    checkPath.addLine(to: CGPoint(x: cx - size * 0.025, y: size * 0.415))
    checkPath.addLine(to: CGPoint(x: cx + size * 0.12, y: size * 0.585))

    ctx.saveGState()
    ctx.addPath(checkPath)
    ctx.setStrokeColor(CGColor(red: 0.05, green: 0.62, blue: 0.42, alpha: 1.0))
    ctx.setLineWidth(max(1.5, size * 0.058))
    ctx.setLineCap(.round)
    ctx.setLineJoin(.round)
    ctx.strokePath()
    ctx.restoreGState()

    guard let cgImage = ctx.makeImage() else {
        fatalError("Failed to make CGImage")
    }
    let rep = NSBitmapImageRep(cgImage: cgImage)
    guard let png = rep.representation(using: .png, properties: [:]) else {
        fatalError("Failed to encode PNG")
    }
    return png
}

let specs: [(String, Int)] = [
    ("icon_16x16.png", 16),
    ("icon_16x16@2x.png", 32),
    ("icon_32x32.png", 32),
    ("icon_32x32@2x.png", 64),
    ("icon_128x128.png", 128),
    ("icon_128x128@2x.png", 256),
    ("icon_256x256.png", 256),
    ("icon_256x256@2x.png", 512),
    ("icon_512x512.png", 512),
    ("icon_512x512@2x.png", 1024)
]

for (filename, px) in specs {
    let data = renderIcon(pixelSize: px)
    try data.write(to: iconsetURL.appendingPathComponent(filename))
}

print("Generated iconset at \(iconsetURL.path)")

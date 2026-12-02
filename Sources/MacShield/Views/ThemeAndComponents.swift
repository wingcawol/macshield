import SwiftUI
import MacShieldCore

extension ThreatSeverity {
    var color: Color {
        switch self {
        case .critical: return .red
        case .high: return .orange
        case .medium: return .yellow
        case .low: return .blue
        case .info: return .secondary
        }
    }

    var iconName: String {
        switch self {
        case .critical: return "xmark.octagon.fill"
        case .high: return "exclamationmark.triangle.fill"
        case .medium: return "exclamationmark.circle.fill"
        case .low: return "info.circle.fill"
        case .info: return "checkmark.circle.fill"
        }
    }
}

extension AuditStatus {
    var color: Color {
        switch self {
        case .pass: return .green
        case .warning: return .orange
        case .fail: return .red
        case .unknown: return .secondary
        }
    }

    var iconName: String {
        switch self {
        case .pass: return "checkmark.shield.fill"
        case .warning: return "exclamationmark.triangle.fill"
        case .fail: return "xmark.shield.fill"
        case .unknown: return "questionmark.circle"
        }
    }
}

extension CodeSignStatus {
    var color: Color {
        switch self {
        case .appleSigned: return .green
        case .developerSigned: return .blue
        case .adHocSigned: return .orange
        case .unsigned: return .orange
        case .invalid: return .red
        case .unknown: return .secondary
        }
    }
}

struct SeverityBadge: View {
    let severity: ThreatSeverity

    var body: some View {
        HStack(spacing: 4) {
            Image(systemName: severity.iconName)
                .font(.caption2)
            Text(severity.displayName)
                .font(.caption2.weight(.semibold))
        }
        .padding(.horizontal, 7)
        .padding(.vertical, 3)
        .background(severity.color.opacity(0.16), in: Capsule())
        .foregroundStyle(severity == .medium ? Color.orange : severity.color)
    }
}

struct SecurityScoreRing: View {
    let score: Int
    var size: CGFloat = 112
    var lineWidth: CGFloat = 11

    private var ringColor: Color {
        if score >= 85 { return .green }
        if score >= 65 { return .orange }
        return .red
    }

    private var labelText: String {
        if score >= 85 { return "안전" }
        if score >= 65 { return "주의" }
        return "위험"
    }

    var body: some View {
        ZStack {
            Circle()
                .stroke(Color.primary.opacity(0.08), lineWidth: lineWidth)

            Circle()
                .trim(from: 0, to: CGFloat(max(0, min(100, score))) / 100.0)
                .stroke(
                    ringColor.gradient,
                    style: StrokeStyle(lineWidth: lineWidth, lineCap: .round)
                )
                .rotationEffect(.degrees(-90))
                .animation(.easeOut(duration: 0.45), value: score)

            VStack(spacing: 1) {
                Text("\(score)")
                    .font(.system(size: size * 0.28, weight: .bold, design: .rounded))
                    .foregroundStyle(.primary)
                Text(labelText)
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(ringColor)
            }
        }
        .frame(width: size, height: size)
    }
}

struct MetricCard: View {
    let title: String
    let value: String
    let subtitle: String
    let icon: String
    let accent: Color

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack {
                Image(systemName: icon)
                    .font(.headline)
                    .foregroundStyle(accent)
                Spacer()
            }
            Text(value)
                .font(.system(size: 24, weight: .bold, design: .rounded))
                .foregroundStyle(.primary)
            VStack(alignment: .leading, spacing: 2) {
                Text(title)
                    .font(.subheadline.weight(.semibold))
                Text(subtitle)
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .lineLimit(1)
            }
        }
        .padding(14)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(.regularMaterial, in: RoundedRectangle(cornerRadius: 12, style: .continuous))
        .overlay(
            RoundedRectangle(cornerRadius: 12, style: .continuous)
                .stroke(Color.primary.opacity(0.08), lineWidth: 1)
        )
    }
}

struct SectionCard<Content: View>: View {
    let title: String
    var subtitle: String? = nil
    var icon: String? = nil
    @ViewBuilder let content: Content

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack(spacing: 8) {
                if let icon {
                    Image(systemName: icon)
                        .foregroundStyle(.tint)
                }
                VStack(alignment: .leading, spacing: 2) {
                    Text(title)
                        .font(.headline)
                    if let subtitle {
                        Text(subtitle)
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                }
                Spacer()
            }
            content
        }
        .padding(16)
        .background(.regularMaterial, in: RoundedRectangle(cornerRadius: 14, style: .continuous))
        .overlay(
            RoundedRectangle(cornerRadius: 14, style: .continuous)
                .stroke(Color.primary.opacity(0.08), lineWidth: 1)
        )
    }
}

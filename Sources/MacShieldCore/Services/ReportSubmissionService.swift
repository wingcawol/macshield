import Foundation

public enum ReportKind: String, CaseIterable, Identifiable, Sendable {
    case falsePositive = "false_positive"
    case realThreatCheck = "threat_review"
    case bugReport = "bug"

    public var id: String { rawValue }

    public var displayName: String {
        switch self {
        case .falsePositive: return "오탐 의심 (False Positive)"
        case .realThreatCheck: return "실제 위협 확인 요청"
        case .bugReport: return "버그 / 기능 문제"
        }
    }

    public var titlePrefix: String {
        switch self {
        case .falsePositive: return "[오탐 제보]"
        case .realThreatCheck: return "[위협 분석 요청]"
        case .bugReport: return "[버그 제보]"
        }
    }

    public var githubLabels: String {
        switch self {
        case .falsePositive: return "false-positive,triage"
        case .realThreatCheck: return "threat-review,triage"
        case .bugReport: return "bug"
        }
    }

    public var guidanceText: String {
        switch self {
        case .falsePositive:
            return "정상 앱이나 개발 도구가 위험으로 잘못 탐지된 경우 선택하세요."
        case .realThreatCheck:
            return "실제 해킹·악성코드인지 안전한 활동인지 판단이 어려울 때 선택하세요."
        case .bugReport:
            return "앱 오작동, UI 문제 또는 개선 제안을 보낼 때 선택하세요."
        }
    }
}

public struct PreparedIssueReport: Sendable {
    public let title: String
    public let body: String
    public let issueURL: URL
    public let wasTruncatedForURL: Bool

    public init(title: String, body: String, issueURL: URL, wasTruncatedForURL: Bool) {
        self.title = title
        self.body = body
        self.issueURL = issueURL
        self.wasTruncatedForURL = wasTruncatedForURL
    }
}

/// Builds privacy-sanitized diagnostic reports and pre-filled GitHub Issue submission URLs
/// so users can report suspected false positives or ask for threat triage with zero backend servers.
public enum ReportSubmissionService {
    public static let defaultRepoOwner = "wingcawol"
    public static let defaultRepoName = "macshield"
    /// Strict limit on the final percent-encoded URL byte length.
    /// Korean UTF-8 characters expand 9x (`%EA%B0%80`), and GitHub enforces an ~8KB URI limit
    /// (even tighter when wrapped in a login redirect). Keeping <= 3800 ASCII bytes guarantees
    /// GitHub never returns "Whoa there! Your request URL is too long."
    public static let maxEncodedURLLength = 3800
    public static let maxURLBodyCharacters = 1200

    /// Redacts macOS home paths (`/Users/<username>`), exact username occurrences, hostname,
    /// and private LAN IPs (`192.168.x.x`, `10.x.x.x`, `172.16-31.x.x`) while preserving
    /// `127.0.0.1` loopback and public IPs needed for security triage.
    public static func sanitize(
        _ input: String,
        username: String = NSUserName(),
        hostname: String = Host.current().localizedName ?? ""
    ) -> String {
        var text = input

        // 1. Mask /Users/<any_username> paths
        if let regex = try? NSRegularExpression(pattern: #"/Users/[A-Za-z0-9._-]+"#) {
            let range = NSRange(text.startIndex..., in: text)
            text = regex.stringByReplacingMatches(in: text, options: [], range: range, withTemplate: "/Users/<redacted>")
        }

        // 2. Mask current macOS username when standing as a token
        let trimmedUser = username.trimmingCharacters(in: .whitespacesAndNewlines)
        if trimmedUser.count >= 2,
           let escaped = try? NSRegularExpression(pattern: "\\b\(NSRegularExpression.escapedPattern(for: trimmedUser))\\b") {
            let range = NSRange(text.startIndex..., in: text)
            text = escaped.stringByReplacingMatches(in: text, options: [], range: range, withTemplate: "<user>")
        }

        // 3. Mask Mac hostname if present
        let trimmedHost = hostname.trimmingCharacters(in: .whitespacesAndNewlines)
        if trimmedHost.count >= 3 {
            text = text.replacingOccurrences(of: trimmedHost, with: "<mac-host>")
        }

        // 4. Mask private LAN IPv4 addresses (192.168.x.x, 10.x.x.x, 172.16-31.x.x)
        // Intentionally preserves 127.0.0.1 (loopback) and public external IPs for accurate triage.
        let lanPatterns = [
            #"\b192\.168\.\d{1,3}\.\d{1,3}\b"#,
            #"\b10\.\d{1,3}\.\d{1,3}\.\d{1,3}\b"#,
            #"\b172\.(1[6-9]|2[0-9]|3[0-1])\.\d{1,3}\.\d{1,3}\b"#
        ]
        for pattern in lanPatterns {
            if let regex = try? NSRegularExpression(pattern: pattern) {
                let range = NSRange(text.startIndex..., in: text)
                text = regex.stringByReplacingMatches(in: text, options: [], range: range, withTemplate: "<lan-ip>")
            }
        }

        return text
    }

    public static func systemEnvironmentSummary(appVersion: String) -> String {
        let osVer = ProcessInfo.processInfo.operatingSystemVersionString
        #if arch(arm64)
        let arch = "Apple Silicon (arm64)"
        #else
        let arch = "Intel (x86_64)"
        #endif
        return """
        - **MacShield 버전**: `v\(appVersion)`
        - **macOS 버전**: `\(osVer)`
        - **아키텍처**: `\(arch)`
        """
    }

    public static func buildIssueBody(
        kind: ReportKind,
        userNote: String,
        focusedSummary: String?,
        diagnosticReport: String,
        appVersion: String,
        maskPII: Bool
    ) -> String {
        let trimmedNote = userNote.trimmingCharacters(in: .whitespacesAndNewlines)
        let noteSection = trimmedNote.isEmpty ? "_(추가 메모 없음)_" : trimmedNote

        var raw = """
        ### 제보 유형
        - \(kind.displayName)

        ### 사용자 메모
        \(noteSection)

        ### 실행 환경
        \(systemEnvironmentSummary(appVersion: appVersion))
        """

        if let focused = focusedSummary, !focused.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            raw += """

            ### 문제 / 의심 대상 상세
            \(focused)
            """
        }

        raw += """

        ### MacShield 보안 진단 리포트
        <details>
        <summary>진단 리포트 펼치기</summary>

        ```markdown
        \(diagnosticReport)
        ```

        </details>
        """

        return maskPII ? sanitize(raw) : raw
    }

    public static func buildGitHubIssueURL(
        owner: String = defaultRepoOwner,
        repo: String = defaultRepoName,
        kind: ReportKind,
        subject: String,
        fullBody: String
    ) -> PreparedIssueReport {
        let cleanSubject = subject.trimmingCharacters(in: .whitespacesAndNewlines)
        let title = cleanSubject.isEmpty
            ? "\(kind.titlePrefix) MacShield 보안 진단 리포트"
            : "\(kind.titlePrefix) \(String(cleanSubject.prefix(60)))"

        let truncationNotice = "\n\n---\n_(URL 길이 제한으로 상세 리포트가 생략되었습니다. 전체 리포트가 클립보드에 자동 복사되었으니 여기에 ⌘+V로 붙여넣어 주세요.)_"

        func makeURL(bodyText: String) -> URL {
            var components = URLComponents()
            components.scheme = "https"
            components.host = "github.com"
            components.path = "/\(owner)/\(repo)/issues/new"
            components.queryItems = [
                URLQueryItem(name: "labels", value: kind.githubLabels),
                URLQueryItem(name: "title", value: title),
                URLQueryItem(name: "body", value: bodyText)
            ]
            return components.url ?? URL(string: "https://github.com/\(owner)/\(repo)/issues/new")!
        }

        let initialURL = makeURL(bodyText: fullBody)
        if initialURL.absoluteString.utf8.count <= maxEncodedURLLength {
            return PreparedIssueReport(
                title: title,
                body: fullBody,
                issueURL: initialURL,
                wasTruncatedForURL: false
            )
        }

        // Binary-search the longest character prefix whose percent-encoded URL fits within maxEncodedURLLength
        let chars = Array(fullBody)
        var lo = 0
        var hi = chars.count
        var bestCount = 0

        // Reserve 80 bytes for optional closing ``` / </details> tags so final URL never exceeds maxEncodedURLLength
        let searchBudget = maxEncodedURLLength - 80
        while lo <= hi {
            let mid = (lo + hi) / 2
            let candidateBody = String(chars.prefix(mid)) + truncationNotice
            let candidateURL = makeURL(bodyText: candidateBody)
            if candidateURL.absoluteString.utf8.count <= searchBudget {
                bestCount = mid
                lo = mid + 1
            } else {
                hi = mid - 1
            }
        }

        var trimmed = String(chars.prefix(bestCount))
        // Cleanly trim back to the last newline so we don't split a Markdown line or code fence awkwardly
        if let lastNewline = trimmed.lastIndex(of: "\n"), trimmed.distance(from: trimmed.startIndex, to: lastNewline) > bestCount / 2 {
            trimmed = String(trimmed[..<lastNewline])
        }
        // Close an unclosed fenced code block if we truncated inside ```markdown
        let fenceCount = trimmed.components(separatedBy: "```").count - 1
        if fenceCount % 2 == 1 {
            trimmed += "\n```"
        }
        if trimmed.contains("<details>") && !trimmed.contains("</details>") {
            trimmed += "\n</details>"
        }

        let finalURL = makeURL(bodyText: trimmed + truncationNotice)
        return PreparedIssueReport(
            title: title,
            body: fullBody,
            issueURL: finalURL,
            wasTruncatedForURL: true
        )
    }
}

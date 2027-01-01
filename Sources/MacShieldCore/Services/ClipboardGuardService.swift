import Foundation
import AppKit

public struct ClipboardThreatFinding: Sendable, Equatable {
    public let threatName: String
    public let severity: ThreatSeverity
    public let reason: String
    public let snippet: String

    public init(threatName: String, severity: ThreatSeverity, reason: String, snippet: String) {
        self.threatName = threatName
        self.severity = severity
        self.reason = reason
        self.snippet = snippet
    }
}

/// Lightweight ClickFix & Malicious Clipboard Attack Guard.
/// Polls `NSPasteboard.general.changeCount` (integer comparison only; zero string work until clipboard actually changes)
/// and inspects newly copied text for terminal drop-and-execute attacks (e.g., `curl | base64 -d | sh`, `xattr -cr`, reverse shells).
public final class ClipboardGuardService: @unchecked Sendable {
    private var lastChangeCount: Int = -1

    public init() {}

    @MainActor
    public func syncCurrentChangeCount() {
        lastChangeCount = NSPasteboard.general.changeCount
    }

    @MainActor
    public func checkForNewThreat(extraTrustedHosts: [String] = [], customPatterns: [String] = []) -> ClipboardThreatFinding? {
        let pb = NSPasteboard.general
        let currentCount = pb.changeCount
        guard currentCount != lastChangeCount else { return nil }
        lastChangeCount = currentCount

        guard let text = pb.string(forType: .string), !text.isEmpty, text.count <= 16_384 else {
            return nil
        }
        return Self.analyzeClipboardText(text, extraTrustedHosts: extraTrustedHosts, customPatterns: customPatterns)
    }

    @MainActor
    public func clearClipboard() {
        let pb = NSPasteboard.general
        pb.clearContents()
        lastChangeCount = pb.changeCount
    }

    /// Official trusted developer installer URL fragments shared across ClipboardGuard and Process Monitor.
    public static let builtInTrustedInstallHosts: [String] = [
        "raw.githubusercontent.com/homebrew/install",
        "sh.rustup.rs",
        "astral.sh/uv/install.sh",
        "bun.sh/install",
        "deno.land/install.sh",
        "raw.githubusercontent.com/nvm-sh/nvm",
        "raw.githubusercontent.com/ohmyzsh/ohmyzsh",
        "claude.ai/install.sh",
        "ollama.com/install.sh"
    ]

    public static func isTrustedInstallCommand(
        _ text: String,
        extraHosts: [String] = [],
        customPatterns: [String] = []
    ) -> Bool {
        let lower = text.lowercased()
        if builtInTrustedInstallHosts.contains(where: { lower.contains($0) }) {
            return true
        }
        if extraHosts.contains(where: { !$0.isEmpty && lower.contains($0.lowercased()) }) {
            return true
        }
        // User-configured trusted URL/repo patterns (strictly require HTTPS and >= 6 chars to avoid overly broad matches)
        if lower.contains("https://") {
            for raw in customPatterns {
                let pat = raw.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
                if pat.count >= 6 && lower.contains(pat) {
                    return true
                }
            }
        }
        return false
    }

    /// Pure, unit-testable ClickFix / malicious terminal command analyzer.
    public static func analyzeClipboardText(
        _ text: String,
        extraTrustedHosts: [String] = [],
        customPatterns: [String] = []
    ) -> ClipboardThreatFinding? {
        let trimmed = text.trimmingCharacters(in: .whitespacesAndNewlines)
        guard trimmed.count >= 12 else { return nil }
        let lower = trimmed.lowercased()
        let preview = String(trimmed.prefix(120)).replacingOccurrences(of: "\n", with: " ")

        // 1. ClickFix: Base64-encoded payload piped directly into sh/bash/zsh
        if (lower.contains("base64 -d") || lower.contains("base64 --decode") || lower.contains("base64 -D".lowercased())) &&
            (lower.contains("| sh") || lower.contains("| bash") || lower.contains("| zsh") || lower.contains("|sh") || lower.contains("|bash")) {
            return ClipboardThreatFinding(
                threatName: "ClickFix.MacOS.Base64Dropper",
                severity: .critical,
                reason: "클립보드에 난독화(Base64)된 악성 셸 실행 명령이 복사되었습니다 (ClickFix 공격 패턴).",
                snippet: preview
            )
        }

        // 2. ClickFix: curl/wget piped directly into shell AND combined with silent/hidden flags or temp execution
        let hasRemoteFetch = lower.contains("curl ") || lower.contains("wget ")
        let hasShellPipe = lower.contains("| sh") || lower.contains("| bash") || lower.contains("| zsh") ||
            lower.contains("|sh") || lower.contains("|bash") || lower.contains("|zsh") ||
            lower.contains("| osascript")
        if hasRemoteFetch && hasShellPipe {
            if isTrustedInstallCommand(lower, extraHosts: extraTrustedHosts, customPatterns: customPatterns) {
                return nil
            }
            return ClipboardThreatFinding(
                threatName: "ClickFix.MacOS.RemotePipeExec",
                severity: .critical,
                reason: "출처 불명 원격 서버에서 스크립트를 받아 즉시 실행하는 명령이 클립보드에 복사되었습니다 (ClickFix 의심).",
                snippet: preview
            )
        }

        // 3. Reverse shell copied to clipboard
        if lower.contains("/dev/tcp/") ||
            lower.contains("bash -i >&") ||
            lower.contains("nc -e /bin/") ||
            (lower.contains("mkfifo") && (lower.contains("nc ") || lower.contains("/bin/sh"))) ||
            (lower.contains("socket.socket") && lower.contains("os.dup2") && lower.contains("/bin/sh")) {
            return ClipboardThreatFinding(
                threatName: "ClickFix.MacOS.ReverseShell",
                severity: .critical,
                reason: "원격 해커에게 터미널 제어권을 넘기는 리버스 셸 명령이 클립보드에 감지되었습니다.",
                snippet: preview
            )
        }

        // 4. Gatekeeper quarantine bypass + download/execute (classic fake-DMG/ClickFix trick)
        if (lower.contains("xattr -cr") || lower.contains("xattr -d com.apple.quarantine")) &&
            (hasRemoteFetch || lower.contains("chmod +x") || lower.contains("/tmp/")) &&
            !lower.contains("/applications/macshield.app") {
            return ClipboardThreatFinding(
                threatName: "ClickFix.MacOS.QuarantineBypass",
                severity: .high,
                reason: "macOS Gatekeeper 보안 경고를 강제 해제하고 외부 파일을 실행하려는 명령이 클립보드에 복사되었습니다.",
                snippet: preview
            )
        }

        // 5. osascript fake password phishing + exfil
        if lower.contains("osascript") && lower.contains("display dialog") && lower.contains("hidden answer") && lower.contains("password") {
            return ClipboardThreatFinding(
                threatName: "ClickFix.MacOS.PasswordPhish",
                severity: .critical,
                reason: "macOS 비밀번호 입력 창을 위장해 비밀번호를 탈취하려는 AppleScript가 클립보드에 복사되었습니다.",
                snippet: preview
            )
        }

        // 6. DYLD_INSERT_LIBRARIES injection command
        if lower.contains("dyld_insert_libraries=") && (lower.contains("/tmp/") || lower.contains("/users/shared/")) {
            return ClipboardThreatFinding(
                threatName: "ClickFix.MacOS.DyldHijack",
                severity: .high,
                reason: "임시 경로의 악성 라이브러리를 프로세스에 강제 주입(DYLD_INSERT_LIBRARIES)하려는 명령입니다.",
                snippet: preview
            )
        }

        return nil
    }
}

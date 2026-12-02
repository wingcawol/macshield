import Foundation
import Darwin

/// Manages automatic launch at user login via `~/Library/LaunchAgents/com.macshield.security.plist`.
public final class LoginItemService: Sendable {
    public static let agentLabel = "com.macshield.security"
    private let plistURL: URL

    public init(launchAgentsDirectory: URL? = nil) {
        let dir = launchAgentsDirectory ?? FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent("Library/LaunchAgents")
        self.plistURL = dir.appendingPathComponent("\(Self.agentLabel).plist")
    }

    public var plistPath: String { plistURL.path }

    public func isAutoStartEnabled() -> Bool {
        FileManager.default.fileExists(atPath: plistURL.path)
    }

    public func preferredExecutablePath() -> String {
        let applicationsBinary = "/Applications/MacShield.app/Contents/MacOS/MacShield"
        if FileManager.default.isExecutableFile(atPath: applicationsBinary) {
            return applicationsBinary
        }
        let userApplicationsBinary = FileManager.default.homeDirectoryForCurrentUser
            .appendingPathComponent("Applications/MacShield.app/Contents/MacOS/MacShield").path
        if FileManager.default.isExecutableFile(atPath: userApplicationsBinary) {
            return userApplicationsBinary
        }
        if let bundleExec = Bundle.main.executablePath, FileManager.default.isExecutableFile(atPath: bundleExec) {
            return bundleExec
        }
        return applicationsBinary
    }

    public static func buildPlistDictionary(executablePath: String) -> [String: Any] {
        [
            "Label": agentLabel,
            "ProgramArguments": [executablePath, "--background"],
            "RunAtLoad": true,
            "KeepAlive": false,
            "ProcessType": "Interactive",
            "LimitLoadToSessionType": "Aqua"
        ]
    }

    public func enableAutoStart(executablePath: String? = nil) async -> (Bool, String) {
        let execPath = executablePath ?? preferredExecutablePath()
        let parentDir = plistURL.deletingLastPathComponent()

        do {
            try FileManager.default.createDirectory(at: parentDir, withIntermediateDirectories: true)
            let dict = Self.buildPlistDictionary(executablePath: execPath)
            let data = try PropertyListSerialization.data(fromPropertyList: dict, format: .xml, options: 0)
            try data.write(to: plistURL, options: .atomic)
        } catch {
            return (false, "로그인 자동 실행 등록 실패: \(error.localizedDescription)")
        }

        // Register with launchd for current GUI session (non-fatal if already loaded)
        let uid = getuid()
        _ = await CommandRunner.run("/bin/launchctl", arguments: ["bootout", "gui/\(uid)/\(Self.agentLabel)"])
        _ = await CommandRunner.run("/bin/launchctl", arguments: ["bootstrap", "gui/\(uid)", plistURL.path])

        return (true, "로그인 시 MacShield 자동 실행이 등록되었습니다 (메뉴바 백그라운드 시작).")
    }

    public func disableAutoStart() async -> (Bool, String) {
        let uid = getuid()
        _ = await CommandRunner.run("/bin/launchctl", arguments: ["bootout", "gui/\(uid)/\(Self.agentLabel)"])
        do {
            if FileManager.default.fileExists(atPath: plistURL.path) {
                try FileManager.default.removeItem(at: plistURL)
            }
            return (true, "로그인 시 자동 실행을 해제했습니다.")
        } catch {
            return (false, "자동 실행 해제 실패: \(error.localizedDescription)")
        }
    }
}

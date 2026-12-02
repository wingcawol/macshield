import Foundation

public final class IntrusionAuditService: Sendable {
    public init() {}

    // MARK: - System Security Posture Audit

    public func runSystemAudit() async -> [SecurityAuditItem] {
        async let sip = checkSIP()
        async let fileVault = checkFileVault()
        async let gatekeeper = checkGatekeeper()
        async let firewall = checkFirewall()
        async let stealth = checkStealthMode()
        async let ssh = checkRemoteLogin()
        async let screenSharing = checkScreenSharing()
        async let xprotect = checkXProtect()

        return await [sip, fileVault, gatekeeper, firewall, stealth, ssh, screenSharing, xprotect]
    }

    private func checkSIP() async -> SecurityAuditItem {
        let res = await CommandRunner.run("/usr/bin/csrutil", arguments: ["status"])
        let out = res.stdout.trimmingCharacters(in: .whitespacesAndNewlines)
        let enabled = out.localizedCaseInsensitiveContains("enabled") && !out.localizedCaseInsensitiveContains("disabled")
        return SecurityAuditItem(
            id: "sip",
            category: "커널 보호",
            title: "System Integrity Protection (SIP)",
            status: enabled ? .pass : .fail,
            currentValue: enabled ? "활성화됨" : "비활성화됨 (\(out))",
            recommendation: enabled
                ? "시스템 핵심 영역이 변조로부터 보호되고 있습니다."
                : "복구 모드(Recovery)에서 'csrutil enable'을 실행해 SIP를 반드시 활성화하세요.",
            weight: 20,
            fixAction: nil
        )
    }

    private func checkFileVault() async -> SecurityAuditItem {
        let res = await CommandRunner.run("/usr/bin/fdesetup", arguments: ["status"])
        let out = res.stdout.trimmingCharacters(in: .whitespacesAndNewlines)
        let on = out.localizedCaseInsensitiveContains("FileVault is On")
        return SecurityAuditItem(
            id: "filevault",
            category: "디스크 암호화",
            title: "FileVault 디스크 암호화",
            status: on ? .pass : .warning,
            currentValue: on ? "암호화 켜짐" : "꺼짐",
            recommendation: on
                ? "시동 디스크 전체가 암호화되어 도난 및 오프라인 탈취에 안전합니다."
                : "시스템 설정 > 개인정보 보호 및 보안 > FileVault에서 디스크 암호화를 켜는 것을 권장합니다.",
            weight: 15,
            fixAction: on ? nil : .openFileVaultSettings
        )
    }

    private func checkGatekeeper() async -> SecurityAuditItem {
        let res = await CommandRunner.run("/usr/sbin/spctl", arguments: ["--status"])
        let out = (res.stdout + " " + res.stderr).trimmingCharacters(in: .whitespacesAndNewlines)
        let enabled = out.localizedCaseInsensitiveContains("assessments enabled")
        return SecurityAuditItem(
            id: "gatekeeper",
            category: "앱 실행 통제",
            title: "Gatekeeper (미서명 앱 차단)",
            status: enabled ? .pass : .fail,
            currentValue: enabled ? "활성화됨" : "비활성화됨",
            recommendation: enabled
                ? "공증되지 않거나 악의적으로 변조된 앱의 무단 실행을 차단합니다."
                : "Gatekeeper를 즉시 활성화하여 미확인 앱의 자동 실행을 차단하세요.",
            weight: 15,
            fixAction: enabled ? nil : .enableGatekeeper
        )
    }

    private func checkFirewall() async -> SecurityAuditItem {
        let res = await CommandRunner.run("/usr/libexec/ApplicationFirewall/socketfilterfw", arguments: ["--getglobalstate"])
        let out = res.stdout.trimmingCharacters(in: .whitespacesAndNewlines)
        let enabled = out.localizedCaseInsensitiveContains("enabled") || out.contains("state = 1") || out.contains("state = 2")
        return SecurityAuditItem(
            id: "firewall",
            category: "네트워크 방어",
            title: "macOS 응용 프로그램 방화벽",
            status: enabled ? .pass : .fail,
            currentValue: enabled ? "켜짐" : "꺼짐",
            recommendation: enabled
                ? "허가되지 않은 외부 인바운드 접속을 차단하고 있습니다."
                : "외부 네트워크 침입 방지를 위해 macOS 방화벽을 즉시 켜세요.",
            weight: 15,
            fixAction: enabled ? nil : .enableFirewall
        )
    }

    private func checkStealthMode() async -> SecurityAuditItem {
        let res = await CommandRunner.run("/usr/libexec/ApplicationFirewall/socketfilterfw", arguments: ["--getstealthmode"])
        let out = res.stdout.trimmingCharacters(in: .whitespacesAndNewlines)
        let enabled = out.localizedCaseInsensitiveContains("enabled") || out.localizedCaseInsensitiveContains("mode is on")
        return SecurityAuditItem(
            id: "stealth",
            category: "네트워크 방어",
            title: "방화벽 스텔스 모드",
            status: enabled ? .pass : .warning,
            currentValue: enabled ? "켜짐" : "꺼짐",
            recommendation: enabled
                ? "외부의 Ping 및 포트 스캔 탐색 요청에 응답하지 않습니다."
                : "공용 Wi-Fi 등에서 기기 노출을 줄이려면 스텔스 모드를 활성화하세요.",
            weight: 10,
            fixAction: enabled ? nil : .enableStealthMode
        )
    }

    private func checkRemoteLogin() async -> SecurityAuditItem {
        // Check both launchctl service state and listening socket on port 22 (socket-activated sshd)
        async let launchRes = CommandRunner.run("/bin/launchctl", arguments: ["print", "system/com.openssh.sshd"])
        async let portRes = CommandRunner.run("/usr/sbin/lsof", arguments: ["-nP", "-iTCP:22", "-sTCP:LISTEN"])
        let l = await launchRes
        let p = await portRes
        let serviceEnabled = l.succeeded && !l.stdout.localizedCaseInsensitiveContains("disabled = true")
        let port22Listening = p.stdout.contains(":22 (LISTEN)")
        let sshActive = serviceEnabled || port22Listening
        return SecurityAuditItem(
            id: "ssh",
            category: "외부 원격 접속",
            title: "원격 로그인 (SSH)",
            status: sshActive ? .warning : .pass,
            currentValue: sshActive ? "활성화됨 (포트 22 개방)" : "비활성화됨",
            recommendation: sshActive
                ? "SSH를 사용하지 않는다면 비활성화하여 무차별 대입(Brute-force) 공격 표면을 제거하세요."
                : "SSH 원격 로그인이 꺼져 있어 외부 셸 침입 위험이 줄어듭니다.",
            weight: 10,
            fixAction: sshActive ? .disableRemoteLogin : nil
        )
    }

    private func checkScreenSharing() async -> SecurityAuditItem {
        let res = await CommandRunner.run("/bin/launchctl", arguments: ["print", "system/com.apple.screensharing"])
        let vncActive = res.succeeded && res.stdout.contains("state = running")
        return SecurityAuditItem(
            id: "screensharing",
            category: "외부 원격 접속",
            title: "화면 공유 (VNC)",
            status: vncActive ? .warning : .pass,
            currentValue: vncActive ? "실행 중" : "비활성화됨",
            recommendation: vncActive
                ? "화면 공유가 켜져 있습니다. 필요 없을 때는 공유 설정에서 비활성화하세요."
                : "화면 공유가 꺼져 있어 원격 화면 탈취 위험이 낮습니다.",
            weight: 10,
            fixAction: vncActive ? .openSharingSettings : nil
        )
    }

    private func checkXProtect() async -> SecurityAuditItem {
        let plistPath = "/Library/Apple/System/Library/CoreServices/XProtect.bundle/Contents/Info.plist"
        if let dict = NSDictionary(contentsOfFile: plistPath),
           let version = dict["CFBundleShortVersionString"] as? String {
            return SecurityAuditItem(
                id: "xprotect",
                category: "내장 백신",
                title: "Apple XProtect 악성코드 정의",
                status: .pass,
                currentValue: "버전 \(version) 활성",
                recommendation: "Apple 내장 악성코드 탐지 엔진이 정상 설치되어 있습니다.",
                weight: 5,
                fixAction: nil
            )
        }
        return SecurityAuditItem(
            id: "xprotect",
            category: "내장 백신",
            title: "Apple XProtect 악성코드 정의",
            status: .warning,
            currentValue: "버전 확인 불가",
            recommendation: "macOS 소프트웨어 업데이트에서 보안 응답 및 시스템 파일 자동 설치를 켜세요.",
            weight: 5,
            fixAction: nil
        )
    }

    public func applyHardening(_ action: HardeningAction) async -> (Bool, String) {
        switch action {
        case .enableFirewall:
            let res = await CommandRunner.runWithAdminPrivileges("/usr/libexec/ApplicationFirewall/socketfilterfw --setglobalstate on")
            return res.succeeded ? (true, "macOS 방화벽을 활성화했습니다.") : (false, "방화벽 활성화 실패: \(res.stderr)")
        case .enableStealthMode:
            let res = await CommandRunner.runWithAdminPrivileges("/usr/libexec/ApplicationFirewall/socketfilterfw --setstealthmode on")
            return res.succeeded ? (true, "스텔스 모드를 활성화했습니다.") : (false, "스텔스 모드 활성화 실패: \(res.stderr)")
        case .disableRemoteLogin:
            let res = await CommandRunner.runWithAdminPrivileges("/usr/sbin/systemsetup -f -setremotelogin off")
            return res.succeeded ? (true, "원격 로그인(SSH)을 비활성화했습니다.") : (false, "SSH 비활성화 실패: \(res.stderr)")
        case .enableGatekeeper:
            let res = await CommandRunner.runWithAdminPrivileges("/usr/sbin/spctl --master-enable")
            return res.succeeded ? (true, "Gatekeeper를 활성화했습니다.") : (false, "Gatekeeper 활성화 실패: \(res.stderr)")
        case .openFileVaultSettings:
            _ = await CommandRunner.run("/usr/bin/open", arguments: ["x-apple.systempreferences:com.apple.preference.security?FDE"])
            return (true, "시스템 설정의 FileVault 화면을 열었습니다.")
        case .openSharingSettings:
            _ = await CommandRunner.run("/usr/bin/open", arguments: ["x-apple.systempreferences:com.apple.Sharing-Settings.extension"])
            return (true, "시스템 설정의 공유 화면을 열었습니다.")
        }
    }

    public static func calculateSecurityScore(
        auditItems: [SecurityAuditItem],
        unresolvedAlerts: [SecurityAlert],
        suspiciousProcessCount: Int
    ) -> Int {
        let totalWeight = auditItems.reduce(0) { $0 + $1.weight }
        var score: Double = 100.0

        if totalWeight > 0 {
            let earned = auditItems.reduce(0.0) { partial, item in
                switch item.status {
                case .pass: return partial + Double(item.weight)
                case .warning: return partial + Double(item.weight) * 0.5
                case .unknown: return partial + Double(item.weight) * 0.7
                case .fail: return partial
                }
            }
            score = (earned / Double(totalWeight)) * 100.0
        }

        // Deduplicate unresolved alerts by dedupKey (or category+title) and apply balanced severity caps
        // so repeated events from a single PID cannot unfairly collapse the entire Mac's score to 0.
        var seenKeys: Set<String> = []
        var criticalPenalty: Double = 0
        var highPenalty: Double = 0
        var mediumPenalty: Double = 0

        for alert in unresolvedAlerts {
            let key = alert.dedupKey ?? "\(alert.category.rawValue)|\(alert.title)"
            guard seenKeys.insert(key).inserted else { continue }
            switch alert.severity {
            case .critical: criticalPenalty = min(50, criticalPenalty + 20)
            case .high: highPenalty = min(28, highPenalty + 10)
            case .medium: mediumPenalty = min(12, mediumPenalty + 4)
            case .low, .info: break
            }
        }
        score -= (criticalPenalty + highPenalty + mediumPenalty)
        score -= Double(min(suspiciousProcessCount, 3) * 8)

        return max(0, min(100, Int(score.rounded())))
    }

    // MARK: - Persistence & Backdoor Scanner

    public func scanPersistence() async -> [PersistenceItem] {
        var items: [PersistenceItem] = []

        let home = FileManager.default.homeDirectoryForCurrentUser.path
        let plistDirs: [(String, PersistenceDomain)] = [
            ("\(home)/Library/LaunchAgents", .userLaunchAgent),
            ("/Library/LaunchAgents", .globalLaunchAgent),
            ("/Library/LaunchDaemons", .globalLaunchDaemon)
        ]

        for (dir, domain) in plistDirs {
            guard let entries = try? FileManager.default.contentsOfDirectory(atPath: dir) else { continue }
            for file in entries where file.hasSuffix(".plist") {
                let fullPath = "\(dir)/\(file)"
                if let item = await inspectLaunchPlist(at: fullPath, domain: domain) {
                    items.append(item)
                }
            }
        }

        // Inspect user crontab
        let cronItems = await inspectCrontab()
        items.append(contentsOf: cronItems)

        // Inspect shell startup profiles for malicious injections
        let shellItems = inspectShellProfiles(home: home)
        items.append(contentsOf: shellItems)

        return items.sorted { lhs, rhs in
            if lhs.riskLevel != rhs.riskLevel {
                return lhs.riskLevel > rhs.riskLevel
            }
            return lhs.label.localizedCaseInsensitiveCompare(rhs.label) == .orderedAscending
        }
    }

    private func inspectLaunchPlist(at path: String, domain: PersistenceDomain) async -> PersistenceItem? {
        guard let data = try? Data(contentsOf: URL(fileURLWithPath: path)),
              let raw = try? PropertyListSerialization.propertyList(from: data, options: [], format: nil),
              let dict = raw as? [String: Any] else {
            return nil
        }

        let label = (dict["Label"] as? String) ?? URL(fileURLWithPath: path).deletingPathExtension().lastPathComponent
        let programArgs = dict["ProgramArguments"] as? [String] ?? []
        let programField = dict["Program"] as? String
        let executable = programField ?? programArgs.first ?? ""
        let fullCommand = programArgs.isEmpty ? executable : programArgs.joined(separator: " ")
        let runAtLoad = (dict["RunAtLoad"] as? Bool) ?? false
        let keepAlive = (dict["KeepAlive"] as? Bool) ?? (dict["KeepAlive"] != nil)

        let signInfo: (CodeSignStatus, String)
        if !executable.isEmpty && FileManager.default.fileExists(atPath: executable) {
            signInfo = await CodeSignVerifier.shared.verify(path: executable)
        } else {
            signInfo = (.unknown, "")
        }

        let (risk, reasons) = Self.evaluatePersistenceRisk(
            label: label,
            executable: executable,
            fullCommand: fullCommand,
            executableExists: !executable.isEmpty && FileManager.default.fileExists(atPath: executable),
            codeSignStatus: signInfo.0,
            keepAlive: keepAlive
        )

        return PersistenceItem(
            id: path,
            label: label,
            path: path,
            domain: domain,
            program: fullCommand.isEmpty ? "(실행 대상 없음)" : fullCommand,
            runAtLoad: runAtLoad,
            keepAlive: keepAlive,
            codeSignStatus: signInfo.0,
            riskLevel: risk,
            riskReasons: reasons
        )
    }

    public static func evaluatePersistenceRisk(
        label: String,
        executable: String,
        fullCommand: String,
        executableExists: Bool,
        codeSignStatus: CodeSignStatus,
        keepAlive: Bool
    ) -> (ThreatSeverity, [String]) {
        var severity: ThreatSeverity = .info
        var reasons: [String] = []

        func elevate(_ candidate: ThreatSeverity, reason: String) {
            if candidate > severity { severity = candidate }
            reasons.append(reason)
        }

        let lowerCmd = fullCommand.lowercased()
        let lowerExec = executable.lowercased()

        // Never flag MacShield's own login auto-start LaunchAgent as suspicious
        if label == LoginItemService.agentLabel {
            return (.info, ["MacShield 로그인 자동 실행 항목"])
        }

        // High-confidence malicious persistence patterns
        if (lowerCmd.contains("curl ") || lowerCmd.contains("wget ")) &&
            (lowerCmd.contains("| sh") || lowerCmd.contains("| bash") || lowerCmd.contains("| zsh") || lowerCmd.contains("|sh")) {
            elevate(.critical, reason: "외부 스크립트를 다운로드해 즉시 실행하는 백도어 패턴 감지")
        }

        if lowerCmd.contains("base64") && (lowerCmd.contains("| sh") || lowerCmd.contains("| bash") || lowerCmd.contains("eval")) {
            elevate(.critical, reason: "난독화(Base64)된 페이로드를 자동 실행하도록 등록됨")
        }

        if lowerCmd.contains("/dev/tcp/") || lowerCmd.contains("nc -e") || lowerCmd.contains("osascript -e") && lowerCmd.contains("password") {
            elevate(.critical, reason: "리버스 셸 또는 자격증명 탈취 명령이 자동 실행에 등록됨")
        }

        if lowerExec.hasPrefix("/tmp/") || lowerExec.hasPrefix("/private/tmp/") || lowerExec.hasPrefix("/var/tmp/") ||
            lowerExec.hasPrefix("/users/shared/") || lowerExec.contains("/downloads/") {
            elevate(.high, reason: "임시/공용/다운로드 경로의 파일이 시작 프로그램으로 등록됨")
        }

        if lowerExec.contains("/.") && !lowerExec.contains("/.local/") && !lowerExec.contains("/.cargo/") {
            if !codeSignStatus.isTrusted {
                elevate(.high, reason: "숨김 경로의 미검증 바이너리가 지속성 항목으로 등록됨")
            }
        }

        if codeSignStatus == .invalid {
            elevate(.critical, reason: "실행 바이너리의 코드 서명이 손상되거나 변조됨")
        } else if codeSignStatus == .unsigned && !executable.isEmpty && !lowerExec.hasPrefix("/opt/homebrew/") && !lowerExec.hasPrefix("/usr/local/") {
            elevate(keepAlive ? .high : .medium, reason: "미서명 바이너리가 자동 실행됨")
        }

        if !executable.isEmpty && !executableExists && !executable.hasPrefix("/bin/") && !executable.hasPrefix("/usr/") {
            elevate(.low, reason: "지정된 실행 파일이 존재하지 않음 (잔여 항목)")
        }

        return (severity, reasons)
    }

    private func inspectCrontab() async -> [PersistenceItem] {
        let res = await CommandRunner.run("/usr/bin/crontab", arguments: ["-l"])
        guard res.succeeded else { return [] }

        var items: [PersistenceItem] = []
        let lines = res.stdout.split(separator: "\n")
        for (index, rawLine) in lines.enumerated() {
            let line = rawLine.trimmingCharacters(in: .whitespaces)
            if line.isEmpty || line.hasPrefix("#") { continue }

            let (risk, reasons) = Self.evaluatePersistenceRisk(
                label: "crontab#\(index + 1)",
                executable: "",
                fullCommand: line,
                executableExists: true,
                codeSignStatus: .unknown,
                keepAlive: true
            )
            let finalRisk: ThreatSeverity = risk == .info ? .low : risk
            let finalReasons = reasons.isEmpty ? ["예약 실행(Cron) 작업 등록됨"] : reasons

            items.append(PersistenceItem(
                id: "cron-\(index)-\(line)",
                label: "Cron 작업 #\(index + 1)",
                path: "crontab -l",
                domain: .cronJob,
                program: line,
                runAtLoad: true,
                keepAlive: true,
                codeSignStatus: .unknown,
                riskLevel: finalRisk,
                riskReasons: finalReasons
            ))
        }
        return items
    }

    private func inspectShellProfiles(home: String) -> [PersistenceItem] {
        let profilePaths = [
            "\(home)/.zshrc",
            "\(home)/.zprofile",
            "\(home)/.bash_profile",
            "\(home)/.bashrc"
        ]
        var findings: [PersistenceItem] = []

        for path in profilePaths {
            guard let content = try? String(contentsOfFile: path, encoding: .utf8) else { continue }
            let lines = content.components(separatedBy: .newlines)
            for (idx, line) in lines.enumerated() {
                let trimmed = line.trimmingCharacters(in: .whitespaces)
                if trimmed.isEmpty || trimmed.hasPrefix("#") { continue }
                let (risk, reasons) = Self.evaluatePersistenceRisk(
                    label: URL(fileURLWithPath: path).lastPathComponent,
                    executable: "",
                    fullCommand: trimmed,
                    executableExists: true,
                    codeSignStatus: .unknown,
                    keepAlive: false
                )
                if risk >= .high {
                    findings.append(PersistenceItem(
                        id: "\(path):\(idx + 1)",
                        label: "\(URL(fileURLWithPath: path).lastPathComponent):\(idx + 1)",
                        path: path,
                        domain: .shellProfile,
                        program: String(trimmed.prefix(160)),
                        runAtLoad: true,
                        keepAlive: false,
                        codeSignStatus: .unknown,
                        riskLevel: risk,
                        riskReasons: reasons
                    ))
                }
            }
        }
        return findings
    }

    public func disablePersistenceItem(_ item: PersistenceItem) async -> (Bool, String) {
        switch item.domain {
        case .userLaunchAgent:
            let uid = getuid()
            _ = await CommandRunner.run("/bin/launchctl", arguments: ["bootout", "gui/\(uid)", item.path])
            let disabledPath = item.path + ".macshield-disabled"
            do {
                if FileManager.default.fileExists(atPath: item.path) {
                    try FileManager.default.moveItem(atPath: item.path, toPath: disabledPath)
                }
                return (true, "\(item.label) 항목을 언로드하고 비활성화했습니다.")
            } catch {
                return (false, "비활성화 실패: \(error.localizedDescription)")
            }
        case .globalLaunchAgent, .globalLaunchDaemon:
            let escaped = item.path.replacingOccurrences(of: "'", with: "'\\''")
            let cmd = "/bin/launchctl bootout system '\(escaped)' 2>/dev/null || true; mv '\(escaped)' '\(escaped).macshield-disabled'"
            let res = await CommandRunner.runWithAdminPrivileges(cmd)
            return res.succeeded
                ? (true, "관리자 권한으로 \(item.label) 항목을 비활성화했습니다.")
                : (false, "비활성화 실패: \(res.stderr)")
        case .cronJob, .shellProfile:
            return (false, "Cron/셸 스크립트는 수동 확인 후 편집하는 것이 안전합니다 (\(item.path)).")
        }
    }

    // MARK: - Suspicious Running Processes

    public func scanSuspiciousProcesses() async -> [SuspiciousProcess] {
        let res = await CommandRunner.run("/bin/ps", arguments: ["-axo", "pid=,ppid=,user=,%cpu=,comm=,args="], timeout: 8.0)
        guard !res.stdout.isEmpty else { return [] }
        return Self.analyzeProcessList(res.stdout)
    }

    public static func analyzeProcessList(_ psOutput: String) -> [SuspiciousProcess] {
        var suspicious: [SuspiciousProcess] = []
        let myPID = getpid()

        for rawLine in psOutput.split(separator: "\n", omittingEmptySubsequences: true) {
            let trimmed = rawLine.trimmingCharacters(in: .whitespaces)
            let parts = trimmed.split(maxSplits: 5, omittingEmptySubsequences: true, whereSeparator: { $0 == " " || $0 == "\t" })
            guard parts.count >= 6,
                  let pid = Int32(parts[0]),
                  let ppid = Int32(parts[1]),
                  pid != myPID else { continue }

            let user = String(parts[2])
            let cpu = Double(parts[3]) ?? 0.0
            let comm = String(parts[4])
            let args = String(parts[5])
            let execPath = CommandRunner.processPath(for: pid)
            let name = URL(fileURLWithPath: comm).lastPathComponent

            let (risk, reasons) = evaluateProcessRisk(
                name: name,
                execPath: execPath,
                commandLine: args,
                cpuPercent: cpu
            )
            if risk >= .medium {
                suspicious.append(SuspiciousProcess(
                    pid: pid,
                    ppid: ppid,
                    user: user,
                    cpuPercent: cpu,
                    name: name,
                    executablePath: execPath.isEmpty ? comm : execPath,
                    commandLine: args,
                    riskLevel: risk,
                    riskReasons: reasons
                ))
            }
        }

        return suspicious.sorted { $0.riskLevel > $1.riskLevel }
    }

    public static func evaluateProcessRisk(
        name: String,
        execPath: String,
        commandLine: String,
        cpuPercent: Double
    ) -> (ThreatSeverity, [String]) {
        var severity: ThreatSeverity = .info
        var reasons: [String] = []

        func elevate(_ candidate: ThreatSeverity, reason: String) {
            if candidate > severity { severity = candidate }
            reasons.append(reason)
        }

        let lowerArgs = commandLine.lowercased()
        let lowerPath = execPath.lowercased()
        let lowerName = name.lowercased()

        // Reverse shell signatures
        if lowerArgs.contains("/dev/tcp/") ||
            lowerArgs.contains("nc -e") ||
            lowerArgs.contains("ncat -e") ||
            (lowerArgs.contains("mkfifo") && (lowerArgs.contains("nc ") || lowerArgs.contains("/bin/sh"))) ||
            (lowerArgs.contains("socket") && lowerArgs.contains("dup2") && lowerArgs.contains("/bin/sh")) {
            elevate(.critical, reason: "활성 리버스 셸(원격 해킹 셸) 명령 패턴 탐지")
        }

        // Download-and-execute one-liner
        if (lowerArgs.contains("curl ") || lowerArgs.contains("wget ")) &&
            (lowerArgs.contains("| sh") || lowerArgs.contains("| bash") || lowerArgs.contains("| zsh")) {
            elevate(.high, reason: "원격 스크립트 다운로드 후 즉시 실행 감지")
        }

        // Crypto-miner indicators
        let minerIndicators = ["xmrig", "minerd", "cpuminer", "ethminer", "stratum+tcp://", "stratum+ssl://", "--donate-level"]
        if minerIndicators.contains(where: { lowerArgs.contains($0) || lowerName.contains($0) }) {
            elevate(.critical, reason: "암호화폐 무단 채굴기(Cryptominer) 시그니처 탐지")
        }

        // Credential / Keychain harvesting
        if lowerArgs.contains("security dump-keychain") ||
            (lowerArgs.contains("osascript") && lowerArgs.contains("display dialog") && lowerArgs.contains("password")) {
            elevate(.high, reason: "키체인 또는 시스템 비밀번호 탈취 시도 의심")
        }

        // Execution from /tmp or /Users/Shared
        if lowerPath.hasPrefix("/tmp/") || lowerPath.hasPrefix("/private/tmp/") || lowerPath.hasPrefix("/users/shared/") {
            elevate(cpuPercent > 50 ? .high : .medium, reason: "임시/공용 디렉터리(\(execPath))에서 바이너리 실행 중")
        }

        return (severity, reasons)
    }
}

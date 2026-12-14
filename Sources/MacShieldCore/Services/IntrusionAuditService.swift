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
        async let hosts = checkHostsFile()
        async let sshKeys = checkSSHAuthorizedKeys()
        async let proxy = checkSystemProxy()

        return await [sip, fileVault, gatekeeper, firewall, stealth, ssh, screenSharing, xprotect, hosts, sshKeys, proxy]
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

    private func checkHostsFile() async -> SecurityAuditItem {
        let content = (try? String(contentsOfFile: "/etc/hosts", encoding: .utf8)) ?? ""
        let suspicious = Self.findSuspiciousHostsEntries(content)
        if suspicious.isEmpty {
            return SecurityAuditItem(
                id: "hosts",
                category: "네트워크 변조",
                title: "/etc/hosts DNS 하이재킹 점검",
                status: .pass,
                currentValue: "정상 (의심 리다이렉션 없음)",
                recommendation: "주요 보안·금융·클라우드 도메인이 변조되지 않았습니다.",
                weight: 5,
                fixAction: nil
            )
        }
        return SecurityAuditItem(
            id: "hosts",
            category: "네트워크 변조",
            title: "/etc/hosts DNS 하이재킹 점검",
            status: .fail,
            currentValue: "의심 항목 \(suspicious.count)건 (\(suspicious.prefix(2).joined(separator: ", ")))",
            recommendation: "/etc/hosts에 주요 도메인이 외부 IP로 강제 연결되어 있습니다. 피싱/업데이트 차단 악성코드 여부를 확인하세요.",
            weight: 10,
            fixAction: nil
        )
    }

    public static func findSuspiciousHostsEntries(_ content: String) -> [String] {
        let protectedDomains = [
            "apple.com", "icloud.com", "google.com", "github.com", "virustotal.com",
            "malwarebytes.com", "abuse.ch", "binance.com", "coinbase.com", "upbit.com", "bithumb.com"
        ]
        var hits: [String] = []
        for rawLine in content.components(separatedBy: .newlines) {
            let line = rawLine.trimmingCharacters(in: .whitespaces)
            if line.isEmpty || line.hasPrefix("#") { continue }
            let tokens = line.split(whereSeparator: { $0 == " " || $0 == "\t" }).map(String.init)
            guard tokens.count >= 2 else { continue }
            let ip = tokens[0]
            for domain in tokens.dropFirst() {
                let lowerDom = domain.lowercased()
                if protectedDomains.contains(where: { lowerDom == $0 || lowerDom.hasSuffix(".\($0)") }) {
                    hits.append("\(ip) -> \(domain)")
                }
            }
        }
        return hits
    }

    private func checkSSHAuthorizedKeys() async -> SecurityAuditItem {
        let home = FileManager.default.homeDirectoryForCurrentUser.path
        let authKeysPath = "\(home)/.ssh/authorized_keys"
        guard let content = try? String(contentsOfFile: authKeysPath, encoding: .utf8) else {
            return SecurityAuditItem(
                id: "sshkeys",
                category: "원격 침투 점검",
                title: "SSH authorized_keys 무단 키 점검",
                status: .pass,
                currentValue: "등록된 원격 접속 키 없음",
                recommendation: "비밀번호 없는 SSH 백도어 키가 등록되어 있지 않습니다.",
                weight: 5,
                fixAction: nil
            )
        }
        let keys = content.components(separatedBy: .newlines)
            .map { $0.trimmingCharacters(in: .whitespaces) }
            .filter { !$0.isEmpty && !$0.hasPrefix("#") }
        if keys.isEmpty {
            return SecurityAuditItem(
                id: "sshkeys",
                category: "원격 침투 점검",
                title: "SSH authorized_keys 무단 키 점검",
                status: .pass,
                currentValue: "등록된 원격 접속 키 없음",
                recommendation: "비밀번호 없는 SSH 백도어 키가 등록되어 있지 않습니다.",
                weight: 5,
                fixAction: nil
            )
        }
        return SecurityAuditItem(
            id: "sshkeys",
            category: "원격 침투 점검",
            title: "SSH authorized_keys 무단 키 점검",
            status: .warning,
            currentValue: "SSH 공개키 \(keys.count)개 등록됨",
            recommendation: "~/.ssh/authorized_keys에 본인이 등록하지 않은 외부 키가 없는지 확인하세요.",
            weight: 5,
            fixAction: nil
        )
    }

    private func checkSystemProxy() async -> SecurityAuditItem {
        let res = await CommandRunner.run("/usr/sbin/scutil", arguments: ["--proxy"])
        let out = res.stdout
        let httpOn = out.contains("HTTPEnable : 1")
        let httpsOn = out.contains("HTTPSEnable : 1")
        let socksOn = out.contains("SOCKSEnable : 1")
        if httpOn || httpsOn || socksOn {
            var active: [String] = []
            if httpOn { active.append("HTTP") }
            if httpsOn { active.append("HTTPS") }
            if socksOn { active.append("SOCKS") }
            return SecurityAuditItem(
                id: "proxy",
                category: "트래픽 가로채기",
                title: "시스템 프록시 하이재킹 점검",
                status: .warning,
                currentValue: "활성 프록시 감지 (\(active.joined(separator: "/")))",
                recommendation: "직접 설정한 VPN·개발 프록시가 아니라면 트래픽 감청 악성코드일 수 있으므로 네트워크 설정에서 해제하세요.",
                weight: 5,
                fixAction: nil
            )
        }
        return SecurityAuditItem(
            id: "proxy",
            category: "트래픽 가로채기",
            title: "시스템 프록시 하이재킹 점검",
            status: .pass,
            currentValue: "비활성 (정상)",
            recommendation: "의심스러운 시스템 프록시 가로채기 설정이 없습니다.",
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

    public func scanPersistence(
        trustedLabels: Set<String> = [],
        remoteRules: RemoteSecurityRules? = nil
    ) async -> [PersistenceItem] {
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
                if let item = await inspectLaunchPlist(at: fullPath, domain: domain, trustedLabels: trustedLabels, remoteRules: remoteRules) {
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

        // Inspect Authorization / SecurityAgentPlugins (classic root/login persistence)
        let pluginItems = await inspectSecurityAgentPlugins()
        items.append(contentsOf: pluginItems)

        // Inspect high-risk Chromium browser extensions (Chrome, Brave, Arc, Edge, Vivaldi)
        let extItems = inspectBrowserExtensions(home: home)
        items.append(contentsOf: extItems)

        return items.sorted { lhs, rhs in
            if lhs.riskLevel != rhs.riskLevel {
                return lhs.riskLevel > rhs.riskLevel
            }
            return lhs.label.localizedCaseInsensitiveCompare(rhs.label) == .orderedAscending
        }
    }

    private func inspectLaunchPlist(
        at path: String,
        domain: PersistenceDomain,
        trustedLabels: Set<String> = [],
        remoteRules: RemoteSecurityRules? = nil
    ) async -> PersistenceItem? {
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
        let executableExists = !executable.isEmpty && FileManager.default.fileExists(atPath: executable)

        let signInfo: (CodeSignStatus, String)
        if executableExists {
            signInfo = await CodeSignVerifier.shared.verify(path: executable)
        } else {
            signInfo = (.unknown, "")
        }

        // If the target executable is unsigned (or a shell script passed to /bin/sh or /bin/bash),
        // inspect the script file content directly so benign personal scripts aren't falsely flagged
        // while malicious scripts inside LaunchAgents are elevated to critical.
        var isPlainTextScript = false
        var scriptMaliciousFindings: [String] = []
        if executableExists && signInfo.0 == .unsigned {
            let inspection = Self.inspectScriptFile(at: executable)
            isPlainTextScript = inspection.isPlainTextScript
            scriptMaliciousFindings = inspection.maliciousFindings
        } else if programArgs.count >= 2 && ["/bin/sh", "/bin/bash", "/bin/zsh", "/usr/bin/env"].contains(executable) {
            if let scriptArg = programArgs.dropFirst().first(where: { $0.hasPrefix("/") && FileManager.default.fileExists(atPath: $0) }) {
                let inspection = Self.inspectScriptFile(at: scriptArg)
                scriptMaliciousFindings = inspection.maliciousFindings
            }
        }

        let isTrusted = trustedLabels.contains(label)
        let extraPrefixes = remoteRules?.trustedPersistencePrefixes ?? []
        let (risk, reasons) = Self.evaluatePersistenceRisk(
            label: label,
            executable: executable,
            fullCommand: fullCommand,
            executableExists: executableExists,
            codeSignStatus: signInfo.0,
            keepAlive: keepAlive,
            isPlainTextScript: isPlainTextScript,
            scriptMaliciousFindings: scriptMaliciousFindings,
            isTrustedLabel: isTrusted,
            extraTrustedServicePrefixes: extraPrefixes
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

    public static func isSafeHomebrewService(
        label: String,
        executable: String,
        extraPrefixes: [String] = []
    ) -> Bool {
        let lowerLabel = label.lowercased()
        let lowerExec = executable.lowercased()
        let isBrewLabel = lowerLabel.hasPrefix("homebrew.mxcl.") ||
            lowerLabel.hasPrefix("sh.brew.") ||
            extraPrefixes.contains(where: { !$0.isEmpty && lowerLabel.hasPrefix($0.lowercased()) })
        let isBrewExec = lowerExec.hasPrefix("/opt/homebrew/") || lowerExec.hasPrefix("/usr/local/")
        return isBrewLabel && isBrewExec
    }

    public static func inspectScriptFile(at path: String) -> (isPlainTextScript: Bool, maliciousFindings: [String]) {
        let url = URL(fileURLWithPath: path)
        guard let attrs = try? FileManager.default.attributesOfItem(atPath: path),
              let fileType = attrs[.type] as? FileAttributeType,
              fileType == .typeRegular || fileType == .typeSymbolicLink,
              let size = attrs[.size] as? Int64,
              size > 0 && size <= 262_144 else {
            return (false, [])
        }
        guard let data = try? Data(contentsOf: url), !data.isEmpty else {
            return (false, [])
        }
        // Reject Mach-O binaries (magic bytes) and binary files containing NUL bytes
        if data.count >= 4 {
            let b0 = data[0], b1 = data[1], b2 = data[2], b3 = data[3]
            let isMachO = (b0 == 0xCF && b1 == 0xFA && b2 == 0xED && b3 == 0xFE)
                || (b0 == 0xCE && b1 == 0xFA && b2 == 0xED && b3 == 0xFE)
                || (b0 == 0xCA && b1 == 0xFE && b2 == 0xBA && b3 == 0xBE)
                || (b0 == 0xFE && b1 == 0xED && b2 == 0xFA && b3 == 0xCF)
            if isMachO { return (false, []) }
        }
        if data.prefix(4096).contains(0) {
            return (false, [])
        }
        guard let text = String(data: data, encoding: .utf8) else {
            return (false, [])
        }

        let ext = url.pathExtension.lowercased()
        let scriptExtensions: Set<String> = ["sh", "zsh", "bash", "py", "rb", "pl", "js", "mjs", "ts", "command"]
        let hasShebang = text.hasPrefix("#!")
        guard hasShebang || scriptExtensions.contains(ext) else {
            return (false, [])
        }

        let lower = text.lowercased()
        var findings: [String] = []
        if (lower.contains("curl ") || lower.contains("wget ")) &&
            (lower.contains("| sh") || lower.contains("| bash") || lower.contains("| zsh") || lower.contains("|sh")) {
            findings.append("원격 스크립트 파이프 실행(curl/wget | sh)")
        }
        if lower.contains("base64") && (lower.contains("-d") || lower.contains("--decode")) &&
            (lower.contains("| sh") || lower.contains("| bash") || lower.contains("| zsh") || lower.contains("eval ")) {
            findings.append("Base64 난독화 페이로드 실행")
        }
        if lower.contains("/dev/tcp/") || lower.contains("nc -e") || lower.contains("ncat -e") {
            findings.append("리버스 셸 명령")
        }
        if lower.contains("osascript") && lower.contains("display dialog") && lower.contains("hidden answer") {
            findings.append("가짜 비밀번호 입력창 탈취")
        }
        if lower.contains("dyld_insert_libraries") {
            findings.append("DYLD 라이브러리 인젝션")
        }
        if lower.contains("chrome safe storage") || lower.contains("notestore.sqlite") || lower.contains("find-generic-password") {
            findings.append("키체인·브라우저 자격증명 탈취 시도")
        }
        return (true, findings)
    }

    public static func evaluatePersistenceRisk(
        label: String,
        executable: String,
        fullCommand: String,
        executableExists: Bool,
        codeSignStatus: CodeSignStatus,
        keepAlive: Bool,
        isPlainTextScript: Bool = false,
        scriptMaliciousFindings: [String] = [],
        isTrustedLabel: Bool = false,
        extraTrustedServicePrefixes: [String] = []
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

        // High-confidence malicious persistence patterns (command line & script body)
        if !scriptMaliciousFindings.isEmpty {
            elevate(.critical, reason: "실행 스크립트 내부에서 악성 명령 패턴 감지: \(scriptMaliciousFindings.joined(separator: ", "))")
        }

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

        // User-trusted persistence label bypasses lower-severity warnings unless critical malware is found
        if isTrustedLabel && severity < .critical {
            return (.info, ["사용자가 신뢰한 시작 프로그램"])
        }

        let isRiskyPath = lowerExec.hasPrefix("/tmp/") || lowerExec.hasPrefix("/private/tmp/") || lowerExec.hasPrefix("/var/tmp/") ||
            lowerExec.hasPrefix("/users/shared/") || lowerExec.contains("/downloads/")
        if isRiskyPath {
            elevate(.high, reason: "임시/공용/다운로드 경로의 파일이 시작 프로그램으로 등록됨")
        }

        let isHiddenPath = lowerExec.contains("/.") && !lowerExec.contains("/.local/") && !lowerExec.contains("/.cargo/")
        if isHiddenPath {
            if !codeSignStatus.isTrusted {
                elevate(.high, reason: "숨김 경로의 미검증 바이너리가 지속성 항목으로 등록됨")
            }
        }

        if codeSignStatus == .invalid {
            elevate(.critical, reason: "실행 바이너리의 코드 서명이 손상되거나 변조됨")
        } else if codeSignStatus == .unsigned && !executable.isEmpty && !lowerExec.hasPrefix("/opt/homebrew/") && !lowerExec.hasPrefix("/usr/local/") {
            if isPlainTextScript && !isRiskyPath && !isHiddenPath && scriptMaliciousFindings.isEmpty {
                elevate(.low, reason: "사용자 로컬 스크립트 자동 실행 (서명 불가 텍스트 파일 · 내부 악성 명령 없음)")
            } else {
                elevate(keepAlive ? .high : .medium, reason: "미서명 바이너리가 자동 실행됨")
            }
        }

        if !executable.isEmpty && !executableExists && !executable.hasPrefix("/bin/") && !executable.hasPrefix("/usr/") {
            elevate(.low, reason: "지정된 실행 파일이 존재하지 않음 (잔여 항목)")
        }

        if severity == .info && isSafeHomebrewService(label: label, executable: executable, extraPrefixes: extraTrustedServicePrefixes) {
            return (.info, ["Homebrew 공식 백그라운드 서비스"])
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

    private func inspectSecurityAgentPlugins() async -> [PersistenceItem] {
        let dir = "/Library/Security/SecurityAgentPlugins"
        guard let entries = try? FileManager.default.contentsOfDirectory(atPath: dir) else { return [] }
        var result: [PersistenceItem] = []
        for entry in entries where entry.hasSuffix(".bundle") {
            let fullPath = "\(dir)/\(entry)"
            let (signStatus, auth) = await CodeSignVerifier.shared.verify(path: fullPath)
            let risk: ThreatSeverity = signStatus.isTrusted ? .low : .high
            let reasons = signStatus.isTrusted
                ? ["macOS 로그인 인증 플러그인 등록됨 (\(auth))"]
                : ["미검증/미서명 macOS 로그인 인증 플러그인 — 비밀번호 가로채기 백도어 위험"]
            result.append(PersistenceItem(
                id: fullPath,
                label: entry,
                path: fullPath,
                domain: .securityPlugin,
                program: fullPath,
                runAtLoad: true,
                keepAlive: true,
                codeSignStatus: signStatus,
                riskLevel: risk,
                riskReasons: reasons
            ))
        }
        return result
    }

    private func inspectBrowserExtensions(home: String) -> [PersistenceItem] {
        let browserRoots: [(String, String)] = [
            ("Chrome", "\(home)/Library/Application Support/Google/Chrome/Default/Extensions"),
            ("Brave", "\(home)/Library/Application Support/BraveSoftware/Brave-Browser/Default/Extensions"),
            ("Arc", "\(home)/Library/Application Support/Arc/User Data/Default/Extensions"),
            ("Edge", "\(home)/Library/Application Support/Microsoft Edge/Default/Extensions"),
            ("Vivaldi", "\(home)/Library/Application Support/Vivaldi/Default/Extensions")
        ]

        var findings: [PersistenceItem] = []
        let fm = FileManager.default

        for (browser, root) in browserRoots {
            guard let extIDs = try? fm.contentsOfDirectory(atPath: root) else { continue }
            for extID in extIDs where !extID.hasPrefix(".") {
                let extDir = "\(root)/\(extID)"
                guard let versions = try? fm.contentsOfDirectory(atPath: extDir) else { continue }
                guard let latestVer = versions.filter({ !$0.hasPrefix(".") }).sorted().last else { continue }
                let manifestPath = "\(extDir)/\(latestVer)/manifest.json"
                guard let data = try? Data(contentsOf: URL(fileURLWithPath: manifestPath)) else { continue }

                if let hit = Self.evaluateBrowserExtensionManifest(data: data, browserName: browser, extID: extID, manifestPath: manifestPath) {
                    findings.append(hit)
                }
            }
        }
        return findings
    }

    public static func evaluateBrowserExtensionManifest(
        data: Data,
        browserName: String,
        extID: String,
        manifestPath: String
    ) -> PersistenceItem? {
        guard let json = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else { return nil }
        let rawName = (json["name"] as? String) ?? extID
        let displayName = rawName.hasPrefix("__MSG_") ? "\(browserName) 확장 (\(extID.prefix(10)))" : "\(browserName): \(rawName)"

        var perms = Set((json["permissions"] as? [String]) ?? [])
        let hostPerms = Set((json["host_permissions"] as? [String]) ?? [])
        perms.formUnion(hostPerms)

        let hasAllURLs = perms.contains("<all_urls>") || perms.contains("http://*/*") || perms.contains("https://*/*") || perms.contains("*://*/*")
        let hasCookies = perms.contains("cookies")
        let hasWebRequest = perms.contains("webRequest") || perms.contains("webRequestBlocking")
        let hasNative = perms.contains("nativeMessaging")
        let hasDebugger = perms.contains("debugger")
        let hasClipboard = perms.contains("clipboardRead")

        var reasons: [String] = []
        var severity: ThreatSeverity = .info

        if hasDebugger && hasAllURLs {
            severity = .high
            reasons.append("모든 웹사이트 접근(<all_urls>) + 브라우저 디버거 권한(세션·입력 탈취 위험)")
        } else if hasAllURLs && hasCookies && (hasWebRequest || hasNative || hasClipboard) {
            severity = .medium
            var combo: [String] = ["전체 사이트(<all_urls>)", "쿠키(cookies)"]
            if hasWebRequest { combo.append("트래픽 감청(webRequest)") }
            if hasNative { combo.append("로컬 앱 실행(nativeMessaging)") }
            if hasClipboard { combo.append("클립보드 읽기(clipboardRead)") }
            reasons.append("과도한 브라우저 권한 조합: \(combo.joined(separator: " + "))")
        }

        guard severity >= .medium else { return nil }

        return PersistenceItem(
            id: manifestPath,
            label: displayName,
            path: manifestPath,
            domain: .browserExtension,
            program: "Extension ID: \(extID) (권한: \(perms.sorted().prefix(6).joined(separator: ", ")))",
            runAtLoad: true,
            keepAlive: true,
            codeSignStatus: .unknown,
            riskLevel: severity,
            riskReasons: reasons
        )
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
        case .cronJob, .shellProfile, .securityPlugin, .browserExtension:
            return (false, "해당 항목(\(item.domain.rawValue))은 브라우저 확장 관리 또는 수동 확인 후 제거하는 것이 안전합니다 (\(item.path)).")
        }
    }

    // MARK: - Suspicious Running Processes

    public static let builtInNonShellTextCLIs: Set<String> = [
        "gh", "git", "rg", "grep", "egrep", "fgrep", "ag", "fd",
        "sed", "awk", "cat", "head", "tail", "less", "pbcopy", "pbpaste",
        "jq", "vim", "nvim", "nano", "code", "cursor"
    ]

    public func scanSuspiciousProcesses(
        trustedProcesses: Set<String> = [],
        externalActivePIDs: Set<Int32> = [],
        remoteRules: RemoteSecurityRules? = nil
    ) async -> [SuspiciousProcess] {
        let nativeRecords = await Task.detached(priority: .utility) {
            NativeProcessScanner.listAllProcesses()
        }.value

        if !nativeRecords.isEmpty {
            return Self.analyzeNativeProcesses(
                nativeRecords,
                trustedProcesses: trustedProcesses,
                externalActivePIDs: externalActivePIDs,
                remoteRules: remoteRules
            )
        }

        // Automatic fallback to `/bin/ps` if native enumeration is restricted
        let res = await CommandRunner.run("/bin/ps", arguments: ["-axo", "pid=,ppid=,user=,%cpu=,comm=,args="], timeout: 8.0)
        guard !res.stdout.isEmpty else { return [] }
        return Self.analyzeProcessList(
            res.stdout,
            trustedProcesses: trustedProcesses,
            externalActivePIDs: externalActivePIDs,
            remoteRules: remoteRules,
            checkLiveQuarantine: true
        )
    }

    public static func analyzeNativeProcesses(
        _ records: [NativeProcessRecord],
        trustedProcesses: Set<String> = [],
        externalActivePIDs: Set<Int32> = [],
        remoteRules: RemoteSecurityRules? = nil
    ) -> [SuspiciousProcess] {
        var suspicious: [SuspiciousProcess] = []
        let myPID = getpid()

        for rec in records where rec.pid != myPID {
            let effectivePath = rec.executablePath.isEmpty ? rec.name : rec.executablePath
            let lowerEff = effectivePath.lowercased()
            let isTempPath = lowerEff.hasPrefix("/tmp/") || lowerEff.hasPrefix("/private/tmp/") ||
                lowerEff.hasPrefix("/var/tmp/") || lowerEff.hasPrefix("/users/shared/")
            let quarantineFlag: Bool? = (isTempPath && FileManager.default.fileExists(atPath: effectivePath))
                ? CommandRunner.hasQuarantineAttribute(path: effectivePath)
                : nil

            let (risk, reasons) = evaluateProcessRisk(
                name: rec.name,
                execPath: rec.executablePath,
                commandLine: rec.commandLine,
                cpuPercent: 0.0,
                hasQuarantine: quarantineFlag,
                hasExternalNetwork: externalActivePIDs.contains(rec.pid),
                trustedProcesses: trustedProcesses,
                remoteRules: remoteRules
            )
            if risk >= .medium {
                suspicious.append(SuspiciousProcess(
                    pid: rec.pid,
                    ppid: rec.ppid,
                    user: rec.user,
                    cpuPercent: 0.0,
                    name: rec.name,
                    executablePath: effectivePath,
                    commandLine: rec.commandLine,
                    riskLevel: risk,
                    riskReasons: reasons
                ))
            }
        }

        return suspicious.sorted { $0.riskLevel > $1.riskLevel }
    }

    public static func analyzeProcessList(
        _ psOutput: String,
        trustedProcesses: Set<String> = [],
        externalActivePIDs: Set<Int32> = [],
        remoteRules: RemoteSecurityRules? = nil,
        checkLiveQuarantine: Bool = false
    ) -> [SuspiciousProcess] {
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
            let args = String(parts[5]).trimmingCharacters(in: .whitespaces)
            let execPath = CommandRunner.processPath(for: pid)
            let name = URL(fileURLWithPath: comm).lastPathComponent

            let effectivePath = execPath.isEmpty ? comm : execPath
            let lowerEff = effectivePath.lowercased()
            let isTempPath = lowerEff.hasPrefix("/tmp/") || lowerEff.hasPrefix("/private/tmp/") ||
                lowerEff.hasPrefix("/var/tmp/") || lowerEff.hasPrefix("/users/shared/")
            let quarantineFlag: Bool? = (checkLiveQuarantine && isTempPath && FileManager.default.fileExists(atPath: effectivePath))
                ? CommandRunner.hasQuarantineAttribute(path: effectivePath)
                : nil

            let (risk, reasons) = evaluateProcessRisk(
                name: name,
                execPath: execPath,
                commandLine: args,
                cpuPercent: cpu,
                hasQuarantine: quarantineFlag,
                hasExternalNetwork: externalActivePIDs.contains(pid),
                trustedProcesses: trustedProcesses,
                remoteRules: remoteRules
            )
            if risk >= .medium {
                suspicious.append(SuspiciousProcess(
                    pid: pid,
                    ppid: ppid,
                    user: user,
                    cpuPercent: cpu,
                    name: name,
                    executablePath: effectivePath,
                    commandLine: args,
                    riskLevel: risk,
                    riskReasons: reasons
                ))
            }
        }

        return suspicious.sorted { $0.riskLevel > $1.riskLevel }
    }

    /// Strips text-payload arguments (release notes, PR/issue bodies, commit messages, `$(cat <<EOF...)` heredocs)
    /// so documentation strings mentioning `curl | sh` or `xmrig` do not trigger false-positive shell execution alerts.
    public static func stripTextFlagPayloads(from commandLine: String) -> String {
        var text = commandLine

        // 0. Remove `$(cat <<'EOF' ... EOF)` text substitutions (e.g. `gh release create --notes "$(cat <<'EOF' ... EOF)"`)
        //    which often contain nested double quotes and security terms like "xmrig" or "--donate-level".
        //    Note: does NOT strip `bash <<EOF` / `sh <<EOF` executable heredocs!
        let catHeredocPatterns = [
            #""\$\(\s*cat\s+<<-?\s*['"]?([a-z0-9_]+)['"]?[\s\S]*?(?:\n|\\012)\1\s*\)""#,
            #"\$\(\s*cat\s+<<-?\s*['"]?([a-z0-9_]+)['"]?[\s\S]*?(?:\n|\\012)\1\s*\)"#
        ]
        for pattern in catHeredocPatterns {
            if let regex = try? NSRegularExpression(pattern: pattern, options: [.caseInsensitive]) {
                let range = NSRange(text.startIndex..<text.endIndex, in: text)
                text = regex.stringByReplacingMatches(in: text, options: [], range: range, withTemplate: " ")
            }
        }

        // 1. Remove quoted values for text flags: -m "...", --notes "...", --body '...', --comment "...", --title "..."
        let quotedFlagPatterns = [
            #"(?:^|\s)(?:--notes|--body|--comment|--message|--title|--description|-m)(?:=|\s+)"[^"]*""#,
            #"(?:^|\s)(?:--notes|--body|--comment|--message|--title|--description|-m)(?:=|\s+)'[^']*'"#
        ]
        for pattern in quotedFlagPatterns {
            if let regex = try? NSRegularExpression(pattern: pattern, options: [.caseInsensitive, .dotMatchesLineSeparators]) {
                let range = NSRange(text.startIndex..<text.endIndex, in: text)
                text = regex.stringByReplacingMatches(in: text, options: [], range: range, withTemplate: " ")
            }
        }

        // 2. Remove unquoted `--notes ...` / `--body ...` / `--comment ...` payloads (e.g. ps flattened argv for `gh release create --notes ## ...`)
        //    stopping cleanly before real shell chain operators (`&&`, `||`, `;`) so chained commands are still inspected!
        let unquotedFlagPattern = #"(?:^|\s)(?:--notes|--body|--comment|--message)(?:=|\s+)(?:(?!(?:&&|\|\||;)).)*"#
        if let regex = try? NSRegularExpression(pattern: unquotedFlagPattern, options: [.caseInsensitive, .dotMatchesLineSeparators]) {
            let range = NSRange(text.startIndex..<text.endIndex, in: text)
            text = regex.stringByReplacingMatches(in: text, options: [], range: range, withTemplate: " ")
        }

        return text
    }

    public static func evaluateProcessRisk(
        name: String,
        execPath: String,
        commandLine: String,
        cpuPercent: Double,
        hasQuarantine: Bool? = nil,
        hasExternalNetwork: Bool = false,
        trustedProcesses: Set<String> = [],
        remoteRules: RemoteSecurityRules? = nil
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

        let effectiveNonShellCLIs = Self.builtInNonShellTextCLIs.union(
            (remoteRules?.nonShellTextCLIs ?? []).map { $0.lowercased() }
        )
        let isNonShellTextCLI = effectiveNonShellCLIs.contains(lowerName)
        let sanitizedArgs = isNonShellTextCLI ? "" : stripTextFlagPayloads(from: lowerArgs)

        // Reverse shell signatures (checked against sanitized command line for non-text CLIs)
        if !isNonShellTextCLI && (
            sanitizedArgs.contains("/dev/tcp/") ||
            sanitizedArgs.contains("nc -e") ||
            sanitizedArgs.contains("ncat -e") ||
            (sanitizedArgs.contains("mkfifo") && (sanitizedArgs.contains("nc ") || sanitizedArgs.contains("/bin/sh"))) ||
            (sanitizedArgs.contains("socket") && sanitizedArgs.contains("dup2") && sanitizedArgs.contains("/bin/sh"))
        ) {
            elevate(.critical, reason: "활성 리버스 셸(원격 해킹 셸) 명령 패턴 탐지")
        }

        // Download-and-execute one-liner (context-aware: ignores non-shell CLIs, --notes/--body/-m text, & official trusted installers)
        let hasDownloadAndPipe = !isNonShellTextCLI &&
            (sanitizedArgs.contains("curl ") || sanitizedArgs.contains("wget ")) &&
            (sanitizedArgs.contains("| sh") || sanitizedArgs.contains("| bash") || sanitizedArgs.contains("| zsh") ||
             sanitizedArgs.contains("|sh") || sanitizedArgs.contains("|bash") || sanitizedArgs.contains("|zsh"))
        if hasDownloadAndPipe {
            let extraHosts = remoteRules?.trustedInstallerHosts ?? []
            if !ClipboardGuardService.isTrustedInstallCommand(sanitizedArgs, extraHosts: extraHosts) {
                elevate(.high, reason: "원격 스크립트 다운로드 후 즉시 실행 감지")
            }
        }

        // Crypto-miner indicators
        let minerIndicators = ["xmrig", "minerd", "cpuminer", "ethminer", "stratum+tcp://", "stratum+ssl://", "--donate-level"]
        if !isNonShellTextCLI && minerIndicators.contains(where: { sanitizedArgs.contains($0) || lowerName.contains($0) }) {
            elevate(.critical, reason: "암호화폐 무단 채굴기(Cryptominer) 시그니처 탐지")
        }

        // Credential / Keychain / Notes / TCC harvesting (AMOS v2, Banshee, Odyssey, Cuckoo)
        if !isNonShellTextCLI && (
            sanitizedArgs.contains("security dump-keychain") ||
            sanitizedArgs.contains("chrome safe storage") ||
            sanitizedArgs.contains("notestore.sqlite") ||
            sanitizedArgs.contains("tccutil reset") ||
            (sanitizedArgs.contains("osascript") && sanitizedArgs.contains("display dialog") && sanitizedArgs.contains("password"))
        ) {
            elevate(.high, reason: "키체인·브라우저 저장소·Apple 메모 또는 TCC 권한 탈취 시도 의심")
        }

        // DYLD_INSERT_LIBRARIES injection from temp/shared
        if !isNonShellTextCLI && sanitizedArgs.contains("dyld_insert_libraries=") &&
            (sanitizedArgs.contains("/tmp/") || sanitizedArgs.contains("/users/shared/")) {
            elevate(.critical, reason: "임시 경로 악성 라이브러리 강제 주입(DYLD_INSERT_LIBRARIES) 탐지")
        }

        // User-trusted process bypasses lower-severity warnings unless critical malware is present
        let isUserTrusted = trustedProcesses.contains(name) ||
            (remoteRules?.trustedProcessNames.contains(name) == true)
        if isUserTrusted && severity < .critical {
            return (.info, [])
        }

        // Execution from /tmp or /Users/Shared with com.apple.quarantine & external-network correlation
        if lowerPath.hasPrefix("/tmp/") || lowerPath.hasPrefix("/private/tmp/") || lowerPath.hasPrefix("/var/tmp/") || lowerPath.hasPrefix("/users/shared/") {
            if hasQuarantine == true {
                elevate(.critical, reason: "인터넷 다운로드(Quarantine) 출처 바이너리가 임시/공용 디렉터리(\(execPath))에서 실행 중")
            } else if hasExternalNetwork {
                elevate(.high, reason: "임시/공용 디렉터리(\(execPath)) 바이너리가 외부 네트워크 통신 중")
            } else if hasQuarantine == false {
                elevate(.low, reason: "임시 디렉터리 로컬 바이너리 실행 중 (인터넷 출처·외부 통신 없음)")
            } else {
                elevate(cpuPercent > 50 ? .high : .medium, reason: "임시/공용 디렉터리(\(execPath))에서 바이너리 실행 중")
            }
        }

        return (severity, reasons)
    }
}

import Foundation

/// Manages optional external security engines (ClamAV + freshclam, YARA rules engine)
/// and provides a built-in macOS YARA ruleset plus native Mach-O string scanning fallback.
public final class ExternalEnginesService: @unchecked Sendable {
    public static let defaultRemoteYaraURL = URL(string: "https://raw.githubusercontent.com/wingcawol/macshield/main/rules/macos_threats.yar")!

    public let rulesDirectory: URL
    public let defaultYaraRuleURL: URL
    private let yaraMetaURL: URL

    public init(storageDirectory: URL? = nil) {
        let base = storageDirectory ?? FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent(".macshield")
        self.rulesDirectory = base.appendingPathComponent("rules")
        self.defaultYaraRuleURL = rulesDirectory.appendingPathComponent("macshield_macos.yar")
        self.yaraMetaURL = base.appendingPathComponent("remote_yara_meta.json")
        ensureDefaultYaraRules()
    }

    public func lastRemoteYaraSyncDate() -> Date? {
        guard let data = try? Data(contentsOf: yaraMetaURL),
              let date = try? JSONDecoder().decode(Date.self, from: data) else {
            return nil
        }
        return date
    }

    /// Validates downloaded YARA rules text before overwriting local ruleset.
    public static func validateYaraRulesText(_ text: String) -> Bool {
        let trimmed = text.trimmingCharacters(in: .whitespacesAndNewlines)
        guard trimmed.count >= 64, trimmed.utf8.count <= 512 * 1024 else { return false }
        guard trimmed.contains("rule "), trimmed.contains("condition:") else { return false }
        let openBraces = trimmed.filter { $0 == "{" }.count
        let closeBraces = trimmed.filter { $0 == "}" }.count
        return openBraces > 0 && openBraces == closeBraces
    }

    /// Syncs the curated macOS YARA ruleset (`rules/macos_threats.yar`) from GitHub so new malware signatures
    /// propagate every 6 hours without requiring a full DMG rebuild.
    public func syncRemoteYaraRules(from url: URL = defaultRemoteYaraURL) async -> (Bool, String) {
        let config = URLSessionConfiguration.ephemeral
        config.timeoutIntervalForRequest = 12
        config.timeoutIntervalForResource = 20
        let session = URLSession(configuration: config)

        var req = URLRequest(url: url)
        req.setValue("MacShield-YaraSync/1.0", forHTTPHeaderField: "User-Agent")
        req.cachePolicy = .reloadIgnoringLocalCacheData

        do {
            let (data, response) = try await session.data(for: req)
            if let http = response as? HTTPURLResponse, !(200...299).contains(http.statusCode) {
                return (false, "원격 YARA 룰 조회 실패 (HTTP \(http.statusCode))")
            }
            guard let text = String(data: data, encoding: .utf8), Self.validateYaraRulesText(text) else {
                return (false, "원격 YARA 룰 구문 검증 실패")
            }
            try FileManager.default.createDirectory(at: rulesDirectory, withIntermediateDirectories: true)
            try text.write(to: defaultYaraRuleURL, atomically: true, encoding: .utf8)
            let now = Date()
            if let meta = try? JSONEncoder().encode(now) {
                try? meta.write(to: yaraMetaURL, options: .atomic)
            }
            let ruleCount = text.components(separatedBy: "\n").filter { $0.trimmingCharacters(in: .whitespaces).hasPrefix("rule ") }.count
            return (true, "원격 YARA 룰(\(ruleCount)개 규칙) 동기화 완료")
        } catch {
            return (false, "원격 YARA 룰 동기화 실패: \(error.localizedDescription)")
        }
    }

    // MARK: - Discovery & Status

    public func detectStatus() -> ExternalEnginesStatus {
        let brew = firstExecutable(["/opt/homebrew/bin/brew", "/usr/local/bin/brew"])
        let clamscan = firstExecutable(["/opt/homebrew/bin/clamscan", "/usr/local/bin/clamscan", "/usr/bin/clamscan"])
        let freshclam = firstExecutable(["/opt/homebrew/bin/freshclam", "/usr/local/bin/freshclam", "/usr/bin/freshclam"])
        let yara = firstExecutable(["/opt/homebrew/bin/yara", "/usr/local/bin/yara", "/usr/bin/yara"])

        let dbDate = detectClamAVDatabaseDate()
        let ruleCount = listYaraRuleFiles().count

        return ExternalEnginesStatus(
            brewPath: brew,
            clamscanPath: clamscan,
            freshclamPath: freshclam,
            clamAVDatabaseDate: dbDate,
            yaraPath: yara,
            yaraRuleFileCount: ruleCount
        )
    }

    public func listYaraRuleFiles() -> [URL] {
        guard let items = try? FileManager.default.contentsOfDirectory(
            at: rulesDirectory,
            includingPropertiesForKeys: nil,
            options: [.skipsHiddenFiles]
        ) else { return [] }
        return items.filter { $0.pathExtension.lowercased() == "yar" || $0.pathExtension.lowercased() == "yara" }
    }

    private func firstExecutable(_ candidates: [String]) -> String? {
        candidates.first { FileManager.default.isExecutableFile(atPath: $0) }
    }

    private func detectClamAVDatabaseDate() -> Date? {
        let dirs = [
            "/opt/homebrew/var/lib/clamav",
            "/usr/local/var/lib/clamav",
            "/var/lib/clamav"
        ]
        var newest: Date?
        for dir in dirs {
            guard let files = try? FileManager.default.contentsOfDirectory(atPath: dir) else { continue }
            for file in files where file.hasSuffix(".cvd") || file.hasSuffix(".cld") {
                let path = "\(dir)/\(file)"
                if let attrs = try? FileManager.default.attributesOfItem(atPath: path),
                   let modDate = attrs[.modificationDate] as? Date {
                    if newest == nil || modDate > newest! {
                        newest = modDate
                    }
                }
            }
        }
        return newest
    }

    // MARK: - ClamAV Install & DB Update

    public func installAndSetupClamAV(onStatus: @escaping @Sendable (String) -> Void) async -> (Bool, String) {
        let status = detectStatus()
        guard let brew = status.brewPath else {
            return (false, "Homebrew가 설치되어 있지 않습니다. https://brew.sh 에서 Homebrew를 먼저 설치하세요.")
        }

        if status.clamscanPath == nil {
            onStatus("Homebrew로 ClamAV 패키지 설치 중 (1~2분 소요)...")
            let installRes = await CommandRunner.run(brew, arguments: ["install", "clamav"], timeout: 300.0)
            guard installRes.succeeded else {
                return (false, "ClamAV 설치 실패: \(installRes.stderr.prefix(240))")
            }
        }

        onStatus("freshclam 설정 파일 구성 중...")
        let brewPrefix = brew.hasPrefix("/opt/homebrew") ? "/opt/homebrew" : "/usr/local"
        let confDir = "\(brewPrefix)/etc/clamav"
        let sampleConf = "\(confDir)/freshclam.conf.sample"
        let activeConf = "\(confDir)/freshclam.conf"

        if !FileManager.default.fileExists(atPath: activeConf),
           FileManager.default.fileExists(atPath: sampleConf),
           let sampleText = try? String(contentsOfFile: sampleConf, encoding: .utf8) {
            let fixed = sampleText.replacingOccurrences(of: "\nExample\n", with: "\n#Example\n")
                .replacingOccurrences(of: "\r\nExample\r\n", with: "\r\n#Example\r\n")
            try? fixed.write(toFile: activeConf, atomically: true, encoding: .utf8)
        }

        return await updateClamAVDatabase(onStatus: onStatus)
    }

    public func updateClamAVDatabase(onStatus: @escaping @Sendable (String) -> Void) async -> (Bool, String) {
        let status = detectStatus()
        guard let freshclam = status.freshclamPath else {
            return (false, "freshclam 실행 파일을 찾을 수 없습니다. ClamAV를 먼저 설치하세요.")
        }

        onStatus("ClamAV 최신 바이러스 시그니처 DB 다운로드 중 (freshclam)...")
        let res = await CommandRunner.run(freshclam, arguments: [], timeout: 240.0)
        if res.succeeded || res.stdout.localizedCaseInsensitiveContains("up-to-date") || res.stdout.localizedCaseInsensitiveContains("updated") {
            return (true, "ClamAV 바이러스 시그니처 DB가 최신 상태로 업데이트되었습니다.")
        }
        let errDetail = res.stderr.isEmpty ? res.stdout : res.stderr
        return (false, "freshclam 업데이트 실패: \(errDetail.prefix(240))")
    }

    // MARK: - YARA Install & Execution

    public func installYara(onStatus: @escaping @Sendable (String) -> Void) async -> (Bool, String) {
        let status = detectStatus()
        guard let brew = status.brewPath else {
            return (false, "Homebrew가 설치되어 있지 않습니다. https://brew.sh 에서 Homebrew를 먼저 설치하세요.")
        }
        onStatus("Homebrew로 YARA 룰 엔진 설치 중...")
        let res = await CommandRunner.run(brew, arguments: ["install", "yara"], timeout: 240.0)
        if res.succeeded {
            ensureDefaultYaraRules()
            return (true, "YARA 룰 엔진 설치 완료! 기본 macOS 악성코드 YARA 룰이 자동 활성화되었습니다.")
        }
        return (false, "YARA 설치 실패: \(res.stderr.prefix(240))")
    }

    public func ensureDefaultYaraRules() {
        try? FileManager.default.createDirectory(at: rulesDirectory, withIntermediateDirectories: true)
        let existing = (try? String(contentsOf: defaultYaraRuleURL, encoding: .utf8)) ?? ""
        // Automatically upgrade local YARA ruleset to v3.2 (fixes ClickFix minified JS & Python stdlib false positives)
        if !existing.contains("MacShield-Ruleset-v3.2") {
            try? Self.builtInMacOSYaraRules.write(to: defaultYaraRuleURL, atomically: true, encoding: .utf8)
        }
    }

    public func runYaraScan(
        paths: [URL],
        sha256Provider: (URL) -> String
    ) async -> [MalwareFinding] {
        let status = detectStatus()
        guard let yaraPath = status.yaraPath else { return [] }
        let ruleFiles = listYaraRuleFiles()
        guard !ruleFiles.isEmpty, !paths.isEmpty else { return [] }

        var findings: [MalwareFinding] = []
        var seenPairs: Set<String> = []

        for ruleFile in ruleFiles {
            if Task.isCancelled { break }
            // -N (--no-follow-symlinks) prevents infinite symlink loops (e.g. mise/trusted-configs -> $HOME)
            // -z 52428800 (--skip-larger=50MB) prevents scanning multi-GB VM disks and Docker .tar archives
            var args = ["-r", "-N", "-z", "52428800", "-s", ruleFile.path]
            args.append(contentsOf: paths.map(\.path))
            let res = await CommandRunner.run(yaraPath, arguments: args, timeout: 120.0)
            let parsed = Self.parseYaraOutput(res.stdout)
            for hit in parsed {
                let pairKey = "\(hit.ruleName)|\(hit.filePath)"
                guard seenPairs.insert(pairKey).inserted else { continue }
                let fileURL = URL(fileURLWithPath: hit.filePath)
                let sha = sha256Provider(fileURL)
                findings.append(MalwareFinding(
                    filePath: hit.filePath,
                    sha256: sha,
                    threatName: "YARA.\(hit.ruleName)",
                    engine: .yara,
                    severity: .critical,
                    reason: "YARA 룰(\(hit.ruleName))에 일치하는 악성 패턴이 탐지되었습니다."
                ))
            }
        }
        return findings
    }

    public struct YaraHit: Sendable, Equatable {
        public let ruleName: String
        public let filePath: String
    }

    public static func parseYaraOutput(_ output: String) -> [YaraHit] {
        var hits: [YaraHit] = []
        for rawLine in output.components(separatedBy: .newlines) {
            let line = rawLine.trimmingCharacters(in: .whitespacesAndNewlines)
            // Skip `-s` matched string detail lines like `0x1a2:$s1: ...`
            if line.isEmpty || line.hasPrefix("0x") { continue }
            let parts = line.split(maxSplits: 1, whereSeparator: { $0 == " " || $0 == "\t" })
            guard parts.count == 2 else { continue }
            let rule = String(parts[0])
            let path = String(parts[1]).trimmingCharacters(in: .whitespaces)
            if path.hasPrefix("/") {
                hits.append(YaraHit(ruleName: rule, filePath: path))
            }
        }
        return hits
    }

    /// Native fallback Mach-O binary string analyzer that catches compiled macOS infostealers,
    /// cryptominers, and keyloggers even when the `yara` CLI is not yet installed.
    public static func inspectMachOBinaryStrings(data: Data) -> (threatName: String, severity: ThreatSeverity, reason: String)? {
        // Limit inspection to first 4 MB to stay fast
        let slice = data.prefix(4 * 1024 * 1024)
        // Extract ASCII printable text losslessly for substring matching
        let ascii = String(decoding: slice.map { ($0 >= 0x20 && $0 <= 0x7E) ? $0 : 0x20 }, as: UTF8.self)
        let lower = ascii.lowercased()

        // 1. Compiled macOS Infostealer (AMOS v2 / Banshee / Odyssey / Poseidon / Cuckoo pattern)
        let walletMarkers = ["metamask", "exodus", "electrum", "coinomi", "binance", "phantom", "tronlink", "ledger live"]
        let walletHits = walletMarkers.filter { lower.contains($0) }.count
        let hasBrowserOrKeychain = lower.contains("login data") || lower.contains("keychain") || lower.contains("cookies.binarycookies") || lower.contains("chrome safe storage")
        let hasNotesOrSafari = lower.contains("notestore.sqlite") || lower.contains("local extension settings")
        let hasCredPhish = lower.contains("osascript") && lower.contains("display dialog") && lower.contains("password")
        if (walletHits >= 2 && hasBrowserOrKeychain) || (hasBrowserOrKeychain && hasNotesOrSafari && lower.contains("curl")) {
            return (
                "Stealer.MacOS.MachOInfoStealer",
                .critical,
                "컴파일된 Mach-O 바이너리 내부에서 암호화폐 지갑·브라우저·키체인·Apple 메모 탈취 시그니처(AMOS/Banshee류)가 발견되었습니다."
            )
        }
        if hasCredPhish && hasBrowserOrKeychain {
            return (
                "Stealer.MacOS.MachOCredHarvester",
                .critical,
                "Mach-O 실행 파일에 비밀번호 입력 위장 및 키체인/브라우저 정보 수집 코드가 포함되어 있습니다."
            )
        }

        // 2. Compiled Cryptominer binary
        if (lower.contains("stratum+tcp://") || lower.contains("stratum+ssl://")) &&
            (lower.contains("randomx") || lower.contains("xmrig") || lower.contains("cryptonight")) {
            return (
                "CoinMiner.MacOS.MachOMiner",
                .critical,
                "컴파일된 암호화폐 무단 채굴 바이너리(Stratum/RandomX) 시그니처가 탐지되었습니다."
            )
        }

        // 3. Keylogger + remote exfiltration indicator
        if lower.contains("cgeventtapcreate") &&
            (lower.contains("kcgeventkeydown") || lower.contains("cgeventkeyboardgetunicodestring")) &&
            (lower.contains("curl ") || lower.contains("telegram.org/bot") || lower.contains("discord.com/api/webhooks")) {
            return (
                "Spyware.MacOS.Keylogger",
                .critical,
                "키보드 입력 후킹(CGEventTap)과 외부 웹훅/봇 전송 시그니처가 결합된 키로거 의심 바이너리입니다."
            )
        }

        return nil
    }

    // MARK: - Curated Built-in macOS YARA Ruleset

    public static let builtInMacOSYaraRules = """
    /*
     * MacShield Curated macOS YARA Ruleset (MacShield-Ruleset-v3.2)
     * Covers AMOS v2, Banshee, Odyssey, Cuckoo, Reverse Shells, Cryptominers, Keyloggers, Ransomware.
     * Drop additional .yar/.yara files into ~/.macshield/rules/ to extend detection.
     */

    rule MacOS_Infostealer_AMOS_Banshee_Odyssey {
        meta:
            description = "Detects AMOS/Banshee/Odyssey macOS infostealers targeting Keychain, Chrome Safe Storage, Apple Notes, and wallets"
            severity = "critical"
        strings:
            $osascript = "osascript" ascii nocase
            $dialog = "display dialog" ascii nocase
            $hidden = "hidden answer" ascii nocase
            $keychain = "Keychain" ascii nocase
            $chrome_safe = "Chrome Safe Storage" ascii nocase
            $notes_db = "NoteStore.sqlite" ascii nocase
            $login_data = "Login Data" ascii nocase
            $w1 = "MetaMask" ascii nocase
            $w2 = "Exodus" ascii nocase
            $w3 = "Electrum" ascii nocase
            $w4 = "Phantom" ascii nocase
            $w5 = "Ledger Live" ascii nocase
        condition:
            ($osascript and $dialog and $hidden and ($keychain or $login_data or $chrome_safe)) or
            (2 of ($w*) and ($login_data or $chrome_safe) and ($keychain or $notes_db))
    }

    rule MacOS_Stealer_Archive_Exfil {
        meta:
            description = "Detects archive-and-exfiltrate scripts staging user data via zip/ditto and curl -F / Telegram"
            severity = "critical"
        strings:
            $arch1 = "ditto -c -k" ascii
            $arch2 = "zip -r" ascii
            $ex1 = "curl -F" ascii
            $ex2 = "api.telegram.org/bot" ascii nocase
            $ex3 = "discord.com/api/webhooks" ascii nocase
            $t1 = "NoteStore.sqlite" ascii nocase
            $t2 = "Login Data" ascii nocase
            $t3 = "keychain-db" ascii nocase
        condition:
            any of ($arch*) and any of ($ex*) and any of ($t*)
    }

    rule MacOS_ReverseShell_Payload {
        meta:
            description = "Detects interactive reverse shell payloads targeting macOS"
            severity = "critical"
        strings:
            $devtcp = "/dev/tcp/" ascii
            $bashi = "bash -i >&" ascii
            $mkfifo = "mkfifo /tmp/" ascii
            $pipe_sh = "| /bin/sh" ascii
            $pipe_bash = "| /bin/bash" ascii
            $pipe_nc = "| nc " ascii
            $nc_e = "nc -e /bin/" ascii
            $py_sock = "socket.socket" ascii
            $py_dup = "os.dup2" ascii
            $sh = "/bin/sh" ascii
        condition:
            $devtcp or $bashi or $nc_e or ($mkfifo and ($pipe_sh or $pipe_bash or $pipe_nc)) or ($py_sock and $py_dup and $sh)
    }

    rule MacOS_Cryptominer_Payload {
        meta:
            description = "Detects unauthorized macOS cryptominer binaries and configs"
            severity = "critical"
        strings:
            $s1 = "stratum+tcp://" ascii nocase
            $s2 = "stratum+ssl://" ascii nocase
            $m1 = "xmrig" ascii nocase
            $m2 = "randomx" ascii nocase
            $m3 = "cryptonight" ascii nocase
            $m4 = "--donate-level" ascii nocase
        condition:
            any of ($s*) and any of ($m*)
    }

    rule MacOS_Keylogger_Webhook_Spyware {
        meta:
            description = "Detects macOS CGEventTap keyloggers exfiltrating to Discord/Telegram webhooks"
            severity = "critical"
        strings:
            $tap = "CGEventTapCreate" ascii
            $hook1 = "kCGEventKeyDown" ascii
            $hook2 = "CGEventKeyboardGetUnicodeString" ascii
            $ex1 = "discord.com/api/webhooks" ascii nocase
            $ex2 = "api.telegram.org/bot" ascii nocase
        condition:
            $tap and any of ($hook*) and any of ($ex*)
    }

    rule MacOS_Quarantine_Bypass_Dropper {
        meta:
            description = "Detects scripts stripping com.apple.quarantine and executing remote payloads"
            severity = "high"
        strings:
            $q1 = "xattr -d com.apple.quarantine" ascii
            $q2 = "xattr -cr" ascii
            $dl1 = "curl " ascii
            $dl2 = "wget " ascii
            $exec1 = "chmod +x" ascii
            $exec2 = "LaunchAgents" ascii
        condition:
            any of ($q*) and any of ($dl*) and any of ($exec*)
    }

    rule MacOS_Ransomware_Mass_Encrypt_Script {
        meta:
            description = "Detects suspicious mass encryption scripts targeting user documents"
            severity = "critical"
        strings:
            $enc1 = "openssl enc -aes-256" ascii
            $enc2 = "gpg --symmetric" ascii
            $lock = "chflags uchg" ascii
            $ransom1 = "README_DECRYPT" ascii nocase
            $ransom2 = "YOUR FILES HAVE BEEN ENCRYPTED" ascii nocase
        condition:
            (any of ($enc*) and $lock) or any of ($ransom*)
    }
    """
}

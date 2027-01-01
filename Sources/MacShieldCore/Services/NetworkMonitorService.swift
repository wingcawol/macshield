import Foundation
import Darwin

public final class NetworkMonitorService: Sendable {
    public static let suspiciousPorts: Set<String> = [
        "4444", "4445", "1337", "31337", "5555", "6666", "6667",
        "6697", "9001", "12345", "2323", "23", "3389"
    ]

    public static let sensitiveListenPorts: Set<String> = [
        "22", "23", "445", "548", "3389", "5900", "6379", "27017", "3306", "5432"
    ]

    public static let shellAndScriptingBinaries: Set<String> = [
        "sh", "bash", "zsh", "dash", "ksh", "csh", "tcsh",
        "nc", "ncat", "netcat", "socat", "telnet",
        "osascript", "perl", "ruby"
    ]

    public static let riskyTempPrefixes: [String] = [
        "/tmp/", "/private/tmp/", "/var/tmp/", "/private/var/tmp/", "/Users/Shared/"
    ]

    private let blockedIPsFileURL: URL

    public init(storageDirectory: URL? = nil) {
        let baseDir = storageDirectory ?? FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent(".macshield")
        try? FileManager.default.createDirectory(at: baseDir, withIntermediateDirectories: true)
        self.blockedIPsFileURL = baseDir.appendingPathComponent("blocked_ips.json")
    }

    // MARK: - Live Socket Scanning

    public func scanConnections(
        trustedProcesses: Set<String> = [],
        trustedIPs: Set<String> = [],
        threatIntel: ThreatIntelService? = nil,
        remoteRules: RemoteSecurityRules? = nil
    ) async -> [NetworkConnection] {
        // High-speed native Darwin libproc socket scan (zero lsof fork/exec overhead),
        // with automatic fallback to lsof if native returns empty.
        var parsedRows = await Task.detached(priority: .userInitiated) {
            NativeSocketScanner.listAllSockets()
        }.value

        if parsedRows.isEmpty {
            let result = await CommandRunner.run("/usr/sbin/lsof", arguments: ["-nP", "-iTCP", "-iUDP"], timeout: 10.0)
            guard !result.stdout.isEmpty else { return [] }
            parsedRows = Self.parseLsofOutput(result.stdout)
        }
        var connections: [NetworkConnection] = []
        connections.reserveCapacity(parsedRows.count)

        var seenIDs: Set<String> = []

        for row in parsedRows {
            let uniqueKey = "\(row.pid)-\(row.proto)-\(row.localAddress):\(row.localPort)->\(row.remoteAddress):\(row.remotePort)-\(row.state)"
            guard seenIDs.insert(uniqueKey).inserted else { continue }

            let execPath = CommandRunner.processPath(for: row.pid)
            // lsof truncates process names to 9 chars (e.g. "Google Chrome" -> "Google"); use full binary name when available.
            let displayName: String
            if !execPath.isEmpty {
                let baseName = URL(fileURLWithPath: execPath).lastPathComponent
                displayName = baseName.isEmpty ? row.processName : baseName
            } else {
                displayName = row.processName
            }
            let isListening = row.state.uppercased() == "LISTEN"
            let isExternal = !isListening && Self.isPublicIP(row.remoteAddress)

            // Only run codesign on external connections or listening sockets to keep polling super fast
            let signInfo: (CodeSignStatus, String)
            if (isExternal || isListening) && !execPath.isEmpty {
                signInfo = await CodeSignVerifier.shared.verify(path: execPath)
            } else {
                signInfo = (.unknown, "")
            }

            let threatIntelMatch = isExternal ? threatIntel?.matchIPDetailed(row.remoteAddress) : nil

            let (risk, reasons) = Self.assessRisk(
                processName: displayName,
                processPath: execPath,
                localAddress: row.localAddress,
                localPort: row.localPort,
                remoteAddress: row.remoteAddress,
                remotePort: row.remotePort,
                state: row.state,
                isExternal: isExternal,
                isListening: isListening,
                codeSignStatus: signInfo.0,
                signingAuthority: signInfo.1,
                trustedProcesses: trustedProcesses,
                trustedIPs: trustedIPs,
                threatIntelHit: threatIntelMatch?.description,
                threatIntelHighConfidence: threatIntelMatch?.isHighConfidenceC2 ?? true,
                remoteRules: remoteRules
            )

            let remoteHost = isExternal ? ReverseDNSService.shared.cachedHostnameOrSchedule(for: row.remoteAddress) : ""

            connections.append(NetworkConnection(
                id: uniqueKey,
                pid: row.pid,
                processName: displayName,
                processPath: execPath,
                user: row.user,
                proto: row.proto,
                localAddress: row.localAddress,
                localPort: row.localPort,
                remoteAddress: row.remoteAddress,
                remotePort: row.remotePort,
                remoteHostname: remoteHost,
                state: row.state,
                isExternal: isExternal,
                isListening: isListening,
                codeSignStatus: signInfo.0,
                signingAuthority: signInfo.1,
                riskLevel: risk,
                riskReasons: reasons
            ))
        }

        return connections.sorted { lhs, rhs in
            if lhs.riskLevel != rhs.riskLevel {
                return lhs.riskLevel > rhs.riskLevel
            }
            if lhs.isExternal != rhs.isExternal {
                return lhs.isExternal && !rhs.isExternal
            }
            return lhs.processName.localizedCaseInsensitiveCompare(rhs.processName) == .orderedAscending
        }
    }

    // MARK: - lsof Parser (Testable)

    public struct RawLsofRow: Sendable {
        public let processName: String
        public let pid: Int32
        public let user: String
        public let proto: String
        public let localAddress: String
        public let localPort: String
        public let remoteAddress: String
        public let remotePort: String
        public let state: String
    }

    public static func parseLsofOutput(_ output: String) -> [RawLsofRow] {
        var rows: [RawLsofRow] = []
        let lines = output.split(separator: "\n", omittingEmptySubsequences: true)
        guard lines.count > 1 else { return [] }

        for line in lines.dropFirst() {
            let parts = line.split(whereSeparator: { $0 == " " || $0 == "\t" })
            guard parts.count >= 9 else { continue }

            let command = String(parts[0]).replacingOccurrences(of: "\\x20", with: " ")
            guard let pid = Int32(parts[1]) else { continue }
            let user = String(parts[2])
            let proto = String(parts[7])
            let nameField = parts[8...].joined(separator: " ")

            var endpointString = nameField
            var state = proto == "UDP" ? "UDP" : ""

            if let openParen = nameField.lastIndex(of: "("),
               let closeParen = nameField.lastIndex(of: ")"),
               openParen < closeParen {
                state = String(nameField[nameField.index(after: openParen)..<closeParen])
                endpointString = String(nameField[..<openParen]).trimmingCharacters(in: .whitespaces)
            }

            let localPart: String
            let remotePart: String
            if let arrowRange = endpointString.range(of: "->") {
                localPart = String(endpointString[..<arrowRange.lowerBound])
                remotePart = String(endpointString[arrowRange.upperBound...])
            } else {
                localPart = endpointString
                remotePart = ""
            }

            let (localAddr, localPort) = splitHostAndPort(localPart)
            let (remoteAddr, remotePort) = splitHostAndPort(remotePart)

            rows.append(RawLsofRow(
                processName: command,
                pid: pid,
                user: user,
                proto: proto,
                localAddress: localAddr,
                localPort: localPort,
                remoteAddress: remoteAddr,
                remotePort: remotePort,
                state: state
            ))
        }
        return rows
    }

    public static func splitHostAndPort(_ endpoint: String) -> (String, String) {
        let trimmed = endpoint.trimmingCharacters(in: .whitespaces)
        guard !trimmed.isEmpty else { return ("", "") }

        // IPv6 format: [2606:4700::1]:443
        if trimmed.hasPrefix("["), let closing = trimmed.firstIndex(of: "]") {
            let host = String(trimmed[trimmed.index(after: trimmed.startIndex)..<closing])
            let remainder = trimmed[trimmed.index(after: closing)...]
            if remainder.hasPrefix(":") {
                return (host, String(remainder.dropFirst()))
            }
            return (host, "")
        }

        if let colon = trimmed.lastIndex(of: ":") {
            let host = String(trimmed[..<colon])
            let port = String(trimmed[trimmed.index(after: colon)...])
            return (host, port)
        }
        return (trimmed, "")
    }

    public static func isPublicIP(_ address: String) -> Bool {
        let ip = address.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !ip.isEmpty, ip != "*", ip != "0.0.0.0", ip != "::", ip != "::1" else {
            return false
        }

        // IPv4 private / loopback / link-local / CGNAT
        if ip.contains(".") && !ip.contains(":") {
            let octets = ip.split(separator: ".").compactMap { Int($0) }
            guard octets.count == 4 else { return false }
            let a = octets[0], b = octets[1]
            if a == 127 || a == 10 || a == 0 { return false }
            if a == 192 && b == 168 { return false }
            if a == 172 && (16...31).contains(b) { return false }
            if a == 169 && b == 254 { return false }
            if a == 100 && (64...127).contains(b) { return false }
            if a >= 224 { return false } // multicast / reserved
            return true
        }

        // IPv6 local ranges
        let lower = ip.lowercased()
        if lower.hasPrefix("fe80:") || lower.hasPrefix("fc") || lower.hasPrefix("fd") || lower.hasPrefix("ff") {
            return false
        }
        if lower.contains(":") {
            return true
        }
        return false
    }

    public static let wellKnownTrustedVendors: [String] = [
        "Apple", "Software Signing", "Google LLC", "Microsoft Corporation",
        "Anthropic", "OpenAI", "JetBrains", "Slack Technologies", "Zoom Video",
        "Mozilla Corporation", "Docker Inc", "GitHub", "Homebrew",
        "1Password", "AgileBits", "Dropbox", "Spotify", "Discord"
    ]

    public static func isRecognizedVendor(_ authority: String, extraVendors: [String] = []) -> Bool {
        guard !authority.isEmpty else { return false }
        if wellKnownTrustedVendors.contains(where: { authority.localizedCaseInsensitiveContains($0) }) {
            return true
        }
        return extraVendors.contains(where: { authority.localizedCaseInsensitiveContains($0) })
    }

    public static let standardWebAndMailPorts: Set<String> = [
        "80", "443", "587", "993", "5228", "53"
    ]

    public static func assessRisk(
        processName: String,
        processPath: String,
        localAddress: String,
        localPort: String,
        remoteAddress: String,
        remotePort: String,
        state: String,
        isExternal: Bool,
        isListening: Bool,
        codeSignStatus: CodeSignStatus,
        signingAuthority: String = "",
        trustedProcesses: Set<String> = [],
        trustedIPs: Set<String> = [],
        threatIntelHit: String? = nil,
        threatIntelHighConfidence: Bool = true,
        remoteRules: RemoteSecurityRules? = nil
    ) -> (ThreatSeverity, [String]) {
        if trustedProcesses.contains(processName) ||
            (remoteRules?.trustedProcessNames.contains(processName) == true) ||
            (!remoteAddress.isEmpty && trustedIPs.contains(remoteAddress)) {
            return (.info, ["사용자/규칙 신뢰 목록에 등록됨"])
        }

        var severity: ThreatSeverity = .info
        var reasons: [String] = []

        func elevate(_ candidate: ThreatSeverity, reason: String) {
            if candidate > severity {
                severity = candidate
            }
            reasons.append(reason)
        }

        let lowerName = processName.lowercased()
        let lowerPath = processPath.lowercased()
        let isVerifiedSigned = codeSignStatus.isTrusted // .appleSigned || .developerSigned (verified by codesign)
        let isMajorVendor = codeSignStatus == .appleSigned ||
            isRecognizedVendor(signingAuthority, extraVendors: remoteRules?.trustedSigningVendors ?? [])
        let isShellBinary = Self.shellAndScriptingBinaries.contains(lowerName)
        let serviceLabel = isExternal ? TrustedServiceIPs.serviceName(for: remoteAddress) : nil
        let matchesExtraFirstParty: Bool = {
            guard isExternal,
                  let extras = remoteRules?.extraTrustedFirstPartyCIDRs, !extras.isEmpty,
                  let ipInt = IPv4CIDR.ipv4ToUInt32(remoteAddress) else { return false }
            return extras.compactMap(IPv4CIDR.init(cidrString:)).contains { $0.contains(ipInt) }
        }()
        let isFirstPartyGoogleOrApple = (isExternal && TrustedServiceIPs.isNeverBlockFirstParty(remoteAddress)) || matchesExtraFirstParty
        let isSharedCloud = isExternal && TrustedServiceIPs.isSharedCloudOrCDN(remoteAddress)
        let isStandardPort = Self.standardWebAndMailPorts.contains(remotePort)
        let effectiveSuspiciousPorts = Self.suspiciousPorts.union(remoteRules?.extraSuspiciousPorts ?? [])

            // 1. Threat Intelligence C2 / Spamhaus DROP match
        if let threatIntelHit, !isFirstPartyGoogleOrApple {
            let isNonRiskyLocalTool = codeSignStatus == .adHocSigned && !isShellBinary &&
                !Self.riskyTempPrefixes.contains(where: { lowerPath.hasPrefix($0.lowercased()) }) &&
                !lowerPath.contains("/downloads/")
            if threatIntelHighConfidence {
                // High-confidence Botnet C2 (Feodo) or Spamhaus DROP hijacked netblock -> ALWAYS critical
                elevate(.critical, reason: "위협 인텔리전스 블랙리스트 일치: \(threatIntelHit)")
            } else if isSharedCloud && (isVerifiedSigned || isNonRiskyLocalTool) && isStandardPort {
                // Noisy shared-cloud/CDN IP (GCP, Cloudflare, Fastly, AWS CloudFront, Akamai) over HTTPS
                reasons.append("공용 클라우드/CDN(\(serviceLabel ?? "Cloud")) HTTPS 통신 — 신뢰 앱/로컬 도구 확인됨")
            } else if isVerifiedSigned && isStandardPort {
                elevate(.medium, reason: "외부 평판 피드 참조 IP (\(threatIntelHit)) — 서명 앱의 HTTPS 통신")
            } else {
                elevate(.critical, reason: "위협 인텔리전스 블랙리스트 일치: \(threatIntelHit)")
            }
        }

        if isExternal {
            // 2. Signature integrity check
            if codeSignStatus == .invalid {
                elevate(.critical, reason: "코드 서명이 손상되거나 변조된 프로세스의 외부 접속")
            } else if codeSignStatus == .unsigned {
                if isFirstPartyGoogleOrApple && isStandardPort && !isShellBinary {
                    elevate(.low, reason: "\(serviceLabel ?? "공식") 서비스 연결 (미서명 바이너리)")
                } else {
                    elevate(.high, reason: "코드 서명이 없는 바이너리의 외부 통신")
                }
            }

            // 3. Shell / scripting reverse-shell detection (checked even if Apple-signed like /bin/bash!)
            if isShellBinary {
                if effectiveSuspiciousPorts.contains(remotePort) {
                    elevate(.critical, reason: "셸/스크립트 도구(\(processName))가 의심 포트(\(remotePort))로 외부 연결 (리버스 셸 의심)")
                } else if isFirstPartyGoogleOrApple && isStandardPort {
                    elevate(.low, reason: "셸 도구의 \(serviceLabel ?? "공식") HTTPS 통신")
                } else {
                    elevate(.high, reason: "셸/네트워크 도구(\(processName))의 직접 외부 연결")
                }
            }

            // 4. Temp / Downloads directory execution
            if Self.riskyTempPrefixes.contains(where: { lowerPath.hasPrefix($0.lowercased()) }) ||
                lowerPath.contains("/downloads/") {
                if isVerifiedSigned {
                    elevate(.low, reason: "임시/다운로드 경로 실행 (유효 서명 확인: \(signingAuthority.isEmpty ? codeSignStatus.rawValue : signingAuthority))")
                } else {
                    elevate(.high, reason: "임시 또는 다운로드 폴더에서 실행된 미검증 프로세스의 외부 연결")
                }
            }

            // 5. Hidden dot-directory execution (e.g. ~/.gemini, ~/.rustup, ~/.vscode, ~/.cursor)
            let remoteDevFragments = remoteRules?.safeDevToolPathFragments ?? []
            let isKnownDevToolDotPath = lowerPath.contains("/.pyenv/") ||
                lowerPath.contains("/.nvm/") ||
                lowerPath.contains("/.cargo/") ||
                lowerPath.contains("/.rustup/") ||
                lowerPath.contains("/.local/") ||
                lowerPath.contains("/.vscode/") ||
                lowerPath.contains("/.cursor/") ||
                lowerPath.contains("/.gemini/") ||
                lowerPath.contains("/.antigravity/") ||
                lowerPath.contains("/.asdf/") ||
                lowerPath.contains("/.mise/") ||
                lowerPath.contains("/.rbenv/") ||
                lowerPath.contains("/.sdkman/") ||
                lowerPath.contains("/.bun/") ||
                lowerPath.contains("/.volta/") ||
                lowerPath.contains("/.deno/") ||
                lowerPath.contains("/.fnm/") ||
                lowerPath.contains("/.ghcup/") ||
                lowerPath.contains("/.conda/") ||
                remoteDevFragments.contains(where: { lowerPath.contains($0) })

            if lowerPath.contains("/.") && !isKnownDevToolDotPath {
                if isVerifiedSigned {
                    if reasons.isEmpty {
                        reasons.append("유효한 개발자 서명 확인됨 (\(signingAuthority.isEmpty ? codeSignStatus.rawValue : signingAuthority))")
                    }
                } else if isFirstPartyGoogleOrApple && isStandardPort {
                    elevate(.low, reason: "숨김 경로 실행 (\(serviceLabel ?? "공식") 공식 서버 통신)")
                } else {
                    elevate(.high, reason: "숨김 경로에서 실행된 미검증 프로세스의 외부 연결")
                }
            }

            // 6. Suspicious C2/backdoor remote ports
            if effectiveSuspiciousPorts.contains(remotePort) && !isShellBinary {
                if isMajorVendor {
                    elevate(.low, reason: "비표준 포트(\(remotePort)) 연결 (신뢰 벤더 서명: \(signingAuthority))")
                } else if isVerifiedSigned {
                    elevate(.medium, reason: "원격 제어에 자주 쓰이는 포트(\(remotePort))로 연결 (개발자 서명됨)")
                } else {
                    elevate(.high, reason: "원격 제어/백도어에 자주 악용되는 포트(\(remotePort))로 연결")
                }
            }

            // Add helpful safe-service label when no risk was found
            if severity == .info, let serviceLabel, reasons.isEmpty {
                reasons.append("\(serviceLabel) 공식 서비스 연결")
            }
        }

        if isListening {
            let isLoopback = localAddress == "127.0.0.1" || localAddress == "::1" || localAddress.lowercased() == "localhost"
            let exposedAll = localAddress == "*" || localAddress == "0.0.0.0" || localAddress == "::"

            if isLoopback {
                // Loopback-only (127.0.0.1 / ::1) listening ports cannot be reached from external networks.
                // Never raise external intrusion / critical alerts for local-only IPC sockets.
                if reasons.isEmpty {
                    reasons.append("로컬호스트(\(localAddress)) 전용 내부 수신 포트")
                }
            } else if codeSignStatus == .invalid {
                elevate(.critical, reason: "서명 변조 바이너리가 외부 노출 포트(\(localPort))를 수신 대기 중")
            } else if exposedAll && Self.sensitiveListenPorts.contains(localPort) {
                elevate(.medium, reason: "모든 네트워크 인터페이스에 민감 포트(\(localPort)) 개방")
            } else if exposedAll && codeSignStatus == .unsigned && !lowerPath.isEmpty {
                elevate(.medium, reason: "미서명 프로세스가 외부 수신 포트(\(localPort)) 개방")
            }
        }

        return (severity, reasons)
    }

    // MARK: - Network Anomaly Detection (New External Ports & Fan-Out Burst)

    public static func listeningKey(for conn: NetworkConnection) -> String {
        "\(conn.processName)|\(conn.proto)|\(conn.localPort)"
    }

    /// Detects two high-signal runtime network anomalies without spamming normal apps:
    /// 1. A non-Apple, non-major-vendor process opening a NEW externally reachable listening port (`*`/`0.0.0.0`/`::`).
    /// 2. An unsigned or unrecognized process suddenly opening >= 15 distinct public IP connections simultaneously (scan/worm/exfil).
    public static func detectNetworkAnomalies(
        current: [NetworkConnection],
        previousListeningKeys: Set<String>,
        trustedProcesses: Set<String> = [],
        remoteRules: RemoteSecurityRules? = nil
    ) -> [NetworkAnomaly] {
        var anomalies: [NetworkAnomaly] = []
        let extraVendors = remoteRules?.trustedSigningVendors ?? []
        let remoteTrustedProcs = Set(remoteRules?.trustedProcessNames ?? [])

        // 1. Newly opened externally-reachable listening ports (ignore loopback & initial baseline)
        if !previousListeningKeys.isEmpty {
            var seenNewKeys: Set<String> = []
            for conn in current where conn.isListening {
                let isLoopback = conn.localAddress == "127.0.0.1" || conn.localAddress == "::1" || conn.localAddress.lowercased() == "localhost"
                if isLoopback { continue }

                let key = listeningKey(for: conn)
                guard !previousListeningKeys.contains(key), seenNewKeys.insert(key).inserted else { continue }

                let isTrusted = trustedProcesses.contains(conn.processName) ||
                    remoteTrustedProcs.contains(conn.processName) ||
                    conn.codeSignStatus == .appleSigned ||
                    isRecognizedVendor(conn.signingAuthority, extraVendors: extraVendors)
                if isTrusted { continue }

                let sev: ThreatSeverity = (conn.codeSignStatus == .unsigned || conn.codeSignStatus == .invalid) ? .high : .medium
                anomalies.append(NetworkAnomaly(
                    id: "new-port-\(key)",
                    kind: .newListeningPort,
                    severity: sev,
                    pid: conn.pid,
                    processName: conn.processName,
                    title: "신규 외부 수신 포트 개방 감지: \(conn.processName) (포트 \(conn.localPort))",
                    details: "\(conn.processName)(PID \(conn.pid))가 외부 접근 가능한 \(conn.proto) 포트 \(conn.localAddress):\(conn.localPort)를 새로 열었습니다.\n서명: \(conn.codeSignStatus.rawValue)\n경로: \(conn.processPath)"
                ))
            }
        }

        // 2. External connection fan-out burst (>= 15 distinct public IPs by a non-browser, non-trusted/major-vendor process)
        let normalFanOutApps: Set<String> = [
            "google chrome", "google chrome helper", "safari", "firefox", "arc", "brave browser",
            "microsoft edge", "vivaldi", "opera", "chromium", "webkit", "nsurlsessiond",
            "trustd", "cloudd", "dropbox", "onedrive", "syncthing", "transmission", "qbittorrent",
            "docker", "com.docker.backend", "tailscaled", "wireguard-go", "cloudflared"
        ]

        var externalIPsByPID: [Int32: (conn: NetworkConnection, ips: Set<String>)] = [:]
        for conn in current where conn.isExternal && !conn.remoteAddress.isEmpty {
            if var entry = externalIPsByPID[conn.pid] {
                entry.ips.insert(conn.remoteAddress)
                externalIPsByPID[conn.pid] = entry
            } else {
                externalIPsByPID[conn.pid] = (conn, [conn.remoteAddress])
            }
        }

        for (pid, info) in externalIPsByPID where info.ips.count >= 15 {
            let conn = info.conn
            let lowerName = conn.processName.lowercased()
            let isTrusted = trustedProcesses.contains(conn.processName) ||
                remoteTrustedProcs.contains(conn.processName) ||
                conn.codeSignStatus == .appleSigned ||
                isRecognizedVendor(conn.signingAuthority, extraVendors: extraVendors) ||
                normalFanOutApps.contains(where: { lowerName.contains($0) })
            if isTrusted { continue }

            let sampleIPs = info.ips.sorted().prefix(4).joined(separator: ", ")
            anomalies.append(NetworkAnomaly(
                id: "fanout-\(pid)-\(conn.processName)",
                kind: .externalFanOut,
                severity: .high,
                pid: pid,
                processName: conn.processName,
                title: "대량 외부 접속 버스트 감지: \(conn.processName) (PID \(pid))",
                details: "미검증 프로세스 \(conn.processName)가 동시에 \(info.ips.count)개의 서로 다른 외부 공인 IP로 연결 중입니다 (예: \(sampleIPs)). 포트 스캔·봇넷·데이터 유출 여부를 확인하세요.\n서명: \(conn.codeSignStatus.rawValue)\n경로: \(conn.processPath)",
                remoteAddress: info.ips.sorted().first ?? ""
            ))
        }

        return anomalies
    }

    // MARK: - Firewall Status & Hardening

    public func fetchFirewallStatus() async -> FirewallStatus {
        async let globalState = CommandRunner.run("/usr/libexec/ApplicationFirewall/socketfilterfw", arguments: ["--getglobalstate"])
        async let stealthState = CommandRunner.run("/usr/libexec/ApplicationFirewall/socketfilterfw", arguments: ["--getstealthmode"])
        async let blockAllState = CommandRunner.run("/usr/libexec/ApplicationFirewall/socketfilterfw", arguments: ["--getblockall"])
        async let pfState = CommandRunner.run("/sbin/pfctl", arguments: ["-s", "info"])

        let g = await globalState
        let s = await stealthState
        let b = await blockAllState
        let p = await pfState

        let fwEnabled = g.stdout.localizedCaseInsensitiveContains("enabled") || g.stdout.contains("state = 1") || g.stdout.contains("state = 2")
        let stealthEnabled = s.stdout.localizedCaseInsensitiveContains("enabled") || s.stdout.contains("mode is on")
        let blockAll = b.stdout.localizedCaseInsensitiveContains("enabled") || b.stdout.contains("block all") && !b.stdout.localizedCaseInsensitiveContains("disabled")
        let pfEnabled = p.stdout.localizedCaseInsensitiveContains("Status: Enabled")
        let anchorExists = FileManager.default.fileExists(atPath: "/etc/pf.anchors/com.macshield")

        return FirewallStatus(
            applicationFirewallEnabled: fwEnabled,
            stealthModeEnabled: stealthEnabled,
            blockAllIncomingEnabled: blockAll,
            pfEnabled: pfEnabled,
            pfAnchorLoaded: anchorExists
        )
    }

    public func setApplicationFirewall(enabled: Bool) async -> CommandResult {
        let state = enabled ? "on" : "off"
        return await CommandRunner.runWithAdminPrivileges(
            "/usr/libexec/ApplicationFirewall/socketfilterfw --setglobalstate \(state)"
        )
    }

    public func setStealthMode(enabled: Bool) async -> CommandResult {
        let state = enabled ? "on" : "off"
        return await CommandRunner.runWithAdminPrivileges(
            "/usr/libexec/ApplicationFirewall/socketfilterfw --setstealthmode \(state)"
        )
    }

    // MARK: - IP Validation & PF Blocking

    public static func isValidIPAddress(_ ip: String) -> Bool {
        var sin = in_addr()
        var sin6 = in6_addr()
        if ip.withCString({ inet_pton(AF_INET, $0, &sin) }) == 1 {
            return true
        }
        if ip.withCString({ inet_pton(AF_INET6, $0, &sin6) }) == 1 {
            return true
        }
        return false
    }

    public func loadBlockedIPs() -> [BlockedIP] {
        guard let data = try? Data(contentsOf: blockedIPsFileURL),
              let list = try? JSONDecoder().decode([BlockedIP].self, from: data) else {
            return []
        }
        return list
    }

    public func saveBlockedIPs(_ list: [BlockedIP]) {
        if let data = try? JSONEncoder().encode(list) {
            try? data.write(to: blockedIPsFileURL, options: .atomic)
        }
    }

    /// Blocks an IP address using macOS PF firewall anchor `/etc/pf.anchors/com.macshield`.
    public func blockIP(_ ip: String, reason: String) async -> (Bool, String) {
        let trimmed = ip.trimmingCharacters(in: .whitespacesAndNewlines)
        guard Self.isValidIPAddress(trimmed) else {
            return (false, "유효한 IP 주소가 아닙니다: \(trimmed)")
        }

        var list = loadBlockedIPs()
        if !list.contains(where: { $0.ipAddress == trimmed }) {
            list.insert(BlockedIP(ipAddress: trimmed, reason: reason, activeInPF: true), at: 0)
        }

        let applyResult = await applyPFBlocklist(list)
        if applyResult.succeeded {
            let updated = list.map { item -> BlockedIP in
                var copy = item
                copy.activeInPF = true
                return copy
            }
            saveBlockedIPs(updated)
            return (true, "\(trimmed) 주소를 macOS PF 방화벽에서 차단했습니다.")
        } else {
            return (false, "PF 방화벽 적용 실패: \(applyResult.stderr)")
        }
    }

    public func unblockIP(_ ip: String) async -> (Bool, String) {
        let trimmed = ip.trimmingCharacters(in: .whitespacesAndNewlines)
        var list = loadBlockedIPs()
        list.removeAll { $0.ipAddress == trimmed }

        let applyResult = await applyPFBlocklist(list)
        if applyResult.succeeded {
            saveBlockedIPs(list)
            return (true, "\(trimmed) 차단을 해제했습니다.")
        } else {
            return (false, "PF 방화벽 업데이트 실패: \(applyResult.stderr)")
        }
    }

    private func applyPFBlocklist(_ list: [BlockedIP]) async -> CommandResult {
        let validIPs = list.map(\.ipAddress).filter { Self.isValidIPAddress($0) }
        let rules: String
        if validIPs.isEmpty {
            rules = "# MacShield empty blocklist\n"
        } else {
            let tableEntries = validIPs.joined(separator: ", ")
            rules = """
            # MacShield managed PF blocklist
            table <macshield_blocked> persist { \(tableEntries) }
            block drop quick from <macshield_blocked> to any
            block drop quick from any to <macshield_blocked>
            """
        }

        let tempFile = FileManager.default.temporaryDirectory.appendingPathComponent("macshield_pf_rules.conf")
        do {
            try rules.write(to: tempFile, atomically: true, encoding: .utf8)
        } catch {
            return CommandResult(exitCode: -1, stdout: "", stderr: error.localizedDescription)
        }

        // Safely installs anchor file, registers anchor in /etc/pf.conf if missing, enables pf, and reloads anchor.
        let shellScript = """
        cp '\(tempFile.path)' /etc/pf.anchors/com.macshield && \
        chmod 644 /etc/pf.anchors/com.macshield && \
        if ! grep -q 'com.macshield' /etc/pf.conf; then \
          printf '\\nanchor "com.macshield"\\nload anchor "com.macshield" from "/etc/pf.anchors/com.macshield"\\n' >> /etc/pf.conf; \
        fi && \
        /sbin/pfctl -ef /etc/pf.conf 2>/dev/null || /sbin/pfctl -f /etc/pf.conf
        """

        let result = await CommandRunner.runWithAdminPrivileges(shellScript)
        try? FileManager.default.removeItem(at: tempFile)
        return result
    }

    // MARK: - Process Termination

    public func terminateProcess(pid: Int32, force: Bool = false) async -> (Bool, String) {
        guard pid > 1 else {
            return (false, "시스템 핵심 프로세스(PID \(pid))는 종료할 수 없습니다.")
        }
        let signal = force ? SIGKILL : SIGTERM
        if kill(pid, signal) == 0 {
            return (true, "프로세스(PID \(pid))를 종료했습니다.")
        }
        // Fallback to admin prompt if owned by root or another user
        let sigFlag = force ? "-9" : "-15"
        let res = await CommandRunner.runWithAdminPrivileges("/bin/kill \(sigFlag) \(pid)")
        if res.succeeded {
            return (true, "관리자 권한으로 프로세스(PID \(pid))를 종료했습니다.")
        }
        return (false, "프로세스 종료 실패: \(res.stderr)")
    }
}

import Foundation
import Darwin

/// Compact IPv4 CIDR block for fast bitmask membership lookup.
public struct IPv4CIDR: Codable, Hashable, Sendable {
    public let network: UInt32
    public let mask: UInt32
    public let raw: String

    public init?(cidrString: String) {
        let trimmed = cidrString.trimmingCharacters(in: .whitespacesAndNewlines)
        let parts = trimmed.split(separator: "/")
        guard parts.count == 2,
              let ipInt = Self.ipv4ToUInt32(String(parts[0])),
              let prefix = Int(parts[1]),
              (0...32).contains(prefix) else {
            return nil
        }
        let mask: UInt32 = prefix == 0 ? 0 : (~UInt32(0) << UInt32(32 - prefix))
        self.network = ipInt & mask
        self.mask = mask
        self.raw = trimmed
    }

    public func contains(_ ipInt: UInt32) -> Bool {
        (ipInt & mask) == network
    }

    public static func ipv4ToUInt32(_ ip: String) -> UInt32? {
        var addr = in_addr()
        guard ip.withCString({ inet_pton(AF_INET, $0, &addr) }) == 1 else {
            return nil
        }
        return UInt32(bigEndian: addr.s_addr)
    }
}

public struct ThreatIntelSnapshot: Codable, Sendable {
    public var updatedAt: Date
    public var maliciousIPs: Set<String>
    public var ipSources: [String: String]
    public var cidrBlocks: [IPv4CIDR]
    public var maliciousSHA256: Set<String>
    public var activeFeeds: [String]

    public init(
        updatedAt: Date = Date(),
        maliciousIPs: Set<String> = [],
        ipSources: [String: String] = [:],
        cidrBlocks: [IPv4CIDR] = [],
        maliciousSHA256: Set<String> = [],
        activeFeeds: [String] = []
    ) {
        self.updatedAt = updatedAt
        self.maliciousIPs = maliciousIPs
        self.ipSources = ipSources
        self.cidrBlocks = cidrBlocks
        self.maliciousSHA256 = maliciousSHA256
        self.activeFeeds = activeFeeds
    }

    public func matchIP(_ ip: String) -> String? {
        if maliciousIPs.contains(ip) {
            return ipSources[ip] ?? "알려진 악성 C2/봇넷 IP"
        }
        if let ipInt = IPv4CIDR.ipv4ToUInt32(ip) {
            for block in cidrBlocks where block.contains(ipInt) {
                return "Spamhaus DROP 악성 대역 (\(block.raw))"
            }
        }
        return nil
    }

    public func matchSHA256(_ hash: String) -> Bool {
        maliciousSHA256.contains(hash.lowercased())
    }
}

/// Downloads and caches public open-source threat intelligence feeds (abuse.ch Feodo Tracker,
/// Spamhaus DROP, Emerging Threats Compromised IPs, and MalwareBazaar recent SHA-256 hashes).
public final class ThreatIntelService: @unchecked Sendable {
    private let cacheURL: URL
    private let lock = NSLock()
    private var cachedSnapshot: ThreatIntelSnapshot?

    public struct FeedSpec: Sendable {
        public let name: String
        public let url: URL
        public let kind: Kind

        public enum Kind: Sendable {
            case ipList
            case spamhausCIDR
            case sha256List
        }
    }

    public static let defaultFeeds: [FeedSpec] = [
        FeedSpec(
            name: "Feodo Tracker Botnet C2",
            url: URL(string: "https://feodotracker.abuse.ch/downloads/ipblocklist_recommended.txt")!,
            kind: .ipList
        ),
        FeedSpec(
            name: "Spamhaus DROP",
            url: URL(string: "https://www.spamhaus.org/drop/drop.txt")!,
            kind: .spamhausCIDR
        ),
        FeedSpec(
            name: "Emerging Threats Compromised IPs",
            url: URL(string: "https://rules.emergingthreats.net/blockrules/compromised-ips.txt")!,
            kind: .ipList
        ),
        FeedSpec(
            name: "IPsum Confirmed Malicious IPs",
            url: URL(string: "https://raw.githubusercontent.com/stamparm/ipsum/master/levels/3.txt")!,
            kind: .ipList
        ),
        FeedSpec(
            name: "Malicious SHA-256 Blocklist",
            url: URL(string: "https://raw.githubusercontent.com/romainmarcoux/malicious-hash/main/full-hash-sha256-aa.txt")!,
            kind: .sha256List
        )
    ]

    public init(storageDirectory: URL? = nil) {
        let base = storageDirectory ?? FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent(".macshield")
        let intelDir = base.appendingPathComponent("threat_intel")
        try? FileManager.default.createDirectory(at: intelDir, withIntermediateDirectories: true)
        self.cacheURL = intelDir.appendingPathComponent("snapshot.json")
        self.cachedSnapshot = loadDiskSnapshot()
    }

    public func currentSnapshot() -> ThreatIntelSnapshot {
        lock.lock()
        defer { lock.unlock() }
        return cachedSnapshot ?? ThreatIntelSnapshot()
    }

    public func currentSummary(lastError: String? = nil) -> ThreatIntelSummary {
        let snap = currentSnapshot()
        let hasData = !snap.activeFeeds.isEmpty || !snap.maliciousIPs.isEmpty || !snap.cidrBlocks.isEmpty || !snap.maliciousSHA256.isEmpty
        return ThreatIntelSummary(
            lastUpdated: hasData ? snap.updatedAt : nil,
            maliciousIPCount: snap.maliciousIPs.count,
            cidrRangeCount: snap.cidrBlocks.count,
            maliciousHashCount: snap.maliciousSHA256.count,
            activeFeeds: snap.activeFeeds,
            lastSyncError: lastError
        )
    }

    public func matchIP(_ ip: String) -> String? {
        currentSnapshot().matchIP(ip)
    }

    public func matchSHA256(_ sha256: String) -> Bool {
        currentSnapshot().matchSHA256(sha256)
    }

    /// Syncs all configured threat intelligence feeds over HTTPS and persists the merged snapshot.
    public func syncFeeds(feeds: [FeedSpec] = defaultFeeds) async -> ThreatIntelSummary {
        var ips: Set<String> = []
        var ipSources: [String: String] = [:]
        var cidrs: [IPv4CIDR] = []
        var hashes: Set<String> = []
        var succeededFeeds: [String] = []
        var errors: [String] = []

        let config = URLSessionConfiguration.ephemeral
        config.timeoutIntervalForRequest = 15
        config.timeoutIntervalForResource = 25
        let session = URLSession(configuration: config)

        await withTaskGroup(of: (FeedSpec, Result<String, Error>).self) { group in
            for feed in feeds {
                group.addTask {
                    do {
                        var req = URLRequest(url: feed.url)
                        req.setValue("MacShield/1.0", forHTTPHeaderField: "User-Agent")
                        let (data, response) = try await session.data(for: req)
                        if let http = response as? HTTPURLResponse, !(200...299).contains(http.statusCode) {
                            return (feed, .failure(NSError(domain: "ThreatIntel", code: http.statusCode, userInfo: [NSLocalizedDescriptionKey: "HTTP \(http.statusCode)"])))
                        }
                        let text = String(data: data, encoding: .utf8) ?? ""
                        return (feed, .success(text))
                    } catch {
                        return (feed, .failure(error))
                    }
                }
            }

            for await (feed, result) in group {
                switch result {
                case .success(let text):
                    switch feed.kind {
                    case .ipList:
                        let parsed = Self.parseIPList(text)
                        for ip in parsed {
                            ips.insert(ip)
                            if ipSources[ip] == nil {
                                ipSources[ip] = "\(feed.name) 악성 IP"
                            }
                        }
                        if !parsed.isEmpty { succeededFeeds.append(feed.name) }
                    case .spamhausCIDR:
                        let parsed = Self.parseSpamhausDROP(text)
                        cidrs.append(contentsOf: parsed)
                        if !parsed.isEmpty { succeededFeeds.append(feed.name) }
                    case .sha256List:
                        let parsed = Self.parseSHA256List(text)
                        hashes.formUnion(parsed)
                        if !parsed.isEmpty { succeededFeeds.append(feed.name) }
                    }
                case .failure(let err):
                    errors.append("\(feed.name): \(err.localizedDescription)")
                }
            }
        }

        if !succeededFeeds.isEmpty {
            let snapshot = ThreatIntelSnapshot(
                updatedAt: Date(),
                maliciousIPs: ips,
                ipSources: ipSources,
                cidrBlocks: cidrs,
                maliciousSHA256: hashes,
                activeFeeds: succeededFeeds.sorted()
            )
            saveSnapshot(snapshot)
        }

        let errMsg = errors.isEmpty ? nil : errors.joined(separator: " | ")
        return currentSummary(lastError: errMsg)
    }

    // MARK: - Feed Parsers (Unit-Testable)

    public static func parseIPList(_ text: String) -> [String] {
        var result: [String] = []
        for rawLine in text.components(separatedBy: .newlines) {
            let line = rawLine.trimmingCharacters(in: .whitespacesAndNewlines)
            if line.isEmpty || line.hasPrefix("#") || line.hasPrefix(";") { continue }
            let token = String(line.split(whereSeparator: { $0 == " " || $0 == "\t" || $0 == ";" || $0 == "," }).first ?? "")
            if NetworkMonitorService.isValidIPAddress(token) {
                result.append(token)
            }
        }
        return result
    }

    public static func parseSpamhausDROP(_ text: String) -> [IPv4CIDR] {
        var result: [IPv4CIDR] = []
        for rawLine in text.components(separatedBy: .newlines) {
            let line = rawLine.trimmingCharacters(in: .whitespacesAndNewlines)
            if line.isEmpty || line.hasPrefix(";") || line.hasPrefix("#") { continue }
            let cidrPart = line.split(separator: ";").first.map(String.init) ?? line
            if let cidr = IPv4CIDR(cidrString: cidrPart) {
                result.append(cidr)
            }
        }
        return result
    }

    public static func parseSHA256List(_ text: String, maxEntries: Int = 25_000) -> [String] {
        var result: [String] = []
        let hexChars = CharacterSet(charactersIn: "0123456789abcdefABCDEF")
        for rawLine in text.components(separatedBy: .newlines) {
            if result.count >= maxEntries { break }
            let line = rawLine.trimmingCharacters(in: .whitespacesAndNewlines)
            if line.count == 64 && line.unicodeScalars.allSatisfy({ hexChars.contains($0) }) {
                result.append(line.lowercased())
            }
        }
        return result
    }

    /// Exports top malicious C2 IPs + Spamhaus DROP ranges as a PF blocklist file and applies via macOS PF.
    public func applyThreatIntelToPF(maxIPs: Int = 500) async -> (Bool, String) {
        let snap = currentSnapshot()
        var entries: [String] = Array(snap.maliciousIPs.prefix(maxIPs))
        entries.append(contentsOf: snap.cidrBlocks.prefix(300).map(\.raw))
        guard !entries.isEmpty else {
            return (false, "적용할 위협 인텔리전스 IP가 없습니다. 먼저 피드를 동기화하세요.")
        }

        let tableBody = entries.joined(separator: "\n")
        let tempTable = FileManager.default.temporaryDirectory.appendingPathComponent("macshield_intel_table.txt")
        let tempAnchor = FileManager.default.temporaryDirectory.appendingPathComponent("macshield_intel_anchor.conf")

        let anchorConf = """
        # MacShield Threat Intelligence PF Anchor
        table <macshield_intel> persist file "/etc/pf.anchors/com.macshield.intel.table"
        block drop quick from <macshield_intel> to any
        block drop quick from any to <macshield_intel>
        """

        do {
            try tableBody.write(to: tempTable, atomically: true, encoding: .utf8)
            try anchorConf.write(to: tempAnchor, atomically: true, encoding: .utf8)
        } catch {
            return (false, "PF 규칙 파일 생성 실패: \(error.localizedDescription)")
        }

        let cmd = """
        cp '\(tempTable.path)' /etc/pf.anchors/com.macshield.intel.table && \
        cp '\(tempAnchor.path)' /etc/pf.anchors/com.macshield.intel && \
        chmod 644 /etc/pf.anchors/com.macshield.intel.table /etc/pf.anchors/com.macshield.intel && \
        if ! grep -q 'com.macshield.intel' /etc/pf.conf; then \
          printf '\\nanchor "com.macshield.intel"\\nload anchor "com.macshield.intel" from "/etc/pf.anchors/com.macshield.intel"\\n' >> /etc/pf.conf; \
        fi && \
        /sbin/pfctl -ef /etc/pf.conf 2>/dev/null || /sbin/pfctl -f /etc/pf.conf
        """

        let res = await CommandRunner.runWithAdminPrivileges(cmd)
        try? FileManager.default.removeItem(at: tempTable)
        try? FileManager.default.removeItem(at: tempAnchor)

        if res.succeeded {
            return (true, "위협 인텔리전스 \(entries.count)개 IP/대역을 macOS PF 커널 방화벽에 일괄 차단 적용했습니다.")
        }
        return (false, "PF 위협 피드 적용 실패: \(res.stderr)")
    }

    // MARK: - Persistence

    private func loadDiskSnapshot() -> ThreatIntelSnapshot? {
        guard let data = try? Data(contentsOf: cacheURL),
              let decoded = try? JSONDecoder().decode(ThreatIntelSnapshot.self, from: data) else {
            return nil
        }
        return decoded
    }

    private func saveSnapshot(_ snapshot: ThreatIntelSnapshot) {
        lock.lock()
        cachedSnapshot = snapshot
        lock.unlock()
        if let data = try? JSONEncoder().encode(snapshot) {
            try? data.write(to: cacheURL, options: .atomic)
        }
    }
}

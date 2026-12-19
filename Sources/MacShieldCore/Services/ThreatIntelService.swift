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

public struct ThreatIntelMatch: Sendable, Equatable {
    public let description: String
    public let isHighConfidenceC2: Bool

    public init(description: String, isHighConfidenceC2: Bool) {
        self.description = description
        self.isHighConfidenceC2 = isHighConfidenceC2
    }
}

/// Identifies well-known first-party & major cloud IP ranges (Google, Apple, Cloudflare, GitHub/Fastly)
/// to prevent false-positive intrusion alerts and accidental self-blocking of legitimate services.
public enum TrustedServiceIPs {
    public static let googleCoreCIDRs: [IPv4CIDR] = [
        "142.250.0.0/15", "172.217.0.0/16", "216.58.192.0/19",
        "64.233.160.0/19", "74.125.0.0/16", "209.85.128.0/17",
        "108.177.0.0/17", "216.239.32.0/19", "172.253.0.0/16",
        "8.8.8.8/32", "8.8.4.4/32"
    ].compactMap(IPv4CIDR.init(cidrString:))

    public static let googleCloudCIDRs: [IPv4CIDR] = [
        "34.0.0.0/8", "35.184.0.0/13", "35.192.0.0/12",
        "35.208.0.0/12", "35.224.0.0/12", "35.240.0.0/13"
    ].compactMap(IPv4CIDR.init(cidrString:))

    public static let appleCoreCIDRs: [IPv4CIDR] = [
        "17.0.0.0/8"
    ].compactMap(IPv4CIDR.init(cidrString:))

    public static let cloudflareCIDRs: [IPv4CIDR] = [
        "104.16.0.0/12", "172.64.0.0/13", "1.1.1.1/32", "1.0.0.1/32"
    ].compactMap(IPv4CIDR.init(cidrString:))

    /// Dedicated first-party GitHub web/api/git edge ranges (from api.github.com/meta).
    public static let githubCoreCIDRs: [IPv4CIDR] = [
        "140.82.112.0/20", "192.30.252.0/22",
        "20.200.245.0/24", "20.205.243.0/24", "20.27.177.0/24",
        "20.207.73.0/24", "20.248.137.0/24", "20.201.28.0/24",
        "20.26.156.0/24", "4.237.22.0/24"
    ].compactMap(IPv4CIDR.init(cidrString:))

    public static let githubFastlyCIDRs: [IPv4CIDR] = [
        "185.199.108.0/22", "146.75.0.0/16", "151.101.0.0/16"
    ].compactMap(IPv4CIDR.init(cidrString:))

    public static let awsCloudFrontCIDRs: [IPv4CIDR] = [
        "13.32.0.0/15", "13.224.0.0/14", "18.64.0.0/14",
        "52.84.0.0/15", "54.192.0.0/16", "99.84.0.0/16", "143.204.0.0/16"
    ].compactMap(IPv4CIDR.init(cidrString:))

    public static let akamaiCIDRs: [IPv4CIDR] = [
        "23.32.0.0/11", "104.64.0.0/10"
    ].compactMap(IPv4CIDR.init(cidrString:))

    public static let telegramCIDRs: [IPv4CIDR] = [
        "149.154.160.0/20", "91.108.4.0/22", "91.108.8.0/22", "91.108.56.0/22"
    ].compactMap(IPv4CIDR.init(cidrString:))

    /// Returns a human-readable service name if the IP belongs to a well-known trusted infrastructure.
    public static func serviceName(for ip: String) -> String? {
        let lower = ip.lowercased()
        if lower.hasPrefix("2607:f8b0:") || lower.hasPrefix("2001:4860:") {
            return "Google"
        }
        if lower.hasPrefix("2620:149:") || lower.hasPrefix("2a01:b740:") {
            return "Apple"
        }
        guard let ipInt = IPv4CIDR.ipv4ToUInt32(ip) else { return nil }
        if googleCoreCIDRs.contains(where: { $0.contains(ipInt) }) { return "Google" }
        if appleCoreCIDRs.contains(where: { $0.contains(ipInt) }) { return "Apple" }
        if githubCoreCIDRs.contains(where: { $0.contains(ipInt) }) { return "GitHub" }
        if googleCloudCIDRs.contains(where: { $0.contains(ipInt) }) { return "Google Cloud" }
        if cloudflareCIDRs.contains(where: { $0.contains(ipInt) }) { return "Cloudflare" }
        if githubFastlyCIDRs.contains(where: { $0.contains(ipInt) }) { return "GitHub/Fastly" }
        if awsCloudFrontCIDRs.contains(where: { $0.contains(ipInt) }) { return "AWS CloudFront" }
        if akamaiCIDRs.contains(where: { $0.contains(ipInt) }) { return "Akamai CDN" }
        if telegramCIDRs.contains(where: { $0.contains(ipInt) }) { return "Telegram" }
        return nil
    }

    /// True for first-party Google/Apple/GitHub core & public DNS ranges that must NEVER be blocked or flagged as C2.
    public static func isNeverBlockFirstParty(_ ip: String) -> Bool {
        let lower = ip.lowercased()
        if lower.hasPrefix("2607:f8b0:") || lower.hasPrefix("2001:4860:") || lower.hasPrefix("2620:149:") {
            return true
        }
        if ip == "1.1.1.1" || ip == "1.0.0.1" { return true }
        guard let ipInt = IPv4CIDR.ipv4ToUInt32(ip) else { return false }
        return googleCoreCIDRs.contains(where: { $0.contains(ipInt) }) ||
            appleCoreCIDRs.contains(where: { $0.contains(ipInt) }) ||
            githubCoreCIDRs.contains(where: { $0.contains(ipInt) })
    }

    /// True for shared public cloud/CDN ranges (GCP, Cloudflare, Fastly, AWS CloudFront, Akamai)
    /// where general reputation lists often have noisy IPs and dev tools regularly fetch packages over HTTPS.
    public static func isSharedCloudOrCDN(_ ip: String) -> Bool {
        guard let ipInt = IPv4CIDR.ipv4ToUInt32(ip) else { return false }
        return googleCloudCIDRs.contains(where: { $0.contains(ipInt) }) ||
            cloudflareCIDRs.contains(where: { $0.contains(ipInt) }) ||
            githubFastlyCIDRs.contains(where: { $0.contains(ipInt) }) ||
            awsCloudFrontCIDRs.contains(where: { $0.contains(ipInt) }) ||
            akamaiCIDRs.contains(where: { $0.contains(ipInt) })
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

    public func matchIPDetailed(_ ip: String) -> ThreatIntelMatch? {
        // Never flag first-party Google/Apple core services as malicious C2
        if TrustedServiceIPs.isNeverBlockFirstParty(ip) {
            return nil
        }
        if maliciousIPs.contains(ip) {
            let source = ipSources[ip] ?? "알려진 악성 C2/봇넷 IP"
            let highConfidence = source.localizedCaseInsensitiveContains("Feodo")
            return ThreatIntelMatch(description: source, isHighConfidenceC2: highConfidence)
        }
        if let ipInt = IPv4CIDR.ipv4ToUInt32(ip) {
            for block in cidrBlocks where block.contains(ipInt) {
                return ThreatIntelMatch(
                    description: "Spamhaus DROP 악성 대역 (\(block.raw))",
                    isHighConfidenceC2: true
                )
            }
        }
        return nil
    }

    public func matchIP(_ ip: String) -> String? {
        matchIPDetailed(ip)?.description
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

    public func matchIPDetailed(_ ip: String) -> ThreatIntelMatch? {
        currentSnapshot().matchIPDetailed(ip)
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
                        for ip in parsed where !TrustedServiceIPs.isNeverBlockFirstParty(ip) {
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

    /// Exports high-confidence malicious C2 IPs + Spamhaus DROP ranges as a PF blocklist file
    /// (excluding first-party Google/Apple and shared cloud ranges to prevent self-blocking).
    public func applyThreatIntelToPF(maxIPs: Int = 500) async -> (Bool, String) {
        let snap = currentSnapshot()
        let safeBlockIPs = snap.maliciousIPs.filter { ip in
            !TrustedServiceIPs.isNeverBlockFirstParty(ip) && !TrustedServiceIPs.isSharedCloudOrCDN(ip)
        }
        var entries: [String] = Array(safeBlockIPs.prefix(maxIPs))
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

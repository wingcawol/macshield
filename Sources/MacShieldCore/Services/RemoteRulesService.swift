import Foundation

public struct RemoteSecurityRules: Codable, Equatable, Sendable {
    public var schemaVersion: Int
    public var rulesVersion: String
    public var updatedAt: String
    public var trustedSigningVendors: [String]
    public var safeDevToolPathFragments: [String]
    public var trustedProcessNames: [String]
    public var extraSuspiciousPorts: [String]
    public var extraMaliciousHashes: [String: String]
    public var extraTrustedFirstPartyCIDRs: [String]
    public var trustedInstallerHosts: [String]
    public var nonShellTextCLIs: [String]
    public var trustedPersistencePrefixes: [String]

    public init(
        schemaVersion: Int = 1,
        rulesVersion: String = "built-in",
        updatedAt: String = "",
        trustedSigningVendors: [String] = [],
        safeDevToolPathFragments: [String] = [],
        trustedProcessNames: [String] = [],
        extraSuspiciousPorts: [String] = [],
        extraMaliciousHashes: [String: String] = [:],
        extraTrustedFirstPartyCIDRs: [String] = [],
        trustedInstallerHosts: [String] = [],
        nonShellTextCLIs: [String] = [],
        trustedPersistencePrefixes: [String] = []
    ) {
        self.schemaVersion = schemaVersion
        self.rulesVersion = rulesVersion
        self.updatedAt = updatedAt
        self.trustedSigningVendors = trustedSigningVendors
        self.safeDevToolPathFragments = safeDevToolPathFragments
        self.trustedProcessNames = trustedProcessNames
        self.extraSuspiciousPorts = extraSuspiciousPorts
        self.extraMaliciousHashes = extraMaliciousHashes
        self.extraTrustedFirstPartyCIDRs = extraTrustedFirstPartyCIDRs
        self.trustedInstallerHosts = trustedInstallerHosts
        self.nonShellTextCLIs = nonShellTextCLIs
        self.trustedPersistencePrefixes = trustedPersistencePrefixes
    }

    private enum CodingKeys: String, CodingKey {
        case schemaVersion, rulesVersion, updatedAt, trustedSigningVendors,
             safeDevToolPathFragments, trustedProcessNames, extraSuspiciousPorts,
             extraMaliciousHashes, extraTrustedFirstPartyCIDRs,
             trustedInstallerHosts, nonShellTextCLIs, trustedPersistencePrefixes
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.schemaVersion = try c.decodeIfPresent(Int.self, forKey: .schemaVersion) ?? 1
        self.rulesVersion = try c.decodeIfPresent(String.self, forKey: .rulesVersion) ?? "unknown"
        self.updatedAt = try c.decodeIfPresent(String.self, forKey: .updatedAt) ?? ""
        self.trustedSigningVendors = try c.decodeIfPresent([String].self, forKey: .trustedSigningVendors) ?? []
        self.safeDevToolPathFragments = try c.decodeIfPresent([String].self, forKey: .safeDevToolPathFragments) ?? []
        self.trustedProcessNames = try c.decodeIfPresent([String].self, forKey: .trustedProcessNames) ?? []
        self.extraSuspiciousPorts = try c.decodeIfPresent([String].self, forKey: .extraSuspiciousPorts) ?? []
        self.extraMaliciousHashes = try c.decodeIfPresent([String: String].self, forKey: .extraMaliciousHashes) ?? [:]
        self.extraTrustedFirstPartyCIDRs = try c.decodeIfPresent([String].self, forKey: .extraTrustedFirstPartyCIDRs) ?? []
        self.trustedInstallerHosts = try c.decodeIfPresent([String].self, forKey: .trustedInstallerHosts) ?? []
        self.nonShellTextCLIs = try c.decodeIfPresent([String].self, forKey: .nonShellTextCLIs) ?? []
        self.trustedPersistencePrefixes = try c.decodeIfPresent([String].self, forKey: .trustedPersistencePrefixes) ?? []
    }
}

public struct RemoteRulesSummary: Codable, Equatable, Sendable {
    public var rulesVersion: String
    public var lastSyncedAt: Date?
    public var vendorCount: Int
    public var devPathCount: Int
    public var extraHashCount: Int
    public var lastError: String?

    public init(
        rulesVersion: String = "내장 기본 규칙",
        lastSyncedAt: Date? = nil,
        vendorCount: Int = 0,
        devPathCount: Int = 0,
        extraHashCount: Int = 0,
        lastError: String? = nil
    ) {
        self.rulesVersion = rulesVersion
        self.lastSyncedAt = lastSyncedAt
        self.vendorCount = vendorCount
        self.devPathCount = devPathCount
        self.extraHashCount = extraHashCount
        self.lastError = lastError
    }
}

/// Fetches and caches live security detection & false-positive rules from GitHub
/// (`rules/security_rules.json`) so rule updates propagate to every Mac without rebuilding the DMG.
public final class RemoteRulesService: @unchecked Sendable {
    public static let defaultRulesURL = URL(string: "https://raw.githubusercontent.com/wingcawol/macshield/main/rules/security_rules.json")!

    private let rulesURL: URL
    private let cacheURL: URL
    private let metaURL: URL
    private let lock = NSLock()
    private var cachedRules: RemoteSecurityRules?
    private var lastSyncedAt: Date?

    public init(rulesURL: URL = defaultRulesURL, storageDirectory: URL? = nil) {
        self.rulesURL = rulesURL
        let base = storageDirectory ?? FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent(".macshield")
        try? FileManager.default.createDirectory(at: base, withIntermediateDirectories: true)
        self.cacheURL = base.appendingPathComponent("remote_rules.json")
        self.metaURL = base.appendingPathComponent("remote_rules_meta.json")
        self.cachedRules = loadDiskRules()
        self.lastSyncedAt = loadDiskSyncDate()
    }

    public func currentRules() -> RemoteSecurityRules {
        lock.lock()
        defer { lock.unlock() }
        return cachedRules ?? RemoteSecurityRules()
    }

    public func currentSummary(lastError: String? = nil) -> RemoteRulesSummary {
        lock.lock()
        let rules = cachedRules
        let synced = lastSyncedAt
        lock.unlock()

        guard let rules else {
            return RemoteRulesSummary(lastError: lastError)
        }
        return RemoteRulesSummary(
            rulesVersion: rules.rulesVersion,
            lastSyncedAt: synced,
            vendorCount: rules.trustedSigningVendors.count,
            devPathCount: rules.safeDevToolPathFragments.count,
            extraHashCount: rules.extraMaliciousHashes.count,
            lastError: lastError
        )
    }

    /// Validates downloaded remote rules to block malformed entries or overly broad wildcards.
    public static func validateAndSanitize(_ rules: RemoteSecurityRules) throws -> RemoteSecurityRules {
        guard rules.schemaVersion == 1 else {
            throw NSError(domain: "RemoteRules", code: 1, userInfo: [NSLocalizedDescriptionKey: "지원하지 않는 규칙 스키마 버전(\(rules.schemaVersion))입니다."])
        }

        var clean = rules
        // Filter out overly broad / dangerous entries (e.g., single-char vendor or root path "/")
        clean.trustedSigningVendors = rules.trustedSigningVendors
            .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
            .filter { $0.count >= 3 && !$0.contains("*") }

        clean.safeDevToolPathFragments = rules.safeDevToolPathFragments
            .map { $0.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() }
            .filter { $0.hasPrefix("/.") && $0.hasSuffix("/") && $0.count >= 4 }

        clean.trustedProcessNames = rules.trustedProcessNames
            .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
            .filter { $0.count >= 2 && !$0.contains("*") }

        clean.extraSuspiciousPorts = rules.extraSuspiciousPorts
            .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
            .filter { Int($0) != nil }

        let hexChars = CharacterSet(charactersIn: "0123456789abcdefABCDEF")
        var cleanHashes: [String: String] = [:]
        for (hash, label) in rules.extraMaliciousHashes {
            let trimmed = hash.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
            if trimmed.count == 64 && trimmed.unicodeScalars.allSatisfy({ hexChars.contains($0) }) {
                cleanHashes[trimmed] = label
            }
        }
        clean.extraMaliciousHashes = cleanHashes

        clean.extraTrustedFirstPartyCIDRs = rules.extraTrustedFirstPartyCIDRs
            .filter { IPv4CIDR(cidrString: $0) != nil }

        clean.trustedInstallerHosts = rules.trustedInstallerHosts
            .map { $0.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() }
            .filter { $0.count >= 6 && $0.contains(".") && !$0.contains("*") && !$0.contains(" ") }

        clean.nonShellTextCLIs = rules.nonShellTextCLIs
            .map { $0.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() }
            .filter { $0.count >= 2 && !$0.contains("*") && !$0.contains("/") && !$0.contains(" ") }

        clean.trustedPersistencePrefixes = rules.trustedPersistencePrefixes
            .map { $0.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() }
            .filter { $0.count >= 5 && $0.hasSuffix(".") && !$0.contains("*") }

        return clean
    }

    public func syncRules() async -> RemoteRulesSummary {
        let config = URLSessionConfiguration.ephemeral
        config.timeoutIntervalForRequest = 12
        config.timeoutIntervalForResource = 20
        let session = URLSession(configuration: config)

        var req = URLRequest(url: rulesURL)
        req.setValue("MacShield-RulesSync/1.0", forHTTPHeaderField: "User-Agent")
        req.cachePolicy = .reloadIgnoringLocalCacheData

        do {
            let (data, response) = try await session.data(for: req)
            if let http = response as? HTTPURLResponse, !(200...299).contains(http.statusCode) {
                return currentSummary(lastError: "원격 규칙 조회 실패 (HTTP \(http.statusCode))")
            }
            let decoded = try JSONDecoder().decode(RemoteSecurityRules.self, from: data)
            let validated = try Self.validateAndSanitize(decoded)
            saveDiskRules(validated)
            return currentSummary(lastError: nil)
        } catch {
            return currentSummary(lastError: "원격 규칙 동기화 실패: \(error.localizedDescription)")
        }
    }

    private func loadDiskRules() -> RemoteSecurityRules? {
        guard let data = try? Data(contentsOf: cacheURL),
              let decoded = try? JSONDecoder().decode(RemoteSecurityRules.self, from: data) else {
            return nil
        }
        return decoded
    }

    private func loadDiskSyncDate() -> Date? {
        guard let data = try? Data(contentsOf: metaURL),
              let date = try? JSONDecoder().decode(Date.self, from: data) else {
            return nil
        }
        return date
    }

    private func saveDiskRules(_ rules: RemoteSecurityRules) {
        let now = Date()
        lock.lock()
        cachedRules = rules
        lastSyncedAt = now
        lock.unlock()

        if let data = try? JSONEncoder().encode(rules) {
            try? data.write(to: cacheURL, options: .atomic)
        }
        if let meta = try? JSONEncoder().encode(now) {
            try? meta.write(to: metaURL, options: .atomic)
        }
    }
}

import Foundation

// MARK: - Response Mode & Severity

public enum ResponseMode: String, CaseIterable, Codable, Identifiable, Sendable {
    case monitorOnly = "monitor_only"
    case askBeforeAction = "ask_before_action"
    case autoRespondCritical = "auto_respond_critical"

    public var id: String { rawValue }

    public var displayName: String {
        switch self {
        case .monitorOnly: return "진단·알림 전용"
        case .askBeforeAction: return "확인 후 조치"
        case .autoRespondCritical: return "고위험 자동 대응"
        }
    }

    public var shortName: String {
        switch self {
        case .monitorOnly: return "진단 전용"
        case .askBeforeAction: return "확인 후 조치"
        case .autoRespondCritical: return "자동 대응"
        }
    }

    public var descriptionText: String {
        switch self {
        case .monitorOnly:
            return "시스템을 변경하지 않고 위협을 탐지·기록하며 알림과 권장 조치만 안내합니다."
        case .askBeforeAction:
            return "위협 탐지 시 즉시 알림을 띄우고, 사용자가 원클릭으로 차단·격리·종료를 결정합니다."
        case .autoRespondCritical:
            return "치명적(Critical) 악성코드·리버스 셸은 즉시 자동 격리/종료하고, 중·고위험 항목은 확인을 요청합니다."
        }
    }

    public var symbolName: String {
        switch self {
        case .monitorOnly: return "eye.fill"
        case .askBeforeAction: return "hand.raised.fill"
        case .autoRespondCritical: return "bolt.shield.fill"
        }
    }
}

public enum ThreatSeverity: String, CaseIterable, Codable, Comparable, Sendable {
    case info
    case low
    case medium
    case high
    case critical

    public var rank: Int {
        switch self {
        case .info: return 0
        case .low: return 1
        case .medium: return 2
        case .high: return 3
        case .critical: return 4
        }
    }

    public static func < (lhs: ThreatSeverity, rhs: ThreatSeverity) -> Bool {
        lhs.rank < rhs.rank
    }

    public var displayName: String {
        switch self {
        case .info: return "정보"
        case .low: return "낮음"
        case .medium: return "주의"
        case .high: return "높음"
        case .critical: return "치명적"
        }
    }
}

public enum CodeSignStatus: String, Codable, Sendable {
    case appleSigned = "Apple 서명"
    case developerSigned = "개발자 서명"
    case adHocSigned = "임시(Ad-Hoc) 서명"
    case unsigned = "미서명"
    case invalid = "서명 손상/변조"
    case unknown = "확인 불가"

    public var isTrusted: Bool {
        self == .appleSigned || self == .developerSigned
    }
}

// MARK: - Network Connection & Firewall

public struct NetworkConnection: Identifiable, Hashable, Codable, Sendable {
    public let id: String
    public let pid: Int32
    public let processName: String
    public let processPath: String
    public let user: String
    public let proto: String
    public let localAddress: String
    public let localPort: String
    public let remoteAddress: String
    public let remotePort: String
    public let remoteHostname: String
    public let state: String
    public let isExternal: Bool
    public let isListening: Bool
    public let codeSignStatus: CodeSignStatus
    public let signingAuthority: String
    public let riskLevel: ThreatSeverity
    public let riskReasons: [String]
    public let detectedAt: Date

    public init(
        id: String,
        pid: Int32,
        processName: String,
        processPath: String,
        user: String,
        proto: String,
        localAddress: String,
        localPort: String,
        remoteAddress: String,
        remotePort: String,
        remoteHostname: String = "",
        state: String,
        isExternal: Bool,
        isListening: Bool,
        codeSignStatus: CodeSignStatus,
        signingAuthority: String,
        riskLevel: ThreatSeverity,
        riskReasons: [String],
        detectedAt: Date = Date()
    ) {
        self.id = id
        self.pid = pid
        self.processName = processName
        self.processPath = processPath
        self.user = user
        self.proto = proto
        self.localAddress = localAddress
        self.localPort = localPort
        self.remoteAddress = remoteAddress
        self.remotePort = remotePort
        self.remoteHostname = remoteHostname
        self.state = state
        self.isExternal = isExternal
        self.isListening = isListening
        self.codeSignStatus = codeSignStatus
        self.signingAuthority = signingAuthority
        self.riskLevel = riskLevel
        self.riskReasons = riskReasons
        self.detectedAt = detectedAt
    }

    public var remoteEndpoint: String {
        if isListening {
            return "수신 대기 (\(localAddress):\(localPort))"
        }
        if remoteAddress.isEmpty {
            return "-"
        }
        return remotePort.isEmpty ? remoteAddress : "\(remoteAddress):\(remotePort)"
    }
}

public struct BlockedIP: Identifiable, Codable, Hashable, Sendable {
    public let id: UUID
    public let ipAddress: String
    public let reason: String
    public let blockedAt: Date
    public var activeInPF: Bool

    public init(
        id: UUID = UUID(),
        ipAddress: String,
        reason: String,
        blockedAt: Date = Date(),
        activeInPF: Bool = false
    ) {
        self.id = id
        self.ipAddress = ipAddress
        self.reason = reason
        self.blockedAt = blockedAt
        self.activeInPF = activeInPF
    }
}

public struct FirewallStatus: Codable, Sendable {
    public var applicationFirewallEnabled: Bool
    public var stealthModeEnabled: Bool
    public var blockAllIncomingEnabled: Bool
    public var pfEnabled: Bool
    public var pfAnchorLoaded: Bool

    public init(
        applicationFirewallEnabled: Bool = false,
        stealthModeEnabled: Bool = false,
        blockAllIncomingEnabled: Bool = false,
        pfEnabled: Bool = false,
        pfAnchorLoaded: Bool = false
    ) {
        self.applicationFirewallEnabled = applicationFirewallEnabled
        self.stealthModeEnabled = stealthModeEnabled
        self.blockAllIncomingEnabled = blockAllIncomingEnabled
        self.pfEnabled = pfEnabled
        self.pfAnchorLoaded = pfAnchorLoaded
    }
}

// MARK: - System Security Audit & Persistence

public enum AuditStatus: String, Codable, Sendable {
    case pass = "안전"
    case warning = "주의"
    case fail = "취약"
    case unknown = "확인 불가"
}

public enum HardeningAction: String, Codable, Sendable {
    case enableFirewall
    case enableStealthMode
    case disableRemoteLogin
    case enableGatekeeper
    case openFileVaultSettings
    case openSharingSettings
    case openPrivacySettings
    case openProfilesSettings
    case openNetworkSettings
}

public struct SecurityAuditItem: Identifiable, Codable, Sendable {
    public let id: String
    public let category: String
    public let title: String
    public let status: AuditStatus
    public let currentValue: String
    public let recommendation: String
    public let weight: Int
    public let fixAction: HardeningAction?

    public init(
        id: String,
        category: String,
        title: String,
        status: AuditStatus,
        currentValue: String,
        recommendation: String,
        weight: Int,
        fixAction: HardeningAction? = nil
    ) {
        self.id = id
        self.category = category
        self.title = title
        self.status = status
        self.currentValue = currentValue
        self.recommendation = recommendation
        self.weight = weight
        self.fixAction = fixAction
    }
}

public enum PersistenceDomain: String, Codable, Sendable {
    case userLaunchAgent = "사용자 LaunchAgent"
    case globalLaunchAgent = "전역 LaunchAgent"
    case globalLaunchDaemon = "시스템 LaunchDaemon"
    case securityPlugin = "인증 플러그인"
    case browserExtension = "브라우저 확장프로그램"
    case cronJob = "Cron 작업"
    case shellProfile = "셸 시작 스크립트"
    case gitHook = "Git 전역 훅"
}

public struct PersistenceItem: Identifiable, Hashable, Codable, Sendable {
    public let id: String
    public let label: String
    public let path: String
    public let domain: PersistenceDomain
    public let program: String
    public let runAtLoad: Bool
    public let keepAlive: Bool
    public let codeSignStatus: CodeSignStatus
    public let riskLevel: ThreatSeverity
    public let riskReasons: [String]

    public init(
        id: String,
        label: String,
        path: String,
        domain: PersistenceDomain,
        program: String,
        runAtLoad: Bool,
        keepAlive: Bool,
        codeSignStatus: CodeSignStatus,
        riskLevel: ThreatSeverity,
        riskReasons: [String]
    ) {
        self.id = id
        self.label = label
        self.path = path
        self.domain = domain
        self.program = program
        self.runAtLoad = runAtLoad
        self.keepAlive = keepAlive
        self.codeSignStatus = codeSignStatus
        self.riskLevel = riskLevel
        self.riskReasons = riskReasons
    }
}

public struct SuspiciousProcess: Identifiable, Hashable, Codable, Sendable {
    public let id: String
    public let pid: Int32
    public let ppid: Int32
    public let user: String
    public let cpuPercent: Double
    public let name: String
    public let executablePath: String
    public let commandLine: String
    public let riskLevel: ThreatSeverity
    public let riskReasons: [String]

    public init(
        pid: Int32,
        ppid: Int32,
        user: String,
        cpuPercent: Double,
        name: String,
        executablePath: String,
        commandLine: String,
        riskLevel: ThreatSeverity,
        riskReasons: [String]
    ) {
        self.id = "\(pid)-\(name)"
        self.pid = pid
        self.ppid = ppid
        self.user = user
        self.cpuPercent = cpuPercent
        self.name = name
        self.executablePath = executablePath
        self.commandLine = commandLine
        self.riskLevel = riskLevel
        self.riskReasons = riskReasons
    }
}

// MARK: - Malware & Quarantine

public enum ScanEngine: String, Codable, Sendable {
    case signature = "해시 시그니처"
    case threatIntelHash = "위협 인텔리전스 해시"
    case heuristic = "휴리스틱 분석"
    case machOAnomaly = "바이너리 위장 탐지"
    case yara = "YARA 룰 엔진"
    case clamAV = "ClamAV"
}

public struct MalwareFinding: Identifiable, Hashable, Codable, Sendable {
    public let id: UUID
    public let filePath: String
    public let sha256: String
    public let threatName: String
    public let engine: ScanEngine
    public let severity: ThreatSeverity
    public let reason: String
    public let detectedAt: Date
    public var isQuarantined: Bool

    public init(
        id: UUID = UUID(),
        filePath: String,
        sha256: String,
        threatName: String,
        engine: ScanEngine,
        severity: ThreatSeverity,
        reason: String,
        detectedAt: Date = Date(),
        isQuarantined: Bool = false
    ) {
        self.id = id
        self.filePath = filePath
        self.sha256 = sha256
        self.threatName = threatName
        self.engine = engine
        self.severity = severity
        self.reason = reason
        self.detectedAt = detectedAt
        self.isQuarantined = isQuarantined
    }
}

public struct QuarantineEntry: Identifiable, Hashable, Codable, Sendable {
    public let id: UUID
    public let originalPath: String
    public let quarantinedFileName: String
    public let originalPermissions: Int
    public let sha256: String
    public let threatName: String
    public let reason: String
    public let fileSize: Int64
    public let quarantinedAt: Date

    public init(
        id: UUID = UUID(),
        originalPath: String,
        quarantinedFileName: String,
        originalPermissions: Int,
        sha256: String,
        threatName: String,
        reason: String,
        fileSize: Int64,
        quarantinedAt: Date = Date()
    ) {
        self.id = id
        self.originalPath = originalPath
        self.quarantinedFileName = quarantinedFileName
        self.originalPermissions = originalPermissions
        self.sha256 = sha256
        self.threatName = threatName
        self.reason = reason
        self.fileSize = fileSize
        self.quarantinedAt = quarantinedAt
    }
}

public struct ScanProgress: Sendable {
    public var isScanning: Bool
    public var scannedFiles: Int
    public var totalFiles: Int
    public var currentFile: String
    public var findingsCount: Int
    public var scanModeLabel: String

    public init(
        isScanning: Bool = false,
        scannedFiles: Int = 0,
        totalFiles: Int = 0,
        currentFile: String = "",
        findingsCount: Int = 0,
        scanModeLabel: String = ""
    ) {
        self.isScanning = isScanning
        self.scannedFiles = scannedFiles
        self.totalFiles = totalFiles
        self.currentFile = currentFile
        self.findingsCount = findingsCount
        self.scanModeLabel = scanModeLabel
    }

    public var fractionCompleted: Double {
        guard totalFiles > 0 else { return isScanning ? 0.05 : 0 }
        return min(1.0, Double(scannedFiles) / Double(totalFiles))
    }
}

// MARK: - Alerts & Activity Log

public enum AlertCategory: String, Codable, CaseIterable, Sendable {
    case network = "외부접속"
    case intrusion = "해킹·침투"
    case malware = "바이러스"
    case system = "시스템"
}

public enum AlertActionKind: Codable, Hashable, Sendable {
    case blockIP(String)
    case killProcess(Int32, String)
    case terminateAndBlock(Int32, String, String)
    case quarantineFile(String, String)
    case inspectPersistence(String)
    case clearClipboard
    case none
}

public struct SecurityAlert: Identifiable, Codable, Hashable, Sendable {
    public let id: UUID
    public var timestamp: Date
    public let category: AlertCategory
    public var severity: ThreatSeverity
    public let title: String
    public var details: String
    public var actionTaken: String?
    public let recommendedAction: String
    public let pendingAction: AlertActionKind
    public var isResolved: Bool
    public let dedupKey: String?
    public var occurrenceCount: Int

    public init(
        id: UUID = UUID(),
        timestamp: Date = Date(),
        category: AlertCategory,
        severity: ThreatSeverity,
        title: String,
        details: String,
        actionTaken: String? = nil,
        recommendedAction: String = "",
        pendingAction: AlertActionKind = .none,
        isResolved: Bool = false,
        dedupKey: String? = nil,
        occurrenceCount: Int = 1
    ) {
        self.id = id
        self.timestamp = timestamp
        self.category = category
        self.severity = severity
        self.title = title
        self.details = details
        self.actionTaken = actionTaken
        self.recommendedAction = recommendedAction
        self.pendingAction = pendingAction
        self.isResolved = isResolved
        self.dedupKey = dedupKey
        self.occurrenceCount = max(1, occurrenceCount)
    }

    private enum CodingKeys: String, CodingKey {
        case id, timestamp, category, severity, title, details, actionTaken,
             recommendedAction, pendingAction, isResolved, dedupKey, occurrenceCount
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.id = try c.decode(UUID.self, forKey: .id)
        self.timestamp = try c.decode(Date.self, forKey: .timestamp)
        self.category = try c.decode(AlertCategory.self, forKey: .category)
        self.severity = try c.decode(ThreatSeverity.self, forKey: .severity)
        self.title = try c.decode(String.self, forKey: .title)
        self.details = try c.decode(String.self, forKey: .details)
        self.actionTaken = try c.decodeIfPresent(String.self, forKey: .actionTaken)
        self.recommendedAction = try c.decodeIfPresent(String.self, forKey: .recommendedAction) ?? ""
        self.pendingAction = try c.decodeIfPresent(AlertActionKind.self, forKey: .pendingAction) ?? .none
        self.isResolved = try c.decodeIfPresent(Bool.self, forKey: .isResolved) ?? false
        self.dedupKey = try c.decodeIfPresent(String.self, forKey: .dedupKey)
        self.occurrenceCount = max(1, try c.decodeIfPresent(Int.self, forKey: .occurrenceCount) ?? 1)
    }
}

// MARK: - Threat Intelligence & External Engine Status

public struct ThreatIntelSummary: Codable, Sendable {
    public var lastUpdated: Date?
    public var maliciousIPCount: Int
    public var cidrRangeCount: Int
    public var maliciousHashCount: Int
    public var activeFeeds: [String]
    public var lastSyncError: String?

    public init(
        lastUpdated: Date? = nil,
        maliciousIPCount: Int = 0,
        cidrRangeCount: Int = 0,
        maliciousHashCount: Int = 0,
        activeFeeds: [String] = [],
        lastSyncError: String? = nil
    ) {
        self.lastUpdated = lastUpdated
        self.maliciousIPCount = maliciousIPCount
        self.cidrRangeCount = cidrRangeCount
        self.maliciousHashCount = maliciousHashCount
        self.activeFeeds = activeFeeds
        self.lastSyncError = lastSyncError
    }
}

public struct ExternalEnginesStatus: Sendable {
    public var brewPath: String?
    public var clamscanPath: String?
    public var freshclamPath: String?
    public var clamAVDatabaseDate: Date?
    public var yaraPath: String?
    public var yaraRuleFileCount: Int

    public init(
        brewPath: String? = nil,
        clamscanPath: String? = nil,
        freshclamPath: String? = nil,
        clamAVDatabaseDate: Date? = nil,
        yaraPath: String? = nil,
        yaraRuleFileCount: Int = 0
    ) {
        self.brewPath = brewPath
        self.clamscanPath = clamscanPath
        self.freshclamPath = freshclamPath
        self.clamAVDatabaseDate = clamAVDatabaseDate
        self.yaraPath = yaraPath
        self.yaraRuleFileCount = yaraRuleFileCount
    }

    public var isClamAVInstalled: Bool { clamscanPath != nil }
    public var isYaraInstalled: Bool { yaraPath != nil }
}

public struct EnginePerformanceMetrics: Equatable, Sendable {
    public var lastNetworkScanMs: Double
    public var lastProcessScanMs: Double
    public var lastAuditScanMs: Double
    public var residentMemoryMB: Double
    public var scanCacheEntryCount: Int
    public var remoteYaraSyncedAt: Date?

    public init(
        lastNetworkScanMs: Double = 0,
        lastProcessScanMs: Double = 0,
        lastAuditScanMs: Double = 0,
        residentMemoryMB: Double = 0,
        scanCacheEntryCount: Int = 0,
        remoteYaraSyncedAt: Date? = nil
    ) {
        self.lastNetworkScanMs = lastNetworkScanMs
        self.lastProcessScanMs = lastProcessScanMs
        self.lastAuditScanMs = lastAuditScanMs
        self.residentMemoryMB = residentMemoryMB
        self.scanCacheEntryCount = scanCacheEntryCount
        self.remoteYaraSyncedAt = remoteYaraSyncedAt
    }
}

// MARK: - Software Auto-Update Models

public struct AppReleaseInfo: Codable, Equatable, Sendable {
    public let version: String
    public let tagName: String
    public let title: String
    public let releaseNotes: String
    public let htmlURL: URL
    public let dmgDownloadURL: URL
    public let sha256URL: URL?
    public let publishedAt: Date?

    public init(
        version: String,
        tagName: String,
        title: String,
        releaseNotes: String,
        htmlURL: URL,
        dmgDownloadURL: URL,
        sha256URL: URL? = nil,
        publishedAt: Date? = nil
    ) {
        self.version = version
        self.tagName = tagName
        self.title = title
        self.releaseNotes = releaseNotes
        self.htmlURL = htmlURL
        self.dmgDownloadURL = dmgDownloadURL
        self.sha256URL = sha256URL
        self.publishedAt = publishedAt
    }
}

public enum UpdateStatus: Equatable, Sendable {
    case idle
    case checking
    case upToDate(currentVersion: String, checkedAt: Date)
    case updateAvailable(AppReleaseInfo)
    case downloading(progress: Double, message: String)
    case installing(message: String)
    case failed(String)
}

public enum ScheduledScanCadence: String, Codable, CaseIterable, Identifiable, Sendable {
    case off = "off"
    case daily = "daily"
    case weekly = "weekly"

    public var id: String { rawValue }

    public var displayName: String {
        switch self {
        case .off: return "사용 안 함 (수동)"
        case .daily: return "매일 자동 빠른 검사"
        case .weekly: return "매주 자동 빠른 검사"
        }
    }

    public var intervalSeconds: TimeInterval {
        switch self {
        case .off: return .infinity
        case .daily: return 24 * 3600
        case .weekly: return 7 * 24 * 3600
        }
    }
}

public struct ScoreHistoryPoint: Identifiable, Codable, Equatable, Sendable {
    public let id: String
    public let date: Date
    public var score: Int
    public var unresolvedAlerts: Int
    public var externalConnections: Int

    public init(id: String, date: Date, score: Int, unresolvedAlerts: Int, externalConnections: Int) {
        self.id = id
        self.date = date
        self.score = score
        self.unresolvedAlerts = unresolvedAlerts
        self.externalConnections = externalConnections
    }
}

public struct NetworkAnomaly: Identifiable, Equatable, Sendable {
    public enum Kind: String, Sendable {
        case newListeningPort = "신규 외부 포트 개방"
        case externalFanOut = "대량 외부 접속 버스트"
    }

    public let id: String
    public let kind: Kind
    public let severity: ThreatSeverity
    public let pid: Int32
    public let processName: String
    public let title: String
    public let details: String
    public let remoteAddress: String

    public init(
        id: String,
        kind: Kind,
        severity: ThreatSeverity,
        pid: Int32,
        processName: String,
        title: String,
        details: String,
        remoteAddress: String = ""
    ) {
        self.id = id
        self.kind = kind
        self.severity = severity
        self.pid = pid
        self.processName = processName
        self.title = title
        self.details = details
        self.remoteAddress = remoteAddress
    }
}

public struct ProcessInspectionSnapshot: Identifiable, Equatable, Sendable {
    public let id: String
    public let pid: Int32
    public let ppid: Int32
    public let user: String
    public let processName: String
    public let executablePath: String
    public let commandLine: String
    public let parentChain: [String]
    public let codeSignStatus: CodeSignStatus
    public let signingAuthority: String
    public let localEndpoint: String
    public let remoteEndpoint: String
    public let remoteAddress: String
    public let remoteHostname: String
    public let serviceLabel: String?
    public let riskLevel: ThreatSeverity
    public let riskReasons: [String]
    public let siblingEndpoints: [String]

    public init(
        id: String,
        pid: Int32,
        ppid: Int32,
        user: String,
        processName: String,
        executablePath: String,
        commandLine: String,
        parentChain: [String],
        codeSignStatus: CodeSignStatus,
        signingAuthority: String,
        localEndpoint: String,
        remoteEndpoint: String,
        remoteAddress: String,
        remoteHostname: String,
        serviceLabel: String?,
        riskLevel: ThreatSeverity,
        riskReasons: [String],
        siblingEndpoints: [String]
    ) {
        self.id = id
        self.pid = pid
        self.ppid = ppid
        self.user = user
        self.processName = processName
        self.executablePath = executablePath
        self.commandLine = commandLine
        self.parentChain = parentChain
        self.codeSignStatus = codeSignStatus
        self.signingAuthority = signingAuthority
        self.localEndpoint = localEndpoint
        self.remoteEndpoint = remoteEndpoint
        self.remoteAddress = remoteAddress
        self.remoteHostname = remoteHostname
        self.serviceLabel = serviceLabel
        self.riskLevel = riskLevel
        self.riskReasons = riskReasons
        self.siblingEndpoints = siblingEndpoints
    }
}

public struct CanaryStatus: Equatable, Sendable {
    public var isActive: Bool
    public var monitoredDirectory: String
    public var fileCount: Int
    public var lastVerifiedAt: Date?
    public var lastAlertAt: Date?

    public init(
        isActive: Bool = false,
        monitoredDirectory: String = "",
        fileCount: Int = 0,
        lastVerifiedAt: Date? = nil,
        lastAlertAt: Date? = nil
    ) {
        self.isActive = isActive
        self.monitoredDirectory = monitoredDirectory
        self.fileCount = fileCount
        self.lastVerifiedAt = lastVerifiedAt
        self.lastAlertAt = lastAlertAt
    }
}

// MARK: - Settings

public struct ShieldSettings: Codable, Sendable {
    public var responseMode: ResponseMode
    public var realtimeProtectionEnabled: Bool
    public var monitorNetworkEnabled: Bool
    public var monitorPersistenceEnabled: Bool
    public var monitorDownloadsEnabled: Bool
    public var monitorVolumesEnabled: Bool
    public var clipboardGuardEnabled: Bool
    public var ransomwareCanaryEnabled: Bool
    public var notificationsEnabled: Bool
    public var autoSyncThreatIntel: Bool
    public var autoCheckUpdates: Bool
    public var networkPollIntervalSeconds: Int
    public var scheduledScanCadence: ScheduledScanCadence
    public var scheduledScanHour: Int
    public var trustedProcessNames: [String]
    public var trustedIPs: [String]
    public var trustedPersistenceLabels: [String]
    public var excludedScanPaths: [String]
    public var trustedClickFixPatterns: [String]

    public init(
        responseMode: ResponseMode = .askBeforeAction,
        realtimeProtectionEnabled: Bool = true,
        monitorNetworkEnabled: Bool = true,
        monitorPersistenceEnabled: Bool = true,
        monitorDownloadsEnabled: Bool = true,
        monitorVolumesEnabled: Bool = true,
        clipboardGuardEnabled: Bool = true,
        ransomwareCanaryEnabled: Bool = true,
        notificationsEnabled: Bool = true,
        autoSyncThreatIntel: Bool = true,
        autoCheckUpdates: Bool = true,
        networkPollIntervalSeconds: Int = 8,
        scheduledScanCadence: ScheduledScanCadence = .daily,
        scheduledScanHour: Int = 10,
        trustedProcessNames: [String] = [],
        trustedIPs: [String] = [],
        trustedPersistenceLabels: [String] = [],
        excludedScanPaths: [String] = [],
        trustedClickFixPatterns: [String] = []
    ) {
        self.responseMode = responseMode
        self.realtimeProtectionEnabled = realtimeProtectionEnabled
        self.monitorNetworkEnabled = monitorNetworkEnabled
        self.monitorPersistenceEnabled = monitorPersistenceEnabled
        self.monitorDownloadsEnabled = monitorDownloadsEnabled
        self.monitorVolumesEnabled = monitorVolumesEnabled
        self.clipboardGuardEnabled = clipboardGuardEnabled
        self.ransomwareCanaryEnabled = ransomwareCanaryEnabled
        self.notificationsEnabled = notificationsEnabled
        self.autoSyncThreatIntel = autoSyncThreatIntel
        self.autoCheckUpdates = autoCheckUpdates
        self.networkPollIntervalSeconds = networkPollIntervalSeconds
        self.scheduledScanCadence = scheduledScanCadence
        self.scheduledScanHour = scheduledScanHour
        self.trustedProcessNames = trustedProcessNames
        self.trustedIPs = trustedIPs
        self.trustedPersistenceLabels = trustedPersistenceLabels
        self.excludedScanPaths = excludedScanPaths
        self.trustedClickFixPatterns = trustedClickFixPatterns
    }

    private enum CodingKeys: String, CodingKey {
        case responseMode, realtimeProtectionEnabled, monitorNetworkEnabled,
             monitorPersistenceEnabled, monitorDownloadsEnabled, monitorVolumesEnabled,
             clipboardGuardEnabled, ransomwareCanaryEnabled, notificationsEnabled, autoSyncThreatIntel,
             autoCheckUpdates, networkPollIntervalSeconds, scheduledScanCadence, scheduledScanHour,
             trustedProcessNames, trustedIPs, trustedPersistenceLabels, excludedScanPaths,
             trustedClickFixPatterns
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.responseMode = try c.decodeIfPresent(ResponseMode.self, forKey: .responseMode) ?? .askBeforeAction
        self.realtimeProtectionEnabled = try c.decodeIfPresent(Bool.self, forKey: .realtimeProtectionEnabled) ?? true
        self.monitorNetworkEnabled = try c.decodeIfPresent(Bool.self, forKey: .monitorNetworkEnabled) ?? true
        self.monitorPersistenceEnabled = try c.decodeIfPresent(Bool.self, forKey: .monitorPersistenceEnabled) ?? true
        self.monitorDownloadsEnabled = try c.decodeIfPresent(Bool.self, forKey: .monitorDownloadsEnabled) ?? true
        self.monitorVolumesEnabled = try c.decodeIfPresent(Bool.self, forKey: .monitorVolumesEnabled) ?? true
        self.clipboardGuardEnabled = try c.decodeIfPresent(Bool.self, forKey: .clipboardGuardEnabled) ?? true
        self.ransomwareCanaryEnabled = try c.decodeIfPresent(Bool.self, forKey: .ransomwareCanaryEnabled) ?? true
        self.notificationsEnabled = try c.decodeIfPresent(Bool.self, forKey: .notificationsEnabled) ?? true
        self.autoSyncThreatIntel = try c.decodeIfPresent(Bool.self, forKey: .autoSyncThreatIntel) ?? true
        self.autoCheckUpdates = try c.decodeIfPresent(Bool.self, forKey: .autoCheckUpdates) ?? true
        self.networkPollIntervalSeconds = try c.decodeIfPresent(Int.self, forKey: .networkPollIntervalSeconds) ?? 8
        self.scheduledScanCadence = try c.decodeIfPresent(ScheduledScanCadence.self, forKey: .scheduledScanCadence) ?? .daily
        self.scheduledScanHour = try c.decodeIfPresent(Int.self, forKey: .scheduledScanHour) ?? 10
        self.trustedProcessNames = try c.decodeIfPresent([String].self, forKey: .trustedProcessNames) ?? []
        self.trustedIPs = try c.decodeIfPresent([String].self, forKey: .trustedIPs) ?? []
        self.trustedPersistenceLabels = try c.decodeIfPresent([String].self, forKey: .trustedPersistenceLabels) ?? []
        self.excludedScanPaths = try c.decodeIfPresent([String].self, forKey: .excludedScanPaths) ?? []
        self.trustedClickFixPatterns = try c.decodeIfPresent([String].self, forKey: .trustedClickFixPatterns) ?? []
    }
}

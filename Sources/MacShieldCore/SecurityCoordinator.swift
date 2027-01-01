import Foundation
import Combine

@MainActor
public final class SecurityCoordinator: ObservableObject {
    // Services
    public let networkService: NetworkMonitorService
    public let auditService: IntrusionAuditService
    public let malwareService: MalwareScannerService
    public let threatIntelService: ThreatIntelService
    public let externalEnginesService: ExternalEnginesService
    public let loginItemService: LoginItemService
    public let updateService: AutoUpdateService
    public let remoteRulesService: RemoteRulesService
    public let clipboardGuardService: ClipboardGuardService
    public let ransomwareCanaryService: RansomwareCanaryService

    // Published State
    @Published public var settings: ShieldSettings
    @Published public var connections: [NetworkConnection] = []
    @Published public var firewallStatus: FirewallStatus = FirewallStatus()
    @Published public var blockedIPs: [BlockedIP] = []
    @Published public var auditItems: [SecurityAuditItem] = []
    @Published public var persistenceItems: [PersistenceItem] = []
    @Published public var suspiciousProcesses: [SuspiciousProcess] = []
    @Published public var malwareFindings: [MalwareFinding] = []
    @Published public var quarantineEntries: [QuarantineEntry] = []
    @Published public var alerts: [SecurityAlert] = []
    @Published public var scanProgress: ScanProgress = ScanProgress()
    @Published public var threatIntelSummary: ThreatIntelSummary = ThreatIntelSummary()
    @Published public var externalEnginesStatus: ExternalEnginesStatus = ExternalEnginesStatus()
    @Published public var isAutoStartEnabled: Bool = false
    @Published public var updateStatus: UpdateStatus = .idle
    @Published public var remoteRulesSummary: RemoteRulesSummary = RemoteRulesSummary()
    @Published public var performanceMetrics: EnginePerformanceMetrics = EnginePerformanceMetrics()
    @Published public var scoreHistory: [ScoreHistoryPoint] = []
    @Published public var lastScheduledScanAt: Date?
    @Published public var canaryStatus: CanaryStatus = CanaryStatus()

    @Published public var isRefreshingNetwork: Bool = false
    @Published public var isRefreshingAudit: Bool = false
    @Published public var isSyncingThreatIntel: Bool = false
    @Published public var isSyncingRemoteRules: Bool = false
    @Published public var isInstallingEngine: Bool = false
    @Published public var engineInstallStatusMessage: String?
    @Published public var lastRefreshTime: Date?
    @Published public var statusBannerMessage: String?
    @Published public var clamAVPath: String?

    // Private Watchers & Tasks
    private var hasStartedProtection: Bool = false
    private var realtimeLoopTask: Task<Void, Never>?
    private var clipboardLoopTask: Task<Void, Never>?
    private var periodicSyncTask: Task<Void, Never>?
    private var scheduledScanTask: Task<Void, Never>?
    private var scanTask: Task<Void, Never>?
    private var downloadsWatcher: DirectoryWatcher?
    private var volumesWatcher: DirectoryWatcher?
    private var userLaunchAgentWatcher: DirectoryWatcher?
    private var globalLaunchAgentWatcher: DirectoryWatcher?
    private var knownListeningKeys: Set<String> = []

    private let settingsKey = "com.macshield.settings.v1"
    private let lastScheduledScanKey = "com.macshield.lastScheduledScanAt"
    private let userDefaults: UserDefaults
    private let alertsFileURL: URL
    private let scoreHistoryFileURL: URL

    public init(
        networkService: NetworkMonitorService = NetworkMonitorService(),
        auditService: IntrusionAuditService = IntrusionAuditService(),
        malwareService: MalwareScannerService = MalwareScannerService(),
        threatIntelService: ThreatIntelService = ThreatIntelService(),
        externalEnginesService: ExternalEnginesService = ExternalEnginesService(),
        loginItemService: LoginItemService = LoginItemService(),
        updateService: AutoUpdateService = AutoUpdateService(),
        remoteRulesService: RemoteRulesService = RemoteRulesService(),
        clipboardGuardService: ClipboardGuardService = ClipboardGuardService(),
        ransomwareCanaryService: RansomwareCanaryService? = nil,
        storageDirectory: URL? = nil,
        userDefaults: UserDefaults = .standard
    ) {
        self.networkService = networkService
        self.auditService = auditService
        self.malwareService = malwareService
        self.threatIntelService = threatIntelService
        self.externalEnginesService = externalEnginesService
        self.loginItemService = loginItemService
        self.updateService = updateService
        self.remoteRulesService = remoteRulesService
        self.clipboardGuardService = clipboardGuardService
        self.userDefaults = userDefaults

        let baseDir = storageDirectory ?? FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent(".macshield")
        try? FileManager.default.createDirectory(at: baseDir, withIntermediateDirectories: true)
        self.ransomwareCanaryService = ransomwareCanaryService ?? RansomwareCanaryService(canaryDirectory: baseDir.appendingPathComponent("canary"))
        self.alertsFileURL = baseDir.appendingPathComponent("alerts.json")
        self.scoreHistoryFileURL = baseDir.appendingPathComponent("score_history.json")

        if let data = userDefaults.data(forKey: settingsKey),
           let decoded = try? JSONDecoder().decode(ShieldSettings.self, from: data) {
            self.settings = decoded
        } else {
            self.settings = ShieldSettings()
        }

        self.blockedIPs = networkService.loadBlockedIPs()
        self.quarantineEntries = malwareService.loadQuarantineEntries()
        self.externalEnginesStatus = externalEnginesService.detectStatus()
        self.clamAVPath = externalEnginesStatus.clamscanPath
        self.threatIntelSummary = threatIntelService.currentSummary()
        self.remoteRulesSummary = remoteRulesService.currentSummary()
        self.isAutoStartEnabled = loginItemService.isAutoStartEnabled()
        self.performanceMetrics = EnginePerformanceMetrics(
            residentMemoryMB: NativeProcessScanner.currentProcessResidentMemoryMB(),
            scanCacheEntryCount: malwareService.scanCacheEntryCount(),
            remoteYaraSyncedAt: externalEnginesService.lastRemoteYaraSyncDate()
        )
        self.alerts = Self.deduplicateAlerts(loadPersistedAlerts())
        self.scoreHistory = loadScoreHistory()
        self.canaryStatus = self.ransomwareCanaryService.currentStatus()
        if let ts = userDefaults.object(forKey: lastScheduledScanKey) as? Double, ts > 0 {
            self.lastScheduledScanAt = Date(timeIntervalSince1970: ts)
        }

        NotificationService.shared.requestAuthorizationIfPossible()
    }

    // MARK: - Computed Metrics

    public var securityScore: Int {
        IntrusionAuditService.calculateSecurityScore(
            auditItems: auditItems,
            unresolvedAlerts: unresolvedAlerts,
            suspiciousProcessCount: suspiciousProcesses.count
        )
    }

    public var unresolvedAlerts: [SecurityAlert] {
        alerts.filter { !$0.isResolved }
    }

    public var externalConnectionCount: Int {
        connections.filter(\.isExternal).count
    }

    public var listeningPortCount: Int {
        connections.filter(\.isListening).count
    }

    public var riskyConnectionCount: Int {
        connections.filter { $0.riskLevel >= .medium }.count
    }

    public var suspiciousPersistenceCount: Int {
        persistenceItems.filter { $0.riskLevel >= .medium }.count
    }

    public var overallThreatLevel: ThreatSeverity {
        let maxAlert = unresolvedAlerts.map(\.severity).max() ?? .info
        let maxConn = connections.map(\.riskLevel).max() ?? .info
        let maxProc = suspiciousProcesses.map(\.riskLevel).max() ?? .info
        let maxMalware = malwareFindings.filter { !$0.isQuarantined }.map(\.severity).max() ?? .info
        return max(max(maxAlert, maxConn), max(maxProc, maxMalware))
    }

    public var currentAppVersion: String {
        AutoUpdateService.currentAppVersion
    }

    public var availableUpdate: AppReleaseInfo? {
        if case .updateAvailable(let info) = updateStatus {
            return info
        }
        return nil
    }

    public var isUpdatingApp: Bool {
        switch updateStatus {
        case .checking, .downloading, .installing:
            return true
        default:
            return false
        }
    }

    public var nextScheduledScanSummary: String {
        switch settings.scheduledScanCadence {
        case .off:
            return "자동 예약 검사 꺼짐"
        case .daily:
            return String(format: "매일 %02d:00 자동 빠른 검사", settings.scheduledScanHour)
        case .weekly:
            return String(format: "매주 %02d:00 자동 빠른 검사", settings.scheduledScanHour)
        }
    }

    nonisolated public static func isScheduledScanDue(
        cadence: ScheduledScanCadence,
        scheduledHour: Int,
        lastRun: Date?,
        now: Date = Date(),
        calendar: Calendar = .current
    ) -> Bool {
        guard cadence != .off else { return false }
        let clampedHour = max(0, min(23, scheduledHour))
        let currentHour = calendar.component(.hour, from: now)
        guard currentHour >= clampedHour else { return false }

        guard let lastRun else { return true }

        switch cadence {
        case .off:
            return false
        case .daily:
            return !calendar.isDate(lastRun, inSameDayAs: now)
        case .weekly:
            return now.timeIntervalSince(lastRun) >= 7 * 24 * 3600 - 1800
        }
    }

    // MARK: - Lifecycle & Realtime Watchers

    public func startProtection() {
        guard !hasStartedProtection else { return }
        hasStartedProtection = true
        Task {
            await refreshAll()
            if settings.autoSyncThreatIntel {
                let staleIntel = threatIntelSummary.lastUpdated.map { Date().timeIntervalSince($0) > 6 * 3600 } ?? true
                if staleIntel {
                    await syncThreatIntel(silent: true)
                }
                let staleRules = remoteRulesSummary.lastSyncedAt.map { Date().timeIntervalSince($0) > 6 * 3600 } ?? true
                if staleRules {
                    await syncRemoteRules(silent: true)
                }
            }
            if settings.autoCheckUpdates {
                await checkForUpdates(silent: true)
            }
        }
        restartWatchers()
        startPeriodicCloudSyncLoop()
        startScheduledScanLoop()
    }

    public func stopProtection() {
        stopRealtimeWatchers()
        periodicSyncTask?.cancel()
        periodicSyncTask = nil
        scheduledScanTask?.cancel()
        scheduledScanTask = nil
    }

    private func stopRealtimeWatchers() {
        realtimeLoopTask?.cancel()
        realtimeLoopTask = nil
        clipboardLoopTask?.cancel()
        clipboardLoopTask = nil
        downloadsWatcher?.stop()
        volumesWatcher?.stop()
        userLaunchAgentWatcher?.stop()
        globalLaunchAgentWatcher?.stop()
        ransomwareCanaryService.stop()
        canaryStatus = ransomwareCanaryService.currentStatus()
    }

    private func startScheduledScanLoop() {
        scheduledScanTask?.cancel()
        scheduledScanTask = nil
        guard settings.scheduledScanCadence != .off else { return }

        scheduledScanTask = Task { [weak self] in
            // Initial grace delay after app launch before evaluating scheduled scan
            try? await Task.sleep(nanoseconds: 90 * 1_000_000_000)
            while !Task.isCancelled {
                guard let self else { break }
                if !self.scanProgress.isScanning,
                   Self.isScheduledScanDue(
                       cadence: self.settings.scheduledScanCadence,
                       scheduledHour: self.settings.scheduledScanHour,
                       lastRun: self.lastScheduledScanAt
                   ) {
                    let now = Date()
                    self.lastScheduledScanAt = now
                    self.userDefaults.set(now.timeIntervalSince1970, forKey: self.lastScheduledScanKey)
                    self.showBanner("예약된 자동 빠른 악성코드 검사를 시작합니다.")
                    self.startQuickScan()
                }
                // Check again every 30 minutes
                try? await Task.sleep(nanoseconds: 1800 * 1_000_000_000)
            }
        }
    }

    private func startPeriodicCloudSyncLoop() {
        periodicSyncTask?.cancel()
        periodicSyncTask = Task { [weak self] in
            // Lightweight check every 6 hours for new remote rules & app releases
            let sixHoursNanos: UInt64 = 6 * 3600 * 1_000_000_000
            while !Task.isCancelled {
                try? await Task.sleep(nanoseconds: sixHoursNanos)
                if Task.isCancelled { break }
                guard let self else { break }
                if self.settings.autoSyncThreatIntel {
                    await self.syncRemoteRules(silent: true)
                    await self.syncThreatIntel(silent: true)
                }
                if self.settings.autoCheckUpdates {
                    await self.checkForUpdates(silent: true)
                }
            }
        }
    }

    public func updateSettings(_ transform: (inout ShieldSettings) -> Void) {
        transform(&settings)
        if let data = try? JSONEncoder().encode(settings) {
            userDefaults.set(data, forKey: settingsKey)
        }
        restartWatchers()
        startScheduledScanLoop()
    }

    public func restartWatchers() {
        stopRealtimeWatchers()
        guard settings.realtimeProtectionEnabled else { return }

        let home = FileManager.default.homeDirectoryForCurrentUser.path

        if settings.monitorDownloadsEnabled {
            let watcher = DirectoryWatcher(path: "\(home)/Downloads") { [weak self] newFiles in
                Task { @MainActor [weak self] in
                    await self?.handleNewDownloadedFiles(newFiles)
                }
            }
            watcher.start()
            downloadsWatcher = watcher
        }

        if settings.monitorVolumesEnabled {
            let volWatcher = DirectoryWatcher(path: "/Volumes") { [weak self] newVolumes in
                Task { @MainActor [weak self] in
                    await self?.handleNewMountedVolumes(newVolumes)
                }
            }
            volWatcher.start()
            volumesWatcher = volWatcher
        }

        if settings.clipboardGuardEnabled {
            clipboardGuardService.syncCurrentChangeCount()
            clipboardLoopTask = Task { [weak self] in
                while !Task.isCancelled {
                    try? await Task.sleep(nanoseconds: 1_500_000_000)
                    if Task.isCancelled { break }
                    guard let self else { break }
                    if let finding = self.clipboardGuardService.checkForNewThreat(
                        extraTrustedHosts: self.remoteRulesService.currentRules().trustedInstallerHosts,
                        customPatterns: self.settings.trustedClickFixPatterns
                    ) {
                        await self.dispatchThreatAlert(
                            category: .intrusion,
                            severity: finding.severity,
                            title: "ClickFix 악성 명령어 복사 탐지: \(finding.threatName)",
                            details: "\(finding.reason)\n내용: \(finding.snippet)",
                            recommendedAction: "터미널에 붙여넣지 말고 즉시 클립보드를 비우세요.",
                            actionKind: .clearClipboard,
                            dedupKey: "clipboard-\(finding.threatName)-\(finding.snippet.prefix(40))"
                        )
                    }
                }
            }
        }

        if settings.monitorPersistenceEnabled {
            let userWatcher = DirectoryWatcher(path: "\(home)/Library/LaunchAgents") { [weak self] newFiles in
                Task { @MainActor [weak self] in
                    await self?.handlePersistenceChange(newFiles, domainName: "사용자 LaunchAgent")
                }
            }
            userWatcher.start()
            userLaunchAgentWatcher = userWatcher

            let globalWatcher = DirectoryWatcher(path: "/Library/LaunchAgents") { [weak self] newFiles in
                Task { @MainActor [weak self] in
                    await self?.handlePersistenceChange(newFiles, domainName: "전역 LaunchAgent")
                }
            }
            globalWatcher.start()
            globalLaunchAgentWatcher = globalWatcher
        }

        if settings.ransomwareCanaryEnabled {
            ransomwareCanaryService.start { [weak self] violations in
                Task { @MainActor [weak self] in
                    await self?.handleRansomwareCanaryTamper(violations)
                }
            }
            Task { [weak self] in
                try? await Task.sleep(nanoseconds: 400_000_000)
                guard let self else { return }
                self.canaryStatus = self.ransomwareCanaryService.currentStatus()
            }
        }

        realtimeLoopTask = Task { [weak self] in
            while !Task.isCancelled {
                let interval = max(2, self?.settings.networkPollIntervalSeconds ?? 8)
                try? await Task.sleep(nanoseconds: UInt64(interval) * 1_000_000_000)
                if Task.isCancelled { break }
                guard let self else { break }
                if self.settings.monitorNetworkEnabled {
                    await self.refreshNetwork(triggerRealtimeAlerts: true)
                }
                await self.refreshSuspiciousProcesses(triggerRealtimeAlerts: true)
            }
        }
    }

    // MARK: - Refresh Operations

    public func refreshAll() async {
        await withTaskGroup(of: Void.self) { group in
            group.addTask { await self.refreshNetwork(triggerRealtimeAlerts: false) }
            group.addTask { await self.refreshAuditAndPersistence() }
            group.addTask { await self.refreshSuspiciousProcesses(triggerRealtimeAlerts: true) }
        }
        quarantineEntries = malwareService.loadQuarantineEntries()
        blockedIPs = networkService.loadBlockedIPs()
        externalEnginesStatus = externalEnginesService.detectStatus()
        clamAVPath = externalEnginesStatus.clamscanPath
        threatIntelSummary = threatIntelService.currentSummary()
        isAutoStartEnabled = loginItemService.isAutoStartEnabled()
        let autoCleared = reconcileUnresolvedAlerts()
        if autoCleared > 0 {
            showBanner("최신 보안 규칙(\(currentAppVersion)) 재검사 결과, 과거 오탐 알림 \(autoCleared)건을 자동 해소했습니다.")
        }
        lastRefreshTime = Date()
        recordScoreSnapshot()
    }

    public func refreshNetwork(triggerRealtimeAlerts: Bool = false) async {
        guard !isRefreshingNetwork else { return }
        isRefreshingNetwork = true
        defer { isRefreshingNetwork = false }

        let started = CFAbsoluteTimeGetCurrent()
        let trustedProcs = Set(settings.trustedProcessNames)
        let trustedIPSet = Set(settings.trustedIPs)
        let activeRemoteRules = remoteRulesService.currentRules()

        async let conns = networkService.scanConnections(
            trustedProcesses: trustedProcs,
            trustedIPs: trustedIPSet,
            threatIntel: threatIntelService,
            remoteRules: activeRemoteRules
        )
        async let fw = networkService.fetchFirewallStatus()

        let scanned = await conns
        let fwStatus = await fw
        let elapsedMs = (CFAbsoluteTimeGetCurrent() - started) * 1000.0
        self.performanceMetrics.lastNetworkScanMs = elapsedMs
        self.performanceMetrics.residentMemoryMB = NativeProcessScanner.currentProcessResidentMemoryMB()

        // Diff check to avoid redundant SwiftUI view invalidations when nothing changed
        if self.connections != scanned {
            self.connections = scanned
        }
        self.firewallStatus = fwStatus
        let latestBlocked = networkService.loadBlockedIPs()
        if self.blockedIPs != latestBlocked {
            self.blockedIPs = latestBlocked
        }
        self.lastRefreshTime = Date()

        if triggerRealtimeAlerts {
            // Group risky connections by binary path + processName (or Threat Intel C2 IP) so short-lived
            // respawning processes (e.g. Python/CLI tools getting new PIDs) coalesce into ONE alert instead of stacking.
            var groupedByKey: [String: [NetworkConnection]] = [:]
            for conn in scanned where conn.riskLevel >= .high {
                let isIntelHit = conn.riskReasons.contains { $0.contains("위협 인텔리전스") }
                let binaryIdentity = conn.processPath.isEmpty ? conn.processName : conn.processPath
                let key = isIntelHit
                    ? "net-intel-\(conn.processName)-\(conn.remoteAddress)"
                    : "net-bin-\(binaryIdentity)"
                groupedByKey[key, default: []].append(conn)
            }

            for (dedupKey, group) in groupedByKey {
                guard let primary = group.max(by: { $0.riskLevel < $1.riskLevel }) else { continue }
                let endpoints = Array(Set(group.map(\.remoteEndpoint))).sorted().prefix(3).joined(separator: ", ")
                let extraSuffix = group.count > 3 ? " 외 \(group.count - 3)건" : ""
                let reasonSummary = Array(Set(group.flatMap(\.riskReasons))).joined(separator: ", ")
                let signDetail = primary.signingAuthority.isEmpty ? primary.codeSignStatus.rawValue : "\(primary.codeSignStatus.rawValue) (\(primary.signingAuthority))"
                let pathPart = primary.processPath.isEmpty ? "" : "\n경로: \(primary.processPath)"

                let actionKind: AlertActionKind
                if primary.isExternal && !primary.remoteAddress.isEmpty {
                    actionKind = .terminateAndBlock(primary.pid, primary.processName, primary.remoteAddress)
                } else {
                    actionKind = .killProcess(primary.pid, primary.processName)
                }

                await dispatchThreatAlert(
                    category: .network,
                    severity: primary.riskLevel,
                    title: "의심 외부 접속 탐지: \(primary.processName) (PID \(primary.pid))",
                    details: "\(endpoints)\(extraSuffix) — \(reasonSummary)\n서명: \(signDetail)\(pathPart)",
                    recommendedAction: "프로세스를 종료하거나 대상 IP를 PF 방화벽에서 차단하세요.",
                    actionKind: actionKind,
                    dedupKey: dedupKey
                )
            }

            // Detect newly opened external listening ports & mass external IP fan-out bursts
            let anomalies = NetworkMonitorService.detectNetworkAnomalies(
                current: scanned,
                previousListeningKeys: knownListeningKeys,
                trustedProcesses: trustedProcs,
                remoteRules: activeRemoteRules
            )
            for anomaly in anomalies {
                let act: AlertActionKind = anomaly.remoteAddress.isEmpty
                    ? .killProcess(anomaly.pid, anomaly.processName)
                    : .terminateAndBlock(anomaly.pid, anomaly.processName, anomaly.remoteAddress)
                await dispatchThreatAlert(
                    category: .network,
                    severity: anomaly.severity,
                    title: anomaly.title,
                    details: anomaly.details,
                    recommendedAction: "직접 실행한 서버나 앱이 아니라면 프로세스를 종료하고 방화벽을 점검하세요.",
                    actionKind: act,
                    dedupKey: "anomaly-\(anomaly.id)"
                )
            }
        }

        // Update listening-port baseline after anomaly evaluation
        let currentListening = Set(scanned.filter(\.isListening).map(NetworkMonitorService.listeningKey(for:)))
        if !currentListening.isEmpty {
            knownListeningKeys.formUnion(currentListening)
        }
    }

    public func refreshAuditAndPersistence() async {
        guard !isRefreshingAudit else { return }
        isRefreshingAudit = true
        defer { isRefreshingAudit = false }

        let started = CFAbsoluteTimeGetCurrent()
        let trustedLabels = Set(settings.trustedPersistenceLabels)
        let activeRules = remoteRulesService.currentRules()
        async let audit = auditService.runSystemAudit(threatIntel: threatIntelService)
        async let persist = auditService.scanPersistence(trustedLabels: trustedLabels, remoteRules: activeRules)

        self.auditItems = await audit
        self.persistenceItems = await persist
        self.performanceMetrics.lastAuditScanMs = (CFAbsoluteTimeGetCurrent() - started) * 1000.0
        self.performanceMetrics.scanCacheEntryCount = malwareService.scanCacheEntryCount()
        self.lastRefreshTime = Date()
    }

    public func refreshSuspiciousProcesses(triggerRealtimeAlerts: Bool = false) async {
        let started = CFAbsoluteTimeGetCurrent()
        let trustedProcs = Set(settings.trustedProcessNames)
        let externalPIDs = Set(connections.filter(\.isExternal).map(\.pid))
        let activeRules = remoteRulesService.currentRules()
        let found = await auditService.scanSuspiciousProcesses(
            trustedProcesses: trustedProcs,
            externalActivePIDs: externalPIDs,
            remoteRules: activeRules,
            trustedClickFixPatterns: settings.trustedClickFixPatterns
        )
        self.performanceMetrics.lastProcessScanMs = (CFAbsoluteTimeGetCurrent() - started) * 1000.0
        self.performanceMetrics.residentMemoryMB = NativeProcessScanner.currentProcessResidentMemoryMB()
        if self.suspiciousProcesses != found {
            self.suspiciousProcesses = found
        }

        if triggerRealtimeAlerts {
            for proc in found where proc.riskLevel >= .high {
                let key = "proc-\(proc.pid)-\(proc.name)"
                await dispatchThreatAlert(
                    category: .intrusion,
                    severity: proc.riskLevel,
                    title: "의심 프로세스 감지: \(proc.name) (PID \(proc.pid))",
                    details: "\(proc.riskReasons.joined(separator: ", "))\n명령: \(proc.commandLine.prefix(140))",
                    recommendedAction: "악성 행위가 의심되면 즉시 프로세스를 종료하세요.",
                    actionKind: .killProcess(proc.pid, proc.name),
                    dedupKey: key
                )
            }
        }
    }

    // MARK: - Realtime File & Persistence Event Handlers

    private func handleNewDownloadedFiles(_ urls: [URL]) async {
        // Brief pause so browser finishes writing file
        try? await Task.sleep(nanoseconds: 700_000_000)

        let excluded = settings.excludedScanPaths
        for url in urls {
            if MalwareScannerService.isPathExcluded(url.path, excludedPaths: excluded) { continue }
            var detected = malwareService.scanSingleFile(
                at: url,
                threatIntel: threatIntelService,
                remoteRules: remoteRulesService.currentRules()
            )
            if detected == nil && externalEnginesService.detectStatus().isYaraInstalled {
                let yaraHits = await externalEnginesService.runYaraScan(paths: [url]) { [malwareService] target in
                    malwareService.computeSHA256(url: target)
                }
                detected = yaraHits.first
            }
            guard let finding = detected else { continue }
            if !malwareFindings.contains(where: { $0.filePath == finding.filePath }) {
                malwareFindings.insert(finding, at: 0)
            }
            await dispatchThreatAlert(
                category: .malware,
                severity: finding.severity,
                title: "실시간 악성 파일 탐지: \(finding.threatName)",
                details: "파일: \(url.lastPathComponent)\n사유: \(finding.reason)",
                recommendedAction: "즉시 격리함으로 이동하여 실행을 차단하세요.",
                actionKind: .quarantineFile(finding.filePath, finding.threatName),
                dedupKey: "malware-\(finding.filePath)"
            )
        }
    }

    private func handleNewMountedVolumes(_ urls: [URL]) async {
        // Give macOS a moment to finish mounting the DMG volume
        try? await Task.sleep(nanoseconds: 900_000_000)

        let intel = threatIntelService
        let rules = remoteRulesService.currentRules()
        let scanner = malwareService

        for volumeURL in urls {
            let name = volumeURL.lastPathComponent
            if name == "Macintosh HD" || name.hasPrefix("com.apple.") || name == "MacShield Installer" {
                continue
            }
            let findings = await Task.detached(priority: .utility) {
                scanner.scanMountedVolume(at: volumeURL, threatIntel: intel, remoteRules: rules)
            }.value

            for finding in findings {
                if !malwareFindings.contains(where: { $0.filePath == finding.filePath }) {
                    malwareFindings.insert(finding, at: 0)
                }
                await dispatchThreatAlert(
                    category: .malware,
                    severity: finding.severity,
                    title: "마운트된 DMG/볼륨 악성코드 탐지: \(finding.threatName)",
                    details: "볼륨: \(name)\n파일: \(finding.filePath)\n사유: \(finding.reason)",
                    recommendedAction: "해당 DMG의 앱을 절대 실행하지 말고 즉시 볼륨을 추출(Eject) 및 삭제하세요.",
                    actionKind: .quarantineFile(finding.filePath, finding.threatName),
                    dedupKey: "volume-\(finding.filePath)"
                )
            }
        }
    }

    private func handlePersistenceChange(_ urls: [URL], domainName: String) async {
        await refreshAuditAndPersistence()
        let trustedLabels = Set(settings.trustedPersistenceLabels)

        let extraPrefixes = remoteRulesService.currentRules().trustedPersistencePrefixes
        for url in urls where url.pathExtension == "plist" {
            if url.lastPathComponent == "\(LoginItemService.agentLabel).plist" { continue }
            let key = "persist-\(url.path)"
            let matched = persistenceItems.first(where: { $0.path == url.path })

            // Suppress noisy alerts for verified safe LaunchAgents:
            // - Homebrew official services (sh.brew.* / homebrew.mxcl.* running /opt/homebrew/ or /usr/local/)
            // - User-trusted persistence labels
            // - Trusted signed binaries with zero risk flags (.info)
            if let item = matched, item.riskLevel == .info {
                let firstExec = item.program.split(separator: " ", maxSplits: 1).first.map(String.init) ?? ""
                let isBrew = IntrusionAuditService.isSafeHomebrewService(label: item.label, executable: firstExec, extraPrefixes: extraPrefixes)
                let isTrusted = trustedLabels.contains(item.label) || item.codeSignStatus.isTrusted
                if isBrew || isTrusted {
                    continue
                }
            }

            let severity: ThreatSeverity = max(.medium, matched?.riskLevel ?? .medium)
            let nonEmptyReasons = matched?.riskReasons.filter { !$0.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty } ?? []
            let reason: String
            if !nonEmptyReasons.isEmpty {
                reason = nonEmptyReasons.joined(separator: ", ")
            } else if let prog = matched?.program, !prog.isEmpty {
                reason = "새로운 자동 실행 항목(.plist)이 시스템에 등록되었습니다 (실행: \(prog))"
            } else {
                reason = "새로운 자동 실행 항목(.plist)이 시스템에 등록되었습니다."
            }

            await dispatchThreatAlert(
                category: .intrusion,
                severity: severity,
                title: "새 시작 프로그램 등록 감지 (\(domainName))",
                details: "파일: \(url.lastPathComponent)\n상세: \(reason)",
                recommendedAction: "본인이 설치한 앱이 아니라면 해킹·침투 진단 탭에서 비활성화하거나, 직접 등록한 항목이라면 '신뢰'로 표시하세요.",
                actionKind: .inspectPersistence(url.path),
                dedupKey: key
            )
        }
    }

    // MARK: - Automated / User-Confirmed Response Dispatcher

    public func dispatchThreatAlert(
        category: AlertCategory,
        severity: ThreatSeverity,
        title: String,
        details: String,
        recommendedAction: String,
        actionKind: AlertActionKind,
        dedupKey: String? = nil
    ) async {
        let effectiveKey = dedupKey ?? "\(category.rawValue)|\(title)"

        // Deduplicate against existing unresolved alert (or recently resolved identical event within 10 min)
        if let existingIdx = alerts.firstIndex(where: { existing in
            let existingKey = existing.dedupKey ?? "\(existing.category.rawValue)|\(existing.title)"
            guard existingKey == effectiveKey else { return false }
            if !existing.isResolved { return true }
            return Date().timeIntervalSince(existing.timestamp) < 600
        }) {
            alerts[existingIdx].occurrenceCount += 1
            alerts[existingIdx].timestamp = Date()
            if severity > alerts[existingIdx].severity {
                alerts[existingIdx].severity = severity
            }
            if !alerts[existingIdx].isResolved {
                alerts[existingIdx].details = details
            }
            savePersistedAlerts()
            return
        }

        var actionTaken: String? = nil
        var resolved = false

        // Honor selected ResponseMode!
        switch settings.responseMode {
        case .monitorOnly:
            actionTaken = "진단 전용 모드: 알림 기록됨 (자동 변경 없음)"
        case .askBeforeAction:
            actionTaken = nil // waits for user confirmation button
        case .autoRespondCritical:
            if severity == .critical {
                switch actionKind {
                case .quarantineFile(let path, let threatName):
                    if Self.shouldAutoQuarantine(path: path, threatName: threatName, details: details) {
                        let result = malwareService.quarantineFile(at: path, threatName: threatName, reason: details)
                        switch result {
                        case .success:
                            actionTaken = "자동 대응 완료: 치명적 파일을 격리함으로 이동함 (권한 000 잠금)"
                            resolved = true
                            quarantineEntries = malwareService.loadQuarantineEntries()
                            markFindingQuarantined(path: path)
                        case .failure(let err):
                            actionTaken = "자동 격리 실패 (수동 조치 필요): \(err.localizedDescription)"
                        }
                    } else {
                        // Safety guard: do not silently quarantine heuristic/YARA hits inside general user/dev folders
                        actionTaken = nil
                    }
                case .killProcess(let pid, let name):
                    let (ok, msg) = await networkService.terminateProcess(pid: pid, force: true)
                    actionTaken = ok ? "자동 대응 완료: \(name)(PID \(pid)) 강제 종료" : "자동 종료 실패: \(msg)"
                    resolved = ok
                case .terminateAndBlock(let pid, let name, let remoteIP):
                    // Immediately kill the critical reverse-shell/C2 process without needing a password prompt (for user PIDs)
                    let (ok, msg) = await networkService.terminateProcess(pid: pid, force: true)
                    if ok {
                        actionTaken = "자동 대응 완료: 악성 연결 프로세스 \(name)(PID \(pid)) 강제 종료 (필요 시 \(remoteIP) PF 추가 차단)"
                        resolved = true
                    } else {
                        actionTaken = "자동 종료 실패 (수동 차단 필요): \(msg)"
                    }
                case .inspectPersistence(let path):
                    // Automatically neutralize critical user LaunchAgents (no root prompt needed)
                    let home = FileManager.default.homeDirectoryForCurrentUser.path
                    if path.hasPrefix("\(home)/Library/LaunchAgents/") {
                        let stub = PersistenceItem(
                            id: path,
                            label: URL(fileURLWithPath: path).deletingPathExtension().lastPathComponent,
                            path: path,
                            domain: .userLaunchAgent,
                            program: "",
                            runAtLoad: true,
                            keepAlive: false,
                            codeSignStatus: .unknown,
                            riskLevel: .critical,
                            riskReasons: []
                        )
                        let (ok, msg) = await auditService.disablePersistenceItem(stub)
                        actionTaken = ok ? "자동 대응 완료: 악성 사용자 시작 프로그램 비활성화" : "자동 비활성화 실패: \(msg)"
                        resolved = ok
                    } else {
                        actionTaken = nil // System LaunchDaemon requires admin confirmation
                    }
                case .clearClipboard:
                    clipboardGuardService.clearClipboard()
                    actionTaken = "자동 대응 완료: 악성 ClickFix 명령이 포함된 클립보드를 즉시 비웠습니다"
                    resolved = true
                case .blockIP, .none:
                    // PF firewall modification requires macOS admin authorization dialog
                    actionTaken = nil
                }
            }
        }

        let alert = SecurityAlert(
            category: category,
            severity: severity,
            title: title,
            details: details,
            actionTaken: actionTaken,
            recommendedAction: recommendedAction,
            pendingAction: actionKind,
            isResolved: resolved,
            dedupKey: effectiveKey,
            occurrenceCount: 1
        )

        alerts.insert(alert, at: 0)
        if alerts.count > 200 {
            alerts = Array(alerts.prefix(200))
        }
        savePersistedAlerts()

        if settings.notificationsEnabled {
            NotificationService.shared.sendNotification(
                title: "MacShield 보안 경고 [\(severity.displayName)]",
                subtitle: title,
                body: actionTaken ?? recommendedAction,
                critical: severity == .critical
            )
        }
    }

    // MARK: - User Actions (Firewall, Process, Hardening, Malware, Quarantine)

    public func executePendingAction(for alert: SecurityAlert) async {
        switch alert.pendingAction {
        case .blockIP(let ip):
            await blockIP(ip, reason: alert.title)
        case .killProcess(let pid, _):
            await terminateProcess(pid: pid, force: true)
        case .terminateAndBlock(let pid, _, let ip):
            await terminateProcess(pid: pid, force: true)
            await blockIP(ip, reason: alert.title)
        case .quarantineFile(let path, let threat):
            quarantineFile(path: path, threatName: threat, reason: alert.details)
        case .inspectPersistence(let path):
            if let item = persistenceItems.first(where: { $0.path == path }) {
                await disablePersistence(item)
            }
        case .clearClipboard:
            clipboardGuardService.clearClipboard()
            showBanner("악성 명령이 감지된 클립보드를 안전하게 비웠습니다.")
        case .none:
            break
        }
        resolveAlert(alert, note: "사용자 확인 후 조치 완료")
    }

    public func resolveAlert(_ alert: SecurityAlert, note: String = "사용자가 확인 및 무시 처리함") {
        if let idx = alerts.firstIndex(where: { $0.id == alert.id }) {
            alerts[idx].isResolved = true
            if alerts[idx].actionTaken == nil {
                alerts[idx].actionTaken = note
            }
            savePersistedAlerts()
        }
    }

    public func resolveAllAlerts() {
        for idx in alerts.indices where !alerts[idx].isResolved {
            alerts[idx].isResolved = true
            if alerts[idx].actionTaken == nil {
                alerts[idx].actionTaken = "사용자가 일괄 확인 처리함"
            }
        }
        savePersistedAlerts()
        showBanner("모든 미해결 경고를 확인 완료 처리했습니다.")
    }

    public func clearResolvedAlerts() {
        alerts.removeAll { $0.isResolved }
        savePersistedAlerts()
    }

    /// Re-evaluates unresolved historical alerts against the latest detection engine & rules
    /// (runs automatically on app launch / refreshAll / remote rules sync / exclusion changes).
    /// Only clears alerts that are provably safe under the new rules; real threats remain unresolved.
    @discardableResult
    public func reconcileUnresolvedAlerts() -> Int {
        let trustedProcs = Set(settings.trustedProcessNames)
        let trustedIPSet = Set(settings.trustedIPs)
        let trustedLabels = Set(settings.trustedPersistenceLabels)
        let excludedPaths = settings.excludedScanPaths
        let activeRules = remoteRulesService.currentRules()

        var clearedCount = 0
        for idx in alerts.indices where !alerts[idx].isResolved {
            let alert = alerts[idx]
            if let resolutionNote = Self.evaluateHistoricalAlertClearance(
                alert: alert,
                appVersion: currentAppVersion,
                connections: connections,
                persistenceItems: persistenceItems,
                quarantineEntries: quarantineEntries,
                trustedProcesses: trustedProcs,
                trustedIPs: trustedIPSet,
                trustedPersistenceLabels: trustedLabels,
                excludedScanPaths: excludedPaths,
                remoteRules: activeRules,
                malwareFileRescan: { [malwareService, threatIntelService] url in
                    malwareService.scanSingleFile(at: url, threatIntel: threatIntelService, remoteRules: activeRules)
                }
            ) {
                alerts[idx].isResolved = true
                alerts[idx].actionTaken = resolutionNote
                clearedCount += 1
            }
        }

        if clearedCount > 0 {
            savePersistedAlerts()
        }
        return clearedCount
    }

    /// Pure, unit-testable evaluator that determines whether a past unresolved alert is provably
    /// cleared by updated rules/engines, returning a Korean resolution note or `nil` to keep unresolved.
    public nonisolated static func evaluateHistoricalAlertClearance(
        alert: SecurityAlert,
        appVersion: String,
        connections: [NetworkConnection],
        persistenceItems: [PersistenceItem],
        quarantineEntries: [QuarantineEntry],
        trustedProcesses: Set<String>,
        trustedIPs: Set<String>,
        trustedPersistenceLabels: Set<String>,
        excludedScanPaths: [String],
        remoteRules: RemoteSecurityRules?,
        malwareFileRescan: ((URL) -> MalwareFinding?)? = nil
    ) -> String? {
        switch alert.pendingAction {
        case .killProcess(let pid, let name):
            let extractedCmd = extractCommandLine(from: alert.details)
            let lowerCmd = extractedCmd.lowercased()
            // Clear historical false-positive cryptominer alerts caused by git commit / gh release heredoc text
            if alert.details.contains("암호화폐 무단 채굴기") &&
                (lowerCmd.contains("git commit -m") || lowerCmd.contains("gh release create") || lowerCmd.contains("gh issue ")) &&
                !lowerCmd.contains("stratum+tcp://") && !lowerCmd.contains("stratum+ssl://") {
                return "최신 보안 규칙(v\(appVersion)) 재검사 결과 커밋·릴리스 노트 히어독 오탐으로 확인되어 자동 해소됨"
            }
            // Never auto-clear critical reverse shells or cryptominers unless explicitly trusted by user
            if alert.severity == .critical && !trustedProcesses.contains(name) {
                return nil
            }
            if trustedProcesses.contains(name) || (remoteRules?.trustedProcessNames.contains(name) == true) {
                return "신뢰 프로세스(\(name)) 규칙 적용으로 자동 해소됨"
            }

            let extractedPath = extractTempPath(from: alert.details) ?? (CommandRunner.isProcessAlive(pid: pid) ? CommandRunner.processPath(for: pid) : "")
            let lowerName = name.lowercased()
            let nonShellCLIs = IntrusionAuditService.builtInNonShellTextCLIs.union(
                (remoteRules?.nonShellTextCLIs ?? []).map { $0.lowercased() }
            )

            // 1. Non-shell text CLIs (gh, git, rg, grep, etc.) flagged only for shell-pipe download/exec
            if nonShellCLIs.contains(lowerName) && alert.details.contains("원격 스크립트 다운로드 후 즉시 실행") {
                return "최신 보안 규칙(v\(appVersion)) 재검사 결과 텍스트 CLI 오탐으로 확인되어 자동 해소됨"
            }

            // 2. Shell command truncated at 140 chars in older logs, clearly running git commit / gh release/issue/pr
            if alert.details.contains("원격 스크립트 다운로드 후 즉시 실행") &&
                !lowerCmd.contains("curl ") && !lowerCmd.contains("wget ") &&
                (lowerCmd.contains("git commit") || lowerCmd.contains("gh release") || lowerCmd.contains("gh issue") || lowerCmd.contains("gh pr")) {
                return "최신 보안 규칙(v\(appVersion)) 재검사 결과 릴리스·커밋 명령 오탐으로 확인되어 자동 해소됨"
            }

            // 3. Direct re-evaluation with current evaluateProcessRisk engine
            if !extractedCmd.isEmpty || !extractedPath.isEmpty {
                let hasQuarantine: Bool? = (!extractedPath.isEmpty && FileManager.default.fileExists(atPath: extractedPath))
                    ? CommandRunner.hasQuarantineAttribute(path: extractedPath)
                    : nil
                let (newRisk, _) = IntrusionAuditService.evaluateProcessRisk(
                    name: name,
                    execPath: extractedPath,
                    commandLine: extractedCmd,
                    cpuPercent: 0,
                    hasQuarantine: hasQuarantine,
                    hasExternalNetwork: false,
                    trustedProcesses: trustedProcesses,
                    remoteRules: remoteRules
                )
                if newRisk < .medium {
                    return "최신 보안 규칙(v\(appVersion)) 재검사 결과 오탐으로 확인되어 자동 해소됨"
                }
            }
            return nil

        case .inspectPersistence(let path):
            let plistStem = URL(fileURLWithPath: path).deletingPathExtension().lastPathComponent
            if trustedPersistenceLabels.contains(plistStem) {
                return "신뢰 시작 프로그램(\(plistStem)) 규칙 적용으로 자동 해소됨"
            }
            if let matched = persistenceItems.first(where: { $0.path == path }) {
                if trustedPersistenceLabels.contains(matched.label) {
                    return "신뢰 시작 프로그램(\(matched.label)) 규칙 적용으로 자동 해소됨"
                }
                if matched.riskLevel == .info {
                    return "최신 보안 규칙(v\(appVersion)) 재검사 결과 정상 시작 프로그램으로 확인되어 자동 해소됨"
                }
                if matched.riskLevel == .low && alert.severity <= .medium {
                    return "최신 보안 규칙(v\(appVersion)) 재검사 결과 안전한 로컬 스크립트로 확인되어 자동 해소됨"
                }
                return nil
            }
            if !FileManager.default.fileExists(atPath: path) {
                return "해당 시작 프로그램 파일이 제거 또는 비활성화되어 자동 해소됨"
            }
            return nil

        case .terminateAndBlock(_, let name, let remoteIP):
            if trustedProcesses.contains(name) ||
                (remoteRules?.trustedProcessNames.contains(name) == true) ||
                trustedIPs.contains(remoteIP) {
                return "신뢰 프로세스/IP 규칙 적용으로 자동 해소됨"
            }
            if TrustedServiceIPs.isNeverBlockFirstParty(remoteIP) && alert.severity < .critical {
                return "최신 보안 규칙(v\(appVersion)) 재검사 결과 공식 1차 서비스 IP로 확인되어 자동 해소됨"
            }
            // If the exact live connection is still active and now evaluated as safe (.info/.low) under latest rules
            let liveMatches = connections.filter { $0.processName == name && $0.remoteAddress == remoteIP }
            if !liveMatches.isEmpty && liveMatches.allSatisfy({ $0.riskLevel < .medium }) {
                return "최신 보안 규칙(v\(appVersion)) 재검사 결과 정상 네트워크 통신으로 확인되어 자동 해소됨"
            }
            return nil

        case .quarantineFile(let path, let threatName):
            if MalwareScannerService.isPathExcluded(path, excludedPaths: excludedScanPaths) {
                return "스캔 제외 폴더에 포함되어 자동 해소됨"
            }
            if quarantineEntries.contains(where: { $0.originalPath == path }) {
                return "격리함 이동이 이미 완료되어 자동 해소됨"
            }
            let lowerThreat = threatName.lowercased()
            let isExactSignatureHit = lowerThreat.contains("eicar") ||
                lowerThreat.contains("disguisedmacho") ||
                lowerThreat.contains("malwarebazaar") ||
                alert.details.contains("SHA-256")
            if !isExactSignatureHit && (
                MalwareScannerService.isOwnMacShieldBinary(path) ||
                MalwareScannerService.hasSkippedDirectoryComponent(path) ||
                MalwareScannerService.isProtectedRuntimeOrIDEPath(path) ||
                MalwareScannerService.isUnitTestSourceFile(path)
            ) {
                return "최신 보안 규칙(v\(appVersion)) 재검사 결과 제외 경로·런타임/심볼릭 링크 오탐으로 확인되어 자동 해소됨"
            }
            if FileManager.default.fileExists(atPath: path), let rescan = malwareFileRescan {
                if rescan(URL(fileURLWithPath: path)) == nil {
                    return "최신 악성코드 엔진(v\(appVersion)) 재검사 결과 정상 파일로 확인되어 자동 해소됨"
                }
            } else if !FileManager.default.fileExists(atPath: path) {
                let ext = URL(fileURLWithPath: path).pathExtension.lowercased()
                if !isExactSignatureHit && MalwareScannerService.nonExecutableDataExtensions.contains(ext) {
                    return "최신 보안 규칙(v\(appVersion)) 재검사 결과 비실행 문서·로그/아카이브 오탐으로 확인되어 자동 해소됨"
                }
            }
            return nil

        case .blockIP(let ip):
            if trustedIPs.contains(ip) || TrustedServiceIPs.isNeverBlockFirstParty(ip) {
                return "신뢰/공식 IP 규칙 적용으로 자동 해소됨"
            }
            return nil

        case .clearClipboard, .none:
            return nil
        }
    }

    private nonisolated static func extractCommandLine(from details: String) -> String {
        for line in details.components(separatedBy: .newlines) {
            let trimmed = line.trimmingCharacters(in: .whitespaces)
            if trimmed.hasPrefix("명령:") {
                return trimmed.dropFirst("명령:".count).trimmingCharacters(in: .whitespaces)
            }
        }
        return ""
    }

    private nonisolated static func extractTempPath(from details: String) -> String? {
        guard let open = details.range(of: "(/"),
              let close = details.range(of: ")", range: open.upperBound..<details.endIndex) else {
            return nil
        }
        return String(details[details.index(after: open.lowerBound)..<close.lowerBound])
    }

    public func blockIP(_ ip: String, reason: String) async {
        let (ok, message) = await networkService.blockIP(ip, reason: reason)
        showBanner(message)
        if ok {
            blockedIPs = networkService.loadBlockedIPs()
            await refreshNetwork(triggerRealtimeAlerts: false)
        }
    }

    public func unblockIP(_ ip: String) async {
        let (ok, message) = await networkService.unblockIP(ip)
        showBanner(message)
        if ok {
            blockedIPs = networkService.loadBlockedIPs()
        }
    }

    public func terminateProcess(pid: Int32, force: Bool = false) async {
        let (ok, message) = await networkService.terminateProcess(pid: pid, force: force)
        showBanner(message)
        if ok {
            await refreshNetwork(triggerRealtimeAlerts: false)
            await refreshSuspiciousProcesses(triggerRealtimeAlerts: false)
        }
    }

    public func toggleApplicationFirewall(_ enabled: Bool) async {
        let res = await networkService.setApplicationFirewall(enabled: enabled)
        showBanner(res.succeeded ? "macOS 방화벽 상태가 변경되었습니다." : "방화벽 변경 실패: \(res.stderr)")
        await refreshNetwork(triggerRealtimeAlerts: false)
        await refreshAuditAndPersistence()
    }

    public func toggleStealthMode(_ enabled: Bool) async {
        let res = await networkService.setStealthMode(enabled: enabled)
        showBanner(res.succeeded ? "스텔스 모드 상태가 변경되었습니다." : "스텔스 모드 변경 실패: \(res.stderr)")
        await refreshNetwork(triggerRealtimeAlerts: false)
        await refreshAuditAndPersistence()
    }

    public func applyHardening(_ action: HardeningAction) async {
        let (_, msg) = await auditService.applyHardening(action)
        showBanner(msg)
        await refreshAuditAndPersistence()
        await refreshNetwork(triggerRealtimeAlerts: false)
    }

    public func disablePersistence(_ item: PersistenceItem) async {
        let (ok, msg) = await auditService.disablePersistenceItem(item)
        showBanner(msg)
        if ok {
            await refreshAuditAndPersistence()
        }
    }

    public func trustPersistenceLabel(_ label: String) {
        let trimmed = label.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return }
        if !settings.trustedPersistenceLabels.contains(trimmed) {
            updateSettings { $0.trustedPersistenceLabels.append(trimmed) }
        }
        var changed = false
        for idx in alerts.indices where !alerts[idx].isResolved &&
            (alerts[idx].details.contains(trimmed) || alerts[idx].dedupKey?.contains(trimmed) == true) {
            alerts[idx].isResolved = true
            alerts[idx].actionTaken = "신뢰 시작 프로그램(\(trimmed))으로 등록되어 해결 처리됨"
            changed = true
        }
        if changed { savePersistedAlerts() }
        showBanner("\(trimmed) 항목을 신뢰하는 시작 프로그램으로 등록했습니다.")
        Task { await refreshAuditAndPersistence() }
    }

    public func untrustPersistenceLabel(_ label: String) {
        updateSettings { $0.trustedPersistenceLabels.removeAll { $0 == label } }
        showBanner("\(label) 시작 프로그램 신뢰를 해제했습니다.")
        Task { await refreshAuditAndPersistence() }
    }

    public func trustProcess(_ name: String) {
        if !settings.trustedProcessNames.contains(name) {
            updateSettings { $0.trustedProcessNames.append(name) }
        }
        // Auto-resolve any existing unresolved alerts for this trusted process
        var changed = false
        for idx in alerts.indices where !alerts[idx].isResolved && alerts[idx].title.contains(name) {
            alerts[idx].isResolved = true
            alerts[idx].actionTaken = "신뢰 프로세스(\(name))로 등록되어 해결 처리됨"
            changed = true
        }
        if changed { savePersistedAlerts() }
        showBanner("\(name) 프로세스를 신뢰 목록에 추가했습니다.")
        Task {
            await refreshNetwork(triggerRealtimeAlerts: false)
            await refreshSuspiciousProcesses(triggerRealtimeAlerts: false)
        }
    }

    public func addExcludedScanPath(_ path: String) {
        let normalized = URL(fileURLWithPath: path).standardizedFileURL.path
        guard !normalized.isEmpty, normalized != "/" else { return }
        if !settings.excludedScanPaths.contains(normalized) {
            updateSettings { $0.excludedScanPaths.append(normalized) }
        }
        let excluded = settings.excludedScanPaths
        malwareFindings.removeAll { MalwareScannerService.isPathExcluded($0.filePath, excludedPaths: excluded) }
        let cleared = reconcileUnresolvedAlerts()
        if cleared > 0 {
            showBanner("스캔 제외 폴더 추가: \(normalized) (관련 알림 \(cleared)건 자동 해소)")
        } else {
            showBanner("스캔 제외 폴더 추가: \(normalized)")
        }
    }

    public func clearMalwareFindings() {
        malwareFindings.removeAll()
        showBanner("최근 바이러스 검사 결과 목록을 비웠습니다.")
    }

    public func removeExcludedScanPath(_ path: String) {
        updateSettings { $0.excludedScanPaths.removeAll { $0 == path } }
        showBanner("스캔 제외 폴더 해제: \(path)")
    }

    public func alwaysTrustFromAlert(_ alert: SecurityAlert) {
        switch alert.pendingAction {
        case .killProcess(_, let name), .terminateAndBlock(_, let name, _):
            trustProcess(name)
        case .inspectPersistence(let path):
            let matchedLabel = persistenceItems.first(where: { $0.path == path })?.label
                ?? URL(fileURLWithPath: path).deletingPathExtension().lastPathComponent
            trustPersistenceLabel(matchedLabel)
        default:
            resolveAlert(alert, note: "사용자가 확인 및 신뢰 처리함")
        }
    }

    public func trustIP(_ ip: String) {
        guard !ip.isEmpty else { return }
        if !settings.trustedIPs.contains(ip) {
            updateSettings { $0.trustedIPs.append(ip) }
        }
        var changed = false
        for idx in alerts.indices where !alerts[idx].isResolved && alerts[idx].details.contains(ip) {
            alerts[idx].isResolved = true
            alerts[idx].actionTaken = "신뢰 IP(\(ip))로 등록되어 해결 처리됨"
            changed = true
        }
        if changed { savePersistedAlerts() }
        showBanner("\(ip) 주소를 신뢰 목록에 추가했습니다.")
        Task { await refreshNetwork(triggerRealtimeAlerts: false) }
    }

    // MARK: - Malware Scanning & Quarantine Actions

    public func startQuickScan() {
        startMalwareScan(paths: malwareService.quickScanPaths(), label: "빠른 검사 (다운로드·데스크톱·시작항목·임시폴더)")
    }

    public func startHomeScan() {
        startMalwareScan(paths: malwareService.homeScanPaths(), label: "정밀 검사 (사용자 주요 폴더 전체)")
    }

    public func startCustomScan(url: URL) {
        startMalwareScan(paths: [url], label: "사용자 지정 검사 (\(url.lastPathComponent))")
    }

    public func runEICARSelfTest() {
        do {
            let fileURL = try malwareService.createEICARTestFile()
            showBanner("안전한 EICAR 백신 테스트 파일을 생성하고 검사를 시작합니다.")
            startMalwareScan(paths: [fileURL], label: "EICAR 자가 진단 테스트")
        } catch {
            showBanner("테스트 파일 생성 실패: \(error.localizedDescription)")
        }
    }

    public func clearMalwareScanCache() {
        malwareService.clearScanCache()
        performanceMetrics.scanCacheEntryCount = 0
        showBanner("파일 검사 캐시를 초기화했습니다. 다음 검사 시 모든 파일을 새로 해시 검증합니다.")
    }

    public func cancelScan() {
        scanTask?.cancel()
        scanTask = nil
        scanProgress.isScanning = false
        scanProgress.currentFile = "검사 취소됨"
    }

    private func startMalwareScan(paths: [URL], label: String) {
        scanTask?.cancel()
        scanProgress = ScanProgress(isScanning: true, scannedFiles: 0, totalFiles: 0, currentFile: "검사 준비 중...", findingsCount: 0, scanModeLabel: label)

        let service = malwareService
        let intel = threatIntelService
        let engines = externalEnginesService
        let rules = remoteRulesService.currentRules()
        let excluded = settings.excludedScanPaths
        scanTask = Task { [weak self] in
            let results = await service.scanPaths(
                paths,
                label: label,
                includeClamAV: true,
                includeYara: true,
                threatIntel: intel,
                externalEngines: engines,
                remoteRules: rules,
                excludedPaths: excluded
            ) { progress in
                Task { @MainActor in
                    self?.scanProgress = progress
                }
            }
            guard let self else { return }
            self.malwareFindings = results
            if results.isEmpty {
                self.showBanner("\(label) 완료: 악성코드가 발견되지 않았습니다.")
            } else {
                self.showBanner("\(label) 완료: \(results.count)건의 의심/악성 파일이 발견되었습니다!")
                for finding in results {
                    await self.dispatchThreatAlert(
                        category: .malware,
                        severity: finding.severity,
                        title: "악성 파일 탐지: \(finding.threatName)",
                        details: "\(finding.filePath) — \(finding.reason)",
                        recommendedAction: "파일을 격리함으로 이동하거나 삭제하세요.",
                        actionKind: .quarantineFile(finding.filePath, finding.threatName),
                        dedupKey: "malware-\(finding.filePath)"
                    )
                }
            }
        }
    }

    public func quarantineFinding(_ finding: MalwareFinding) {
        quarantineFile(path: finding.filePath, threatName: finding.threatName, reason: finding.reason, sha256: finding.sha256)
    }

    public func quarantineFile(path: String, threatName: String, reason: String, sha256: String? = nil) {
        let result = malwareService.quarantineFile(at: path, threatName: threatName, reason: reason, sha256: sha256)
        switch result {
        case .success(let entry):
            quarantineEntries = malwareService.loadQuarantineEntries()
            markFindingQuarantined(path: path)
            showBanner("격리 완료: \(URL(fileURLWithPath: entry.originalPath).lastPathComponent) (실행 권한 제거됨)")
        case .failure(let error):
            showBanner("격리 실패: \(error.localizedDescription)")
        }
    }

    /// Safety guard for `autoRespondCritical` file quarantine:
    /// Always auto-quarantines high-confidence detections (SHA-256 / ThreatIntel / ClamAV / DisguisedMachO / EICAR)
    /// and threats inside high-risk landing zones (Downloads, /tmp, /Volumes, LaunchAgents/Daemons).
    /// Prevents silently quarantining signed binaries or heuristic/YARA hits deep inside developer/app-data folders.
    public nonisolated static func shouldAutoQuarantine(path: String, threatName: String, details: String) -> Bool {
        if MalwareScannerService.isTrustedSignedMachOBinary(atPath: path) {
            return false
        }
        let lowerPath = path.lowercased()
        let lowerThreat = threatName.lowercased()
        let lowerDetails = details.lowercased()

        // 1. High-confidence signatures & disguised Mach-O -> always auto-quarantine
        if lowerThreat.contains("eicar") ||
            lowerThreat.contains("disguisedmacho") ||
            lowerDetails.contains("sha-256") ||
            lowerDetails.contains("clamav") ||
            lowerDetails.contains("malwarebazaar") {
            return true
        }

        // 2. High-risk landing / persistence zones -> auto-quarantine
        let riskyZones = [
            "/downloads/", "/tmp/", "/private/tmp/", "/var/tmp/",
            "/volumes/", "/launchagents/", "/launchdaemons/", "/selftest/"
        ]
        if riskyZones.contains(where: { lowerPath.contains($0) }) {
            return true
        }

        return false
    }

    public func restoreQuarantineEntry(_ entry: QuarantineEntry) {
        let result = malwareService.restoreQuarantineEntry(entry)
        switch result {
        case .success(let restoredPath):
            quarantineEntries = malwareService.loadQuarantineEntries()
            markAlertRestored(originalPath: entry.originalPath)
            showBanner("복원 완료: \(restoredPath)")
        case .failure(let error):
            showBanner("복원 실패: \(error.localizedDescription)")
        }
    }

    public func restoreAllQuarantineEntries() {
        let snapshot = quarantineEntries
        guard !snapshot.isEmpty else { return }
        var restoredCount = 0
        var failedCount = 0
        for entry in snapshot {
            switch malwareService.restoreQuarantineEntry(entry) {
            case .success:
                restoredCount += 1
                markAlertRestored(originalPath: entry.originalPath)
            case .failure:
                failedCount += 1
            }
        }
        quarantineEntries = malwareService.loadQuarantineEntries()
        if failedCount == 0 {
            showBanner("격리함의 파일 \(restoredCount)건을 모두 원본 경로로 복원했습니다.")
        } else {
            showBanner("\(restoredCount)건 복원 완료 (\(failedCount)건 실패)")
        }
    }

    private func markAlertRestored(originalPath: String) {
        var changed = false
        for idx in alerts.indices {
            if case .quarantineFile(let p, _) = alerts[idx].pendingAction, p == originalPath {
                alerts[idx].isResolved = true
                alerts[idx].actionTaken = "격리함에서 원본 복원됨 (정상 확인)"
                changed = true
            }
        }
        if changed { savePersistedAlerts() }
    }

    public func deleteQuarantineEntry(_ entry: QuarantineEntry) {
        let result = malwareService.deleteQuarantineEntry(entry)
        switch result {
        case .success:
            quarantineEntries = malwareService.loadQuarantineEntries()
            showBanner("격리된 파일을 영구 삭제했습니다.")
        case .failure(let error):
            showBanner("영구 삭제 실패: \(error.localizedDescription)")
        }
    }

    private func markFindingQuarantined(path: String) {
        for idx in malwareFindings.indices where malwareFindings[idx].filePath == path {
            malwareFindings[idx].isQuarantined = true
        }
    }

    // MARK: - Threat Intel, ClamAV, YARA & Auto-Start Actions

    public func syncRemoteRules(silent: Bool = false) async {
        guard !isSyncingRemoteRules else { return }
        isSyncingRemoteRules = true
        defer { isSyncingRemoteRules = false }

        async let rulesTask = remoteRulesService.syncRules()
        async let yaraTask = externalEnginesService.syncRemoteYaraRules()
        let summary = await rulesTask
        let (yaraOK, _) = await yaraTask
        remoteRulesSummary = summary
        if yaraOK {
            performanceMetrics.remoteYaraSyncedAt = externalEnginesService.lastRemoteYaraSyncDate()
            externalEnginesStatus = externalEnginesService.detectStatus()
        }
        if !silent {
            if let err = summary.lastError {
                showBanner(err)
            } else {
                let yaraNote = yaraOK ? " · 원격 YARA 룰 최신화" : ""
                showBanner("원격 보안 규칙(\(summary.rulesVersion)) 동기화 완료: 신뢰 벤더 \(summary.vendorCount)개 · 개발 경로 \(summary.devPathCount)개\(yaraNote)")
            }
        }
        await refreshNetwork(triggerRealtimeAlerts: false)
        await refreshAuditAndPersistence()
        let autoCleared = reconcileUnresolvedAlerts()
        if !silent && autoCleared > 0 {
            showBanner("최신 원격 규칙(\(summary.rulesVersion)) 적용: 과거 오탐 알림 \(autoCleared)건 자동 해소됨")
        }
    }

    public func syncThreatIntel(silent: Bool = false) async {
        guard !isSyncingThreatIntel else { return }
        isSyncingThreatIntel = true
        defer { isSyncingThreatIntel = false }

        let summary = await threatIntelService.syncFeeds()
        threatIntelSummary = summary
        if !silent {
            if let err = summary.lastSyncError, summary.activeFeeds.isEmpty {
                showBanner("위협 인텔리전스 동기화 실패: \(err)")
            } else {
                showBanner("위협 피드 동기화 완료: 악성 IP \(summary.maliciousIPCount)개 · 대역 \(summary.cidrRangeCount)개 · 해시 \(summary.maliciousHashCount)개")
            }
        }
        await refreshNetwork(triggerRealtimeAlerts: true)
    }

    public func applyThreatIntelToPF() async {
        let (_, msg) = await threatIntelService.applyThreatIntelToPF()
        showBanner(msg)
        await refreshNetwork(triggerRealtimeAlerts: false)
    }

    public func installOrSetupClamAV() async {
        guard !isInstallingEngine else { return }
        isInstallingEngine = true
        engineInstallStatusMessage = "ClamAV 설치 준비 중..."
        defer {
            isInstallingEngine = false
            externalEnginesStatus = externalEnginesService.detectStatus()
            clamAVPath = externalEnginesStatus.clamscanPath
        }

        let (_, msg) = await externalEnginesService.installAndSetupClamAV { [weak self] status in
            Task { @MainActor in
                self?.engineInstallStatusMessage = status
            }
        }
        engineInstallStatusMessage = nil
        showBanner(msg)
    }

    public func updateClamAVDatabase() async {
        guard !isInstallingEngine else { return }
        isInstallingEngine = true
        engineInstallStatusMessage = "ClamAV DB 업데이트 시작..."
        defer {
            isInstallingEngine = false
            externalEnginesStatus = externalEnginesService.detectStatus()
            clamAVPath = externalEnginesStatus.clamscanPath
        }

        let (_, msg) = await externalEnginesService.updateClamAVDatabase { [weak self] status in
            Task { @MainActor in
                self?.engineInstallStatusMessage = status
            }
        }
        engineInstallStatusMessage = nil
        showBanner(msg)
    }

    public func installYara() async {
        guard !isInstallingEngine else { return }
        isInstallingEngine = true
        engineInstallStatusMessage = "YARA 룰 엔진 설치 중..."
        defer {
            isInstallingEngine = false
            externalEnginesStatus = externalEnginesService.detectStatus()
        }

        let (_, msg) = await externalEnginesService.installYara { [weak self] status in
            Task { @MainActor in
                self?.engineInstallStatusMessage = status
            }
        }
        engineInstallStatusMessage = nil
        showBanner(msg)
    }

    public func openYaraRulesFolder() {
        externalEnginesService.ensureDefaultYaraRules()
        Task {
            _ = await CommandRunner.run("/usr/bin/open", arguments: [externalEnginesService.rulesDirectory.path])
        }
    }

    public func toggleAutoStart(_ enabled: Bool) async {
        let (_, msg): (Bool, String)
        if enabled {
            (_, msg) = await loginItemService.enableAutoStart()
        } else {
            (_, msg) = await loginItemService.disableAutoStart()
        }
        isAutoStartEnabled = loginItemService.isAutoStartEnabled()
        showBanner(msg)
        await refreshAuditAndPersistence()
    }

    // MARK: - In-App Auto-Update

    public func checkForUpdates(silent: Bool = false) async {
        guard !isUpdatingApp else { return }
        updateStatus = .checking
        let result = await updateService.checkForUpdates(currentVersion: currentAppVersion)
        updateStatus = result

        switch result {
        case .updateAvailable(let release):
            if settings.notificationsEnabled {
                NotificationService.shared.sendNotification(
                    title: "MacShield 업데이트 사용 가능",
                    subtitle: "새 버전 v\(release.version)이 출시되었습니다.",
                    body: "대시보드 또는 설정에서 원클릭으로 자동 업데이트할 수 있습니다.",
                    critical: false
                )
            }
            if !silent {
                showBanner("새 버전 MacShield v\(release.version)이 있습니다. 지금 업데이트할 수 있습니다.")
            }
        case .upToDate(let version, _):
            if !silent {
                showBanner("현재 최신 버전(v\(version))을 사용 중입니다.")
            }
        case .failed(let msg):
            if !silent {
                showBanner(msg)
            }
        default:
            break
        }
    }

    public func installAvailableUpdate(onReadyToTerminate: @escaping () -> Void) async {
        guard let release = availableUpdate else { return }
        updateStatus = .downloading(progress: 0.05, message: "업데이트 준비 중...")

        let result = await updateService.downloadAndInstall(release: release) { [weak self] status in
            Task { @MainActor in
                self?.updateStatus = status
            }
        }

        switch result {
        case .success:
            showBanner("MacShield v\(release.version) 설치 완료! 앱을 재시작합니다...")
            try? await Task.sleep(nanoseconds: 500_000_000)
            onReadyToTerminate()
        case .failure(let error):
            updateStatus = .failed(error.localizedDescription)
            showBanner("자동 업데이트 실패: \(error.localizedDescription)")
        }
    }

    // MARK: - Report Export

    /// Compact, triage-first report optimized for GitHub Issue URL submission:
    /// puts risky connections, unresolved alerts, and suspicious persistence FIRST,
    /// and compresses system posture into a single ASCII-lean line so nothing critical gets truncated.
    public func generateCompactTriageReport() -> String {
        let df = DateFormatter()
        df.dateFormat = "yyyy-MM-dd HH:mm"
        let now = df.string(from: Date())

        let postureSummary = auditItems.map { item -> String in
            let tag: String
            switch item.status {
            case .pass: tag = "OK"
            case .warning: tag = "WARN"
            case .fail: tag = "FAIL"
            case .unknown: tag = "?"
            }
            return "\(item.id.uppercased()):\(tag)"
        }.joined(separator: " | ")

        var md = """
        Score: \(securityScore)/100 | Mode: \(settings.responseMode.rawValue) | Ext: \(externalConnectionCount) (Risky: \(riskyConnectionCount)) | Unresolved: \(unresolvedAlerts.count) | Time: \(now)
        Audit: \(postureSummary.isEmpty ? "N/A" : postureSummary)
        """

        let riskyConns = connections.filter { $0.riskLevel >= .medium }
        md += "\n\n[Risky Connections (\(riskyConns.count))]"
        if riskyConns.isEmpty {
            md += "\n- None"
        } else {
            for c in riskyConns.prefix(8) {
                let signInfo = c.signingAuthority.isEmpty ? c.codeSignStatus.rawValue : "\(c.codeSignStatus.rawValue)/\(c.signingAuthority)"
                md += "\n- [\(c.riskLevel.rawValue)] \(c.processName) (PID \(c.pid), \(signInfo)) -> \(c.remoteEndpoint) | \(c.processPath) | \(c.riskReasons.joined(separator: "; "))"
            }
        }

        let unresolved = unresolvedAlerts
        md += "\n\n[Unresolved Alerts (\(unresolved.count))]"
        if unresolved.isEmpty {
            md += "\n- None"
        } else {
            for a in unresolved.prefix(8) {
                let compactDetails = a.details.replacingOccurrences(of: "\n", with: " | ")
                md += "\n- [\(a.severity.rawValue)] \(a.title) (x\(a.occurrenceCount)) — \(compactDetails.prefix(180))"
            }
        }

        let riskyPersist = persistenceItems.filter { $0.riskLevel >= .medium }
        if !riskyPersist.isEmpty {
            md += "\n\n[Suspicious Persistence (\(riskyPersist.count))]"
            for p in riskyPersist.prefix(5) {
                md += "\n- [\(p.riskLevel.rawValue)] \(p.label): \(p.riskReasons.joined(separator: "; "))"
            }
        }

        return md
    }

    public func generateMarkdownReport() -> String {
        let df = DateFormatter()
        df.dateFormat = "yyyy-MM-dd HH:mm:ss"
        let now = df.string(from: Date())

        var md = """
        # MacShield 보안 진단 리포트
        - 생성 시각: \(now)
        - 종합 보안 점수: **\(securityScore) / 100**
        - 대응 모드: \(settings.responseMode.displayName)
        - 외부 접속 수: \(externalConnectionCount) (위험: \(riskyConnectionCount))
        - 미해결 경고: \(unresolvedAlerts.count)건
        - 격리된 파일: \(quarantineEntries.count)건

        ## 1. 시스템 보안 감사
        """
        for item in auditItems {
            md += "\n- [\(item.status.rawValue)] **\(item.title)**: \(item.currentValue) — \(item.recommendation)"
        }

        md += "\n\n## 2. 위험 외부 접속 및 수신 포트\n"
        let riskyConns = connections.filter { $0.riskLevel >= .medium }
        if riskyConns.isEmpty {
            md += "- 특이 위험 연결 없음\n"
        } else {
            for c in riskyConns {
                let signInfo = c.signingAuthority.isEmpty ? c.codeSignStatus.rawValue : "\(c.codeSignStatus.rawValue) / \(c.signingAuthority)"
                md += "- [\(c.riskLevel.displayName)] \(c.processName) (PID \(c.pid), \(signInfo)) -> \(c.remoteEndpoint) | 경로: \(c.processPath) | 사유: \(c.riskReasons.joined(separator: ", "))\n"
            }
        }

        md += "\n## 3. 의심 시작 프로그램 / 백도어 점검\n"
        let riskyPersist = persistenceItems.filter { $0.riskLevel >= .medium }
        if riskyPersist.isEmpty {
            md += "- 의심 시작 프로그램 없음 (전체 \(persistenceItems.count)건 점검)\n"
        } else {
            for p in riskyPersist {
                md += "- [\(p.riskLevel.displayName)] \(p.label) (\(p.domain.rawValue)): \(p.riskReasons.joined(separator: ", "))\n"
            }
        }

        md += "\n## 4. 최근 보안 알림 (미해결 우선 · 최대 25건)\n"
        let prioritizedAlerts = alerts.filter { !$0.isResolved } + alerts.filter { $0.isResolved }
        for a in prioritizedAlerts.prefix(25) {
            let compactDetail = a.details
                .replacingOccurrences(of: "\n", with: " | ")
                .trimmingCharacters(in: .whitespacesAndNewlines)
            let detailSuffix = compactDetail.isEmpty ? "" : " (\(String(compactDetail.prefix(140))))"
            let statusTag = a.isResolved ? (a.actionTaken ?? "해결됨") : "미조치"
            md += "- [\(df.string(from: a.timestamp))] [\(a.severity.displayName)] \(a.title)\(detailSuffix) — \(statusTag)\n"
        }
        return md
    }

    // MARK: - Helpers

    public func showBanner(_ message: String) {
        statusBannerMessage = message
        Task { [weak self] in
            try? await Task.sleep(nanoseconds: 5_000_000_000)
            if self?.statusBannerMessage == message {
                self?.statusBannerMessage = nil
            }
        }
    }

    public static func deduplicateAlerts(_ list: [SecurityAlert]) -> [SecurityAlert] {
        var result: [SecurityAlert] = []
        var indexByKey: [String: Int] = [:]

        for item in list {
            let key = item.dedupKey ?? "\(item.category.rawValue)|\(item.title)"
            if !item.isResolved, let existingIdx = indexByKey[key] {
                result[existingIdx].occurrenceCount += item.occurrenceCount
                if item.severity > result[existingIdx].severity {
                    result[existingIdx].severity = item.severity
                }
            } else {
                if !item.isResolved {
                    indexByKey[key] = result.count
                }
                result.append(item)
            }
        }
        return result
    }

    private func loadPersistedAlerts() -> [SecurityAlert] {
        guard let data = try? Data(contentsOf: alertsFileURL),
              let decoded = try? JSONDecoder().decode([SecurityAlert].self, from: data) else {
            return []
        }
        return decoded
    }

    private func savePersistedAlerts() {
        if let data = try? JSONEncoder().encode(alerts) {
            try? data.write(to: alertsFileURL, options: .atomic)
        }
    }

    public func recordScoreSnapshot(now: Date = Date()) {
        let df = DateFormatter()
        df.locale = Locale(identifier: "en_US_POSIX")
        df.dateFormat = "yyyy-MM-dd"
        let todayKey = df.string(from: now)

        let point = ScoreHistoryPoint(
            id: todayKey,
            date: now,
            score: securityScore,
            unresolvedAlerts: unresolvedAlerts.count,
            externalConnections: externalConnectionCount
        )

        var updated = scoreHistory.filter { $0.id != todayKey }
        updated.append(point)
        updated.sort { $0.id < $1.id }
        if updated.count > 14 {
            updated = Array(updated.suffix(14))
        }
        scoreHistory = updated
        saveScoreHistory()
    }

    private func loadScoreHistory() -> [ScoreHistoryPoint] {
        guard let data = try? Data(contentsOf: scoreHistoryFileURL),
              let decoded = try? JSONDecoder().decode([ScoreHistoryPoint].self, from: data) else {
            return []
        }
        return decoded.sorted { $0.id < $1.id }
    }

    private func saveScoreHistory() {
        if let data = try? JSONEncoder().encode(scoreHistory) {
            try? data.write(to: scoreHistoryFileURL, options: .atomic)
        }
    }

    // MARK: - v1.8.0 Ransomware Canary, Process Inspector, ClickFix Allowlist & Settings Sync

    private func handleRansomwareCanaryTamper(_ violations: [String]) async {
        canaryStatus = ransomwareCanaryService.currentStatus()
        await dispatchThreatAlert(
            category: .malware,
            severity: .critical,
            title: "랜섬웨어 카나리(미끼 파일) 무단 변조 탐지!",
            details: "보호 중인 미끼 파일(\(ransomwareCanaryService.canaryDirectory.path))이 외부 프로세스에 의해 변경되었습니다.\n사유: \(violations.joined(separator: " | "))",
            recommendedAction: "랜섬웨어 암호화 공격 가능성이 매우 높습니다. 즉시 네트워크를 분리하고 실행 중인 의심 프로세스를 종료하세요.",
            actionKind: .none,
            dedupKey: "ransomware-canary-\(violations.first ?? "tamper")"
        )
        // Re-arm decoy files after alerting so protection stays active
        ransomwareCanaryService.rearm()
        canaryStatus = ransomwareCanaryService.currentStatus()
    }

    public func verifyAndRearmCanary() {
        let violations = ransomwareCanaryService.verifyIntegrity()
        if violations.isEmpty {
            canaryStatus = ransomwareCanaryService.currentStatus()
            showBanner("랜섬웨어 카나리 미끼 파일(\(canaryStatus.fileCount)개) 무결성 정상 확인됨.")
        } else {
            ransomwareCanaryService.rearm()
            canaryStatus = ransomwareCanaryService.currentStatus()
            showBanner("손상된 카나리 미끼 파일을 복구 및 재무장했습니다 (\(violations.count)건).")
        }
    }

    public func inspectConnection(_ conn: NetworkConnection) async -> ProcessInspectionSnapshot {
        await auditService.inspectConnectionSnapshot(for: conn, allConnections: connections)
    }

    public func addTrustedClickFixPattern(_ rawPattern: String) {
        let trimmed = rawPattern.trimmingCharacters(in: .whitespacesAndNewlines)
        guard trimmed.count >= 6 else {
            showBanner("ClickFix 허용 패턴은 보안을 위해 6자 이상(예: owner/repo-name) 입력해야 합니다.")
            return
        }
        if !settings.trustedClickFixPatterns.contains(where: { $0.caseInsensitiveCompare(trimmed) == .orderedSame }) {
            updateSettings { $0.trustedClickFixPatterns.append(trimmed) }
            showBanner("ClickFix 신뢰 패턴 추가: \(trimmed)")
        }
    }

    public func removeTrustedClickFixPattern(_ pattern: String) {
        updateSettings { $0.trustedClickFixPatterns.removeAll { $0 == pattern } }
        showBanner("ClickFix 신뢰 패턴 삭제: \(pattern)")
    }

    public func exportSettingsJSON() -> Data? {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
        return try? encoder.encode(settings)
    }

    @discardableResult
    public func importSettingsJSON(_ data: Data) -> (Bool, String) {
        do {
            let decoded = try JSONDecoder().decode(ShieldSettings.self, from: data)
            updateSettings { current in
                current = decoded
            }
            let msg = "보안 설정을 성공적으로 불러왔습니다 (신뢰 프로세스 \(decoded.trustedProcessNames.count)개 · 신뢰 IP \(decoded.trustedIPs.count)개 · 제외 폴더 \(decoded.excludedScanPaths.count)개)."
            showBanner(msg)
            return (true, msg)
        } catch {
            let msg = "설정 JSON 불러오기 실패: 유효한 MacShield 설정 파일이 아닙니다 (\(error.localizedDescription))."
            showBanner(msg)
            return (false, msg)
        }
    }
}

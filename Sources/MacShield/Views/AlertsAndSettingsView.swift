import SwiftUI
import AppKit
import MacShieldCore

struct AlertsLogView: View {
    @ObservedObject var coordinator: SecurityCoordinator
    @ObservedObject var uiState: DashboardUIState

    private var filteredAlerts: [SecurityAlert] {
        let query = uiState.alertSearchText.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        return coordinator.alerts.filter { alert in
            if uiState.unresolvedAlertsOnly && alert.isResolved { return false }
            if let cat = uiState.selectedAlertCategory, alert.category != cat { return false }
            if let sev = uiState.selectedAlertSeverity, alert.severity != sev { return false }
            if !query.isEmpty {
                let hay = "\(alert.title) \(alert.details) \(alert.actionTaken ?? "") \(alert.category.rawValue)".lowercased()
                if !hay.contains(query) { return false }
            }
            return true
        }
    }

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 16) {
                SectionCard(
                    title: "보안 이벤트 및 대응 이력 (\(filteredAlerts.count)건)",
                    subtitle: "실시간 탐지 내역, 자동 대응 결과 및 사용자 확인 대기 항목을 확인하고 리포트로 내보낼 수 있습니다.",
                    icon: "bell.badge.fill"
                ) {
                    VStack(spacing: 8) {
                        HStack(spacing: 10) {
                            Picker("카테고리", selection: $uiState.selectedAlertCategory) {
                                Text("전체").tag(AlertCategory?.none)
                                ForEach(AlertCategory.allCases, id: \.self) { cat in
                                    Text(cat.rawValue).tag(AlertCategory?.some(cat))
                                }
                            }
                            .pickerStyle(.segmented)
                            .frame(maxWidth: 420)

                            Toggle("미해결만", isOn: $uiState.unresolvedAlertsOnly)
                                .toggleStyle(.switch)

                            Spacer()

                            Button {
                                uiState.openReportSheet(kind: .falsePositive)
                            } label: {
                                Label("GitHub 오탐·위협 제보", systemImage: "paperplane.fill")
                            }
                            .buttonStyle(.borderedProminent)

                            Button {
                                exportReport()
                            } label: {
                                Label("리포트 저장", systemImage: "square.and.arrow.up")
                            }
                            .buttonStyle(.bordered)

                            Button("모두 확인 처리") {
                                coordinator.resolveAllAlerts()
                            }
                            .buttonStyle(.bordered)
                            .disabled(coordinator.unresolvedAlerts.isEmpty)

                            Button("해결 항목 정리") {
                                coordinator.clearResolvedAlerts()
                            }
                            .buttonStyle(.bordered)
                        }

                        HStack(spacing: 10) {
                            TextField("알림 제목, 경로, IP, 프로세스 키워드 검색...", text: $uiState.alertSearchText)
                                .textFieldStyle(.roundedBorder)

                            Picker("심각도", selection: $uiState.selectedAlertSeverity) {
                                Text("모든 심각도").tag(ThreatSeverity?.none)
                                Text("치명적").tag(ThreatSeverity?.some(.critical))
                                Text("높음").tag(ThreatSeverity?.some(.high))
                                Text("보통").tag(ThreatSeverity?.some(.medium))
                                Text("낮음").tag(ThreatSeverity?.some(.low))
                            }
                            .frame(width: 140)
                        }
                    }

                    if filteredAlerts.isEmpty {
                        HStack(spacing: 8) {
                            Image(systemName: "checkmark.seal.fill")
                                .foregroundStyle(.green)
                            Text("표시할 보안 이벤트가 없습니다.")
                                .font(.subheadline)
                                .foregroundStyle(.secondary)
                        }
                        .padding(.vertical, 16)
                    } else {
                        LazyVStack(spacing: 8) {
                            ForEach(filteredAlerts) { alert in
                                HStack(alignment: .top, spacing: 12) {
                                    SeverityBadge(severity: alert.severity)
                                        .frame(width: 72, alignment: .leading)

                                    VStack(alignment: .leading, spacing: 4) {
                                        HStack(spacing: 6) {
                                            Text(alert.title)
                                                .font(.subheadline.weight(.semibold))
                                            if alert.occurrenceCount > 1 {
                                                Text("×\(alert.occurrenceCount)")
                                                    .font(.caption2.weight(.bold).monospacedDigit())
                                                    .padding(.horizontal, 6)
                                                    .padding(.vertical, 2)
                                                    .background(Color.orange.opacity(0.18), in: Capsule())
                                                    .foregroundStyle(.orange)
                                            }
                                            Text(alert.category.rawValue)
                                                .font(.caption2)
                                                .padding(.horizontal, 6)
                                                .padding(.vertical, 2)
                                                .background(Color.primary.opacity(0.06), in: Capsule())
                                            if isExitedProcessAlert(alert) {
                                                Text("프로세스 종료됨")
                                                    .font(.caption2.weight(.medium))
                                                    .padding(.horizontal, 6)
                                                    .padding(.vertical, 2)
                                                    .background(Color.secondary.opacity(0.14), in: Capsule())
                                                    .foregroundStyle(.secondary)
                                            }
                                            Spacer()
                                            Text(alert.timestamp.formatted(date: .abbreviated, time: .shortened))
                                                .font(.caption2)
                                                .foregroundStyle(.secondary)
                                        }
                                        Text(alert.details)
                                            .font(.caption)
                                            .foregroundStyle(.secondary)
                                        if let taken = alert.actionTaken {
                                            Label(taken, systemImage: "checkmark.circle.fill")
                                                .font(.caption.weight(.medium))
                                                .foregroundStyle(.green)
                                        } else if !alert.recommendedAction.isEmpty {
                                            Text("권장 조치: \(alert.recommendedAction)")
                                                .font(.caption)
                                                .foregroundStyle(.orange)
                                        }
                                    }

                                    VStack(spacing: 6) {
                                        if !alert.isResolved {
                                            if shouldShowExecuteButton(for: alert) {
                                                Button("조치 실행") {
                                                    Task { await coordinator.executePendingAction(for: alert) }
                                                }
                                                .buttonStyle(.borderedProminent)
                                                .tint(.red)
                                                .controlSize(.small)
                                            }
                                            if canAlwaysTrust(alert) {
                                                Button("항상 신뢰") {
                                                    coordinator.alwaysTrustFromAlert(alert)
                                                }
                                                .buttonStyle(.bordered)
                                                .tint(.green)
                                                .controlSize(.small)
                                            }
                                            Button("확인 완료") {
                                                coordinator.resolveAlert(alert)
                                            }
                                            .buttonStyle(.bordered)
                                            .controlSize(.small)
                                        }
                                        Button("오탐·확인 제보") {
                                            let focused = """
                                            - **알림 제목**: \(alert.title)
                                            - **심각도 / 카테고리**: \(alert.severity.displayName) / \(alert.category.rawValue) (발생 \(alert.occurrenceCount)회)
                                            - **상세 내용**: \(alert.details)
                                            - **조치 상태**: \(alert.actionTaken ?? "미조치")
                                            """
                                            uiState.openReportSheet(
                                                kind: .falsePositive,
                                                subject: alert.title,
                                                focusedSummary: focused
                                            )
                                        }
                                        .buttonStyle(.bordered)
                                        .controlSize(.small)
                                    }
                                }
                                .padding(12)
                                .background(
                                    alert.isResolved ? Color.primary.opacity(0.025) : alert.severity.color.opacity(0.06),
                                    in: RoundedRectangle(cornerRadius: 10)
                                )
                            }
                        }
                    }
                }
            }
            .padding(20)
        }
    }

    private func isExitedProcessAlert(_ alert: SecurityAlert) -> Bool {
        switch alert.pendingAction {
        case .killProcess(let pid, _), .terminateAndBlock(let pid, _, _):
            return !CommandRunner.isProcessAlive(pid: pid)
        default:
            return false
        }
    }

    private func shouldShowExecuteButton(for alert: SecurityAlert) -> Bool {
        switch alert.pendingAction {
        case .none:
            return false
        case .killProcess(let pid, _):
            return CommandRunner.isProcessAlive(pid: pid)
        default:
            return true
        }
    }

    private func canAlwaysTrust(_ alert: SecurityAlert) -> Bool {
        guard alert.severity < .critical else { return false }
        switch alert.pendingAction {
        case .killProcess, .terminateAndBlock, .inspectPersistence:
            return true
        default:
            return false
        }
    }

    private func exportReport() {
        let panel = NSSavePanel()
        panel.nameFieldStringValue = "MacShield_Security_Report.md"
        panel.canCreateDirectories = true
        if panel.runModal() == .OK, let url = panel.url {
            let report = coordinator.generateMarkdownReport()
            do {
                try report.write(to: url, atomically: true, encoding: .utf8)
                coordinator.showBanner("보안 진단 리포트를 저장했습니다: \(url.lastPathComponent)")
            } catch {
                coordinator.showBanner("리포트 저장 실패: \(error.localizedDescription)")
            }
        }
    }
}

struct SettingsView: View {
    @ObservedObject var coordinator: SecurityCoordinator
    @ObservedObject var uiState: DashboardUIState

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 16) {
                SectionCard(
                    title: "소프트웨어 자동 업데이트 (현재 v\(coordinator.currentAppVersion))",
                    subtitle: "GitHub 공식 릴리즈를 확인하고 SHA-256 무결성 검증 후 앱 내에서 자동으로 업데이트합니다.",
                    icon: "arrow.triangle.2.circlepath.circle.fill"
                ) {
                    VStack(alignment: .leading, spacing: 10) {
                        Toggle("앱 실행 시 최신 버전 자동 확인", isOn: Binding(
                            get: { coordinator.settings.autoCheckUpdates },
                            set: { val in coordinator.updateSettings { $0.autoCheckUpdates = val } }
                        ))

                        HStack(spacing: 10) {
                            Button {
                                Task { await coordinator.checkForUpdates(silent: false) }
                            } label: {
                                Label("업데이트 지금 확인", systemImage: "magnifyingglass")
                            }
                            .buttonStyle(.bordered)
                            .disabled(coordinator.isUpdatingApp)

                            if let release = coordinator.availableUpdate {
                                Button {
                                    Task {
                                        await coordinator.installAvailableUpdate {
                                            NSApp.terminate(nil)
                                        }
                                    }
                                } label: {
                                    Label("v\(release.version) 자동 설치 및 재시작", systemImage: "arrow.down.circle.fill")
                                }
                                .buttonStyle(.borderedProminent)
                                .disabled(coordinator.isUpdatingApp)

                                Button("GitHub 릴리즈 보기") {
                                    NSWorkspace.shared.open(release.htmlURL)
                                }
                                .buttonStyle(.bordered)
                            }

                            Spacer()
                        }

                        switch coordinator.updateStatus {
                        case .idle:
                            Text("GitHub Releases(wingcawol/macshield)와 연동되어 있습니다.")
                                .font(.caption)
                                .foregroundStyle(.secondary)
                        case .checking:
                            HStack(spacing: 6) {
                                ProgressView().controlSize(.small)
                                Text("최신 버전을 확인하고 있습니다...")
                                    .font(.caption)
                                    .foregroundStyle(.secondary)
                            }
                        case .upToDate(let version, let checkedAt):
                            Label("최신 버전(v\(version))입니다 · 확인 시각: \(checkedAt.formatted(date: .omitted, time: .shortened))", systemImage: "checkmark.circle.fill")
                                .font(.caption)
                                .foregroundStyle(.green)
                        case .updateAvailable(let release):
                            VStack(alignment: .leading, spacing: 4) {
                                Label("새 버전 \(release.title) 사용 가능", systemImage: "sparkles")
                                    .font(.caption.weight(.semibold))
                                    .foregroundStyle(.blue)
                                if !release.releaseNotes.isEmpty {
                                    Text(release.releaseNotes)
                                        .font(.caption2)
                                        .foregroundStyle(.secondary)
                                        .lineLimit(5)
                                        .padding(8)
                                        .frame(maxWidth: .infinity, alignment: .leading)
                                        .background(Color.primary.opacity(0.03), in: RoundedRectangle(cornerRadius: 6))
                                }
                            }
                        case .downloading(let progress, let msg):
                            VStack(alignment: .leading, spacing: 4) {
                                Text(msg).font(.caption.weight(.medium))
                                ProgressView(value: progress)
                            }
                        case .installing(let msg):
                            HStack(spacing: 6) {
                                ProgressView().controlSize(.small)
                                Text(msg).font(.caption.weight(.medium))
                            }
                        case .failed(let err):
                            Label(err, systemImage: "exclamationmark.triangle.fill")
                                .font(.caption)
                                .foregroundStyle(.orange)
                        }

                        Divider()

                        // Live Remote Security Rules Row
                        HStack(spacing: 12) {
                            Image(systemName: "bolt.horizontal.circle.fill")
                                .font(.title3)
                                .foregroundStyle(.teal)
                            VStack(alignment: .leading, spacing: 2) {
                                Text("실시간 원격 보안 규칙 & 클라우드 YARA (\(coordinator.remoteRulesSummary.rulesVersion))")
                                    .font(.subheadline.weight(.semibold))
                                if let synced = coordinator.remoteRulesSummary.lastSyncedAt {
                                    let yaraText = coordinator.performanceMetrics.remoteYaraSyncedAt != nil ? " · 원격 YARA 동기화됨" : ""
                                    Text("최근 동기화: \(synced.formatted(date: .abbreviated, time: .shortened)) · 신뢰 벤더 \(coordinator.remoteRulesSummary.vendorCount)개 · 개발 경로 \(coordinator.remoteRulesSummary.devPathCount)개\(yaraText)")
                                        .font(.caption)
                                        .foregroundStyle(.secondary)
                                } else {
                                    Text("앱 재설치 없이 오탐 방지 규칙과 최신 macOS YARA 룰을 6시간마다 자동 수신합니다.")
                                        .font(.caption)
                                        .foregroundStyle(.secondary)
                                }
                            }
                            Spacer()
                            Button {
                                Task { await coordinator.syncRemoteRules(silent: false) }
                            } label: {
                                Label(coordinator.isSyncingRemoteRules ? "동기화 중..." : "보안 규칙 지금 동기화", systemImage: "arrow.triangle.2.circlepath")
                            }
                            .buttonStyle(.bordered)
                            .controlSize(.small)
                            .disabled(coordinator.isSyncingRemoteRules)
                        }

                        Divider()

                        // Live Native Engine Performance Telemetry
                        let perf = coordinator.performanceMetrics
                        HStack(spacing: 16) {
                            Label("네트워크 스캔 \(String(format: "%.1f", perf.lastNetworkScanMs))ms", systemImage: "gauge.with.dots.needle.67percent")
                            Label("프로세스 스캔 \(String(format: "%.1f", perf.lastProcessScanMs))ms", systemImage: "cpu")
                            Label("메모리 \(String(format: "%.1f", perf.residentMemoryMB))MB", systemImage: "memorychip")
                            Label("클린 캐시 \(perf.scanCacheEntryCount)건", systemImage: "bolt.shield")
                            Spacer()
                            Text("Darwin libproc 제로-스폰 엔진")
                                .font(.caption2.weight(.semibold))
                                .padding(.horizontal, 7)
                                .padding(.vertical, 2)
                                .background(Color.green.opacity(0.14), in: Capsule())
                                .foregroundStyle(.green)
                        }
                        .font(.caption.monospacedDigit())
                        .foregroundStyle(.secondary)
                    }
                }

                SectionCard(
                    title: "위협 대응 정책",
                    subtitle: "진단 전용, 확인 후 조치, 고위험 자동 대응 중 원하는 운영 방식을 선택합니다.",
                    icon: "shield.lefthalf.filled"
                ) {
                    VStack(spacing: 8) {
                        ForEach(ResponseMode.allCases) { mode in
                            let isSelected = coordinator.settings.responseMode == mode
                            Button {
                                coordinator.updateSettings { $0.responseMode = mode }
                            } label: {
                                HStack(spacing: 12) {
                                    Image(systemName: isSelected ? "largecircle.fill.circle" : "circle")
                                        .foregroundStyle(isSelected ? Color.accentColor : .secondary)
                                    VStack(alignment: .leading, spacing: 2) {
                                        Text(mode.displayName)
                                            .font(.subheadline.weight(.semibold))
                                        Text(mode.descriptionText)
                                            .font(.caption)
                                            .foregroundStyle(.secondary)
                                    }
                                    Spacer()
                                }
                                .padding(10)
                                .background(
                                    isSelected ? Color.accentColor.opacity(0.1) : Color.primary.opacity(0.03),
                                    in: RoundedRectangle(cornerRadius: 8)
                                )
                            }
                            .buttonStyle(.plain)
                        }
                    }
                }

                SectionCard(
                    title: "실시간 감시 · 자동 실행 및 피드 설정",
                    subtitle: "백그라운드 감시 모듈, 로그인 자동 실행(LaunchAgent) 및 위협 인텔리전스 동기화를 설정합니다.",
                    icon: "waveform.path.ecg"
                ) {
                    VStack(alignment: .leading, spacing: 10) {
                        Toggle("Mac 로그인 시 자동 실행 (상단 메뉴바 백그라운드 시작)", isOn: Binding(
                            get: { coordinator.isAutoStartEnabled },
                            set: { val in Task { await coordinator.toggleAutoStart(val) } }
                        ))
                        Divider()
                        Toggle("전체 실시간 보호 활성화", isOn: Binding(
                            get: { coordinator.settings.realtimeProtectionEnabled },
                            set: { val in coordinator.updateSettings { $0.realtimeProtectionEnabled = val } }
                        ))
                        Toggle("외부 네트워크 연결 및 의심 프로세스 주기 감시", isOn: Binding(
                            get: { coordinator.settings.monitorNetworkEnabled },
                            set: { val in coordinator.updateSettings { $0.monitorNetworkEnabled = val } }
                        ))
                        Toggle("LaunchAgents 백도어/시작 프로그램 실시간 감시", isOn: Binding(
                            get: { coordinator.settings.monitorPersistenceEnabled },
                            set: { val in coordinator.updateSettings { $0.monitorPersistenceEnabled = val } }
                        ))
                        Toggle("다운로드(~/Downloads) 신규 파일 자동 악성코드 검사", isOn: Binding(
                            get: { coordinator.settings.monitorDownloadsEnabled },
                            set: { val in coordinator.updateSettings { $0.monitorDownloadsEnabled = val } }
                        ))
                        Toggle("새 DMG / 외장 볼륨(/Volumes) 마운트 자동 검사", isOn: Binding(
                            get: { coordinator.settings.monitorVolumesEnabled },
                            set: { val in coordinator.updateSettings { $0.monitorVolumesEnabled = val } }
                        ))
                        Toggle("클립보드 가드 (ClickFix 악성 셸 명령 복사 실시간 차단)", isOn: Binding(
                            get: { coordinator.settings.clipboardGuardEnabled },
                            set: { val in coordinator.updateSettings { $0.clipboardGuardEnabled = val } }
                        ))
                        Toggle("랜섬웨어 카나리 실시간 감시 (미끼 파일 변조·암호화 즉시 탐지)", isOn: Binding(
                            get: { coordinator.settings.ransomwareCanaryEnabled },
                            set: { val in coordinator.updateSettings { $0.ransomwareCanaryEnabled = val } }
                        ))
                        if coordinator.settings.ransomwareCanaryEnabled {
                            HStack(spacing: 10) {
                                Image(systemName: coordinator.canaryStatus.isActive ? "checkmark.shield.fill" : "shield.slash")
                                    .foregroundStyle(coordinator.canaryStatus.isActive ? .green : .secondary)
                                Text(coordinator.canaryStatus.isActive
                                    ? "카나리 활성 · 미끼 파일 \(coordinator.canaryStatus.fileCount)개 커널 VNODE 감시 중 (\(coordinator.canaryStatus.monitoredDirectory))"
                                    : "카나리 대기 중")
                                    .font(.caption)
                                    .foregroundStyle(.secondary)
                                    .lineLimit(1)
                                    .truncationMode(.middle)
                                Spacer()
                                Button("무결성 점검") {
                                    coordinator.verifyAndRearmCanary()
                                }
                                .buttonStyle(.bordered)
                                .controlSize(.small)
                            }
                            .padding(.leading, 22)
                        }
                        Toggle("위협 인텔리전스 피드(악성 IP·해시) 자동 동기화", isOn: Binding(
                            get: { coordinator.settings.autoSyncThreatIntel },
                            set: { val in coordinator.updateSettings { $0.autoSyncThreatIntel = val } }
                        ))
                        Toggle("macOS 데스크톱 보안 알림 발송", isOn: Binding(
                            get: { coordinator.settings.notificationsEnabled },
                            set: { val in coordinator.updateSettings { $0.notificationsEnabled = val } }
                        ))

                        Stepper(
                            "네트워크 감시 주기: \(coordinator.settings.networkPollIntervalSeconds)초",
                            value: Binding(
                                get: { coordinator.settings.networkPollIntervalSeconds },
                                set: { val in coordinator.updateSettings { $0.networkPollIntervalSeconds = val } }
                            ),
                            in: 2...60,
                            step: 2
                        )

                        Divider()

                        HStack(spacing: 12) {
                            Picker("자동 예약 빠른 검사", selection: Binding(
                                get: { coordinator.settings.scheduledScanCadence },
                                set: { val in coordinator.updateSettings { $0.scheduledScanCadence = val } }
                            )) {
                                ForEach(ScheduledScanCadence.allCases) { cadence in
                                    Text(cadence.displayName).tag(cadence)
                                }
                            }
                            .pickerStyle(.segmented)
                            .frame(maxWidth: 320)

                            if coordinator.settings.scheduledScanCadence != .off {
                                Stepper(
                                    String(format: "실행 시각: %02d:00", coordinator.settings.scheduledScanHour),
                                    value: Binding(
                                        get: { coordinator.settings.scheduledScanHour },
                                        set: { val in coordinator.updateSettings { $0.scheduledScanHour = val } }
                                    ),
                                    in: 0...23,
                                    step: 1
                                )
                            }
                            Spacer()
                        }
                        Text(coordinator.nextScheduledScanSummary)
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                }

                SectionCard(
                    title: "신뢰(화이트리스트) 관리",
                    subtitle: "오탐 방지를 위해 신뢰하는 프로세스 이름이나 IP 주소를 등록할 수 있습니다.",
                    icon: "checkmark.seal"
                ) {
                    HStack(spacing: 8) {
                        TextField("신뢰할 프로세스명 (예: node, python3)", text: $uiState.newTrustedProcess)
                            .textFieldStyle(.roundedBorder)
                        Button("추가") {
                            let val = uiState.newTrustedProcess.trimmingCharacters(in: .whitespacesAndNewlines)
                            if !val.isEmpty {
                                coordinator.trustProcess(val)
                                uiState.newTrustedProcess = ""
                            }
                        }
                        .buttonStyle(.bordered)
                    }

                    if !coordinator.settings.trustedProcessNames.isEmpty {
                        FlowListRow(items: coordinator.settings.trustedProcessNames) { item in
                            coordinator.updateSettings { $0.trustedProcessNames.removeAll { $0 == item } }
                        }
                    }

                    Divider()

                    HStack(spacing: 8) {
                        TextField("신뢰할 IP 주소 (예: 1.1.1.1)", text: $uiState.newTrustedIP)
                            .textFieldStyle(.roundedBorder)
                        Button("추가") {
                            let val = uiState.newTrustedIP.trimmingCharacters(in: .whitespacesAndNewlines)
                            if !val.isEmpty {
                                coordinator.trustIP(val)
                                uiState.newTrustedIP = ""
                            }
                        }
                        .buttonStyle(.bordered)
                    }

                    if !coordinator.settings.trustedIPs.isEmpty {
                        FlowListRow(items: coordinator.settings.trustedIPs) { item in
                            coordinator.updateSettings { $0.trustedIPs.removeAll { $0 == item } }
                        }
                    }

                    if !coordinator.settings.trustedPersistenceLabels.isEmpty {
                        Divider()
                        VStack(alignment: .leading, spacing: 6) {
                            Text("신뢰한 시작 프로그램 (LaunchAgents / Daemons)")
                                .font(.caption.weight(.semibold))
                                .foregroundStyle(.secondary)
                            FlowListRow(items: coordinator.settings.trustedPersistenceLabels) { item in
                                coordinator.untrustPersistenceLabel(item)
                            }
                        }
                    }

                    Divider()

                    VStack(alignment: .leading, spacing: 8) {
                        HStack {
                            VStack(alignment: .leading, spacing: 2) {
                                Text("악성코드 스캔 제외 폴더 (개발 작업 디렉터리)")
                                    .font(.caption.weight(.semibold))
                                    .foregroundStyle(.secondary)
                                Text("지정한 폴더 내부의 로컬 소스코드·테스트 파일은 휴리스틱/YARA 스캔에서 제외됩니다.")
                                    .font(.caption2)
                                    .foregroundStyle(.secondary)
                            }
                            Spacer()
                            Button {
                                pickExcludedScanFolder()
                            } label: {
                                Label("폴더 추가...", systemImage: "folder.badge.plus")
                            }
                            .buttonStyle(.bordered)
                            .controlSize(.small)
                        }

                        if !coordinator.settings.excludedScanPaths.isEmpty {
                            FlowListRow(items: coordinator.settings.excludedScanPaths) { path in
                                coordinator.removeExcludedScanPath(path)
                            }
                        }
                    }

                    Divider()

                    VStack(alignment: .leading, spacing: 8) {
                        Text("ClickFix / 설치 명령 신뢰 저장소·URL 허용 목록 (HTTPS 전용 · 6자 이상)")
                            .font(.caption.weight(.semibold))
                            .foregroundStyle(.secondary)
                        HStack(spacing: 8) {
                            TextField("신뢰 저장소/경로 (예: wingcawol/macRemote-releases)", text: $uiState.newClickFixPattern)
                                .textFieldStyle(.roundedBorder)
                            Button("추가") {
                                let val = uiState.newClickFixPattern.trimmingCharacters(in: .whitespacesAndNewlines)
                                if !val.isEmpty {
                                    coordinator.addTrustedClickFixPattern(val)
                                    uiState.newClickFixPattern = ""
                                }
                            }
                            .buttonStyle(.bordered)
                        }
                        if !coordinator.settings.trustedClickFixPatterns.isEmpty {
                            FlowListRow(items: coordinator.settings.trustedClickFixPatterns) { pat in
                                coordinator.removeTrustedClickFixPattern(pat)
                            }
                        }
                    }
                }

                SectionCard(
                    title: "보안 설정 백업 · 복원 (다중 Mac 동기화)",
                    subtitle: "신뢰 목록, 스캔 제외 폴더, ClickFix 허용 패턴, 대응 모드 및 예약 검사 설정을 JSON 파일로 내보내 다른 Mac에 그대로 적용할 수 있습니다.",
                    icon: "arrow.up.arrow.down.circle"
                ) {
                    HStack(spacing: 12) {
                        Button {
                            exportSettingsProfile()
                        } label: {
                            Label("설정 JSON 내보내기", systemImage: "square.and.arrow.up")
                        }
                        .buttonStyle(.borderedProminent)

                        Button {
                            importSettingsProfile()
                        } label: {
                            Label("설정 JSON 불러오기", systemImage: "square.and.arrow.down")
                        }
                        .buttonStyle(.bordered)

                        Spacer()
                    }
                }
            }
            .padding(20)
        }
    }

    private func pickExcludedScanFolder() {
        let panel = NSOpenPanel()
        panel.canChooseDirectories = true
        panel.canChooseFiles = false
        panel.allowsMultipleSelection = false
        panel.prompt = "제외 폴더로 추가"
        if panel.runModal() == .OK, let url = panel.url {
            coordinator.addExcludedScanPath(url.path)
        }
    }

    private func exportSettingsProfile() {
        guard let data = coordinator.exportSettingsJSON() else {
            coordinator.showBanner("보안 설정을 JSON으로 직렬화하지 못했습니다.")
            return
        }
        let panel = NSSavePanel()
        panel.nameFieldStringValue = "MacShield_Settings_Profile.json"
        panel.canCreateDirectories = true
        if panel.runModal() == .OK, let url = panel.url {
            do {
                try data.write(to: url, options: .atomic)
                coordinator.showBanner("보안 설정 프로파일을 저장했습니다: \(url.lastPathComponent)")
            } catch {
                coordinator.showBanner("설정 저장 실패: \(error.localizedDescription)")
            }
        }
    }

    private func importSettingsProfile() {
        let panel = NSOpenPanel()
        panel.canChooseDirectories = false
        panel.canChooseFiles = true
        panel.allowsMultipleSelection = false
        panel.prompt = "설정 불러오기"
        if panel.runModal() == .OK, let url = panel.url {
            do {
                let data = try Data(contentsOf: url)
                _ = coordinator.importSettingsJSON(data)
            } catch {
                coordinator.showBanner("설정 파일 읽기 실패: \(error.localizedDescription)")
            }
        }
    }
}

private struct FlowListRow: View {
    let items: [String]
    let onRemove: (String) -> Void

    var body: some View {
        ScrollView(.horizontal, showsIndicators: false) {
            HStack(spacing: 6) {
                ForEach(items, id: \.self) { item in
                    HStack(spacing: 4) {
                        Text(item)
                            .font(.caption.monospaced())
                        Button {
                            onRemove(item)
                        } label: {
                            Image(systemName: "xmark.circle.fill")
                                .font(.caption2)
                        }
                        .buttonStyle(.plain)
                    }
                    .padding(.horizontal, 8)
                    .padding(.vertical, 4)
                    .background(Color.green.opacity(0.14), in: Capsule())
                    .foregroundStyle(.green)
                }
            }
        }
    }
}

import SwiftUI
import AppKit
import MacShieldCore

struct MainDashboardView: View {
    @ObservedObject var coordinator: SecurityCoordinator
    @StateObject private var uiState = DashboardUIState()

    var body: some View {
        NavigationSplitView {
            List(DashboardSection.allCases, selection: $uiState.selectedSection) { section in
                NavigationLink(value: section) {
                    HStack {
                        Label(section.rawValue, systemImage: section.icon)
                        Spacer()
                        if let badge = badgeCount(for: section), badge > 0 {
                            Text("\(badge)")
                                .font(.caption2.weight(.bold))
                                .padding(.horizontal, 6)
                                .padding(.vertical, 2)
                                .background(badgeColor(for: section).opacity(0.18), in: Capsule())
                                .foregroundStyle(badgeColor(for: section))
                        }
                    }
                }
            }
            .navigationSplitViewColumnWidth(min: 200, ideal: 225, max: 260)
            .safeAreaInset(edge: .bottom) {
                VStack(alignment: .leading, spacing: 6) {
                    Divider()
                    HStack(spacing: 8) {
                        Circle()
                            .fill(coordinator.settings.realtimeProtectionEnabled ? Color.green : Color.gray)
                            .frame(width: 8, height: 8)
                        Text(coordinator.settings.realtimeProtectionEnabled ? "실시간 감시 활성" : "실시간 감시 중지")
                            .font(.caption.weight(.medium))
                        Spacer()
                    }
                    Text("모드: \(coordinator.settings.responseMode.shortName)")
                        .font(.caption2)
                        .foregroundStyle(.secondary)
                }
                .padding(12)
            }
        } detail: {
            ZStack(alignment: .bottom) {
                Group {
                    switch uiState.selectedSection {
                    case .overview:
                        OverviewView(coordinator: coordinator, uiState: uiState)
                    case .network:
                        NetworkFirewallView(coordinator: coordinator, uiState: uiState)
                    case .intrusion:
                        IntrusionAuditView(coordinator: coordinator, uiState: uiState)
                    case .malware:
                        MalwareQuarantineView(coordinator: coordinator)
                    case .alerts:
                        AlertsLogView(coordinator: coordinator, uiState: uiState)
                    case .settings:
                        SettingsView(coordinator: coordinator, uiState: uiState)
                    }
                }
                .frame(maxWidth: .infinity, maxHeight: .infinity)

                if let banner = coordinator.statusBannerMessage {
                    HStack(spacing: 8) {
                        Image(systemName: "checkmark.shield.fill")
                            .foregroundStyle(.green)
                        Text(banner)
                            .font(.callout.weight(.medium))
                        Spacer()
                        Button {
                            coordinator.statusBannerMessage = nil
                        } label: {
                            Image(systemName: "xmark")
                                .font(.caption)
                        }
                        .buttonStyle(.plain)
                    }
                    .padding(.horizontal, 14)
                    .padding(.vertical, 10)
                    .background(.ultraThinMaterial, in: RoundedRectangle(cornerRadius: 12, style: .continuous))
                    .overlay(
                        RoundedRectangle(cornerRadius: 12, style: .continuous)
                            .stroke(Color.primary.opacity(0.12), lineWidth: 1)
                    )
                    .shadow(radius: 8, y: 4)
                    .padding(16)
                    .transition(.move(edge: .bottom).combined(with: .opacity))
                }
            }
            .animation(.easeInOut(duration: 0.2), value: coordinator.statusBannerMessage)
        }
        .sheet(isPresented: $uiState.isShowingReportSheet) {
            ReportSubmissionSheet(coordinator: coordinator, uiState: uiState)
        }
        .toolbar {
            ToolbarItemGroup(placement: .primaryAction) {
                Button {
                    uiState.openReportSheet(kind: .falsePositive)
                } label: {
                    Label("오탐·문제 제보", systemImage: "paperplane")
                }

                Button {
                    Task { await coordinator.refreshAll() }
                } label: {
                    Label("전체 새로고침", systemImage: "arrow.clockwise")
                }
                .disabled(coordinator.isRefreshingNetwork && coordinator.isRefreshingAudit)

                Button {
                    uiState.selectedSection = .malware
                    coordinator.startQuickScan()
                } label: {
                    Label("빠른 바이러스 검사", systemImage: "magnifyingglass")
                }
                .disabled(coordinator.scanProgress.isScanning)
            }
        }
    }

    private func badgeCount(for section: DashboardSection) -> Int? {
        switch section {
        case .network: return coordinator.riskyConnectionCount
        case .intrusion:
            let failAudits = coordinator.auditItems.filter { $0.status == .fail }.count
            return failAudits + coordinator.suspiciousProcesses.count + coordinator.suspiciousPersistenceCount
        case .malware:
            return coordinator.malwareFindings.filter { !$0.isQuarantined }.count
        case .alerts:
            return coordinator.unresolvedAlerts.count
        case .settings:
            return coordinator.availableUpdate != nil ? 1 : nil
        default:
            return nil
        }
    }

    private func badgeColor(for section: DashboardSection) -> Color {
        switch section {
        case .alerts, .malware: return .red
        case .settings: return .blue
        default: return .orange
        }
    }
}

struct OverviewView: View {
    @ObservedObject var coordinator: SecurityCoordinator
    @ObservedObject var uiState: DashboardUIState

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 18) {
                // In-App Auto-Update Banner (visible when a newer GitHub Release exists or is installing)
                if let release = coordinator.availableUpdate {
                    HStack(spacing: 14) {
                        Image(systemName: "arrow.down.circle.fill")
                            .font(.title2)
                            .foregroundStyle(.blue)
                        VStack(alignment: .leading, spacing: 3) {
                            Text("새 버전 MacShield v\(release.version) 업데이트 가능 (현재 v\(coordinator.currentAppVersion))")
                                .font(.subheadline.weight(.semibold))
                            Text("SHA-256 무결성 검증 후 자동으로 최신 버전으로 교체하고 재시작합니다.")
                                .font(.caption)
                                .foregroundStyle(.secondary)
                        }
                        Spacer()
                        Button("릴리즈 노트") {
                            NSWorkspace.shared.open(release.htmlURL)
                        }
                        .buttonStyle(.bordered)
                        .controlSize(.small)

                        Button("지금 업데이트 및 재시작") {
                            Task {
                                await coordinator.installAvailableUpdate {
                                    NSApp.terminate(nil)
                                }
                            }
                        }
                        .buttonStyle(.borderedProminent)
                        .controlSize(.small)
                    }
                    .padding(14)
                    .background(Color.blue.opacity(0.1), in: RoundedRectangle(cornerRadius: 12, style: .continuous))
                    .overlay(
                        RoundedRectangle(cornerRadius: 12, style: .continuous)
                            .stroke(Color.blue.opacity(0.3), lineWidth: 1)
                    )
                } else if case .downloading(let progress, let msg) = coordinator.updateStatus {
                    VStack(alignment: .leading, spacing: 6) {
                        HStack {
                            ProgressView().controlSize(.small)
                            Text(msg).font(.subheadline.weight(.medium))
                            Spacer()
                            Text("\(Int(progress * 100))%").font(.caption.monospacedDigit())
                        }
                        ProgressView(value: progress)
                    }
                    .padding(14)
                    .background(Color.blue.opacity(0.08), in: RoundedRectangle(cornerRadius: 12, style: .continuous))
                } else if case .installing(let msg) = coordinator.updateStatus {
                    HStack(spacing: 10) {
                        ProgressView().controlSize(.small)
                        Text(msg).font(.subheadline.weight(.medium))
                        Spacer()
                    }
                    .padding(14)
                    .background(Color.blue.opacity(0.08), in: RoundedRectangle(cornerRadius: 12, style: .continuous))
                }

                // Hero Status Banner
                HStack(spacing: 20) {
                    SecurityScoreRing(score: coordinator.securityScore, size: 112, lineWidth: 11)

                    VStack(alignment: .leading, spacing: 8) {
                        HStack(spacing: 8) {
                            Text("Mac 보안 종합 현황")
                                .font(.title2.weight(.bold))
                            SeverityBadge(severity: coordinator.overallThreatLevel)
                        }
                        Text(summaryHeadline)
                            .font(.subheadline)
                            .foregroundStyle(.secondary)

                        HStack(spacing: 10) {
                            Button {
                                uiState.selectedSection = .malware
                                coordinator.startQuickScan()
                            } label: {
                                Label("빠른 바이러스 검사", systemImage: "magnifyingglass")
                            }
                            .buttonStyle(.borderedProminent)
                            .disabled(coordinator.scanProgress.isScanning)

                            Button {
                                Task { await coordinator.refreshAll() }
                            } label: {
                                Label("전체 보안 재점검", systemImage: "arrow.clockwise")
                            }
                            .buttonStyle(.bordered)

                            Button {
                                uiState.selectedSection = .network
                            } label: {
                                Label("외부 접속 보기", systemImage: "network")
                            }
                            .buttonStyle(.bordered)

                            Button {
                                uiState.openReportSheet(kind: .falsePositive)
                            } label: {
                                Label("오탐·위협 제보", systemImage: "paperplane")
                            }
                            .buttonStyle(.bordered)
                        }
                        .padding(.top, 2)
                    }

                    Spacer()

                    VStack(alignment: .trailing, spacing: 8) {
                        Toggle("실시간 보호", isOn: Binding(
                            get: { coordinator.settings.realtimeProtectionEnabled },
                            set: { newVal in
                                coordinator.updateSettings { $0.realtimeProtectionEnabled = newVal }
                            }
                        ))
                        .toggleStyle(.switch)

                        if let last = coordinator.lastRefreshTime {
                            Text("최근 갱신: \(last.formatted(date: .omitted, time: .standard))")
                                .font(.caption)
                                .foregroundStyle(.secondary)
                        }
                    }
                }
                .padding(18)
                .background(.regularMaterial, in: RoundedRectangle(cornerRadius: 16, style: .continuous))
                .overlay(
                    RoundedRectangle(cornerRadius: 16, style: .continuous)
                        .stroke(Color.primary.opacity(0.08), lineWidth: 1)
                )

                // Key Metrics Grid
                LazyVGrid(columns: [GridItem(.adaptive(minimum: 200), spacing: 12)], spacing: 12) {
                    MetricCard(
                        title: "활성 외부 접속",
                        value: "\(coordinator.externalConnectionCount)",
                        subtitle: "위험 연결 \(coordinator.riskyConnectionCount)건 · 차단 IP \(coordinator.blockedIPs.count)개",
                        icon: "globe",
                        accent: coordinator.riskyConnectionCount > 0 ? .orange : .blue
                    )
                    MetricCard(
                        title: "시스템 보안 감사",
                        value: "\(coordinator.auditItems.filter { $0.status == .pass }.count)/\(max(coordinator.auditItems.count, 1))",
                        subtitle: "취약 \(coordinator.auditItems.filter { $0.status == .fail }.count)건 · 주의 \(coordinator.auditItems.filter { $0.status == .warning }.count)건",
                        icon: "lock.shield.fill",
                        accent: coordinator.auditItems.contains { $0.status == .fail } ? .red : .green
                    )
                    MetricCard(
                        title: "백도어 · 시작항목",
                        value: "\(coordinator.persistenceItems.count)",
                        subtitle: "의심 항목 \(coordinator.suspiciousPersistenceCount)건 · 의심 프로세스 \(coordinator.suspiciousProcesses.count)건",
                        icon: "terminal.fill",
                        accent: (coordinator.suspiciousPersistenceCount + coordinator.suspiciousProcesses.count) > 0 ? .orange : .teal
                    )
                    MetricCard(
                        title: "바이러스 · 격리함",
                        value: "\(coordinator.quarantineEntries.count)",
                        subtitle: "위협 해시 \(coordinator.threatIntelSummary.maliciousHashCount) · \(coordinator.externalEnginesStatus.isClamAVInstalled ? "ClamAV" : "내장") / \(coordinator.externalEnginesStatus.isYaraInstalled ? "YARA" : "Mach-O")",
                        icon: "shield.lefthalf.filled",
                        accent: coordinator.malwareFindings.contains { !$0.isQuarantined } ? .red : .purple
                    )
                }

                // 7-Day Security Score Trend & Scheduled Scan Card
                SectionCard(
                    title: "최근 보안 점수 추이 & 자동 예약 검사",
                    subtitle: "\(coordinator.nextScheduledScanSummary)\(coordinator.lastScheduledScanAt.map { " · 최근 예약 실행: \($0.formatted(date: .abbreviated, time: .shortened))" } ?? "")",
                    icon: "chart.bar.xaxis"
                ) {
                    let recentPoints = Array(coordinator.scoreHistory.suffix(7))
                    if recentPoints.isEmpty {
                        Text("보안 점검을 완료하면 최근 7일간의 보안 점수 추이가 자동으로 기록됩니다.")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    } else {
                        HStack(alignment: .bottom, spacing: 12) {
                            ForEach(recentPoints) { point in
                                let barColor: Color = point.score >= 85 ? .green : (point.score >= 60 ? .orange : .red)
                                let barHeight = max(12.0, Double(point.score) * 0.56)
                                VStack(spacing: 4) {
                                    Text("\(point.score)")
                                        .font(.caption2.monospacedDigit().weight(.semibold))
                                        .foregroundStyle(barColor)
                                    RoundedRectangle(cornerRadius: 5, style: .continuous)
                                        .fill(barColor.gradient)
                                        .frame(width: 28, height: barHeight)
                                    Text(String(point.id.suffix(5)))
                                        .font(.caption2.monospacedDigit())
                                        .foregroundStyle(.secondary)
                                }
                                .frame(maxWidth: .infinity)
                            }
                        }
                        .padding(.top, 4)
                    }
                }

                // Response Mode Selector Card
                SectionCard(
                    title: "위협 대응 모드",
                    subtitle: "탐지된 보안 위협을 처리하는 방식을 즉시 전환할 수 있습니다.",
                    icon: "slider.horizontal.3"
                ) {
                    HStack(spacing: 12) {
                        ForEach(ResponseMode.allCases) { mode in
                            let selected = coordinator.settings.responseMode == mode
                            Button {
                                coordinator.updateSettings { $0.responseMode = mode }
                            } label: {
                                VStack(alignment: .leading, spacing: 6) {
                                    HStack {
                                        Image(systemName: mode.symbolName)
                                            .foregroundStyle(selected ? Color.accentColor : Color.secondary)
                                        Text(mode.displayName)
                                            .font(.subheadline.weight(.semibold))
                                        Spacer()
                                        if selected {
                                            Image(systemName: "checkmark.circle.fill")
                                                .foregroundStyle(Color.accentColor)
                                        }
                                    }
                                    Text(mode.descriptionText)
                                        .font(.caption)
                                        .foregroundStyle(.secondary)
                                        .multilineTextAlignment(.leading)
                                        .fixedSize(horizontal: false, vertical: true)
                                }
                                .padding(12)
                                .frame(maxWidth: .infinity, alignment: .leading)
                                .background(
                                    selected ? Color.accentColor.opacity(0.12) : Color.primary.opacity(0.03),
                                    in: RoundedRectangle(cornerRadius: 10, style: .continuous)
                                )
                                .overlay(
                                    RoundedRectangle(cornerRadius: 10, style: .continuous)
                                        .stroke(selected ? Color.accentColor : Color.primary.opacity(0.08), lineWidth: selected ? 1.5 : 1)
                                )
                            }
                            .buttonStyle(.plain)
                        }
                    }
                }

                // Unresolved Alerts & Quick Hardening
                HStack(alignment: .top, spacing: 14) {
                    SectionCard(
                        title: "최근 보안 경고",
                        subtitle: "미해결 위협 \(coordinator.unresolvedAlerts.count)건",
                        icon: "exclamationmark.triangle.fill"
                    ) {
                        if coordinator.alerts.isEmpty {
                            HStack(spacing: 8) {
                                Image(systemName: "checkmark.seal.fill")
                                    .foregroundStyle(.green)
                                Text("현재 감지된 보안 위협이 없습니다.")
                                    .font(.subheadline)
                                    .foregroundStyle(.secondary)
                            }
                            .padding(.vertical, 8)
                        } else {
                            VStack(spacing: 8) {
                                ForEach(coordinator.alerts.prefix(4)) { alert in
                                    HStack(alignment: .top, spacing: 10) {
                                        SeverityBadge(severity: alert.severity)
                                        VStack(alignment: .leading, spacing: 2) {
                                            Text(alert.title)
                                                .font(.subheadline.weight(.medium))
                                            Text(alert.actionTaken ?? alert.recommendedAction)
                                                .font(.caption)
                                                .foregroundStyle(.secondary)
                                                .lineLimit(2)
                                        }
                                        Spacer()
                                        if !alert.isResolved && alert.pendingAction != .none {
                                            Button("조치") {
                                                Task { await coordinator.executePendingAction(for: alert) }
                                            }
                                            .buttonStyle(.borderedProminent)
                                            .tint(.red)
                                            .controlSize(.small)
                                        }
                                    }
                                    .padding(10)
                                    .background(Color.primary.opacity(0.03), in: RoundedRectangle(cornerRadius: 8))
                                }
                            }
                        }
                    }

                    SectionCard(
                        title: "우선 보안 강화 권장",
                        subtitle: "원클릭으로 macOS 핵심 방어 기능을 켤 수 있습니다.",
                        icon: "wrench.and.screwdriver.fill"
                    ) {
                        let actionable = coordinator.auditItems.filter { $0.status != .pass }
                        if actionable.isEmpty {
                            HStack(spacing: 8) {
                                Image(systemName: "checkmark.shield.fill")
                                    .foregroundStyle(.green)
                                Text("점검된 모든 macOS 기본 보안 항목이 안전합니다.")
                                    .font(.subheadline)
                                    .foregroundStyle(.secondary)
                            }
                            .padding(.vertical, 8)
                        } else {
                            VStack(spacing: 8) {
                                ForEach(actionable.prefix(4)) { item in
                                    HStack(spacing: 10) {
                                        Image(systemName: item.status.iconName)
                                            .foregroundStyle(item.status.color)
                                        VStack(alignment: .leading, spacing: 2) {
                                            Text(item.title)
                                                .font(.subheadline.weight(.medium))
                                            Text(item.currentValue)
                                                .font(.caption)
                                                .foregroundStyle(.secondary)
                                        }
                                        Spacer()
                                        if let fix = item.fixAction {
                                            Button("강화") {
                                                Task { await coordinator.applyHardening(fix) }
                                            }
                                            .buttonStyle(.bordered)
                                            .controlSize(.small)
                                        }
                                    }
                                    .padding(10)
                                    .background(Color.primary.opacity(0.03), in: RoundedRectangle(cornerRadius: 8))
                                }
                            }
                        }
                    }
                }
            }
            .padding(20)
        }
    }

    private var summaryHeadline: String {
        if coordinator.overallThreatLevel >= .high || !coordinator.unresolvedAlerts.isEmpty {
            return "즉시 확인이 필요한 보안 경고 또는 의심 활동이 감지되었습니다."
        }
        if coordinator.auditItems.contains(where: { $0.status == .fail }) {
            return "일부 macOS 기본 보안 설정(방화벽·Gatekeeper 등)이 비활성화되어 있습니다."
        }
        return "실시간 네트워크, 백도어 시작항목 및 다운로드 감시가 정상 작동 중입니다."
    }
}

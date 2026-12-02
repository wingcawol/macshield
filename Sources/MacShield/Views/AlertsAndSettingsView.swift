import SwiftUI
import AppKit
import MacShieldCore

struct AlertsLogView: View {
    @ObservedObject var coordinator: SecurityCoordinator
    @ObservedObject var uiState: DashboardUIState

    private var filteredAlerts: [SecurityAlert] {
        coordinator.alerts.filter { alert in
            if uiState.unresolvedAlertsOnly && alert.isResolved { return false }
            if let cat = uiState.selectedAlertCategory, alert.category != cat { return false }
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
                            exportReport()
                        } label: {
                            Label("리포트 내보내기", systemImage: "square.and.arrow.up")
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

                                    if !alert.isResolved {
                                        VStack(spacing: 6) {
                                            if alert.pendingAction != .none {
                                                Button("조치 실행") {
                                                    Task { await coordinator.executePendingAction(for: alert) }
                                                }
                                                .buttonStyle(.borderedProminent)
                                                .tint(.red)
                                                .controlSize(.small)
                                            }
                                            Button("확인 완료") {
                                                coordinator.resolveAlert(alert)
                                            }
                                            .buttonStyle(.bordered)
                                            .controlSize(.small)
                                        }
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
                }
            }
            .padding(20)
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

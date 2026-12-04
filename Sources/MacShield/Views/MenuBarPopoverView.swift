import SwiftUI
import AppKit
import MacShieldCore

struct MenuBarPopoverView: View {
    @ObservedObject var coordinator: SecurityCoordinator
    @Environment(\.openWindow) private var openWindow

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            // Header
            HStack(spacing: 12) {
                SecurityScoreRing(score: coordinator.securityScore, size: 54, lineWidth: 6)

                VStack(alignment: .leading, spacing: 3) {
                    HStack(spacing: 6) {
                        Text("MacShield")
                            .font(.headline)
                        Text(coordinator.settings.realtimeProtectionEnabled ? "실시간 보호 중" : "감시 일시중지")
                            .font(.caption2.weight(.semibold))
                            .padding(.horizontal, 6)
                            .padding(.vertical, 2)
                            .background(
                                (coordinator.settings.realtimeProtectionEnabled ? Color.green : Color.secondary).opacity(0.16),
                                in: Capsule()
                            )
                            .foregroundStyle(coordinator.settings.realtimeProtectionEnabled ? .green : .secondary)
                    }

                    if let last = coordinator.lastRefreshTime {
                        Text("최근 점검: \(last.formatted(date: .omitted, time: .shortened))")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    } else {
                        Text("보안 상태 초기화 중...")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                }

                Spacer()

                Toggle("", isOn: Binding(
                    get: { coordinator.settings.realtimeProtectionEnabled },
                    set: { newVal in
                        coordinator.updateSettings { $0.realtimeProtectionEnabled = newVal }
                    }
                ))
                .labelsHidden()
                .toggleStyle(.switch)
                .controlSize(.small)
            }

            Divider()

            // Response Mode Quick Selector
            VStack(alignment: .leading, spacing: 6) {
                Text("위협 대응 모드")
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(.secondary)

                Picker("위협 대응 모드", selection: Binding(
                    get: { coordinator.settings.responseMode },
                    set: { mode in
                        coordinator.updateSettings { $0.responseMode = mode }
                    }
                )) {
                    ForEach(ResponseMode.allCases) { mode in
                        Text(mode.shortName).tag(mode)
                    }
                }
                .pickerStyle(.segmented)
                .labelsHidden()
            }

            // Live 3 Stats
            HStack(spacing: 8) {
                compactStat(
                    title: "외부 접속",
                    value: "\(coordinator.externalConnectionCount)",
                    accent: coordinator.riskyConnectionCount > 0 ? .orange : .blue
                )
                compactStat(
                    title: "미해결 경고",
                    value: "\(coordinator.unresolvedAlerts.count)",
                    accent: coordinator.unresolvedAlerts.isEmpty ? .green : .red
                )
                compactStat(
                    title: "격리 파일",
                    value: "\(coordinator.quarantineEntries.count)",
                    accent: .purple
                )
            }

            // Active scan indicator
            if coordinator.scanProgress.isScanning {
                VStack(alignment: .leading, spacing: 4) {
                    HStack {
                        Text("악성코드 검사 진행 중...")
                            .font(.caption.weight(.semibold))
                        Spacer()
                        Text("\(Int(coordinator.scanProgress.fractionCompleted * 100))%")
                            .font(.caption.monospacedDigit())
                    }
                    ProgressView(value: coordinator.scanProgress.fractionCompleted)
                    Text(coordinator.scanProgress.currentFile)
                        .font(.caption2)
                        .foregroundStyle(.secondary)
                        .lineLimit(1)
                }
                .padding(8)
                .background(Color.accentColor.opacity(0.08), in: RoundedRectangle(cornerRadius: 8))
            }

            // Update Available Pill
            if let release = coordinator.availableUpdate {
                HStack(spacing: 8) {
                    Image(systemName: "arrow.down.circle.fill")
                        .foregroundStyle(.blue)
                    Text("새 버전 v\(release.version) 출시")
                        .font(.caption.weight(.semibold))
                    Spacer()
                    Button("지금 업데이트") {
                        Task {
                            await coordinator.installAvailableUpdate {
                                NSApp.terminate(nil)
                            }
                        }
                    }
                    .buttonStyle(.borderedProminent)
                    .controlSize(.mini)
                }
                .padding(8)
                .background(Color.blue.opacity(0.1), in: RoundedRectangle(cornerRadius: 8))
            }

            // Recent unresolved alerts
            if !coordinator.unresolvedAlerts.isEmpty {
                VStack(alignment: .leading, spacing: 6) {
                    Text("최근 미해결 위협")
                        .font(.caption.weight(.semibold))
                        .foregroundStyle(.secondary)

                    ForEach(coordinator.unresolvedAlerts.prefix(2)) { alert in
                        VStack(alignment: .leading, spacing: 5) {
                            HStack(spacing: 6) {
                                SeverityBadge(severity: alert.severity)
                                Text(alert.title)
                                    .font(.caption.weight(.semibold))
                                    .lineLimit(1)
                                if alert.occurrenceCount > 1 {
                                    Text("×\(alert.occurrenceCount)")
                                        .font(.caption2.weight(.bold).monospacedDigit())
                                        .foregroundStyle(.orange)
                                }
                            }
                            HStack(spacing: 6) {
                                if alert.pendingAction != .none {
                                    Button("즉시 조치") {
                                        Task { await coordinator.executePendingAction(for: alert) }
                                    }
                                    .buttonStyle(.borderedProminent)
                                    .tint(.red)
                                    .controlSize(.mini)
                                }
                                Button("무시") {
                                    coordinator.resolveAlert(alert)
                                }
                                .buttonStyle(.bordered)
                                .controlSize(.mini)
                                Spacer()
                            }
                        }
                        .padding(8)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .background(alert.severity.color.opacity(0.08), in: RoundedRectangle(cornerRadius: 8))
                    }
                }
            }

            Divider()

            // Quick Actions
            VStack(spacing: 8) {
                Button {
                    openDashboardWindow()
                } label: {
                    Label("보안 센터 대시보드 열기", systemImage: "macwindow")
                        .frame(maxWidth: .infinity)
                }
                .buttonStyle(.borderedProminent)
                .controlSize(.regular)

                HStack(spacing: 8) {
                    Button {
                        coordinator.startQuickScan()
                    } label: {
                        Label("빠른 바이러스 검사", systemImage: "magnifyingglass")
                            .frame(maxWidth: .infinity)
                    }
                    .buttonStyle(.bordered)
                    .disabled(coordinator.scanProgress.isScanning)

                    Button {
                        Task { await coordinator.refreshAll() }
                    } label: {
                        Label("새로고침", systemImage: "arrow.clockwise")
                    }
                    .buttonStyle(.bordered)
                }
            }

            HStack {
                Text(coordinator.firewallStatus.applicationFirewallEnabled ? "방화벽 켜짐" : "방화벽 꺼짐")
                    .font(.caption2)
                    .foregroundStyle(coordinator.firewallStatus.applicationFirewallEnabled ? .green : .red)
                Spacer()
                Button("MacShield 종료") {
                    NSApp.terminate(nil)
                }
                .buttonStyle(.plain)
                .font(.caption)
                .foregroundStyle(.secondary)
            }
        }
        .padding(14)
        .frame(width: 360)
    }

    private func compactStat(title: String, value: String, accent: Color) -> some View {
        VStack(spacing: 2) {
            Text(value)
                .font(.system(size: 18, weight: .bold, design: .rounded))
                .foregroundStyle(accent)
            Text(title)
                .font(.caption2)
                .foregroundStyle(.secondary)
        }
        .frame(maxWidth: .infinity)
        .padding(.vertical, 8)
        .background(Color.primary.opacity(0.04), in: RoundedRectangle(cornerRadius: 8))
    }

    private func openDashboardWindow() {
        NSApp.setActivationPolicy(.regular)
        openWindow(id: "dashboard")
        NSApp.activate(ignoringOtherApps: true)
    }
}

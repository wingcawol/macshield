import SwiftUI
import MacShieldCore

struct IntrusionAuditView: View {
    @ObservedObject var coordinator: SecurityCoordinator
    @ObservedObject var uiState: DashboardUIState

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            HStack {
                Picker("진단 영역", selection: $uiState.auditSubTab) {
                    ForEach(AuditSubTab.allCases) { tab in
                        Text(tab.rawValue).tag(tab)
                    }
                }
                .pickerStyle(.segmented)
                .frame(maxWidth: 460)

                Spacer()

                Button {
                    Task {
                        await coordinator.refreshAuditAndPersistence()
                        await coordinator.refreshSuspiciousProcesses(triggerRealtimeAlerts: false)
                    }
                } label: {
                    Label("다시 진단", systemImage: "arrow.clockwise")
                }
                .buttonStyle(.borderedProminent)
                .disabled(coordinator.isRefreshingAudit)
            }
            .padding(.horizontal, 20)
            .padding(.top, 20)

            ScrollView {
                VStack(alignment: .leading, spacing: 14) {
                    switch uiState.auditSubTab {
                    case .posture:
                        systemPostureSection
                    case .persistence:
                        persistenceSection
                    case .processes:
                        suspiciousProcessesSection
                    }
                }
                .padding(.horizontal, 20)
                .padding(.bottom, 20)
            }
        }
    }

    private var systemPostureSection: some View {
        SectionCard(
            title: "macOS 핵심 보안 설정 및 하이재킹 진단",
            subtitle: "SIP, FileVault, Gatekeeper, 방화벽, SSH/VNC, XProtect, /etc/hosts, SSH 키, 프록시, TCC 민감 권한, 전역 DYLD, MITM 루트 인증서(Root CA), 구성 프로파일(MDM) 및 DNS 하이재킹을 점검합니다.",
            icon: "checkmark.shield"
        ) {
            VStack(spacing: 10) {
                ForEach(coordinator.auditItems) { item in
                    HStack(alignment: .center, spacing: 12) {
                        Image(systemName: item.status.iconName)
                            .font(.title2)
                            .foregroundStyle(item.status.color)
                            .frame(width: 28)

                        VStack(alignment: .leading, spacing: 3) {
                            HStack(spacing: 8) {
                                Text(item.title)
                                    .font(.subheadline.weight(.semibold))
                                Text(item.category)
                                    .font(.caption2)
                                    .padding(.horizontal, 6)
                                    .padding(.vertical, 2)
                                    .background(Color.primary.opacity(0.06), in: Capsule())
                                    .foregroundStyle(.secondary)
                            }
                            Text("현재 상태: \(item.currentValue)")
                                .font(.caption.weight(.medium))
                                .foregroundStyle(item.status.color)
                            Text(item.recommendation)
                                .font(.caption)
                                .foregroundStyle(.secondary)
                        }

                        Spacer()

                        if let fix = item.fixAction {
                            Button(fixLabel(for: fix)) {
                                Task { await coordinator.applyHardening(fix) }
                            }
                            .buttonStyle(.borderedProminent)
                            .controlSize(.small)
                        } else {
                            Text(item.status.rawValue)
                                .font(.caption.weight(.semibold))
                                .foregroundStyle(item.status.color)
                        }
                    }
                    .padding(12)
                    .background(Color.primary.opacity(0.03), in: RoundedRectangle(cornerRadius: 10))
                }
            }
        }
    }

    private var persistenceSection: some View {
        let displayed = uiState.showSuspiciousPersistenceOnly
            ? coordinator.persistenceItems.filter { $0.riskLevel >= .medium }
            : coordinator.persistenceItems

        return SectionCard(
            title: "자동 실행 · 백도어 · 브라우저 확장 검사 (\(displayed.count)건)",
            subtitle: "LaunchAgents/Daemons, 인증 플러그인, Cron, 셸 프로필(.zshrc), Git 전역 훅 및 브라우저 확장(Chrome·Safari·Firefox·Arc·Brave·Edge)을 검사합니다.",
            icon: "gearshape.2.fill"
        ) {
            Toggle("의심 항목만 보기 (\(coordinator.suspiciousPersistenceCount)건)", isOn: $uiState.showSuspiciousPersistenceOnly)
                .toggleStyle(.switch)

            if displayed.isEmpty {
                HStack(spacing: 8) {
                    Image(systemName: "checkmark.seal.fill")
                        .foregroundStyle(.green)
                    Text(uiState.showSuspiciousPersistenceOnly ? "의심되는 시작 프로그램이나 백도어 항목이 발견되지 않았습니다." : "등록된 시작 항목이 없습니다.")
                        .font(.subheadline)
                        .foregroundStyle(.secondary)
                }
                .padding(.vertical, 14)
            } else {
                LazyVStack(spacing: 8) {
                    ForEach(displayed) { item in
                        HStack(alignment: .top, spacing: 12) {
                            SeverityBadge(severity: item.riskLevel)
                                .frame(width: 72, alignment: .leading)

                            VStack(alignment: .leading, spacing: 3) {
                                HStack(spacing: 6) {
                                    Text(item.label)
                                        .font(.subheadline.weight(.semibold))
                                    Text(item.domain.rawValue)
                                        .font(.caption2)
                                        .padding(.horizontal, 6)
                                        .padding(.vertical, 2)
                                        .background(Color.blue.opacity(0.12), in: Capsule())
                                        .foregroundStyle(.blue)
                                    if item.codeSignStatus != .unknown {
                                        Text(item.codeSignStatus.rawValue)
                                            .font(.caption2)
                                            .padding(.horizontal, 6)
                                            .padding(.vertical, 2)
                                            .background(item.codeSignStatus.color.opacity(0.12), in: Capsule())
                                            .foregroundStyle(item.codeSignStatus.color)
                                    }
                                }

                                Text(item.program)
                                    .font(.caption.monospaced())
                                    .foregroundStyle(.primary)
                                    .lineLimit(2)

                                Text(item.path)
                                    .font(.caption2)
                                    .foregroundStyle(.secondary)

                                if !item.riskReasons.isEmpty {
                                    Text(item.riskReasons.joined(separator: " · "))
                                        .font(.caption)
                                        .foregroundStyle(item.riskLevel >= .medium ? .orange : .secondary)
                                }
                            }

                            Spacer()

                            if item.domain == .userLaunchAgent || item.domain == .globalLaunchAgent || item.domain == .globalLaunchDaemon {
                                let isTrusted = coordinator.settings.trustedPersistenceLabels.contains(item.label)
                                HStack(spacing: 6) {
                                    if isTrusted {
                                        Button("신뢰 해제") {
                                            coordinator.untrustPersistenceLabel(item.label)
                                        }
                                        .buttonStyle(.bordered)
                                        .tint(.secondary)
                                        .controlSize(.small)
                                    } else if item.riskLevel >= .low && item.riskLevel < .critical {
                                        Button("신뢰") {
                                            coordinator.trustPersistenceLabel(item.label)
                                        }
                                        .buttonStyle(.bordered)
                                        .tint(.green)
                                        .controlSize(.small)
                                    }

                                    Button("비활성화") {
                                        Task { await coordinator.disablePersistence(item) }
                                    }
                                    .buttonStyle(.bordered)
                                    .tint(item.riskLevel >= .medium ? .red : .primary)
                                    .controlSize(.small)
                                }
                            }
                        }
                        .padding(11)
                        .background(
                            item.riskLevel >= .high ? Color.red.opacity(0.06) : Color.primary.opacity(0.03),
                            in: RoundedRectangle(cornerRadius: 10)
                        )
                    }
                }
            }
        }
    }

    private var suspiciousProcessesSection: some View {
        SectionCard(
            title: "의심 프로세스 및 침투 행위 감시 (\(coordinator.suspiciousProcesses.count)건)",
            subtitle: "PPID 프로세스 계보(Kill-Chain), 리버스 셸, 무단 암호화폐 채굴기, 원격 파이프 실행 및 키체인 탈취 명령을 탐지합니다.",
            icon: "cpu"
        ) {
            if coordinator.suspiciousProcesses.isEmpty {
                HStack(spacing: 8) {
                    Image(systemName: "checkmark.seal.fill")
                        .foregroundStyle(.green)
                    Text("현재 의심 행위를 보이는 실행 중인 프로세스가 없습니다.")
                        .font(.subheadline)
                        .foregroundStyle(.secondary)
                }
                .padding(.vertical, 14)
            } else {
                LazyVStack(spacing: 8) {
                    ForEach(coordinator.suspiciousProcesses) { proc in
                        HStack(alignment: .top, spacing: 12) {
                            SeverityBadge(severity: proc.riskLevel)
                                .frame(width: 72, alignment: .leading)

                            VStack(alignment: .leading, spacing: 3) {
                                HStack(spacing: 8) {
                                    Text(proc.name)
                                        .font(.subheadline.weight(.semibold))
                                    Text("PID \(proc.pid) · 사용자 \(proc.user) · CPU \(String(format: "%.1f", proc.cpuPercent))%")
                                        .font(.caption.monospaced())
                                        .foregroundStyle(.secondary)
                                }
                                Text(proc.commandLine)
                                    .font(.caption.monospaced())
                                    .lineLimit(2)
                                Text(proc.riskReasons.joined(separator: " · "))
                                    .font(.caption)
                                    .foregroundStyle(.red)
                            }

                            Spacer()

                            Button("강제 종료") {
                                Task { await coordinator.terminateProcess(pid: proc.pid, force: true) }
                            }
                            .buttonStyle(.borderedProminent)
                            .tint(.red)
                            .controlSize(.small)
                        }
                        .padding(11)
                        .background(Color.red.opacity(0.06), in: RoundedRectangle(cornerRadius: 10))
                    }
                }
            }
        }
    }

    private func fixLabel(for action: HardeningAction) -> String {
        switch action {
        case .enableFirewall: return "방화벽 켜기"
        case .enableStealthMode: return "스텔스 켜기"
        case .disableRemoteLogin: return "SSH 끄기"
        case .enableGatekeeper: return "Gatekeeper 켜기"
        case .openFileVaultSettings: return "FileVault 열기"
        case .openSharingSettings: return "공유 설정 열기"
        case .openPrivacySettings: return "개인정보 설정 열기"
        case .openProfilesSettings: return "프로파일 설정 열기"
        case .openNetworkSettings: return "네트워크 설정 열기"
        }
    }
}

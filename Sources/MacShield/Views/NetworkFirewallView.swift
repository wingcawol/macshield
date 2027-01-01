import SwiftUI
import MacShieldCore

struct NetworkFirewallView: View {
    @ObservedObject var coordinator: SecurityCoordinator
    @ObservedObject var uiState: DashboardUIState

    private var filteredConnections: [NetworkConnection] {
        coordinator.connections.filter { conn in
            let matchesFilter: Bool
            switch uiState.connectionFilter {
            case .all: matchesFilter = true
            case .external: matchesFilter = conn.isExternal
            case .listening: matchesFilter = conn.isListening
            case .suspicious: matchesFilter = conn.riskLevel >= .medium
            }

            guard matchesFilter else { return false }
            if uiState.hideTrustedServices && conn.riskLevel == .info && TrustedServiceIPs.serviceName(for: conn.remoteAddress) != nil {
                return false
            }
            guard !uiState.connectionSearchText.isEmpty else { return true }
            let q = uiState.connectionSearchText.lowercased()
            return conn.processName.lowercased().contains(q) ||
                conn.remoteAddress.lowercased().contains(q) ||
                conn.remoteHostname.lowercased().contains(q) ||
                conn.localPort.lowercased().contains(q) ||
                conn.remotePort.lowercased().contains(q) ||
                conn.processPath.lowercased().contains(q)
        }
    }

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 16) {
                // Firewall Control Bar
                SectionCard(
                    title: "macOS 방화벽 & PF IP 차단 제어",
                    subtitle: "응용 프로그램 방화벽, 스텔스 모드 및 커널 패킷 필터(PF) 차단 목록을 관리합니다.",
                    icon: "flame.fill"
                ) {
                    HStack(spacing: 16) {
                        HStack(spacing: 10) {
                            Image(systemName: coordinator.firewallStatus.applicationFirewallEnabled ? "checkmark.shield.fill" : "xmark.shield.fill")
                                .font(.title2)
                                .foregroundStyle(coordinator.firewallStatus.applicationFirewallEnabled ? .green : .red)
                            VStack(alignment: .leading, spacing: 2) {
                                Text("macOS 방화벽")
                                    .font(.subheadline.weight(.semibold))
                                Text(coordinator.firewallStatus.applicationFirewallEnabled ? "켜짐" : "꺼짐 (권장: 켜기)")
                                    .font(.caption)
                                    .foregroundStyle(.secondary)
                            }
                            Button(coordinator.firewallStatus.applicationFirewallEnabled ? "끄기" : "켜기") {
                                Task { await coordinator.toggleApplicationFirewall(!coordinator.firewallStatus.applicationFirewallEnabled) }
                            }
                            .buttonStyle(.bordered)
                            .controlSize(.small)
                        }
                        .padding(10)
                        .background(Color.primary.opacity(0.04), in: RoundedRectangle(cornerRadius: 10))

                        HStack(spacing: 10) {
                            Image(systemName: coordinator.firewallStatus.stealthModeEnabled ? "eye.slash.fill" : "eye.fill")
                                .font(.title2)
                                .foregroundStyle(coordinator.firewallStatus.stealthModeEnabled ? .green : .orange)
                            VStack(alignment: .leading, spacing: 2) {
                                Text("스텔스 모드")
                                    .font(.subheadline.weight(.semibold))
                                Text(coordinator.firewallStatus.stealthModeEnabled ? "포트 스캔 응답 차단 중" : "꺼짐")
                                    .font(.caption)
                                    .foregroundStyle(.secondary)
                            }
                            Button(coordinator.firewallStatus.stealthModeEnabled ? "끄기" : "켜기") {
                                Task { await coordinator.toggleStealthMode(!coordinator.firewallStatus.stealthModeEnabled) }
                            }
                            .buttonStyle(.bordered)
                            .controlSize(.small)
                        }
                        .padding(10)
                        .background(Color.primary.opacity(0.04), in: RoundedRectangle(cornerRadius: 10))

                        Spacer()

                        Button {
                            Task { await coordinator.refreshNetwork(triggerRealtimeAlerts: false) }
                        } label: {
                            Label("연결 새로고침", systemImage: "arrow.clockwise")
                        }
                        .buttonStyle(.borderedProminent)
                        .disabled(coordinator.isRefreshingNetwork)
                    }

                    Divider()

                    // Manual IP Blocker
                    HStack(spacing: 8) {
                        TextField("차단할 IP 주소 입력 (예: 203.0.113.45)", text: $uiState.manualIPInput)
                            .textFieldStyle(.roundedBorder)
                            .frame(maxWidth: 260)
                        TextField("차단 사유", text: $uiState.manualReasonInput)
                            .textFieldStyle(.roundedBorder)
                            .frame(maxWidth: 220)
                        Button {
                            let ip = uiState.manualIPInput.trimmingCharacters(in: .whitespacesAndNewlines)
                            let reason = uiState.manualReasonInput.trimmingCharacters(in: .whitespacesAndNewlines)
                            Task {
                                await coordinator.blockIP(ip, reason: reason.isEmpty ? "사용자 수동 차단" : reason)
                                uiState.manualIPInput = ""
                            }
                        } label: {
                            Label("PF 방화벽 IP 차단", systemImage: "hand.raised.slash.fill")
                        }
                        .buttonStyle(.borderedProminent)
                        .tint(.red)
                        .disabled(uiState.manualIPInput.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
                    }

                    if !coordinator.blockedIPs.isEmpty {
                        VStack(alignment: .leading, spacing: 6) {
                            Text("차단된 IP 목록 (\(coordinator.blockedIPs.count)개)")
                                .font(.caption.weight(.semibold))
                                .foregroundStyle(.secondary)
                            ForEach(coordinator.blockedIPs) { blocked in
                                HStack {
                                    Image(systemName: "nosign")
                                        .foregroundStyle(.red)
                                    Text(blocked.ipAddress)
                                        .font(.system(.subheadline, design: .monospaced).weight(.semibold))
                                    Text("· \(blocked.reason)")
                                        .font(.caption)
                                        .foregroundStyle(.secondary)
                                    Spacer()
                                    Text(blocked.blockedAt.formatted(date: .abbreviated, time: .shortened))
                                        .font(.caption2)
                                        .foregroundStyle(.secondary)
                                    Button("차단 해제") {
                                        Task { await coordinator.unblockIP(blocked.ipAddress) }
                                    }
                                    .buttonStyle(.bordered)
                                    .controlSize(.mini)
                                }
                                .padding(.horizontal, 10)
                                .padding(.vertical, 6)
                                .background(Color.red.opacity(0.06), in: RoundedRectangle(cornerRadius: 8))
                            }
                        }
                    }
                }

                // Threat Intelligence Feed Card
                SectionCard(
                    title: "위협 인텔리전스 피드 (악성 IP · 봇넷 C2 블랙리스트)",
                    subtitle: "Feodo Tracker, Spamhaus DROP, Emerging Threats 피드를 동기화해 외부 접속과 실시간 대조하고 PF 방화벽에 일괄 차단할 수 있습니다.",
                    icon: "antenna.radiowaves.left.and.right"
                ) {
                    HStack(spacing: 16) {
                        VStack(alignment: .leading, spacing: 4) {
                            HStack(spacing: 12) {
                                Label("악성 IP \(coordinator.threatIntelSummary.maliciousIPCount)개", systemImage: "exclamationmark.octagon")
                                    .font(.subheadline.weight(.semibold))
                                Label("악성 대역(CIDR) \(coordinator.threatIntelSummary.cidrRangeCount)개", systemImage: "network.slash")
                                    .font(.subheadline.weight(.semibold))
                                Label("악성 해시 \(coordinator.threatIntelSummary.maliciousHashCount)개", systemImage: "number.square")
                                    .font(.subheadline.weight(.semibold))
                            }
                            if let updated = coordinator.threatIntelSummary.lastUpdated {
                                Text("최근 동기화: \(updated.formatted(date: .abbreviated, time: .shortened)) · 피드: \(coordinator.threatIntelSummary.activeFeeds.joined(separator: ", "))")
                                    .font(.caption)
                                    .foregroundStyle(.secondary)
                            } else {
                                Text("아직 동기화되지 않았습니다. '피드 지금 동기화'를 눌러 최신 악성 IP/해시 목록을 받아오세요.")
                                    .font(.caption)
                                    .foregroundStyle(.secondary)
                            }
                        }

                        Spacer()

                        HStack(spacing: 8) {
                            Button {
                                Task { await coordinator.syncThreatIntel(silent: false) }
                            } label: {
                                Label(coordinator.isSyncingThreatIntel ? "동기화 중..." : "피드 지금 동기화", systemImage: "arrow.triangle.2.circlepath")
                            }
                            .buttonStyle(.borderedProminent)
                            .disabled(coordinator.isSyncingThreatIntel)

                            Button {
                                Task { await coordinator.applyThreatIntelToPF() }
                            } label: {
                                Label("PF 커널 방화벽 일괄 차단", systemImage: "shield.slash.fill")
                            }
                            .buttonStyle(.bordered)
                            .tint(.red)
                            .disabled(coordinator.threatIntelSummary.maliciousIPCount == 0 && coordinator.threatIntelSummary.cidrRangeCount == 0)
                        }
                    }
                }

                // Active Connections Table
                SectionCard(
                    title: "실시간 네트워크 연결 및 개방 포트 (\(filteredConnections.count)건)",
                    subtitle: "외부 IP 통신 프로세스의 코드 서명과 위험 패턴을 실시간 점검합니다.",
                    icon: "network"
                ) {
                    HStack(spacing: 12) {
                        Picker("필터", selection: $uiState.connectionFilter) {
                            ForEach(ConnectionFilter.allCases) { item in
                                Text(item.rawValue).tag(item)
                            }
                        }
                        .pickerStyle(.segmented)
                        .frame(maxWidth: 380)

                        Toggle("공식 서비스(Google·Apple) 숨기기", isOn: $uiState.hideTrustedServices)
                            .toggleStyle(.switch)
                            .controlSize(.small)

                        Spacer()

                        TextField("프로세스, IP, 호스트명, 포트 검색...", text: $uiState.connectionSearchText)
                            .textFieldStyle(.roundedBorder)
                            .frame(width: 240)
                    }

                    if filteredConnections.isEmpty {
                        Text("조건에 해당하는 활성 네트워크 연결이 없습니다.")
                            .font(.subheadline)
                            .foregroundStyle(.secondary)
                            .padding(.vertical, 18)
                    } else {
                        LazyVStack(spacing: 8) {
                            ForEach(filteredConnections) { conn in
                                connectionRow(conn)
                            }
                        }
                    }
                }
            }
            .padding(20)
        }
        .sheet(item: $uiState.inspectedConnection) { snapshot in
            ConnectionInspectorSheet(
                snapshot: snapshot,
                coordinator: coordinator,
                onDismiss: { uiState.inspectedConnection = nil }
            )
        }
    }

    private func connectionRow(_ conn: NetworkConnection) -> some View {
        HStack(alignment: .center, spacing: 12) {
            SeverityBadge(severity: conn.riskLevel)
                .frame(width: 72, alignment: .leading)

            VStack(alignment: .leading, spacing: 3) {
                HStack(spacing: 6) {
                    Text(conn.processName)
                        .font(.subheadline.weight(.semibold))
                    Text("PID \(conn.pid)")
                        .font(.caption.monospaced())
                        .foregroundStyle(.secondary)
                    Text(conn.proto)
                        .font(.caption2.weight(.semibold))
                        .padding(.horizontal, 5)
                        .padding(.vertical, 1)
                        .background(Color.blue.opacity(0.14), in: Capsule())
                        .foregroundStyle(.blue)

                    if conn.codeSignStatus != .unknown {
                        Text(conn.codeSignStatus.rawValue)
                            .font(.caption2.weight(.medium))
                            .padding(.horizontal, 5)
                            .padding(.vertical, 1)
                            .background(conn.codeSignStatus.color.opacity(0.14), in: Capsule())
                            .foregroundStyle(conn.codeSignStatus.color)
                    }

                    if conn.isExternal, let service = TrustedServiceIPs.serviceName(for: conn.remoteAddress) {
                        Text(service)
                            .font(.caption2.weight(.semibold))
                            .padding(.horizontal, 6)
                            .padding(.vertical, 1)
                            .background(Color.green.opacity(0.15), in: Capsule())
                            .foregroundStyle(.green)
                    }
                }

                HStack(spacing: 8) {
                    Text("\(conn.localAddress):\(conn.localPort) → \(conn.remoteEndpoint)")
                        .font(.caption.monospaced())
                        .foregroundStyle(.primary)
                    if !conn.remoteHostname.isEmpty {
                        Text("(\(conn.remoteHostname))")
                            .font(.caption2.monospaced())
                            .foregroundStyle(.blue)
                            .lineLimit(1)
                            .truncationMode(.middle)
                    }
                    if !conn.state.isEmpty {
                        Text("[\(conn.state)]")
                            .font(.caption2)
                            .foregroundStyle(.secondary)
                    }
                }

                if !conn.processPath.isEmpty {
                    Text(conn.processPath)
                        .font(.caption2)
                        .foregroundStyle(.secondary)
                        .lineLimit(1)
                        .truncationMode(.middle)
                }

                if !conn.riskReasons.isEmpty {
                    Text(conn.riskReasons.joined(separator: " · "))
                        .font(.caption)
                        .foregroundStyle(conn.riskLevel >= .medium ? .orange : .secondary)
                }
            }

            Spacer()

            HStack(spacing: 6) {
                Button {
                    Task {
                        let snap = await coordinator.inspectConnection(conn)
                        uiState.inspectedConnection = snap
                    }
                } label: {
                    Label("상세", systemImage: "info.circle")
                }
                .buttonStyle(.bordered)
                .controlSize(.small)

                if conn.isExternal && !conn.remoteAddress.isEmpty {
                    Button("IP 차단") {
                        Task {
                            await coordinator.blockIP(
                                conn.remoteAddress,
                                reason: "\(conn.processName) (PID \(conn.pid)) 외부 연결 차단"
                            )
                        }
                    }
                    .buttonStyle(.borderedProminent)
                    .tint(.red)
                    .controlSize(.small)
                }

                Button("종료") {
                    Task { await coordinator.terminateProcess(pid: conn.pid, force: false) }
                }
                .buttonStyle(.bordered)
                .controlSize(.small)

                if conn.riskLevel >= .medium {
                    Button("신뢰") {
                        coordinator.trustProcess(conn.processName)
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.small)

                    Button("오탐 제보") {
                        let signDetail = conn.signingAuthority.isEmpty
                            ? conn.codeSignStatus.rawValue
                            : "\(conn.codeSignStatus.rawValue) (\(conn.signingAuthority))"
                        let focused = """
                        - **프로세스**: `\(conn.processName)` (PID \(conn.pid))
                        - **실행 경로**: `\(conn.processPath)`
                        - **코드 서명**: `\(signDetail)`
                        - **연결**: `\(conn.localAddress):\(conn.localPort) -> \(conn.remoteEndpoint)` [\(conn.state)]
                        - **위험도 / 사유**: [\(conn.riskLevel.displayName)] \(conn.riskReasons.joined(separator: ", "))
                        """
                        uiState.openReportSheet(
                            kind: .falsePositive,
                            subject: "\(conn.processName) 외부접속/포트 탐지 (\(conn.riskLevel.displayName))",
                            focusedSummary: focused
                        )
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.small)
                }
            }
        }
        .padding(11)
        .background(
            conn.riskLevel >= .high ? Color.red.opacity(0.06) : Color.primary.opacity(0.03),
            in: RoundedRectangle(cornerRadius: 10, style: .continuous)
        )
        .overlay(
            RoundedRectangle(cornerRadius: 10, style: .continuous)
                .stroke(conn.riskLevel >= .high ? Color.red.opacity(0.25) : Color.primary.opacity(0.06), lineWidth: 1)
        )
    }
}

private struct ConnectionInspectorSheet: View {
    let snapshot: ProcessInspectionSnapshot
    @ObservedObject var coordinator: SecurityCoordinator
    let onDismiss: () -> Void

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            HStack {
                VStack(alignment: .leading, spacing: 4) {
                    HStack(spacing: 8) {
                        Text(snapshot.processName)
                            .font(.title3.weight(.bold))
                        SeverityBadge(severity: snapshot.riskLevel)
                        Text("PID \(snapshot.pid) · PPID \(snapshot.ppid)")
                            .font(.caption.monospaced())
                            .foregroundStyle(.secondary)
                    }
                    Text("연결 & 프로세스 계보 상세 인스펙터")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
                Spacer()
                Button("닫기") { onDismiss() }
                    .buttonStyle(.bordered)
            }

            Divider()

            ScrollView {
                VStack(alignment: .leading, spacing: 12) {
                    inspectorRow(label: "네트워크 엔드포인트", value: "\(snapshot.localEndpoint) → \(snapshot.remoteEndpoint)")
                    if !snapshot.remoteHostname.isEmpty {
                        inspectorRow(label: "역방향 DNS (PTR)", value: snapshot.remoteHostname)
                    }
                    if let svc = snapshot.serviceLabel {
                        inspectorRow(label: "인식된 공식 서비스", value: svc)
                    }
                    inspectorRow(
                        label: "코드 서명 / 발급자",
                        value: snapshot.signingAuthority.isEmpty
                            ? snapshot.codeSignStatus.rawValue
                            : "\(snapshot.codeSignStatus.rawValue) (\(snapshot.signingAuthority))"
                    )
                    if !snapshot.parentChain.isEmpty {
                        inspectorRow(
                            label: "부모 프로세스 계보 (PPID)",
                            value: (snapshot.parentChain + [snapshot.processName]).joined(separator: " → ")
                        )
                    }
                    if !snapshot.executablePath.isEmpty {
                        inspectorRow(label: "실행 바이너리 경로", value: snapshot.executablePath, monospaced: true)
                    }
                    if !snapshot.commandLine.isEmpty {
                        inspectorRow(label: "전체 실행 명령줄", value: snapshot.commandLine, monospaced: true)
                    }
                    if !snapshot.riskReasons.isEmpty {
                        inspectorRow(label: "위험 판정 사유", value: snapshot.riskReasons.joined(separator: "\n"))
                    }
                    if !snapshot.siblingEndpoints.isEmpty {
                        inspectorRow(
                            label: "동일 프로세스(PID \(snapshot.pid))의 다른 활성 연결 (\(snapshot.siblingEndpoints.count)건)",
                            value: snapshot.siblingEndpoints.joined(separator: "\n"),
                            monospaced: true
                        )
                    }
                }
            }

            Divider()

            HStack(spacing: 10) {
                if !snapshot.remoteAddress.isEmpty {
                    Button {
                        Task {
                            await coordinator.blockIP(snapshot.remoteAddress, reason: "\(snapshot.processName) 상세 인스펙터에서 차단")
                            onDismiss()
                        }
                    } label: {
                        Label("IP(\(snapshot.remoteAddress)) PF 차단", systemImage: "hand.raised.fill")
                    }
                    .buttonStyle(.borderedProminent)
                    .tint(.red)
                }

                Button {
                    Task {
                        await coordinator.terminateProcess(pid: snapshot.pid, force: false)
                        onDismiss()
                    }
                } label: {
                    Label("프로세스 종료", systemImage: "xmark.octagon")
                }
                .buttonStyle(.bordered)

                Button {
                    coordinator.trustProcess(snapshot.processName)
                    onDismiss()
                } label: {
                    Label("프로세스 신뢰", systemImage: "checkmark.seal")
                }
                .buttonStyle(.bordered)
                .tint(.green)

                Spacer()
            }
        }
        .padding(20)
        .frame(minWidth: 560, minHeight: 420)
    }

    private func inspectorRow(label: String, value: String, monospaced: Bool = false) -> some View {
        VStack(alignment: .leading, spacing: 3) {
            Text(label)
                .font(.caption.weight(.semibold))
                .foregroundStyle(.secondary)
            Text(value)
                .font(monospaced ? .caption.monospaced() : .subheadline)
                .textSelection(.enabled)
                .frame(maxWidth: .infinity, alignment: .leading)
                .padding(8)
                .background(Color.primary.opacity(0.04), in: RoundedRectangle(cornerRadius: 8))
        }
    }
}

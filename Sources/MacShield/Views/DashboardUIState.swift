import Foundation
import Combine
import MacShieldCore

enum DashboardSection: String, CaseIterable, Identifiable {
    case overview = "개요"
    case network = "외부접속 & 방화벽"
    case intrusion = "해킹·침투 진단"
    case malware = "바이러스 & 격리함"
    case alerts = "보안 이벤트"
    case settings = "설정"

    var id: String { rawValue }

    var icon: String {
        switch self {
        case .overview: return "shield.checkered"
        case .network: return "network.badge.shield.half.filled"
        case .intrusion: return "lock.shield"
        case .malware: return "ant.circle"
        case .alerts: return "bell.badge"
        case .settings: return "gearshape"
        }
    }
}

enum ConnectionFilter: String, CaseIterable, Identifiable {
    case all = "전체"
    case external = "외부 접속"
    case listening = "수신 대기 포트"
    case suspicious = "의심 연결"

    var id: String { rawValue }
}

enum AuditSubTab: String, CaseIterable, Identifiable {
    case posture = "시스템 보안 감사"
    case persistence = "시작 프로그램 · 백도어"
    case processes = "의심 프로세스"

    var id: String { rawValue }
}

@MainActor
final class DashboardUIState: ObservableObject {
    @Published var selectedSection: DashboardSection = .overview

    // NetworkFirewallView state
    @Published var connectionFilter: ConnectionFilter = .external
    @Published var hideTrustedServices: Bool = false
    @Published var connectionSearchText: String = ""
    @Published var manualIPInput: String = ""
    @Published var manualReasonInput: String = "사용자 수동 차단"
    @Published var inspectedConnection: ProcessInspectionSnapshot? = nil

    // IntrusionAuditView state
    @Published var auditSubTab: AuditSubTab = .posture
    @Published var showSuspiciousPersistenceOnly: Bool = false

    // AlertsLogView state
    @Published var selectedAlertCategory: AlertCategory? = nil
    @Published var selectedAlertSeverity: ThreatSeverity? = nil
    @Published var alertSearchText: String = ""
    @Published var unresolvedAlertsOnly: Bool = false

    // SettingsView state
    @Published var newTrustedProcess: String = ""
    @Published var newTrustedIP: String = ""
    @Published var newClickFixPattern: String = ""

    // ReportSubmissionSheet state
    @Published var isShowingReportSheet: Bool = false
    @Published var reportKind: ReportKind = .falsePositive
    @Published var reportSubject: String = ""
    @Published var reportFocusedSummary: String? = nil
    @Published var reportUserNote: String = ""
    @Published var reportMaskPII: Bool = true

    func openReportSheet(
        kind: ReportKind = .falsePositive,
        subject: String = "",
        focusedSummary: String? = nil
    ) {
        self.reportKind = kind
        self.reportSubject = subject
        self.reportFocusedSummary = focusedSummary
        self.reportUserNote = ""
        self.reportMaskPII = true
        self.isShowingReportSheet = true
    }
}

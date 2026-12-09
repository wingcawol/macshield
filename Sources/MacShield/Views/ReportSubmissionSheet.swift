import SwiftUI
import AppKit
import MacShieldCore

struct ReportSubmissionSheet: View {
    @ObservedObject var coordinator: SecurityCoordinator
    @ObservedObject var uiState: DashboardUIState

    private var previewBody: String {
        ReportSubmissionService.buildIssueBody(
            kind: uiState.reportKind,
            userNote: uiState.reportUserNote,
            focusedSummary: uiState.reportFocusedSummary,
            diagnosticReport: coordinator.generateCompactTriageReport(),
            appVersion: coordinator.currentAppVersion,
            maskPII: uiState.reportMaskPII
        )
    }

    private var preparedReport: PreparedIssueReport {
        ReportSubmissionService.buildGitHubIssueURL(
            kind: uiState.reportKind,
            subject: uiState.reportSubject,
            fullBody: previewBody
        )
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            // Header
            HStack(spacing: 10) {
                Image(systemName: "paperplane.circle.fill")
                    .font(.title)
                    .foregroundStyle(.blue)
                VStack(alignment: .leading, spacing: 2) {
                    Text("오탐 · 위협 분석 리포트 제보 (GitHub Issues)")
                        .font(.headline)
                    Text("전송 전 내용을 직접 확인하고 편집할 수 있으며, 개인정보는 자동으로 마스킹됩니다.")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
                Spacer()
                Button {
                    uiState.isShowingReportSheet = false
                } label: {
                    Image(systemName: "xmark.circle.fill")
                        .font(.title3)
                        .foregroundStyle(.secondary)
                }
                .buttonStyle(.plain)
            }

            Divider()

            // Kind picker
            VStack(alignment: .leading, spacing: 6) {
                Text("제보 유형")
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(.secondary)
                Picker("제보 유형", selection: $uiState.reportKind) {
                    ForEach(ReportKind.allCases) { kind in
                        Text(kind.displayName).tag(kind)
                    }
                }
                .pickerStyle(.segmented)
                .labelsHidden()
                Text(uiState.reportKind.guidanceText)
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }

            // Subject + User Note
            HStack(spacing: 10) {
                VStack(alignment: .leading, spacing: 4) {
                    Text("제목 요약 (선택)")
                        .font(.caption.weight(.semibold))
                        .foregroundStyle(.secondary)
                    TextField("예: Python 127.0.0.1 포트가 치명적으로 탐지됨", text: $uiState.reportSubject)
                        .textFieldStyle(.roundedBorder)
                }
            }

            VStack(alignment: .leading, spacing: 4) {
                Text("상황 설명 메모 (선택)")
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(.secondary)
                TextField("어떤 작업 중이었는지, 정상 앱으로 보는지 등을 간단히 적어주세요.", text: $uiState.reportUserNote)
                    .textFieldStyle(.roundedBorder)
            }

            // Privacy Masking Toggle
            HStack {
                Toggle("개인정보 자동 마스킹 (맥 사용자명 · /Users 경로 · 내부 LAN IP 익명화)", isOn: $uiState.reportMaskPII)
                    .toggleStyle(.switch)
                Spacer()
                if uiState.reportMaskPII {
                    Label("익명화 활성", systemImage: "lock.shield.fill")
                        .font(.caption.weight(.semibold))
                        .foregroundStyle(.green)
                }
            }
            .padding(10)
            .background(Color.green.opacity(uiState.reportMaskPII ? 0.08 : 0.02), in: RoundedRectangle(cornerRadius: 8))

            // Sanitized Report Preview
            VStack(alignment: .leading, spacing: 4) {
                HStack {
                    Text("전송될 리포트 미리보기")
                        .font(.caption.weight(.semibold))
                        .foregroundStyle(.secondary)
                    Spacer()
                    if preparedReport.wasTruncatedForURL {
                        Text("긴 리포트는 클립보드에도 전체 자동 복사됩니다")
                            .font(.caption2)
                            .foregroundStyle(.orange)
                    }
                }

                ScrollView {
                    Text(previewBody)
                        .font(.system(.caption, design: .monospaced))
                        .textSelection(.enabled)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .padding(10)
                }
                .frame(height: 220)
                .background(Color.primary.opacity(0.04), in: RoundedRectangle(cornerRadius: 8))
                .overlay(
                    RoundedRectangle(cornerRadius: 8)
                        .stroke(Color.primary.opacity(0.1), lineWidth: 1)
                )
            }

            Divider()

            // Footer Actions
            HStack(spacing: 10) {
                Button("리포트 복사만 하기") {
                    NSPasteboard.general.clearContents()
                    NSPasteboard.general.setString(previewBody, forType: .string)
                    coordinator.showBanner("익명화된 리포트를 클립보드에 복사했습니다.")
                }
                .buttonStyle(.bordered)

                Spacer()

                Button("취소") {
                    uiState.isShowingReportSheet = false
                }
                .buttonStyle(.bordered)

                Button {
                    let report = preparedReport
                    // Always copy full sanitized report to clipboard as backup
                    NSPasteboard.general.clearContents()
                    NSPasteboard.general.setString(report.body, forType: .string)
                    NSWorkspace.shared.open(report.issueURL)
                    uiState.isShowingReportSheet = false
                    if report.wasTruncatedForURL {
                        coordinator.showBanner("GitHub Issues 페이지를 열었습니다. 전체 리포트가 클립보드에 복사되었으니 본문에 ⌘+V로 붙여넣어 주세요.")
                    } else {
                        coordinator.showBanner("GitHub Issues 제보 페이지를 열었습니다. 내용을 확인 후 Submit 버튼을 눌러주세요.")
                    }
                } label: {
                    Label("GitHub Issues로 제보 열기", systemImage: "paperplane.fill")
                }
                .buttonStyle(.borderedProminent)
            }
        }
        .padding(20)
        .frame(width: 680, height: 610)
    }
}

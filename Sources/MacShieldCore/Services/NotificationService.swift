import Foundation
import UserNotifications

public final class NotificationService: Sendable {
    public static let shared = NotificationService()

    private init() {}

    /// Safely checks whether we are running inside a proper macOS .app bundle.
    /// UNUserNotificationCenter crashes if accessed from a raw unbundled executable.
    private var isRunningInAppBundle: Bool {
        Bundle.main.bundleURL.pathExtension == "app" && Bundle.main.bundleIdentifier != nil
    }

    public func requestAuthorizationIfPossible() {
        guard isRunningInAppBundle else { return }
        UNUserNotificationCenter.current().requestAuthorization(options: [.alert, .sound, .badge]) { _, _ in }
    }

    public func sendNotification(title: String, subtitle: String, body: String, critical: Bool = false) {
        if isRunningInAppBundle {
            let content = UNMutableNotificationContent()
            content.title = title
            content.subtitle = subtitle
            content.body = body
            content.sound = critical ? .defaultCritical : .default

            let request = UNNotificationRequest(
                identifier: "macshield-\(UUID().uuidString)",
                content: content,
                trigger: nil
            )
            UNUserNotificationCenter.current().add(request) { _ in }
        } else {
            // Safe fallback when launched directly via `swift run`
            Task.detached(priority: .utility) {
                let safeTitle = title.replacingOccurrences(of: "\"", with: "'")
                let safeSubtitle = subtitle.replacingOccurrences(of: "\"", with: "'")
                let safeBody = body.replacingOccurrences(of: "\"", with: "'")
                let script = "display notification \"\(safeBody)\" with title \"\(safeTitle)\" subtitle \"\(safeSubtitle)\""
                _ = await CommandRunner.run("/usr/bin/osascript", arguments: ["-e", script], timeout: 5.0)
            }
        }
    }
}

import SwiftUI
import AppKit
import MacShieldCore

final class AppDelegate: NSObject, NSApplicationDelegate {
    var onOpenDashboard: (() -> Void)?
    let launchedInBackground: Bool = CommandLine.arguments.contains("--background")

    func applicationDidFinishLaunching(_ notification: Notification) {
        if launchedInBackground {
            NSApp.setActivationPolicy(.accessory)
            // Hide initial window when launched silently at login via LaunchAgent
            DispatchQueue.main.async {
                for window in NSApp.windows where window.title == "MacShield 보안 센터" {
                    window.close()
                }
            }
        } else {
            NSApp.setActivationPolicy(.regular)
            NSApp.activate(ignoringOtherApps: true)
        }
    }

    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool {
        // Keep protecting in the top menu bar even when the user closes the main window
        return false
    }

    func applicationShouldHandleReopen(_ sender: NSApplication, hasVisibleWindows flag: Bool) -> Bool {
        NSApp.setActivationPolicy(.regular)
        if !flag {
            onOpenDashboard?()
        }
        NSApp.activate(ignoringOtherApps: true)
        return true
    }
}

@main
struct MacShieldApp: App {
    @NSApplicationDelegateAdaptor(AppDelegate.self) var appDelegate
    @StateObject private var coordinator: SecurityCoordinator

    init() {
        // Always start real-time protection and initial scan on the very first main runloop tick,
        // even when launched in --background mode or when the dashboard window was previously closed.
        let sharedCoordinator = SecurityCoordinator()
        _coordinator = StateObject(wrappedValue: sharedCoordinator)
        DispatchQueue.main.async {
            sharedCoordinator.startProtection()
        }
    }

    var body: some Scene {
        // Primary window opens immediately when double-clicking MacShield.app
        Window("MacShield 보안 센터", id: "dashboard") {
            DashboardWindowWrapper(coordinator: coordinator, appDelegate: appDelegate)
                .frame(minWidth: 960, minHeight: 640)
        }
        .defaultSize(width: 1120, height: 740)

        // Persistent menu bar protection controller
        MenuBarExtra {
            MenuBarPopoverView(coordinator: coordinator)
                .onAppear {
                    if coordinator.lastRefreshTime == nil {
                        coordinator.startProtection()
                    }
                }
        } label: {
            Label {
                Text("MacShield")
            } icon: {
                Image(systemName: menuBarSymbolName)
            }
        }
        .menuBarExtraStyle(.window)
    }

    private var menuBarSymbolName: String {
        if !coordinator.settings.realtimeProtectionEnabled {
            return "shield.slash"
        }
        if coordinator.overallThreatLevel >= .high || !coordinator.unresolvedAlerts.isEmpty {
            return "exclamationmark.shield.fill"
        }
        return "shield.checkered"
    }
}

private struct DashboardWindowWrapper: View {
    @ObservedObject var coordinator: SecurityCoordinator
    let appDelegate: AppDelegate
    @Environment(\.openWindow) private var openWindow

    var body: some View {
        MainDashboardView(coordinator: coordinator)
            .onAppear {
                if coordinator.lastRefreshTime == nil {
                    coordinator.startProtection()
                }
                appDelegate.onOpenDashboard = {
                    openWindow(id: "dashboard")
                    NSApp.activate(ignoringOtherApps: true)
                }
                NSApp.activate(ignoringOtherApps: true)
            }
    }
}

import Foundation
import Darwin

public struct CommandResult: Sendable {
    public let exitCode: Int32
    public let stdout: String
    public let stderr: String

    public var succeeded: Bool { exitCode == 0 }
}

public enum CommandRunner {
    /// Runs an executable safely without invoking a shell, ensuring Homebrew and standard paths are in PATH.
    public static func run(
        _ executablePath: String,
        arguments: [String] = [],
        timeout: TimeInterval = 15.0
    ) async -> CommandResult {
        await withCheckedContinuation { continuation in
            DispatchQueue.global(qos: .userInitiated).async {
                let process = Process()
                process.executableURL = URL(fileURLWithPath: executablePath)
                process.arguments = arguments

                // GUI .app bundles launched from Finder/LaunchServices have a minimal PATH that omits Homebrew.
                var env = ProcessInfo.processInfo.environment
                let standardPaths = "/opt/homebrew/bin:/opt/homebrew/sbin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin"
                if let existing = env["PATH"], !existing.isEmpty {
                    if !existing.contains("/opt/homebrew/bin") {
                        env["PATH"] = "\(standardPaths):\(existing)"
                    }
                } else {
                    env["PATH"] = standardPaths
                }
                process.environment = env

                let outPipe = Pipe()
                let errPipe = Pipe()
                process.standardOutput = outPipe
                process.standardError = errPipe

                var outData = Data()
                var errData = Data()

                let group = DispatchGroup()

                do {
                    try process.run()
                } catch {
                    continuation.resume(returning: CommandResult(
                        exitCode: -1,
                        stdout: "",
                        stderr: error.localizedDescription
                    ))
                    return
                }

                group.enter()
                DispatchQueue.global(qos: .utility).async {
                    outData = outPipe.fileHandleForReading.readDataToEndOfFile()
                    group.leave()
                }

                group.enter()
                DispatchQueue.global(qos: .utility).async {
                    errData = errPipe.fileHandleForReading.readDataToEndOfFile()
                    group.leave()
                }

                let timeoutItem = DispatchWorkItem {
                    if process.isRunning {
                        process.terminate()
                    }
                }
                DispatchQueue.global(qos: .utility).asyncAfter(deadline: .now() + timeout, execute: timeoutItem)

                process.waitUntilExit()
                timeoutItem.cancel()
                group.wait()

                let stdout = String(data: outData, encoding: .utf8) ?? ""
                let stderr = String(data: errData, encoding: .utf8) ?? ""
                continuation.resume(returning: CommandResult(
                    exitCode: process.terminationStatus,
                    stdout: stdout,
                    stderr: stderr
                ))
            }
        }
    }

    /// Runs a shell script with standard macOS Authorization prompt (osascript).
    /// Only invoked on explicit user action requiring root privileges (Firewall, PF, SSH toggle, etc.).
    public static func runWithAdminPrivileges(_ shellCommand: String) async -> CommandResult {
        let escaped = shellCommand
            .replacingOccurrences(of: "\\", with: "\\\\")
            .replacingOccurrences(of: "\"", with: "\\\"")
        let script = "do shell script \"\(escaped)\" with administrator privileges"
        return await run("/usr/bin/osascript", arguments: ["-e", script], timeout: 60.0)
    }

    /// Fast native Darwin syscall to resolve full binary path for a PID.
    public static func processPath(for pid: Int32) -> String {
        var buffer = [CChar](repeating: 0, count: Int(MAXPATHLEN) * 4)
        let length = proc_pidpath(pid, &buffer, UInt32(buffer.count))
        if length > 0 {
            return String(cString: buffer)
        }
        return ""
    }
}

/// Thread-safe cache for `codesign` lookups to avoid repeatedly spawning codesign on the same binaries.
public actor CodeSignVerifier {
    public static let shared = CodeSignVerifier()

    private var cache: [String: (CodeSignStatus, String)] = [:]

    public func verify(path: String) async -> (CodeSignStatus, String) {
        guard !path.isEmpty else {
            return (.unknown, "")
        }
        if let cached = cache[path] {
            return cached
        }
        guard FileManager.default.fileExists(atPath: path) else {
            return (.unknown, "")
        }

        // Step 1: Display signing metadata
        let displayRes = await CommandRunner.run("/usr/bin/codesign", arguments: ["-dv", "--verbose=2", path], timeout: 5.0)
        let combined = displayRes.stderr + "\n" + displayRes.stdout

        let value: (CodeSignStatus, String)

        if displayRes.exitCode != 0 {
            if combined.contains("code object is not signed at all") {
                value = (.unsigned, "미서명 바이너리")
            } else if combined.contains("invalid") || combined.contains("modified") {
                value = (.invalid, "서명 무결성 오류")
            } else {
                value = (.unknown, "")
            }
        } else {
            // Step 2: Cryptographically verify the signature wasn't tampered with
            let verifyRes = await CommandRunner.run("/usr/bin/codesign", arguments: ["--verify", path], timeout: 5.0)
            if verifyRes.exitCode != 0 {
                let verifyErr = verifyRes.stderr + "\n" + verifyRes.stdout
                if verifyErr.contains("not signed at all") {
                    value = (.unsigned, "미서명 바이너리")
                } else if Self.isResourceOnlyVerificationError(verifyErr) {
                    // Bundle resource drift (e.g. pip packages / __pycache__ inside Python.framework or Chrome self-update)
                    // does NOT mean the Mach-O executable itself was tampered with.
                    value = Self.classifySignature(codesignOutput: combined)
                } else if let enclosingApp = Self.enclosingAppBundlePath(for: path), enclosingApp != path {
                    // Live background self-update check (e.g. Google Chrome / Electron apps replacing files on disk
                    // while an older Helper process is still running): if the top-level .app bundle on disk passes
                    // codesign --verify with the same trusted Developer ID / Apple authority, it is NOT tampering.
                    let appVerify = await CommandRunner.run("/usr/bin/codesign", arguments: ["--verify", enclosingApp], timeout: 5.0)
                    if appVerify.exitCode == 0 {
                        let appDisplay = await CommandRunner.run("/usr/bin/codesign", arguments: ["-dv", "--verbose=2", enclosingApp], timeout: 5.0)
                        let (appStatus, appAuth) = Self.classifySignature(codesignOutput: appDisplay.stderr + "\n" + appDisplay.stdout)
                        let (binStatus, binAuth) = Self.classifySignature(codesignOutput: combined)
                        if appStatus.isTrusted && binStatus.isTrusted && (appAuth == binAuth || appStatus == .appleSigned) {
                            value = (appStatus, "\(appAuth) (앱 업데이트 중)")
                        } else {
                            let detail = Self.compactCodesignError(verifyErr)
                            value = (.invalid, detail.isEmpty ? "서명 변조/무결성 검증 실패" : "서명 검증 실패 (\(detail))")
                        }
                    } else {
                        let detail = Self.compactCodesignError(verifyErr)
                        value = (.invalid, detail.isEmpty ? "서명 변조/무결성 검증 실패" : "서명 검증 실패 (\(detail))")
                    }
                } else {
                    let detail = Self.compactCodesignError(verifyErr)
                    value = (.invalid, detail.isEmpty ? "서명 변조/무결성 검증 실패" : "서명 검증 실패 (\(detail))")
                }
            } else {
                value = Self.classifySignature(codesignOutput: combined)
            }
        }

        cache[path] = value
        return value
    }

    public static func enclosingAppBundlePath(for binaryPath: String) -> String? {
        // Return the outermost `.app` bundle path (e.g. `/Applications/Google Chrome.app`
        // for `/Applications/Google Chrome.app/Contents/Frameworks/.../Google Chrome Helper`).
        let parts = binaryPath.split(separator: "/", omittingEmptySubsequences: true)
        var built = ""
        for part in parts {
            built += "/\(part)"
            if part.hasSuffix(".app") {
                return built
            }
        }
        return nil
    }

    private static func compactCodesignError(_ stderr: String) -> String {
        let firstLine = stderr
            .components(separatedBy: .newlines)
            .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
            .first(where: { !$0.isEmpty }) ?? ""
        if let colon = firstLine.range(of: ": ") {
            return String(firstLine[colon.upperBound...].prefix(90))
        }
        return String(firstLine.prefix(90))
    }

    public static func isResourceOnlyVerificationError(_ verifyStderr: String) -> Bool {
        let lower = verifyStderr.lowercased()
        // Never treat actual code/signature tampering as harmless resource drift
        if lower.contains("code or signature have been modified") ||
            lower.contains("main executable failed") ||
            lower.contains("invalid signature") ||
            lower.contains("corrupt") {
            return false
        }
        return lower.contains("sealed resource is missing or invalid") ||
            lower.contains("file added:") ||
            lower.contains("file missing:") ||
            lower.contains("file modified:") ||
            lower.contains("resource envelope is obsolete") ||
            lower.contains("code has no resources") ||
            lower.contains("bundle format is ambiguous") ||
            lower.contains("in subcomponent:")
    }

    public static func classifySignature(codesignOutput: String) -> (CodeSignStatus, String) {
        let authorities = codesignOutput
            .split(separator: "\n")
            .filter { $0.hasPrefix("Authority=") }
            .map { String($0.dropFirst("Authority=".count)).trimmingCharacters(in: .whitespacesAndNewlines) }

        let primaryAuthority = authorities.first ?? ""
        if codesignOutput.contains("Signature=adhoc") || authorities.isEmpty {
            return (.adHocSigned, "Ad-Hoc 서명")
        }

        // Distinguish first-party Apple binaries from third-party Developer ID binaries
        // (both chain up to "Apple Root CA", so we inspect the leaf/primary authority!).
        if primaryAuthority == "Software Signing" ||
            primaryAuthority == "macOS Software Signing" ||
            primaryAuthority.hasPrefix("Apple Code Signing") ||
            primaryAuthority.hasPrefix("Apple Mac OS Application Signing") ||
            primaryAuthority.hasPrefix("Apple Software") {
            return (.appleSigned, primaryAuthority)
        }

        if primaryAuthority.hasPrefix("Developer ID Application:") ||
            primaryAuthority.hasPrefix("Apple Development:") ||
            primaryAuthority.hasPrefix("3rd Party Mac Developer Application:") ||
            authorities.contains(where: { $0.contains("Apple Root CA") || $0.contains("Developer ID Certification Authority") }) {
            return (.developerSigned, primaryAuthority)
        }

        return (.developerSigned, primaryAuthority)
    }

    public func clearCache() {
        cache.removeAll()
    }
}

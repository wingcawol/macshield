import Foundation
import Darwin
import Security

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

    /// Native Darwin syscall to check whether a file has the `com.apple.quarantine` extended attribute
    /// (indicating it was downloaded from the internet / browser / messenger rather than locally built).
    public static func hasQuarantineAttribute(path: String) -> Bool {
        guard !path.isEmpty else { return false }
        let len = getxattr(path, "com.apple.quarantine", nil, 0, 0, 0)
        return len > 0
    }

    /// Fast native Darwin liveness check for a PID (zero subprocess spawns).
    public static func isProcessAlive(pid: Int32) -> Bool {
        guard pid > 0 else { return false }
        if kill(pid, 0) == 0 {
            return true
        }
        return errno == EPERM
    }
}

/// High-performance native macOS Security.framework code-signature verifier with thread-safe cache.
/// Eliminates spawning external `/usr/bin/codesign` processes (~10-20x faster).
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

        let value = Self.verifyNative(path: path)
        cache[path] = value
        return value
    }

    /// Native Security.framework signature verification (zero process spawns).
    public static func verifyNative(path: String) -> (CodeSignStatus, String) {
        let url = URL(fileURLWithPath: path) as CFURL
        var staticCodeRef: SecStaticCode?
        let createStatus = SecStaticCodeCreateWithPath(url, SecCSFlags(), &staticCodeRef)
        guard createStatus == errSecSuccess, let staticCode = staticCodeRef else {
            return (.unknown, "")
        }

        // 1. Copy signing information (certificates, flags, identifier)
        var infoRef: CFDictionary?
        let infoFlags = SecCSFlags(rawValue: kSecCSSigningInformation)
        let infoStatus = SecCodeCopySigningInformation(staticCode, infoFlags, &infoRef)

        if infoStatus == errSecCSUnsigned {
            return (.unsigned, "미서명 바이너리")
        }

        let infoDict = (infoRef as? [String: Any]) ?? [:]
        let authorities = extractAuthorityNames(from: infoDict)
        let flagsValue = (infoDict[kSecCodeInfoFlags as String] as? UInt32) ?? 0
        let isAdHocFlag = (flagsValue & SecCodeSignatureFlags.adhoc.rawValue) != 0

        let classified = classifyNativeSignature(authorities: authorities, isAdHoc: isAdHocFlag)

        // 2. Cryptographically verify the Mach-O executable & signature
        var cfError: Unmanaged<CFError>?
        let checkStatus = SecStaticCodeCheckValidityWithErrors(staticCode, SecCSFlags(), nil, &cfError)
        let errorDesc = cfError?.takeRetainedValue().localizedDescription ?? ""

        if checkStatus == errSecSuccess {
            return classified
        }

        if checkStatus == errSecCSUnsigned {
            return (.unsigned, "미서명 바이너리")
        }

        // Check for harmless bundle resource drift (Python.framework pip/__pycache__, Chrome/Homebrew resources)
        // vs actual executable code tampering.
        if isResourceOnlyOSStatus(checkStatus, errorDescription: errorDesc) {
            return classified
        }

        // 3. Live background self-update check for Helpers inside an installed .app bundle
        // (e.g. Google Chrome / Electron updating on disk while an older Helper is still running).
        if let enclosingApp = enclosingAppBundlePath(for: path), enclosingApp != path {
            let appURL = URL(fileURLWithPath: enclosingApp) as CFURL
            var appCodeRef: SecStaticCode?
            if SecStaticCodeCreateWithPath(appURL, SecCSFlags(), &appCodeRef) == errSecSuccess,
               let appCode = appCodeRef,
               SecStaticCodeCheckValidity(appCode, SecCSFlags(), nil) == errSecSuccess {
                var appInfoRef: CFDictionary?
                if SecCodeCopySigningInformation(appCode, infoFlags, &appInfoRef) == errSecSuccess,
                   let appDict = appInfoRef as? [String: Any] {
                    let appAuths = extractAuthorityNames(from: appDict)
                    let appFlags = (appDict[kSecCodeInfoFlags as String] as? UInt32) ?? 0
                    let (appStatus, appAuth) = classifyNativeSignature(
                        authorities: appAuths,
                        isAdHoc: (appFlags & SecCodeSignatureFlags.adhoc.rawValue) != 0
                    )
                    if appStatus.isTrusted && classified.0.isTrusted && (appAuth == classified.1 || appStatus == .appleSigned) {
                        return (appStatus, "\(appAuth) (앱 업데이트 중)")
                    }
                }
            }
        }

        let compactErr = errorDesc.isEmpty ? "OSStatus \(checkStatus)" : String(errorDesc.prefix(90))
        return (.invalid, "서명 검증 실패 (\(compactErr))")
    }

    private static func extractAuthorityNames(from infoDict: [String: Any]) -> [String] {
        guard let certs = infoDict[kSecCodeInfoCertificates as String] as? [SecCertificate] else {
            return []
        }
        var names: [String] = []
        for cert in certs {
            var commonName: CFString?
            if SecCertificateCopyCommonName(cert, &commonName) == errSecSuccess, let cn = commonName as String? {
                names.append(cn)
            }
        }
        return names
    }

    private static func classifyNativeSignature(authorities: [String], isAdHoc: Bool) -> (CodeSignStatus, String) {
        if isAdHoc || authorities.isEmpty {
            return (.adHocSigned, "Ad-Hoc 서명")
        }
        let primaryAuthority = authorities.first ?? ""
        if primaryAuthority == "Software Signing" ||
            primaryAuthority == "macOS Software Signing" ||
            primaryAuthority.hasPrefix("Apple Code Signing") ||
            primaryAuthority.hasPrefix("Apple Mac OS Application Signing") ||
            primaryAuthority.hasPrefix("Apple Software") {
            return (.appleSigned, primaryAuthority)
        }
        return (.developerSigned, primaryAuthority)
    }

    private static func isResourceOnlyOSStatus(_ status: OSStatus, errorDescription: String) -> Bool {
        // Known Security.framework resource-envelope / sealed-resource drift codes
        let resourceDriftCodes: Set<OSStatus> = [
            errSecCSBadResource,              // -67054: a sealed resource is missing or invalid
            errSecCSResourcesNotFound,        // -67049
            errSecCSResourcesNotSealed,       // -67048
            errSecCSBadNestedCode,            // -67030
            errSecCSResourceDirectoryFailed,  // -67058
            errSecCSBadBundleFormat           // -67053
        ]
        if resourceDriftCodes.contains(status) {
            return true
        }
        return isResourceOnlyVerificationError(errorDescription)
    }

    public static func enclosingAppBundlePath(for binaryPath: String) -> String? {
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

        return classifyNativeSignature(
            authorities: authorities,
            isAdHoc: codesignOutput.contains("Signature=adhoc") || authorities.isEmpty
        )
    }

    public func clearCache() {
        cache.removeAll()
    }
}

import Foundation
import CryptoKit
import Darwin

/// Lightweight Ransomware Canary (Tripwire) Guard.
/// Places deterministic decoy files inside `~/.macshield/canary/` and monitors them via kernel
/// `EVFILT_VNODE` file descriptors (zero polling CPU). Any external encryption, modification,
/// rename, or deletion immediately triggers a critical ransomware alert.
public final class RansomwareCanaryService: @unchecked Sendable {
    public static let decoyDefinitions: [(name: String, content: String)] = [
        (
            "00_backup_wallet.txt",
            "MACSHIELD-CANARY-V1\nDO NOT MODIFY OR DELETE THIS FILE.\nDecoy tripwire monitored by MacShield Ransomware Guard.\n"
        ),
        (
            "01_financial_report.docx",
            "MACSHIELD-CANARY-V1-DOCX-DECOY\nThis harmless placeholder file detects unauthorized mass-encryption by ransomware.\n"
        ),
        (
            "02_passwords_archive.pdf",
            "%PDF-1.4\n%MACSHIELD-CANARY-V1\n%%EOF\n"
        )
    ]

    public static let ransomwareExtensions: Set<String> = [
        "encrypted", "locked", "crypt", "crypted", "enc", "ransom",
        "lockbit", "akira", "play", "blackcat", "alphv", "wannacry",
        "wcry", "ryuk", "conti", "clop", "revil", "sodinokibi", "hive"
    ]

    public let canaryDirectory: URL
    private let queue = DispatchQueue(label: "com.macshield.canary.vnode", qos: .utility)
    private let stateLock = NSLock()
    private var expectedHashes: [String: String] = [:]
    private var sources: [DispatchSourceFileSystemObject] = []
    private var isInternalMutation = false
    private var lastAlertDate: Date?
    private var lastVerifiedDate: Date?
    private var isRunning = false

    public init(canaryDirectory: URL? = nil) {
        if let canaryDirectory {
            self.canaryDirectory = canaryDirectory
        } else {
            self.canaryDirectory = FileManager.default.homeDirectoryForCurrentUser
                .appendingPathComponent(".macshield/canary")
        }
        for decoy in Self.decoyDefinitions {
            expectedHashes[decoy.name] = Self.sha256Hex(Data(decoy.content.utf8))
        }
    }

    deinit {
        stop()
    }

    public func currentStatus() -> CanaryStatus {
        stateLock.lock()
        defer { stateLock.unlock() }
        return CanaryStatus(
            isActive: isRunning,
            monitoredDirectory: canaryDirectory.path,
            fileCount: Self.decoyDefinitions.count,
            lastVerifiedAt: lastVerifiedDate,
            lastAlertAt: lastAlertDate
        )
    }

    /// Creates/restores all decoy canary files and arms kernel VNODE monitors asynchronously.
    public func start(onTamperDetected: @escaping @Sendable ([String]) -> Void) {
        queue.async { [weak self] in
            guard let self else { return }
            self.stopOnQueue()
            self.armCanaryFilesOnQueue()
            self.attachMonitorsOnQueue(onTamperDetected: onTamperDetected)
            self.stateLock.lock()
            self.isRunning = true
            self.lastVerifiedDate = Date()
            self.stateLock.unlock()
        }
    }

    public func stop() {
        queue.async { [weak self] in
            self?.stopOnQueue()
        }
    }

    /// Restores any tampered/missing canary files without firing an alert.
    public func rearm() {
        queue.async { [weak self] in
            self?.armCanaryFilesOnQueue()
            self?.stateLock.lock()
            self?.lastVerifiedDate = Date()
            self?.stateLock.unlock()
        }
    }

    /// Synchronously verifies integrity of all decoy files in `canaryDirectory`.
    public func verifyIntegrity() -> [String] {
        let fm = FileManager.default
        var actual: [String: String] = [:]
        if let entries = try? fm.contentsOfDirectory(atPath: canaryDirectory.path) {
            for entry in entries where !entry.hasPrefix(".") {
                let fileURL = canaryDirectory.appendingPathComponent(entry)
                if let data = try? Data(contentsOf: fileURL) {
                    actual[entry] = Self.sha256Hex(data)
                }
            }
        }
        let violations = Self.evaluateCanaryDirectoryState(expectedHashes: expectedHashes, actualFiles: actual)
        stateLock.lock()
        lastVerifiedDate = Date()
        stateLock.unlock()
        return violations
    }

    // MARK: - Pure Unit-Testable Analyzers

    public static func isRansomwareExtension(_ fileName: String) -> Bool {
        let ext = URL(fileURLWithPath: fileName).pathExtension.lowercased()
        return ransomwareExtensions.contains(ext)
    }

    public static func evaluateCanaryDirectoryState(
        expectedHashes: [String: String],
        actualFiles: [String: String]
    ) -> [String] {
        var violations: [String] = []
        for (name, expectedHash) in expectedHashes.sorted(by: { $0.key < $1.key }) {
            guard let actualHash = actualFiles[name] else {
                violations.append("미끼 파일 삭제/이름변경됨: \(name)")
                continue
            }
            if actualHash != expectedHash {
                violations.append("미끼 파일 무단 변조/암호화됨: \(name)")
            }
        }
        for fileName in actualFiles.keys.sorted() where expectedHashes[fileName] == nil {
            if isRansomwareExtension(fileName) {
                violations.append("랜섬웨어 암호화 확장자 파일 생성됨: \(fileName)")
            }
        }
        return violations
    }

    public static func sha256Hex(_ data: Data) -> String {
        SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()
    }

    // MARK: - Internal VNODE Management (runs on serial `queue`)

    private func stopOnQueue() {
        for src in sources {
            src.cancel()
        }
        sources.removeAll()
        stateLock.lock()
        isRunning = false
        stateLock.unlock()
    }

    private func armCanaryFilesOnQueue() {
        isInternalMutation = true
        defer { isInternalMutation = false }

        let fm = FileManager.default
        try? fm.createDirectory(at: canaryDirectory, withIntermediateDirectories: true)

        for decoy in Self.decoyDefinitions {
            let fileURL = canaryDirectory.appendingPathComponent(decoy.name)
            let targetData = Data(decoy.content.utf8)
            if let existing = try? Data(contentsOf: fileURL), existing == targetData {
                continue
            }
            try? targetData.write(to: fileURL, options: .atomic)
        }
    }

    private func attachMonitorsOnQueue(onTamperDetected: @escaping @Sendable ([String]) -> Void) {
        let targets: [URL] = [canaryDirectory] + Self.decoyDefinitions.map {
            canaryDirectory.appendingPathComponent($0.name)
        }

        for url in targets {
            let fd = open(url.path, O_EVTONLY)
            guard fd >= 0 else { continue }

            let mask: DispatchSource.FileSystemEvent = [.write, .delete, .rename, .extend, .attrib]
            let source = DispatchSource.makeFileSystemObjectSource(fileDescriptor: fd, eventMask: mask, queue: queue)
            source.setEventHandler { [weak self] in
                guard let self, !self.isInternalMutation else { return }
                let violations = self.verifyIntegrity()
                guard !violations.isEmpty else { return }

                let now = Date()
                self.stateLock.lock()
                let recentlyAlerted = self.lastAlertDate.map { now.timeIntervalSince($0) < 10.0 } ?? false
                if !recentlyAlerted {
                    self.lastAlertDate = now
                }
                self.stateLock.unlock()

                if !recentlyAlerted {
                    onTamperDetected(violations)
                }
            }
            source.setCancelHandler {
                close(fd)
            }
            source.resume()
            sources.append(source)
        }
    }
}

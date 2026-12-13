import Foundation
import MacShieldCore

struct BenchmarkReport: Codable {
    let timestamp: String
    let appVersion: String
    let nativeSocketScanMs: Double
    let nativeSocketCount: Int
    let nativeProcessScanMs: Double
    let nativeProcessCount: Int
    let legacyPsScanMs: Double
    let processSpeedupFactor: Double
    let codeSign25BinariesMs: Double
    let malwareCold300FilesMs: Double
    let malwareWarm300FilesMs: Double
    let malwareCacheSpeedupFactor: Double
    let residentMemoryMB: Double
}

func measureMs(iterations: Int = 5, _ block: () -> Int) -> (Double, Int) {
    var lastCount = 0
    let start = CFAbsoluteTimeGetCurrent()
    for _ in 0..<iterations {
        lastCount = block()
    }
    let avgMs = ((CFAbsoluteTimeGetCurrent() - start) * 1000.0) / Double(iterations)
    return (avgMs, lastCount)
}

@main
struct MacShieldBenchMain {
    static func main() async {
        // 1. Native libproc socket enumeration
        let (socketMs, socketCount) = measureMs(iterations: 5) {
            NativeSocketScanner.listAllSockets().count
        }

        // 2. Native libproc + KERN_PROCARGS2 process enumeration vs legacy /bin/ps
        let (nativeProcMs, nativeProcCount) = measureMs(iterations: 5) {
            NativeProcessScanner.listAllProcesses().count
        }

        let psStart = CFAbsoluteTimeGetCurrent()
        for _ in 0..<5 {
            _ = await CommandRunner.run("/bin/ps", arguments: ["-axo", "pid=,ppid=,user=,%cpu=,comm=,args="], timeout: 8.0)
        }
        let legacyPsMs = ((CFAbsoluteTimeGetCurrent() - psStart) * 1000.0) / 5.0
        let procSpeedup = nativeProcMs > 0 ? (legacyPsMs / nativeProcMs) : 1.0

        // 3. Native Security.framework code signing verification (25 real system binaries)
        let candidateBins = (try? FileManager.default.contentsOfDirectory(atPath: "/bin")) ?? []
        let targetBins = candidateBins.prefix(25).map { "/bin/\($0)" }
        let csStart = CFAbsoluteTimeGetCurrent()
        for bin in targetBins {
            _ = CodeSignVerifier.verifyNative(path: bin)
        }
        let codeSignMs = (CFAbsoluteTimeGetCurrent() - csStart) * 1000.0

        // 4. Multi-core MalwareScanner cold vs warm (cached) scan on 300 synthetic files
        let benchDir = FileManager.default.temporaryDirectory.appendingPathComponent("macshield-bench-\(UUID().uuidString)")
        let filesDir = benchDir.appendingPathComponent("files")
        try? FileManager.default.createDirectory(at: filesDir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: benchDir) }

        for i in 0..<300 {
            let fileURL = filesDir.appendingPathComponent("sample_\(i).sh")
            let body = "#!/bin/zsh\necho \"MacShield benchmark sample \(i)\"\n"
            try? body.write(to: fileURL, atomically: true, encoding: .utf8)
        }

        let scanner = MalwareScannerService(storageDirectory: benchDir.appendingPathComponent("vault"))
        let coldStart = CFAbsoluteTimeGetCurrent()
        _ = await scanner.scanPaths([filesDir], label: "BenchCold", includeClamAV: false, includeYara: false) { _ in }
        let coldMs = (CFAbsoluteTimeGetCurrent() - coldStart) * 1000.0

        let warmStart = CFAbsoluteTimeGetCurrent()
        _ = await scanner.scanPaths([filesDir], label: "BenchWarm", includeClamAV: false, includeYara: false) { _ in }
        let warmMs = (CFAbsoluteTimeGetCurrent() - warmStart) * 1000.0
        let cacheSpeedup = warmMs > 0 ? (coldMs / warmMs) : 1.0

        let rssMB = NativeProcessScanner.currentProcessResidentMemoryMB()
        let iso = ISO8601DateFormatter().string(from: Date())
        let report = BenchmarkReport(
            timestamp: iso,
            appVersion: AutoUpdateService.fallbackAppVersion,
            nativeSocketScanMs: (socketMs * 100).rounded() / 100,
            nativeSocketCount: socketCount,
            nativeProcessScanMs: (nativeProcMs * 100).rounded() / 100,
            nativeProcessCount: nativeProcCount,
            legacyPsScanMs: (legacyPsMs * 100).rounded() / 100,
            processSpeedupFactor: (procSpeedup * 100).rounded() / 100,
            codeSign25BinariesMs: (codeSignMs * 100).rounded() / 100,
            malwareCold300FilesMs: (coldMs * 100).rounded() / 100,
            malwareWarm300FilesMs: (warmMs * 100).rounded() / 100,
            malwareCacheSpeedupFactor: (cacheSpeedup * 100).rounded() / 100,
            residentMemoryMB: (rssMB * 100).rounded() / 100
        )

        print("""
        === MacShield v\(report.appVersion) Performance Benchmark ===
        | Metric | Result |
        | :--- | ---: |
        | Native Socket Scan (`libproc`, \(report.nativeSocketCount) sockets) | \(String(format: "%.2f", report.nativeSocketScanMs)) ms |
        | Native Process Scan (`libproc+KERN_PROCARGS2`, \(report.nativeProcessCount) procs) | \(String(format: "%.2f", report.nativeProcessScanMs)) ms |
        | Legacy `/bin/ps` Subprocess Scan | \(String(format: "%.2f", report.legacyPsScanMs)) ms |
        | Native Process Speedup vs `/bin/ps` | \(String(format: "%.2fx", report.processSpeedupFactor)) |
        | Native CodeSign Verify (\(targetBins.count) binaries) | \(String(format: "%.2f", report.codeSign25BinariesMs)) ms |
        | Malware Parallel Scan (300 files, cold) | \(String(format: "%.2f", report.malwareCold300FilesMs)) ms |
        | Malware Parallel Scan (300 files, warm cache) | \(String(format: "%.2f", report.malwareWarm300FilesMs)) ms |
        | Incremental Cache Speedup | \(String(format: "%.2fx", report.malwareCacheSpeedupFactor)) |
        | Resident Memory (RSS) | \(String(format: "%.2f", report.residentMemoryMB)) MB |
        """)

        let args = CommandLine.arguments
        if let jsonFlagIdx = args.firstIndex(of: "--json"), jsonFlagIdx + 1 < args.count {
            let outPath = args[jsonFlagIdx + 1]
            let encoder = JSONEncoder()
            encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
            if let data = try? encoder.encode(report) {
                let outURL = URL(fileURLWithPath: outPath)
                try? FileManager.default.createDirectory(at: outURL.deletingLastPathComponent(), withIntermediateDirectories: true)
                try? data.write(to: outURL, options: .atomic)
                print("Saved JSON benchmark report to: \(outPath)")
            }
        }
    }
}

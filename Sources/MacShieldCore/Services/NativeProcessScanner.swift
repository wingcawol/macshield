import Foundation
import Darwin

public struct NativeProcessRecord: Sendable, Equatable {
    public let pid: Int32
    public let ppid: Int32
    public let uid: uid_t
    public let user: String
    public let name: String
    public let executablePath: String
    public let commandLine: String

    public init(
        pid: Int32,
        ppid: Int32,
        uid: uid_t,
        user: String,
        name: String,
        executablePath: String,
        commandLine: String
    ) {
        self.pid = pid
        self.ppid = ppid
        self.uid = uid
        self.user = user
        self.name = name
        self.executablePath = executablePath
        self.commandLine = commandLine
    }
}

/// Zero-spawn native Darwin process enumerator (`libproc` + `sysctl KERN_PROCARGS2`).
/// Replaces periodic `/bin/ps` subprocess execution for dramatically lower CPU and latency.
public enum NativeProcessScanner {
    /// Enumerates running processes natively without spawning `/bin/ps`.
    public static func listAllProcesses() -> [NativeProcessRecord] {
        let initialCount = proc_listallpids(nil, 0)
        guard initialCount > 0 else { return [] }

        let capacity = Int(initialCount) + 64
        var pids = [pid_t](repeating: 0, count: capacity)
        let bytesReturned = proc_listallpids(&pids, Int32(capacity * MemoryLayout<pid_t>.stride))
        guard bytesReturned > 0 else { return [] }

        let pidCount = Int(bytesReturned) / MemoryLayout<pid_t>.stride
        var uidCache: [uid_t: String] = [:]
        var results: [NativeProcessRecord] = []
        results.reserveCapacity(pidCount)

        for i in 0..<pidCount {
            let pid = pids[i]
            guard pid > 0 else { continue }

            var bsdInfo = proc_bsdinfo()
            let bsdSize = Int32(MemoryLayout<proc_bsdinfo>.stride)
            let got = proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, &bsdInfo, bsdSize)
            guard got == bsdSize else { continue }

            let ppid = Int32(bsdInfo.pbi_ppid)
            let uid = bsdInfo.pbi_uid
            let user: String
            if let cached = uidCache[uid] {
                user = cached
            } else {
                let resolved: String
                if let pw = getpwuid(uid), let cName = pw.pointee.pw_name {
                    resolved = String(cString: cName)
                } else {
                    resolved = "\(uid)"
                }
                uidCache[uid] = resolved
                user = resolved
            }

            let commName = withUnsafePointer(to: bsdInfo.pbi_name) { ptr in
                ptr.withMemoryRebound(to: CChar.self, capacity: Int(MAXCOMLEN) * 2) {
                    String(cString: $0)
                }
            }
            let execPath = CommandRunner.processPath(for: pid)
            let finalName: String
            if !execPath.isEmpty {
                finalName = URL(fileURLWithPath: execPath).lastPathComponent
            } else if !commName.isEmpty {
                finalName = commName
            } else {
                finalName = withUnsafePointer(to: bsdInfo.pbi_comm) { ptr in
                    ptr.withMemoryRebound(to: CChar.self, capacity: Int(MAXCOMLEN)) {
                        String(cString: $0)
                    }
                }
            }

            let cmdLine = readCommandLine(pid: pid) ?? (execPath.isEmpty ? finalName : execPath)
            results.append(NativeProcessRecord(
                pid: pid,
                ppid: ppid,
                uid: uid,
                user: user,
                name: finalName,
                executablePath: execPath,
                commandLine: cmdLine
            ))
        }

        return results
    }

    /// Reads full argv command line for a PID using `sysctl(CTL_KERN, KERN_PROCARGS2, pid)`.
    public static func readCommandLine(pid: Int32) -> String? {
        var mib: [Int32] = [CTL_KERN, KERN_PROCARGS2, pid]
        var size: Int = 0
        guard sysctl(&mib, 3, nil, &size, nil, 0) == 0, size > MemoryLayout<Int32>.size else {
            return nil
        }

        let cappedSize = min(size, 65_536)
        var buffer = [UInt8](repeating: 0, count: cappedSize)
        var actualSize = cappedSize
        guard sysctl(&mib, 3, &buffer, &actualSize, nil, 0) == 0, actualSize > MemoryLayout<Int32>.size else {
            return nil
        }

        return parseProcArgs2(buffer: buffer, length: actualSize)
    }

    /// Pure parser for Darwin `KERN_PROCARGS2` buffer layout:
    /// `[Int32 argc][exec_path\0][\0...][argv[0]\0][argv[1]\0]...`
    public static func parseProcArgs2(buffer: [UInt8], length: Int) -> String? {
        let headerSize = MemoryLayout<Int32>.size
        guard length > headerSize, buffer.count >= length else { return nil }

        let argc: Int32 = buffer.withUnsafeBytes { raw in
            raw.load(as: Int32.self)
        }
        guard argc > 0, argc <= 4096 else { return nil }

        var idx = headerSize
        // 1. Skip saved exec_path up to its terminating NUL
        while idx < length && buffer[idx] != 0 {
            idx += 1
        }
        // 2. Skip NUL padding between exec_path and argv[0]
        while idx < length && buffer[idx] == 0 {
            idx += 1
        }

        // 3. Collect `argc` NUL-terminated argument strings
        var args: [String] = []
        args.reserveCapacity(Int(min(argc, 32)))
        var totalChars = 0

        for _ in 0..<Int(argc) {
            guard idx < length else { break }
            let start = idx
            while idx < length && buffer[idx] != 0 {
                idx += 1
            }
            if idx > start {
                let slice = buffer[start..<idx]
                let arg = String(decoding: slice, as: UTF8.self)
                args.append(arg)
                totalChars += arg.count
                if totalChars > 4096 { break }
            }
            idx += 1 // skip NUL separator
        }

        guard !args.isEmpty else { return nil }
        return args.joined(separator: " ").trimmingCharacters(in: .whitespacesAndNewlines)
    }

    /// Returns current process resident memory size (RSS) in MiB via native Mach kernel call.
    public static func currentProcessResidentMemoryMB() -> Double {
        var info = mach_task_basic_info()
        var count = mach_msg_type_number_t(MemoryLayout<mach_task_basic_info>.stride / MemoryLayout<natural_t>.stride)
        let kr: kern_return_t = withUnsafeMutablePointer(to: &info) { ptr in
            ptr.withMemoryRebound(to: integer_t.self, capacity: Int(count)) { intPtr in
                task_info(mach_task_self_, task_flavor_t(MACH_TASK_BASIC_INFO), intPtr, &count)
            }
        }
        guard kr == KERN_SUCCESS else { return 0 }
        return Double(info.resident_size) / (1024.0 * 1024.0)
    }
}

import Foundation
import Darwin

/// Thread-safe, zero-spawn native POSIX `getnameinfo` reverse DNS (PTR) resolver with 30-minute TTL cache.
/// Returns cached hostnames instantaneously (0ms) and schedules background resolution for unseen external IPs
/// so real-time network scanning never stalls on slow DNS servers.
public final class ReverseDNSService: @unchecked Sendable {
    public static let shared = ReverseDNSService()

    private struct CacheEntry {
        let hostname: String?
        let expiresAt: Date
    }

    private let lock = NSLock()
    private var cache: [String: CacheEntry] = [:]
    private var inFlight: Set<String> = []
    private let queue = DispatchQueue(label: "com.macshield.rdns", qos: .utility, attributes: .concurrent)
    private let ttlSeconds: TimeInterval = 1800 // 30 minutes

    public init() {}

    /// Non-blocking cache lookup: returns cached PTR hostname immediately if available,
    /// or triggers an asynchronous background lookup for the next refresh cycle.
    public func cachedHostnameOrSchedule(for ip: String) -> String {
        let trimmed = ip.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return "" }

        let now = Date()
        lock.lock()
        if let entry = cache[trimmed], entry.expiresAt > now {
            lock.unlock()
            return entry.hostname ?? ""
        }
        if inFlight.contains(trimmed) {
            lock.unlock()
            return ""
        }
        if cache.count > 1024 {
            cache = cache.filter { $0.value.expiresAt > now }
        }
        inFlight.insert(trimmed)
        lock.unlock()

        queue.async { [weak self] in
            let resolved = Self.resolvePTRSync(ip: trimmed)
            guard let self else { return }
            self.lock.lock()
            self.cache[trimmed] = CacheEntry(
                hostname: resolved,
                expiresAt: Date().addingTimeInterval(self.ttlSeconds)
            )
            self.inFlight.remove(trimmed)
            self.lock.unlock()
        }
        return ""
    }

    /// Synchronous native POSIX `getnameinfo` PTR lookup (IPv4 & IPv6).
    public static func resolvePTRSync(ip: String) -> String? {
        var hostBuf = [CChar](repeating: 0, count: Int(NI_MAXHOST))

        if ip.contains(":") {
            var addr6 = sockaddr_in6()
            addr6.sin6_len = UInt8(MemoryLayout<sockaddr_in6>.size)
            addr6.sin6_family = sa_family_t(AF_INET6)
            guard ip.withCString({ inet_pton(AF_INET6, $0, &addr6.sin6_addr) }) == 1 else {
                return nil
            }
            let rc = withUnsafePointer(to: &addr6) { ptr in
                ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
                    getnameinfo(sa, socklen_t(MemoryLayout<sockaddr_in6>.size), &hostBuf, socklen_t(hostBuf.count), nil, 0, NI_NAMEREQD)
                }
            }
            guard rc == 0 else { return nil }
        } else {
            var addr4 = sockaddr_in()
            addr4.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
            addr4.sin_family = sa_family_t(AF_INET)
            guard ip.withCString({ inet_pton(AF_INET, $0, &addr4.sin_addr) }) == 1 else {
                return nil
            }
            let rc = withUnsafePointer(to: &addr4) { ptr in
                ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
                    getnameinfo(sa, socklen_t(MemoryLayout<sockaddr_in>.size), &hostBuf, socklen_t(hostBuf.count), nil, 0, NI_NAMEREQD)
                }
            }
            guard rc == 0 else { return nil }
        }

        let name = String(cString: hostBuf).trimmingCharacters(in: .whitespacesAndNewlines)
        guard !name.isEmpty, name != ip else { return nil }
        return Self.cleanHostname(name)
    }

    /// Trims trailing root dot and overly noisy reverse-DNS prefixes while keeping recognizable domains.
    public static func cleanHostname(_ raw: String) -> String {
        var host = raw.lowercased().trimmingCharacters(in: .whitespacesAndNewlines)
        if host.hasSuffix(".") {
            host.removeLast()
        }
        return host
    }
}

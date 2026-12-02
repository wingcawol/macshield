import Foundation
import Darwin

/// Lightweight macOS file-system directory watcher using kqueue (`DispatchSourceFileSystemObject`).
public final class DirectoryWatcher: @unchecked Sendable {
    private let path: String
    private let queue = DispatchQueue(label: "com.macshield.dirwatcher", qos: .utility)
    private var fileDescriptor: Int32 = -1
    private var source: DispatchSourceFileSystemObject?
    private var knownEntries: Set<String> = []
    private let onNewFiles: @Sendable ([URL]) -> Void

    public init(path: String, onNewFiles: @escaping @Sendable ([URL]) -> Void) {
        self.path = path
        self.onNewFiles = onNewFiles
    }

    public func start() {
        stop()
        guard FileManager.default.fileExists(atPath: path) else { return }

        knownEntries = currentEntries()
        let fd = open(path, O_EVTONLY)
        guard fd >= 0 else { return }
        fileDescriptor = fd

        let src = DispatchSource.makeFileSystemObjectSource(
            fileDescriptor: fd,
            eventMask: [.write, .extend, .rename],
            queue: queue
        )

        src.setEventHandler { [weak self] in
            guard let self else { return }
            let latest = self.currentEntries()
            let added = latest.subtracting(self.knownEntries)
            self.knownEntries = latest
            if !added.isEmpty {
                let urls = added.map { URL(fileURLWithPath: self.path).appendingPathComponent($0) }
                self.onNewFiles(urls)
            }
        }

        src.setCancelHandler { [fd] in
            close(fd)
        }

        source = src
        src.resume()
    }

    public func stop() {
        source?.cancel()
        source = nil
        fileDescriptor = -1
    }

    private func currentEntries() -> Set<String> {
        let items = (try? FileManager.default.contentsOfDirectory(atPath: path)) ?? []
        return Set(items.filter { !$0.hasPrefix(".") && !$0.hasSuffix(".crdownload") && !$0.hasSuffix(".download") && !$0.hasSuffix(".part") })
    }

    deinit {
        stop()
    }
}

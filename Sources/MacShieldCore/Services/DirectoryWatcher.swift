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
        queue.async { [weak self] in
            guard let self else { return }
            self.stopOnQueue()
            guard FileManager.default.fileExists(atPath: self.path) else { return }

            self.knownEntries = self.currentEntries()
            let fd = open(self.path, O_EVTONLY)
            guard fd >= 0 else { return }
            self.fileDescriptor = fd

            let src = DispatchSource.makeFileSystemObjectSource(
                fileDescriptor: fd,
                eventMask: [.write, .extend, .rename],
                queue: self.queue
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

            self.source = src
            src.resume()
        }
    }

    public func stop() {
        queue.async { [weak self] in
            self?.stopOnQueue()
        }
    }

    private func stopOnQueue() {
        source?.cancel()
        source = nil
        fileDescriptor = -1
    }

    private func currentEntries() -> Set<String> {
        let items = (try? FileManager.default.contentsOfDirectory(atPath: path)) ?? []
        return Set(items.filter { !$0.hasPrefix(".") && !$0.hasSuffix(".crdownload") && !$0.hasSuffix(".download") && !$0.hasSuffix(".part") })
    }

    deinit {
        source?.cancel()
    }
}

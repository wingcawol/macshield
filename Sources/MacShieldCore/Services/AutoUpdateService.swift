import Foundation
import CryptoKit
import Darwin

/// Checks GitHub Releases for newer MacShield versions, verifies DMG integrity via SHA-256,
/// mounts the installer image, swaps the installed .app bundle atomically, and relaunches.
public final class AutoUpdateService: Sendable {
    public static let defaultOwner = "wingcawol"
    public static let defaultRepo = "macshield"
    public static let fallbackAppVersion = "1.3.1"

    public let latestReleaseAPIURL: URL

    public init(owner: String = defaultOwner, repo: String = defaultRepo) {
        self.latestReleaseAPIURL = URL(string: "https://api.github.com/repos/\(owner)/\(repo)/releases/latest")!
    }

    public static var currentAppVersion: String {
        if let v = Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String, !v.isEmpty {
            return normalizeVersion(v)
        }
        return fallbackAppVersion
    }

    // MARK: - SemVer Comparison (Unit-Testable)

    public static func normalizeVersion(_ raw: String) -> String {
        var trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        if trimmed.hasPrefix("v") || trimmed.hasPrefix("V") {
            trimmed.removeFirst()
        }
        return trimmed
    }

    /// Returns true if `candidate` is strictly newer than `current` (e.g., "1.1.0" > "1.0.1").
    public static func isNewerVersion(_ candidate: String, than current: String) -> Bool {
        let lhs = parseVersionComponents(candidate)
        let rhs = parseVersionComponents(current)
        let maxLen = max(lhs.count, rhs.count)
        for idx in 0..<maxLen {
            let l = idx < lhs.count ? lhs[idx] : 0
            let r = idx < rhs.count ? rhs[idx] : 0
            if l != r { return l > r }
        }
        return false
    }

    private static func parseVersionComponents(_ raw: String) -> [Int] {
        let core = normalizeVersion(raw).split(separator: "-").first.map(String.init) ?? ""
        return core.split(separator: ".").map { Int($0) ?? 0 }
    }

    // MARK: - GitHub Release JSON Parsing (Unit-Testable)

    private struct GitHubReleaseDTO: Decodable {
        let tag_name: String
        let name: String?
        let body: String?
        let html_url: String
        let published_at: String?
        let assets: [GitHubAssetDTO]
    }

    private struct GitHubAssetDTO: Decodable {
        let name: String
        let browser_download_url: String
    }

    public static func parseReleaseJSON(_ data: Data) throws -> AppReleaseInfo {
        let dto = try JSONDecoder().decode(GitHubReleaseDTO.self, from: data)
        guard let htmlURL = URL(string: dto.html_url) else {
            throw NSError(domain: "MacShieldUpdate", code: 1, userInfo: [NSLocalizedDescriptionKey: "잘못된 릴리즈 페이지 URL입니다."])
        }

        guard let dmgAsset = dto.assets.first(where: { $0.name.lowercased().hasSuffix(".dmg") }),
              let dmgURL = URL(string: dmgAsset.browser_download_url) else {
            throw NSError(domain: "MacShieldUpdate", code: 2, userInfo: [NSLocalizedDescriptionKey: "릴리즈에 DMG 설치 파일이 없습니다."])
        }

        let shaAsset = dto.assets.first(where: { $0.name.lowercased().hasSuffix(".sha256") })
        let shaURL = shaAsset.flatMap { URL(string: $0.browser_download_url) }

        let iso = ISO8601DateFormatter()
        let published = dto.published_at.flatMap { iso.date(from: $0) }

        return AppReleaseInfo(
            version: normalizeVersion(dto.tag_name),
            tagName: dto.tag_name,
            title: dto.name ?? dto.tag_name,
            releaseNotes: dto.body ?? "",
            htmlURL: htmlURL,
            dmgDownloadURL: dmgURL,
            sha256URL: shaURL,
            publishedAt: published
        )
    }

    public static func parseExpectedSHA256(from text: String) -> String? {
        let hexChars = CharacterSet(charactersIn: "0123456789abcdefABCDEF")
        for line in text.components(separatedBy: .newlines) {
            let trimmed = line.trimmingCharacters(in: .whitespacesAndNewlines)
            if trimmed.isEmpty { continue }
            if let token = trimmed.split(whereSeparator: { $0 == " " || $0 == "\t" }).first {
                let candidate = String(token)
                if candidate.count == 64 && candidate.unicodeScalars.allSatisfy({ hexChars.contains($0) }) {
                    return candidate.lowercased()
                }
            }
        }
        return nil
    }

    public static func computeSHA256(for fileURL: URL) throws -> String {
        let handle = try FileHandle(forReadingFrom: fileURL)
        defer { try? handle.close() }
        var hasher = SHA256()
        while autoreleasepool(invoking: {
            let chunk = (try? handle.read(upToCount: 65536)) ?? Data()
            if chunk.isEmpty { return false }
            hasher.update(data: chunk)
            return true
        }) {}
        return hasher.finalize().map { String(format: "%02x", $0) }.joined()
    }

    // MARK: - Check Latest Release

    public func checkForUpdates(currentVersion: String = AutoUpdateService.currentAppVersion) async -> UpdateStatus {
        let config = URLSessionConfiguration.ephemeral
        config.timeoutIntervalForRequest = 12
        config.timeoutIntervalForResource = 20
        let session = URLSession(configuration: config)

        var req = URLRequest(url: latestReleaseAPIURL)
        req.setValue("application/vnd.github+json", forHTTPHeaderField: "Accept")
        req.setValue("MacShield/\(currentVersion)", forHTTPHeaderField: "User-Agent")

        do {
            let (data, response) = try await session.data(for: req)
            if let http = response as? HTTPURLResponse, !(200...299).contains(http.statusCode) {
                return .failed("GitHub 릴리즈 조회 실패 (HTTP \(http.statusCode))")
            }
            let release = try Self.parseReleaseJSON(data)
            if Self.isNewerVersion(release.version, than: currentVersion) {
                return .updateAvailable(release)
            } else {
                return .upToDate(currentVersion: currentVersion, checkedAt: Date())
            }
        } catch {
            return .failed("업데이트 확인 실패: \(error.localizedDescription)")
        }
    }

    // MARK: - Download, Verify SHA-256, Stage & Spawn Atomic Swap Relauncher

    public func preferredInstallDestination() -> URL {
        // If running from an existing .app bundle inside /Applications or ~/Applications, replace in place.
        let bundleURL = Bundle.main.bundleURL
        if bundleURL.pathExtension == "app" {
            let parent = bundleURL.deletingLastPathComponent().path
            if FileManager.default.isWritableFile(atPath: parent) {
                return bundleURL
            }
        }
        if FileManager.default.isWritableFile(atPath: "/Applications") {
            return URL(fileURLWithPath: "/Applications/MacShield.app")
        }
        let userApps = FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent("Applications")
        try? FileManager.default.createDirectory(at: userApps, withIntermediateDirectories: true)
        return userApps.appendingPathComponent("MacShield.app")
    }

    /// Downloads the DMG, validates its SHA-256 checksum (if provided by the release), extracts `MacShield.app`,
    /// verifies its code signature, and launches a detached helper script that atomically replaces the app and relaunches it.
    /// Returns the target installed `.app` path on success (caller should then terminate the running app).
    public func downloadAndInstall(
        release: AppReleaseInfo,
        onStatus: @escaping @Sendable (UpdateStatus) -> Void
    ) async -> Result<String, Error> {
        let stagingDir = FileManager.default.temporaryDirectory.appendingPathComponent("macshield-update-\(UUID().uuidString)")
        let dmgFile = stagingDir.appendingPathComponent("MacShield-Installer.dmg")
        let mountDir = stagingDir.appendingPathComponent("mnt")
        let stagedApp = stagingDir.appendingPathComponent("MacShield.app")

        do {
            try FileManager.default.createDirectory(at: stagingDir, withIntermediateDirectories: true)
            try FileManager.default.createDirectory(at: mountDir, withIntermediateDirectories: true)

            let config = URLSessionConfiguration.ephemeral
            config.timeoutIntervalForRequest = 30
            config.timeoutIntervalForResource = 180
            let session = URLSession(configuration: config)

            // 1. Download DMG
            onStatus(.downloading(progress: 0.2, message: "MacShield v\(release.version) DMG 다운로드 중..."))
            var dmgReq = URLRequest(url: release.dmgDownloadURL)
            dmgReq.setValue("MacShield-Updater", forHTTPHeaderField: "User-Agent")
            let (tmpDownloadedURL, dmgResp) = try await session.download(for: dmgReq)
            if let http = dmgResp as? HTTPURLResponse, !(200...299).contains(http.statusCode) {
                throw NSError(domain: "MacShieldUpdate", code: http.statusCode, userInfo: [NSLocalizedDescriptionKey: "DMG 다운로드 실패 (HTTP \(http.statusCode))"])
            }
            if FileManager.default.fileExists(atPath: dmgFile.path) {
                try FileManager.default.removeItem(at: dmgFile)
            }
            try FileManager.default.moveItem(at: tmpDownloadedURL, to: dmgFile)

            // 2. Verify SHA-256 checksum if published alongside the release
            if let shaURL = release.sha256URL {
                onStatus(.downloading(progress: 0.65, message: "SHA-256 무결성 해시 검증 중..."))
                var shaReq = URLRequest(url: shaURL)
                shaReq.setValue("MacShield-Updater", forHTTPHeaderField: "User-Agent")
                let (shaData, shaResp) = try await session.data(for: shaReq)
                if let http = shaResp as? HTTPURLResponse, (200...299).contains(http.statusCode),
                   let shaText = String(data: shaData, encoding: .utf8),
                   let expectedHash = Self.parseExpectedSHA256(from: shaText) {
                    let actualHash = try Self.computeSHA256(for: dmgFile)
                    guard actualHash == expectedHash else {
                        throw NSError(
                            domain: "MacShieldUpdate",
                            code: 409,
                            userInfo: [NSLocalizedDescriptionKey: "SHA-256 무결성 검증 실패! 다운로드 파일이 손상되었거나 변조되었을 수 있어 업데이트를 중단했습니다."]
                        )
                    }
                }
            }

            // 3. Mount DMG read-only and copy MacShield.app to staging
            onStatus(.installing(message: "설치 이미지 마운트 및 앱 번들 검증 중..."))
            let attachRes = await CommandRunner.run(
                "/usr/bin/hdiutil",
                arguments: ["attach", dmgFile.path, "-nobrowse", "-readonly", "-mountpoint", mountDir.path],
                timeout: 30.0
            )
            guard attachRes.succeeded else {
                throw NSError(domain: "MacShieldUpdate", code: 500, userInfo: [NSLocalizedDescriptionKey: "DMG 마운트 실패: \(attachRes.stderr)"])
            }

            defer {
                // Always detach DMG cleanly
                let detach = Process()
                detach.executableURL = URL(fileURLWithPath: "/usr/bin/hdiutil")
                detach.arguments = ["detach", mountDir.path, "-force"]
                try? detach.run()
                detach.waitUntilExit()
            }

            let mountedApp = mountDir.appendingPathComponent("MacShield.app")
            guard FileManager.default.fileExists(atPath: mountedApp.appendingPathComponent("Contents/MacOS/MacShield").path) else {
                throw NSError(domain: "MacShieldUpdate", code: 404, userInfo: [NSLocalizedDescriptionKey: "DMG 내부에서 MacShield.app을 찾을 수 없습니다."])
            }

            try FileManager.default.copyItem(at: mountedApp, to: stagedApp)

            // Verify staged bundle code signature integrity
            let verifyRes = await CommandRunner.run("/usr/bin/codesign", arguments: ["--verify", "--deep", stagedApp.path], timeout: 10.0)
            guard verifyRes.succeeded else {
                throw NSError(domain: "MacShieldUpdate", code: 403, userInfo: [NSLocalizedDescriptionKey: "새 앱 번들의 코드 서명 무결성 검증에 실패했습니다."])
            }

            _ = await CommandRunner.run("/usr/bin/xattr", arguments: ["-dr", "com.apple.quarantine", stagedApp.path], timeout: 10.0)

            // 4. Spawn detached updater shell helper to swap after current PID exits & relaunch
            let destinationURL = preferredInstallDestination()
            onStatus(.installing(message: "새 버전(v\(release.version))으로 교체 후 자동 재시작 중..."))

            let scriptURL = stagingDir.appendingPathComponent("apply_update.sh")
            let currentPID = getpid()
            let escapedSrc = stagedApp.path.replacingOccurrences(of: "'", with: "'\\''")
            let escapedDst = destinationURL.path.replacingOccurrences(of: "'", with: "'\\''")
            let escapedStage = stagingDir.path.replacingOccurrences(of: "'", with: "'\\''")

            let swapScript = """
            #!/bin/sh
            PID=\(currentPID)
            i=0
            while kill -0 "$PID" 2>/dev/null && [ $i -lt 50 ]; do
              sleep 0.2
              i=$((i + 1))
            done

            DST='\(escapedDst)'
            SRC='\(escapedSrc)'
            BAK="${DST}.update-backup"

            rm -rf "$BAK"
            if [ -d "$DST" ]; then
              mv "$DST" "$BAK" || exit 1
            fi

            if mv "$SRC" "$DST"; then
              rm -rf "$BAK"
              /usr/bin/xattr -dr com.apple.quarantine "$DST" 2>/dev/null || true
              /usr/bin/open "$DST"
            else
              if [ -d "$BAK" ]; then
                mv "$BAK" "$DST"
              fi
            fi

            rm -rf '\(escapedStage)'
            """

            try swapScript.write(to: scriptURL, atomically: true, encoding: .utf8)
            try FileManager.default.setAttributes([.posixPermissions: 0o755], ofItemAtPath: scriptURL.path)

            let launcher = Process()
            launcher.executableURL = URL(fileURLWithPath: "/bin/sh")
            launcher.arguments = ["-c", "nohup '\(scriptURL.path.replacingOccurrences(of: "'", with: "'\\''"))' >/dev/null 2>&1 &"]
            try launcher.run()

            return .success(destinationURL.path)
        } catch {
            try? FileManager.default.removeItem(at: stagingDir)
            onStatus(.failed(error.localizedDescription))
            return .failure(error)
        }
    }
}

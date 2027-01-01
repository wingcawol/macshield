# MacShield — Native macOS Security Menu Bar App & Control Center

<p align="center">
  <a href="README.md">한국어</a> · <strong>English</strong>
</p>

**MacShield** is a native SwiftUI macOS menu bar app and Security Center dashboard that brings together **external connection monitoring & kernel firewall (PF) blocking**, **intrusion & persistence backdoor auditing**, **multi-layer malware scanning (YARA, ClamAV, Mach-O inspection) & quarantine**, and **real-time threat response**.

> **Requirements:** macOS 14 (Sonoma) or later · Apple Silicon (`arm64`) prebuilt DMG (source build works on both Apple Silicon and Intel Macs)

---

## Key Features

### 1. External Connection Monitoring & Kernel Firewall (`Network & Firewall`)
- **Native Darwin `libproc` Socket Scanner** (`proc_listallpids` + `PROC_PIDFDSOCKETINFO`): enumerates live TCP/UDP sockets in ~5–10ms with zero `lsof` process spawns (~80% lower CPU), paired with **async cached Reverse DNS (PTR)** hostname display & search.
- **Network Anomaly Detection & Connection Inspector**: catches newly opened external listening ports and mass external IP fan-out bursts by untrusted processes, with a one-click detail inspector showing PPID lineage, full CLI args, code signing, and sibling connections.
- **Native Apple `Security.framework` Code-Signature Verification** (`SecStaticCodeCheckValidity`): verifies signature integrity and Developer ID authorities in <0.5ms without spawning `/usr/bin/codesign`.
- **macOS Kernel Packet Filter (PF) IP Blocking**: one-click bidirectional IP drop rules via a dedicated PF anchor (`/etc/pf.anchors/com.macshield`).
- **Threat Intelligence Feed Sync**: automatically syncs live public feeds (**Feodo Tracker Botnet C2**, **Spamhaus DROP CIDR**, **Emerging Threats Compromised IPs**, **IPsum Level 3**, and **Malicious SHA-256 Blocklist**), cross-checking every external connection and scanned file in real time — with one-click bulk PF kernel blocking.
- One-click control for the **macOS Application Firewall (`socketfilterfw`)** and **Stealth Mode**, plus process termination and trusted process/IP allowlists.

### 2. Intrusion Detection & System Hardening (`Intrusion & Audit`)
- **System Security Posture & Hijack Audit**: inspects **SIP**, **FileVault**, **Gatekeeper**, **Application Firewall**, **Stealth Mode**, **Remote Login (SSH)**, **Screen Sharing (VNC)**, **Apple XProtect**, **`/etc/hosts` DNS hijacking**, **`~/.ssh/authorized_keys`**, **system proxy interception (`scutil --proxy`)**, **TCC sensitive privacy permissions**, **global `DYLD_INSERT_LIBRARIES` injection**, **custom MITM Root CA SSL trust**, **Configuration Profiles (MDM)**, and **DNS server/resolver hijacking**.
- **ClickFix Clipboard Guard**: watches `NSPasteboard.changeCount` with near-zero CPU to catch malicious copy-paste terminal droppers (`base64 -d | sh`, `curl | bash`, `xattr -cr`, reverse shells, fake password AppleScripts) and clear the clipboard automatically/on click before execution (with user-configurable HTTPS trusted repo allowlist).
- **Ransomware Canary (Tripwire) Guard**: monitors deterministic decoy files in `~/.macshield/canary/` via kernel `EVFILT_VNODE` watchers to alert immediately on external modification, encryption, or deletion.
- **Persistence, Security Plugins & Browser Extension Audit**: inspects `LaunchAgents`/`LaunchDaemons`, `/Library/Security/SecurityAgentPlugins`, `crontab`, shell startup profiles, **global Git hooks (`~/.gitconfig` `core.hooksPath`)**, and over-privileged **Chrome / Safari / Firefox / Arc / Brave / Edge / Vivaldi** extensions.
- **Suspicious Process & PPID Kill-Chain Monitor**: builds an in-memory parent-child process tree to catch Browser/Office/Messenger → shell/stealer/dropper kill chains alongside active reverse shells, cryptominers, `DYLD_INSERT_LIBRARIES` hijacking, and **AMOS v2 / Banshee / Odyssey** stealer behaviors (`Chrome Safe Storage`, `NoteStore.sqlite`, `tccutil`).

### 3. Malware Scanner & Quarantine Vault (`Malware & Quarantine`)
- **Multi-Core Parallel Scanner + Incremental `(mtime + size)` Cache**: scans concurrently across Apple Silicon cores and caches unchanged clean files for 5–10× faster repeat sweeps.
- **Real-Time `/Volumes` DMG Mount Scanner**: automatically inspects newly mounted `.dmg` images and `.app` binaries before you open them.
- **Multi-Layer Detection Engine**:
  - **SHA-256 Signature Matching**: built-in signatures (including EICAR), custom user IOCs (`~/.macshield/threat_hashes.txt`), and synced threat-intelligence SHA-256 feeds.
  - **Disguised Mach-O & Binary String Inspection**: catches Mach-O executables disguised with document/image extensions (`.pdf`, `.jpg`, `.docx`), double extensions (`.pdf.command`), and compiled Mach-O infostealers, cryptominers, and `CGEventTap` keyloggers.
  - **YARA Rules Engine**: ships with a curated macOS YARA ruleset (`~/.macshield/rules/macshield_macos.yar`), supports dropping custom `.yar` files, and includes one-click Homebrew YARA installation in-app.
  - **ClamAV Integration**: one-click in-app Homebrew ClamAV installation, automatic `freshclam.conf` setup, and signature database updates (`freshclam`).
- **Locked Quarantine Vault (`~/.macshield/quarantine/`)**: isolates detected files and strips all permissions (`chmod 000`), supporting safe restoration or permanent deletion.
- **Scheduled Quick Scans, 7-Day Score History & JSON Settings Sync**: configure daily/weekly quick scans, track 7-day score trends on Overview, filter alerts by keyword/severity, and export/import `ShieldSettings` JSON across multiple Macs.
- **Built-in EICAR Self-Test**: verify end-to-end detection and quarantine safely with a single click.

### 4. Real-Time Watchers, Alert Deduplication & 3 Response Modes
Switch response policies anytime from the menu bar popover or dashboard:
1. **Monitor Only**: detects, logs, and sends macOS notifications without modifying system state.
2. **Ask Before Action (Default)**: notifies immediately and provides one-click **Act / Dismiss** controls to avoid false-positive disruption.
3. **Auto-Respond Critical**: automatically quarantines `Critical` malware (`chmod 000`), terminates `Critical` C2/reverse-shell processes, and disables malicious user `LaunchAgents` — while prompting before medium/high or admin-privileged actions.

- **PID/Event Deduplication**: collapses repeated alerts from the same PID/event into a single entry with an occurrence counter (`×N`) to keep alerts readable and prevent security score drops.
- **Launch at Login**: one-click `LaunchAgent` registration (`--background`) to start silently in the menu bar on login.
- **In-App Auto-Update**: automatically checks GitHub Releases for newer versions, verifies the downloaded DMG against its published **SHA-256 checksum** and `codesign --verify`, atomically replaces `MacShield.app`, and relaunches automatically.
- **Privacy-Safe Reporting & GitHub Cloud Triage**: one-click GitHub Issues report composer that automatically redacts macOS usernames, `/Users/<name>` paths, hostnames, and private LAN IPs. Incoming issues are automatically analyzed on GitHub Actions (with optional `GEMINI_API_KEY` deep analysis), and applying the maintainer-only `auto-fix` label opens a validated rule-update PR.
- **Live Remote Security Rules (`rules/security_rules.json`)**: merged rule updates propagate automatically to all Macs every 6 hours (or on demand) without reinstalling the app.
- **Exportable Security Reports**: export a complete Markdown security audit report anytime.

---

## Download & Install

### Option 1: Prebuilt Installer DMG (Fastest)
1. Download **`MacShield-Installer.dmg`** from the [Latest Release](https://github.com/wingcawol/macshield/releases/latest).
2. Double-click the DMG and drag **`MacShield.app`** into **`Applications`**.
3. Because this open-source build is locally ad-hoc signed (not Apple-notarized), macOS Gatekeeper may warn on first launch. Clear the quarantine attribute and launch with:
   ```bash
   xattr -dr com.apple.quarantine /Applications/MacShield.app && open /Applications/MacShield.app
   ```

### Option 2: Build & Install from Source
```bash
git clone https://github.com/wingcawol/macshield.git
cd macshield
chmod +x scripts/build_app.sh scripts/install_app.sh scripts/run_tests.sh
./scripts/build_app.sh
./scripts/install_app.sh
```
This builds `build/MacShield.app` (with a generated native macOS `AppIcon.icns`), packages `build/MacShield-Installer.dmg`, and installs directly to `/Applications/MacShield.app`.

### Run Unit Tests
```bash
./scripts/run_tests.sh
```

---

## Permissions & Scope Notes
- Administrator authentication (standard macOS prompt) is requested **only when you explicitly click** privileged actions such as toggling the macOS Firewall, writing PF rules, disabling SSH, or disabling system `LaunchDaemons`.
- MacShield operates in user space using native macOS security tools (`lsof`, `codesign`, `pfctl`, `socketfilterfw`, `kqueue`, `YARA`, `ClamAV`) without requiring paid Apple kernel/Endpoint Security entitlements. For maximum protection, pair MacShield with macOS built-in **SIP + FileVault + Gatekeeper + XProtect** and optional **ClamAV/YARA** engines.

## License
[MIT License](LICENSE)

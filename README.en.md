# MacShield — Native macOS Security Menu Bar App & Control Center

<p align="center">
  <a href="README.md">한국어</a> · <strong>English</strong>
</p>

**MacShield** is a native SwiftUI macOS menu bar app and Security Center dashboard that brings together **external connection monitoring & kernel firewall (PF) blocking**, **intrusion & persistence backdoor auditing**, **multi-layer malware scanning (YARA, ClamAV, Mach-O inspection) & quarantine**, and **real-time threat response**.

> **Requirements:** macOS 14 (Sonoma) or later · Apple Silicon (`arm64`) prebuilt DMG (source build works on both Apple Silicon and Intel Macs)

---

## Key Features

### 1. External Connection Monitoring & Kernel Firewall (`Network & Firewall`)
- Real-time TCP/UDP external connection and listening port tracking via `lsof` and native Darwin `proc_pidpath`.
- **Cryptographic code-signature verification (`codesign --verify`)**: flags unsigned or tampered binaries, temp/Downloads execution, reverse-shell binaries (`bash`/`sh`/`nc` to suspicious ports), and exposed sensitive listening ports — while excluding legitimately verified Apple and Developer ID binaries (e.g., Apple, Google LLC) from high-risk false positives.
- **macOS Kernel Packet Filter (PF) IP Blocking**: one-click bidirectional IP drop rules via a dedicated PF anchor (`/etc/pf.anchors/com.macshield`).
- **Threat Intelligence Feed Sync**: automatically syncs live public feeds (**Feodo Tracker Botnet C2**, **Spamhaus DROP CIDR**, **Emerging Threats Compromised IPs**, **IPsum Level 3**, and **Malicious SHA-256 Blocklist**), cross-checking every external connection and scanned file in real time — with one-click bulk PF kernel blocking.
- One-click control for the **macOS Application Firewall (`socketfilterfw`)** and **Stealth Mode**, plus process termination and trusted process/IP allowlists.

### 2. Intrusion Detection & System Hardening (`Intrusion & Audit`)
- **System Security Posture Audit**: inspects **SIP**, **FileVault**, **Gatekeeper**, **Application Firewall**, **Stealth Mode**, **Remote Login (SSH)**, **Screen Sharing (VNC)**, and **Apple XProtect** version, with one-click hardening actions.
- **Persistence & Backdoor Scanner**: inspects `~/Library/LaunchAgents`, `/Library/LaunchAgents`, `/Library/LaunchDaemons`, `crontab`, and shell startup profiles (`.zshrc`, `.zprofile`, `.bash_profile`, `.bashrc`) for download-and-execute droppers (`curl | sh`), Base64 obfuscated payloads, and unsigned auto-start entries, with one-click disabling (`launchctl bootout`).
- **Suspicious Process Monitor**: detects active reverse shells (`/dev/tcp`, `nc -e`, `mkfifo`), unauthorized cryptominers (`xmrig`, `stratum+tcp`), remote pipe execution, and Keychain/password harvesting attempts.

### 3. Malware Scanner & Quarantine Vault (`Malware & Quarantine`)
- **Multi-Layer Detection Engine**:
  - **SHA-256 Signature Matching**: built-in signatures (including EICAR), custom user IOCs (`~/.macshield/threat_hashes.txt`), and synced threat-intelligence SHA-256 feeds.
  - **Disguised Mach-O & Binary String Inspection**: catches Mach-O executables disguised with document/image extensions (`.pdf`, `.jpg`, `.docx`), double extensions (`.pdf.command`), and compiled Mach-O infostealers, cryptominers, and `CGEventTap` keyloggers.
  - **YARA Rules Engine**: ships with a curated macOS YARA ruleset (`~/.macshield/rules/macshield_macos.yar`), supports dropping custom `.yar` files, and includes one-click Homebrew YARA installation in-app.
  - **ClamAV Integration**: one-click in-app Homebrew ClamAV installation, automatic `freshclam.conf` setup, and signature database updates (`freshclam`).
- **Locked Quarantine Vault (`~/.macshield/quarantine/`)**: isolates detected files and strips all permissions (`chmod 000`), supporting safe restoration or permanent deletion.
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

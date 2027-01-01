# MacShield — macOS 네이티브 통합 보안 메뉴바 앱

<p align="center">
  <strong>한국어</strong> · <a href="README.en.md">English</a>
</p>

**MacShield**는 macOS(SwiftUI) 네이티브 상단 메뉴바 앱이자 보안 센터 대시보드로, **외부접속 감시·방화벽 차단**, **해킹·침투 및 백도어 진단**, **바이러스·악성코드 검사 및 격리**, **실시간 감시 및 데스크톱 알림**을 하나로 통합했습니다.

---

## 주요 기능

### 1. 외부접속 감시 & 방화벽 차단 (`외부접속 & 방화벽`)
- **네이티브 Darwin `libproc` 커널 소켓 스캐너**(`proc_listallpids` + `PROC_PIDFDSOCKETINFO`)로 외부 `lsof` 실행 없이 5~10ms 초고속 TCP/UDP 감시 (CPU 약 80% 절감) + **비동기 캐시 역방향 DNS(PTR)** 호스트명 표시 및 검색
- **네트워크 이상 행위 탐지 & 연결 상세 인스펙터**: 미검증 프로세스의 신규 외부 포트 개방 및 대량 외부 IP 접속 버스트(스캔/유출) 실시간 탐지, 클릭 한 번으로 PID/PPID 계보·전체 명령줄·코드 서명·동일 PID 형제 연결까지 상세 조회
- **Apple `Security.framework` 네이티브 코드 서명 검증**(`SecStaticCodeCheckValidity`)으로 외부 프로세스 실행 없이 0.5ms 내 서명 무결성·개발자 발급자 검증
- **macOS 커널 방화벽(PF)** 전용 앵커(`/etc/pf.anchors/com.macshield`)를 통한 원클릭 IP 양방향 차단 및 해제
- macOS 응용 프로그램 방화벽(`socketfilterfw`) 및 스텔스 모드 원클릭 제어
- 의심 프로세스 즉시 종료 및 신뢰 화이트리스트 관리

### 2. 해킹·침투 탐지 & 시스템 보안 강화 (`해킹·침투 진단`)
- **시스템 보안 posture & 하이재킹 감사**: SIP, FileVault, Gatekeeper, macOS 방화벽, 스텔스 모드, 원격 로그인(SSH), 화면 공유(VNC), Apple XProtect, **`/etc/hosts` DNS 하이재킹**, **`~/.ssh/authorized_keys` 무단 키**, **시스템 프록시(`scutil --proxy`) 감청**, **TCC 민감 권한(전체 디스크·손쉬운 사용·입력 모니터링·화면 녹화)**, **전역 `DYLD_INSERT_LIBRARIES` 주입**, **MITM 커스텀 루트 인증서(Root CA)**, **구성 프로파일(MDM)**, **DNS 서버 하이재킹** 점검
- **ClickFix 클립보드 가드**: 웹사이트에서 악성 셸 명령(`base64 -d | sh`, `curl | bash`, `xattr -cr`, 가짜 비밀번호 AppleScript 등)이 클립보드에 복사되는 즉시 탐지·경고 및 자동/원클릭 비우기 (사용자 지정 HTTPS 신뢰 저장소 허용 목록 지원)
- **랜섬웨어 카나리(미끼 파일) 실시간 방어**: `~/.macshield/canary/` 미끼 파일에 커널 `EVFILT_VNODE` 감시를 걸어 외부 변조·암호화·삭제 시 즉시 치명적 경고 발송 및 자동 재무장
- **백도어·지속성 & 브라우저 확장 감사**: `LaunchAgents`/`LaunchDaemons`, `SecurityAgentPlugins`, `crontab`, 셸 프로필(`.zshrc`), **Git 전역 훅(`~/.gitconfig` `core.hooksPath`)**, **Chrome·Safari·Firefox·Arc·Brave·Edge·Vivaldi 과도한 권한 확장프로그램** 점검
- **의심 프로세스 & PPID 계보(Kill-Chain) 감시**: 브라우저·오피스·메신저 하위에서 실행되는 셸·탈취·드로퍼 공격 체인, 리버스 셸, 원격 파이프 실행, 암호화폐 채굴기, **AMOS v2·Banshee·Odyssey류**(`Chrome Safe Storage`, `NoteStore.sqlite`, `tccutil`, `DYLD_INSERT_LIBRARIES`) 탐지

### 3. 바이러스·악성코드 검사 & 격리함 (`바이러스 & 격리함`)
- **멀티코어 병렬 스캔 + 파일 변경 캐시(`mtime + size`)**: Apple Silicon 멀티코어 병렬 `TaskGroup`과 변경 없는 정상 파일 캐시 스킵으로 재검사 속도 5~10배 향상
- **`/Volumes` 신규 DMG/볼륨 마운트 자동 검사**: 가짜 설치 파일(`.dmg`)을 마운트하는 순간 실행 전에 내부 `.app`/스크립트를 자동 스캔해 경고
- **다층 탐지 엔진**:
  - SHA-256 시그니처 매칭 (EICAR + `~/.macshield/threat_hashes.txt` 사용자 정의 IOC + **실시간 악성 SHA-256 위협 피드**)
  - **위장 바이너리 & 내장 Mach-O 문자열 분석**: `.pdf`, `.jpg`, `.docx` 등 문서 확장자로 위장한 Mach-O 실행 파일, 이중 확장자(`.pdf.command` 등), 컴파일된 Mach-O 인포스틸러·채굴기·키로거 탐지
  - **YARA 룰 엔진 연동**: 기본 macOS YARA 룰셋(`~/.macshield/rules/macshield_macos.yar`) 자동 생성 및 앱 내 원클릭 YARA 설치·룰 폴더 열기 지원
  - **ClamAV 원클릭 설치 및 DB 업데이트**: 앱 내 버튼 하나로 Homebrew ClamAV 설치, `freshclam.conf` 자동 구성, 최신 바이러스 DB 업데이트 지원
- **위협 인텔리전스 피드 자동 동기화** (`외부접속 & 방화벽`):
  - **Feodo Tracker(Botnet C2)**, **Spamhaus DROP(CIDR 대역)**, **Emerging Threats**, **IPsum(Level 3)**, **Malicious SHA-256 Blocklist** 피드를 자동 동기화하여 실시간 외부 접속·파일 스캔에 반영하고, 원클릭으로 **macOS PF 커널 방화벽 일괄 차단** 적용 가능
- **로그인 시 자동 실행 (`설정`)**:
  - `~/Library/LaunchAgents/com.macshield.security.plist` 원클릭 등록/해제(`--background`로 부팅 시 상단 메뉴바에서 조용히 보호 시작)
- **인앱 자동 업데이트 (`설정` · `개요` · 메뉴바)**:
  - GitHub Releases 최신 버전을 자동 확인하고, `MacShield-Installer.dmg` 다운로드 후 **SHA-256 무결성 해시 + `codesign --verify` 검증**을 통과한 경우에만 앱 번들을 안전하게 교체하고 자동 재시작합니다.
- **오탐·위협 분석 리포트 원클릭 제보 & GitHub 클라우드 자동 분석 (`보안 이벤트` · `외부접속` · 상단 툴바)**:
  - 의심 항목이 실제 위협인지 오탐인지 확인이 필요할 때, **맥 사용자명·`/Users` 경로·내부 LAN IP를 자동 마스킹**해 GitHub Issues로 제보할 수 있습니다.
  - 이슈가 등록되면 GitHub Actions 클라우드가 즉시 **1차 오탐/실제 위협 자동 분석 코멘트**를 작성하며(선택적으로 `GEMINI_API_KEY` 시크릿 등록 시 Gemini AI 심층 분석 추가), 관리자가 `auto-fix` 라벨을 붙이면 `rules/security_rules.json` 수정 PR이 자동 생성됩니다.
- **실시간 원격 보안 규칙 자동 동기화 (`rules/security_rules.json`)**:
  - PR이 머지되면 앱을 재빌드·재설치하지 않아도 모든 Mac의 MacShield가 **6시간마다(또는 즉시 동기화 버튼으로)** 최신 신뢰 벤더·개발 경로·악성 해시 규칙을 자동 수신해 반영합니다.
- **안전한 격리함 (`~/.macshield/quarantine/`)**: 악성 파일을 이동하고 권한을 `000`으로 잠금. 원본 복원 및 영구 삭제 지원
- **자동 예약 빠른 검사 & 7일 보안 점수 추이 (`개요` · `설정`)**: 매일/매주 지정 시각에 자동 빠른 악성코드 검사를 실행하고 최근 7일간의 보안 점수 변화를 대시보드 차트로 추적
- **보안 이벤트 검색·심각도 필터 & 다중 Mac 설정 백업/복원 (`보안 이벤트` · `설정`)**: 키워드·심각도별 빠른 이벤트 필터링 및 신뢰 목록·제외 폴더·대응 정책 JSON 내보내기/가져오기 지원
- **EICAR 탐지 자가 테스트**: 버튼 하나로 무해한 표준 EICAR 테스트 파일을 생성·탐지·격리하여 정상 작동 검증 가능

### 4. 실시간 자동 감시 & 3가지 위협 대응 모드
상단 메뉴바 팝오버와 대시보드에서 언제든 전환할 수 있습니다:
1. **진단·알림 전용**: 시스템을 변경하지 않고 탐지·기록·알림과 권장 조치만 안내
2. **확인 후 조치 (기본값)**: 탐지 즉시 macOS 알림 및 원클릭 [조치 실행 / 무시] 제공 (오탐 방지)
3. **고위험 자동 대응**: 치명적(`Critical`) 악성코드·리버스 셸은 즉시 자동 격리/종료하고, 중·고위험 항목은 사용자 확인 요청

---

## 다운로드 및 설치 (다른 맥 포함)

### 1. GitHub Releases에서 바로 설치 (가장 빠름)
1. [최신 릴리즈 페이지](https://github.com/wingcawol/macshield/releases/latest)에서 **`MacShield-Installer.dmg`**를 다운로드합니다.
2. DMG를 더블 클릭하고 **`MacShield.app`을 `Applications` 폴더로 드래그**합니다.
3. 최초 1회 실행 시 macOS Gatekeeper 경고가 뜨면 아래 한 줄로 격리 속성을 해제하고 실행합니다:
   ```bash
   xattr -dr com.apple.quarantine /Applications/MacShield.app && open /Applications/MacShield.app
   ```

## 소스에서 직접 빌드 및 설치·실행 방법

### 1. macOS 실행 앱(`.app`) 및 설치 이미지(`.dmg`) 빌드
```bash
chmod +x scripts/build_app.sh scripts/install_app.sh
./scripts/build_app.sh
```
빌드가 완료되면 두 가지 파일이 생성됩니다:
- `build/MacShield.app` — Finder에서 **더블 클릭**하여 바로 실행 가능한 네이티브 앱 (커스텀 방패 아이콘 포함)
- `build/MacShield-Installer.dmg` — 더블 클릭 후 `MacShield.app`을 `Applications` 폴더로 드래그해 설치할 수 있는 macOS 설치 이미지

### 2. 응용 프로그램(`/Applications`) 폴더에 바로 설치
```bash
./scripts/install_app.sh
```
설치 후 **응용 프로그램(Applications)** 폴더에서 더블 클릭하거나 **Spotlight(`⌘ + Space`)**에서 `MacShield`를 검색해 실행할 수 있습니다. 실행하면 대시보드 창이 바로 열리며, 창을 닫아도 상단 메뉴바의 방패 아이콘에서 실시간 보호가 계속 유지됩니다.

### 3. 단위 테스트 실행
```bash
./scripts/run_tests.sh
```

### 4. (선택) ClamAV 백신 엔진 터미널 수동 연동
```bash
brew install clamav
cp /opt/homebrew/etc/clamav/freshclam.conf.sample /opt/homebrew/etc/clamav/freshclam.conf
sed -i '' 's/^Example/#Example/' /opt/homebrew/etc/clamav/freshclam.conf
freshclam
```
설치 후 MacShield를 새로고침하면 자동으로 ClamAV 엔진이 연동됩니다.

---

## 권한 안내
- 방화벽 켜기/끄기, PF IP 차단, SSH 끄기, 시스템 LaunchDaemon 비활성화 등 관리자 권한이 필요한 조치를 **사용자가 직접 클릭할 때만** macOS 표준 관리자 인증 창이 표시됩니다.
- 전체 디스크(`~/Documents`, `~/Downloads` 등) 검사 시 macOS가 폴더 접근 권한을 요청하면 허용해 주세요.

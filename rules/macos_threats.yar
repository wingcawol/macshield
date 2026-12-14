/*
 * MacShield Cloud-Synced macOS YARA Ruleset (MacShield-Ruleset-v3.2)
 * Covers AMOS v2, Banshee, Odyssey, Cuckoo, ClickFix, DYLD Hijack, Reverse Shells, Cryptominers, Keyloggers, Ransomware.
 * Automatically synced every 6 hours by MacShield from https://raw.githubusercontent.com/wingcawol/macshield/main/rules/macos_threats.yar
 */

rule MacOS_Infostealer_AMOS_Banshee_Odyssey {
    meta:
        description = "Detects AMOS/Banshee/Odyssey macOS infostealers targeting Keychain, Chrome Safe Storage, Apple Notes, and wallets"
        severity = "critical"
    strings:
        $osascript = "osascript" ascii nocase
        $dialog = "display dialog" ascii nocase
        $hidden = "hidden answer" ascii nocase
        $keychain = "Keychain" ascii nocase
        $chrome_safe = "Chrome Safe Storage" ascii nocase
        $notes_db = "NoteStore.sqlite" ascii nocase
        $login_data = "Login Data" ascii nocase
        $w1 = "MetaMask" ascii nocase
        $w2 = "Exodus" ascii nocase
        $w3 = "Electrum" ascii nocase
        $w4 = "Phantom" ascii nocase
        $w5 = "Ledger Live" ascii nocase
    condition:
        ($osascript and $dialog and $hidden and ($keychain or $login_data or $chrome_safe)) or
        (2 of ($w*) and ($login_data or $chrome_safe) and ($keychain or $notes_db))
}

rule MacOS_Stealer_Archive_Exfil {
    meta:
        description = "Detects archive-and-exfiltrate scripts staging user data via zip/ditto and curl -F / Telegram"
        severity = "critical"
    strings:
        $arch1 = "ditto -c -k" ascii
        $arch2 = "zip -r" ascii
        $ex1 = "curl -F" ascii
        $ex2 = "api.telegram.org/bot" ascii nocase
        $ex3 = "discord.com/api/webhooks" ascii nocase
        $t1 = "NoteStore.sqlite" ascii nocase
        $t2 = "Login Data" ascii nocase
        $t3 = "keychain-db" ascii nocase
    condition:
        any of ($arch*) and any of ($ex*) and any of ($t*)
}

rule MacOS_ClickFix_Base64_Dropper {
    meta:
        description = "Detects ClickFix obfuscated base64-to-shell dropper payloads"
        severity = "critical"
    strings:
        $d1 = "base64 -d | sh" ascii nocase
        $d2 = "base64 -d | bash" ascii nocase
        $d3 = "base64 -d | zsh" ascii nocase
        $d4 = "base64 --decode | sh" ascii nocase
        $d5 = "base64 --decode | bash" ascii nocase
        $d6 = "base64 --decode | zsh" ascii nocase
        $d7 = "base64 -d|sh" ascii nocase
        $d8 = "base64 -d|bash" ascii nocase
    condition:
        any of ($d*)
}

rule MacOS_DYLD_Hijack_Loader {
    meta:
        description = "Detects DYLD_INSERT_LIBRARIES dylib injection from temporary or shared paths"
        severity = "high"
    strings:
        $dyld = "DYLD_INSERT_LIBRARIES" ascii
        $t1 = "/tmp/" ascii
        $t2 = "/Users/Shared/" ascii
        $t3 = "/var/tmp/" ascii
    condition:
        $dyld and any of ($t*)
}

rule MacOS_ReverseShell_Payload {
    meta:
        description = "Detects interactive reverse shell payloads targeting macOS"
        severity = "critical"
    strings:
        $devtcp = "/dev/tcp/" ascii
        $bashi = "bash -i >&" ascii
        $mkfifo = "mkfifo /tmp/" ascii
        $pipe_sh = "| /bin/sh" ascii
        $pipe_bash = "| /bin/bash" ascii
        $pipe_nc = "| nc " ascii
        $nc_e = "nc -e /bin/" ascii
        $py_sock = "socket.socket" ascii
        $py_dup = "os.dup2" ascii
        $sh = "/bin/sh" ascii
    condition:
        $devtcp or $bashi or $nc_e or ($mkfifo and ($pipe_sh or $pipe_bash or $pipe_nc)) or ($py_sock and $py_dup and $sh)
}

rule MacOS_Cryptominer_Payload {
    meta:
        description = "Detects unauthorized macOS cryptominer binaries and configs"
        severity = "critical"
    strings:
        $s1 = "stratum+tcp://" ascii nocase
        $s2 = "stratum+ssl://" ascii nocase
        $m1 = "xmrig" ascii nocase
        $m2 = "randomx" ascii nocase
        $m3 = "cryptonight" ascii nocase
        $m4 = "--donate-level" ascii nocase
    condition:
        any of ($s*) and any of ($m*)
}

rule MacOS_Keylogger_Webhook_Spyware {
    meta:
        description = "Detects macOS CGEventTap keyloggers exfiltrating to Discord/Telegram webhooks"
        severity = "critical"
    strings:
        $tap = "CGEventTapCreate" ascii
        $hook1 = "kCGEventKeyDown" ascii
        $hook2 = "CGEventKeyboardGetUnicodeString" ascii
        $ex1 = "discord.com/api/webhooks" ascii nocase
        $ex2 = "api.telegram.org/bot" ascii nocase
    condition:
        $tap and any of ($hook*) and any of ($ex*)
}

rule MacOS_Quarantine_Bypass_Dropper {
    meta:
        description = "Detects scripts stripping com.apple.quarantine and executing remote payloads"
        severity = "high"
    strings:
        $q1 = "xattr -d com.apple.quarantine" ascii
        $q2 = "xattr -cr" ascii
        $dl1 = "curl " ascii
        $dl2 = "wget " ascii
        $exec1 = "chmod +x" ascii
        $exec2 = "LaunchAgents" ascii
    condition:
        any of ($q*) and any of ($dl*) and any of ($exec*)
}

rule MacOS_Ransomware_Mass_Encrypt_Script {
    meta:
        description = "Detects suspicious mass encryption scripts targeting user documents"
        severity = "critical"
    strings:
        $enc1 = "openssl enc -aes-256" ascii
        $enc2 = "gpg --symmetric" ascii
        $lock = "chflags uchg" ascii
        $ransom1 = "README_DECRYPT" ascii nocase
        $ransom2 = "YOUR FILES HAVE BEEN ENCRYPTED" ascii nocase
    condition:
        (any of ($enc*) and $lock) or any of ($ransom*)
}

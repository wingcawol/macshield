#!/usr/bin/env python3
from __future__ import annotations
"""
MacShield Threat Intel Feed & Cloud Rules Health Checker.
Zero external dependencies; runs in GitHub Actions weekly and on PRs.
Verifies:
1. `rules/security_rules.json` schema & safety invariants (no wildcards/overbroad entries).
2. `rules/macos_threats.yar` structure & balanced rule blocks.
3. Live HTTP 200 reachability and minimum entry counts for all built-in Threat Intel feeds.
"""

import json
import sys
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
RULES_JSON = ROOT / "rules" / "security_rules.json"
YARA_FILE = ROOT / "rules" / "macos_threats.yar"

FEEDS = [
    ("Feodo Tracker Botnet C2", "https://feodotracker.abuse.ch/downloads/ipblocklist.txt", 1),
    ("Spamhaus DROP", "https://www.spamhaus.org/drop/drop.txt", 50),
    ("Emerging Threats Compromised IPs", "https://rules.emergingthreats.net/blockrules/compromised-ips.txt", 50),
    ("IPsum Level 3 Malicious IPs", "https://raw.githubusercontent.com/stamparm/ipsum/master/levels/3.txt", 100),
    ("Malicious SHA-256 Blocklist", "https://raw.githubusercontent.com/romainmarcoux/malicious-hash/main/full-hash-sha256-aa.txt", 100),
]


def validate_local_rules() -> list[str]:
    errors: list[str] = []
    if not RULES_JSON.exists():
        errors.append("Missing rules/security_rules.json")
    else:
        try:
            data = json.loads(RULES_JSON.read_text(encoding="utf-8"))
            if data.get("schemaVersion") != 1:
                errors.append(f"Unsupported schemaVersion: {data.get('schemaVersion')}")
            for field in ("trustedSigningVendors", "safeDevToolPathFragments", "trustedProcessNames"):
                if not isinstance(data.get(field), list):
                    errors.append(f"Field {field} must be a list")
            for v in data.get("trustedSigningVendors", []):
                if "*" in v or len(v.strip()) < 3:
                    errors.append(f"Unsafe vendor entry: {v!r}")
            for p in data.get("safeDevToolPathFragments", []):
                if not (p.startswith("/.") and p.endswith("/") and len(p) >= 4):
                    errors.append(f"Unsafe dev path fragment: {p!r}")
        except Exception as exc:
            errors.append(f"Invalid rules/security_rules.json: {exc}")

    if not YARA_FILE.exists():
        errors.append("Missing rules/macos_threats.yar")
    else:
        text = YARA_FILE.read_text(encoding="utf-8")
        if "rule " not in text or "condition:" not in text:
            errors.append("rules/macos_threats.yar missing rule/condition blocks")
        if text.count("{") == 0 or text.count("{") != text.count("}"):
            errors.append("rules/macos_threats.yar has unbalanced braces")

    return errors


def check_live_feeds() -> tuple[list[dict], list[str]]:
    results = []
    failures = []
    for name, url, min_entries in FEEDS:
        req = urllib.request.Request(url, headers={"User-Agent": "MacShield-HealthCheck/1.6"})
        try:
            with urllib.request.urlopen(req, timeout=15) as resp:
                status = resp.status
                body = resp.read().decode("utf-8", errors="ignore")
                lines = [
                    ln.strip()
                    for ln in body.splitlines()
                    if ln.strip() and not ln.strip().startswith(("#", ";"))
                ]
                ok = (200 <= status < 300) and len(lines) >= min_entries
                results.append({"name": name, "status": status, "entries": len(lines), "ok": ok})
                if not ok:
                    failures.append(f"{name}: HTTP {status}, entries={len(lines)} (expected >= {min_entries})")
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            results.append({"name": name, "status": 0, "entries": 0, "ok": False, "error": str(exc)})
            failures.append(f"{name}: request failed ({exc})")
    return results, failures


def main() -> int:
    check_feeds = "--feeds" in sys.argv
    rule_errors = validate_local_rules()
    if rule_errors:
        print("Local rules validation FAILED:")
        for e in rule_errors:
            print(f"  - {e}")
        return 1
    print("Local rules & YARA validation PASSED.")

    if check_feeds:
        results, failures = check_live_feeds()
        for r in results:
            mark = "OK" if r["ok"] else "FAIL"
            print(f"[{mark}] {r['name']}: HTTP {r['status']} ({r['entries']} entries)")
        if failures:
            print("\nFeed health failures detected:")
            for f in failures:
                print(f"  - {f}")
            return 2

    return 0


if __name__ == "__main__":
    raise SystemExit(main())

"""Turn Semgrep and gitleaks JSON into findings rows (JSONL) or a PR comment (Markdown).

Only rule, path, line and message survive. Code snippets and matched text are dropped, so a
finding can never carry the secret it found. Standard library only.

    python3 normalize.py rows --target detection-lab --branch main --scan-id ID \
        [--semgrep semgrep.json] [--gitleaks gitleaks.json] >> findings.jsonl
    python3 normalize.py comment [--semgrep semgrep.json] [--gitleaks gitleaks.json] > comment.md
"""
import argparse
import hashlib
import json
import sys
from datetime import datetime, timezone

SEVERITY = {"ERROR": "high", "HIGH": "high", "CRITICAL": "high", "WARNING": "medium",
            "MEDIUM": "medium", "INFO": "low", "LOW": "low"}


def _h(*parts: str) -> str:
    return hashlib.sha256("|".join(parts).encode()).hexdigest()[:32]


def _load(path: str | None, default):
    if not path:
        return default
    try:
        with open(path) as f:
            return json.load(f)
    except (OSError, ValueError):
        return default


def semgrep(path: str | None) -> list[dict]:
    out = []
    for r in _load(path, {}).get("results", []):
        extra = r.get("extra", {})
        lines = extra.get("lines", "")
        rule = r.get("check_id", "").rsplit(".", 1)[-1]
        out.append({"scanner": "semgrep", "rule": rule,
                    "severity": SEVERITY.get(str(extra.get("severity", "")).upper(), "low"),
                    "path": r.get("path", ""), "line": int(r.get("start", {}).get("line", 0)),
                    "message": " ".join(str(extra.get("message", "")).split())[:500],
                    # The snippet is hashed for a stable identity, then discarded.
                    "fingerprint": _h(rule, r.get("path", ""), hashlib.sha256(lines.encode()).hexdigest()),
                    "detail": {"rule_id": r.get("check_id", ""),
                               "cwe": extra.get("metadata", {}).get("cwe", "")}})
    return out


def gitleaks(path: str | None) -> list[dict]:
    out = []
    for r in _load(path, []) or []:
        out.append({"scanner": "gitleaks", "rule": r.get("RuleID", ""), "severity": "high",
                    "path": r.get("File", ""), "line": int(r.get("StartLine", 0)),
                    "message": f"Possible secret ({r.get('Description', r.get('RuleID', ''))}) "
                               f"in commit {str(r.get('Commit', ''))[:12]}. Rotate it, then clean history.",
                    "fingerprint": _h(str(r.get("Fingerprint", ""))),
                    "detail": {"commit": str(r.get("Commit", ""))[:40]}})
    return out


def rows(a) -> None:
    now = datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")
    found = semgrep(a.semgrep) + gitleaks(a.gitleaks)
    for f in found:
        f.update(timestamp=now, target=a.target, branch=a.branch, scan_id=a.scan_id, kind="finding",
                 detail=json.dumps(f["detail"]))
        print(json.dumps(f))
    counts = {}
    for f in found:
        counts[f["scanner"]] = counts.get(f["scanner"], 0) + 1
    print(json.dumps({"timestamp": now, "scanner": a.scanner, "target": a.target, "branch": a.branch,
                      "scan_id": a.scan_id, "kind": "scan", "rule": "", "severity": "",
                      "path": "", "line": 0,
                      # A scan that didn't run must never look like a clean one.
                      "message": f"{len(found)} findings" if a.status == "ok" else f"SCAN FAILED: {a.status}",
                      "fingerprint": _h(a.scan_id, a.branch, a.scanner),
                      "detail": json.dumps({"counts": counts, "status": a.status})}))


def _cell(text: str) -> str:
    # Paths and messages are attacker-controllable: keep them inert in Markdown.
    return str(text).replace("|", "\\|").replace("`", "'").replace("\n", " ").replace("@", "@​")[:200]


def comment(a) -> None:
    found = semgrep(a.semgrep) + gitleaks(a.gitleaks)
    order = {"high": 0, "medium": 1, "low": 2}
    found.sort(key=lambda f: (order.get(f["severity"], 3), f["path"], f["line"]))
    print("<!-- security-scan -->")
    print("### Security scan: advisory")
    if not found:
        print("\nNo new findings in this PR. ✅")
        return
    print(f"\n{len(found)} new finding(s) in this PR. Advisory only: nothing here blocks the merge.\n")
    print("| Severity | Scanner | Rule | Where | What |\n|---|---|---|---|---|")
    for f in found[:30]:
        print(f"| {f['severity']} | {f['scanner']} | {_cell(f['rule'])} | {_cell(f['path'])}:{f['line']} | {_cell(f['message'])} |")
    if len(found) > 30:
        print(f"\n…and {len(found) - 30} more in the workflow run's log.")


def main() -> None:
    p = argparse.ArgumentParser()
    p.add_argument("mode", choices=["rows", "comment"])
    p.add_argument("--semgrep")
    p.add_argument("--gitleaks")
    p.add_argument("--target", default="")
    p.add_argument("--branch", default="")
    p.add_argument("--scan-id", default="")
    p.add_argument("--scanner", default="semgrep+gitleaks")
    p.add_argument("--status", default="ok")
    a = p.parse_args()
    rows(a) if a.mode == "rows" else comment(a)


if __name__ == "__main__":
    sys.exit(main())

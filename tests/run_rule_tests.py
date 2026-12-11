#!/usr/bin/env python3
"""Check every Sigma rule against its fixtures: it must fire on fires/, stay quiet on quiet/.

Layout, one folder per rule, named after the rule file:

    rules/sigma/<area>/<rule>.yml
    tests/fixtures/<rule>/fires/*.jsonl    every event must match this rule
    tests/fixtures/<rule>/quiet/*.jsonl    no event may match this rule

A rule with no fixture folder fails: an untested rule is not allowed in.

Stdlib only. Needs the rsigma binary: pass its path with --rsigma, or have it on PATH.

Usage:
    python3 tests/run_rule_tests.py [--rsigma PATH]
"""

import argparse
import json
import pathlib
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
RULES = ROOT / "rules" / "sigma"
FIXTURES = ROOT / "tests" / "fixtures"


def rule_id(path: pathlib.Path) -> str:
    for line in path.read_text().splitlines():
        if line.startswith("id:"):
            return line.split(":", 1)[1].strip()
    return ""


def matches(rsigma: str, rule: pathlib.Path, events: pathlib.Path, rid: str) -> tuple[int, int]:
    """Return (events in the file, events this rule matched)."""
    total = sum(1 for line in events.read_text().splitlines() if line.strip())
    proc = subprocess.run(
        [rsigma, "engine", "eval", "-r", str(rule), "-e", f"@{events}"],
        capture_output=True, text=True,
    )
    if proc.returncode not in (0, 1):
        raise RuntimeError(f"rsigma exited {proc.returncode}: {proc.stderr.strip()}")
    hits = 0
    for line in proc.stdout.splitlines():
        line = line.strip()
        if line.startswith("{"):
            if json.loads(line).get("rule_id") == rid:
                hits += 1
    return total, hits


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--rsigma", default="rsigma")
    args = ap.parse_args()

    rules = sorted(RULES.rglob("*.yml"))
    failures = 0
    for rule in rules:
        rid = rule_id(rule)
        folder = FIXTURES / rule.stem
        fires = sorted((folder / "fires").glob("*.jsonl"))
        quiet = sorted((folder / "quiet").glob("*.jsonl"))
        if not rid or not fires or not quiet:
            print(f"FAIL {rule.relative_to(ROOT)}: needs an id, and at least one fires/ and one quiet/ fixture")
            failures += 1
            continue
        for f in fires:
            total, hits = matches(args.rsigma, rule, f, rid)
            ok = hits == total
            failures += not ok
            print(f"{'ok  ' if ok else 'FAIL'} {rule.stem}  fires/{f.name}: {hits}/{total} matched")
        for f in quiet:
            total, hits = matches(args.rsigma, rule, f, rid)
            ok = hits == 0
            failures += not ok
            print(f"{'ok  ' if ok else 'FAIL'} {rule.stem}  quiet/{f.name}: {hits}/{total} matched")

    print(f"\n{len(rules)} rule(s), {failures} failure(s)")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())

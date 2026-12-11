#!/usr/bin/env python3
"""Check every SQL rule against its fixtures in clickhouse-local (ClickHouse as one command,
no server): rows for every fires/ file, none for any quiet/ file.

Layout, one folder per rule, named after the rule file:

    rules/sql/<rule>.sql
    tests/fixtures/<rule>/fires/*.jsonl      rows of the rule's source table
    tests/fixtures/<rule>/quiet/*.jsonl
    tests/fixtures/<rule>/<db.table>.jsonl   optional: reference tables, e.g. an allowlist
                                             (allowlist.jsonl loads into lab.ssh_source_allowlist)

Each fixture file is loaded alone into an empty schema (tests/sql/schema.sql), then the rule
runs over a window that covers all of time.

Stdlib only. Usage:
    python3 tests/run_sql_rule_tests.py [--clickhouse PATH]
"""

import argparse
import pathlib
import re
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
RULES = ROOT / "rules" / "sql"
FIXTURES = ROOT / "tests" / "fixtures"
SCHEMA = ROOT / "tests" / "sql" / "schema.sql"

# Reference-table fixtures by file name -> table they load into.
REFERENCE_TABLES = {"allowlist.jsonl": "lab.ssh_source_allowlist"}


def header(rule: pathlib.Path) -> dict:
    meta = {}
    for line in rule.read_text().splitlines():
        m = re.match(r"^--\s*(id|title|level|tags|source):\s*(.+)$", line)
        if m:
            meta[m.group(1)] = m.group(2).strip()
    return meta


def source_table(meta: dict) -> str:
    return "logs." + meta["source"]


def run(clickhouse: str, rule: pathlib.Path, meta: dict, fixture: pathlib.Path, refs: list) -> int:
    loads = []
    for ref in refs:
        loads.append(f"INSERT INTO {REFERENCE_TABLES[ref.name]} FROM INFILE '{ref}' FORMAT JSONEachRow;")
    loads.append(f"INSERT INTO {source_table(meta)} FROM INFILE '{fixture}' FORMAT JSONEachRow;")
    query = (SCHEMA.read_text() + "\n" + "\n".join(loads) + "\n"
             + "SELECT count() FROM (" + strip_comments(rule.read_text()) + ");")
    proc = subprocess.run(
        [clickhouse, "local", "--multiquery",
         "--param_since=1970-01-01 00:00:00.000", "--param_until=2100-01-01 00:00:00.000",
         "--query", query],
        capture_output=True, text=True,
    )
    if proc.returncode != 0:
        raise RuntimeError(proc.stderr.strip())
    return int(proc.stdout.strip().splitlines()[-1])


def strip_comments(sql: str) -> str:
    return "\n".join(line for line in sql.splitlines() if not line.lstrip().startswith("--")).strip().rstrip(";")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--clickhouse", default="clickhouse")
    args = ap.parse_args()

    rules = sorted(RULES.glob("*.sql"))
    failures = 0
    for rule in rules:
        meta = header(rule)
        folder = FIXTURES / rule.stem
        fires = sorted((folder / "fires").glob("*.jsonl"))
        quiet = sorted((folder / "quiet").glob("*.jsonl"))
        refs = [p for p in folder.glob("*.jsonl") if p.name in REFERENCE_TABLES]
        missing = [k for k in ("id", "title", "level", "tags", "source") if k not in meta]
        if missing or not fires or not quiet:
            print(f"FAIL {rule.name}: needs header {missing or 'ok'}, fires/ and quiet/ fixtures")
            failures += 1
            continue
        for f in fires:
            n = run(args.clickhouse, rule, meta, f, refs)
            ok = n > 0
            failures += not ok
            print(f"{'ok  ' if ok else 'FAIL'} {rule.stem}  fires/{f.name}: {n} row(s)")
        for f in quiet:
            n = run(args.clickhouse, rule, meta, f, refs)
            ok = n == 0
            failures += not ok
            print(f"{'ok  ' if ok else 'FAIL'} {rule.stem}  quiet/{f.name}: {n} row(s)")

    print(f"\n{len(rules)} SQL rule(s), {failures} failure(s)")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())

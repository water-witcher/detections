#!/usr/bin/env python3
"""Block real telemetry from entering a public repo.

Fixtures are derived from real attack telemetry, which carries account IDs, ARNs, tenancy
OCIDs, home IPs, email addresses, and sometimes credentials. Git history is effectively
permanent, so this runs as a pre-commit hook AND in CI, and it fails the build rather
than warning.

Stdlib only — must run on the system Python.

Usage:
    python3 tests/lint_fixtures.py [path ...]     # defaults to tests/fixtures
"""

import ipaddress
import pathlib
import re
import sys

# Synthetic values that are explicitly allowed.
ALLOWED_ACCOUNTS = {"111111111111", "000000000000", "123456789012"}
ALLOWED_EMAIL_DOMAINS = {"example.com", "example.org", "example.net", "localhost"}

# RFC5737 documentation ranges, RFC3849 (IPv6 docs), plus loopback/private/link-local.
ALLOWED_NETS = [
    ipaddress.ip_network(n)
    for n in (
        "192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24",  # RFC5737
        "2001:db8::/32",                                       # RFC3849
        "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16",       # RFC1918
        "127.0.0.0/8", "::1/128",
        "169.254.0.0/16",                                      # link-local (incl. IMDS)
        "0.0.0.0/32", "255.255.255.255/32",
    )
]

PATTERNS = {
    "AWS access key id":      re.compile(r"\b(?:AKIA|ASIA|AROA|AIDA)[0-9A-Z]{16}\b"),
    "GitHub token":           re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b"),
    "Slack token":            re.compile(r"\bxox[abposr]-[A-Za-z0-9-]{10,}\b"),
    "Google API key":         re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b"),
    "private key block":      re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |PGP )?PRIVATE KEY"),
    "JWT":                    re.compile(r"\beyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\."),
    "OCI tenancy/user OCID":  re.compile(r"\bocid1\.(?:tenancy|user)\.oc1\.\.[a-z0-9]{20,}\b"),
    "Bearer token":           re.compile(r"\bBearer\s+[A-Za-z0-9_\-\.=]{20,}"),
}

ACCOUNT_RE = re.compile(r"\b\d{12}\b")
EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+\-]+@([A-Za-z0-9.\-]+\.[A-Za-z]{2,})\b")
IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")


def ip_allowed(raw: str) -> bool:
    try:
        addr = ipaddress.ip_address(raw)
    except ValueError:
        return True  # not actually an IP (version strings, etc.)
    return any(addr in net for net in ALLOWED_NETS)


def check(path: pathlib.Path) -> list:
    findings = []
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        return [(0, "unreadable", str(exc))]

    for lineno, line in enumerate(text.splitlines(), 1):
        for label, pattern in PATTERNS.items():
            if pattern.search(line):
                findings.append((lineno, label, "credential-shaped value"))

        for account in ACCOUNT_RE.findall(line):
            if account not in ALLOWED_ACCOUNTS:
                findings.append((lineno, "cloud account id", account))

        for domain in EMAIL_RE.findall(line):
            if domain.lower() not in ALLOWED_EMAIL_DOMAINS:
                findings.append((lineno, "email domain", domain))

        for ip in IPV4_RE.findall(line):
            if not ip_allowed(ip):
                findings.append((lineno, "routable IP", ip))

    return findings


def main(argv) -> int:
    # Default to fixtures, but any path can be passed — docs and journals leak
    # routable IPs just as easily, and are not covered by default.
    targets = [pathlib.Path(a) for a in argv[1:]] or [pathlib.Path("tests/fixtures")]

    files = []
    for target in targets:
        if target.is_dir():
            files.extend(
                p for p in sorted(target.rglob("*"))
                if p.is_file() and p.suffix in {".json", ".ndjson", ".jsonl", ".yml", ".yaml", ".log", ".md"}
            )
        elif target.is_file():
            files.append(target)

    if not files:
        print("lint_fixtures: no fixture files found (nothing to check)")
        return 0

    total = 0
    for path in files:
        for lineno, label, value in check(path):
            print(f"{path}:{lineno}: {label}: {value}")
            total += 1

    if total:
        print(
            f"\nlint_fixtures: {total} finding(s) across {len(files)} file(s).\n"
            "Fixtures must use synthetic values only:\n"
            "  account 111111111111 | RFC5737 IPs (192.0.2.0/24) | example.com\n"
            "This repo is public and git history is permanent.",
            file=sys.stderr,
        )
        return 1

    print(f"lint_fixtures: {len(files)} file(s) clean")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))

#!/bin/bash
# Install the pinned scanners into .tools/. Used by CI; siem uses the same files.
# Semgrep: every wheel checked against a SHA-256 in requirements-semgrep.txt (--require-hashes).
# gitleaks: the release tarball checked against GITLEAKS_SHA256 before it's unpacked.
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
: "${GITLEAKS_VERSION:?}" "${GITLEAKS_SHA256:?}"
mkdir -p .tools
python3 -m venv .tools/venv
.tools/venv/bin/pip install --quiet --disable-pip-version-check --require-hashes --no-deps \
    -r "$HERE/requirements-semgrep.txt"
tarball="gitleaks_${GITLEAKS_VERSION}_linux_x64.tar.gz"
curl -sSfL -o ".tools/$tarball" \
    "https://github.com/gitleaks/gitleaks/releases/download/v${GITLEAKS_VERSION}/$tarball"
echo "${GITLEAKS_SHA256}  .tools/$tarball" | sha256sum -c --quiet
tar -xzf ".tools/$tarball" -C .tools gitleaks
rm ".tools/$tarball"
.tools/venv/bin/semgrep --version
.tools/gitleaks version

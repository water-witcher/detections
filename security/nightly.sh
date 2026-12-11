#!/bin/bash
# Nightly: Semgrep over every branch, gitleaks over the full history of all of them.
# Writes findings.jsonl (rows for logs.findings). Runs in GitHub Actions; see
# .github/workflows/security-scan.yml. Never fails the job: findings are data, not a gate.
set -uo pipefail
TARGET="$1"
# Absolute paths: the loop below runs Semgrep from inside each branch's worktree.
SG="$(realpath "$2")"; GITLEAKS="$(realpath "$3")"
[ -x "$SG" ] && [ -x "$GITLEAKS" ] || { echo "scanner missing: $SG $GITLEAKS"; exit 1; }
HERE="$(cd "$(dirname "$0")" && pwd)"
SCAN_ID="$(date -u +%Y%m%dT%H%M%SZ)-${GITHUB_RUN_ID:-local}"
WORK="$(mktemp -d)"
: > findings.jsonl

git for-each-ref --format='%(refname:short)' refs/remotes/origin | grep -v -E '^origin(/HEAD)?$' |
while IFS= read -r ref; do
  branch="${ref#origin/}"
  dir="$WORK/wt-$(printf '%s' "$branch" | sha256sum | cut -c1-12)"
  git worktree add --quiet --detach "$dir" "$ref" || continue
  (cd "$dir" && "$SG" scan --metrics=off --disable-version-check --quiet --json \
      --config p/default --config "$HERE/semgrep-rules" -o "$WORK/sg.json" . )
  rc=$?
  status=ok; { [ "$rc" -le 1 ] && [ -s "$WORK/sg.json" ]; } || status="failed (exit $rc)"
  python3 "$HERE/normalize.py" rows --target "$TARGET" --branch "$branch" --scan-id "$SCAN_ID" \
      --scanner semgrep --status "$status" --semgrep "$WORK/sg.json" >> findings.jsonl
  rm -f "$WORK/sg.json"
  git worktree remove --force "$dir"
done

"$GITLEAKS" git --log-opts="--all" --redact --no-banner --exit-code 0 \
    --report-format json --report-path "$WORK/gl.json" .
rc=$?
status=ok; { [ "$rc" -eq 0 ] && [ -f "$WORK/gl.json" ]; } || status="failed (exit $rc)"
python3 "$HERE/normalize.py" rows --target "$TARGET" --branch "(all history)" --scan-id "$SCAN_ID" \
    --scanner gitleaks --status "$status" --gitleaks "$WORK/gl.json" >> findings.jsonl
rm -rf "$WORK"
echo "$(grep -c '"kind": "finding"' findings.jsonl) findings across $(grep -c '"kind": "scan"' findings.jsonl) scans; $(grep -c 'SCAN FAILED' findings.jsonl) failed"

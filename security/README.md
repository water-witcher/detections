# Security scanning

Same scanners, pins and house rules as the private `detection-lab` repo, where they're
documented in full (`security/README.md` there). In short:

- **Every PR:** Semgrep on what the PR adds, gitleaks on its commits, and one advisory comment.
  Nothing blocks the merge.
- **Nightly:** Semgrep over every branch, gitleaks over all history. Results are uploaded as the
  artifact `security-findings-nightly`, which the lab's poller pulls into its Vulns tab.

This repo is public-facing and accepts PRs, so the workflow holds no secrets and uses
`pull_request`, never `pull_request_target`. A fork PR gets a read-only token, so it can't
comment, and its artifacts are ignored by the poller.

Keep `semgrep-rules/`, `normalize.py`, `nightly.sh`, `install-tools.sh` and
`requirements-semgrep.txt` identical to the copies in `detection-lab`.

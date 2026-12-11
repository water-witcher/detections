# detections

Detection content for a cloud-native detection lab. Rules are version-controlled here,
unit-tested in CI against synthetic telemetry, and reconciled into a live detection engine
by Flux.

Focus: **emerging threats** — cloud, identity, CI/CD, container, and AI/agent attack surface.

## Why three rule languages

Detection logic has different expressiveness requirements, and one rule format cannot cover
all of them.

| Tier | Language | Catches | Runs on |
|---|---|---|---|
| Portable | Sigma YAML | Single-event patterns, CVE coverage | rsigma |
| Analytical | SQL | Baselines, first-seen, rare-value, joins, windows | ClickHouse |
| Runtime | eBPF policies | Syscall, process, network, file at kernel level | Falco / Tetragon |

Sigma matches patterns on single events — no joins, no behavioral baselines. *"This identity
authenticated from a country not seen for it in 90 days"* is trivial in SQL and structurally
impossible in Sigma. Hence the tiers.

All three emit into one OCSF-normalized alerts table.

## Layout

    rules/sigma/emerging-threats/   CVE and campaign-specific coverage
    rules/sigma/cloud/              AWS, OCI, identity provider
    rules/sigma/ci-cd/              GitHub audit log, supply chain
    rules/sigma/container/          Kubernetes audit log
    rules/sigma/host/               Linux hosts: auditd, auth, process creation
    rules/sql/                      ClickHouse materialized views
    rules/ebpf/                     Falco / Tetragon policies
    tests/fixtures/                 Synthetic events every rule is tested against
    intel/                          Emerging-threats bot: weekly draft PRs from CISA KEV + SigmaHQ

## Testing

Every rule ships with fixtures — events it **must** fire on, and events it **must not**.
CI evaluates rules directly against those fixtures, so "will this rule actually fire?" is
answered on every pull request with no SIEM running.

## Fixtures are synthetic, always

Real telemetry carries account IDs, ARNs, tenancy OCIDs, home IPs, email addresses, and
occasionally tokens that got logged in a request parameter. None of it belongs in a public
repo, and git history is effectively permanent.

Fixtures use synthetic identifiers only:

| Field | Use |
|---|---|
| AWS account | `111111111111` |
| IP addresses | RFC5737 — `192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24` |
| Email | `example.com` |
| Hostnames | `example.com`, `example.internal` |

`tests/lint_fixtures.py` enforces this in CI and in a pre-commit hook. It blocks the merge,
not just warns.

## This repo holds no credentials

By design. CI does linting and rule evaluation only — neither needs access to anything.
Deployment is **pull-based**: the private infrastructure repo reconciles merged rules on an
interval. A public repo that accepts pull requests must never hold a token that can write
into a detection engine.

## Contributing

Pull requests welcome. CI runs on `pull_request` and requires approval for first-time
contributors.

## License

MIT

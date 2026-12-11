-- id: 8d4d277d-49b9-4ff5-92f1-7a96381a4a5b
-- title: SSH Login To The SIEM Host From An Unknown Source
-- level: high
-- tags: attack.initial-access, attack.t1078, attack.lateral-movement, attack.t1021.004
-- source: auditd
-- author: highdesertcoyote
-- date: 2026-12-11
--
-- Every SSH login on the SIEM host is root, so the account carries no signal. Where the login
-- came from does. A session opening from an address that is not on the allowlist fires.
--
-- Why SQL, not Sigma: it compares each login with an allowlist table, a join Sigma cannot express.
--
-- The allowlist (lab.ssh_source_allowlist) lives on the host, not in this public repo: it holds
-- real tailnet addresses. A new device of yours joins the tailnet -> add it there.
--
-- Contract for SQL rules (the runner relies on it):
--   * reads only rows that arrived in [{since}, {until}) by ingested_at, so each row is judged once
--   * returns: timestamp, summary, matched (JSON string), event (string)
--
-- False positives:
--   * a new device of yours before its address is allowlisted
--   * the Mac re-registered with Tailscale and given a new address

SELECT
    timestamp,
    concat(acct, ' ssh login from ', addr, ' (session ', toString(ses), ')') AS summary,
    toJSONString(map('addr', addr, 'acct', acct, 'session', toString(ses))) AS matched,
    raw AS event
FROM
(
    SELECT
        timestamp,
        ses,
        raw,
        extract(raw, 'addr=([0-9a-fA-F.:]+)')  AS addr,
        extract(raw, 'acct="([^"]+)"')         AS acct
    FROM logs.auditd
    WHERE ingested_at >= {since:DateTime64(3)} AND ingested_at < {until:DateTime64(3)}
      AND record_type = 'USER_START'
      AND position(raw, 'exe="/usr/lib/openssh/sshd-session"') > 0
      AND position(raw, ' res=success') > 0
)
-- addr='?' (local logins, cron, PAM paths with no peer) yields '' here and is not an SSH source.
WHERE addr != ''
  AND addr NOT IN (SELECT address FROM lab.ssh_source_allowlist)

-- id: 0f6b1d3e-7a52-4c1e-9a3b-5d2e8c4f7a10
-- title: Retired GitHub Login Seen Acting On The Lab's Repos
-- level: high
-- tags: attack.initial-access, attack.t1195.002, attack.resource-development, attack.t1585
-- source: github
-- author: wtrwtchr
-- date: 2026-12-11
--
-- The lab's GitHub account was renamed from highdesertcoyote to wtrwtchr on 2026-12-11.
-- GitHub releases an old username straight away, and rewrites past activity to the new name,
-- so after the rename the old login should never appear again. If it does, someone else
-- registered it: a stranger wearing a name that old links, docs and habits still trust.
--
-- Fires on any row from the GitHub poller (event, workflow run, member, collaborator) whose
-- actor is a retired login. Add a login to the list when an account is renamed.
--
-- Contract for SQL rules (the runner relies on it):
--   * reads only rows that arrived in [{since}, {until}) by ingested_at
--   * returns: timestamp, summary, matched (JSON string), event (string)
--
-- False positives: none expected. GitHub shows past activity under the new name.

SELECT
    timestamp,
    concat('retired login ', actor, ' seen: ', kind, ' ', action, ' on ', repo) AS summary,
    toJSONString(map('actor', actor, 'kind', kind, 'action', action, 'repo', repo, 'id', id)) AS matched,
    detail AS event
FROM logs.github
WHERE ingested_at >= {since:DateTime64(3)} AND ingested_at < {until:DateTime64(3)}
  AND lower(actor) IN ('highdesertcoyote')
LIMIT 1 BY kind, repo, id

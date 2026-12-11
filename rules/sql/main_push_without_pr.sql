-- id: b91d1720-24cc-48fc-a120-74b8424d6042
-- title: Commit Landed On main Without A Merged Pull Request
-- level: high
-- tags: attack.persistence, attack.t1195.002, attack.defense-evasion, attack.t1562
-- source: github
-- author: highdesertcoyote
-- date: 2026-12-11
--
-- Every change to the lab's repos is meant to land through a PR that the owner merges. GitHub
-- Free can't enforce that on a private repo, so this is the tripwire instead of the gate: it
-- fires after the fact, on any push to the default branch that didn't come from a merged PR.
--
-- The GitHub poller judges each push to the default branch and writes the verdict in `state`:
--   via-pr    the new head is a merged PR's merge commit, and history only moved forward
--   direct    no merged PR has that commit: pushed straight to main, by a person or a token
--   forced    the new head doesn't descend from the old one: history was rewritten
--   unknown   GitHub didn't answer; judged again on the next poll
-- This rule fires on direct and forced.
--
-- Why SQL, not Sigma: the poller re-reads GitHub's recent events every run, so the same push
-- arrives many times. The rule skips any push it has already alerted on, which needs a lookup
-- in logs.alerts. Because of that, an `unknown` push is simply judged again later.
--
-- Contract for SQL rules (the runner relies on it):
--   * reads only rows that arrived in [{since}, {until}) by ingested_at
--   * returns: timestamp, summary, matched (JSON string), event (string)
--
-- False positives:
--   * the owner pushing a quick fix straight to main (still worth knowing: it skipped review)
--   * the very first commit of a new repo

SELECT
    timestamp,
    concat(actor, ' pushed to ', repo, '/main without a merged PR (', state, ', ',
           substring(JSONExtractString(detail, 'head'), 1, 7), ')') AS summary,
    toJSONString(map('repo', repo, 'actor', actor, 'verdict', state, 'event_id', id,
                     'head', JSONExtractString(detail, 'head'),
                     'before', JSONExtractString(detail, 'before'))) AS matched,
    detail AS event
FROM logs.github
WHERE ingested_at >= {since:DateTime64(3)} AND ingested_at < {until:DateTime64(3)}
  AND kind = 'event'
  AND action = 'Push'
  AND state IN ('direct', 'forced')
  AND id NOT IN (
      SELECT JSONExtractString(matched, 'event_id') FROM logs.alerts
      WHERE rule_id = 'b91d1720-24cc-48fc-a120-74b8424d6042')
LIMIT 1 BY repo, id

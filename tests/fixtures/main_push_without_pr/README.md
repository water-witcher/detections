# Fixtures: main_push_without_pr

Rows of `logs.github` as the GitHub poller writes them, one JSON object per line. All synthetic:
`example-repo`, `example-user`, placeholder commit hashes.

| File | Expect | What it is |
|---|---|---|
| `fires/direct_push.jsonl` | fire | A push to main whose head no merged PR produced |
| `fires/force_push.jsonl` | fire | A push to main that rewrote history |
| `fires/same_push_seen_twice.jsonl` | fire | One push read by two polls: still one alert (`LIMIT 1 BY`) |
| `quiet/pr_merge.jsonl` | quiet | The normal path: merging a PR |
| `quiet/feature_branch.jsonl` | quiet | Pushing a feature branch: not judged |
| `quiet/github_did_not_answer.jsonl` | quiet | Verdict `unknown`: judged again next poll |
| `quiet/pr_merged_event.jsonl` | quiet | The PR-merged event itself, not a push |

Skipping pushes already alerted on (the `logs.alerts` lookup) is checked on the lab host, not
here: the test schema's `logs.alerts` is always empty.

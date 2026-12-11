# Fixtures: retired_github_login_seen

Rows of `logs.github`, one JSON object per line. Synthetic: `example-repo`, a placeholder id.
`highdesertcoyote` is the retired login itself, which is the point of the rule.

| File | Expect | What it is |
|---|---|---|
| `fires/squatter_forks_repo.jsonl` | fire | The retired login forks a repo |
| `fires/squatter_opens_pr_mixed_case.jsonl` | fire | Same login in different case (GitHub logins are case-insensitive) |
| `quiet/renamed_owner.jsonl` | quiet | The owner under the new name |
| `quiet/actions_bot.jsonl` | quiet | GitHub Actions |
| `quiet/poll_row.jsonl` | quiet | The poller's own status row: no actor |

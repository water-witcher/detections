# Emerging-threats bot

Every Monday at 06:17 UTC this bot reads two public feeds and turns what's relevant into
**draft** pull requests, one rule each, for you to review and merge.

| Feed | What it is | What the bot does with it |
|---|---|---|
| [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) | Vulnerabilities known to be exploited in the wild | Keeps the entries that touch your stack. A Sigma rule for one of those CVEs goes to the front of the queue |
| [SigmaHQ](https://github.com/SigmaHQ/sigma) | The community's open Sigma rules | Takes rules added or changed in the window whose logs the lab collects |

## What a draft PR contains

- The rule, unchanged, with a header naming its SigmaHQ source and licence.
- Fixtures in the repo's normal layout: a `fires/` event it must match and a `quiet/` event it
  must not. Generated from the rule's own logic, then confirmed with rsigma before the PR
  opens. When the bot can't generate them (regex modifiers, for example), the PR says so.
- Why it was picked (KEV entry or new rule), and whether it **fires once merged**. That's yes
  only when its log source already reaches rsigma.
- A checklist for you.

PRs the bot opens don't start CI by themselves (GitHub's rule for bot tokens). Clicking
**Ready for review** starts the full CI.

The bot never proposes a rule twice. Closing a draft without merging is how you say no.

## The weekly summary

Each run's summary is on its Actions page. It lists the drafts opened, plus **KEV entries
that touch your stack but have no Sigma rule**. Those are the gaps to cover by hand, or with a
compensating control if you can't patch: the start of the emerging-risks feed on the roadmap.

Runs also land in ClickHouse through the GitHub poller (`logs.github`, kind `workflow_run`).

## Tuning

Everything you'd change is in [`intel-params.yaml`](intel-params.yaml):

| Setting | Default | Change it when |
|---|---|---|
| `kev.keywords` | Linux, k8s, GitHub, OpenSSH, sudo, the lab's own tools | You run something new |
| `kev.exclude_vendors` | microsoft | The Entra/Azure tenant exists |
| `sigma.min_level` | medium | Drafts are too many (raise) or too few (lower) |
| `sigma.logsources[].live` | only k8s audit is `true` | You wire a source into rsigma |
| `max_drafts_per_run` | 5 | You want more or fewer PRs a week |

## Safety

- Fetched content is data: YAML through `safe_load`, JSON through `json.loads`. Nothing
  fetched is executed or passed through a shell.
- Branch and file names made from rule content are reduced to `[a-z0-9_]`, and the rule id
  must be a UUID. Text going into PR bodies has HTML and markdown links defused.
- The workflow pins every action by SHA and rsigma by hash. The write token exists only in the
  scheduled job on `main`. Pull requests get a read-only dry run.
- The bot can push `intel/*` branches and open drafts. It can't merge.

## Licence

SigmaHQ rules are under the [Detection Rule License 1.1](https://github.com/SigmaHQ/Detection-Rule-License),
which requires attribution. Imported rules keep their original `author` field and a source
link in the header.

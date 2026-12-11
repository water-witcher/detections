#!/usr/bin/env python3
"""Emerging-threats bot: turn new public threat intel into draft rule pull requests.

Each run:
  1. Reads CISA KEV (known exploited vulnerabilities) and keeps entries that match the
     keywords in intel-params.yaml.
  2. Clones SigmaHQ and finds rules added or changed within the lookback window, plus any
     rule tagged with a CVE from step 1.
  3. Keeps rules whose logsource the lab collects, at or above the minimum level.
  4. For each one (up to max_drafts_per_run): copies the rule in with its source and licence
     noted, generates a fires/ and a quiet/ fixture, proves them with rsigma, and opens a
     DRAFT pull request. You review and merge.
  5. Writes a run summary (intel-run.json, and the Actions job summary).

Everything fetched is untrusted data. YAML is read with safe_load, JSON with json.loads,
nothing fetched is ever executed or put in a shell, and values that become branch names or
file names are reduced to a safe character set first.

Usage:
    python3 intel/intel_bot.py --rsigma PATH [--dry-run] [--out DIR]

--dry-run does everything except git and GitHub: drafts are written under --out instead.
"""

from __future__ import annotations

import argparse
import datetime as dt
import fnmatch
import json
import os
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile
import urllib.request

import yaml

ROOT = pathlib.Path(__file__).resolve().parent.parent
PARAMS = ROOT / "intel" / "intel-params.yaml"
RULES = ROOT / "rules" / "sigma"
FIXTURES = ROOT / "tests" / "fixtures"

KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
SIGMA_REPO = "https://github.com/SigmaHQ/sigma.git"
SIGMA_BLOB = "https://github.com/SigmaHQ/sigma/blob/{sha}/{path}"
MAX_FEED_BYTES = 30 * 1024 * 1024

LEVELS = ["informational", "low", "medium", "high", "critical"]
UUID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,7}$")
BENIGN = "lab-benign-value"


# ---------------------------------------------------------------- small helpers

def log(msg: str) -> None:
    print(msg, flush=True)


def run(cmd: list[str], cwd: pathlib.Path | None = None, check: bool = True) -> str:
    """Run a command with a fixed argument list (never a shell) and return stdout."""
    proc = subprocess.run(cmd, cwd=cwd, capture_output=True, text=True)
    if check and proc.returncode != 0:
        raise RuntimeError(f"{cmd[0]} {cmd[1] if len(cmd) > 1 else ''} failed: {proc.stderr.strip()[:500]}")
    return proc.stdout


def safe_name(text: str, limit: int = 80) -> str:
    """Reduce fetched text to [a-z0-9_] for use in file and branch names."""
    s = re.sub(r"[^a-z0-9]+", "_", text.lower()).strip("_")
    return s[:limit] or "rule"


def plain(text, limit: int = 300) -> str:
    """Fetched text for a PR body: one line, printable, bounded, no markdown links or HTML."""
    s = re.sub(r"[\x00-\x1f\x7f]+", " ", str(text or "")).strip()
    s = s.replace("<", "‹").replace(">", "›").replace("[", "(").replace("]", ")")
    return s[:limit]


def fetch(url: str) -> bytes:
    req = urllib.request.Request(url, headers={"User-Agent": "detection-lab-intel-bot"})
    with urllib.request.urlopen(req, timeout=60) as r:  # noqa: S310 - fixed https URL
        data = r.read(MAX_FEED_BYTES + 1)
    if len(data) > MAX_FEED_BYTES:
        raise RuntimeError(f"{url} is larger than {MAX_FEED_BYTES} bytes, refusing")
    return data


# ---------------------------------------------------------------- CISA KEV

def kev_relevant(params: dict, now: dt.datetime) -> list[dict]:
    cfg = params.get("kev", {})
    since = (now - dt.timedelta(days=int(cfg.get("lookback_days", 45)))).date()
    words = [w.lower() for w in cfg.get("keywords", [])]
    excluded = {v.lower() for v in cfg.get("exclude_vendors", [])}
    pattern = re.compile(r"\b(" + "|".join(map(re.escape, words)) + r")\b", re.I) if words else None

    doc = json.loads(fetch(KEV_URL))
    out = []
    for v in doc.get("vulnerabilities", []) if isinstance(doc, dict) else []:
        if not isinstance(v, dict):
            continue
        cve = str(v.get("cveID", ""))
        if not CVE_RE.match(cve):
            continue
        try:
            added = dt.date.fromisoformat(str(v.get("dateAdded", "")))
        except ValueError:
            continue
        vendor, product = str(v.get("vendorProject", "")), str(v.get("product", ""))
        if added < since or vendor.lower() in excluded:
            continue
        hay = " ".join([vendor, product, str(v.get("vulnerabilityName", "")), str(v.get("shortDescription", ""))])
        if pattern and not pattern.search(hay):
            continue
        out.append({"cve": cve, "vendor": plain(vendor, 80), "product": plain(product, 80),
                    "name": plain(v.get("vulnerabilityName"), 160), "added": added.isoformat(),
                    "ransomware": str(v.get("knownRansomwareCampaignUse", "")).lower() == "known"})
    return sorted(out, key=lambda k: k["added"], reverse=True)


# ---------------------------------------------------------------- SigmaHQ

def clone_sigma(dest: pathlib.Path, since: dt.date) -> tuple[pathlib.Path, str, bool]:
    """Clone SigmaHQ with history back to `since`. Returns (path, head sha, has_history)."""
    repo = dest / "sigma"
    proc = subprocess.run(["git", "clone", "--quiet", "--filter=blob:none",
                           f"--shallow-since={since.isoformat()}", SIGMA_REPO, str(repo)],
                          capture_output=True, text=True)
    history = proc.returncode == 0
    if not history:  # no commits in the window: take the latest tree only
        shutil.rmtree(repo, ignore_errors=True)
        run(["git", "clone", "--quiet", "--depth=1", SIGMA_REPO, str(repo)])
    sha = run(["git", "rev-parse", "HEAD"], cwd=repo).strip()
    return repo, sha, history


def recent_paths(repo: pathlib.Path, since: dt.date, folders: list[str]) -> set[str]:
    out = run(["git", "log", f"--since={since.isoformat()}", "--diff-filter=AM", "--name-only",
               "--format=", "--", *folders], cwd=repo)
    return {p for p in out.splitlines() if p.endswith(".yml")}


def load_rule(path: pathlib.Path) -> dict | None:
    try:
        text = path.read_text(encoding="utf-8")
        rule = yaml.safe_load(text)
    except (OSError, UnicodeDecodeError, yaml.YAMLError):
        return None
    if not isinstance(rule, dict):
        return None
    if not UUID_RE.match(str(rule.get("id", ""))) or not isinstance(rule.get("detection"), dict):
        return None
    if not isinstance(rule.get("logsource"), dict):
        return None
    rule["_text"] = text
    return rule


def cves_of(rule: dict) -> set[str]:
    out = set()
    for t in rule.get("tags") or []:
        m = re.match(r"^cve\.(\d{4}-\d{4,7})$", str(t).lower())
        if m:
            out.add("CVE-" + m.group(1))
    return out


def logsource_entry(rule: dict, params: dict) -> dict | None:
    """The intel-params logsource entry this rule's logsource matches, if any."""
    ls = {str(k).lower(): str(v).lower() for k, v in rule["logsource"].items()}
    for entry in params.get("sigma", {}).get("logsources", []):
        want = {str(k).lower(): str(v).lower() for k, v in entry.get("match", {}).items()}
        if want and all(ls.get(k) == v for k, v in want.items()):
            return entry
    return None


def unsupported(rule: dict) -> str | None:
    """A reason this rule can't be imported as a single-event Sigma rule, or None."""
    det = rule["detection"]
    cond = det.get("condition")
    if isinstance(cond, list):
        if len(cond) != 1:
            return "several conditions"
        cond = cond[0]
    if not isinstance(cond, str) or "|" in cond:
        return "aggregation or correlation condition"
    if "timeframe" in det or rule.get("correlation"):
        return "correlation rule"
    return None


# ---------------------------------------------------------------- fixture generation

def selection_names(cond: str, names: list[str]) -> set[str]:
    """Selections the condition needs to be TRUE (those not under a `not`)."""
    toks = re.findall(r"\(|\)|[^\s()]+", cond)
    positive: set[str] = set()
    stack, pending_not, i = [False], False, 0
    while i < len(toks):
        t = toks[i].lower()
        if t == "not":
            pending_not = not pending_not
            i += 1
            continue
        if t == "(":
            stack.append(stack[-1] ^ pending_not)
            pending_not = False
            i += 1
            continue
        if t == ")":
            if len(stack) > 1:
                stack.pop()
            i += 1
            continue
        if t in ("and", "or"):
            i += 1
            continue
        if t in ("1", "all", "any") and i + 2 < len(toks) and toks[i + 1].lower() == "of":
            target, i = toks[i + 2], i + 3
        else:
            target, i = toks[i], i + 1
        negated = stack[-1] ^ pending_not
        pending_not = False
        if target.lower() == "them":
            matched = list(names)
        else:
            matched = [n for n in names if fnmatch.fnmatchcase(n, target)]
        if not negated:
            positive.update(matched)
    return positive


def _example(value, mods: list[str]):
    """A concrete value that satisfies one Sigma value under the given modifiers, or raises."""
    hard = {"re", "base64", "base64offset", "windash", "utf16", "utf16le", "utf16be", "wide", "expand", "fieldref"}
    if hard & set(mods):
        raise ValueError(f"modifier {sorted(hard & set(mods))[0]} not generated")
    if "exists" in mods:
        return "present" if value else None
    if value is None:
        return None
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        if "gt" in mods:
            return value + 1
        if "lt" in mods:
            return value - 1
        return value
    if "cidr" in mods:
        net = str(value).split("/")[0]
        return net
    s = str(value).replace("*", "x").replace("?", "x").replace("\\", "\\")
    if "contains" in mods:
        return f"x{s}x"
    if "startswith" in mods:
        return f"{s}x"
    if "endswith" in mods:
        return f"x{s}"
    return s


def satisfy(sel, variant: int) -> dict:
    """Flat {field: value} that satisfies one selection. `variant` picks among alternatives."""
    if isinstance(sel, list):
        if all(isinstance(x, dict) for x in sel) and sel:
            return satisfy(sel[variant % len(sel)], variant // len(sel))
        if all(isinstance(x, (str, int)) for x in sel) and sel:   # keyword search
            return {"message": f"x {sel[variant % len(sel)]} x"}
        raise ValueError("unsupported selection list")
    if not isinstance(sel, dict):
        raise ValueError("unsupported selection")
    out = {}
    for key, value in sel.items():
        field, *mods = str(key).split("|")
        mods = [m.lower() for m in mods]
        if not field:
            raise ValueError("keyword selection with modifiers")
        values = value if isinstance(value, list) else [value]
        if not values:
            raise ValueError("empty value list")
        if "all" in mods:
            if "contains" in mods:
                out[field] = "x " + " x ".join(str(v).replace("*", "x") for v in values) + " x"
            elif len(values) == 1:
                out[field] = _example(values[0], mods)
            else:
                raise ValueError("|all without |contains")
            continue
        ex = _example(values[variant % len(values)], mods)
        if ex is None and "exists" in mods:
            continue          # the field must be absent: leave it out
        out[field] = ex
    return out


def nest(flat: dict) -> dict:
    """{'a.b': 1} -> {'a': {'b': 1}}. Sigma field paths address nested JSON."""
    out: dict = {}
    for path, value in flat.items():
        node = out
        parts = path.split(".")
        for p in parts[:-1]:
            nxt = node.get(p)
            if not isinstance(nxt, dict):
                nxt = node[p] = {}
            node = nxt
        node[parts[-1]] = value
    return out


def make_events(rule: dict, variant: int) -> tuple[dict, dict]:
    det = rule["detection"]
    cond = det["condition"][0] if isinstance(det["condition"], list) else det["condition"]
    names = [n for n in det if n not in ("condition", "timeframe")]
    positive = sorted(selection_names(cond, names))
    if not positive:
        raise ValueError("no positive selection in the condition")
    flat: dict = {}
    for name in positive:
        flat.update(satisfy(det[name], variant))
    fires = nest(flat)
    quiet_flat = {}
    for k, v in flat.items():
        quiet_flat[k] = (not v) if isinstance(v, bool) else (0 if isinstance(v, (int, float)) else BENIGN)
    return fires, nest(quiet_flat)


def rsigma_hits(rsigma: str, rule_file: pathlib.Path, events: pathlib.Path, rid: str) -> int:
    proc = subprocess.run([rsigma, "engine", "eval", "-r", str(rule_file), "-e", f"@{events}"],
                          capture_output=True, text=True)
    if proc.returncode not in (0, 1):
        raise RuntimeError(f"rsigma exited {proc.returncode}: {proc.stderr.strip()[:300]}")
    hits = 0
    for line in proc.stdout.splitlines():
        line = line.strip()
        if line.startswith("{"):
            try:
                hits += json.loads(line).get("rule_id") == rid
            except json.JSONDecodeError:
                pass
    return hits


def proven_fixtures(rule: dict, rule_file: pathlib.Path, rsigma: str) -> tuple[dict, dict] | str:
    """Generated (fires, quiet) events that rsigma confirms, or the reason it couldn't."""
    reason = "no variant worked"
    with tempfile.TemporaryDirectory() as tmp:
        for variant in range(6):
            try:
                fires, quiet = make_events(rule, variant)
            except ValueError as e:
                return f"can't generate events: {e}"
            f = pathlib.Path(tmp) / "fires.jsonl"
            q = pathlib.Path(tmp) / "quiet.jsonl"
            f.write_text(json.dumps(fires) + "\n")
            q.write_text(json.dumps(quiet) + "\n")
            try:
                if rsigma_hits(rsigma, rule_file, f, rule["id"]) != 1:
                    reason = "generated event did not fire"
                    continue
                if rsigma_hits(rsigma, rule_file, q, rule["id"]) != 0:
                    reason = "near-miss event still fired"
                    continue
            except RuntimeError as e:
                return f"rsigma could not evaluate the rule: {e}"
            return fires, quiet
    return reason


def fixtures_synthetic(folder: pathlib.Path) -> bool:
    proc = subprocess.run([sys.executable, str(ROOT / "tests" / "lint_fixtures.py"), str(folder)],
                          capture_output=True, text=True)
    return proc.returncode == 0


# ---------------------------------------------------------------- drafting

def existing_ids() -> set[str]:
    ids = set()
    for f in RULES.rglob("*.yml"):
        for line in f.read_text().splitlines():
            if line.startswith("id:"):
                ids.add(line.split(":", 1)[1].strip())
    return ids


def proposed_ids(dry_run: bool) -> set[str]:
    """Rule ids already proposed in any intel/ pull request, open or closed. Closed means you
    said no: the bot never asks twice."""
    if dry_run:
        return set()
    out = run(["gh", "pr", "list", "--state", "all", "--limit", "500", "--json", "headRefName",
               "--jq", ".[].headRefName"])
    return {b.split("/", 1)[1][:36] for b in out.split() if b.startswith("intel/")}


def write_draft(c: dict, sha: str, base: pathlib.Path) -> tuple[pathlib.Path, pathlib.Path]:
    rule, entry = c["rule"], c["entry"]
    stem = "intel_" + safe_name(pathlib.Path(c["path"]).stem)
    area = "emerging-threats" if c["kev"] or c["path"].startswith("rules-emerging-threats/") else entry["area"]
    rule_file = base / "rules" / "sigma" / area / f"{stem}.yml"
    rule_file.parent.mkdir(parents=True, exist_ok=True)
    header = (f"# Imported by the emerging-threats bot from SigmaHQ, under the Detection Rule License 1.1.\n"
              f"# Original author(s) are kept in the author field below.\n"
              f"# Source: {SIGMA_BLOB.format(sha=sha, path=c['path'])}\n")
    rule_file.write_text(header + rule["_text"].rstrip() + "\n")
    return rule_file, base / "tests" / "fixtures" / stem


def fixture_files(folder: pathlib.Path, fires: dict, quiet: dict, rule: dict) -> None:
    (folder / "fires").mkdir(parents=True, exist_ok=True)
    (folder / "quiet").mkdir(parents=True, exist_ok=True)
    (folder / "fires" / "generated.jsonl").write_text(json.dumps(fires) + "\n")
    (folder / "quiet" / "generated_near_miss.jsonl").write_text(json.dumps(quiet) + "\n")
    (folder / "README.md").write_text(
        f"# Fixtures: {folder.name}\n\n"
        "Generated by the emerging-threats bot from the rule's own detection logic, then\n"
        "confirmed with rsigma. They prove the rule's logic, not that it catches the real attack.\n\n"
        "| File | Expect | What it is |\n|---|---|---|\n"
        "| `fires/generated.jsonl` | fire | The smallest event that satisfies every selection the condition needs |\n"
        "| `quiet/generated_near_miss.jsonl` | quiet | The same fields with harmless values |\n\n"
        "Before merging, add a quiet/ case from real benign activity in the lab, so the rule's\n"
        "false positives are tested too.\n")


def pr_body(c: dict, sha: str, fixtures: str, kev_by_cve: dict) -> str:
    rule, entry = c["rule"], c["entry"]
    src = SIGMA_BLOB.format(sha=sha, path=c["path"])
    lines = [
        "Opened as a draft by the emerging-threats bot. Nothing here is live until you merge.",
        "",
        f"**{plain(rule.get('title'), 150)}** · level `{plain(rule.get('level'), 20)}` · status `{plain(rule.get('status'), 20)}`",
        "",
        f"> {plain(rule.get('description'), 500)}",
        "",
        "## Why the bot picked it",
        "",
    ]
    if c["kev"]:
        for cve in sorted(c["kev"]):
            k = kev_by_cve[cve]
            lines.append(f"- **{cve}** is on CISA KEV (added {k['added']}): {k['vendor']} {k['product']}, {k['name']}"
                         + (" · used in ransomware campaigns" if k["ransomware"] else ""))
    else:
        lines.append(f"- New or changed in SigmaHQ within the last {c['lookback']} days.")
    lines.append(f"- Its logsource ({', '.join(f'{k}: {plain(v, 40)}' for k, v in rule['logsource'].items())}) "
                 f"matches `{entry['table']}`, which the lab collects.")
    lines += ["", "## Will it fire once merged?", ""]
    if entry.get("live"):
        lines.append(f"Yes. `{entry['table']}` already reaches rsigma.")
    else:
        lines.append(f"**Not yet.** `{entry['table']}` is collected but doesn't reach rsigma with Sigma's field names. "
                     "Merging adds tested coverage; wiring that source into rsigma makes it fire. "
                     "Flip `live` in `intel/intel-params.yaml` when that's done.")
    lines += ["", "## Tests", ""]
    lines.append(fixtures)
    lines += [
        "",
        "## Before you merge",
        "",
        "- [ ] Read the detection logic and false positives. It's community content, not ours.",
        "- [ ] Add a quiet/ fixture from real benign activity in the lab.",
        "- [ ] Click **Ready for review**. That runs the full CI (PRs the bot opens don't trigger CI on their own).",
        "",
        "## Source",
        "",
        f"SigmaHQ, {src}",
        "Licence: Detection Rule License 1.1. The original author field is kept, and the source is noted at the top of the rule.",
    ]
    return "\n".join(lines) + "\n"


def open_pr(c: dict, sha: str, kev_by_cve: dict, rsigma: str) -> dict:
    rid = c["rule"]["id"]
    branch = f"intel/{rid}"
    run(["git", "checkout", "--quiet", "-B", branch, "origin/main"], cwd=ROOT)
    rule_file, folder = write_draft(c, sha, ROOT)
    result = proven_fixtures(c["rule"], rule_file, rsigma)
    if isinstance(result, tuple):
        fixture_files(folder, *result, c["rule"])
        if fixtures_synthetic(folder):
            fixtures = "Generated fires/ and quiet/ fixtures, confirmed with rsigma: the rule fires on one and stays quiet on the other."
        else:
            shutil.rmtree(folder)
            fixtures = ("**Needs fixtures by hand.** The generated events carried values the synthetic-data lint "
                        "rejects (a real-looking IP, email or account). CI fails until fixtures are added.")
    else:
        fixtures = f"**Needs fixtures by hand.** The bot couldn't generate them: {result}. CI fails until they're added."
    run(["git", "add", "--", str(rule_file), str(folder)] if folder.exists() else ["git", "add", "--", str(rule_file)], cwd=ROOT)
    title = plain(c["rule"].get("title"), 90)
    run(["git", "commit", "--quiet", "-m", f"intel: draft {title}"], cwd=ROOT)
    run(["git", "push", "--quiet", "--force", "origin", branch], cwd=ROOT)
    with tempfile.NamedTemporaryFile("w", suffix=".md", delete=False) as fh:
        fh.write(pr_body(c, sha, fixtures, kev_by_cve))
        body = fh.name
    url = run(["gh", "pr", "create", "--draft", "--base", "main", "--head", branch,
               "--title", f"intel: {title}", "--body-file", body]).strip()
    os.unlink(body)
    run(["git", "checkout", "--quiet", "main"], cwd=ROOT)
    return {"rule_id": rid, "title": title, "url": url, "fixtures": "generated" if "Generated" in fixtures else "by hand"}


def dry_draft(c: dict, sha: str, out: pathlib.Path, kev_by_cve: dict, rsigma: str) -> dict:
    rule_file, folder = write_draft(c, sha, out)
    result = proven_fixtures(c["rule"], rule_file, rsigma)
    if isinstance(result, tuple):
        fixture_files(folder, *result, c["rule"])
        fixtures = "Generated fires/ and quiet/ fixtures, confirmed with rsigma."
        if not fixtures_synthetic(folder):
            fixtures = "Generated, but the synthetic-data lint rejects them: needs fixtures by hand."
    else:
        fixtures = f"Needs fixtures by hand: {result}."
    (out / f"PR-{safe_name(c['rule']['id'])}.md").write_text(pr_body(c, sha, fixtures, kev_by_cve))
    return {"rule_id": c["rule"]["id"], "title": plain(c["rule"].get("title"), 90),
            "url": "", "fixtures": "generated" if fixtures.startswith("Generated fires") else "by hand"}


# ---------------------------------------------------------------- main

def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--rsigma", default="rsigma")
    ap.add_argument("--dry-run", action="store_true")
    ap.add_argument("--out", default="intel-out")
    args = ap.parse_args()

    params = yaml.safe_load(PARAMS.read_text())
    now = dt.datetime.now(dt.timezone.utc)
    lookback = int(params.get("lookback_days", 14))
    since = (now - dt.timedelta(days=lookback)).date()
    sig = params.get("sigma", {})
    min_level = LEVELS.index(str(sig.get("min_level", "medium")).lower())
    statuses = {str(s).lower() for s in sig.get("status", ["test", "stable"])}
    folders = [f for f in sig.get("folders", ["rules"]) if re.match(r"^[A-Za-z0-9_\-]+$", f)]
    out = pathlib.Path(args.out).resolve()
    out.mkdir(parents=True, exist_ok=True)

    summary: dict = {"started": now.isoformat(), "lookback_days": lookback, "dry_run": args.dry_run,
                     "kev_relevant": [], "candidates": 0, "drafts": [], "skipped": {}, "errors": []}

    def skip(reason: str) -> None:
        summary["skipped"][reason] = summary["skipped"].get(reason, 0) + 1

    try:
        kev = kev_relevant(params, now)
    except Exception as e:  # noqa: BLE001 - a feed outage must not stop the Sigma half
        kev = []
        summary["errors"].append(f"CISA KEV: {plain(e, 200)}")
    kev_by_cve = {k["cve"]: k for k in kev}

    with tempfile.TemporaryDirectory() as tmp:
        repo, sha, history = clone_sigma(pathlib.Path(tmp), since)
        summary["sigma_commit"] = sha
        recent = recent_paths(repo, since, folders) if history else set()
        have, asked = existing_ids(), proposed_ids(args.dry_run)

        candidates, covered = [], set()
        for folder in folders:
            for f in sorted((repo / folder).rglob("*.yml")):
                rel = f.relative_to(repo).as_posix()
                rule = load_rule(f)
                if rule is None:
                    continue
                kev_hits = cves_of(rule) & set(kev_by_cve)
                if rel not in recent and not kev_hits:
                    continue
                covered |= kev_hits
                if rule["id"] in have or rule["id"] in asked:
                    skip("already in the repo or proposed before")
                    continue
                if str(rule.get("status", "")).lower() not in statuses:
                    skip("status not wanted")
                    continue
                level = str(rule.get("level", "")).lower()
                if level not in LEVELS or LEVELS.index(level) < min_level:
                    skip("below min_level")
                    continue
                entry = logsource_entry(rule, params)
                if entry is None:
                    skip("logsource the lab doesn't collect")
                    continue
                why = unsupported(rule)
                if why:
                    skip(why)
                    continue
                candidates.append({"rule": rule, "path": rel, "entry": entry, "kev": kev_hits,
                                   "lookback": lookback})

        # KEV-linked first, then live sources, then severity.
        candidates.sort(key=lambda c: (not c["kev"], not c["entry"].get("live"),
                                       -LEVELS.index(str(c["rule"].get("level")).lower())))
        summary["candidates"] = len(candidates)
        summary["kev_relevant"] = [{**k, "sigma_rule": k["cve"] in covered} for k in kev]

        for c in candidates[: int(params.get("max_drafts_per_run", 5))]:
            try:
                if args.dry_run:
                    summary["drafts"].append(dry_draft(c, sha, out, kev_by_cve, args.rsigma))
                else:
                    summary["drafts"].append(open_pr(c, sha, kev_by_cve, args.rsigma))
            except Exception as e:  # noqa: BLE001 - one bad rule must not stop the rest
                summary["errors"].append(f"{c['rule']['id']}: {plain(e, 300)}")
                if not args.dry_run:
                    run(["git", "checkout", "--quiet", "--force", "main"], cwd=ROOT, check=False)

    summary["finished"] = dt.datetime.now(dt.timezone.utc).isoformat()
    (out / "intel-run.json").write_text(json.dumps(summary, indent=2) + "\n")
    report = render_summary(summary)
    (out / "summary.md").write_text(report)
    if os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a") as fh:
            fh.write(report)
    log(report)
    return 1 if summary["errors"] and not summary["drafts"] else 0


def render_summary(s: dict) -> str:
    lines = ["# Emerging-threats bot run", "",
             f"Looked back {s['lookback_days']} days. SigmaHQ at `{s.get('sigma_commit', '?')[:12]}`."
             + (" Dry run: no pull requests opened." if s["dry_run"] else ""), "",
             f"## Drafts ({len(s['drafts'])} of {s['candidates']} candidates)", ""]
    for d in s["drafts"]:
        lines.append(f"- {d['title']} · fixtures {d['fixtures']}" + (f" · {d['url']}" if d["url"] else ""))
    if not s["drafts"]:
        lines.append("- None this run.")
    lines += ["", "## KEV entries that touch your stack", ""]
    for k in s["kev_relevant"]:
        lines.append(f"- {k['cve']} · {k['vendor']} {k['product']} · added {k['added']} · "
                     + ("SigmaHQ has a rule" if k["sigma_rule"] else "**no Sigma rule: a gap to cover by hand or with a compensating control**"))
    if not s["kev_relevant"]:
        lines.append("- None in the window.")
    if s["skipped"]:
        lines += ["", "## Skipped", ""] + [f"- {n} × {r}" for r, n in sorted(s["skipped"].items(), key=lambda x: -x[1])]
    if s["errors"]:
        lines += ["", "## Errors", ""] + [f"- {e}" for e in s["errors"]]
    return "\n".join(lines) + "\n"


if __name__ == "__main__":
    sys.exit(main())

#!/usr/bin/env python3
"""GOOSECOIN repo health: is too much going on, is the flow being followed, do the numbers add up?

Read-only. Usage: python health.py owner/repo [--ops owner/goosecoin-ops] [--json]
Talks to GitHub only through its REST API (GraphQL, and so `gh pr list`, is blocked in cloud sessions):
`gh api` when gh works, else plain HTTPS with GH_TOKEN / GITHUB_TOKEN if set (unauthenticated works for public
repos, 60 calls an hour). Set HEALTH_NO_GH=1 to skip gh.
Exit code 3: GitHub could not be read, nothing was checked.
Exit code: 0 green, 1 yellow (warnings), 2 red (stop items).
Thresholds live in thresholds.json next to this file: WARN at the first number, STOP at the second.
"""
import base64, datetime as dt, json, os, re, subprocess, sys, urllib.error, urllib.request
from collections import Counter

HERE = os.path.dirname(os.path.abspath(__file__))
TH = json.load(open(os.path.join(HERE, "thresholds.json"), encoding="utf-8"))
NOW = dt.datetime.now(dt.timezone.utc)
BRANCH_OK = re.compile(r"^(main|(feat|fix|docs|test|ci|chore|refactor)/\d+-[a-z0-9-]+|release/.+)$")
VER = re.compile(r"\b(\d+\.\d+\.\d+)\b")
findings = []  # (level, group, text)


CLOSES = re.compile(r"\b(?:close[sd]?|fix(?:e[sd])?|resolve[sd]?)\s*:?\s+((?:#\d+(?:\s*,\s*|\s+and\s+|\s+)?)+)", re.I)
_use_gh = os.environ.get("HEALTH_NO_GH") != "1"
UNREADABLE = []  # API paths that failed for a reason other than "not found"


def rest(path):
    """GET one REST API path ("repos/o/r/pulls?state=open"). Parsed JSON, or None.

    None for "not found" is a normal answer. Any other failure is also recorded in UNREADABLE, so the
    report says it is incomplete instead of looking GREEN."""
    global _use_gh
    if _use_gh:
        try:
            r = subprocess.run(["gh", "api", path], capture_output=True, text=True, encoding="utf-8")
            if r.returncode == 0:
                return json.loads(r.stdout or "null")
            if "404" in r.stderr or "Not Found" in r.stderr:
                return None
            # any other gh failure: try plain HTTPS for this one call, keep using gh after
        except OSError:
            _use_gh = False  # gh is not installed: plain HTTPS from here on
        except json.JSONDecodeError:
            pass
    req = urllib.request.Request("https://api.github.com/" + path, headers={
        "Accept": "application/vnd.github+json", "User-Agent": "goose-repo-health",
        "X-GitHub-Api-Version": "2022-11-28"})
    token = os.environ.get("GH_TOKEN") or os.environ.get("GITHUB_TOKEN")
    if token:
        req.add_header("Authorization", f"Bearer {token}")
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            return json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as e:
        if e.code != 404:
            UNREADABLE.append(f"{path.split('?')[0]} (HTTP {e.code})")
        return None
    except (urllib.error.URLError, OSError, json.JSONDecodeError) as e:
        UNREADABLE.append(f"{path.split('?')[0]} ({type(e).__name__})")
        return None


def rest_all(path, pages=5):
    """GET every page of a list endpoint (100 per page). None if the first page can't be read."""
    out, sep = [], "&" if "?" in path else "?"
    for page in range(1, pages + 1):
        got = rest(f"{path}{sep}per_page=100&page={page}")
        if got is None:
            return None if page == 1 else out
        out += got
        if len(got) < 100:
            break
    return out


def pr_shape(p, files=None, reviews=None):
    """REST pull request -> the fields the checks below use."""
    body = p.get("body") or ""
    return {"number": p["number"], "title": p["title"], "body": body,
            "headRefName": p["head"]["ref"], "baseRefName": p["base"]["ref"],
            "createdAt": p["created_at"], "mergedAt": p.get("merged_at"), "labels": p.get("labels", []),
            "files": [{"path": f["filename"], "additions": f["additions"], "deletions": f["deletions"]}
                      for f in files or []],
            "closingIssuesReferences": [{"number": int(n)} for grp in CLOSES.findall(body)
                                        for n in re.findall(r"#(\d+)", grp)],
            "reviews": reviews or []}


def when(s):
    return dt.datetime.fromisoformat(s.replace("Z", "+00:00")) if s else None


def add(level, group, text):
    findings.append((level, group, text))


def grade(value, pair, group, text):
    warn, stop = pair
    if value >= stop:
        add("STOP", group, text)
    elif value >= warn:
        add("WARN", group, text)


def exempt(path):
    return any(path.startswith(p) or path.endswith(p) for p in TH["lines_exempt_paths"])


def is_doc(path):
    return any(path.endswith(p) or path.startswith(p) for p in TH["doc_paths"])


def area(pr):
    labs = [l["name"][5:] for l in pr.get("labels", []) if l["name"].startswith("area:")]
    if labs:
        return labs[0]
    tops = Counter(f["path"].split("/")[0] for f in pr.get("files", []))
    return tops.most_common(1)[0][0] if tops else "?"


def reviewed(pr):
    if pr.get("reviews"):
        return True
    body = re.sub(r"<!--.*?-->", "", pr.get("body") or "", flags=re.S)
    return bool(re.search(r"^#*\s*reviewed by[:\s]*\n?\s*[A-Za-z0-9]", body, re.I | re.M))


def file_text(repo, path, ref="main"):
    c = rest(f"repos/{repo}/contents/{path}?ref={ref}")
    c = c.get("content") if isinstance(c, dict) else None
    return base64.b64decode(c).decode("utf-8", "replace") if c else None


def main():
    if len(sys.argv) < 2:
        sys.exit(__doc__)
    repo = sys.argv[1]
    ops = sys.argv[sys.argv.index("--ops") + 1] if "--ops" in sys.argv else f"{repo.split('/')[0]}/goosecoin-ops"
    as_json = "--json" in sys.argv
    if not isinstance(rest(f"repos/{repo}"), dict):
        print(f"Repo health for {repo}: UNKNOWN. The health check could not read GitHub "
              "(wrong repo name, no network, or rate limited). Nothing was checked.")
        sys.exit(3)
    start = when(TH.get("flow_start"))

    raw_open = rest_all(f"repos/{repo}/pulls?state=open")
    raw_closed = rest(f"repos/{repo}/pulls?state=closed&sort=updated&direction=desc&per_page=100")
    if raw_open is None or raw_closed is None:
        print(f"Repo health for {repo}: UNKNOWN. Could not read its pull requests. Nothing was checked.")
        sys.exit(3)
    open_prs = [pr_shape(p, rest_all(f"repos/{repo}/pulls/{p['number']}/files") or []) for p in raw_open]
    merged = sorted((pr_shape(p) for p in raw_closed if p.get("merged_at")),
                    key=lambda m: m["mergedAt"], reverse=True)
    branches = [b["name"] for b in rest_all(f"repos/{repo}/branches") or []]
    open_issues = rest_all(f"repos/{repo}/issues?state=open") or []  # includes open PRs

    # ---------- 1. Too much going on ----------
    G = "Too much going on"
    n = len(open_prs)
    grade(n, TH["open_prs"], G, f"{n} PRs open at once. Finish or close some before starting more.")
    for a, c in Counter(area(p) for p in open_prs).items():
        grade(c, TH["open_prs_same_area"], G, f"{c} open PRs all change '{a}'. They will collide; land them one at a time.")
    for p in open_prs:
        age = (NOW - when(p["createdAt"])).days
        grade(age, TH["pr_age_days"], G, f"PR #{p['number']} has been open {age} days: merge it, close it, or label it blocked.")
    last24 = [m for m in merged if NOW - when(m["mergedAt"]) < dt.timedelta(hours=24)]
    grade(len(last24), TH["merges_last_24h"], G,
          f"{len(last24)} merges in the last 24 hours. Too fast to review; slow down.")
    open_heads = {p["headRefName"] for p in open_prs}
    keep = set(TH.get("keep_branches", [])) | {"main"}
    stale = [b for b in branches if b not in keep and b not in open_heads]
    grade(len(stale), TH["stale_branches"], G,
          f"{len(stale)} branches with no open PR: {', '.join(stale[:5])}{' ...' if len(stale) > 5 else ''}")
    for w in open_issues:
        if any(l["name"] == "needs-g" for l in w.get("labels", [])):
            age = (NOW - when(w["created_at"])).days
            grade(age, TH["needs_g_age_days"], G, f"#{w['number']} has waited {age} days for g: {w['title'][:60]}")
    plans = rest(f"repos/{ops}/contents/plans")
    if isinstance(plans, list):
        busy = []
        for d in plans:
            if d.get("type") != "dir":
                continue
            st = file_text(ops, f"plans/{d['name']}/status.json")
            try:
                tasks = json.loads(st).get("tasks", []) if st else []
            except json.JSONDecodeError:
                tasks = []
            left = [t for t in tasks if t.get("state") not in ("done", "parked")]
            if left:
                busy.append(f"{d['name']} ({len(left)} left)")
        grade(len(busy), TH["open_plans"], G, f"{len(busy)} plans running at once: {', '.join(busy)}. Finish one first.")

    # ---------- 2. Flow not followed ----------
    G = "Flow not followed"
    merged_heads = Counter(m["headRefName"] for m in merged)
    for p in open_prs:
        n_, files = p["number"], [f["path"] for f in p.get("files", [])]
        lines = sum(f["additions"] + f["deletions"] for f in p.get("files", []) if not exempt(f["path"]))
        grade(lines, TH["pr_lines"], G, f"PR #{n_} changes {lines} lines. Split it so it can be reviewed.")
        if p["baseRefName"] != "main":
            add("STOP", G, f"PR #{n_} is built on '{p['baseRefName']}', not main. It can't ship on its own.")
        if not BRANCH_OK.match(p["headRefName"]):
            add("WARN", G, f"PR #{n_} branch '{p['headRefName']}' says nothing. Use type/issue-words.")
        if merged_heads.get(p["headRefName"]):
            add("WARN", G, f"PR #{n_} reuses branch '{p['headRefName']}' that already merged before.")
        if not p.get("closingIssuesReferences"):
            add("WARN", G, f"PR #{n_} has no 'Closes #N': which issue is it for?")
        labels = {l["name"] for l in p.get("labels", [])}
        if re.search(r"do not merge|don't merge|dnm", p["title"], re.I) and "do-not-merge" not in labels:
            add("WARN", G, f"PR #{n_} says 'do not merge' only in its title. Add the do-not-merge label so it really can't.")
    week = [m for m in merged if NOW - when(m["mergedAt"]) < dt.timedelta(days=7)
            and (start is None or when(m["mergedAt"]) >= start)]
    for m in week:  # REST lists reviews per PR: only ask when the body doesn't already record one
        if not reviewed(m):
            m["reviews"] = rest(f"repos/{repo}/pulls/{m['number']}/reviews") or []
    unrev = [m for m in week if not reviewed(m)]
    grade(len(unrev), TH["unreviewed_merges_7d"], G,
          f"{len(unrev)} of {len(week)} merges this week had no review: " + ", ".join(f"#{m['number']}" for m in unrev[:8]))
    fast = [m for m in week if (when(m["mergedAt"]) - when(m["createdAt"])).total_seconds() / 60 < TH["minutes_open_before_merge"]]
    if fast:
        add("WARN", G, f"{len(fast)} PRs merged under {TH['minutes_open_before_merge']} minutes after opening: "
            + ", ".join(f"#{m['number']}" for m in fast[:8]))
    for m in week:
        if m["title"].lower().startswith("revert"):
            add("WARN", G, f"#{m['number']} is a revert: '{m['title'][:60]}'. Something merged that shouldn't have.")
        if re.search(r"do not merge|don't merge", m["title"], re.I):
            add("STOP", G, f"#{m['number']} was titled 'do not merge' and merged anyway.")

    # ---------- 3. Things don't add up ----------
    G = "Doesn't add up"
    main_ver = None
    for vf in TH["version_files"]:
        t = file_text(repo, vf)
        mv = re.search(r'^version\s*=\s*"([^"]+)"', t or "", re.M)
        if mv:
            main_ver = mv.group(1)
            break
    rel = rest(f"repos/{repo}/releases?per_page=1") or []
    tag_ver = (VER.search(rel[0]["tag_name"]).group(1) if rel and VER.search(rel[0]["tag_name"]) else None)
    cl = file_text(repo, "CHANGELOG.md") or ""
    head = re.search(r"^##\s+(.+)$", cl, re.M)
    cl_ver = VER.search(head.group(1)).group(1) if head and VER.search(head.group(1)) else None
    key = lambda v: tuple(int(x) for x in v.split("."))
    if main_ver and tag_ver and key(main_ver) < key(tag_ver):
        add("STOP", G, f"main says version {main_ver} but release {tag_ver} already exists.")
    if cl_ver and tag_ver and cl_ver == tag_ver and head and "unreleased" in head.group(1).lower():
        add("WARN", G, f"CHANGELOG still calls {cl_ver} unreleased, but release {tag_ver} is out.")
    if main_ver and cl_ver and main_ver != cl_ver:
        add("WARN", G, f"Version file says {main_ver}, CHANGELOG's top entry says {cl_ver}.")
    bumpers = [p for p in open_prs if any(f["path"] in TH["version_files"] for f in p.get("files", []))
               and not p["headRefName"].startswith("release/")]
    if len(bumpers) > 1:
        add("STOP", G, "Several open PRs change the version: " + ", ".join(f"#{p['number']}" for p in bumpers)
            + ". Only the release PR should.")
    elif bumpers:
        add("WARN", G, f"PR #{bumpers[0]['number']} changes the version but isn't a release PR.")
    claims = Counter()
    for p in open_prs:
        for v in VER.findall(p["title"]):
            claims[v] += 1
    for v, c in claims.items():
        if c > 1:
            add("STOP", G, f"{c} open PRs all claim version {v}.")
    for p in open_prs:
        files = [f["path"] for f in p.get("files", [])]
        if re.search(r"docs? only", p["title"] + " " + (p.get("body") or "")[:300], re.I):
            code = [f for f in files if not is_doc(f)]
            if code:
                add("WARN", G, f"PR #{p['number']} says docs only but changes {len(code)} other files, e.g. {code[0]}.")
    still_open = {i["number"] for i in open_issues if "pull_request" not in i}
    for m in week:
        for i in m.get("closingIssuesReferences") or []:
            if i["number"] in still_open:
                add("WARN", G, f"#{m['number']} merged to close issue #{i['number']}, but that issue is still open.")
    runs = (rest(f"repos/{repo}/actions/runs?branch=main&per_page=30") or {}).get("workflow_runs", [])
    latest = {}
    for r in runs:
        latest.setdefault(r["name"], r)
    for wf, r in latest.items():
        if r.get("conclusion") == "failure":
            add("STOP", G, f"main is red: the latest '{wf}' run failed. Fix main before merging anything else.")

    if UNREADABLE:
        add("WARN", "Health check incomplete",
            f"{len(UNREADABLE)} GitHub reads failed, so some checks were skipped: {', '.join(UNREADABLE[:4])}"
            f"{' ...' if len(UNREADABLE) > 4 else ''}. Run it again before trusting a GREEN.")
    stops = [f for f in findings if f[0] == "STOP"]
    warns = [f for f in findings if f[0] == "WARN"]
    level = "RED" if stops else "YELLOW" if warns else "GREEN"
    if as_json:
        print(json.dumps({"repo": repo, "level": level, "version": {"main": main_ver, "release": tag_ver,
                          "changelog": cl_ver}, "open_prs": len(open_prs), "findings": findings}, indent=1))
    else:
        print(f"Repo health for {repo}: {level}  ({len(stops)} stop, {len(warns)} warn, {len(open_prs)} open PRs, "
              f"version main {main_ver} / release {tag_ver} / changelog {cl_ver})")
        for lv, items in (("STOP", stops), ("WARN", warns)):
            for g in dict.fromkeys(x[1] for x in items):
                print(f"\n{lv} - {g}")
                for x in items:
                    if x[1] == g:
                        print(f"  - {x[2]}")
    sys.exit(2 if stops else 1 if warns else 0)


if __name__ == "__main__":
    main()

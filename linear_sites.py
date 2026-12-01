"""Build the list of CK websites from Linear, and flag projects that should have one listed but don't.

Every Linear project in an in-scope status (Design & Build, Wrap up, Active maintenance, Completed
or Paused: sites have been hacked within a day of going live, and a paused project's site is often
still up, so every stage counts) needs either:

- a project link named `Live URL` (and `Staging URL` if it has one), case-insensitive; or
- the `no-website` label.

A Design & Build project may not be live yet, so until it has a `Live URL` it's only reported on
days its issues changed: work is happening, so maybe a staging site or the live site exists now.
That keeps going after a `Staging URL` is added, because a site can launch before anyone moves the
project out of Design & Build. Quiet projects don't nag. Its `Staging URL` is scanned meanwhile.

A site we no longer maintain keeps its `Live URL` and gets the `no-maintained-website` label too.
It is still scanned, so each site carries `maintained`. Archived projects are included: archiving a
project doesn't mean its site stopped being ours, so only the label counts.
"""
import json, re, urllib.error, urllib.request
from datetime import datetime, timedelta, timezone

API = "https://api.linear.app/graphql"
IN_SCOPE = {"design & build", "wrap up", "active maintenance", "completed", "paused"}
NOT_LIVE_YET = {"design & build"}  # may not be live yet: only reported on days with issue activity
LINK_KINDS = {"live url": "live", "staging url": "staging"}
NO_WEBSITE = "no-website"
NOT_MAINTAINED = "no-maintained-website"
NOTES = "maintenance notes"  # a project document (or link) with this name is quoted in the digest
NOTE_LENGTH = 200
ACTIVITY_WINDOW = timedelta(hours=25)  # the scan runs daily; an hour's overlap so nothing falls between runs

PROJECTS = """
query Projects($after: String) {
  projects(first: 50, after: $after, includeArchived: true) {
    pageInfo { hasNextPage endCursor }
    nodes {
      name
      url
      archivedAt
      trashed
      status { name }
      labels(first: 20) { nodes { name } }
      externalLinks(first: 50, includeArchived: true) { nodes { label url archivedAt } }
      documents(first: 1, filter: { title: { eqIgnoreCase: "Maintenance notes" } }) { nodes { url content } }
    }
  }
}
"""

RECENT_ISSUES = """
query RecentIssues($after: String, $since: DateTimeOrDuration!) {
  issues(first: 100, after: $after, includeArchived: true, filter: { updatedAt: { gt: $since } }) {
    pageInfo { hasNextPage endCursor }
    nodes { project { url } }
  }
}
"""


def _query(api_key, query, variables):
    req = urllib.request.Request(API, data=json.dumps({"query": query, "variables": variables}).encode(),
                                 headers={"Authorization": api_key, "Content-Type": "application/json",
                                          "User-Agent": "ck-security-scanner"})
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            body = json.load(r)
    except urllib.error.HTTPError as err:  # Linear explains a 400 in the body, e.g. query too complex
        raise ValueError(f"Linear API {err.code}: {err.read().decode()[:300]}") from err
    if body.get("errors"):
        raise ValueError(body["errors"][0].get("message", body["errors"]))
    return body["data"]


def _paged(api_key, query, key, variables=None):
    after = None
    while True:
        page = _query(api_key, query, {**(variables or {}), "after": after})[key]
        yield from page["nodes"]
        if not page["pageInfo"]["hasNextPage"]:
            return
        after = page["pageInfo"]["endCursor"]


def _when(timestamp):
    return datetime.fromisoformat(timestamp.replace("Z", "+00:00"))


def current_links(project):
    """A project's links as they stand. Archiving a project archives its links with it, and Linear
    hides archived links, so on an archived project keep the links archived at the same moment.
    Any other archived link was deleted on its own."""
    archived = _when(project["archivedAt"]) if project.get("archivedAt") else None
    return [{"label": l["label"], "url": l["url"]} for l in project["externalLinks"]["nodes"]
            if not l.get("archivedAt") or (archived and abs((_when(l["archivedAt"]) - archived).total_seconds()) < 120)]


def summary(markdown):
    """A note's first paragraph as one plain line, cut to NOTE_LENGTH: the rest stays in Linear."""
    para = next((b for b in re.split(r"\n\s*\n", markdown or "") if b.strip()), "")
    text = re.sub(r"!?\[([^\]]*)\]\([^)]*\)", r"\1", para)  # links and images: keep the text
    text = re.sub(r"^\s*(#+|[*+-]|\d+\.)\s+", "", text, flags=re.M)  # headings, list markers
    text = " ".join(re.sub(r"[*_`~]+", "", text).split())
    return text if len(text) <= NOTE_LENGTH else text[:NOTE_LENGTH - 1].rstrip() + "…"


def note(project, links):
    """The project's maintenance note as {text, url}, or None. A document is quoted; a link (notes
    kept outside Linear) can only be linked to."""
    doc = (project.get("documents") or {}).get("nodes") or []
    if doc:
        return {"text": summary(doc[0].get("content")), "url": doc[0]["url"]}
    link = next((l for l in links if (l.get("label") or "").strip().lower() == NOTES), None)
    return {"text": "", "url": link["url"].strip()} if link else None


def note_line(project, n):
    """The digest's continuation line for a project's maintenance note."""
    return f"\n  Note on {project}: " + (f"{n['text']} ({n['url']})" if n["text"] else n["url"])


def _fetch(api_key):
    """Every project, archived too but not deleted (trashed), as
    {name, url, status, archived, labels, links: [{label, url}], note: {text, url} | None}."""
    out = []
    for p in _paged(api_key, PROJECTS, "projects"):
        if p.get("trashed"):
            continue
        links = current_links(p)
        out.append({"name": p["name"], "url": p["url"], "status": (p.get("status") or {}).get("name", ""),
                    "archived": bool(p.get("archivedAt")), "labels": [l["name"] for l in p["labels"]["nodes"]],
                    "links": links, "note": note(p, links)})
    return out


def _active(api_key, now=None):
    """URLs of projects with an issue updated within ACTIVITY_WINDOW."""
    since = ((now or datetime.now(timezone.utc)) - ACTIVITY_WINDOW).isoformat()
    return {i["project"]["url"] for i in _paged(api_key, RECENT_ISSUES, "issues", {"since": since}) if i.get("project")}


def classify(projects, active=frozenset()):
    """(sites, problems) from projects shaped like _fetch's output.

    active: URLs of projects with recent issue activity (see _active).
    sites: [{project, project_url, kind ("live" | "staging"), url, maintained, note}]
    problems: digest lines; a project's maintenance note follows its last one.
    """
    sites, problems = [], []
    for p in projects:
        if p["status"].strip().lower() not in IN_SCOPE:
            continue
        found, lines = _classify_project(p, p["url"] in active)
        sites += found
        if lines and p.get("note"):
            lines[-1] += note_line(p["name"], p["note"])
        problems += lines
    return sites, problems


def _classify_project(p, active):
    """(sites, problems) for one in-scope project."""
    sites, problems = [], []
    status = p["status"].strip().lower()
    labels = {l.strip().lower() for l in p["labels"]}
    maintained = NOT_MAINTAINED not in labels
    found = [(LINK_KINDS[l["label"].strip().lower()], l["url"].strip()) for l in p["links"]
             if (l.get("label") or "").strip().lower() in LINK_KINDS]
    where = f"{p['name']} ({p['url']})"
    if NO_WEBSITE in labels:
        if found:
            problems.append(f"LINEAR: project has a site link but is labelled {NO_WEBSITE}: {where}")
        if NOT_MAINTAINED in labels:
            problems.append(f"LINEAR: project is labelled both {NO_WEBSITE} and {NOT_MAINTAINED}: {where}")
        return sites, problems
    has_live = any(kind == "live" for kind, _ in found)
    if status in NOT_LIVE_YET and not has_live:
        if active:
            missing = "Live URL" if any(kind == "staging" for kind, _ in found) else "Staging URL or Live URL"
            problems.append(f"LINEAR: issues changed in the last day, but there's no {missing} yet "
                            f"({p['status']}): {where}")
    elif not has_live:
        problems.append(f"LINEAR: no Live URL link and no {NO_WEBSITE} label ({p['status']}): {where}")
    for kind, url in found:
        if not url.lower().startswith(("http://", "https://")):
            problems.append(f"LINEAR: {kind} URL isn't a web address ({url!r}): {where}")
            continue
        sites.append({"project": p["name"], "project_url": p["url"], "kind": kind, "url": url,
                      "maintained": maintained, "note": p.get("note")})
    return sites, problems


def load(api_key):
    """(sites, problems) from the live Linear workspace."""
    if not api_key:
        return [], ["LINEAR NOT CHECKED: LINEAR_API_KEY is not set"]
    try:
        projects = _fetch(api_key)
        active = _active(api_key)
    except (urllib.error.URLError, KeyError, ValueError) as err:
        return [], [f"LINEAR NOT CHECKED: {err}"]
    sites, problems = classify(projects, active)
    live = [s for s in sites if s["kind"] == "live"]
    print(f"Linear: {len(projects)} projects ({len(active)} with issue activity in the last day), "
          f"{len(live)} live sites ({sum(not s['maintained'] for s in live)} {NOT_MAINTAINED}), "
          f"{len(sites) - len(live)} staging sites")
    return sites, problems

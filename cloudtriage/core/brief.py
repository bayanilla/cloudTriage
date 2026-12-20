"""LLM-ready analysis brief and the optional redacted bundle.

LLM-Brief.md is a compact, self-describing summary of a run: scope, counts,
the suspicious timeline, leads, gaps, vulnerability tables, recommendations
and an index of the raw evidence files, so a model can reason over the brief
and ask for raw files by path when it needs more.
"""

import hashlib
import io
import json
import os
import tarfile
import time

from .util import to_json, utc_iso

BRIEF_NAME = "LLM-Brief.md"
TIMELINE_ROWS = 400
TEXT_SUFFIXES = (".json", ".jsonl", ".csv", ".txt", ".md", ".html")
BINARY_NOTE = "binary or compressed; not included"


def _cell(value, limit=200):
    text = "" if value is None else str(value)
    text = text.replace("|", "/").replace("\n", " ")
    return text if len(text) <= limit else text[:limit - 1] + "…"


def _table(rows, cols=None, limit=None):
    if not rows:
        return ["(none)"]
    cols = cols or list(rows[0].keys())
    out = ["| " + " | ".join(cols) + " |", "|" + "---|" * len(cols)]
    for r in rows[:limit] if limit else rows:
        out.append("| " + " | ".join(_cell(r.get(c)) for c in cols) + " |")
    if limit and len(rows) > limit:
        out.append("")
        out.append("(%d more rows not shown)" % (len(rows) - limit))
    return out


def guide_for(path, guide):
    best = ""
    for prefix in guide:
        if path.startswith(prefix) and len(prefix) > len(best):
            best = prefix
    return guide.get(best, "")


def render_brief(run, meta, files):
    from .evidence import sorted_gaps, sorted_recommendations, sorted_timeline
    timeline = sorted_timeline(run)
    counts = {k: sum(1 for t in timeline if t["Severity"] == k) for k in ("High", "Medium", "Info")}
    lines = [
        "# CloudTriage analysis brief: %s" % meta["TargetLabel"], "",
        "This file summarises one CloudTriage evidence collection for analysis by a person or "
        "an LLM. Everything below was derived from the raw evidence files listed at the end. "
        "Timeline entries and leads are rule-based flags, not conclusions. Log source gaps "
        "mean that the absence of an event is not proof it did not happen. To dig deeper, ask "
        "for a raw file by its path.", "",
        "## Scope", "",
        "- Provider: %s" % meta.get("Provider"),
        "- Scope: %s" % meta.get("Scope"),
        "- Target: %s" % to_json(meta.get("Target"), indent=None),
        "- Window (UTC): %s to %s" % (meta.get("WindowStartUTC"), meta.get("WindowEndUTC")),
        "- Collected (UTC): %s to %s, status %s" % (meta.get("StartedUTC"),
                                                     meta.get("FinishedUTC"), meta.get("Status")),
        "- Collected by: %s" % meta.get("CallerIdentity"),
        "- Case: %s" % (meta.get("CaseId") or "not set"), "",
        "## At a glance", "",
        "- Suspicious timeline: %d high, %d medium, %d info" % (counts["High"], counts["Medium"],
                                                                counts["Info"]),
        "- Leads: %d" % len(run.leads),
        "- Log source gaps: %d high, %d medium" % (
            sum(1 for g in run.gaps if g["Severity"] == "High"),
            sum(1 for g in run.gaps if g["Severity"] == "Medium")),
        "- Collection problems: %d of %d sources" % (run.problems(), len(run.sources)),
        "- Recommended actions: %d" % len(run.recommendations), "",
        "## Suspicious activity timeline (UTC, oldest first)", "",
        "High and medium entries. Count > 1 means identical events were merged "
        "(TimeUTC = first, LastUTC = last).", ""]
    important = [t for t in timeline if t["Severity"] in ("High", "Medium")]
    lines += _table(important, ["TimeUTC", "LastUTC", "Severity", "Category", "What", "Who",
                                "SourceIP", "Region", "Count", "See"], TIMELINE_ROWS)
    lines += ["", "## Leads", ""]
    lines += _table(run.leads, ["Lead", "Detail", "See"])
    lines += ["", "## Log source gaps", ""]
    lines += _table(sorted_gaps(run), ["Severity", "Area", "Detail"])
    for title, rows in meta.get("SummaryTables", []):
        if rows:
            lines += ["", "## %s" % title, ""]
            lines += _table(rows, limit=50)
    lines += ["", "## Recommended actions for the local defender", ""]
    lines += _table([{k: v for k, v in r.items() if k in ("Priority", "Action", "Why")}
                     for r in sorted_recommendations(run)], ["Priority", "Action", "Why"])
    problems = [s for s in run.sources if s.status in ("Partial", "Failed", "Denied")]
    lines += ["", "## Collection problems", ""]
    lines += _table([{"Source": "%s: %s" % (s.type, s.name), "Status": s.status,
                      "Error": s.error or "; ".join(s.notes)} for s in problems],
                    ["Source", "Status", "Error"])
    guide = meta.get("FileGuide") or {}
    lines += ["", "## Evidence files", "",
              "Raw data, unchanged from the cloud APIs (JSON is as returned; .jsonl has one "
              "record per line).", ""]
    rows, seen, empty = [], set(), 0
    for f in files:
        if f["Path"] == BRIEF_NAME:
            continue
        if not f["Bytes"]:
            empty += 1
            continue
        holds = guide_for(f["Path"], guide)
        rows.append({"Path": f["Path"], "Bytes": f["Bytes"],
                     "Holds": holds if holds not in seen else "(as above)"})
        seen.add(holds)
    lines += _table(rows, ["Path", "Bytes", "Holds"])
    if empty:
        lines += ["", "%d empty files are not listed (lookups that found nothing; they are "
                  "in Manifest.json and show the search was made)." % empty]
    return "\n".join(lines) + "\n"


def write_brief(run, meta):
    run.write_text(None, BRIEF_NAME, render_brief(run, meta, run.all_files()))


def build_redacted_bundle(run, output, redactor):
    """Writes <name>.redacted.tar.gz (text evidence with values replaced by
    tokens, plus the brief) and <name>.redaction-map.json, which stays local.
    Returns (bundle path, map path, skipped paths)."""
    name = run.name
    bundle = os.path.join(output, name + ".redacted.tar.gz")
    map_path = os.path.join(output, name + ".redaction-map.json")
    partial = bundle + ".partial"
    sums, skipped = [], []
    paths = [f["Path"] for f in run.all_files()] + ["Manifest.json"]
    with tarfile.open(partial, "w:gz") as tar:
        for rel in paths:
            src = run.path(rel)
            if not rel.endswith(TEXT_SUFFIXES):
                skipped.append(rel)
                continue
            with open(src, "r", encoding="utf-8", errors="replace") as f:
                data = redactor.text(f.read()).encode("utf-8")
            _add(tar, "%s-redacted/%s" % (name, rel), data)
            sums.append("%s  %s" % (hashlib.sha256(data).hexdigest(), rel))
        note = {"Note": "Redacted copy for analysis. Account IDs, IP addresses, access key IDs, "
                        "email addresses and secret-looking fields were replaced by consistent "
                        "tokens. The original evidence is unchanged and its hashes are in the "
                        "original SHA256SUMS.",
                "CreatedUTC": utc_iso(), "Skipped": {p: BINARY_NOTE for p in skipped}}
        _add(tar, "%s-redacted/REDACTION.json" % name, (to_json(note) + "\n").encode("utf-8"))
        _add(tar, "%s-redacted/SHA256SUMS" % name, ("\n".join(sums) + "\n").encode("utf-8"))
    os.replace(partial, bundle)
    with open(map_path, "w", encoding="utf-8") as f:
        f.write(json.dumps({"Run": name, "Map": redactor.table()}, indent=2) + "\n")
    return bundle, map_path, skipped


def _add(tar, arcname, data):
    info = tarfile.TarInfo(arcname)
    info.size = len(data)
    info.mtime = int(time.time())
    info.mode = 0o644
    tar.addfile(info, io.BytesIO(data))

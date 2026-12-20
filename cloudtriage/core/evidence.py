"""Provider-neutral evidence run: folder naming, per-source results, file
hashing, Summary.html, Recommendations.md, Manifest.json, SHA256SUMS and the
archive. Every provider writes through this module so all clouds produce the
same evidence layout."""

import contextlib
import csv
import hashlib
import io
import html
import os
import tarfile
import threading
import time

from .brief import write_brief
from .util import progress, safe_name, sha256_file, to_json

PROBLEM_STATUSES = ("Partial", "Failed", "Denied")
PRIORITY_ORDER = {"Now": 0, "Soon": 1, "Later": 2}
SEVERITY_ORDER = {"High": 0, "Medium": 1, "Info": 2}


def classify_basic(exc):
    if isinstance(exc, (OSError, ValueError, KeyError)):
        return False, "%s: %s" % (type(exc).__name__, exc)
    return False, None



class Unavailable(Exception):
    """The source does not exist for this target (not a collection error)."""


class Source:
    def __init__(self, type_, name):
        self.type = type_
        self.name = name
        self.status = None
        self.records = 0
        self.error = None
        self.notes = []
        self.files = []
        self.seconds = 0.0

    def partial(self, note):
        self.status = "Partial"
        self.notes.append(note)

    def as_dict(self):
        d = {"Type": self.type, "Source": self.name, "Status": self.status,
             "Records": self.records, "Seconds": round(self.seconds, 2),
             "Error": self.error, "Files": self.files}
        if self.notes:
            d["Notes"] = self.notes
        return d


class HashingWriter:
    """Text/binary file writer that hashes as it writes."""

    def __init__(self, run, source, rel, binary=False):
        self.run, self.source, self.rel = run, source, rel
        self.path = run.path(rel)
        os.makedirs(os.path.dirname(self.path), exist_ok=True)
        self.f = open(self.path, "wb")
        self.h = hashlib.sha256()
        self.size = 0
        self.binary = binary

    def write(self, data):
        if not self.binary:
            data = data.encode("utf-8")
        self.f.write(data)
        self.h.update(data)
        self.size += len(data)

    def close(self):
        self.f.close()
        self.run.record_file(self.source, self.rel, self.size, self.h.hexdigest())


class Run:
    def __init__(self, root, name, classify=None):
        """root None means an in-memory run (the 'check' command): sources,
        gaps, leads and recommendations are kept but no files are written.
        classify(exc) -> (denied, text) lets the provider describe its own
        SDK errors; text None means the exception is not a source error and
        is re-raised."""
        self.root = root
        self.name = name
        self.classify = classify or classify_basic
        self.sources = []
        self.gaps = []
        self.leads = []
        self.recommendations = []
        self.timeline = []
        self.facts = {}
        self._lock = threading.Lock()
        self._files = {}

    # Files ----------------------------------------------------------------
    def path(self, rel):
        return os.path.join(self.root, *rel.split("/"))

    def record_file(self, source, rel, size, digest):
        entry = {"Path": rel, "Bytes": size, "SHA256": digest}
        with self._lock:
            self._files[rel] = entry
        if source is not None:
            source.files.append(entry)

    def write_bytes(self, source, rel, data):
        if self.root is None:
            return
        w = HashingWriter(self, source, rel, binary=True)
        try:
            w.write(data)
        finally:
            w.close()

    def write_text(self, source, rel, text):
        self.write_bytes(source, rel, text.encode("utf-8"))

    def write_json(self, source, rel, obj):
        self.write_text(source, rel, to_json(obj) + "\n")

    @contextlib.contextmanager
    def stream(self, source, rel, binary=False):
        if self.root is None:
            yield _NullWriter()
            return
        w = HashingWriter(self, source, rel, binary=binary)
        try:
            yield w
        finally:
            w.close()

    # Sources --------------------------------------------------------------
    @contextlib.contextmanager
    def source(self, type_, name):
        s = Source(type_, name)
        progress("  %s: %s" % (type_, name))
        started = time.time()
        try:
            yield s
            if s.status is None:
                s.status = "Complete" if (s.records or s.files) else "Empty"
        except Unavailable as e:
            s.status = "Unavailable"
            s.error = str(e)
        except Exception as e:  # noqa: BLE001 - one source must not stop the run
            denied, text = self.classify(e)
            if text is None:
                raise
            s.error = text
            if denied:
                s.status = "Denied"
            elif s.files or s.records:
                s.status = "Partial"
            else:
                s.status = "Failed"
        s.seconds = time.time() - started
        if s.status in PROBLEM_STATUSES:
            progress("    -> %s %s" % (s.status, s.error or "; ".join(s.notes)))
        with self._lock:
            self.sources.append(s)

    def gap(self, severity, area, detail):
        with self._lock:
            self.gaps.append({"Severity": severity, "Area": area, "Detail": detail})

    def lead(self, title, detail, ref=None):
        with self._lock:
            self.leads.append({"Lead": title, "Detail": detail, "See": ref})

    def recommend(self, priority, action, why, how=None, key=None):
        """An action item for the local defender. CloudTriage never takes
        these actions itself. key de-duplicates repeated recommendations."""
        with self._lock:
            key = key or action
            if any(r["Key"] == key for r in self.recommendations):
                return
            self.recommendations.append({"Key": key, "Priority": priority,
                                         "Action": action, "Why": why, "How": how})

    def flag(self, time_utc, severity, category, what, who=None, source_ip=None,
             region=None, count=1, last_utc=None, ref=None):
        """One row of the suspicious activity timeline. time_utc is an ISO
        8601 UTC string so rows from every source sort together."""
        with self._lock:
            self.timeline.append({"TimeUTC": time_utc, "LastUTC": last_utc or time_utc,
                                  "Severity": severity, "Category": category, "What": what,
                                  "Who": who, "SourceIP": source_ip, "Region": region,
                                  "Count": count, "See": ref})

    def problems(self):
        return sum(1 for s in self.sources if s.status in PROBLEM_STATUSES)

    def all_files(self):
        return sorted(self._files.values(), key=lambda e: e["Path"])


class _NullWriter:
    def write(self, data):
        pass


def new_evidence_dir(output, target, now):
    """Creates OUTPUT/<target>-<UTC>[-N]. os.mkdir is atomic, so two runs in
    the same second never share a folder."""
    stamp = now.strftime("%Y%m%dT%H%M%SZ")
    base = "%s-%s" % (safe_name(target), stamp)
    for n in range(1, 100):
        name = base if n == 1 else "%s-%d" % (base, n)
        try:
            os.mkdir(os.path.join(output, name))
            return os.path.join(output, name), name
        except FileExistsError:
            continue
    raise OSError("Could not create an evidence folder in %s" % output)




# --------------------------------------------------------------------------
# Reports
# --------------------------------------------------------------------------

def sorted_recommendations(run):
    return sorted(run.recommendations, key=lambda r: PRIORITY_ORDER.get(r["Priority"], 9))


def sorted_gaps(run):
    return sorted(run.gaps, key=lambda g: SEVERITY_ORDER.get(g["Severity"], 9))


TIMELINE_FIELDS = ["TimeUTC", "LastUTC", "Severity", "Category", "What", "Who",
                   "SourceIP", "Region", "Count", "See"]
TIMELINE_HTML_ROWS = 500


def sorted_timeline(run):
    return sorted(run.timeline, key=lambda r: (r["TimeUTC"] or "", SEVERITY_ORDER.get(r["Severity"], 9)))


def write_timeline(run):
    buf = io.StringIO()
    w = csv.DictWriter(buf, fieldnames=TIMELINE_FIELDS, lineterminator="\n")
    w.writeheader()
    for row in sorted_timeline(run):
        w.writerow(row)
    run.write_text(None, "SuspiciousTimeline.csv", buf.getvalue())


def write_recommendations(run, meta):
    """Recommendations.md: action items for the local defender, in a form
    that can be pasted into a ticket or handed over as is."""
    lines = ["# Recommended actions for %s" % meta["TargetLabel"], "",
             "Generated by CloudTriage %s on %s. CloudTriage collected evidence only "
             "and changed nothing on the target. These are suggestions for the team "
             "that owns the environment; confirm each one against your own runbooks "
             "before acting." % (meta["ToolVersion"], meta["FinishedUTC"]), ""]
    if not run.recommendations:
        lines.append("No recommendations.")
    for n, r in enumerate(sorted_recommendations(run), 1):
        lines += ["## %d. [%s] %s" % (n, r["Priority"], r["Action"]), "", r["Why"], ""]
        if r.get("How"):
            lines += ["```", r["How"].rstrip(), "```", ""]
    run.write_text(None, "Recommendations.md", "\n".join(lines) + "\n")


def write_summary(run, meta):
    e = html.escape
    out = ["<!DOCTYPE html>\n<html><head><meta charset=\"utf-8\"><title>CloudTriage - %s</title>"
           % e(meta["TargetLabel"]),
           "<style>body{font-family:sans-serif;max-width:1400px}td,th{border:1px solid #ccc;"
           "padding:2px 6px;vertical-align:top}table{border-collapse:collapse}"
           ".Partial,.Failed,.Denied,.High,.Now{background:#fdd}.Medium,.Soon{background:#ffd}"
           ".Unavailable,.Empty,.Info{color:#555}pre{white-space:pre-wrap;margin:0}</style>"
           "</head><body>",
           "<h1>CloudTriage &mdash; %s</h1>" % e(meta["TargetLabel"]),
           "<p>%s | %s | window %s to %s</p>" % (
               e(meta["Status"]), e(meta["Scope"]), e(meta["WindowStartUTC"]),
               e(meta["WindowEndUTC"])),
           "<p>Collected %s to %s by %s from %s. Case %s.</p>" % (
               e(meta["StartedUTC"]), e(meta["FinishedUTC"]), e(str(meta["CallerIdentity"])),
               e(meta["CollectedFrom"]), e(meta.get("CaseId") or "not set"))]

    tl = run.timeline
    glance = [("Status", meta["Status"]),
              ("High timeline entries", sum(1 for t in tl if t["Severity"] == "High")),
              ("Medium timeline entries", sum(1 for t in tl if t["Severity"] == "Medium")),
              ("Leads", len(run.leads)),
              ("High log gaps", sum(1 for g in run.gaps if g["Severity"] == "High")),
              ("Recommended actions", len(run.recommendations)),
              ("Sources with errors", "%d of %d" % (run.problems(), len(run.sources)))]
    out.append("<h2>At a glance</h2><table>%s</table>" % "".join(
        "<tr><th style=\"text-align:left\">%s</th><td>%s</td></tr>" % (e(k), e(str(v)))
        for k, v in glance))
    out.append("<p>LLM-Brief.md holds the same summary in a compact form for analysis, "
               "with an index of the raw evidence files.</p>")
    out.append("<h2>Recommended actions</h2>")
    out.append("<p>CloudTriage changed nothing on the target. These are action items for the "
               "local defender, also saved as Recommendations.md.</p>")
    if run.recommendations:
        out.append("<table><tr><th>#</th><th>Priority</th><th>Action</th><th>Why</th>"
                   "<th>How</th></tr>")
        for n, r in enumerate(sorted_recommendations(run), 1):
            out.append("<tr class=\"%s\"><td>%d</td><td>%s</td><td>%s</td><td>%s</td>"
                       "<td><pre>%s</pre></td></tr>" % (
                           e(r["Priority"]), n, e(r["Priority"]), e(r["Action"]),
                           e(r["Why"]), e(r.get("How") or "")))
        out.append("</table>")
    else:
        out.append("<p>None.</p>")

    rows = sorted_timeline(run)
    counts = {k: sum(1 for r in rows if r["Severity"] == k) for k in ("High", "Medium", "Info")}
    out.append("<h2>Suspicious activity timeline</h2>")
    out.append("<p>%d entries (%d high, %d medium). Repeated identical events are merged into one "
               "row with a count. Rule-based flags for review, not verdicts; the full list is in "
               "SuspiciousTimeline.csv.</p>" % (len(rows), counts["High"], counts["Medium"]))
    if rows:
        out.append("<table><tr><th>Time (UTC)</th><th>Severity</th><th>Category</th><th>What</th>"
                   "<th>Who</th><th>Source IP</th><th>Region</th><th>Count</th><th>See</th></tr>")
        shown = rows if len(rows) <= TIMELINE_HTML_ROWS else [
            r for r in rows if r["Severity"] == "High"][:TIMELINE_HTML_ROWS]
        for r in shown:
            when = r["TimeUTC"] or ""
            if r["Count"] > 1 and r["LastUTC"] and r["LastUTC"] != r["TimeUTC"]:
                when += " to " + r["LastUTC"]
            out.append("<tr class=\"%s\"><td>%s</td><td>%s</td><td>%s</td><td>%s</td><td>%s</td>"
                       "<td>%s</td><td>%s</td><td>%d</td><td>%s</td></tr>" % (
                           e(r["Severity"]), e(when), e(r["Severity"]), e(r["Category"]),
                           e(r["What"]), e(r["Who"] or ""), e(r["SourceIP"] or ""),
                           e(r["Region"] or ""), r["Count"], e(r["See"] or "")))
        out.append("</table>")
        if len(shown) < len(rows):
            out.append("<p>Only high-severity rows are shown here (%d of %d). See "
                       "SuspiciousTimeline.csv.</p>" % (len(shown), len(rows)))

    out.append("<h2>Leads</h2>")
    if run.leads:
        out.append("<table><tr><th>Lead</th><th>Detail</th><th>See</th></tr>")
        for item in run.leads:
            out.append("<tr><td>%s</td><td>%s</td><td>%s</td></tr>"
                       % (e(item["Lead"]), e(item["Detail"]), e(item["See"] or "")))
        out.append("</table>")
    else:
        out.append("<p>None found. Leads are pointers for review, not conclusions.</p>")

    out.append("<h2>Log source gaps</h2><table><tr><th>Severity</th><th>Area</th>"
               "<th>Detail</th></tr>")
    for g in sorted_gaps(run):
        out.append("<tr class=\"%s\"><td>%s</td><td>%s</td><td>%s</td></tr>"
                   % (e(g["Severity"]), e(g["Severity"]), e(g["Area"]), e(g["Detail"])))
    out.append("</table>")

    for title, rows in meta.get("SummaryTables", []):
        if not rows:
            continue
        cols = list(rows[0].keys())
        out.append("<h2>%s</h2><table><tr>%s</tr>" % (
            e(title), "".join("<th>%s</th>" % e(c) for c in cols)))
        for row in rows:
            out.append("<tr>%s</tr>" % "".join("<td>%s</td>" % e(str(row.get(c))) for c in cols))
        out.append("</table>")

    out.append("<h2>Sources</h2><table><tr><th>Type</th><th>Source</th><th>Status</th>"
               "<th>Records</th><th>Error / notes</th></tr>")
    for s in run.sources:
        detail = "; ".join([x for x in [s.error] + s.notes if x])
        out.append("<tr class=\"%s\"><td>%s</td><td>%s</td><td>%s</td><td>%d</td><td>%s</td></tr>"
                   % (e(s.status), e(s.type), e(s.name), e(s.status), s.records, e(detail)))
    out.append("</table></body></html>\n")
    run.write_text(None, "Summary.html", "\n".join(out))


def finalize(run, meta, changes):
    """Writes Recommendations.md, Summary.html, Manifest.json and SHA256SUMS,
    then removes INCOMPLETE. Returns (manifest sha256, SHA256SUMS sha256)."""
    write_timeline(run)
    write_recommendations(run, meta)
    write_summary(run, meta)
    write_brief(run, meta)
    files = run.all_files()
    manifest = {k: v for k, v in meta.items() if k not in ("SummaryTables", "FileGuide")}
    manifest.update({
        "Sources": len(run.sources), "SourcesWithErrors": run.problems(),
        "Gaps": sorted_gaps(run), "Leads": run.leads,
        "Recommendations": [{k: v for k, v in r.items() if k != "Key"}
                            for r in sorted_recommendations(run)],
        "TimelineEntries": len(run.timeline),
        "Facts": run.facts, "CloudChangesMade": list(changes),
        "Results": [s.as_dict() for s in run.sources],
        "Files": files,
    })
    text = to_json(manifest) + "\n"
    with open(run.path("Manifest.json"), "w", encoding="utf-8") as f:
        f.write(text)
    manifest_hash = hashlib.sha256(text.encode("utf-8")).hexdigest()
    lines = ["%s  %s" % (x["SHA256"], x["Path"]) for x in files]
    lines.append("%s  Manifest.json" % manifest_hash)
    with open(run.path("SHA256SUMS"), "w", encoding="utf-8") as f:
        f.write("\n".join(lines) + "\n")
    os.remove(run.path("INCOMPLETE"))
    return manifest_hash, sha256_file(run.path("SHA256SUMS"))


def start_run(output, target_label, now, classify):
    """Creates the evidence folder with an INCOMPLETE marker and returns a Run."""
    root, name = new_evidence_dir(output, target_label, now)
    with open(os.path.join(root, "INCOMPLETE"), "w") as f:
        f.write("Collection did not finalize.\n")
    return Run(root, name, classify)


def make_archive(output, name):
    archive = os.path.join(output, name + ".tar.gz")
    partial = archive + ".partial"
    with tarfile.open(partial, "w:gz") as tar:
        tar.add(os.path.join(output, name), arcname=name)
    os.replace(partial, archive)
    return archive

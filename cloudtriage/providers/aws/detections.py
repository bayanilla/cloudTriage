"""Rule-based flags for the suspicious activity timeline.

The rules look at CloudTrail events already collected (the instance and role
lookups plus the account-wide watch list) and at GuardDuty findings. They are
deliberately simple and explainable: each row says which rule fired. They are
pointers for an analyst, not verdicts.
"""

import json
import re

from ...core.util import is_ip

# (event name, global only). Global-only names are IAM calls, which Event
# history keeps in us-east-1, so they are looked up there only.
IAM_PERSISTENCE = [
    "CreateUser", "CreateAccessKey", "CreateLoginProfile", "UpdateLoginProfile",
    "AttachUserPolicy", "AttachRolePolicy", "AttachGroupPolicy", "PutUserPolicy",
    "PutRolePolicy", "PutGroupPolicy", "CreatePolicyVersion", "SetDefaultPolicyVersion",
    "UpdateAssumeRolePolicy", "AddUserToGroup", "CreateRole",
]
MFA_REMOVAL = ["DeactivateMFADevice", "DeleteVirtualMFADevice"]
LOG_TAMPERING = [
    "StopLogging", "DeleteTrail", "UpdateTrail", "PutEventSelectors", "DeleteFlowLogs",
    "DeleteDetector", "UpdateDetector", "DisassociateFromMasterAccount",
    "DisassociateFromAdministratorAccount", "DeleteLogGroup",
    "DeleteResolverQueryLogConfig", "DisassociateResolverQueryLogConfig",
]
NETWORK_EXPOSURE = ["AuthorizeSecurityGroupIngress"]
DATA_SHARING = ["ModifySnapshotAttribute", "ModifyImageAttribute", "PutBucketPolicy",
                "DeleteBucketPublicAccessBlock", "PutBucketAcl"]
INSTANCE_ACCESS = ["GetPasswordData", "CreateKeyPair", "ImportKeyPair", "SendCommand",
                   "StartSession", "ModifyInstanceAttribute"]
COMPUTE = ["RunInstances"]

WATCH_EVENTS = ([(n, True) for n in IAM_PERSISTENCE + MFA_REMOVAL]
                + [(n, False) for n in ["ConsoleLogin"] + LOG_TAMPERING + NETWORK_EXPOSURE
                   + DATA_SHARING + INSTANCE_ACCESS + COMPUTE])

BIG_INSTANCE_RE = re.compile(r"^(p\d|g\d|x\d|inf\d|trn\d|dl\d|hpc\d)|\.metal|\.(1[2-9]|2\d|3\d|4\d)xlarge$")
ENUM_WINDOW_SECONDS = 600
ENUM_MIN_SERVICES = 5
GLOBAL_REGION = "us-east-1"


class Aggregator:
    """Merges identical flags (same rule, what, who, IP, region) into one row."""

    def __init__(self):
        self.rows = {}

    def add(self, when, severity, category, what, who, ip, region, ref):
        key = (severity, category, what, who, ip, region)
        row = self.rows.get(key)
        if row is None:
            self.rows[key] = {"TimeUTC": when, "LastUTC": when, "Count": 1, "See": ref}
        else:
            row["Count"] += 1
            row["TimeUTC"] = min(row["TimeUTC"], when)
            row["LastUTC"] = max(row["LastUTC"], when)

    def emit(self, run):
        for (severity, category, what, who, ip, region), row in self.rows.items():
            run.flag(row["TimeUTC"], severity, category, what, who=who, source_ip=ip,
                     region=region, count=row["Count"], last_utc=row["LastUTC"], ref=row["See"])


def _who(row):
    d = row.get("_detail") or {}
    ident = d.get("userIdentity") or {}
    if ident.get("type") == "Root":
        return "root"
    return ident.get("arn") or row.get("Username") or ident.get("invokedBy")


def _params_text(row):
    d = row.get("_detail") or {}
    return json.dumps(d.get("requestParameters") or {}, sort_keys=True)


def _open_to_world(row):
    params = (row.get("_detail") or {}).get("requestParameters") or {}
    perms = (params.get("ipPermissions") or {}).get("items") or []
    for p in perms:
        for r in (p.get("ipRanges") or {}).get("items") or []:
            if r.get("cidrIp") == "0.0.0.0/0":
                return True
        for r in (p.get("ipv6Ranges") or {}).get("items") or []:
            if r.get("cidrIpv6") == "::/0":
                return True
    return params.get("cidrIp") == "0.0.0.0/0"


def _instance_types(row):
    params = (row.get("_detail") or {}).get("requestParameters") or {}
    types = {params.get("instanceType")}
    for item in ((params.get("instancesSet") or {}).get("items") or []):
        types.add(item.get("instanceType"))
    return sorted(t for t in types if t)


def classify_event(row, target):
    """Returns a list of (severity, category, what) for one CloudTrail row."""
    name = row.get("EventName") or ""
    d = row.get("_detail") or {}
    ident = d.get("userIdentity") or {}
    err = row.get("ErrorCode")
    suffix = " (failed: %s)" % err if err else ""
    region = row.get("Region")
    by_instance = "Username=%s" % target.id in (row.get("MatchedBy") or "")
    out = []

    if name == "ConsoleLogin":
        resp = d.get("responseElements") or {}
        extra = d.get("additionalEventData") or {}
        if resp.get("ConsoleLogin") == "Failure":
            out.append(("Medium", "Console sign-in", "Failed console sign-in"))
        elif ident.get("type") == "Root":
            out.append(("High", "Console sign-in", "Root user console sign-in (MFA: %s)"
                        % extra.get("MFAUsed", "unknown")))
        elif ident.get("type") == "IAMUser" and extra.get("MFAUsed") == "No":
            out.append(("High", "Console sign-in", "IAM user console sign-in without MFA"))
    elif ident.get("type") == "Root":
        out.append(("High", "Root activity", "Root user called %s%s" % (name, suffix)))

    if name in LOG_TAMPERING:
        out.append(("High", "Logging tampering", "%s%s" % (name, suffix)))
    if name in MFA_REMOVAL:
        out.append(("High", "IAM", "%s%s" % (name, suffix)))
    if name in IAM_PERSISTENCE:
        sev = "High" if ("AdministratorAccess" in _params_text(row) or by_instance) else "Medium"
        out.append((sev, "IAM change", "%s%s" % (name, suffix)))
    if name in NETWORK_EXPOSURE:
        if _open_to_world(row):
            out.append(("High", "Network exposure", "%s open to the internet%s" % (name, suffix)))
        else:
            out.append(("Medium", "Network exposure", "%s%s" % (name, suffix)))
    if name in DATA_SHARING:
        text = _params_text(row)
        shared = name in ("ModifySnapshotAttribute", "ModifyImageAttribute") and '"add"' in text
        out.append(("High" if shared else "Medium", "Data sharing",
                    "%s%s%s" % (name, " (adds a permission)" if shared else "", suffix)))
    if name == "ModifyInstanceAttribute":
        text = _params_text(row)
        if "userData" in text:
            out.append(("High", "Instance access",
                        "ModifyInstanceAttribute changing user data" + suffix))
        elif target.id in text:
            out.append(("Medium", "Instance access",
                        "ModifyInstanceAttribute on the target" + suffix))
    elif name in INSTANCE_ACCESS:
        out.append(("Medium", "Instance access", name + suffix))
    if name in COMPUTE and not err:
        types = _instance_types(row)
        big = [t for t in types if BIG_INSTANCE_RE.search(t)]
        if big:
            out.append(("High", "Compute", "RunInstances with large or GPU types %s"
                        % ", ".join(big)))
        elif region != target.region:
            out.append(("Medium", "Compute", "RunInstances in another region"))
        elif by_instance:
            out.append(("Medium", "Compute", "RunInstances with the instance's credentials"))

    if by_instance:
        ip = row.get("SourceIPAddress")
        if is_ip(ip) and ip not in target.expected_ips:
            out.append(("High", "Instance credentials", "Instance role credentials used from "
                        "an IP that is not the instance's: %s%s" % (name, suffix)))
        if err:
            out.append(("Medium", "Instance credentials", "Call failed with instance "
                        "credentials: %s (%s)" % (name, err)))
        if name == "GetCallerIdentity":
            out.append(("Info", "Instance credentials", "GetCallerIdentity with instance "
                        "credentials (common first step after stealing credentials)"))
        if region not in (target.region, GLOBAL_REGION):
            out.append(("Medium", "Unusual region", "Instance credentials used in %s" % region))
    return out


def _enumeration_bursts(rows, target):
    """Instance-credential read calls to many services within ten minutes."""
    import datetime as dt
    calls = []
    for r in rows:
        if "Username=%s" % target.id not in (r.get("MatchedBy") or ""):
            continue
        if not (r.get("EventName") or "").startswith(("List", "Get", "Describe")):
            continue
        try:
            when = dt.datetime.strptime(r["EventTime"][:19], "%Y-%m-%dT%H:%M:%S")
        except (KeyError, ValueError, TypeError):
            continue
        calls.append((when, r["EventTime"], r.get("EventSource") or "", r.get("SourceIPAddress")))
    calls.sort()
    bursts, i = [], 0
    for j in range(len(calls)):
        while (calls[j][0] - calls[i][0]).total_seconds() > ENUM_WINDOW_SECONDS:
            i += 1
        services = {c[2] for c in calls[i:j + 1]}
        if len(services) >= ENUM_MIN_SERVICES:
            if bursts and calls[i][0] <= bursts[-1]["end"]:
                bursts[-1]["end"] = calls[j][0]
                bursts[-1]["last"] = calls[j][1]
                bursts[-1]["services"] |= services
                bursts[-1]["ips"].add(calls[j][3])
                bursts[-1]["calls"] = j - bursts[-1]["start_index"] + 1
            else:
                bursts.append({"start_index": i, "end": calls[j][0], "first": calls[i][1],
                               "last": calls[j][1], "services": set(services),
                               "ips": {c[3] for c in calls[i:j + 1]}, "calls": j - i + 1})
    return bursts


def flag_cloudtrail(run, target, rows):
    agg = Aggregator()
    for r in rows:
        for severity, category, what in classify_event(r, target):
            agg.add(r.get("EventTime") or "", severity, category, what, _who(r),
                    r.get("SourceIPAddress"), r.get("Region"), "cloudtrail/timeline.csv")
    agg.emit(run)
    for b in _enumeration_bursts(rows, target):
        run.flag(b["first"], "Medium", "Enumeration",
                 "Read calls to %d services within %d minutes with instance credentials (%s)"
                 % (len(b["services"]), ENUM_WINDOW_SECONDS // 60,
                    ", ".join(sorted(s.split(".")[0] for s in b["services"]))[:300]),
                 who=target.id, source_ip=", ".join(sorted(i for i in b["ips"] if i)),
                 count=b["calls"], last_utc=b["last"], ref="cloudtrail/timeline.csv")


def flag_guardduty(run, region, findings):
    for f in findings:
        sev = f.get("Severity") or 0
        level = "High" if sev >= 7 else "Medium" if sev >= 4 else "Info"
        svc = f.get("Service") or {}
        res = f.get("Resource") or {}
        who = ((res.get("InstanceDetails") or {}).get("InstanceId")
               or (res.get("AccessKeyDetails") or {}).get("UserName"))
        action = svc.get("Action") or {}
        ip = None
        for key in ("AwsApiCallAction", "NetworkConnectionAction", "PortProbeAction"):
            a = action.get(key) or {}
            remote = a.get("RemoteIpDetails") or {}
            if remote.get("IpAddressV4"):
                ip = remote["IpAddressV4"]
                break
        first = svc.get("EventFirstSeen") or f.get("CreatedAt") or ""
        last = svc.get("EventLastSeen") or f.get("UpdatedAt") or first
        if svc.get("Archived"):
            level = "Info"
        run.flag(_iso(first), level, "GuardDuty", "%s: %s%s" % (
            f.get("Type"), f.get("Title"), " (archived)" if svc.get("Archived") else ""),
                 who=who, source_ip=ip, region=region, count=svc.get("Count") or 1,
                 last_utc=_iso(last), ref="guardduty/%s.json" % region)


def _iso(value):
    """GuardDuty times are strings like 2026-12-01T10:00:00.000Z; keep the
    same shape as the CloudTrail rows (microseconds, Z)."""
    if not value:
        return ""
    m = re.match(r"^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})(?:\.(\d+))?Z?$", str(value))
    if not m:
        return str(value)
    frac = (m.group(2) or "0")[:6].ljust(6, "0")
    return "%s.%sZ" % (m.group(1), frac)

"""Vulnerable systems (read only): Amazon Inspector findings for the target
and for other instances in its region, SSM patch compliance and software
inventory, Security Hub findings and the age of the instance's AMI."""

import datetime as dt

from ...core.evidence import Unavailable
from ...core.util import utc_now
from .session import ClientError, error_text, paginate, strip_metadata

SEVERITY_RANK = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFORMATIONAL": 4, "UNTRIAGED": 5}
REGION_FINDING_CAP = 2000
TABLE_ROWS = 25
OLD_AMI_DAYS = 180


def instance_arn(target):
    return "arn:%s:ec2:%s:%s:instance/%s" % (target.partition, target.region, target.account,
                                            target.id)


def check_services(run, aws, target):
    """Which vulnerability sources exist for this target. Fills
    run.facts["VulnerabilityServices"] and adds gaps."""
    svc = {"Inspector": None, "SsmManaged": None, "SecurityHub": None}
    with run.source("Vulnerabilities", "Inspector, SSM and Security Hub status") as s:
        try:
            st = aws.client("inspector2", target.region).batch_get_account_status(
                accountIds=[target.account])
            acct = (st.get("accounts") or [{}])[0]
            ec2_state = ((acct.get("resourceState") or {}).get("ec2") or {}).get("status")
            svc["Inspector"] = ec2_state
            svc["InspectorDetail"] = acct
        except ClientError as e:
            svc["InspectorError"] = error_text(e)
            s.partial("Inspector status: %s" % error_text(e))
        try:
            info = aws.client("ssm", target.region).describe_instance_information(
                Filters=[{"Key": "InstanceIds", "Values": [target.id]}]
            ).get("InstanceInformationList", [])
            svc["SsmManaged"] = bool(info)
            svc["SsmInstanceInformation"] = info
        except ClientError as e:
            svc["SsmError"] = error_text(e)
            s.partial("SSM status: %s" % error_text(e))
        try:
            hub = strip_metadata(aws.client("securityhub", target.region).describe_hub())
            svc["SecurityHub"] = True
            svc["SecurityHubDetail"] = hub
        except ClientError as e:
            code = e.response.get("Error", {}).get("Code", "")
            if code in ("InvalidAccessException", "ResourceNotFoundException"):
                svc["SecurityHub"] = False
            else:
                svc["SecurityHubError"] = error_text(e)
                s.partial("Security Hub status: %s" % error_text(e))
        s.records = 3
        run.write_json(s, "vulnerabilities/services.json", svc)
    run.facts["VulnerabilityServices"] = {k: svc[k] for k in ("Inspector", "SsmManaged",
                                                              "SecurityHub")}
    if svc["Inspector"] is not None and svc["Inspector"] != "ENABLED":
        run.gap("Medium", "Vulnerabilities", "Amazon Inspector EC2 scanning is %s in %s, so "
                "there is no CVE data for the instance or its neighbours." % (
                    svc["Inspector"], target.region))
    if svc["SsmManaged"] is False:
        run.gap("Medium", "Vulnerabilities", "The instance is not managed by Systems Manager, "
                "so there is no patch compliance or software inventory.")
    if svc["SecurityHub"] is False:
        run.gap("Info", "Vulnerabilities", "Security Hub is not enabled in %s." % target.region)
    return svc


def _inspector_row(f):
    vuln = f.get("packageVulnerabilityDetails") or {}
    pkgs = vuln.get("vulnerablePackages") or []
    score = (f.get("inspectorScore") if f.get("inspectorScore") is not None else "")
    return {"CVE": vuln.get("vulnerabilityId") or f.get("title"),
            "Severity": f.get("severity"), "Score": score,
            "ExploitAvailable": f.get("exploitAvailable"),
            "Package": ", ".join("%s %s" % (p.get("name"), p.get("version")) for p in pkgs[:3]),
            "FixedIn": ", ".join(p.get("fixedInVersion") or "" for p in pkgs[:3]),
            "Status": f.get("status"), "FirstObserved": f.get("firstObservedAt")}


def _sort_key(f):
    return (SEVERITY_RANK.get(f.get("severity"), 9), -(f.get("inspectorScore") or 0))


def collect(run, aws, target):
    svc = check_services(run, aws, target)
    facts = {}
    run.facts["Vulnerabilities"] = facts
    insp = aws.client("inspector2", target.region)

    with run.source("Vulnerabilities", "Inspector findings for the instance") as s:
        if svc["Inspector"] not in ("ENABLED", None):
            raise Unavailable("Inspector EC2 scanning is %s" % svc["Inspector"])
        findings = list(paginate(insp, "list_findings", "findings", filterCriteria={
            "resourceId": [{"comparison": "EQUALS", "value": target.id}]}))
        findings.sort(key=_sort_key)
        s.records = len(findings)
        run.write_json(s, "vulnerabilities/inspector-instance.json", findings)
        active = [f for f in findings if f.get("status") == "ACTIVE"]
        facts["InstanceFindings"] = {
            sev: sum(1 for f in active if f.get("severity") == sev) for sev in SEVERITY_RANK}
        facts["InstanceExploitable"] = sum(1 for f in active
                                           if f.get("exploitAvailable") == "YES")
        facts["InstanceTop"] = [_inspector_row(f) for f in active[:TABLE_ROWS]]
        crit = [f for f in active if f.get("severity") in ("CRITICAL", "HIGH")
                and f.get("exploitAvailable") == "YES"]
        if crit:
            run.lead("%d critical/high CVEs with a known exploit on the instance" % len(crit),
                     ", ".join(_inspector_row(f)["CVE"] for f in crit[:10]),
                     "vulnerabilities/inspector-instance.json")

    with run.source("Vulnerabilities", "Inspector: other exposed instances in %s"
                    % target.region) as s:
        if svc["Inspector"] not in ("ENABLED", None):
            raise Unavailable("Inspector EC2 scanning is %s" % svc["Inspector"])
        crit = {"resourceType": [{"comparison": "EQUALS", "value": "AWS_EC2_INSTANCE"}],
                "findingStatus": [{"comparison": "EQUALS", "value": "ACTIVE"}],
                "severity": [{"comparison": "EQUALS", "value": "CRITICAL"},
                             {"comparison": "EQUALS", "value": "HIGH"}],
                "exploitAvailable": [{"comparison": "EQUALS", "value": "YES"}]}
        per = {}
        n = 0
        for f in paginate(insp, "list_findings", "findings", filterCriteria=crit):
            n += 1
            for res in f.get("resources") or []:
                rid = res.get("id")
                if not rid or rid == target.id:
                    continue
                ec2d = (res.get("details") or {}).get("awsEc2Instance") or {}
                row = per.setdefault(rid, {"InstanceId": rid, "Critical": 0, "High": 0,
                                           "SameVpc": ec2d.get("vpcId") == target.vpc_id,
                                           "VpcId": ec2d.get("vpcId"),
                                           "PublicIp": bool(ec2d.get("ipV4Addresses")
                                                            and any(not a.startswith(("10.", "172.", "192.168."))
                                                                    for a in ec2d.get("ipV4Addresses"))),
                                           "CVEs": []})
                row["Critical" if f.get("severity") == "CRITICAL" else "High"] += 1
                cve = (f.get("packageVulnerabilityDetails") or {}).get("vulnerabilityId")
                if cve and len(row["CVEs"]) < 5 and cve not in row["CVEs"]:
                    row["CVEs"].append(cve)
            if n >= REGION_FINDING_CAP:
                s.partial("Stopped at %d findings" % REGION_FINDING_CAP)
                break
        rows = sorted(per.values(), key=lambda r: (not r["SameVpc"], -r["Critical"], -r["High"]))
        s.records = len(rows)
        run.write_json(s, "vulnerabilities/inspector-region-exposed-instances.json", rows)
        facts["OtherExposedInstances"] = rows
        same = [r for r in rows if r["SameVpc"]]
        if same:
            run.lead("%d other instance(s) in the same VPC have exploitable critical/high CVEs"
                     % len(same), "Likely lateral movement targets: %s"
                     % ", ".join(r["InstanceId"] for r in same[:10]),
                     "vulnerabilities/inspector-region-exposed-instances.json")

    ssm = aws.client("ssm", target.region)
    with run.source("Vulnerabilities", "SSM patch compliance") as s:
        if svc["SsmManaged"] is False:
            raise Unavailable("Instance is not managed by Systems Manager")
        states = ssm.describe_instance_patch_states(InstanceIds=[target.id]).get(
            "InstancePatchStates", [])
        patches = list(paginate(ssm, "describe_instance_patches", "Patches", InstanceId=target.id,
                                Filters=[{"Key": "State", "Values": [
                                    "Missing", "Failed", "InstalledPendingReboot"]}]))
        compliance = list(paginate(ssm, "list_compliance_items", "ComplianceItems",
                                   ResourceIds=[target.id], ResourceTypes=["ManagedInstance"]))
        s.records = len(patches) + len(states)
        run.write_json(s, "vulnerabilities/ssm-patches.json",
                       {"PatchStates": states, "MissingOrFailed": patches,
                        "ComplianceItems": compliance})
        if states:
            st = states[0]
            facts["Patch"] = {k: st.get(k) for k in (
                "MissingCount", "FailedCount", "InstalledPendingRebootCount",
                "CriticalNonCompliantCount", "SecurityNonCompliantCount",
                "OperationEndTime", "Operation", "BaselineId")}
        facts["MissingPatches"] = [{"Title": p.get("Title"), "KB": p.get("KBId"),
                                    "Severity": p.get("Severity"), "State": p.get("State"),
                                    "CVEs": p.get("CVEIds")} for p in patches[:TABLE_ROWS]]

    with run.source("Vulnerabilities", "SSM software inventory") as s:
        if svc["SsmManaged"] is False:
            raise Unavailable("Instance is not managed by Systems Manager")
        entries, token = [], None
        while True:
            kw = {"InstanceId": target.id, "TypeName": "AWS:Application", "MaxResults": 50}
            if token:
                kw["NextToken"] = token
            resp = ssm.list_inventory_entries(**kw)
            entries += resp.get("Entries", [])
            token = resp.get("NextToken")
            if not token:
                break
        s.records = len(entries)
        run.write_json(s, "vulnerabilities/ssm-inventory-applications.json", entries)

    with run.source("Vulnerabilities", "Security Hub findings for the instance") as s:
        if svc["SecurityHub"] is False:
            raise Unavailable("Security Hub is not enabled")
        hub = aws.client("securityhub", target.region)
        findings = list(paginate(hub, "get_findings", "Findings", Filters={
            "ResourceId": [{"Value": instance_arn(target), "Comparison": "EQUALS"}],
            "RecordState": [{"Value": "ACTIVE", "Comparison": "EQUALS"}]}))
        s.records = len(findings)
        run.write_json(s, "vulnerabilities/securityhub-instance.json", findings)
        failed = [f for f in findings if (f.get("Compliance") or {}).get("Status") == "FAILED"
                  or (f.get("Severity") or {}).get("Label") in ("CRITICAL", "HIGH")]
        facts["SecurityHub"] = [{"Title": f.get("Title"),
                                 "Severity": (f.get("Severity") or {}).get("Label"),
                                 "Compliance": (f.get("Compliance") or {}).get("Status"),
                                 "Generator": f.get("GeneratorId")}
                                for f in sorted(failed, key=lambda f: SEVERITY_RANK.get(
                                    (f.get("Severity") or {}).get("Label"), 9))[:TABLE_ROWS]]

    with run.source("Vulnerabilities", "AMI age") as s:
        image_id = target.instance.get("ImageId")
        if not image_id:
            raise Unavailable("No image ID")
        images = aws.client("ec2", target.region).describe_images(ImageIds=[image_id]).get("Images", [])
        run.write_json(s, "vulnerabilities/ami.json", images)
        if not images:
            raise Unavailable("AMI %s is no longer visible (deregistered or not shared)" % image_id)
        s.records = 1
        img = images[0]
        created = img.get("CreationDate")
        age = None
        if created:
            when = dt.datetime.strptime(created[:19], "%Y-%m-%dT%H:%M:%S").replace(tzinfo=dt.timezone.utc)
            age = (utc_now() - when).days
        facts["Ami"] = {"ImageId": image_id, "Name": img.get("Name"), "CreationDate": created,
                        "AgeDays": age, "DeprecationTime": img.get("DeprecationTime"),
                        "Owner": img.get("ImageOwnerAlias") or img.get("OwnerId")}


def summary_tables(run):
    facts = run.facts.get("Vulnerabilities") or {}
    tables = []
    counts = facts.get("InstanceFindings")
    overview = {"Inspector": (run.facts.get("VulnerabilityServices") or {}).get("Inspector"),
                "SSM managed": (run.facts.get("VulnerabilityServices") or {}).get("SsmManaged"),
                "Security Hub": (run.facts.get("VulnerabilityServices") or {}).get("SecurityHub")}
    if counts:
        overview.update({"Critical CVEs": counts.get("CRITICAL"), "High CVEs": counts.get("HIGH"),
                         "With exploit": facts.get("InstanceExploitable")})
    if facts.get("Patch"):
        overview.update({"Missing patches": facts["Patch"].get("MissingCount"),
                         "Failed patches": facts["Patch"].get("FailedCount"),
                         "Last patch scan": facts["Patch"].get("OperationEndTime")})
    if facts.get("Ami"):
        overview.update({"AMI": facts["Ami"]["ImageId"], "AMI age (days)": facts["Ami"]["AgeDays"]})
    if run.facts.get("VulnerabilityServices"):
        tables.append(("Vulnerable systems: overview", [overview]))
    tables.append(("Vulnerable systems: instance CVEs (Inspector, worst first)",
                   facts.get("InstanceTop") or []))
    tables.append(("Vulnerable systems: missing or failed patches (SSM)",
                   facts.get("MissingPatches") or []))
    tables.append(("Vulnerable systems: Security Hub findings", facts.get("SecurityHub") or []))
    tables.append(("Vulnerable systems: other instances with exploitable critical/high CVEs",
                   [dict(r, CVEs=", ".join(r["CVEs"])) for r in
                    (facts.get("OtherExposedInstances") or [])[:TABLE_ROWS]]))
    return tables


OLD_AMI = OLD_AMI_DAYS

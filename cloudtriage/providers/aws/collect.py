"""AWS collection: preserve, scene, log sources, logs, vulnerabilities."""

import base64
import binascii
import csv
import datetime as dt
import getpass
import io
import json
import os
import platform
import re
import socket
import threading
import time
from concurrent.futures import ThreadPoolExecutor

from ... import VERSION
from ...core import evidence
from ...core.evidence import PROBLEM_STATUSES, Run, Unavailable
from ...core.brief import build_redacted_bundle
from ...core.redact import Redactor
from ...core.util import (UTC, is_ip, json_default, parse_when, progress, safe_name,
                          sha256_file, to_json, utc_iso, utc_now)
from . import detections, recommend, vulns
from .session import (BotoCoreError, ClientError, GuardViolation, boto3, classify,
                      error_text, is_denied, paginate, strip_metadata)

TOOL = "cloudtriage aws"
EVENT_HISTORY_DAYS = 90
TAG_PREFIX = "CloudTriage"
SINGLE_PUT_LIMIT = 5 * 1024 ** 3


class Target:
    """What the collector knows about the instance after preflight."""

    def __init__(self, instance, region, account, partition="aws"):
        self.instance = instance
        self.region = region
        self.account = account
        self.partition = partition
        self.id = instance["InstanceId"]
        self.vpc_id = instance.get("VpcId")
        self.subnet_id = instance.get("SubnetId")
        self.enis = [e["NetworkInterfaceId"] for e in instance.get("NetworkInterfaces", [])]
        self.sg_ids = sorted({g["GroupId"] for e in instance.get("NetworkInterfaces", [])
                              for g in e.get("Groups", [])}
                             | {g["GroupId"] for g in instance.get("SecurityGroups", [])})
        self.subnet_ids = sorted({e.get("SubnetId") for e in instance.get("NetworkInterfaces", [])
                                  if e.get("SubnetId")} | ({self.subnet_id} if self.subnet_id else set()))
        self.volume_ids = [m["Ebs"]["VolumeId"] for m in instance.get("BlockDeviceMappings", [])
                           if "Ebs" in m]
        profile = instance.get("IamInstanceProfile") or {}
        self.profile_arn = profile.get("Arn")
        self.profile_name = self.profile_arn.rsplit("/", 1)[-1] if self.profile_arn else None
        self.role_names = []
        self.expected_ips = set()
        for e in instance.get("NetworkInterfaces", []):
            for p in e.get("PrivateIpAddresses", []):
                self.expected_ips.add(p.get("PrivateIpAddress"))
                assoc = p.get("Association") or {}
                if assoc.get("PublicIp"):
                    self.expected_ips.add(assoc["PublicIp"])
            for v6 in e.get("Ipv6Addresses", []):
                self.expected_ips.add(v6.get("Ipv6Address"))
        for key in ("PublicIpAddress", "PrivateIpAddress"):
            if instance.get(key):
                self.expected_ips.add(instance[key])
        self.expected_ips.discard(None)

    def summary(self):
        tags = {t["Key"]: t["Value"] for t in self.instance.get("Tags", [])}
        return {"InstanceId": self.id, "Region": self.region, "Account": self.account,
                "Name": tags.get("Name"), "State": self.instance.get("State", {}).get("Name"),
                "InstanceType": self.instance.get("InstanceType"),
                "LaunchTime": self.instance.get("LaunchTime"),
                "VpcId": self.vpc_id, "SubnetIds": self.subnet_ids,
                "NetworkInterfaces": self.enis, "SecurityGroups": self.sg_ids,
                "Volumes": self.volume_ids, "InstanceProfile": self.profile_arn,
                "Roles": self.role_names}


def b64_or_raw(text):
    """Base64-decodes an API field; keeps the text as is if it is not base64
    (the raw API response is saved alongside in any case)."""
    try:
        return base64.b64decode(text, validate=True)
    except (binascii.Error, ValueError):
        return text.encode("utf-8") if isinstance(text, str) else bytes(text)


def describe_target(aws, instance_id, region):
    sts = aws.client("sts", region)
    identity = strip_metadata(sts.get_caller_identity())
    ec2 = aws.client("ec2", region)
    resp = ec2.describe_instances(InstanceIds=[instance_id])
    instances = [i for r in resp.get("Reservations", []) for i in r.get("Instances", [])]
    if not instances:
        raise ValueError("Instance %s not found in %s" % (instance_id, region))
    partition = (identity.get("Arn") or "arn:aws:").split(":")[1] or "aws"
    target = Target(instances[0], region, identity["Account"], partition)
    return target, identity


def enabled_regions(aws, region):
    ec2 = aws.client("ec2", region)
    resp = ec2.describe_regions(Filters=[{"Name": "opt-in-status",
                                          "Values": ["opt-in-not-required", "opted-in"]}])
    return sorted(r["RegionName"] for r in resp.get("Regions", []))


# --------------------------------------------------------------------------
# 1. Preserve: EBS snapshots
# --------------------------------------------------------------------------

def preserve_snapshots(run, aws, target, args):
    with run.source("Preserve", "EBS snapshots of attached volumes") as s:
        if not target.volume_ids:
            raise Unavailable("No EBS volumes attached")
        ec2 = aws.client("ec2", target.region)
        tags = [{"Key": TAG_PREFIX + ":Run", "Value": run.name},
                {"Key": TAG_PREFIX + ":Instance", "Value": target.id}]
        if args.case_id:
            tags.append({"Key": TAG_PREFIX + ":Case", "Value": args.case_id[:256]})
        description = ("CloudTriage %s %s" % (run.name, args.case_id or "")).strip()[:255]
        resp = ec2.create_snapshots(
            InstanceSpecification={"InstanceId": target.id, "ExcludeBootVolume": False},
            Description=description,
            TagSpecifications=[{"ResourceType": "snapshot", "Tags": tags}],
            CopyTagsFromSource="volume")
        snaps = resp.get("Snapshots", [])
        ids = [x["SnapshotId"] for x in snaps]
        s.records = len(ids)
        locks = []
        if args.snapshot_lock_days:
            for sid in ids:
                try:
                    locks.append(strip_metadata(ec2.lock_snapshot(
                        SnapshotId=sid, LockMode="governance",
                        LockDuration=args.snapshot_lock_days)))
                except ClientError as e:
                    locks.append({"SnapshotId": sid, "Error": error_text(e)})
                    s.partial("Lock failed for %s: %s" % (sid, error_text(e)))
        if args.wait_snapshots and ids:
            progress("    waiting for %d snapshot(s) to complete" % len(ids))
            ec2.get_waiter("snapshot_completed").wait(
                SnapshotIds=ids, WaiterConfig={"Delay": 30, "MaxAttempts": 240})
        final = ec2.describe_snapshots(SnapshotIds=ids).get("Snapshots", []) if ids else []
        run.facts["Snapshots"] = [
            {"SnapshotId": x.get("SnapshotId"), "VolumeId": x.get("VolumeId"),
             "State": x.get("State"), "StartTime": x.get("StartTime"),
             "VolumeSize": x.get("VolumeSize"), "Encrypted": x.get("Encrypted"),
             "KmsKeyId": x.get("KmsKeyId")} for x in final]
        run.write_json(s, "preserve/snapshots.json",
                       {"CreateSnapshots": strip_metadata(resp), "Locks": locks,
                        "DescribeSnapshots": final})
        missing = set(target.volume_ids) - {x.get("VolumeId") for x in snaps}
        if missing:
            s.partial("No snapshot for %s" % ", ".join(sorted(missing)))


# --------------------------------------------------------------------------
# 2. Scene
# --------------------------------------------------------------------------

def collect_scene(run, aws, target, identity):
    ec2 = aws.client("ec2", target.region)
    iid = target.id

    with run.source("Scene", "Caller identity") as s:
        run.write_json(s, "scene/caller-identity.json", identity)

    with run.source("Scene", "Instance") as s:
        s.records = 1
        run.write_json(s, "scene/instance.json", target.instance)

    with run.source("Scene", "Instance attributes and user data") as s:
        attrs = {}
        for attr in ("userData", "disableApiTermination", "disableApiStop",
                     "instanceInitiatedShutdownBehavior", "sourceDestCheck"):
            try:
                attrs[attr] = strip_metadata(ec2.describe_instance_attribute(
                    InstanceId=iid, Attribute=attr))
            except ClientError as e:
                attrs[attr] = {"Error": error_text(e)}
                if is_denied(e):
                    s.partial("%s denied" % attr)
        run.write_json(s, "scene/instance-attributes.json", attrs)
        s.records = len(attrs)
        user_data = ((attrs.get("userData") or {}).get("UserData") or {}).get("Value")
        if user_data:
            run.write_bytes(s, "scene/user-data.bin", b64_or_raw(user_data))

    with run.source("Scene", "Network interfaces") as s:
        enis = list(paginate(ec2, "describe_network_interfaces", "NetworkInterfaces",
                             Filters=[{"Name": "attachment.instance-id", "Values": [iid]}]))
        s.records = len(enis)
        run.write_json(s, "scene/network-interfaces.json", enis)
        for e in enis:
            assoc = e.get("Association") or {}
            if assoc.get("PublicIp"):
                target.expected_ips.add(assoc["PublicIp"])

    with run.source("Scene", "Security groups") as s:
        if not target.sg_ids:
            raise Unavailable("No security groups")
        groups = ec2.describe_security_groups(GroupIds=target.sg_ids).get("SecurityGroups", [])
        rules = list(paginate(ec2, "describe_security_group_rules", "SecurityGroupRules",
                              Filters=[{"Name": "group-id", "Values": target.sg_ids}]))
        s.records = len(groups)
        run.write_json(s, "scene/security-groups.json",
                       {"SecurityGroups": groups, "SecurityGroupRules": rules})

    with run.source("Scene", "EBS volumes") as s:
        vols = list(paginate(ec2, "describe_volumes", "Volumes",
                             Filters=[{"Name": "attachment.instance-id", "Values": [iid]}]))
        s.records = len(vols)
        run.write_json(s, "scene/volumes.json", vols)

    with run.source("Scene", "Subnet, VPC, route tables, network ACLs, NAT gateways") as s:
        if not target.vpc_id:
            raise Unavailable("Instance is not in a VPC")
        net = {
            "Subnets": ec2.describe_subnets(SubnetIds=target.subnet_ids).get("Subnets", []),
            "Vpcs": ec2.describe_vpcs(VpcIds=[target.vpc_id]).get("Vpcs", []),
            "RouteTables": list(paginate(ec2, "describe_route_tables", "RouteTables",
                                         Filters=[{"Name": "vpc-id", "Values": [target.vpc_id]}])),
            "NetworkAcls": list(paginate(ec2, "describe_network_acls", "NetworkAcls",
                                         Filters=[{"Name": "vpc-id", "Values": [target.vpc_id]}])),
            "NatGateways": list(paginate(ec2, "describe_nat_gateways", "NatGateways",
                                         Filter=[{"Name": "vpc-id", "Values": [target.vpc_id]}])),
        }
        for nat in net["NatGateways"]:
            for a in nat.get("NatGatewayAddresses", []):
                if a.get("PublicIp"):
                    target.expected_ips.add(a["PublicIp"])
        s.records = sum(len(v) for v in net.values())
        run.write_json(s, "scene/network-context.json", net)

    with run.source("Scene", "IAM instance profile and role") as s:
        assocs = list(paginate(ec2, "describe_iam_instance_profile_associations",
                               "IamInstanceProfileAssociations",
                               Filters=[{"Name": "instance-id", "Values": [iid]}]))
        out = {"Associations": assocs, "InstanceProfile": None, "Roles": []}
        if not target.profile_name:
            run.write_json(s, "scene/iam-role.json", out)
            raise Unavailable("No instance profile attached")
        iam = aws.client("iam", target.region)
        prof = iam.get_instance_profile(InstanceProfileName=target.profile_name)["InstanceProfile"]
        out["InstanceProfile"] = prof
        for role in prof.get("Roles", []):
            name = role["RoleName"]
            target.role_names.append(name)
            detail = {"Role": iam.get_role(RoleName=name)["Role"],
                      "AttachedPolicies": [], "InlinePolicies": []}
            for ap in paginate(iam, "list_attached_role_policies", "AttachedPolicies", RoleName=name):
                pol = iam.get_policy(PolicyArn=ap["PolicyArn"])["Policy"]
                ver = iam.get_policy_version(PolicyArn=ap["PolicyArn"],
                                             VersionId=pol["DefaultVersionId"])["PolicyVersion"]
                detail["AttachedPolicies"].append({"Policy": pol, "DefaultVersion": ver})
            for pname in paginate(iam, "list_role_policies", "PolicyNames", RoleName=name):
                detail["InlinePolicies"].append(strip_metadata(
                    iam.get_role_policy(RoleName=name, PolicyName=pname)))
            out["Roles"].append(detail)
        s.records = len(out["Roles"])
        run.write_json(s, "scene/iam-role.json", out)

    with run.source("Scene", "Console output") as s:
        try:
            resp = ec2.get_console_output(InstanceId=iid, Latest=True)
        except ClientError as e:
            if is_denied(e):
                raise
            resp = ec2.get_console_output(InstanceId=iid)
        resp = strip_metadata(resp)
        run.write_json(s, "scene/console-output.json", resp)
        if resp.get("Output"):
            s.records = 1
            run.write_bytes(s, "scene/console-output.txt", b64_or_raw(resp["Output"]))

    with run.source("Scene", "Console screenshot") as s:
        try:
            resp = ec2.get_console_screenshot(InstanceId=iid, WakeUp=False)
        except ClientError as e:
            code = e.response.get("Error", {}).get("Code", "")
            if code in ("UnsupportedOperation", "InvalidInstanceID", "IncorrectInstanceState",
                        "InvalidParameterValue"):
                raise Unavailable(error_text(e))
            raise
        if resp.get("ImageData"):
            s.records = 1
            run.write_bytes(s, "scene/console-screenshot.jpg", b64_or_raw(resp["ImageData"]))

    with run.source("Scene", "Auto Scaling membership") as s:
        asc = aws.client("autoscaling", target.region)
        members = asc.describe_auto_scaling_instances(InstanceIds=[iid]).get("AutoScalingInstances", [])
        out = {"AutoScalingInstances": members, "AutoScalingGroups": []}
        if members:
            names = sorted({m["AutoScalingGroupName"] for m in members})
            out["AutoScalingGroups"] = asc.describe_auto_scaling_groups(
                AutoScalingGroupNames=names).get("AutoScalingGroups", [])
            run.facts["AutoScalingGroup"] = names[0]
            run.lead("Instance is in Auto Scaling group %s" % names[0],
                     "A scale-in or failed health check can terminate it and delete its "
                     "volumes. See Recommended actions.",
                     "scene/autoscaling.json")
        s.records = len(members)
        run.write_json(s, "scene/autoscaling.json", out)


# --------------------------------------------------------------------------
# 3. Log sources and gaps
# --------------------------------------------------------------------------

def management_coverage(selectors):
    """(includes management events, read/write type, has data events)."""
    mgmt, rw, data = False, None, False
    for sel in selectors.get("EventSelectors") or []:
        if sel.get("IncludeManagementEvents", True):
            mgmt = True
            rw = sel.get("ReadWriteType", "All")
        if sel.get("DataResources"):
            data = True
    for sel in selectors.get("AdvancedEventSelectors") or []:
        cats = [v for f in sel.get("FieldSelectors", []) if f.get("Field") == "eventCategory"
                for v in f.get("Equals", [])]
        if "Management" in cats:
            mgmt = True
            rw = rw or "All"
        elif cats:
            data = True
    return mgmt, rw, data


def check_cloudtrail(run, aws, target, start, report):
    with run.source("LogSources", "CloudTrail trails") as s:
        ct = aws.client("cloudtrail", target.region)
        trails = ct.describe_trails(includeShadowTrails=True).get("trailList", [])
        rows = []
        for t in trails:
            home = t.get("HomeRegion") or target.region
            hct = aws.client("cloudtrail", home)
            row = {"Trail": t}
            try:
                row["Status"] = strip_metadata(hct.get_trail_status(Name=t["TrailARN"]))
            except ClientError as e:
                row["StatusError"] = error_text(e)
                s.partial("Status of %s: %s" % (t.get("Name"), error_text(e)))
            try:
                row["Selectors"] = strip_metadata(hct.get_event_selectors(TrailName=t["TrailARN"]))
            except ClientError as e:
                row["SelectorsError"] = error_text(e)
                s.partial("Selectors of %s: %s" % (t.get("Name"), error_text(e)))
            rows.append(row)
        stores = []
        try:
            stores = ct.list_event_data_stores().get("EventDataStores", [])
        except (ClientError, BotoCoreError) as e:
            s.notes.append("CloudTrail Lake: %s" % error_text(e))
        s.records = len(rows)
        run.write_json(s, "logsources/cloudtrail-trails.json",
                       {"Trails": rows, "EventDataStores": stores})

    covering = []
    for row in rows:
        t, st = row["Trail"], row.get("Status") or {}
        mgmt, rw, data = management_coverage(row.get("Selectors") or {})
        if not row.get("Selectors") and not row.get("SelectorsError"):
            mgmt, rw = True, "All"
        in_region = t.get("IsMultiRegionTrail") or t.get("HomeRegion") == target.region
        stop = st.get("StopLoggingTime")
        if isinstance(stop, dt.datetime) and stop >= start - dt.timedelta(days=1):
            run.lead("Trail %s logging was stopped at %s" % (t.get("Name"), utc_iso(stop)),
                     "StopLogging inside or near the window is a common attacker step.",
                     "logsources/cloudtrail-trails.json")
        if st.get("LatestDeliveryError"):
            run.gap("Medium", "CloudTrail", "Trail %s has a delivery error: %s"
                    % (t.get("Name"), st["LatestDeliveryError"]))
        if st.get("IsLogging") and in_region and mgmt:
            covering.append({"Name": t.get("Name"), "Bucket": t.get("S3BucketName"),
                             "Prefix": t.get("S3KeyPrefix"), "ReadWrite": rw,
                             "DataEvents": data, "MultiRegion": t.get("IsMultiRegionTrail"),
                             "Organization": t.get("IsOrganizationTrail"),
                             "CloudWatchLogs": t.get("CloudWatchLogsLogGroupArn")})
    report["CloudTrail"] = {"CoveringTrails": covering, "EventDataStores": len(stores)}
    if not covering:
        run.gap("High", "CloudTrail",
                "No logging trail records management events in %s. Only the 90-day Event "
                "history exists (management events only), and nothing older than 90 days "
                "can be recovered." % target.region)
    else:
        if not any(c["ReadWrite"] in ("All", None) for c in covering):
            run.gap("Medium", "CloudTrail", "Covering trails record write events only; "
                    "read calls (List*, Get*, Describe*) are only in the 90-day Event history.")
        if not any(c["DataEvents"] for c in covering):
            run.gap("Medium", "CloudTrail", "No trail records data events, so S3 object reads "
                    "and writes, Lambda invokes and similar calls are not logged anywhere.")
        run.gap("Info", "CloudTrail", "This run pulls the 90-day Event history. The full trail, "
                "including data events and older events, is in %s; query it with Athena."
                % ", ".join("s3://%s/%s" % (c["Bucket"], c["Prefix"] or "") for c in covering))
    oldest = utc_now() - dt.timedelta(days=EVENT_HISTORY_DAYS)
    if start < oldest:
        run.gap("High", "CloudTrail", "The window starts %s, but Event history only reaches back "
                "to %s. Earlier events must come from a trail's S3 bucket."
                % (utc_iso(start), utc_iso(oldest)))
    return rows


def check_flow_logs(run, aws, target, report):
    flow_logs = []
    with run.source("LogSources", "VPC flow logs") as s:
        ids = [x for x in [target.vpc_id] + target.subnet_ids + target.enis if x]
        if not ids:
            raise Unavailable("Instance has no VPC resources")
        ec2 = aws.client("ec2", target.region)
        flow_logs = list(paginate(ec2, "describe_flow_logs", "FlowLogs",
                                  Filters=[{"Name": "resource-id", "Values": ids}]))
        s.records = len(flow_logs)
        run.write_json(s, "logsources/flow-logs.json", flow_logs)
    active = [f for f in flow_logs if f.get("FlowLogStatus", "ACTIVE") == "ACTIVE"]
    report["FlowLogs"] = [{"FlowLogId": f.get("FlowLogId"), "ResourceId": f.get("ResourceId"),
                           "TrafficType": f.get("TrafficType"),
                           "DestinationType": f.get("LogDestinationType"),
                           "Destination": f.get("LogDestination") or f.get("LogGroupName"),
                           "DeliverLogsStatus": f.get("DeliverLogsStatus")} for f in flow_logs]
    if not active:
        run.gap("High", "VPC flow logs", "No active flow log covers the instance's VPC, subnet "
                "or network interfaces, so there is no network record.")
    else:
        if not any(f.get("TrafficType") == "ALL" for f in active):
            run.gap("Medium", "VPC flow logs", "Flow logs capture %s traffic only, not ALL."
                    % "/".join(sorted({f.get("TrafficType") for f in active})))
        for f in active:
            if f.get("DeliverLogsStatus") == "FAILED":
                run.gap("Medium", "VPC flow logs", "Flow log %s fails to deliver: %s"
                        % (f.get("FlowLogId"), f.get("DeliverLogsErrorMessage")))
    return flow_logs


def check_dns_logs(run, aws, target, report):
    with run.source("LogSources", "Route 53 Resolver query logging") as s:
        if not target.vpc_id:
            raise Unavailable("Instance is not in a VPC")
        r53 = aws.client("route53resolver", target.region)
        assocs = list(paginate(r53, "list_resolver_query_log_config_associations",
                               "ResolverQueryLogConfigAssociations",
                               Filters=[{"Name": "ResourceId", "Values": [target.vpc_id]}]))
        s.records = len(assocs)
        run.write_json(s, "logsources/dns-query-logging.json", assocs)
        report["DnsQueryLogging"] = len(assocs)
        if not assocs:
            run.gap("Medium", "DNS", "Route 53 Resolver query logging is off for %s, so DNS "
                    "lookups (C2 domains, exfiltration) are not recorded." % target.vpc_id)


def check_guardduty(run, aws, target, regions, report):
    detectors = {}
    with run.source("LogSources", "GuardDuty detectors (%d regions)" % len(regions)) as s:
        errors = []

        def one(region):
            gd = aws.client("guardduty", region)
            ids = gd.list_detectors().get("DetectorIds", [])
            out = []
            for did in ids:
                d = strip_metadata(gd.get_detector(DetectorId=did))
                d["DetectorId"] = did
                out.append(d)
            return region, out

        with ThreadPoolExecutor(max_workers=8) as pool:
            futures = [pool.submit(one, r) for r in regions]
            for fut in futures:
                try:
                    region, out = fut.result()
                    detectors[region] = out
                except (ClientError, BotoCoreError) as e:
                    errors.append(error_text(e))
        if errors:
            s.partial("%d region(s) failed, first: %s" % (len(errors), errors[0]))
        s.records = sum(len(v) for v in detectors.values())
        run.write_json(s, "logsources/guardduty-detectors.json", detectors)
    enabled = sorted(r for r, ds in detectors.items()
                     if any(d.get("Status") == "ENABLED" for d in ds))
    report["GuardDuty"] = {"EnabledRegions": enabled,
                           "DisabledRegions": sorted(set(detectors) - set(enabled))}
    if target.region not in enabled and target.region in detectors:
        run.gap("High", "GuardDuty", "GuardDuty is not enabled in %s, so there are no findings "
                "for this instance." % target.region)
    off = sorted(set(detectors) - set(enabled))
    if off and target.region in enabled:
        run.gap("Info", "GuardDuty", "GuardDuty is off in %d of %d regions (%s). Stolen "
                "credentials used there raise no findings." % (len(off), len(detectors),
                                                               ", ".join(off)))
    return {r: [d["DetectorId"] for d in ds if d.get("Status") == "ENABLED"]
            for r, ds in detectors.items()}


def check_evidence_bucket(aws, bucket, region, retain_days):
    """Preflight for the evidence bucket. Returns a dict for the manifest."""
    s3 = aws.client("s3", region)
    s3.head_bucket(Bucket=bucket)
    info = {"Bucket": bucket, "ObjectLock": False, "DefaultRetention": None}
    try:
        conf = s3.get_object_lock_configuration(Bucket=bucket).get("ObjectLockConfiguration", {})
        info["ObjectLock"] = conf.get("ObjectLockEnabled") == "Enabled"
        info["DefaultRetention"] = (conf.get("Rule") or {}).get("DefaultRetention")
    except ClientError as e:
        code = e.response.get("Error", {}).get("Code", "")
        if code != "ObjectLockConfigurationNotFoundError":
            info["ObjectLockError"] = error_text(e)
    if retain_days and not info["ObjectLock"]:
        raise ValueError("--retain-days needs Object Lock, which is not enabled on %s" % bucket)
    return info


# --------------------------------------------------------------------------
# 4. Logs
# --------------------------------------------------------------------------

CT_FIELDS = ["EventTime", "Region", "EventName", "EventSource", "Username", "UserArn",
             "AccessKeyId", "SourceIPAddress", "UserAgent", "ErrorCode", "ReadOnly",
             "Resources", "EventId", "MatchedBy"]
def lookups_for(target, region, account_scan=True):
    """(AttributeKey, AttributeValue) pairs to look up in one region. The
    instance and role lookups follow the target; the account scan pulls
    watch-list event names (IAM changes, logging tampering, console logins...)
    for the whole account so the suspicious timeline sees them."""
    out = [("Username", target.id)]
    for name in target.role_names:
        out.append(("ResourceName", name))
    if region == target.region:
        out.append(("ResourceName", target.id))
        for rid in target.sg_ids + target.volume_ids:
            out.append(("ResourceName", rid))
    if region in ("us-east-1", target.region) and target.profile_name:
        out.append(("ResourceName", target.profile_name))
    if account_scan:
        for name, global_only in detections.WATCH_EVENTS:
            if not global_only or region == "us-east-1":
                out.append(("EventName", name))
    seen, uniq = set(), []
    for item in out:
        if item not in seen:
            seen.add(item)
            uniq.append(item)
    return uniq


def collect_cloudtrail(run, aws, target, regions, start, end, max_events, account_scan=True):
    """Event history lookups in every region, in parallel (LookupEvents is
    rate limited per region, so regions do not slow each other down)."""
    all_events = {}
    lock = threading.Lock()
    lookup_start = max(start, utc_now() - dt.timedelta(days=EVENT_HISTORY_DAYS))

    def one(region):
        ct = aws.client("cloudtrail", region)
        with run.source("CloudTrail", "Event history %s" % region) as s:
            for key, value in lookups_for(target, region, account_scan):
                rel = "cloudtrail/%s/%s-%s.jsonl" % (region, key, safe_name(value))
                count = 0
                with run.stream(s, rel) as w:
                    pages = ct.get_paginator("lookup_events").paginate(
                        LookupAttributes=[{"AttributeKey": key, "AttributeValue": value}],
                        StartTime=lookup_start, EndTime=end)
                    for page in pages:
                        for ev in page.get("Events", []):
                            w.write(to_json(ev, indent=None) + "\n")
                            count += 1
                            with lock:
                                prev = all_events.get(ev["EventId"])
                                if prev is None:
                                    all_events[ev["EventId"]] = (region, ev, {"%s=%s" % (key, value)})
                                else:
                                    prev[2].add("%s=%s" % (key, value))
                        if count >= max_events:
                            break
                s.records += count
                if count >= max_events:
                    s.partial("%s=%s stopped at --max-events %d" % (key, value, max_events))

    with ThreadPoolExecutor(max_workers=8) as pool:
        list(pool.map(one, regions))

    with run.source("CloudTrail", "Merged timeline") as s:
        rows = []
        for region, ev, matched in all_events.values():
            try:
                detail = json.loads(ev.get("CloudTrailEvent") or "{}")
            except ValueError:
                detail = {}
            ident = detail.get("userIdentity") or {}
            rows.append({
                "EventTime": json_default(ev.get("EventTime")) if ev.get("EventTime") else "",
                "Region": detail.get("awsRegion", region),
                "EventName": ev.get("EventName"), "EventSource": ev.get("EventSource"),
                "Username": ev.get("Username"), "UserArn": ident.get("arn"),
                "AccessKeyId": ev.get("AccessKeyId") or ident.get("accessKeyId"),
                "SourceIPAddress": detail.get("sourceIPAddress"),
                "UserAgent": detail.get("userAgent"), "ErrorCode": detail.get("errorCode"),
                "ReadOnly": ev.get("ReadOnly"),
                "Resources": ";".join("%s:%s" % (r.get("ResourceType"), r.get("ResourceName"))
                                      for r in ev.get("Resources") or []),
                "EventId": ev.get("EventId"), "MatchedBy": ";".join(sorted(matched)),
                "_detail": detail})
        rows.sort(key=lambda r: (r["EventTime"], r["EventId"] or ""))
        buf = io.StringIO()
        wr = csv.DictWriter(buf, fieldnames=CT_FIELDS, lineterminator="\n",
                            extrasaction="ignore")
        wr.writeheader()
        for r in rows:
            wr.writerow(r)
        run.write_text(s, "cloudtrail/timeline.csv", buf.getvalue())
        s.records = len(rows)

    credential_use_lead(run, target, rows)
    detections.flag_cloudtrail(run, target, rows)
    errors = [r for r in rows if r["ErrorCode"] and "Username=%s" % target.id in r["MatchedBy"]]
    if errors:
        names = sorted({r["EventName"] for r in errors})
        run.lead("%d failed API calls with the instance's role credentials" % len(errors),
                 "Denied or failed calls often mean someone is probing what the credentials "
                 "can do. Calls: %s" % ", ".join(names[:15]), "cloudtrail/timeline.csv")
    return rows


def credential_use_lead(run, target, rows):
    """Instance role credentials are issued with the instance ID as the session
    name, so Username = instance ID finds every call made with them. A source
    IP that is not the instance's own (or its NAT gateway's) suggests the
    credentials were taken off the box."""
    outside = {}
    for r in rows:
        if "Username=%s" % target.id not in r["MatchedBy"]:
            continue
        ip = r["SourceIPAddress"]
        if not is_ip(ip) or ip in target.expected_ips:
            continue
        o = outside.setdefault(ip, {"SourceIPAddress": ip, "Calls": 0, "First": r["EventTime"],
                                    "Last": r["EventTime"], "EventNames": set(),
                                    "UserAgents": set(), "Regions": set()})
        o["Calls"] += 1
        o["Last"] = max(o["Last"], r["EventTime"])
        o["First"] = min(o["First"], r["EventTime"])
        o["EventNames"].add(r["EventName"])
        o["UserAgents"].add(r["UserAgent"] or "")
        o["Regions"].add(r["Region"] or "")
    if outside:
        items = sorted(outside.values(), key=lambda o: o["First"])
        run.write_json(None, "leads/instance-credentials-other-ips.json",
                       {"ExpectedIPs": sorted(target.expected_ips), "OtherIPs": items})
        run.lead("Instance role credentials used from %d other IP address(es)" % len(items),
                 "%s. Could be credential theft, or a path this tool does not know about "
                 "(VPC endpoint, proxy, other NAT). Review before concluding."
                 % ", ".join(o["SourceIPAddress"] for o in items[:10]),
                 "leads/instance-credentials-other-ips.json")
        run.facts["CredentialUseFromOtherIPs"] = [o["SourceIPAddress"] for o in items]


S3_ARN_RE = re.compile(r"^arn:aws[a-z-]*:s3:::([^/]+)/?(.*)$")
FLOW_KEY_TIME_RE = re.compile(r"_(\d{8}T\d{4}Z)_")


def flow_log_prefixes(prefix, account, region, day, hive):
    if prefix and not prefix.endswith("/"):
        prefix += "/"
    if hive:
        return "%sAWSLogs/aws-account-id=%s/aws-service=vpcflowlogs/aws-region=%s/year=%04d/month=%02d/day=%02d/" % (
            prefix, account, region, day.year, day.month, day.day)
    return "%sAWSLogs/%s/vpcflowlogs/%s/%04d/%02d/%02d/" % (
        prefix, account, region, day.year, day.month, day.day)


def collect_flow_logs(run, aws, target, flow_logs, start, end, max_records, max_bytes):
    for fl in flow_logs:
        fid = fl.get("FlowLogId", "unknown")
        dest_type = fl.get("LogDestinationType", "cloud-watch-logs")
        with run.source("FlowLogs", "%s (%s, %s)" % (fid, dest_type, fl.get("ResourceId"))) as s:
            if dest_type == "cloud-watch-logs":
                _flow_logs_cwl(run, aws, target, fl, start, end, max_records, s)
            elif dest_type == "s3":
                _flow_logs_s3(run, aws, target, fl, start, end, max_bytes, s)
            else:
                raise Unavailable("Destination %s is not read by CloudTriage; fetch it from %s"
                                  % (dest_type, fl.get("LogDestination")))


def _flow_logs_cwl(run, aws, target, fl, start, end, max_records, s):
    group = fl.get("LogGroupName") or (fl.get("LogDestination") or "").split(":log-group:")[-1].split(":")[0]
    logs = aws.client("logs", target.region)
    for eni in target.enis:
        rel = "flowlogs/%s/%s.jsonl" % (safe_name(fl.get("FlowLogId")), eni)
        count = 0
        with run.stream(s, rel) as w:
            pages = logs.get_paginator("filter_log_events").paginate(
                logGroupName=group, logStreamNamePrefix=eni,
                startTime=int(start.timestamp() * 1000), endTime=int(end.timestamp() * 1000))
            for page in pages:
                for ev in page.get("events", []):
                    w.write(to_json(ev, indent=None) + "\n")
                    count += 1
                if count >= max_records:
                    s.partial("%s stopped at --max-flow-records %d" % (eni, max_records))
                    break
        s.records += count


def _flow_logs_s3(run, aws, target, fl, start, end, max_bytes, s):
    m = S3_ARN_RE.match(fl.get("LogDestination") or "")
    if not m:
        raise ValueError("Unrecognised S3 destination %r" % fl.get("LogDestination"))
    bucket, prefix = m.group(1), m.group(2)
    opts = fl.get("DestinationOptions") or {}
    hive = bool(opts.get("HiveCompatiblePartitions"))
    s3 = aws.client("s3", target.region)
    lo, hi = start - dt.timedelta(hours=1), end + dt.timedelta(hours=1)
    day = lo.date()
    keys = []
    while day <= hi.date():
        pfx = flow_log_prefixes(prefix, target.account, target.region, day, hive)
        for obj in paginate(s3, "list_objects_v2", "Contents", Bucket=bucket, Prefix=pfx):
            key = obj["Key"]
            base = key.rsplit("/", 1)[-1]
            if "_%s_" % fl.get("FlowLogId") not in base:
                continue
            tm = FLOW_KEY_TIME_RE.search(base)
            if tm:
                when = dt.datetime.strptime(tm.group(1), "%Y%m%dT%H%MZ").replace(tzinfo=UTC)
                if not lo <= when <= hi:
                    continue
            keys.append(obj)
        day += dt.timedelta(days=1)
    total, skipped = 0, []
    for obj in keys:
        if total + obj["Size"] > max_bytes:
            skipped.append(obj["Key"])
            continue
        parts = [safe_name(p) for p in obj["Key"].split("/") if p not in ("", ".", "..")]
        rel = "flowlogs/%s/s3/%s" % (safe_name(fl.get("FlowLogId")), "/".join(parts))
        body = s3.get_object(Bucket=bucket, Key=obj["Key"])["Body"]
        with run.stream(s, rel, binary=True) as w:
            for chunk in iter(lambda: body.read(1024 * 1024), b""):
                w.write(chunk)
        total += obj["Size"]
        s.records += 1
    if skipped:
        run.write_json(s, "flowlogs/%s/skipped-objects.json" % safe_name(fl.get("FlowLogId")),
                       {"Bucket": bucket, "Keys": skipped})
        s.partial("%d object(s) over --max-flow-bytes left in s3://%s" % (len(skipped), bucket))
    s.notes.append("S3 flow log files cover every interface the flow log watches, not only "
                   "this instance's")


def collect_guardduty(run, aws, target, detectors):
    for region in sorted(r for r, ids in detectors.items() if ids):
        with run.source("GuardDuty", "Findings %s" % region) as s:
            gd = aws.client("guardduty", region)
            out = {}
            for did in detectors[region]:
                criteria = []
                if region == target.region:
                    criteria.append(("instance", {"resource.instanceDetails.instanceId":
                                                  {"Equals": [target.id]}}))
                for role in target.role_names:
                    criteria.append(("role:" + role, {"resource.accessKeyDetails.userName":
                                                      {"Equals": [role]}}))
                ids = set()
                for _, crit in criteria:
                    ids.update(paginate(gd, "list_findings", "FindingIds", DetectorId=did,
                                        FindingCriteria={"Criterion": crit}))
                ids = sorted(ids)
                findings = []
                for i in range(0, len(ids), 50):
                    findings += gd.get_findings(DetectorId=did, FindingIds=ids[i:i + 50]).get("Findings", [])
                out[did] = findings
                s.records += len(findings)
            run.write_json(s, "guardduty/%s.json" % region, out)
            all_f = [f for fs in out.values() for f in fs]
            high = [f for f in all_f if (f.get("Severity") or 0) >= 7]
            if all_f:
                types = sorted({f.get("Type") for f in all_f})
                run.lead("%d GuardDuty finding(s) in %s (%d high)" % (len(all_f), region, len(high)),
                         ", ".join(types[:10]), "guardduty/%s.json" % region)
            detections.flag_guardduty(run, region, all_f)


def collect_credential_report(run, aws, region):
    with run.source("IAM", "Credential report") as s:
        iam = aws.client("iam", region)
        for _ in range(30):
            if iam.generate_credential_report().get("State") == "COMPLETE":
                break
            time.sleep(2)
        rep = iam.get_credential_report()
        s.records = max(0, rep["Content"].count(b"\n"))
        run.write_bytes(s, "iam/credential-report.csv", rep["Content"])
        run.facts["CredentialReportGeneratedUTC"] = rep.get("GeneratedTime")


def upload_evidence(aws, args, region, files, bucket_info):
    """Uploads files [(local, key)] with S3-verified SHA-256 checksums,
    never overwriting an existing object. Returns a receipt list."""
    s3 = aws.client("s3", region)
    receipt = []
    for local, key in files:
        digest = sha256_file(local)
        b64 = base64.b64encode(bytes.fromhex(digest)).decode("ascii")
        extra = {}
        if args.retain_days:
            extra["ObjectLockMode"] = args.retention_mode
            extra["ObjectLockRetainUntilDate"] = utc_now() + dt.timedelta(days=args.retain_days)
        size = os.path.getsize(local)
        if size <= SINGLE_PUT_LIMIT:
            with open(local, "rb") as f:
                s3.put_object(Bucket=args.evidence_bucket, Key=key, Body=f,
                              ChecksumAlgorithm="SHA256", ChecksumSHA256=b64,
                              IfNoneMatch="*", **extra)
        else:
            s3.upload_file(local, args.evidence_bucket, key,
                           ExtraArgs=dict(ChecksumAlgorithm="SHA256", **extra))
        head = s3.head_object(Bucket=args.evidence_bucket, Key=key, ChecksumMode="ENABLED")
        remote = head.get("ChecksumSHA256")
        verified = remote == b64 if size <= SINGLE_PUT_LIMIT else None
        receipt.append({"Local": os.path.basename(local), "Bucket": args.evidence_bucket,
                        "Key": key, "Bytes": size, "SHA256": digest,
                        "S3ChecksumSHA256": remote, "ChecksumVerified": verified,
                        "VersionId": head.get("VersionId"),
                        "ObjectLockMode": head.get("ObjectLockMode"),
                        "ObjectLockRetainUntilDate": head.get("ObjectLockRetainUntilDate"),
                        "ServerSideEncryption": head.get("ServerSideEncryption")})
        if verified is False:
            raise ValueError("S3 checksum mismatch for s3://%s/%s" % (args.evidence_bucket, key))
    return receipt


FILE_GUIDE = {
    "preserve/": "EBS snapshot IDs created by this run (CreateSnapshots, DescribeSnapshots)",
    "scene/": "State of the instance at collection time",
    "scene/instance.json": "DescribeInstances for the target",
    "scene/instance-attributes.json": "User data (base64), termination and shutdown settings",
    "scene/user-data.bin": "Decoded user data; can hold secrets and attacker changes",
    "scene/network-interfaces.json": "Network interfaces, IPs and security group attachments",
    "scene/security-groups.json": "Security groups and their rules",
    "scene/volumes.json": "Attached EBS volumes",
    "scene/network-context.json": "Subnet, VPC, route tables, network ACLs, NAT gateways",
    "scene/iam-role.json": "Instance profile, role, trust policy, attached and inline policies",
    "scene/console-output": "Serial console output (boot log)",
    "scene/console-screenshot.jpg": "Screenshot of the console",
    "scene/autoscaling.json": "Auto Scaling group membership",
    "scene/caller-identity.json": "Identity that ran the collection",
    "logsources/": "Which log sources exist and their settings",
    "cloudtrail/": "CloudTrail Event history, raw (one event per line; CloudTrailEvent is the "
                   "full record as a JSON string). File name = lookup attribute and value",
    "cloudtrail/timeline.csv": "All collected CloudTrail events, de-duplicated, oldest first",
    "flowlogs/": "VPC flow log records for the instance's interfaces in the window",
    "guardduty/": "GuardDuty findings for the instance and its role, per region",
    "iam/credential-report.csv": "IAM credential report: users, keys, MFA, last use",
    "vulnerabilities/": "Inspector CVEs, SSM patch state and inventory, Security Hub, AMI",
    "vulnerabilities/inspector-region-exposed-instances.json":
        "Other instances in the region with exploitable critical/high CVEs",
    "leads/": "Supporting data for the leads",
    "SuspiciousTimeline.csv": "Every suspicious timeline entry (the HTML and brief show a subset)",
    "Recommendations.md": "Action items for the local defender",
    "Summary.html": "Human report",
}


# --------------------------------------------------------------------------
# Subcommands
# --------------------------------------------------------------------------

def window(args):
    now = utc_now()
    start, end = parse_when(args.start, now), parse_when(args.end, now)
    if start >= end:
        raise ValueError("--start must be before --end")
    return start, min(end, now)


def check_sources(run, aws, target, args, start):
    regions = [target.region]
    try:
        regions = args.regions or enabled_regions(aws, target.region)
    except (ClientError, BotoCoreError) as e:
        run.gap("Medium", "Regions", "Could not list regions (%s); only %s was checked."
                % (error_text(e), target.region))
    if target.region not in regions:
        regions = sorted(set(regions) | {target.region})
    report = {"Regions": regions}
    check_cloudtrail(run, aws, target, start, report)
    flow_logs = check_flow_logs(run, aws, target, report)
    check_dns_logs(run, aws, target, report)
    detectors = check_guardduty(run, aws, target, regions, report)
    run.facts["LogSources"] = report
    return regions, flow_logs, detectors


def cmd_check(args, aws):
    start, _ = window(args)
    target, _ = describe_target(aws, args.instance_id, args.region)
    run = Run(None, target.id, classify)
    progress("Checking log sources for %s" % target.id)
    check_sources(run, aws, target, args, start)
    vulns.check_services(run, aws, target)
    recommend.build(run, target, args)
    print("\nLog source gaps for %s (%s):" % (target.id, target.region))
    for g in evidence.sorted_gaps(run):
        print("  [%s] %s: %s" % (g["Severity"], g["Area"], g["Detail"]))
    for item in run.leads:
        print("  [Lead] %s: %s" % (item["Lead"], item["Detail"]))
    bad = [s for s in run.sources if s.status in PROBLEM_STATUSES]
    for s in bad:
        print("  [Check %s] %s: %s" % (s.status, s.name, s.error or "; ".join(s.notes)))
    recs = [r for r in evidence.sorted_recommendations(run) if r["Key"].startswith("enable:")]
    if recs:
        print("\nTo close the gaps:")
        for r in recs:
            print("  - %s" % r["Action"])
    if args.json:
        print(to_json({"Facts": run.facts, "Gaps": run.gaps, "Leads": run.leads,
                       "Recommendations": run.recommendations,
                       "Sources": [s.as_dict() for s in run.sources]}))
    return 2 if bad or any(g["Severity"] == "High" for g in run.gaps) else 0


def summary_tables(run):
    tables = []
    if run.facts.get("Snapshots"):
        tables.append(("Snapshots", [
            {k: sn.get(k) for k in ("SnapshotId", "VolumeId", "State", "VolumeSize", "Encrypted")}
            for sn in run.facts["Snapshots"]]))
    tables += vulns.summary_tables(run)
    return tables


def cmd_collect(args, aws, command_line):
    output = os.path.realpath(args.output)
    if not os.path.isdir(output) or not os.access(output, os.W_OK):
        progress("The output directory does not exist or is not writable: %s" % output)
        return 1
    start, end = window(args)
    target, identity = describe_target(aws, args.instance_id, args.region)
    bucket_info = None
    if args.evidence_bucket:
        bucket_info = check_evidence_bucket(aws, args.evidence_bucket, args.region, args.retain_days)

    began = utc_now()
    run = evidence.start_run(output, target.id, began, classify)
    name = run.name
    print("Evidence directory: %s" % run.root)
    print("Target %s in %s, account %s, window %s to %s"
          % (target.id, target.region, target.account, utc_iso(start), utc_iso(end)))

    if args.snapshots:
        preserve_snapshots(run, aws, target, args)
    else:
        run.facts["SnapshotsTaken"] = False
        run.gap("Info", "Preservation", "No EBS snapshots were taken (they are opt-in with "
                "--snapshots). The disks are not preserved by this run.")
    collect_scene(run, aws, target, identity)
    regions, flow_logs, detectors = check_sources(run, aws, target, args, start)
    if bucket_info and not bucket_info["ObjectLock"]:
        run.gap("Medium", "Evidence bucket", "s3://%s has no Object Lock, so uploaded evidence "
                "can be deleted or overwritten by anyone with access." % args.evidence_bucket)
    run.gap("Info", "Memory", "CloudTriage does not capture memory or instance-store volumes.")
    collect_cloudtrail(run, aws, target, regions, start, end, args.max_events,
                       account_scan=not args.no_account_scan)
    collect_flow_logs(run, aws, target, flow_logs, start, end, args.max_flow_records,
                      args.max_flow_bytes)
    collect_guardduty(run, aws, target, detectors)
    if not args.no_credential_report:
        collect_credential_report(run, aws, args.region)
    if not args.no_vulnerabilities:
        vulns.collect(run, aws, target)
    recommend.build(run, target, args)

    status = "Partial" if run.problems() else "Complete"
    meta = {
        "Tool": TOOL, "ToolVersion": VERSION, "Provider": "aws",
        "CollectorSHA256": package_sha256(), "Python": platform.python_version(),
        "Boto3": getattr(boto3, "__version__", None),
        "TargetLabel": "%s (%s)" % (target.id, target.summary().get("Name") or "no Name tag"),
        "Scope": "AWS account %s, %s" % (target.account, target.region),
        "Target": target.summary(), "CaseId": args.case_id, "Examiner": args.examiner,
        "CallerIdentity": identity.get("Arn"), "CollectedFrom": socket.gethostname(),
        "ExecutedBy": getpass.getuser(), "AwsProfile": args.aws_profile,
        "CommandLine": command_line, "WindowStartUTC": utc_iso(start),
        "WindowEndUTC": utc_iso(end), "Regions": regions, "StartedUTC": utc_iso(began),
        "FinishedUTC": utc_iso(), "Status": status, "EvidenceBucket": bucket_info,
        "SummaryTables": summary_tables(run),
        "FileGuide": FILE_GUIDE,
    }
    manifest_hash, sums_hash = evidence.finalize(run, meta, aws.guard.changes)
    print("Manifest SHA-256: %s" % manifest_hash)
    print("Hash list SHA-256: %s" % sums_hash)

    uploads = []
    if not args.no_archive:
        try:
            archive = evidence.make_archive(output, name)
        except OSError as e:
            progress("Archive creation failed (%s). The evidence folder is intact." % e)
            return 1
        print("Archive file: %s" % archive)
        print("Archive SHA-256: %s" % sha256_file(archive))
        uploads = [(archive, name + ".tar.gz"), (run.path("Manifest.json"), name + ".Manifest.json")]
    elif args.evidence_bucket:
        uploads = [(run.path(x["Path"]), "%s/%s" % (name, x["Path"])) for x in run.all_files()]
        uploads += [(run.path(n), "%s/%s" % (name, n)) for n in ("Manifest.json", "SHA256SUMS")]

    if args.redact:
        try:
            bundle, map_path, skipped = build_redacted_bundle(
                run, output, Redactor())
        except OSError as e:
            progress("Redacted bundle failed (%s). The evidence is intact." % e)
            return 1
        print("Redacted bundle: %s (SHA-256 %s)" % (bundle, sha256_file(bundle)))
        print("Redaction map (keep private, do not share): %s" % map_path)
        if skipped:
            print("Left out of the redacted bundle (binary): %d file(s)" % len(skipped))

    if args.evidence_bucket:
        prefix = args.evidence_prefix or ""
        if prefix and not prefix.endswith("/"):
            prefix += "/"
        try:
            receipt = upload_evidence(aws, args, args.region,
                                      [(p, prefix + k) for p, k in uploads], bucket_info)
        except (ClientError, BotoCoreError, OSError, ValueError, GuardViolation) as e:
            progress("Upload failed: %s. Local evidence is intact." % error_text(e))
            return 1
        receipt_path = os.path.join(output, name + ".upload.json")
        with open(receipt_path, "w", encoding="utf-8") as f:
            f.write(to_json({"Run": name, "UploadedUTC": utc_iso(), "Objects": receipt}) + "\n")
        locked = all(r.get("ObjectLockMode") for r in receipt)
        print("Uploaded %d object(s) to s3://%s/%s (Object Lock: %s). Receipt: %s"
              % (len(receipt), args.evidence_bucket, prefix, "yes" if locked else "NO",
                 receipt_path))

    high = sum(1 for g in run.gaps if g["Severity"] == "High")
    flagged = sum(1 for t in run.timeline if t["Severity"] == "High")
    print("%s - %d sources, %d with errors, %d high log gaps, %d high timeline entries, "
          "%d recommendations. See Summary.html."
          % (status, len(run.sources), run.problems(), high, flagged, len(run.recommendations)))
    return 0 if status == "Complete" else 2


def package_sha256():
    """SHA-256 over every .py file of the package, in path order, so the
    manifest pins the exact collector code that ran."""
    import hashlib
    root = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    h = hashlib.sha256()
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d != "__pycache__")
        for fn in sorted(filenames):
            if fn.endswith(".py"):
                path = os.path.join(dirpath, fn)
                h.update(os.path.relpath(path, root).replace(os.sep, "/").encode("utf-8") + b"\0")
                h.update(sha256_file(path).encode("ascii") + b"\n")
    return h.hexdigest()

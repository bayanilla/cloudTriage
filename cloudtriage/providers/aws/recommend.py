"""Action items for the local defender, built from what the run found.

CloudTriage never takes these actions. Each recommendation says why, and
where it helps, gives an AWS CLI command to review and run by hand. Commands
use placeholders in angle brackets where a value has to be chosen.
"""

PRIORITY_NOW, PRIORITY_SOON, PRIORITY_LATER = "Now", "Soon", "Later"


def build(run, target, args):
    iid, region = target.id, target.region
    r = run.recommend
    high_timeline = [t for t in run.timeline if t["Severity"] == "High"]
    facts = run.facts
    other_ips = facts.get("CredentialUseFromOtherIPs") or []

    # ---- Containment suggestions (for the defender to decide) -------------
    if facts.get("AutoScalingGroup"):
        r(PRIORITY_NOW, "Stop the Auto Scaling group from terminating the instance",
          "The instance is in Auto Scaling group %s. A scale-in or failed health check would "
          "terminate it and delete its volumes. Detaching keeps it (the group launches a "
          "replacement); scale-in protection alone does not stop health-check replacement."
          % facts["AutoScalingGroup"],
          "aws autoscaling detach-instances --region %s --instance-ids %s \\\n"
          "  --auto-scaling-group-name %s --no-should-decrement-desired-capacity"
          % (region, iid, facts["AutoScalingGroup"]), key="contain:asg")

    r(PRIORITY_NOW, "Turn on termination protection and set shutdown behaviour to stop",
      "Keeps the instance and its volumes if someone tries to terminate or shut it down.",
      "aws ec2 modify-instance-attribute --region %s --instance-id %s --disable-api-termination\n"
      "aws ec2 modify-instance-attribute --region %s --instance-id %s \\\n"
      "  --instance-initiated-shutdown-behavior stop" % (region, iid, region, iid),
      key="contain:protect")

    r(PRIORITY_NOW, "Capture memory before isolating or stopping the instance, if it matters",
      "Memory (running processes, keys, injected code) is lost on stop, and isolation can cut "
      "the tools you would use to capture it. CloudTriage does not capture memory; use the "
      "Linux or Windows collector, or a memory tool over SSM, first.", key="contain:memory")

    r(PRIORITY_NOW, "Isolate the instance with a security group that has no rules",
      "Changing security groups does not end connections that are already tracked, such as "
      "an attacker's reverse shell. Check the network ACL or use an approach your team has "
      "tested for cutting existing connections. Keep the original groups in the case notes "
      "(scene/network-interfaces.json).",
      "aws ec2 create-security-group --region %s --vpc-id %s \\\n"
      "  --group-name isolation-<case> --description 'IR isolation'\n"
      "aws ec2 revoke-security-group-egress --region %s --group-id <new-sg> \\\n"
      "  --ip-permissions '[{\"IpProtocol\":\"-1\",\"IpRanges\":[{\"CidrIp\":\"0.0.0.0/0\"}]}]'\n"
      "aws ec2 modify-instance-attribute --region %s --instance-id %s --groups <new-sg>"
      % (region, target.vpc_id or "<vpc-id>", region, region, iid), key="contain:isolate")

    if target.profile_name:
        sev = PRIORITY_NOW if (other_ips or high_timeline) else PRIORITY_SOON
        r(sev, "Detach the instance's IAM role and revoke its active sessions",
          "Detaching the instance profile stops new credentials, but credentials already "
          "issued stay valid until they expire (up to hours). Revoking older sessions on the "
          "role denies them, but also affects every other instance using role %s until it "
          "fetches fresh credentials.%s" % (", ".join(target.role_names) or target.profile_name,
                                            " Instance credentials were used from other IPs: "
                                            + ", ".join(other_ips[:5]) if other_ips else ""),
          "aws ec2 describe-iam-instance-profile-associations --region %s \\\n"
          "  --filters Name=instance-id,Values=%s\n"
          "aws ec2 disassociate-iam-instance-profile --region %s --association-id <assoc-id>\n"
          "# Console: IAM > Roles > %s > Revoke sessions (adds AWSRevokeOlderSessions)"
          % (region, iid, region, (target.role_names or [target.profile_name])[0]),
          key="contain:role")

    if facts.get("SnapshotsTaken") is False and target.volume_ids:
        r(PRIORITY_NOW, "Snapshot the instance's EBS volumes",
          "This run did not take snapshots, so the disks are not preserved. Snapshots keep "
          "the disk contents if the instance is terminated or the attacker deletes data. "
          "Rerun CloudTriage with --snapshots, or take them by hand.",
          "aws ec2 create-snapshots --region %s \\\n"
          "  --instance-specification InstanceId=%s,ExcludeBootVolume=false \\\n"
          "  --description '<case> evidence' --copy-tags-from-source volume"
          % (region, iid), key="contain:take-snapshots")

    r(PRIORITY_SOON, "Do not stop or terminate the instance until evidence is secured",
      ("Check that the snapshots listed in the summary have completed and are kept, and copy "
       "them to a separate forensic account if your process requires it."
       if facts.get("SnapshotsTaken") is not False else
       "Stopping or terminating can destroy disk and memory evidence. Take snapshots first."),
      "aws ec2 describe-snapshots --region %s --filters Name=tag:CloudTriage:Instance,Values=%s"
      % (region, iid), key="contain:snapshots")

    # ---- From the suspicious timeline ------------------------------------
    cats = {t["Category"] for t in high_timeline}
    if "IAM change" in cats or "Console sign-in" in cats or "Root activity" in cats:
        r(PRIORITY_NOW, "Review and roll back unexpected IAM changes and sign-ins",
          "High-severity IAM or sign-in events are in the suspicious timeline. Disable access "
          "keys and console passwords created by the attacker and remove policies they "
          "attached; check for new users, roles and trust policy changes.",
          "aws iam list-access-keys --user-name <user>\n"
          "aws iam update-access-key --user-name <user> --access-key-id <key> --status Inactive",
          key="timeline:iam")
    if "Logging tampering" in cats:
        r(PRIORITY_NOW, "Restore logging that was stopped or changed",
          "The timeline shows a trail, flow log, GuardDuty or log group being stopped, deleted "
          "or changed. Restore it and treat the gap as a period without evidence.",
          key="timeline:logging")
    if "Network exposure" in cats:
        r(PRIORITY_NOW, "Remove security group rules that opened access to the internet",
          "The timeline shows ingress opened to 0.0.0.0/0 or ::/0.",
          "aws ec2 describe-security-group-rules --region %s --filters Name=group-id,Values=<sg>"
          % region, key="timeline:sg")
    if "Data sharing" in cats:
        r(PRIORITY_NOW, "Check for snapshots, AMIs or buckets shared outside the account",
          "The timeline shows a snapshot or image permission being added, or a bucket policy "
          "change. Remove unknown account IDs and public access.", key="timeline:share")
    if "Compute" in cats:
        r(PRIORITY_NOW, "Look for unauthorised instances (crypto mining)",
          "The timeline shows RunInstances with GPU or large instance types, or in other regions.",
          "aws ec2 describe-instances --region <region> --filters Name=instance-state-name,Values=running",
          key="timeline:compute")

    # ---- Enable missing log sources (from gaps) --------------------------
    gap_text = " ".join(g["Detail"] for g in run.gaps)
    areas = {g["Area"] for g in run.gaps if g["Severity"] in ("High", "Medium")}
    if "No logging trail" in gap_text:
        r(PRIORITY_SOON, "Create a multi-region CloudTrail trail",
          "Without a trail only 90 days of management events exist and data events are never "
          "recorded. Send it to a locked-down bucket, ideally in a separate log account.",
          "aws cloudtrail create-trail --name org-trail --s3-bucket-name <log-bucket> \\\n"
          "  --is-multi-region-trail --enable-log-file-validation\n"
          "aws cloudtrail start-logging --name org-trail", key="enable:cloudtrail")
    if "No trail records data events" in gap_text:
        r(PRIORITY_LATER, "Record S3 and Lambda data events for sensitive resources",
          "Data events show who read or wrote objects, which is what exfiltration looks like.",
          key="enable:dataevents")
    if "VPC flow logs" in areas:
        r(PRIORITY_SOON, "Enable VPC flow logs (ALL traffic) for the VPC",
          "Without flow logs there is no record of the instance's network connections.",
          "aws ec2 create-flow-logs --region %s --resource-type VPC --resource-ids %s \\\n"
          "  --traffic-type ALL --log-destination-type s3 --log-destination arn:aws:s3:::<bucket>"
          % (region, target.vpc_id or "<vpc-id>"), key="enable:flowlogs")
    if "DNS" in areas:
        r(PRIORITY_LATER, "Enable Route 53 Resolver query logging for the VPC",
          "DNS logs show command-and-control and exfiltration domains.",
          "aws route53resolver create-resolver-query-log-config --region %s --name dns-logs \\\n"
          "  --destination-arn arn:aws:s3:::<bucket>\n"
          "aws route53resolver associate-resolver-query-log-config --region %s \\\n"
          "  --resolver-query-log-config-id <id> --resource-id %s"
          % (region, region, target.vpc_id or "<vpc-id>"), key="enable:dns")
    if "GuardDuty" in areas:
        r(PRIORITY_SOON, "Enable GuardDuty in %s (and every region in use)" % region,
          "GuardDuty raises findings for credential exfiltration, mining and C2 traffic.",
          "aws guardduty create-detector --region %s --enable" % region, key="enable:guardduty")
    if "Evidence bucket" in areas:
        r(PRIORITY_LATER, "Use an evidence bucket with Object Lock",
          "Object Lock stops evidence being deleted or overwritten. It can only be turned on "
          "when the bucket is created (or through AWS support for existing buckets).",
          "aws s3api create-bucket --bucket <evidence-bucket> --object-lock-enabled-for-bucket",
          key="enable:objectlock")

    # ---- Vulnerabilities ---------------------------------------------------
    vfacts = facts.get("Vulnerabilities") or {}
    vsvc = facts.get("VulnerabilityServices") or {}
    if vsvc.get("Inspector") not in (None, "ENABLED"):
        r(PRIORITY_LATER, "Enable Amazon Inspector EC2 scanning",
          "Inspector lists CVEs on every instance, which shows how the attacker may have got in "
          "and where they could move next.",
          "aws inspector2 enable --region %s --resource-types EC2" % region,
          key="enable:inspector")
    if vsvc.get("SsmManaged") is False:
        r(PRIORITY_LATER, "Manage instances with Systems Manager",
          "SSM gives patch compliance, software inventory and a way to run response tools "
          "without opening SSH.", key="enable:ssm")
    exploitable = vfacts.get("InstanceExploitable") or 0
    if exploitable:
        r(PRIORITY_SOON, "Patch or rebuild: %d CVEs with known exploits on the instance"
          % exploitable,
          "A known exploitable CVE is a likely way in. Rebuild from a patched image rather "
          "than patching a compromised host, and check the same CVEs elsewhere.",
          key="vuln:instance")
    same_vpc = [x for x in vfacts.get("OtherExposedInstances") or [] if x.get("SameVpc")]
    if same_vpc:
        r(PRIORITY_SOON, "Check %d other exposed instances in the same VPC for compromise"
          % len(same_vpc),
          "They have exploitable critical or high CVEs and share the network with the target: "
          + ", ".join(x["InstanceId"] for x in same_vpc[:10]) + ". Consider running CloudTriage "
          "on them too.", key="vuln:neighbours")
    patch = vfacts.get("Patch") or {}
    if (patch.get("MissingCount") or 0) or (patch.get("FailedCount") or 0):
        r(PRIORITY_LATER, "Fix missing patches reported by SSM",
          "%s missing and %s failed patches." % (patch.get("MissingCount"),
                                                 patch.get("FailedCount")), key="vuln:patch")
    ami = vfacts.get("Ami") or {}
    if (ami.get("AgeDays") or 0) > 180:
        r(PRIORITY_LATER, "Rebuild from a current AMI",
          "The instance was launched from %s, which is %d days old." % (ami.get("ImageId"),
                                                                       ami["AgeDays"]),
          key="vuln:ami")

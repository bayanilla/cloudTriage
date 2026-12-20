"""AWS provider: one EC2 instance and the account around it."""

import re
import shlex

from ...core.util import progress
from .session import ApiGuard, Aws, BotoCoreError, ClientError, GuardViolation, boto3, error_text

NAME = "aws"
HELP = "Collect evidence for an EC2 instance (read-only unless you ask for snapshots or an upload)."


def add_arguments(p):
    sub = p.add_subparsers(dest="command", metavar="command")

    def common(sp):
        sp.add_argument("-i", "--instance-id", required=True)
        sp.add_argument("-r", "--region", required=True, help="Region of the instance.")
        sp.add_argument("--aws-profile", help="Named AWS CLI profile for the collection role "
                        "(default: the usual credential chain).")
        sp.add_argument("--days", type=int, metavar="N",
                        help="Window: the last N days, for example 7 or 30. Same as --start Nd.")
        sp.add_argument("--start", help="Window start: 72h, 14d, or ISO 8601 UTC (default 7d).")
        sp.add_argument("--end", default="now", help="Window end (default now).")
        sp.add_argument("--regions", type=lambda v: [x.strip() for x in v.split(",") if x.strip()],
                        help="Comma list of regions to search (default: every enabled region).")

    c = sub.add_parser("collect", help="Preserve and collect evidence.")
    common(c)
    c.add_argument("-o", "--output", required=True, help="Existing local evidence directory.")
    c.add_argument("--case-id", help="Stored in the manifest and snapshot tags.")
    c.add_argument("--examiner", help="Stored in the manifest.")
    c.add_argument("--snapshots", action="store_true",
                   help="Create EBS snapshots of the attached volumes (off by default).")
    c.add_argument("--snapshot-lock-days", type=int, metavar="N",
                   help="Lock the new snapshots in governance mode for N days.")
    c.add_argument("--wait-snapshots", action="store_true",
                   help="Wait (up to 2 hours) for snapshots to complete.")
    c.add_argument("--no-account-scan", action="store_true",
                   help="Skip the account-wide CloudTrail watch list (IAM changes, sign-ins, "
                        "logging tampering...). Only the instance and role are looked up.")
    c.add_argument("--no-credential-report", action="store_true")
    c.add_argument("--no-vulnerabilities", action="store_true",
                   help="Skip Inspector, SSM patch, Security Hub and AMI checks.")
    c.add_argument("--max-events", type=int, default=20000,
                   help="Cap per CloudTrail lookup (default 20000).")
    c.add_argument("--max-flow-records", type=int, default=1000000,
                   help="Cap per interface for CloudWatch flow logs (default 1000000).")
    c.add_argument("--max-flow-bytes", type=int, default=5 * 1024 ** 3,
                   help="Cap for S3 flow log downloads per flow log (default 5 GiB).")
    c.add_argument("--no-archive", action="store_true", help="Do not create the .tar.gz.")
    c.add_argument("--redact", action="store_true",
                   help="Also write <run>.redacted.tar.gz for sharing (for example with an LLM): "
                        "text evidence and the brief with account IDs, IPs, access key IDs, "
                        "emails and secrets replaced by consistent tokens. The token map is "
                        "written next to it and must not be shared.")
    c.add_argument("--evidence-bucket", help="Upload the archive and manifest to this S3 bucket.")
    c.add_argument("--evidence-prefix", default="", help="Key prefix in the evidence bucket.")
    c.add_argument("--retain-days", type=int, metavar="N",
                   help="Object Lock retention for uploads, in days (bucket needs Object Lock).")
    c.add_argument("--retention-mode", choices=["GOVERNANCE", "COMPLIANCE"], default="GOVERNANCE")

    k = sub.add_parser("check", help="Only report which log sources are enabled and the gaps. "
                       "Read only; writes nothing.")
    common(k)
    k.add_argument("--json", action="store_true", help="Also print the full report as JSON.")


def validate(args):
    if not re.match(r"^i-[0-9a-f]{8,17}$", args.instance_id):
        raise ValueError("Not an instance ID: %s" % args.instance_id)
    if args.days is not None:
        if args.days < 1:
            raise ValueError("--days must be 1 or more")
        if args.start:
            raise ValueError("Use --days or --start, not both")
        args.start = "%dd" % args.days
    args.start = args.start or "7d"
    if args.command == "collect":
        if args.snapshot_lock_days is not None and not 1 <= args.snapshot_lock_days <= 36500:
            raise ValueError("--snapshot-lock-days must be 1 to 36500")
        if args.snapshot_lock_days and not args.snapshots:
            raise ValueError("--snapshot-lock-days needs --snapshots")
        if args.wait_snapshots and not args.snapshots:
            raise ValueError("--wait-snapshots needs --snapshots")
        if args.retain_days is not None and args.retain_days < 1:
            raise ValueError("--retain-days must be 1 or more")
        if args.retain_days and not args.evidence_bucket:
            raise ValueError("--retain-days needs --evidence-bucket")
        for name in ("max_events", "max_flow_records", "max_flow_bytes"):
            if getattr(args, name) < 1:
                raise ValueError("--%s must be positive" % name.replace("_", "-"))


def make_guard(args):
    if args.command == "collect":
        return ApiGuard("collect", evidence_bucket=args.evidence_bucket,
                        snapshots=args.snapshots, lock=bool(args.snapshot_lock_days))
    return ApiGuard("check")


def run(args, argv, session=None):
    if boto3 is None and session is None:
        progress("boto3 is required: python3 -m pip install boto3")
        return 1
    from . import collect
    try:
        validate(args)
        aws = Aws(args.aws_profile, make_guard(args), session=session)
        if args.command == "collect":
            command_line = " ".join(shlex.quote(a) for a in ["cloudtriage"] + list(argv))
            return collect.cmd_collect(args, aws, command_line)
        return collect.cmd_check(args, aws)
    except (ClientError, BotoCoreError, ValueError, OSError, GuardViolation) as e:
        progress("Error: %s" % error_text(e))
        return 1
    except KeyboardInterrupt:
        progress("\nInterrupted. Any evidence folder is marked INCOMPLETE.")
        return 1

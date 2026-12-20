"""Offline tests for the AWS provider, against moto plus canned answers for
the APIs moto does not implement. Run: python -m unittest discover -s tests"""

import csv
import io
import json
import os
import sys
import tarfile
import tempfile
import unittest
from contextlib import redirect_stdout, redirect_stderr

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault("AWS_ACCESS_KEY_ID", "testing")
os.environ.setdefault("AWS_SECRET_ACCESS_KEY", "testing")
os.environ.setdefault("AWS_DEFAULT_REGION", "us-east-1")
os.environ.pop("AWS_PROFILE", None)

import boto3  # noqa: E402
from moto import mock_aws  # noqa: E402

from cloudtriage import cli  # noqa: E402
from cloudtriage.providers.aws.session import ApiGuard, GuardViolation  # noqa: E402
from tests import fake_aws  # noqa: E402

REGIONS = "%s,%s" % (fake_aws.REGION, fake_aws.OTHER_REGION)


class AwsTestCase(unittest.TestCase):
    def setUp(self):
        self.mock = mock_aws()
        self.mock.start()
        self.acct = fake_aws.build_account()
        self.iid = self.acct["instance_id"]
        self.out = tempfile.mkdtemp()
        self.session = boto3.Session(region_name=fake_aws.REGION)
        self.fakes = fake_aws.Fakes(self.iid)

    def tearDown(self):
        self.mock.stop()

    def run_cli(self, *args):
        """Runs the CLI; the guard is registered first by the tool, the fakes
        last, so every call (faked or not) passes the guard."""
        stdout, stderr = io.StringIO(), io.StringIO()
        fakes = self.fakes
        from cloudtriage.providers.aws import session as sess_mod
        real_init = sess_mod.Aws.__init__

        def init(this, profile, guard, session=None):
            real_init(this, profile, guard, session=session)
            this.session.events.register_last("before-parameter-build", fakes.remember)
            this.session.events.register_last("before-call", fakes)

        sess_mod.Aws.__init__ = init
        try:
            with redirect_stdout(stdout), redirect_stderr(stderr):
                code = cli.main(list(args), session=self.session)
        finally:
            sess_mod.Aws.__init__ = real_init
        self.stdout, self.stderr = stdout.getvalue(), stderr.getvalue()
        return code

    def collect(self, *extra):
        return self.run_cli("aws", "collect", "-i", self.iid, "-r", fake_aws.REGION,
                            "-o", self.out, "--regions", REGIONS, "--case-id", "IR-1", *extra)

    def run_dir(self):
        dirs = [d for d in os.listdir(self.out) if os.path.isdir(os.path.join(self.out, d))]
        self.assertEqual(len(dirs), 1, dirs)
        return os.path.join(self.out, dirs[0])


class CollectTests(AwsTestCase):
    def test_full_collection(self):
        code = self.collect("--days", "30", "--snapshots")
        self.assertIn(code, (0, 2), self.stderr)
        root = self.run_dir()
        name = os.path.basename(root)
        self.assertTrue(name.startswith(self.iid + "-"), name)
        self.assertRegex(name, r"^i-[0-9a-f]+-\d{8}T\d{6}Z$")
        self.assertFalse(os.path.exists(os.path.join(root, "INCOMPLETE")))
        self.assertTrue(os.path.exists(os.path.join(self.out, name + ".tar.gz")))
        for f in ("Manifest.json", "SHA256SUMS", "Summary.html", "LLM-Brief.md",
                  "Recommendations.md", "SuspiciousTimeline.csv", "scene/instance.json",
                  "scene/iam-role.json", "scene/user-data.bin", "preserve/snapshots.json",
                  "logsources/cloudtrail-trails.json", "cloudtrail/timeline.csv",
                  "iam/credential-report.csv", "vulnerabilities/inspector-instance.json"):
            self.assertTrue(os.path.exists(os.path.join(root, f)), f)

        manifest = json.load(open(os.path.join(root, "Manifest.json")))
        self.assertEqual(manifest["Provider"], "aws")
        self.assertEqual(manifest["CaseId"], "IR-1")
        self.assertEqual(manifest["Target"]["InstanceId"], self.iid)
        self.assertEqual(manifest["Target"]["Roles"], ["web-role"])
        problems = [r for r in manifest["Results"] if r["Status"] in ("Partial", "Failed", "Denied")]
        self.assertEqual(problems, [], json.dumps(problems, indent=1))
        self.assertEqual(code, 0)

        # Every file in the manifest is hashed correctly.
        import hashlib
        for f in manifest["Files"]:
            data = open(os.path.join(root, *f["Path"].split("/")), "rb").read()
            self.assertEqual(hashlib.sha256(data).hexdigest(), f["SHA256"], f["Path"])
            self.assertEqual(len(data), f["Bytes"])
        sums = open(os.path.join(root, "SHA256SUMS")).read()
        self.assertIn("  Manifest.json", sums)

        # Only the expected changes were made in AWS.
        ops = sorted({c["Operation"] for c in manifest["CloudChangesMade"]})
        self.assertEqual(ops, ["CreateSnapshots", "GenerateCredentialReport"])
        self.assertTrue(manifest["Facts"]["Snapshots"])

        # Flow logs for the instance's interface were pulled.
        flows = [r for r in manifest["Results"] if r["Type"] == "FlowLogs"]
        self.assertEqual(flows[0]["Records"], 5)

        # Timeline and detections.
        tl = list(csv.DictReader(open(os.path.join(root, "SuspiciousTimeline.csv"))))
        whats = " | ".join(r["What"] for r in tl)
        for expected in ("Instance role credentials used from an IP that is not the instance's",
                         "StopLogging", "IAM user console sign-in without MFA",
                         "open to the internet", "RunInstances with large or GPU types",
                         "Instance credentials used in eu-west-1", "Read calls to",
                         "InstanceCredentialExfiltration", "Call failed with instance credentials"):
            self.assertIn(expected, whats)
        self.assertEqual(tl, sorted(tl, key=lambda r: r["TimeUTC"]))
        # The instance's own IP is not flagged.
        self.assertNotIn("10.0.1.10", {r["SourceIP"] for r in tl
                                       if r["Category"] == "Instance credentials"
                                       and "not the instance's" in r["What"]})

        leads = " ".join(l["Lead"] for l in manifest["Leads"])
        self.assertIn("Instance role credentials used from 1 other IP", leads)
        self.assertIn("critical/high CVEs with a known exploit", leads)
        self.assertIn("same VPC", leads)

        gaps = {g["Area"]: g for g in manifest["Gaps"]}
        self.assertEqual(gaps["CloudTrail"]["Severity"], "High")   # no trail in the account
        self.assertIn("DNS", gaps)

        recs = [r["Action"] for r in manifest["Recommendations"]]
        self.assertTrue(any("Create a multi-region CloudTrail trail" in r for r in recs))
        self.assertTrue(any("Detach the instance's IAM role" in r for r in recs))
        self.assertTrue(any("Restore logging" in r for r in recs))
        self.assertEqual(manifest["Recommendations"][0]["Priority"], "Now")

        brief = open(os.path.join(root, "LLM-Brief.md")).read()
        for heading in ("## At a glance", "## Suspicious activity timeline", "## Leads",
                        "## Log source gaps", "## Recommended actions", "## Evidence files",
                        "Vulnerable systems"):
            self.assertIn(heading, brief)
        self.assertIn("cloudtrail/timeline.csv", brief)
        summary = open(os.path.join(root, "Summary.html")).read()
        self.assertLess(summary.index("At a glance"), summary.index("Sources</h2>"))
        self.assertIn("CVE-2024-6387", summary)

    def test_redacted_bundle(self):
        code = self.collect("--redact", "--no-vulnerabilities")
        self.assertEqual(code, 0, self.stderr)
        name = os.path.basename(self.run_dir())
        bundle = os.path.join(self.out, name + ".redacted.tar.gz")
        mapping = json.load(open(os.path.join(self.out, name + ".redaction-map.json")))
        originals = {m["Original"] for m in mapping["Map"]}
        self.assertIn(fake_aws.ATTACKER_IP, originals)
        self.assertIn("123456789012", originals)
        with tarfile.open(bundle) as tar:
            names = tar.getnames()
            self.assertIn("%s-redacted/LLM-Brief.md" % name, names)
            self.assertNotIn("%s-redacted/scene/user-data.bin" % name, names)
            text = "".join(tar.extractfile(m).read().decode() for m in tar.getmembers() if m.isfile())
        self.assertNotIn(fake_aws.ATTACKER_IP, text)
        self.assertNotIn("123456789012", text)
        self.assertNotIn("ASIAABCDEFGHIJKLMNOP", text)
        self.assertIn("PUB-IP-", text)
        # Original evidence is untouched.
        brief = open(os.path.join(self.run_dir(), "LLM-Brief.md")).read()
        self.assertIn(fake_aws.ATTACKER_IP, brief)

    def test_upload_to_object_lock_bucket(self):
        code = self.collect("--no-vulnerabilities", "--evidence-bucket", "evidence",
                            "--evidence-prefix", "cases/IR-1", "--retain-days", "1")
        self.assertEqual(code, 0, self.stderr)
        name = os.path.basename(self.run_dir())
        receipt = json.load(open(os.path.join(self.out, name + ".upload.json")))
        keys = [o["Key"] for o in receipt["Objects"]]
        self.assertEqual(keys, ["cases/IR-1/%s.tar.gz" % name, "cases/IR-1/%s.Manifest.json" % name])
        s3 = boto3.client("s3", region_name=fake_aws.REGION)
        body = s3.get_object(Bucket="evidence", Key=keys[0])["Body"].read()
        import hashlib
        self.assertEqual(hashlib.sha256(body).hexdigest(), receipt["Objects"][0]["SHA256"])
        self.assertTrue(all(o["ObjectLockMode"] == "GOVERNANCE" for o in receipt["Objects"]))

    def test_snapshots_are_off_by_default(self):
        code = self.collect("--no-vulnerabilities", "--no-credential-report")
        self.assertEqual(code, 0, self.stderr)
        root = self.run_dir()
        manifest = json.load(open(os.path.join(root, "Manifest.json")))
        self.assertEqual(manifest["CloudChangesMade"], [])
        self.assertNotIn(("ec2", "CreateSnapshots"), self.fakes.calls)
        self.assertFalse(os.path.exists(os.path.join(root, "preserve")))
        self.assertIn("Preservation", {g["Area"] for g in manifest["Gaps"]})
        rec = [r for r in manifest["Recommendations"]
               if r["Action"] == "Snapshot the instance's EBS volumes"]
        self.assertEqual(rec[0]["Priority"], "Now")
        self.assertIn("aws ec2 create-snapshots", rec[0]["How"])
        snaps = boto3.client("ec2", region_name=fake_aws.REGION).describe_snapshots(
            Filters=[{"Name": "tag-key", "Values": ["CloudTriage:Instance"]}])["Snapshots"]
        self.assertEqual(snaps, [])

    def test_flow_logs_from_s3(self):
        import gzip
        s3 = boto3.client("s3", region_name=fake_aws.REGION)
        s3.create_bucket(Bucket="flowbucket")
        ec2 = boto3.client("ec2", region_name=fake_aws.REGION)
        fl = ec2.create_flow_logs(ResourceIds=[self.acct["subnet"]], ResourceType="Subnet",
                                  TrafficType="ALL", LogDestinationType="s3",
                                  LogDestination="arn:aws:s3:::flowbucket")["FlowLogIds"][0]
        # (moto rejects destinations with a prefix; flow_log_prefixes is tested separately)
        import datetime as dt
        now = dt.datetime.now(dt.timezone.utc)
        old = now - dt.timedelta(days=20)
        for when in (now - dt.timedelta(hours=2), old):
            key = "AWSLogs/123456789012/vpcflowlogs/%s/%s/123456789012_vpcflowlogs_%s_%s_%s_abc.log.gz" % (
                fake_aws.REGION, when.strftime("%Y/%m/%d"), fake_aws.REGION, fl,
                when.strftime("%Y%m%dT%H%MZ"))
            s3.put_object(Bucket="flowbucket", Key=key, Body=gzip.compress(b"2 x y\n"))
        # A file for another flow log in the same prefix is ignored.
        s3.put_object(Bucket="flowbucket", Key="AWSLogs/123456789012/vpcflowlogs/%s/%s/x_vpcflowlogs_%s_fl-other_%s_z.log.gz"
                      % (fake_aws.REGION, now.strftime("%Y/%m/%d"), fake_aws.REGION,
                         now.strftime("%Y%m%dT%H%MZ")), Body=b"x")
        code = self.collect("--days", "7", "--no-vulnerabilities")
        self.assertEqual(code, 0, self.stderr)
        manifest = json.load(open(os.path.join(self.run_dir(), "Manifest.json")))
        res = [r for r in manifest["Results"] if r["Source"].startswith(fl)][0]
        self.assertEqual(res["Records"], 1, res)
        self.assertTrue(res["Files"][0]["Path"].startswith("flowlogs/%s/s3/" % fl))

    def test_flow_log_prefixes(self):
        import datetime as dt
        from cloudtriage.providers.aws.collect import flow_log_prefixes
        day = dt.date(2026, 12, 1)
        self.assertEqual(flow_log_prefixes("vpc", "1", "us-east-1", day, False),
                         "vpc/AWSLogs/1/vpcflowlogs/us-east-1/2026/12/01/")
        self.assertEqual(flow_log_prefixes("", "1", "us-east-1", day, True),
                         "AWSLogs/aws-account-id=1/aws-service=vpcflowlogs/aws-region=us-east-1/"
                         "year=2026/month=12/day=01/")

    def test_counter_when_same_second(self):
        from cloudtriage.core.evidence import new_evidence_dir
        import datetime as dt
        now = dt.datetime(2026, 12, 20, 14, 0, 0, tzinfo=dt.timezone.utc)
        a = new_evidence_dir(self.out, "i-0abc", now)[1]
        b = new_evidence_dir(self.out, "i-0abc", now)[1]
        self.assertEqual((a, b), ("i-0abc-20261220T140000Z", "i-0abc-20261220T140000Z-2"))

    def test_missing_instance_is_fatal(self):
        code = self.run_cli("aws", "collect", "-i", "i-0123456789abcdef0", "-r", fake_aws.REGION,
                            "-o", self.out, "--regions", REGIONS)
        self.assertEqual(code, 1)
        self.assertEqual(os.listdir(self.out), [])

    def test_check_writes_nothing(self):
        code = self.run_cli("aws", "check", "-i", self.iid, "-r", fake_aws.REGION,
                            "--regions", REGIONS)
        self.assertEqual(code, 2)   # high gaps: no trail
        self.assertIn("[High] CloudTrail", self.stdout)
        self.assertIn("Create a multi-region CloudTrail trail", self.stdout)
        self.assertEqual(os.listdir(self.out), [])
        snaps = boto3.client("ec2", region_name=fake_aws.REGION).describe_snapshots(
            Filters=[{"Name": "tag-key", "Values": ["CloudTriage:Instance"]}])["Snapshots"]
        self.assertEqual(snaps, [])

    def test_bad_arguments(self):
        for args in (["--days", "0"], ["--days", "7", "--start", "3d"],
                     ["--retain-days", "5"], ["--snapshot-lock-days", "3"],
                     ["--wait-snapshots"]):
            code = self.run_cli("aws", "collect", "-i", self.iid, "-r", fake_aws.REGION,
                                "-o", self.out, *args)
            self.assertEqual(code, 1, args)
        self.assertEqual(self.run_cli("aws", "collect", "-i", "bogus", "-r", "us-east-1",
                                      "-o", self.out), 1)


class GuardTests(unittest.TestCase):
    def test_collect_guard(self):
        g = ApiGuard("collect", evidence_bucket="evidence", snapshots=True, lock=False)
        ok = lambda svc, op, p=None: g.is_allowed(svc, op, p or {})[0]  # noqa: E731
        self.assertTrue(ok("ec2", "DescribeInstances"))
        self.assertTrue(ok("cloudtrail", "LookupEvents"))
        self.assertTrue(ok("ec2", "CreateSnapshots"))
        self.assertFalse(ok("ec2", "LockSnapshot"))
        self.assertTrue(ok("s3", "PutObject", {"Bucket": "evidence"}))
        self.assertFalse(ok("s3", "PutObject", {"Bucket": "other"}))
        self.assertFalse(ok("s3", "DeleteObject", {"Bucket": "evidence"}))
        for svc, op in (("ec2", "TerminateInstances"), ("ec2", "StopInstances"),
                        ("ec2", "ModifyInstanceAttribute"), ("ec2", "CreateTags"),
                        ("ec2", "AuthorizeSecurityGroupIngress"), ("iam", "PutRolePolicy"),
                        ("ec2", "DisassociateIamInstanceProfile"), ("cloudtrail", "StopLogging"),
                        ("autoscaling", "DetachInstances"), ("ec2", "DeleteSnapshot")):
            self.assertFalse(ok(svc, op), op)
        self.assertFalse(ok("ec2", "GetConsoleScreenshot", {"WakeUp": True}))
        self.assertTrue(ok("ec2", "GetConsoleScreenshot", {"WakeUp": False}))

    def test_check_guard_is_read_only(self):
        g = ApiGuard("check")
        self.assertFalse(g.is_allowed("ec2", "CreateSnapshots", {})[0])
        self.assertFalse(g.is_allowed("iam", "GenerateCredentialReport", {})[0])

    def test_guard_blocks_real_call(self):
        with mock_aws():
            from cloudtriage.providers.aws.session import Aws
            aws = Aws(None, ApiGuard("check"), session=boto3.Session(region_name="us-east-1"))
            with self.assertRaises(GuardViolation):
                aws.client("ec2", "us-east-1").create_tags(Resources=["i-1"], Tags=[])


class RedactorTests(unittest.TestCase):
    def test_consistent_tokens(self):
        from cloudtriage.core.redact import Redactor
        r = Redactor()
        text = ('{"sourceIPAddress": "203.0.113.5", "host": "ip-10-0-1-5", "ip": "10.0.1.5", '
                '"account": "123456789012", "key": "AKIAABCDEFGHIJKLMNOP", '
                '"secretAccessKey": "abc/def", "email": "a.b@example.com", '
                '"time": "2026-12-20T14:12:53Z", "v6": "2001:db8::1", "mac": "02:ab:cd:ef:01:23"}')
        out = r.text(text)
        self.assertNotIn("203.0.113.5", out)
        self.assertNotIn("10.0.1.5", out)
        self.assertNotIn("123456789012", out)
        self.assertNotIn("AKIAABCDEFGHIJKLMNOP", out)
        self.assertNotIn("abc/def", out)
        self.assertNotIn("a.b@example.com", out)
        self.assertNotIn("2001:db8::1", out)
        self.assertIn("2026-12-20T14:12:53Z", out)
        self.assertIn("02:ab:cd:ef:01:23", out)
        self.assertIn("host-priv-ip-1", out)
        self.assertIn('"ip": "PRIV-IP-1"', out)   # same IP, same token
        self.assertEqual(r.text("203.0.113.5"), "PUB-IP-1")


if __name__ == "__main__":
    unittest.main()

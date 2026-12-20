"""boto3 session for the AWS provider, with an API guard that only lets
through the calls a subcommand is allowed to make."""

import threading

try:
    import boto3
    from botocore.config import Config
    from botocore.exceptions import BotoCoreError, ClientError
except ImportError:  # pragma: no cover - reported by the CLI
    boto3 = None
    Config = None

    class ClientError(Exception):
        pass

    class BotoCoreError(Exception):
        pass

from ... import VERSION
from ...core.util import utc_iso


READ_PREFIXES = ("Describe", "Get", "List", "Lookup", "Head", "Filter")
# Read-only operations whose names do not start with a read prefix.
READ_EXTRA = {"BatchGetAccountStatus", "BatchGetFindingDetails", "SearchVulnerabilities"}
CREDENTIAL_OPS = {"AssumeRole", "AssumeRoleWithWebIdentity", "AssumeRoleWithSAML",
                  "GetSessionToken", "GetRoleCredentials", "CreateToken"}
S3_UPLOAD_OPS = {"PutObject", "CreateMultipartUpload", "UploadPart",
                 "CompleteMultipartUpload", "AbortMultipartUpload"}


class GuardViolation(Exception):
    """An AWS call the current subcommand is not allowed to make."""


class ApiGuard:
    """botocore before-parameter-build hook that blocks every call outside an
    allowlist, before the request is built or sent.

    mode "collect": reads, plus CreateSnapshots/LockSnapshot when enabled,
    GenerateCredentialReport, and uploads to the one evidence bucket.
    mode "check": reads only. CloudTriage has no mode that changes the target.
    Every allowed non-read call is recorded in self.changes.
    """

    def __init__(self, mode, evidence_bucket=None, snapshots=False, lock=False):
        self.mode = mode
        self.evidence_bucket = evidence_bucket
        self.snapshots = snapshots
        self.lock = lock
        self.changes = []
        self._lock = threading.Lock()

    def is_allowed(self, service, op, params):
        if op in CREDENTIAL_OPS:
            return True, False
        if op.startswith(READ_PREFIXES) or op in READ_EXTRA:
            if op == "GetConsoleScreenshot" and params.get("WakeUp"):
                return False, False
            return True, False
        if self.mode == "collect":
            if service == "ec2" and op == "CreateSnapshots" and self.snapshots:
                return True, True
            if service == "ec2" and op == "LockSnapshot" and self.lock:
                return True, True
            if service == "iam" and op == "GenerateCredentialReport":
                return True, True
            if (service == "s3" and op in S3_UPLOAD_OPS and self.evidence_bucket
                    and params.get("Bucket") == self.evidence_bucket):
                return True, True
        return False, False

    def __call__(self, model, params, **kwargs):
        service = model.service_model.service_name
        ok, change = self.is_allowed(service, model.name, params or {})
        if not ok:
            raise GuardViolation("%s mode blocked %s:%s" % (self.mode, service, model.name))
        if change:
            summary = {k: v for k, v in (params or {}).items()
                       if k in ("InstanceSpecification", "SnapshotId", "Bucket", "Key",
                                "LockMode", "LockDuration")}
            with self._lock:
                self.changes.append({"TimeUTC": utc_iso(), "Service": service,
                                     "Operation": model.name, "Parameters": summary})
        return None


class Aws:
    """boto3 session with the guard attached and a client cache."""

    def __init__(self, profile, guard, session=None):
        self.session = session or boto3.Session(profile_name=profile)
        self.session.events.register("before-parameter-build", guard)
        self.guard = guard
        self.config = Config(retries={"mode": "adaptive", "max_attempts": 10},
                             user_agent_extra="cloudtriage/" + VERSION,
                             connect_timeout=10, read_timeout=60)
        self._clients = {}
        self._lock = threading.Lock()

    def client(self, service, region):
        key = (service, region)
        with self._lock:
            if key not in self._clients:
                self._clients[key] = self.session.client(service, region_name=region,
                                                         config=self.config)
            return self._clients[key]


def strip_metadata(resp):
    if isinstance(resp, dict):
        resp = dict(resp)
        resp.pop("ResponseMetadata", None)
    return resp


def error_text(exc):
    if isinstance(exc, ClientError):
        err = exc.response.get("Error", {})
        return "%s: %s" % (err.get("Code", "ClientError"), err.get("Message", ""))
    return "%s: %s" % (type(exc).__name__, exc)


def is_denied(exc):
    if not isinstance(exc, ClientError):
        return False
    code = exc.response.get("Error", {}).get("Code", "")
    return ("AccessDenied" in code or code.startswith("Unauthorized")
            or code in ("AuthorizationError", "AuthFailure", "OptInRequired"))


def paginate(client, op, result_key, **kwargs):
    for page in client.get_paginator(op).paginate(**kwargs):
        for item in page.get(result_key, []):
            yield item



def classify(exc):
    """Run.source error classifier for boto3 errors."""
    if isinstance(exc, GuardViolation):
        return False, "Blocked by the API guard: %s" % exc
    if isinstance(exc, (ClientError, BotoCoreError, OSError, ValueError, KeyError)):
        return is_denied(exc), error_text(exc)
    return False, None

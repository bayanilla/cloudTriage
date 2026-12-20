"""Provider-neutral helpers: UTC time, JSON, hashing, names, progress."""

import base64
import datetime as dt
import hashlib
import ipaddress
import json
import re
import sys

UTC = dt.timezone.utc

def utc_now():
    return dt.datetime.now(UTC)


def utc_iso(value=None):
    value = value or utc_now()
    return value.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def json_default(value):
    if isinstance(value, dt.datetime):
        if value.tzinfo is None:
            value = value.replace(tzinfo=UTC)
        return utc_iso(value)
    if isinstance(value, dt.date):
        return value.isoformat()
    if isinstance(value, (bytes, bytearray)):
        return base64.b64encode(bytes(value)).decode("ascii")
    if isinstance(value, set):
        return sorted(value)
    return str(value)


def to_json(obj, indent=2):
    return json.dumps(obj, indent=indent, default=json_default, ensure_ascii=False)


def safe_name(text, fallback="unknown"):
    text = re.sub(r"[^A-Za-z0-9_.=-]", "_", str(text or ""))
    text = text.strip("._")
    return text or fallback


DURATION_RE = re.compile(r"^(\d+)([mhd])$")


def parse_when(text, now):
    """'72h', '14d', '30m', 'now', an ISO 8601 time or a date. Returns aware UTC."""
    text = text.strip()
    if text.lower() == "now":
        return now
    m = DURATION_RE.match(text.lower())
    if m:
        unit = {"m": "minutes", "h": "hours", "d": "days"}[m.group(2)]
        return now - dt.timedelta(**{unit: int(m.group(1))})
    value = text[:-1] + "+00:00" if text.endswith(("Z", "z")) else text
    try:
        parsed = dt.datetime.fromisoformat(value)
    except ValueError:
        raise ValueError("Not a time: %r (use 72h, 14d, now or ISO 8601 UTC)" % text)
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=UTC)
    return parsed.astimezone(UTC)


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def progress(text):
    print(text, file=sys.stderr, flush=True)


IP_RE = re.compile(r"^[0-9a-fA-F:.]+$")


def is_ip(text):
    if not text or not IP_RE.match(text):
        return False
    try:
        ipaddress.ip_address(text)
        return True
    except ValueError:
        return False

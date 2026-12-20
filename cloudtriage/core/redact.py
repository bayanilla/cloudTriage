"""Consistent pseudonymisation for sharing evidence with an LLM or a third party.

The same value always becomes the same token within a run (10.0.1.5 becomes
PRIV-IP-1 everywhere), so relationships survive. The original evidence is
never changed: redaction only applies to the copies in the redacted bundle,
and the token map is written outside that bundle.
"""

import ipaddress
import re
import threading

ACCESS_KEY_RE = re.compile(r"\b(AKIA|ASIA|AROA|AIDA|ANPA|AGPA|AIPA|ANVA|APKA)[A-Z0-9]{16}\b")
SECRET_FIELD_RE = re.compile(
    r'("(?:[A-Za-z0-9_]*(?:[Ss]ecret|[Pp]assword|[Ss]essionToken|[Cc]redentials?Value|'
    r'[Pp]rivateKey)[A-Za-z0-9_]*)"\s*:\s*)"(?:[^"\\]|\\.)*"')
PEM_RE = re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----", re.S)
ACCOUNT_RE = re.compile(r"(?<![0-9A-Za-z])\d{12}(?![0-9A-Za-z])")
IPV4_RE = re.compile(r"(?<!\d\.)(?<!\d)(?:\d{1,3}\.){3}\d{1,3}(?!\.?\d)")
EC2_HOST_RE = re.compile(r"\bip-(\d{1,3})-(\d{1,3})-(\d{1,3})-(\d{1,3})\b")
IPV6_RE = re.compile(r"(?<![0-9A-Fa-f:])(?:[0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f]{0,4}(?![0-9A-Fa-f:])")
EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")


PRIVATE_V4 = [ipaddress.IPv4Network(n) for n in (
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "127.0.0.0/8",
    "169.254.0.0/16", "0.0.0.0/8")]


class Redactor:
    def __init__(self, keep_accounts=()):
        self.map = {}
        self.counters = {}
        self.keep_accounts = set(keep_accounts)
        self._lock = threading.Lock()

    def token(self, kind, value):
        with self._lock:
            key = (kind, value)
            if key not in self.map:
                self.counters[kind] = self.counters.get(kind, 0) + 1
                self.map[key] = "%s-%d" % (kind, self.counters[kind])
            return self.map[key]

    def _ip4(self, m):
        return self.ip4(m.group(0))

    def ip4(self, text):
        try:
            ip = ipaddress.IPv4Address(text)
        except ValueError:
            return text
        if any(ip in net for net in PRIVATE_V4):
            if text in ("127.0.0.1", "169.254.169.254", "0.0.0.0"):
                return text
            return self.token("PRIV-IP", text)
        return self.token("PUB-IP", text)

    def _ip6(self, m):
        text = m.group(0)
        if text.count(":") < 2:
            return text
        try:
            ip = ipaddress.IPv6Address(text)
        except ValueError:
            return text
        if str(ip) in ("::", "::1"):
            return text
        return self.token("IP6", str(ip))

    def _host(self, m):
        ip = ".".join(m.group(i) for i in range(1, 5))
        return "host-" + self.ip4(ip).lower()

    def _account(self, m):
        text = m.group(0)
        if text in self.keep_accounts:
            return text
        return self.token("ACCOUNT", text)

    def text(self, s):
        s = PEM_RE.sub("[REDACTED-PRIVATE-KEY]", s)
        s = SECRET_FIELD_RE.sub(lambda m: m.group(1) + '"[REDACTED]"', s)
        s = ACCESS_KEY_RE.sub(lambda m: self.token(m.group(1) + "-KEY", m.group(0)), s)
        s = EMAIL_RE.sub(lambda m: self.token("EMAIL", m.group(0).lower()) + "@redacted.invalid", s)
        s = EC2_HOST_RE.sub(self._host, s)
        s = IPV4_RE.sub(self._ip4, s)
        s = IPV6_RE.sub(self._ip6, s)
        s = ACCOUNT_RE.sub(self._account, s)
        return s

    def table(self):
        return [{"Kind": k, "Original": v, "Token": t} for (k, v), t in sorted(self.map.items())]

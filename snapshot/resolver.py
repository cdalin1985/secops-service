"""DNS lookups behind one small interface.

SystemResolver uses the machine's own DNS (dnspython) and is what runs in
production. DohResolver uses a DNS-over-HTTPS JSON endpoint; it exists only
for testing in environments whose plain DNS is filtered.
"""

import json
import urllib.parse
import urllib.request

from . import USER_AGENT

TYPE_CODES = {"TXT": 16, "MX": 15, "CAA": 257}


class LookupFailed(Exception):
    """The lookup could not be answered (timeout, SERVFAIL). Not NXDOMAIN."""


def _unquote_txt(data):
    """Join a presentation-format TXT value: '"a" "b"' -> 'ab'."""
    data = data.strip()
    if not data.startswith('"'):
        return data
    parts, buf, inside, escape = [], [], False, False
    for ch in data:
        if escape:
            buf.append(ch)
            escape = False
        elif ch == "\\" and inside:
            escape = True
        elif ch == '"':
            if inside:
                parts.append("".join(buf))
                buf = []
            inside = not inside
        elif inside:
            buf.append(ch)
    return "".join(parts)


def _parse_caa(data):
    """Parse a CAA answer in text ('0 issue "ca.org"') or RFC 3597 hex form."""
    data = data.strip()
    if data.startswith("\\#"):
        raw = bytes.fromhex("".join(data.split()[2:]))
        flags, tag_len = raw[0], raw[1]
        tag = raw[2:2 + tag_len].decode("ascii", "replace")
        value = raw[2 + tag_len:].decode("utf-8", "replace")
        return flags, tag, value
    flags, tag, value = data.split(" ", 2)
    return int(flags), tag, value.strip('"')


class DohResolver:
    """Resolver using a DNS-over-HTTPS JSON API (Cloudflare/Google style)."""

    def __init__(self, endpoint="https://cloudflare-dns.com/dns-query", timeout=10):
        self.endpoint = endpoint
        self.timeout = timeout

    def _answers(self, name, rtype):
        query = urllib.parse.urlencode({"name": name, "type": rtype})
        req = urllib.request.Request(
            f"{self.endpoint}?{query}",
            headers={"accept": "application/dns-json", "user-agent": USER_AGENT},
        )
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                body = json.load(resp)
        except Exception as exc:  # network errors, bad JSON
            raise LookupFailed(f"{rtype} {name}: {exc}") from exc
        status = body.get("Status")
        if status == 3:  # NXDOMAIN
            return []
        if status != 0:
            raise LookupFailed(f"{rtype} {name}: DNS status {status}")
        code = TYPE_CODES[rtype]
        return [a["data"] for a in body.get("Answer", []) if a.get("type") == code]

    def txt(self, name):
        """Return the TXT strings at name (each record's parts joined)."""
        return [_unquote_txt(d) for d in self._answers(name, "TXT")]

    def mx(self, name):
        """Return (preference, host) pairs; host without trailing dot."""
        out = []
        for d in self._answers(name, "MX"):
            pref, host = d.split(None, 1)
            out.append((int(pref), host.rstrip(".").lower()))
        return sorted(out)

    def caa(self, name):
        """Return (flags, tag, value) tuples."""
        return [_parse_caa(d) for d in self._answers(name, "CAA")]


class SystemResolver:
    """Resolver using the host's configured DNS servers via dnspython."""

    def __init__(self, timeout=10):
        import dns.resolver  # imported here so DoH-only tests need no dnspython

        self._dns = dns
        self._resolver = dns.resolver.Resolver()
        self._resolver.lifetime = timeout

    def _resolve(self, name, rtype):
        d = self._dns
        try:
            return list(self._resolver.resolve(name, rtype))
        except (d.resolver.NXDOMAIN, d.resolver.NoAnswer):
            return []
        except d.exception.DNSException as exc:
            raise LookupFailed(f"{rtype} {name}: {exc}") from exc

    def txt(self, name):
        """Return the TXT strings at name (each record's parts joined)."""
        return [b"".join(r.strings).decode("utf-8", "replace") for r in self._resolve(name, "TXT")]

    def mx(self, name):
        """Return (preference, host) pairs; host without trailing dot."""
        return sorted(
            (r.preference, r.exchange.to_text().rstrip(".").lower())
            for r in self._resolve(name, "MX")
        )

    def caa(self, name):
        """Return (flags, tag, value) tuples."""
        return [
            (r.flags, r.tag.decode("ascii", "replace"), r.value.decode("utf-8", "replace"))
            for r in self._resolve(name, "CAA")
        ]

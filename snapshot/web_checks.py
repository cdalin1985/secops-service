"""Website checks from one normal visit: certificate, HTTPS redirect, headers.

Each host gets one TLS handshake on port 443 and at most two page loads
(http:// and https://), the same requests a browser makes. Older-protocol
probing and port scanning are active tests and are deliberately absent.
"""

import socket
import ssl
import time
import urllib.error
import urllib.request

from . import USER_AGENT
from .findings import Finding
from .resolver import LookupFailed

TIMEOUT = 10
HSTS_MIN_AGE = 15552000  # 180 days
# Markers of a TLS-intercepting proxy on the machine running the check
# (seen in this project's own development container). A result made
# through such a proxy says nothing about the target's real certificate.
INTERCEPT_MARKERS = (b"Egress Gateway", b"Anthropic")


def check_caa(domain, resolver):
    """Report whether CAA records limit which CAs may issue certificates."""
    try:
        records = resolver.caa(domain)
    except LookupFailed as exc:
        return [Finding("caa", "web", "not-checked", "CAA", f"The DNS lookup failed: {exc}")]
    issuers = sorted({v for _, tag, v in records if tag in ("issue", "issuewild")})
    if not records:
        return [Finding("caa", "web", "low", "No CAA record",
                        "The domain publishes no CAA record.",
                        why="Any public certificate authority may issue certificates for the domain.",
                        fix="Publish CAA records naming only the CA(s) you use, e.g. "
                            "'0 issue \"letsencrypt.org\"'.")]
    return [Finding("caa", "web", "ok", "CAA limits certificate issuers",
                    "Allowed issuers: " + (", ".join(issuers) or "none (issuance forbidden)"),
                    evidence=records)]


def _handshake(host, verify):
    """Open one TLS connection; return (peer cert dict, DER bytes, TLS version)."""
    ctx = ssl.create_default_context()
    if not verify:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    with (socket.create_connection((host, 443), timeout=TIMEOUT) as sock,
          ctx.wrap_socket(sock, server_hostname=host) as tls):
        return tls.getpeercert(), tls.getpeercert(binary_form=True), tls.version()


def _name(rdns, key):
    """Pull one attribute (e.g. 'organizationName') from a cert name tuple."""
    for rdn in rdns:
        for k, v in rdn:
            if k == key:
                return v
    return ""


def check_tls(host, now=None):
    """Check the certificate a normal visit to https://<host>/ receives."""
    now = time.time() if now is None else now
    try:
        cert, der, version = _handshake(host, verify=True)
    except ssl.SSLCertVerificationError as exc:
        try:
            _, der, _ = _handshake(host, verify=False)
        except (OSError, ssl.SSLError):
            der = b""
        if any(m in der for m in INTERCEPT_MARKERS):
            return [_intercepted(host)]
        return [Finding("tls", "web", "high", f"Certificate problem on {host}",
                        f"Browsers will warn visitors: {exc.verify_message or exc}.",
                        why="Visitors see a security warning, and the connection may not be private.",
                        fix="Renew or replace the certificate so it is valid for this name.")]
    except (socket.gaierror, ConnectionRefusedError, TimeoutError, OSError, ssl.SSLError) as exc:
        return [Finding("tls", "web", "info", f"No HTTPS answer from {host}",
                        f"Could not complete a TLS connection: {exc}.")]
    if any(m in der for m in INTERCEPT_MARKERS):
        return [_intercepted(host)]
    issuer = _name(cert.get("issuer", ()), "organizationName") or _name(cert.get("issuer", ()), "commonName")
    expires = ssl.cert_time_to_seconds(cert["notAfter"])
    days = int((expires - now) // 86400)
    seen = f"Issued by {issuer}; expires {cert['notAfter']} ({days} days); connection used {version}."
    out = []
    if days < 14:
        out.append(Finding("tls-expiry", "web", "high", f"Certificate on {host} expires in {days} days",
                           seen, fix="Renew now, and set up automatic renewal."))
    elif days < 30:
        out.append(Finding("tls-expiry", "web", "medium", f"Certificate on {host} expires in {days} days",
                           seen, fix="Confirm automatic renewal is working."))
    if version in ("TLSv1", "TLSv1.1"):
        out.append(Finding("tls-version", "web", "high", f"{host} negotiated old {version}",
                           seen, why="TLS 1.0 and 1.1 are retired (RFC 8996).",
                           fix="Enable TLS 1.2 and 1.3 on the web server or hosting service."))
    if not out:
        out.append(Finding("tls", "web", "ok", f"Valid certificate on {host}", seen))
    return out


def _intercepted(host):
    return Finding("tls", "web", "not-checked", f"Certificate on {host} not checked",
                   "A TLS-intercepting proxy on the machine running this check replaced the "
                   "certificate, so the real one could not be seen.",
                   fix="Run this check from a machine without TLS interception.")


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def _get(url, follow):
    """GET url; return (status, headers as list of (name, value), final URL)."""
    handlers = [] if follow else [_NoRedirect()]
    opener = urllib.request.build_opener(*handlers)
    req = urllib.request.Request(url, headers={"user-agent": USER_AGENT})
    try:
        with opener.open(req, timeout=TIMEOUT) as resp:
            return resp.status, resp.headers.items(), resp.geturl()
    except urllib.error.HTTPError as err:  # 3xx when not following, 4xx, 5xx
        return err.code, err.headers.items(), url


def analyze_redirect(status, headers):
    """Judge the response to http://<domain>/ (not following redirects)."""
    location = next((v for k, v in headers if k.lower() == "location"), "")
    if 300 <= status < 400 and location.lower().startswith("https://"):
        return [Finding("http-redirect", "web", "ok", "Plain HTTP redirects to HTTPS",
                        f"http:// answered {status} -> {location}")]
    if 300 <= status < 400:
        return [Finding("http-redirect", "web", "low", "Plain HTTP redirects, but not to HTTPS",
                        f"http:// answered {status} -> {location}",
                        fix="Redirect every http:// request to the https:// address.")]
    return [Finding("http-redirect", "web", "medium", "Site loads over plain HTTP",
                    f"http:// answered {status} without redirecting to HTTPS.",
                    why="Visitors who type the address may use an unencrypted connection.",
                    fix="Redirect every http:// request to the https:// address.")]


def analyze_headers(headers, url):
    """Judge security headers on the final HTTPS response. headers: (name, value) pairs."""
    h = {}
    cookies = []
    for k, v in headers:
        if k.lower() == "set-cookie":
            cookies.append(v)
        h[k.lower()] = v
    out = []
    hsts = h.get("strict-transport-security", "")
    if not hsts:
        out.append(Finding("hsts", "web", "medium", "No HSTS header",
                           f"{url} does not send Strict-Transport-Security.",
                           why="Browsers may still try plain HTTP first, which can be intercepted.",
                           fix="Send 'Strict-Transport-Security: max-age=31536000' on HTTPS responses."))
    else:
        age = next((p.split("=", 1)[1].strip('" ') for p in hsts.split(";")
                    if p.strip().lower().startswith("max-age=")), "0")
        if not age.isdigit() or int(age) < HSTS_MIN_AGE:
            out.append(Finding("hsts", "web", "low", "HSTS lifetime is short",
                               f"Strict-Transport-Security: {hsts}",
                               fix="Use max-age of at least 15552000 (180 days); 31536000 is common."))
    csp = h.get("content-security-policy", "")
    if not csp:
        out.append(Finding("csp", "web", "low", "No Content-Security-Policy header",
                           f"{url} sends no Content-Security-Policy.",
                           why="A CSP limits the damage if a script injection flaw exists.",
                           fix="Ask the web developer or host to add a Content-Security-Policy."))
    if h.get("x-content-type-options", "").lower() != "nosniff":
        out.append(Finding("nosniff", "web", "low", "X-Content-Type-Options not set to nosniff",
                           f"Value seen: {h.get('x-content-type-options', '(none)')}.",
                           fix="Send 'X-Content-Type-Options: nosniff'."))
    if "x-frame-options" not in h and "frame-ancestors" not in csp.lower():
        out.append(Finding("framing", "web", "low", "Page can be framed by other sites",
                           "Neither X-Frame-Options nor CSP frame-ancestors is set.",
                           why="Other sites could embed the page to trick visitors into clicks.",
                           fix="Send 'X-Frame-Options: DENY' or CSP 'frame-ancestors 'self''."))
    if "referrer-policy" not in h:
        out.append(Finding("referrer", "web", "info", "No Referrer-Policy header",
                           "Browsers use their default referrer behaviour.",
                           fix="Optionally send 'Referrer-Policy: strict-origin-when-cross-origin'."))
    for name in ("server", "x-powered-by"):
        value = h.get(name, "")
        if any(ch.isdigit() for ch in value):
            out.append(Finding(f"banner-{name}", "web", "low", f"{name} header reveals a version",
                               f"{name}: {value}",
                               why="Version numbers help attackers match known flaws.",
                               fix=f"Configure the server to hide the version in '{name}'."))
    insecure = [c.split("=", 1)[0] for c in cookies if "secure" not in c.lower()]
    if insecure:
        out.append(Finding("cookies", "web", "low", "Cookies sent without the Secure flag",
                           "Cookies: " + ", ".join(insecure),
                           fix="Mark cookies Secure (and HttpOnly where scripts do not need them)."))
    if not out:
        out.append(Finding("headers", "web", "ok", "Security headers present", f"Checked {url}."))
    return out


def check_http(domain):
    """Load http:// and https:// once each and judge redirect and headers."""
    out = []
    try:
        status, headers, _ = _get(f"http://{domain}/", follow=False)
        out += analyze_redirect(status, headers)
    except (urllib.error.URLError, OSError) as exc:
        out.append(Finding("http-redirect", "web", "info", "No plain-HTTP answer",
                           f"http://{domain}/ did not answer: {exc}."))
    for host in (domain, f"www.{domain}"):
        try:
            status, headers, final = _get(f"https://{host}/", follow=True)
        except (urllib.error.URLError, OSError):
            continue
        out += analyze_headers(headers, final)
        return out
    out.append(Finding("headers", "web", "not-checked", "Security headers not checked",
                       f"Neither https://{domain}/ nor https://www.{domain}/ answered."))
    return out


def run_web_checks(domain, resolver):
    """Run every website check and return the combined findings."""
    findings = check_caa(domain, resolver)
    for host in (domain, f"www.{domain}"):
        findings += check_tls(host)
    findings += check_http(domain)
    return findings

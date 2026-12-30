"""Fetch one URL and audit the security-relevant response headers."""

import re
import urllib.request
from collections.abc import Sequence
from dataclasses import dataclass
from http.client import HTTPException
from urllib.error import HTTPError
from urllib.parse import urlsplit

from pysec import __version__
from pysec.report import SEVERITIES, Finding, PysecError

ONE_YEAR = 31_536_000
SAFE_REFERRER = {
    "no-referrer",
    "same-origin",
    "strict-origin",
    "strict-origin-when-cross-origin",
}
LEAKY_REFERRER = {"no-referrer-when-downgrade", "origin", "origin-when-cross-origin", "unsafe-url"}
DISCLOSURE = ("X-Powered-By", "X-AspNet-Version", "X-AspNetMvc-Version", "X-Generator")
SESSION_NAME = re.compile(r"sess|sid|auth|token|jwt", re.IGNORECASE)
BROAD_SCHEMES = {"http:", "https:", "ws:", "wss:"}
UNRESTRICTED = ("medium", "no script-src or default-src, so scripts are unrestricted")
CSRF_NAME = re.compile(r"csrf|xsrf", re.IGNORECASE)

RawHeaders = Sequence[tuple[str, str]]
Policy = dict[str, list[str]]


@dataclass(frozen=True)
class HeadersReport:
    url: str
    status: int
    findings: list[Finding]


def fetch(url: str, timeout: float, follow_redirects: bool) -> tuple[str, int, RawHeaders]:
    """GET the URL and return the final URL, the status and the headers. The body is not read."""
    try:
        scheme = urlsplit(url).scheme
    except ValueError as error:
        raise PysecError(f"invalid URL '{url}': {error}") from error
    if scheme not in ("http", "https"):
        raise PysecError(f"expected an http:// or https:// URL, got '{url}'")
    # Built by hand because build_opener() also enables file:, ftp: and data: URLs.
    opener = urllib.request.OpenerDirector()
    opener.add_handler(urllib.request.ProxyHandler())
    opener.add_handler(urllib.request.HTTPHandler())
    opener.add_handler(urllib.request.HTTPSHandler())
    opener.add_handler(urllib.request.UnknownHandler())
    if follow_redirects:
        opener.add_handler(urllib.request.HTTPErrorProcessor())
        opener.add_handler(urllib.request.HTTPDefaultErrorHandler())
        opener.add_handler(urllib.request.HTTPRedirectHandler())
    request = urllib.request.Request(  # noqa: S310 - scheme checked above
        url, headers={"User-Agent": f"pysec-toolkit/{__version__}"}
    )
    try:
        try:
            response = opener.open(request, timeout=timeout)
        except HTTPError as error:  # 4xx and 5xx pages carry headers worth auditing too
            response = error
        with response:
            return response.url, response.status, list(response.headers.items())
    except (OSError, HTTPException, ValueError) as error:
        raise PysecError(f"could not fetch {url}: {error}") from error


def _values(headers: RawHeaders, name: str) -> list[str]:
    return [value.strip() for key, value in headers if key.lower() == name.lower()]


def _tokens(headers: RawHeaders, name: str) -> list[str]:
    """Lower-cased members of a comma-separated header, across repeated header lines."""
    joined = ",".join(_values(headers, name))
    return [token.strip().lower() for token in joined.split(",") if token.strip()]


def parse_csp(headers: RawHeaders, name: str = "Content-Security-Policy") -> list[Policy]:
    """One dict per policy. As in browsers, the first occurrence of a directive wins."""
    policies: list[Policy] = []
    for text in _tokens(headers, name):
        policy: Policy = {}
        for directive in text.split(";"):
            words = directive.split()
            if words:
                policy.setdefault(words[0], words[1:])
        if policy:
            policies.append(policy)
    return policies


def _is_broad(source: str) -> bool:
    """True for sources that match any host ('*', 'https:', 'https://*') and for 'data:'."""
    if source in BROAD_SCHEMES or source.startswith("data:"):
        return True
    host = source.rpartition("://")[2]
    return re.split(r"[:/]", host, maxsplit=1)[0] == "*"


def _script_weaknesses(scripts: list[str]) -> dict[str, tuple[str, str]]:
    weak: dict[str, tuple[str, str]] = {}
    strict_dynamic = "'strict-dynamic'" in scripts
    # Browsers ignore 'unsafe-inline' once a nonce, a hash or 'strict-dynamic' is present.
    if "'unsafe-inline'" in scripts and not (
        strict_dynamic or any(s.startswith(("'nonce-", "'sha")) for s in scripts)
    ):
        weak["inline"] = ("medium", "scripts: 'unsafe-inline' allows injected inline script")
    if "'unsafe-eval'" in scripts:
        weak["eval"] = ("low", "scripts: 'unsafe-eval' allows eval()")
    if not strict_dynamic:  # host and scheme sources are ignored with 'strict-dynamic'
        broad = [s for s in scripts if _is_broad(s)]
        wildcard = [s for s in scripts if "*" in s and s not in broad]
        if broad:
            detail = f"scripts: {' '.join(broad)} lets an attacker choose the script source"
            weak["source"] = ("medium", detail)
        elif wildcard:
            weak["source"] = ("low", f"scripts: wildcard host {' '.join(wildcard)}")
    return weak


def _policy_weaknesses(policy: Policy) -> dict[str, tuple[str, str]]:
    """Map each kind of weakness in a single policy to its severity and description."""
    default = policy.get("default-src")
    scripts = policy.get("script-src", default)
    if scripts is None:  # allows everything the script checks look for
        weak = dict.fromkeys(("inline", "eval", "source"), UNRESTRICTED)
    else:
        weak = _script_weaknesses(scripts)
    if default is not None and "script-src" in policy and any(map(_is_broad, default)):
        weak["default"] = ("low", "default-src contains a source that matches any origin")
    objects = policy.get("object-src", default)
    if objects is None or any(map(_is_broad, objects)):
        weak["object"] = ("low", "plugins are not restricted (set object-src 'none')")
    if "base-uri" not in policy and scripts not in ([], ["'none'"]):
        detail = "no base-uri, so an injected <base> can redirect relative script URLs"
        weak["base"] = ("low", detail)
    if "'unsafe-inline'" in policy.get("style-src", default or []):
        weak["style"] = ("info", "styles: 'unsafe-inline' is allowed")
    return weak


def check_csp(headers: RawHeaders) -> list[Finding]:
    name = "Content-Security-Policy"
    policies = parse_csp(headers)
    if not policies:
        if parse_csp(headers, f"{name}-Report-Only"):
            return [Finding(name, "medium", "only a Report-Only policy, nothing is enforced")]
        return [Finding(name, "medium", "missing")]
    # All policies are enforced together, so a kind of weakness counts only if every policy
    # has it, and then the least permissive policy describes it best.
    weaknesses = [_policy_weaknesses(policy) for policy in policies]
    shared = [
        min(
            (w[kind] for w in weaknesses), key=lambda x: (x is UNRESTRICTED, SEVERITIES.index(x[0]))
        )
        for kind in weaknesses[0]
        if all(kind in w for w in weaknesses)
    ]
    if not shared:
        return [Finding(name, "ok", "no weakness found by the basic checks")]
    return [Finding(name, *weakness) for weakness in dict.fromkeys(shared)]


def check_hsts(https: bool, headers: RawHeaders) -> list[Finding]:
    name = "Strict-Transport-Security"
    if not https:
        return [Finding(name, "high", "page is served over plain HTTP, where HSTS has no effect")]
    values = _values(headers, name)
    if not values:
        return [Finding(name, "medium", "missing")]
    # RFC 6797 section 8.1: only the first header is processed.
    directives: dict[str, str] = {}
    for part in values[0].split(";"):
        key, _, value = part.partition("=")
        directives.setdefault(key.strip().lower(), value.strip().strip('"'))
    max_age = directives.get("max-age", "")
    if not re.fullmatch(r"[0-9]{1,18}", max_age):
        return [Finding(name, "medium", "no valid max-age, so browsers ignore the header")]
    if int(max_age) == 0:
        return [Finding(name, "medium", "max-age=0 switches HSTS off")]
    findings = []
    if int(max_age) < ONE_YEAR:
        findings.append(Finding(name, "low", f"max-age={max_age} is below one year ({ONE_YEAR})"))
    if "includesubdomains" not in directives:
        findings.append(Finding(name, "low", "includeSubDomains is not set"))
    return findings or [Finding(name, "ok", f"max-age={max_age} with includeSubDomains")]


def check_framing(headers: RawHeaders) -> Finding:
    name = "Clickjacking"
    ancestors = [p["frame-ancestors"] for p in parse_csp(headers) if "frame-ancestors" in p]
    if ancestors:  # takes precedence over X-Frame-Options
        if all(any(map(_is_broad, sources)) for sources in ancestors):
            return Finding(name, "medium", "frame-ancestors allows any origin")
        return Finding(name, "ok", "restricted by CSP frame-ancestors")
    options = set(_tokens(headers, "X-Frame-Options"))
    if not options:
        return Finding(name, "medium", "neither frame-ancestors nor X-Frame-Options is set")
    if options in ({"deny"}, {"sameorigin"}):
        return Finding(name, "ok", f"X-Frame-Options: {options.pop().upper()}")
    shown = ", ".join(sorted(options))
    return Finding(name, "medium", f"invalid or conflicting X-Frame-Options: {shown}")


def check_nosniff(headers: RawHeaders) -> Finding:
    name = "X-Content-Type-Options"
    tokens = _tokens(headers, name)
    if not tokens:
        return Finding(name, "low", "missing")
    if tokens[0] != "nosniff":
        return Finding(name, "low", f"expected nosniff, got {tokens[0]}")
    return Finding(name, "ok", "nosniff")


def check_referrer(headers: RawHeaders) -> Finding:
    name = "Referrer-Policy"
    # Browsers use the last value they recognise, which allows fallbacks for old browsers.
    known = [t for t in _tokens(headers, name) if t in SAFE_REFERRER | LEAKY_REFERRER]
    if not known:
        return Finding(name, "info", "missing or not recognised, the browser default applies")
    if known[-1] == "unsafe-url":
        return Finding(name, "medium", "unsafe-url sends full URLs to every origin")
    if known[-1] in LEAKY_REFERRER:
        return Finding(name, "low", f"{known[-1]} sends more than strict-origin-when-cross-origin")
    return Finding(name, "ok", known[-1])


def check_permissions(headers: RawHeaders) -> Finding:
    name = "Permissions-Policy"
    if _tokens(headers, name):
        return Finding(name, "ok", "present (content not evaluated)")
    return Finding(name, "info", "missing")


def check_cookie(set_cookie: str) -> list[Finding]:
    """Check one Set-Cookie value. The cookie value itself is never reported."""
    pair, *attributes = set_cookie.split(";")
    key, separator, _ = pair.partition("=")
    # Without "=" browsers treat the whole string as the value of a nameless cookie.
    cookie = key.strip() if separator and key.strip() else "(unnamed)"
    name = f"Cookie {cookie}"
    flags: dict[str, str] = {}
    for attribute in attributes:
        key, _, value = attribute.partition("=")
        flags[key.strip().lower()] = value.strip().lower()

    findings = []
    if "secure" not in flags:
        findings.append(Finding(name, "medium", "Secure is not set"))
    if "httponly" not in flags:
        is_session = SESSION_NAME.search(cookie) and not CSRF_NAME.search(cookie)
        findings.append(Finding(name, "medium" if is_session else "low", "HttpOnly is not set"))
    same_site = flags.get("samesite")
    if same_site == "none":
        findings.append(Finding(name, "info", "SameSite=None sends the cookie cross-site"))
    elif same_site not in ("lax", "strict"):
        findings.append(Finding(name, "low", "SameSite is not set to Lax, Strict or None"))
    return findings or [Finding(name, "ok", "Secure, HttpOnly and SameSite are set")]


def check_disclosure(headers: RawHeaders) -> list[Finding]:
    findings = []
    for value in _values(headers, "Server"):
        has_version = any(c.isdigit() for c in value)
        findings.append(Finding("Server", "low" if has_version else "info", f"discloses {value}"))
    for name in DISCLOSURE:
        findings += [Finding(name, "low", f"discloses {value}") for value in _values(headers, name)]
    return findings


def audit(https: bool, headers: RawHeaders) -> list[Finding]:
    """Run every check on a set of response headers."""
    findings = [
        *check_csp(headers),
        *check_hsts(https, headers),
        check_framing(headers),
        check_nosniff(headers),
        check_referrer(headers),
        check_permissions(headers),
    ]
    for value in _values(headers, "Set-Cookie"):
        findings += check_cookie(value)
    return findings + check_disclosure(headers)


def inspect(url: str, timeout: float = 10, follow_redirects: bool = True) -> HeadersReport:
    final_url, status, headers = fetch(url, timeout, follow_redirects)
    return HeadersReport(final_url, status, audit(urlsplit(final_url).scheme == "https", headers))

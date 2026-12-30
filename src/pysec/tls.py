"""Inspect the certificate and the protocol versions of a TLS server."""

import _ssl
import ipaddress
import math
import socket
import ssl
import tempfile
import time
import warnings
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from pysec.report import Finding, PysecError

VERSIONS = {
    "TLSv1.0": ssl.TLSVersion.TLSv1,
    "TLSv1.1": ssl.TLSVersion.TLSv1_1,
    "TLSv1.2": ssl.TLSVersion.TLSv1_2,
    "TLSv1.3": ssl.TLSVersion.TLSv1_3,
}
NOT_TESTABLE = "not testable with this OpenSSL build"


@dataclass(frozen=True)
class Certificate:
    subject: str
    issuer: str
    san: list[str]
    not_before: str
    not_after: str
    days_left: int
    not_yet_valid: bool
    hostname_match: bool


@dataclass(frozen=True)
class ProtocolSupport:
    status: str  # accepted, rejected, inconclusive or NOT_TESTABLE
    reason: str = ""


@dataclass(frozen=True)
class TlsReport:
    host: str
    port: int
    certificate: Certificate
    trusted: bool | None  # None: the verifying handshake failed for another reason
    trust_error: str
    negotiated_protocol: str
    negotiated_cipher: str
    protocols: dict[str, ProtocolSupport]
    findings: list[Finding]


def parse_target(target: str) -> tuple[str, int]:
    """Accept host, host:port, an IPv6 address and [IPv6]:port."""
    try:
        return str(ipaddress.IPv6Address(target)), 443
    except ValueError:
        pass
    try:
        parts = urlsplit(f"//{target}")
        host, port = parts.hostname, parts.port
    except ValueError as error:
        raise PysecError(f"invalid target '{target}': {error}") from error
    host = (host or "").rstrip(".")
    if not host or port == 0 or parts.netloc != target or "@" in target:
        raise PysecError(f"expected host or host:port, got '{target}'")
    return host, 443 if port is None else port


def _probe_context(version: ssl.TLSVersion | None = None) -> ssl.SSLContext:
    """A context that offers as much as OpenSSL can, optionally pinned to one version.

    It does not verify certificates: it is used to look at what the server presents and
    never to exchange data. Trust is checked separately by _check_trust().
    """
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    # Security level 0 is required to offer TLS 1.0 and 1.1 with OpenSSL 3.
    context.set_ciphers("ALL:!aNULL:@SECLEVEL=0")
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", DeprecationWarning)
        context.minimum_version = version or ssl.TLSVersion.MINIMUM_SUPPORTED
        context.maximum_version = version or ssl.TLSVersion.MAXIMUM_SUPPORTED
    return context


def can_offer(version: ssl.TLSVersion) -> bool:
    """Whether the local OpenSSL can produce a ClientHello for this version (no network)."""
    outgoing = ssl.MemoryBIO()
    try:
        _probe_context(version).wrap_bio(ssl.MemoryBIO(), outgoing).do_handshake()
    except ssl.SSLWantReadError:  # ClientHello written, now waiting for the server
        return outgoing.pending > 0
    except (ssl.SSLError, ValueError):
        return False
    return False


def probe_version(host: str, port: int, version: ssl.TLSVersion, timeout: float) -> ProtocolSupport:
    """Attempt a handshake restricted to a single protocol version."""
    if not can_offer(version):
        return ProtocolSupport(NOT_TESTABLE)
    try:
        raw = socket.create_connection((host, port), timeout)
    except OSError as error:
        return ProtocolSupport("inconclusive", str(error))
    with raw:
        try:
            with _probe_context(version).wrap_socket(raw, server_hostname=host):
                return ProtocolSupport("accepted")
        except ssl.SSLError as error:
            return ProtocolSupport("rejected", error.reason or str(error))
        except ConnectionError as error:  # some servers just drop the connection
            return ProtocolSupport("rejected", str(error))
        except OSError as error:
            return ProtocolSupport("inconclusive", str(error))


def _decode_certificate(der: bytes) -> dict[str, Any]:
    """Decode a certificate that did not pass verification.

    getpeercert() returns an empty dict in that case, and the only decoder the standard
    library has left is this private helper, which wants a PEM file.
    """
    with tempfile.TemporaryDirectory() as directory:
        path = Path(directory, "certificate")
        path.write_text(ssl.DER_cert_to_PEM_cert(der), encoding="ascii")
        return dict(_ssl._test_decode_cert(str(path)))  # type: ignore[attr-defined]


def _check_trust(host: str, port: int, timeout: float) -> tuple[bool | None, str, dict[str, Any]]:
    """Verify the chain against the local trust store. Host names are compared separately."""
    context = ssl.create_default_context()
    context.check_hostname = False
    try:
        with (
            socket.create_connection((host, port), timeout) as raw,
            context.wrap_socket(raw, server_hostname=host) as tls,
        ):
            return True, "", dict(tls.getpeercert() or {})
    except ssl.SSLCertVerificationError as error:
        return False, error.verify_message, {}
    except OSError as error:
        return None, str(error), {}


def hostname_matches(host: str, san: list[tuple[str, str]]) -> bool:
    """RFC 6125 matching on subjectAltName only; the common name is ignored, as in browsers."""
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        pass
    else:
        return any(
            kind == "IP Address" and ipaddress.ip_address(value.strip()) == address
            for kind, value in san
        )
    name = host.lower()
    if not name.isascii():
        name = name.encode("idna").decode("ascii")
    parent = name.partition(".")[2]
    for kind, value in san:
        pattern = value.lower()
        if kind != "DNS":
            continue
        if pattern == name:
            return True
        # A wildcard stands for exactly one label and needs a parent with at least two.
        if pattern.startswith("*.") and "." in parent and pattern[2:] == parent:
            return True
    return False


def _name(rdns: tuple[tuple[tuple[str, str], ...], ...]) -> str:
    return ", ".join(f"{key}={value}" for rdn in rdns for key, value in rdn)


def summarise(raw: dict[str, Any], host: str, now: float) -> Certificate:
    """Reduce the dict produced by the ssl module to the fields that get reported."""
    san = list(raw.get("subjectAltName", ()))
    not_before, not_after = raw["notBefore"], raw["notAfter"]
    return Certificate(
        subject=_name(raw.get("subject", ())),
        issuer=_name(raw.get("issuer", ())),
        san=[f"{kind}:{value}" for kind, value in san],
        not_before=not_before,
        not_after=not_after,
        days_left=math.floor((ssl.cert_time_to_seconds(not_after) - now) / 86_400),
        not_yet_valid=ssl.cert_time_to_seconds(not_before) > now,
        hostname_match=hostname_matches(host, san),
    )


def assess(
    certificate: Certificate,
    trusted: bool | None,
    trust_error: str,
    protocols: dict[str, ProtocolSupport],
    warn_days: int,
) -> list[Finding]:
    findings = []
    expired = certificate.days_left < 0
    if expired:
        findings.append(Finding("Validity", "high", f"expired on {certificate.not_after}"))
    elif certificate.not_yet_valid:
        findings.append(Finding("Validity", "high", f"not valid before {certificate.not_before}"))
    else:
        level = "medium" if certificate.days_left <= warn_days else "ok"
        findings.append(Finding("Validity", level, f"{certificate.days_left} days left"))

    if certificate.hostname_match:
        findings.append(Finding("Host name", "ok", "covered by subjectAltName"))
    else:
        findings.append(Finding("Host name", "high", "not covered by subjectAltName"))

    if trusted:
        findings.append(Finding("Trust", "ok", "chain verifies against the local trust store"))
    elif trusted is None:
        findings.append(Finding("Trust", "medium", f"not determined: {trust_error}"))
    elif not (expired or certificate.not_yet_valid):
        findings.append(Finding("Trust", "high", trust_error))

    accepted = {name for name, support in protocols.items() if support.status == "accepted"}
    for name in ("TLSv1.0", "TLSv1.1"):
        if name in accepted:
            findings.append(Finding("Protocol", "medium", f"{name} is accepted (RFC 8996)"))
    if accepted and not accepted & {"TLSv1.2", "TLSv1.3"}:
        findings.append(Finding("Protocol", "high", "neither TLSv1.2 nor TLSv1.3 is accepted"))
    if protocols["TLSv1.3"].status == "rejected":
        findings.append(Finding("Protocol", "info", "TLSv1.3 is not accepted"))
    return findings


def inspect(target: str, timeout: float = 10, warn_days: int = 30) -> TlsReport:
    host, port = parse_target(target)
    try:
        with (
            socket.create_connection((host, port), timeout) as raw,
            _probe_context().wrap_socket(raw, server_hostname=host) as tls,
        ):
            der = tls.getpeercert(binary_form=True)
            protocol = tls.version() or "unknown"
            cipher = (tls.cipher() or ("unknown",))[0]
    except (OSError, ValueError) as error:
        raise PysecError(f"TLS connection to {host}:{port} failed: {error}") from error
    if der is None:
        raise PysecError(f"{host}:{port} did not present a certificate")

    trusted, trust_error, decoded = _check_trust(host, port, timeout)
    try:
        certificate = summarise(decoded or _decode_certificate(der), host, time.time())
    except (ssl.SSLError, ValueError) as error:
        raise PysecError(f"could not decode the certificate: {error}") from error
    protocols = {name: probe_version(host, port, v, timeout) for name, v in VERSIONS.items()}
    findings = assess(certificate, trusted, trust_error, protocols, warn_days)
    return TlsReport(
        host, port, certificate, trusted, trust_error, protocol, cipher, protocols, findings
    )

"""Decode a JSON Web Token without verifying it and flag risky content."""

import base64
import hashlib
import hmac
import json
import re
import time
from collections.abc import Iterable, Iterator
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from pysec.report import Finding, PysecError

HMAC_HASHES = {"HS256": hashlib.sha256, "HS384": hashlib.sha384, "HS512": hashlib.sha512}
ASYMMETRIC = re.compile(r"(RS|PS|ES)(256|384|512)|ES256K|EdDSA|Ed25519|Ed448")
KEY_HEADERS = ("jku", "jwk", "x5u", "x5c")
# Compared with claim names after lower-casing and dropping separators.
SECRET_CLAIM = re.compile(
    r".*(password|passwd|secret|apikey|privatekey|creditcard|cardnumber).*|pwd|pin|cvv|ssn"
)
PERSONAL_CLAIM = re.compile(r"email|phone(number)?|address|birthdate|dateofbirth|dob|iban")


@dataclass(frozen=True)
class Token:
    header: dict[str, Any]
    payload: dict[str, Any]
    signing_input: bytes
    signature: bytes


@dataclass(frozen=True)
class JwtReport:
    header: dict[str, Any]
    payload: dict[str, Any]
    findings: list[Finding]


def _b64url(segment: str, what: str) -> bytes:
    if not re.fullmatch(r"[A-Za-z0-9_-]*", segment) or len(segment) % 4 == 1:
        raise PysecError(f"{what} is not valid base64url")
    return base64.urlsafe_b64decode(segment + "=" * (-len(segment) % 4))


def _json_object(segment: str, what: str) -> dict[str, Any]:
    try:
        value = json.loads(_b64url(segment, what))
    except (ValueError, RecursionError) as error:
        raise PysecError(f"{what} is not valid JSON: {error}") from error
    if not isinstance(value, dict):
        raise PysecError(f"{what} is not a JSON object")
    return value


def decode(token: str) -> Token:
    """Split and decode a compact JWS. The signature is NOT verified."""
    parts = token.strip().split(".")
    if len(parts) == 5:
        raise PysecError("this is an encrypted token (JWE); only signed tokens can be decoded")
    if len(parts) != 3:
        raise PysecError(f"expected three dot-separated parts, got {len(parts)}")
    return Token(
        header=_json_object(parts[0], "header"),
        payload=_json_object(parts[1], "payload"),
        signing_input=f"{parts[0]}.{parts[1]}".encode(),
        signature=_b64url(parts[2], "signature"),
    )


def _check_algorithm(token: Token) -> Finding:
    alg = token.header.get("alg")
    if not isinstance(alg, str):
        return Finding("Algorithm", "high", "no alg in the header")
    if alg.lower() == "none":
        return Finding("Algorithm", "high", "alg is none: the token is not signed")
    if not token.signature:
        return Finding("Algorithm", "high", f"alg is {alg} but the signature is empty")
    if alg in HMAC_HASHES:
        detail = f"{alg} is symmetric; if verifiers expect a public key, check for alg confusion"
        return Finding("Algorithm", "info", detail)
    if ASYMMETRIC.fullmatch(alg):
        return Finding("Algorithm", "ok", f"{alg} (signature not verified)")
    return Finding("Algorithm", "low", f"unrecognised alg {alg}")


def _timestamp(value: Any) -> datetime | None:
    """A NumericDate as a datetime, or None if it is not a usable number."""
    if isinstance(value, bool) or not isinstance(value, int | float):
        return None
    try:
        return datetime.fromtimestamp(value, timezone.utc)
    except (ValueError, OverflowError, OSError):
        return None


def _check_lifetime(payload: dict[str, Any], now: float, max_hours: float) -> list[Finding]:
    if "exp" not in payload:
        return [Finding("Expiry", "medium", "no exp claim: the token never expires")]
    expires = _timestamp(payload["exp"])
    if expires is None:
        return [Finding("Expiry", "medium", "exp is not a valid numeric date")]
    current = datetime.fromtimestamp(now, timezone.utc)
    if expires <= current:
        findings = [Finding("Expiry", "info", f"expired at {expires:%Y-%m-%d %H:%M:%S} UTC")]
    else:
        findings = [Finding("Expiry", "ok", f"expires at {expires:%Y-%m-%d %H:%M:%S} UTC")]

    issued = _timestamp(payload.get("iat"))
    if issued and issued > current:  # must not hide a distant expiry
        issued = None
    hours = (expires - (issued or current)).total_seconds() / 3600
    if hours > max_hours:
        origin = "after iat" if issued else "from now (no usable iat)"
        detail = f"expires {hours:.0f} hours {origin}, more than {max_hours:g}"
        findings.append(Finding("Lifetime", "medium", detail))
    return findings


def _claim_names(value: Any) -> Iterator[str]:
    """Every object key in the payload, including nested ones."""
    if isinstance(value, dict):
        for key, child in value.items():
            yield key
            yield from _claim_names(child)
    elif isinstance(value, list):
        for child in value:
            yield from _claim_names(child)


def _check_claims(payload: dict[str, Any]) -> list[Finding]:
    findings = []
    for claim in dict.fromkeys(_claim_names(payload)):
        normal = re.sub(r"[^a-z0-9]", "", claim.lower())
        if SECRET_CLAIM.fullmatch(normal):
            detail = f"{claim} looks like a secret; anyone holding the token can read it"
            findings.append(Finding("Claims", "high", detail))
        elif PERSONAL_CLAIM.fullmatch(normal):
            detail = f"{claim} looks like personal data; anyone holding the token can read it"
            findings.append(Finding("Claims", "low", detail))
    return findings


def find_secret(token: Token, candidates: Iterable[bytes]) -> int | None:
    """Return the 1-based position of the candidate that produces the HMAC signature."""
    alg = token.header.get("alg")
    if not isinstance(alg, str) or alg not in HMAC_HASHES:
        raise PysecError(f"--secret-file needs an HS256, HS384 or HS512 token, alg is {alg}")
    for position, secret in enumerate(candidates, start=1):
        digest = hmac.new(secret, token.signing_input, HMAC_HASHES[alg]).digest()
        if hmac.compare_digest(digest, token.signature):
            return position
    return None


def _check_secret(token: Token, wordlist: Path) -> Finding:
    try:
        with wordlist.open("rb") as lines:
            line = find_secret(token, (line.rstrip(b"\r\n") for line in lines))
    except OSError as error:
        raise PysecError(f"could not read the wordlist: {error}") from error
    if line is None:
        return Finding("Secret", "ok", "no wordlist entry matches the signature")
    # The line number is enough to act on and keeps the secret out of logs.
    return Finding("Secret", "high", f"signature verifies with line {line} of the wordlist")


def inspect(
    text: str,
    max_lifetime_hours: float = 24,
    wordlist: Path | None = None,
    now: float | None = None,
) -> JwtReport:
    token = decode(text)
    findings = [
        _check_algorithm(token),
        *_check_lifetime(token.payload, time.time() if now is None else now, max_lifetime_hours),
        *_check_claims(token.payload),
    ]
    findings += [
        Finding("Key header", "low", f"{name} is set; verifiers must not take keys from the token")
        for name in KEY_HEADERS
        if name in token.header
    ]
    if wordlist:
        findings.append(_check_secret(token, wordlist))
    return JwtReport(token.header, token.payload, findings)

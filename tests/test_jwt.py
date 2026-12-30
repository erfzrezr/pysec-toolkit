import base64
import hashlib
import hmac
import io
import json
from pathlib import Path

import pytest

from pysec.cli import main
from pysec.jwt import inspect
from pysec.report import PysecError

NOW = 1_700_000_000
HOUR = 3600


def b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def make(payload: object, secret: bytes = b"s3cret", **header: object) -> str:
    """Build a token; signed with HS256 whatever alg the header claims."""
    signing = f"{b64(json.dumps(header).encode())}.{b64(json.dumps(payload).encode())}"
    return f"{signing}.{b64(hmac.new(secret, signing.encode(), hashlib.sha256).digest())}"


def found(token: str, **options: object) -> dict[str, str]:
    return {f.check: f.severity for f in inspect(token, now=NOW, **options).findings}


GOOD = {"sub": "1", "iat": NOW, "exp": NOW + HOUR}


def test_unremarkable_token() -> None:
    assert found(make(GOOD, alg="RS256")) == {"Algorithm": "ok", "Expiry": "ok"}


@pytest.mark.parametrize(
    ("header", "severity"),
    [
        ({"alg": "none"}, "high"),
        ({"alg": "NoNe"}, "high"),
        ({}, "high"),
        ({"alg": 5}, "high"),
        ({"alg": "HS256"}, "info"),
        ({"alg": "EdDSA"}, "ok"),
        ({"alg": "RS257"}, "low"),
    ],
)
def test_algorithm(header: dict[str, object], severity: str) -> None:
    assert found(make(GOOD, **header))["Algorithm"] == severity


def test_stripped_signature() -> None:
    token = make(GOOD, alg="RS256").rpartition(".")[0] + "."
    assert found(token)["Algorithm"] == "high"


@pytest.mark.parametrize(
    ("payload", "expected"),
    [
        ({}, {"Expiry": "medium"}),
        ({"exp": "tomorrow"}, {"Expiry": "medium"}),
        ({"exp": True}, {"Expiry": "medium"}),
        ({"exp": 1e300}, {"Expiry": "medium"}),
        ({"exp": float("inf")}, {"Expiry": "medium"}),
        ({"iat": NOW - 2 * HOUR, "exp": NOW - HOUR}, {"Expiry": "info"}),
        ({"iat": NOW, "exp": NOW + 24 * HOUR}, {"Expiry": "ok"}),
        ({"iat": NOW, "exp": NOW + 25 * HOUR}, {"Expiry": "ok", "Lifetime": "medium"}),
        # An iat in the future must not make a distant expiry look short-lived.
        (
            {"iat": NOW + 999 * HOUR, "exp": NOW + 1000 * HOUR},
            {"Expiry": "ok", "Lifetime": "medium"},
        ),
        ({"exp": NOW + 25 * HOUR}, {"Expiry": "ok", "Lifetime": "medium"}),
    ],
)
def test_lifetime(payload: dict[str, object], expected: dict[str, str]) -> None:
    result = found(make(payload, alg="RS256"))
    del result["Algorithm"]
    assert result == expected


def test_max_lifetime_is_configurable() -> None:
    assert "Lifetime" in found(make(GOOD, alg="RS256"), max_lifetime_hours=0.5)


def test_sensitive_claims_including_nested_ones() -> None:
    payload = {**GOOD, "user": [{"E-Mail": "a@example.com", "db_password": "x"}], "pinned": 1}
    findings = inspect(make(payload, alg="RS256"), now=NOW).findings
    claims = {f.detail.split()[0]: f.severity for f in findings if f.check == "Claims"}
    assert claims == {"E-Mail": "low", "db_password": "high"}


def test_key_supplied_in_header() -> None:
    token = make(GOOD, alg="RS256", jku="https://example.com/keys")
    assert found(token)["Key header"] == "low"


def test_wordlist(tmp_path: Path) -> None:
    wordlist = tmp_path / "words"
    wordlist.write_bytes(b"password\r\ns3cret\r\nother\r\n")
    [secret] = [
        f
        for f in inspect(make(GOOD, alg="HS256"), wordlist=wordlist, now=NOW).findings
        if f.check == "Secret"
    ]
    assert secret.severity == "high"
    assert "line 2 " in secret.detail
    assert "s3cret" not in secret.detail

    wordlist.write_bytes(b"password\n")
    assert found(make(GOOD, alg="HS256"), wordlist=wordlist)["Secret"] == "ok"
    with pytest.raises(PysecError, match="needs an HS256"):
        inspect(make(GOOD, alg="RS256"), wordlist=wordlist)
    with pytest.raises(PysecError, match="could not read"):
        inspect(make(GOOD, alg="HS256"), wordlist=tmp_path / "absent")


def test_rfc7515_example_signature(tmp_path: Path) -> None:
    """RFC 7515 appendix A.1: token and key produced by someone else's implementation."""
    token = (
        "eyJ0eXAiOiJKV1QiLA0KICJhbGciOiJIUzI1NiJ9"
        ".eyJpc3MiOiJqb2UiLA0KICJleHAiOjEzMDA4MTkzODAsDQogImh0dHA6Ly9leGFt"
        "cGxlLmNvbS9pc19yb290Ijp0cnVlfQ"
        ".dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
    )
    key = base64.urlsafe_b64decode(
        "AyM1SysPpbyDfgZld3umj1qzKObwVMkoqQ-EstJQLr_T-1qS0gZH75aKtMN3Yj0iPS4hcgUuTwjAzZr1Z9CAow=="
    )
    assert b"\n" not in key
    wordlist = tmp_path / "words"
    wordlist.write_bytes(b"first\n" + key + b"\n")
    assert found(token, wordlist=wordlist)["Secret"] == "high"


@pytest.mark.parametrize(
    ("token", "message"),
    [
        ("abc", "three dot-separated parts"),
        ("a.b.c.d.e", "JWE"),
        ("e+30.e30.", "header is not valid base64url"),
        ("e30.bm9wZQ.", "payload is not valid JSON"),
        ("e30.W10.", "payload is not a JSON object"),
        ("e30.e30.a", "signature is not valid base64url"),
        (f"{b64(b'[' * 100_000)}.e30.", "header is not valid JSON"),
    ],
    ids=lambda value: value[:30],  # A 100 kB test id does not fit in the environment on Windows.
)
def test_malformed_tokens(token: str, message: str) -> None:
    with pytest.raises(PysecError, match=message):
        inspect(token)


def test_cli_reads_stdin_and_sets_exit_code(monkeypatch, capsys) -> None:
    monkeypatch.setattr("sys.stdin", io.StringIO(make(GOOD, alg="none") + "\n"))
    assert main(["jwt", "--json", "-"]) == 1
    assert json.loads(capsys.readouterr().out)["payload"] == GOOD
    assert main(["jwt", "not-a-token"]) == 2


def test_cli_rejects_hostile_input_without_a_traceback(monkeypatch, capsys) -> None:
    nested = b64(b'{"a":' + b"[" * 2000 + b"]" * 2000 + b"}")
    assert main(["jwt", f"e30.{nested}."]) == 2
    monkeypatch.setattr("sys.stdin", io.TextIOWrapper(io.BytesIO(b"\xff"), encoding="utf-8"))
    assert main(["jwt", "-"]) == 2
    assert capsys.readouterr().err.count("pysec: error:") == 2

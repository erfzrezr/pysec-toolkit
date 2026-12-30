import json
import threading
from collections.abc import Iterator
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from pysec.cli import main
from pysec.headers import audit, check_cookie, check_csp, check_framing, check_hsts, check_referrer

SLOW = ("--timeout", "60")  # never reached unless the machine running the tests is starved
CSP = "Content-Security-Policy"
HARDENED = [
    (CSP, "default-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'"),
    ("Strict-Transport-Security", "max-age=63072000; includeSubDomains; preload"),
    ("X-Content-Type-Options", "nosniff"),
    ("Referrer-Policy", "no-referrer"),
    ("Permissions-Policy", "camera=()"),
    ("Set-Cookie", "session=abc; Secure; HttpOnly; SameSite=Lax"),
]
WEAK = [
    (CSP, "default-src *; script-src 'self' 'unsafe-inline'"),
    ("X-Powered-By", "PHP/7.4\x1b[2J"),
    ("Set-Cookie", "session=do-not-print-me"),
    ("Set-Cookie", "theme=dark; Secure; HttpOnly; SameSite=Strict"),
]


class Handler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:
        if self.path == "/redirect":
            self.send_response_only(302)
            self.send_header("Location", "/hardened")
        elif self.path == "/to-file":
            self.send_response_only(302)
            self.send_header("Location", "file:///etc/hostname")
        else:
            self.send_response_only(404 if self.path == "/missing" else 200)
            for name, value in HARDENED if self.path == "/hardened" else WEAK:
                self.send_header(name, value)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def log_message(self, *args: object) -> None:
        pass


@pytest.fixture(scope="module")
def server() -> Iterator[str]:
    with HTTPServer(("127.0.0.1", 0), Handler) as httpd:
        thread = threading.Thread(target=httpd.serve_forever)
        thread.start()
        yield f"http://127.0.0.1:{httpd.server_port}"
        httpd.shutdown()
        thread.join()


def fetch_json(capsys: pytest.CaptureFixture[str], *args: str) -> dict:
    main(["headers", "--json", *SLOW, *args])
    return json.loads(capsys.readouterr().out)


def severities(report: dict) -> dict[str, str]:
    return {f["check"]: f["severity"] for f in report["findings"]}


def test_hardened_page_only_fails_on_plain_http(server, capsys) -> None:
    result = severities(fetch_json(capsys, f"{server}/hardened"))
    assert result.pop("Strict-Transport-Security") == "high"
    assert set(result.values()) == {"ok"}


def test_weak_page(server, capsys) -> None:
    report = fetch_json(capsys, f"{server}/weak")
    result = severities(report)
    assert result["Clickjacking"] == "medium"
    assert result["X-Content-Type-Options"] == "low"
    assert result["X-Powered-By"] == "low"
    assert result["Cookie theme"] == "ok"
    session = {f["detail"] for f in report["findings"] if f["check"] == "Cookie session"}
    assert len(session) == 3
    assert "do-not-print-me" not in json.dumps(report)


def test_terminal_escapes_from_the_server_are_neutralised(server, capsys) -> None:
    main(["headers", *SLOW, f"{server}/weak"])
    out = capsys.readouterr().out
    assert "\x1b" not in out
    assert "PHP/7.4\\x1b[2J" in out


def test_error_pages_are_audited(server, capsys) -> None:
    assert fetch_json(capsys, f"{server}/missing")["status"] == 404


def test_redirects(server, capsys) -> None:
    followed = fetch_json(capsys, f"{server}/redirect")
    assert (followed["status"], followed["url"]) == (200, f"{server}/hardened")
    first = fetch_json(capsys, "--no-redirects", f"{server}/redirect")
    assert (first["status"], first["url"]) == (302, f"{server}/redirect")


def test_redirect_to_file_url_is_not_followed(server, capsys) -> None:
    assert fetch_json(capsys, f"{server}/to-file")["status"] == 302


def test_exit_codes(server, capsys) -> None:
    assert main(["headers", *SLOW, f"{server}/hardened"]) == 1
    assert main(["headers", "--fail-on", "never", *SLOW, f"{server}/weak"]) == 0
    assert main(["headers", "http://127.0.0.1:1/", "--timeout", "2"]) == 2
    assert main(["headers", "file:///etc/hostname"]) == 2
    assert main(["headers", "example.org"]) == 2
    assert main(["headers", "http://["]) == 2
    capsys.readouterr()


def test_hardened_headers_over_https_have_no_findings() -> None:
    assert {f.severity for f in audit(True, HARDENED)} == {"ok"}


BASE = "object-src 'none'; base-uri 'none'"


@pytest.mark.parametrize(
    ("policy", "expected"),
    [
        (f"script-src 'self'; {BASE}", {"ok"}),
        (f"script-src 'self' 'unsafe-inline'; {BASE}", {"medium"}),
        (f"default-src 'unsafe-inline'; {BASE}", {"medium", "info"}),
        # Ignored by browsers when a nonce or hash is present.
        (f"script-src 'nonce-abc' 'unsafe-inline'; {BASE}", {"ok"}),
        (f"script-src 'sha256-abc=' 'unsafe-inline'; {BASE}", {"ok"}),
        (f"script-src 'nonce-abc' 'strict-dynamic' https:; {BASE}", {"ok"}),
        (f"script-src 'self' 'unsafe-eval'; {BASE}", {"low"}),
        (f"script-src *; {BASE}", {"medium"}),
        (f"script-src https://*:443; {BASE}", {"medium"}),
        (f"script-src https:; {BASE}", {"medium"}),
        (f"script-src data:; {BASE}", {"medium"}),
        (f"script-src https://*.example.com; {BASE}", {"low"}),
        (f"img-src 'self'; {BASE}", {"medium"}),
        ("script-src 'self'; base-uri 'none'", {"low"}),
        ("default-src 'self'", {"low"}),
        # The first occurrence of a directive wins.
        (f"script-src 'self'; script-src *; {BASE}", {"ok"}),
        # Two policies are enforced together: the strict one covers for the loose one.
        (f"script-src *; {BASE}, script-src 'self'; {BASE}", {"ok"}),
        # Different spellings of the same weakness do not cancel out.
        (f"script-src *; {BASE}, script-src https:; {BASE}", {"medium"}),
        (f"img-src 'self'; {BASE}, script-src https://*.example.com; {BASE}", {"low"}),
        (f"img-src 'self'; {BASE}, script-src 'self'; {BASE}", {"ok"}),
        ("default-src 'none'", {"ok"}),
        (" ; ", {"medium"}),
    ],
)
def test_csp(policy: str, expected: set[str]) -> None:
    assert {f.severity for f in check_csp([(CSP, policy)])} == expected


def test_csp_describes_the_least_permissive_policy() -> None:
    [finding] = check_csp(
        [(CSP, f"img-src *; {BASE}"), (CSP, f"script-src 'unsafe-inline'; {BASE}")]
    )
    assert "'unsafe-inline'" in finding.detail


def test_report_only_policy_is_not_protection() -> None:
    [finding] = check_csp([(f"{CSP}-Report-Only", "default-src 'none'")])
    assert finding.severity == "medium"
    assert "Report-Only" in finding.detail


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("max-age=31536000; includeSubDomains", ["ok"]),
        ('MAX-AGE="31536000" ; INCLUDESUBDOMAINS', ["ok"]),
        ("max-age=31536000", ["low"]),
        ("max-age=300", ["low", "low"]),
        ("max-age=0; includeSubDomains", ["medium"]),
        ("includeSubDomains", ["medium"]),
        ("max-age=-1", ["medium"]),
    ],
)
def test_hsts(value: str, expected: list[str]) -> None:
    findings = check_hsts(True, [("strict-transport-security", value)])
    assert [f.severity for f in findings] == expected


def test_only_the_first_hsts_header_counts() -> None:
    name = "Strict-Transport-Security"
    findings = check_hsts(True, [(name, "max-age=0"), (name, "max-age=31536000")])
    assert [f.severity for f in findings] == ["medium"]


@pytest.mark.parametrize(
    ("headers", "expected"),
    [
        ([("X-Frame-Options", "DENY")], "ok"),
        ([("X-Frame-Options", "SAMEORIGIN"), ("X-Frame-Options", "sameorigin")], "ok"),
        ([("X-Frame-Options", "ALLOW-FROM https://example.com")], "medium"),
        ([("X-Frame-Options", "DENY, SAMEORIGIN")], "medium"),
        ([(CSP, "frame-ancestors 'self'")], "ok"),
        ([(CSP, "frame-ancestors *"), ("X-Frame-Options", "DENY")], "medium"),
        ([(CSP, "default-src 'none'")], "medium"),  # frame-ancestors has no fallback
    ],
)
def test_framing(headers: list[tuple[str, str]], expected: str) -> None:
    assert check_framing(headers).severity == expected


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("unsafe-url", "medium"),
        ("origin", "low"),
        ("unsafe-url, strict-origin", "ok"),
        ("same-origin, not-a-policy", "ok"),
        ("nonsense", "info"),
    ],
)
def test_referrer(value: str, expected: str) -> None:
    assert check_referrer([("Referrer-Policy", value)]).severity == expected


@pytest.mark.parametrize(
    ("cookie", "expected"),
    [
        ("sid=1; secure; httponly; samesite=strict", ["ok"]),
        ("sid=1; Secure; SameSite=Lax", ["medium"]),
        ("csrf_token=1; Secure; SameSite=Lax", ["low"]),  # scripts may need to read it
        ("id=1; HttpOnly; SameSite=Lax", ["medium"]),
        ("id=1; Secure; HttpOnly", ["low"]),
        ("id=1; Secure; HttpOnly; SameSite=None", ["info"]),
        ("id=Secure HttpOnly SameSite=Lax", ["medium", "low", "low"]),
    ],
)
def test_cookies(cookie: str, expected: list[str]) -> None:
    assert [f.severity for f in check_cookie(cookie)] == expected


@pytest.mark.parametrize("cookie", ["do-not-print-me; Secure", "=do-not-print-me"])
def test_nameless_cookie_value_is_not_reported(cookie: str) -> None:
    assert {f.check for f in check_cookie(cookie)} == {"Cookie (unnamed)"}

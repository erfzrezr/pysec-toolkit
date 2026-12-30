"""TLS checks against local servers. Keys and certificates are generated at run time."""

import contextlib
import ipaddress
import json
import socket
import ssl
import threading
import warnings
from collections.abc import Iterator
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from pysec import tls
from pysec.cli import main
from pysec.report import PysecError
from pysec.tls import NOT_TESTABLE, hostname_matches, parse_target

V12, V13 = ssl.TLSVersion.TLSv1_2, ssl.TLSVersion.TLSv1_3
DAY = timedelta(days=1)
PATIENT = 60  # seconds; never reached unless the machine running the tests is starved
SLOW = ("--timeout", str(PATIENT))


class Authority:
    """A throwaway CA that writes leaf certificates into a temporary directory."""

    def __init__(self, directory: Path) -> None:
        self.directory = directory
        self.key = ec.generate_private_key(ec.SECP256R1())
        self.name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Test CA")])
        self.path = directory / "ca.crt"
        certificate = self._sign(self.name, self.key, [], timedelta(0), 30 * DAY, ca=True)
        self.path.write_bytes(certificate.public_bytes(serialization.Encoding.PEM))

    def _sign(self, subject, key, san, start, end, ca) -> x509.Certificate:
        now = datetime.now(timezone.utc)
        public = self.key.public_key()
        builder = (
            x509.CertificateBuilder()
            .subject_name(subject)
            .issuer_name(self.name)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now + start - timedelta(minutes=5))
            .not_valid_after(now + end + timedelta(minutes=5))
            .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True)
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), False)
            .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(public), False)
            .add_extension(
                x509.KeyUsage(not ca, False, False, False, False, ca, ca, False, False), True
            )
        )
        if san:
            builder = builder.add_extension(x509.SubjectAlternativeName(san), critical=False)
        return builder.sign(self.key, hashes.SHA256())

    def issue(self, host="localhost", start=timedelta(0), end=90 * DAY) -> Path:
        """Return a PEM file holding a fresh key and its certificate."""
        key = ec.generate_private_key(ec.SECP256R1())
        subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, host)])
        san = [x509.DNSName(host), x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]
        if host != "localhost":
            san.pop()
        certificate = self._sign(subject, key, san, start, end, ca=False)
        path = self.directory / f"{certificate.serial_number}.pem"
        path.write_bytes(
            key.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8,
                serialization.NoEncryption(),
            )
            + certificate.public_bytes(serialization.Encoding.PEM)
        )
        return path


@pytest.fixture(scope="module")
def authority(tmp_path_factory) -> Authority:
    return Authority(tmp_path_factory.mktemp("ca"))


@contextlib.contextmanager
def tls_server(pem: Path, minimum=V12, maximum=V13) -> Iterator[int]:
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(pem)
    context.set_ciphers("ALL:@SECLEVEL=0")
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", DeprecationWarning)
        context.minimum_version, context.maximum_version = minimum, maximum
    stop = threading.Event()

    def serve() -> None:
        while not stop.is_set():
            try:
                connection, _ = listener.accept()
            except TimeoutError:
                continue
            with connection, contextlib.suppress(OSError):
                connection.settimeout(PATIENT)
                with context.wrap_socket(connection, server_side=True) as session:
                    if session.recv(4096):  # empty when the client just closes
                        session.sendall(b"HTTP/1.0 200 OK\r\n\r\n")

    with socket.create_server(("127.0.0.1", 0)) as listener:
        listener.settimeout(0.1)
        thread = threading.Thread(target=serve)
        thread.start()
        try:
            yield listener.getsockname()[1]
        finally:
            stop.set()
            thread.join()


def severities(report: tls.TlsReport) -> dict[str, str]:
    return {f.check: f.severity for f in report.findings}


def test_healthy_server(authority, monkeypatch) -> None:
    monkeypatch.setenv("SSL_CERT_FILE", str(authority.path))
    with tls_server(authority.issue()) as port:
        report = tls.inspect(f"127.0.0.1:{port}", timeout=PATIENT)
    assert report.trusted is True
    assert set(severities(report).values()) == {"ok"}
    assert report.certificate.subject == "commonName=localhost"
    assert report.certificate.issuer == "commonName=Test CA"
    assert report.certificate.san == ["DNS:localhost", "IP Address:127.0.0.1"]
    assert report.certificate.days_left == 90
    assert report.negotiated_protocol == "TLSv1.3"
    assert report.negotiated_cipher.startswith("TLS_")
    assert report.protocols["TLSv1.2"].status == "accepted"
    assert report.protocols["TLSv1.3"].status == "accepted"
    assert report.protocols["TLSv1.0"].status in ("rejected", NOT_TESTABLE)


def test_untrusted_certificate_is_still_described(authority) -> None:
    with tls_server(authority.issue()) as port:
        report = tls.inspect(f"127.0.0.1:{port}", timeout=PATIENT)
    assert report.trusted is False
    assert severities(report)["Trust"] == "high"
    assert report.certificate.subject == "commonName=localhost"


@pytest.mark.parametrize(
    ("start", "end", "severity", "detail"),
    [
        (-10 * DAY, -2 * DAY, "high", "expired on"),
        (2 * DAY, 10 * DAY, "high", "not valid before"),
        (-10 * DAY, 5 * DAY, "medium", "5 days left"),
    ],
)
def test_validity_window(authority, monkeypatch, start, end, severity, detail) -> None:
    monkeypatch.setenv("SSL_CERT_FILE", str(authority.path))
    with tls_server(authority.issue(start=start, end=end)) as port:
        report = tls.inspect(f"127.0.0.1:{port}", timeout=PATIENT)
    [validity] = [f for f in report.findings if f.check == "Validity"]
    assert validity.severity == severity
    assert detail in validity.detail


def test_wrong_host_name(authority, monkeypatch) -> None:
    monkeypatch.setenv("SSL_CERT_FILE", str(authority.path))
    with tls_server(authority.issue(host="other.example")) as port:
        report = tls.inspect(f"127.0.0.1:{port}", timeout=PATIENT)
    assert report.trusted is True
    assert severities(report)["Host name"] == "high"


def test_tls12_only_server(authority) -> None:
    with tls_server(authority.issue(), maximum=V12) as port:
        report = tls.inspect(f"127.0.0.1:{port}", timeout=PATIENT)
    assert report.negotiated_protocol == "TLSv1.2"
    assert report.protocols["TLSv1.2"].status == "accepted"
    assert report.protocols["TLSv1.3"].status == "rejected"
    assert report.protocols["TLSv1.3"].reason


@pytest.mark.skipif(
    not tls.can_offer(ssl.TLSVersion.TLSv1), reason="local OpenSSL cannot offer TLS 1.0"
)
def test_legacy_only_server(authority) -> None:
    legacy = ssl.TLSVersion.TLSv1
    with tls_server(authority.issue(), minimum=legacy, maximum=legacy) as port:
        report = tls.inspect(f"127.0.0.1:{port}", timeout=PATIENT)
    assert report.negotiated_protocol == "TLSv1"
    assert {n: s.status for n, s in report.protocols.items()} == {
        "TLSv1.0": "accepted",
        "TLSv1.1": "rejected",
        "TLSv1.2": "rejected",
        "TLSv1.3": "rejected",
    }
    assert report.trusted is None  # the verifying context does not speak TLS 1.0
    assert severities(report)["Trust"] == "medium"  # unknown trust must not pass the gate
    protocol = [f.severity for f in report.findings if f.check == "Protocol"]
    assert protocol == ["medium", "high", "info"]


def test_version_disabled_locally_is_not_testable(authority, monkeypatch) -> None:
    original = tls._probe_context

    def without_tls12(version=None) -> ssl.SSLContext:
        context = original(version)
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", DeprecationWarning)
            context.options |= ssl.OP_NO_TLSv1_2
        return context

    monkeypatch.setattr(tls, "_probe_context", without_tls12)
    with tls_server(authority.issue()) as port:
        assert tls.probe_version("127.0.0.1", port, V12, PATIENT).status == NOT_TESTABLE
        assert tls.probe_version("127.0.0.1", port, V13, PATIENT).status == "accepted"


def test_silent_server_is_inconclusive() -> None:
    with socket.create_server(("127.0.0.1", 0)) as listener:
        port = listener.getsockname()[1]
        assert tls.probe_version("127.0.0.1", port, V13, 0.3).status == "inconclusive"


def test_cli(authority, capsys) -> None:
    with tls_server(authority.issue()) as port:
        assert main(["tls", *SLOW, f"127.0.0.1:{port}"]) == 1  # untrusted CA
        assert "commonName=localhost" in capsys.readouterr().out
        assert main(["tls", "--json", "--fail-on", "never", *SLOW, f"127.0.0.1:{port}"]) == 0
        assert json.loads(capsys.readouterr().out)["certificate"]["hostname_match"] is True


def test_headers_command_verifies_https(authority, monkeypatch, capsys) -> None:
    with tls_server(authority.issue()) as port:
        url = f"https://localhost:{port}/"
        assert main(["headers", *SLOW, url]) == 2
        assert "CERTIFICATE_VERIFY_FAILED" in capsys.readouterr().err
        monkeypatch.setenv("SSL_CERT_FILE", str(authority.path))
        assert main(["headers", "--json", *SLOW, url]) == 1
    findings = json.loads(capsys.readouterr().out)["findings"]
    assert {"check": "Strict-Transport-Security", "severity": "medium", "detail": "missing"} in (
        findings
    )


def test_plaintext_server_is_an_error(capsys) -> None:
    with socket.create_server(("127.0.0.1", 0)) as listener:

        def answer() -> None:
            connection, _ = listener.accept()
            with connection:
                connection.recv(4096)
                connection.sendall(b"220 not a TLS server\r\n")

        thread = threading.Thread(target=answer)
        thread.start()
        assert main(["tls", *SLOW, f"127.0.0.1:{listener.getsockname()[1]}"]) == 2
        thread.join()
    assert "TLS connection" in capsys.readouterr().err


@pytest.mark.parametrize(
    ("host", "san", "expected"),
    [
        ("example.com", [("DNS", "example.com")], True),
        ("EXAMPLE.com", [("DNS", "example.COM")], True),
        ("www.example.com", [("DNS", "*.example.com")], True),
        ("example.com", [("DNS", "*.example.com")], False),
        ("a.b.example.com", [("DNS", "*.example.com")], False),
        ("example.com", [("DNS", "*.com")], False),
        ("evil-example.com", [("DNS", "example.com")], False),
        ("bücher.example", [("DNS", "xn--bcher-kva.example")], True),
        ("192.0.2.1", [("IP Address", "192.0.2.1")], True),
        ("192.0.2.1", [("DNS", "192.0.2.1")], False),
        ("2001:db8::1", [("IP Address", "2001:DB8:0:0:0:0:0:1")], True),
        ("example.com", [], False),
    ],
)
def test_hostname_matching(host: str, san: list[tuple[str, str]], expected: bool) -> None:
    assert hostname_matches(host, san) is expected


@pytest.mark.parametrize(
    ("target", "expected"),
    [
        ("example.com", ("example.com", 443)),
        ("example.com:8443", ("example.com", 8443)),
        ("example.com.", ("example.com", 443)),
        ("2001:db8::1", ("2001:db8::1", 443)),
        ("[2001:db8::1]:8443", ("2001:db8::1", 8443)),
    ],
)
def test_parse_target(target: str, expected: tuple[str, int]) -> None:
    assert parse_target(target) == expected


@pytest.mark.parametrize(
    "target",
    ["", ".", "https://example.com", "example.com/x", "u@example.com", "a:0", "a:99999", "a:b"],
)
def test_parse_target_rejects(target: str) -> None:
    with pytest.raises(PysecError):
        parse_target(target)

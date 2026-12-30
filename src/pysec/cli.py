"""Command-line entry point.

Exit codes: 0 below the --fail-on threshold, 1 threshold reached, 2 the check could not run.
"""

import argparse
import io
import json
import sys
from collections.abc import Sequence
from dataclasses import asdict
from pathlib import Path

from pysec import __version__, cvss, headers, jwt, tls
from pysec.report import SEVERITIES, Finding, PysecError, findings_table, printable, reaches, table


def _headers_text(report: headers.HeadersReport) -> str:
    summary = table([("URL", report.url), ("Status", str(report.status))])
    return f"{summary}\n\n{findings_table(report.findings)}"


def _tls_text(report: tls.TlsReport) -> str:
    certificate = report.certificate
    rows = [
        ("Target", f"{report.host} port {report.port}"),
        ("Subject", certificate.subject),
        ("Issuer", certificate.issuer),
        ("SAN", ", ".join(certificate.san) or "none"),
        ("Valid from", certificate.not_before),
        ("Valid until", certificate.not_after),
        ("Negotiated", f"{report.negotiated_protocol}, {report.negotiated_cipher}"),
    ]
    for name, support in report.protocols.items():
        reason = f" ({support.reason})" if support.reason else ""
        rows.append((name, support.status + reason))
    return f"{table(rows)}\n\n{findings_table(report.findings)}"


def _cvss_text(result: cvss.CvssScore) -> str:
    rows = [
        ("Vector", result.vector),
        ("Base score", f"{result.score:.1f} ({result.severity})"),
        ("Impact sub-score (ISS)", f"{result.impact_sub_score:.3f}"),
        ("Impact", f"{result.impact:.3f}"),
        ("Exploitability", f"{result.exploitability:.3f}"),
    ]
    return table(rows)


def _jwt_text(report: jwt.JwtReport) -> str:
    return (
        f"Header   {json.dumps(report.header)}\n"
        f"Payload  {json.dumps(report.payload)}\n\n"
        f"{findings_table(report.findings)}"
    )


def _positive(text: str) -> float:
    value = float(text)
    if not 0 < value < 1e9:
        raise argparse.ArgumentTypeError("must be a positive number")
    return value


def build_parser() -> argparse.ArgumentParser:
    output = argparse.ArgumentParser(add_help=False)
    output.add_argument("--json", action="store_true", help="print JSON instead of a table")
    threshold = argparse.ArgumentParser(add_help=False)
    threshold.add_argument(
        "--fail-on",
        choices=[*SEVERITIES[1:], "never"],
        default="medium",
        help="exit 1 if a finding has at least this severity (default: %(default)s)",
    )
    network = argparse.ArgumentParser(add_help=False)
    network.add_argument(
        "--timeout", type=_positive, default=10, metavar="SECONDS", help="default: %(default)s"
    )

    parser = argparse.ArgumentParser(
        prog="pysec",
        description="Small security checks. Only test systems you are authorised to test.",
    )
    parser.add_argument("--version", action="version", version=f"pysec {__version__}")
    commands = parser.add_subparsers(dest="command", required=True)

    command = commands.add_parser(
        "headers", parents=[output, threshold, network], help="audit HTTP security headers"
    )
    command.add_argument("url")
    command.add_argument(
        "--no-redirects", action="store_true", help="audit the first response, even a redirect"
    )

    command = commands.add_parser(
        "tls", parents=[output, threshold, network], help="check a certificate and TLS versions"
    )
    command.add_argument("target", metavar="host[:port]")
    command.add_argument(
        "--warn-days",
        type=int,
        default=30,
        metavar="DAYS",
        help="report certificates expiring within this many days (default: %(default)s)",
    )

    command = commands.add_parser("cvss", parents=[output], help="compute a CVSS v3.1 base score")
    command.add_argument("vector")

    command = commands.add_parser(
        "jwt", parents=[output, threshold], help="decode a JWT (no verification) and flag risks"
    )
    command.add_argument("token", help="the token, or - to read it from standard input")
    command.add_argument(
        "--max-lifetime",
        type=_positive,
        default=24,
        metavar="HOURS",
        help="longest acceptable lifetime (default: %(default)s)",
    )
    command.add_argument(
        "--secret-file",
        type=Path,
        metavar="WORDLIST",
        help="try each line as the HMAC secret; only for tokens you are authorised to test",
    )
    return parser


def run(args: argparse.Namespace) -> tuple[str, list[Finding]]:
    """Execute the chosen subcommand; return the text to print and the findings to judge."""
    report: headers.HeadersReport | tls.TlsReport | jwt.JwtReport
    if args.command == "cvss":
        score = cvss.base_score(args.vector)
        return json.dumps(asdict(score), indent=2) if args.json else _cvss_text(score), []
    if args.command == "headers":
        report = headers.inspect(args.url, args.timeout, not args.no_redirects)
        text = _headers_text(report)
    elif args.command == "tls":
        report = tls.inspect(args.target, args.timeout, args.warn_days)
        text = _tls_text(report)
    else:
        from_stdin = args.token == "-"  # noqa: S105 - a marker, not a secret
        try:
            encoded = sys.stdin.read() if from_stdin else args.token
        except UnicodeDecodeError as error:
            raise PysecError(f"standard input is not text: {error}") from error
        report = jwt.inspect(encoded, args.max_lifetime, args.secret_file)
        text = _jwt_text(report)
    return json.dumps(asdict(report), indent=2) if args.json else text, report.findings


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if isinstance(sys.stdout, io.TextIOWrapper):  # legacy consoles cannot encode every character
        sys.stdout.reconfigure(errors="backslashreplace")
    try:
        text, findings = run(args)
    except PysecError as error:
        print(f"pysec: error: {printable(str(error))}", file=sys.stderr)
        return 2
    except RecursionError:  # a hostile token can nest deeper than Python can walk
        print("pysec: error: the token is nested too deeply", file=sys.stderr)
        return 2
    print(text)
    if args.command == "cvss" or args.fail_on == "never":
        return 0
    return int(reaches(findings, args.fail_on))

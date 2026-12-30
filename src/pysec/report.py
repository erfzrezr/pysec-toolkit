"""What every subcommand shares: findings, the severity scale and table rendering."""

from collections.abc import Sequence
from dataclasses import dataclass

SEVERITIES = ("ok", "info", "low", "medium", "high")


class PysecError(Exception):
    """The check could not be carried out; the message is shown to the user as is."""


@dataclass(frozen=True)
class Finding:
    check: str
    severity: str
    detail: str


def reaches(findings: Sequence[Finding], threshold: str) -> bool:
    """True if any finding is at or above the threshold severity."""
    limit = SEVERITIES.index(threshold)
    return any(SEVERITIES.index(f.severity) >= limit for f in findings)


def printable(text: str) -> str:
    """Escape control characters: the text comes from the target and goes to a terminal."""
    return "".join(c if c.isprintable() else c.encode("unicode_escape").decode() for c in text)


def table(rows: Sequence[tuple[str, ...]]) -> str:
    """Left-aligned columns, sized to the widest cell."""
    clean = [tuple(printable(cell) for cell in row) for row in rows]
    widths = [max(map(len, column)) for column in zip(*clean, strict=True)]
    return "\n".join(
        "  ".join(cell.ljust(width) for cell, width in zip(row, widths, strict=True)).rstrip()
        for row in clean
    )


def findings_table(findings: Sequence[Finding]) -> str:
    """Findings as a table, most severe first."""
    ordered = sorted(findings, key=lambda f: -SEVERITIES.index(f.severity))
    return table(
        [("SEVERITY", "CHECK", "DETAIL"), *((f.severity, f.check, f.detail) for f in ordered)]
    )

"""CVSS v3.1 base score, following the FIRST specification (sections 7.1, 7.4, Appendix A)."""

import math
from dataclasses import dataclass

from pysec.report import PysecError

PREFIX = "CVSS:3.1"

WEIGHTS: dict[str, dict[str, float]] = {
    "AV": {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2},
    "AC": {"L": 0.77, "H": 0.44},
    "PR": {"N": 0.85, "L": 0.62, "H": 0.27},
    "UI": {"N": 0.85, "R": 0.62},
    "S": {"U": 0.0, "C": 0.0},  # selects the formula, carries no weight of its own
    "C": {"H": 0.56, "L": 0.22, "N": 0.0},
    "I": {"H": 0.56, "L": 0.22, "N": 0.0},
    "A": {"H": 0.56, "L": 0.22, "N": 0.0},
}
PR_SCOPE_CHANGED = {"N": 0.85, "L": 0.68, "H": 0.5}

NOT_BASE = {"E", "RL", "RC", "CR", "IR", "AR", "MAV", "MAC", "MPR", "MUI", "MS", "MC", "MI", "MA"}


@dataclass(frozen=True)
class CvssScore:
    vector: str
    score: float
    severity: str
    impact_sub_score: float
    impact: float
    exploitability: float


def parse_vector(vector: str) -> dict[str, str]:
    """Split a vector into its eight base metrics, in any order, each exactly once."""
    prefix, *parts = vector.split("/")
    if prefix != PREFIX:
        raise PysecError(f"vector must start with '{PREFIX}/', got '{prefix}'")
    metrics: dict[str, str] = {}
    for part in parts:
        name, _, value = part.partition(":")
        if name in NOT_BASE:
            raise PysecError(f"'{name}' is a temporal or environmental metric; base metrics only")
        if name not in WEIGHTS:
            raise PysecError(f"unknown metric '{part}'")
        if value not in WEIGHTS[name]:
            allowed = ", ".join(WEIGHTS[name])
            raise PysecError(f"invalid value '{value}' for {name}; expected one of {allowed}")
        if name in metrics:
            raise PysecError(f"metric {name} appears more than once")
        metrics[name] = value
    missing = [name for name in WEIGHTS if name not in metrics]
    if missing:
        raise PysecError(f"missing base metrics: {', '.join(missing)}")
    return metrics


def roundup(value: float) -> float:
    """Appendix A: smallest number with one decimal >= value, immune to float noise."""
    scaled = math.floor(value * 100_000 + 0.5)
    if scaled % 10_000 == 0:
        return scaled / 100_000
    return (scaled // 10_000 + 1) / 10


def severity(score: float) -> str:
    """Qualitative rating scale, section 5."""
    if score == 0:
        return "None"
    if score < 4:
        return "Low"
    if score < 7:
        return "Medium"
    if score < 9:
        return "High"
    return "Critical"


def base_score(vector: str) -> CvssScore:
    metrics = parse_vector(vector)
    weight = {name: WEIGHTS[name][value] for name, value in metrics.items()}
    scope_changed = metrics["S"] == "C"
    if scope_changed:
        weight["PR"] = PR_SCOPE_CHANGED[metrics["PR"]]

    iss = 1 - (1 - weight["C"]) * (1 - weight["I"]) * (1 - weight["A"])
    impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15 if scope_changed else 6.42 * iss
    exploitability = 8.22 * weight["AV"] * weight["AC"] * weight["PR"] * weight["UI"]

    if impact <= 0:
        score = 0.0
    else:
        factor = 1.08 if scope_changed else 1.0
        score = roundup(min(factor * (impact + exploitability), 10))
    return CvssScore(vector, score, severity(score), iss, impact, exploitability)

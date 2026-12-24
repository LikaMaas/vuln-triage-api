"""Risk scoring: CVSS alone is not enough to decide what to fix first.

The priority combines the technical severity (CVSS base score) with context:
how important the affected asset is, whether it is reachable from the
internet and whether a public exploit exists.
"""

CRITICALITY_FACTOR = {"low": 0.8, "medium": 1.0, "high": 1.2}


def severity_from_cvss(cvss: float) -> str:
    """Qualitative rating as used in CVSS v3.x."""
    if cvss >= 9.0:
        return "critical"
    if cvss >= 7.0:
        return "high"
    if cvss >= 4.0:
        return "medium"
    return "low"


def priority_score(
    cvss: float,
    asset_criticality: str,
    internet_facing: bool,
    exploit_available: bool,
) -> float:
    """Return a priority between 0 and 100 (higher means fix sooner)."""
    score = cvss * 10 * CRITICALITY_FACTOR[asset_criticality]
    if internet_facing:
        score += 10
    if exploit_available:
        score += 15
    return round(min(score, 100.0), 1)

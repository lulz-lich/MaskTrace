from __future__ import annotations

from masktrace.models.entities import CorrelationFinding, Severity

SEVERITY_BASE: dict[Severity, int] = {
    "info": 10,
    "low": 30,
    "medium": 60,
    "high": 85,
}


def calculate_risk_score(finding: CorrelationFinding) -> int:
    base = SEVERITY_BASE[finding.severity]
    evidence_bonus = min(len(finding.evidence) * 3, 9)
    repository_bonus = 3 if finding.repository else 0
    identity_bonus = 3 if finding.identity_id else 0
    return min(base + evidence_bonus + repository_bonus + identity_bonus, 100)


def confidence_for_type(finding_type: str) -> float:
    if finding_type.startswith("exposure:"):
        return 0.85
    if finding_type == "repository-correlation":
        return 0.78
    if finding_type == "naming-pattern":
        return 0.82
    return 0.70


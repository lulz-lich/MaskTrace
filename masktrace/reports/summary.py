from __future__ import annotations

from collections import Counter

from masktrace.models.entities import AssessmentResult, Severity

SEVERITY_ORDER: tuple[Severity, ...] = ("high", "medium", "low", "info")


def severity_counts(result: AssessmentResult) -> dict[str, int]:
    counts = Counter(finding.severity for finding in result.findings)
    return {severity: counts.get(severity, 0) for severity in SEVERITY_ORDER}


def top_technologies(result: AssessmentResult, limit: int = 6) -> list[tuple[str, int]]:
    counts: Counter[str] = Counter()
    for repository in result.repositories:
        counts.update(repository.technologies)
    return counts.most_common(limit)


def graph_density(result: AssessmentResult) -> str:
    node_count = len(result.graph.nodes)
    edge_count = len(result.graph.edges)
    if node_count <= 1:
        return "0.000"
    possible_directed_edges = node_count * (node_count - 1)
    return f"{edge_count / possible_directed_edges:.3f}"


def exposure_posture(result: AssessmentResult) -> str:
    counts = severity_counts(result)
    if counts["high"]:
        return "critical review"
    if counts["medium"]:
        return "elevated"
    if counts["low"]:
        return "watchlist"
    return "baseline"


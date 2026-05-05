from pathlib import Path

from masktrace.correlation.engine import correlate_assessment
from masktrace.importers.loader import load_exposures, load_identities, load_repositories, load_technologies


ROOT = Path(__file__).resolve().parents[1]
DATASET = ROOT / "datasets" / "synthetic"


def test_correlate_assessment_builds_findings_and_graph() -> None:
    result = correlate_assessment(
        identities=load_identities(DATASET / "identities.csv"),
        repositories=load_repositories(DATASET / "repositories.json"),
        technologies=load_technologies(DATASET / "technologies.json"),
        exposures=load_exposures(DATASET / "exposures.json"),
    )

    assert result.naming_patterns["email:first.last"] == [
        "id-alex-chen",
        "id-sam-rivera",
        "id-riley-stone",
    ]
    assert all(finding.id.startswith("MT-") for finding in result.findings)
    assert all(0 <= finding.risk_score <= 100 for finding in result.findings)
    assert any(finding.finding_type == "repository-correlation" for finding in result.findings)
    assert any(node.type == "identity" for node in result.graph.nodes)
    assert any(edge.relationship == "has-exposure" for edge in result.graph.edges)

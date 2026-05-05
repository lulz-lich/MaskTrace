from pathlib import Path

from masktrace.correlation.engine import correlate_assessment
from masktrace.importers.loader import load_exposures, load_identities, load_repositories, load_technologies
from masktrace.reports.artifacts import build_summary_payload, render_dot_graph, render_findings_csv


ROOT = Path(__file__).resolve().parents[1]
DATASET = ROOT / "datasets" / "synthetic"


def test_machine_readable_artifacts() -> None:
    result = correlate_assessment(
        identities=load_identities(DATASET / "identities.csv"),
        repositories=load_repositories(DATASET / "repositories.json"),
        technologies=load_technologies(DATASET / "technologies.json"),
        exposures=load_exposures(DATASET / "exposures.json"),
    )

    summary = build_summary_payload(result)
    dot = render_dot_graph(result)
    csv_text = render_findings_csv(result)

    assert summary["posture"] == "elevated"
    assert dot.startswith("digraph masktrace")
    assert "risk_score" in csv_text

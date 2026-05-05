from pathlib import Path

from masktrace.correlation.engine import correlate_assessment
from masktrace.importers.loader import load_exposures, load_identities, load_repositories, load_technologies
from masktrace.reports.render import render_html_report, render_markdown_report


ROOT = Path(__file__).resolve().parents[1]
DATASET = ROOT / "datasets" / "synthetic"


def test_report_rendering_contains_ethics_notice() -> None:
    result = correlate_assessment(
        identities=load_identities(DATASET / "identities.csv"),
        repositories=load_repositories(DATASET / "repositories.json"),
        technologies=load_technologies(DATASET / "technologies.json"),
        exposures=load_exposures(DATASET / "exposures.json"),
    )

    markdown = render_markdown_report(result)
    html = render_html_report(result)

    assert "Authorized Use Notice" in markdown
    assert "Risk score" in markdown
    assert "Do not use" in html
    assert "score=" in html
